// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 Oleg Bushin
// SPDX-License-Identifier: MIT

// Finds the base address of a raw binary: at the right one, many of its pointers are
// addresses of strings.
//
// Original code from 2013 Michael Coppola
// https://github.com/mncoppola/ws30/blob/master/basefind.py
package rz_core

import "base:intrinsics"
import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Mirrors RZ_BASEFIND_BASE_ALIGNMENT.
@(private = "file")
DEFAULT_ALIGNMENT :: 0x1000

@(private = "file")
PROGRESS_INTERVAL_US :: 100_000

// Mirrors RzBaseFindScore.
Basefind_Score :: struct {
	// A possible base address
	candidate: u64,
	score:     u32,
}

#assert(offset_of(Basefind_Score, score) == 8)
#assert(size_of(Basefind_Score) == 16)

// Mirrors RzBaseFindThreadInfo.
Basefind_Thread_Info :: struct {
	n_threads:       u32,
	thread_idx:      u32,
	begin_address:   u64,
	current_address: u64,
	end_address:     u64,
	percentage:      u32,
}

#assert(offset_of(Basefind_Thread_Info, begin_address) == 8)
#assert(offset_of(Basefind_Thread_Info, percentage) == 32)
#assert(size_of(Basefind_Thread_Info) == 40)

// Mirrors RzBaseFindOpt.
Basefind_Options :: struct {
	max_threads:    util.Thread_Count,
	// In bits, 32 or 64
	pointer_size:   u32,
	start_address:  u64,
	end_address:    u64,
	alignment:      u64,
	min_score:      u32,
	min_string_len: u32,
	// Gets the progress of each thread, and stops the search with false. Can be nil
	callback:       proc "c" (info: ^Basefind_Thread_Info, user: rawptr) -> c.bool,
	user:           rawptr,
}

#assert(offset_of(Basefind_Options, start_address) == 8)
#assert(offset_of(Basefind_Options, callback) == 40)
#assert(size_of(Basefind_Options) == 56)

// What the threads share. Only the scores and is_stopped change during the search.
@(private = "file")
Basefind :: struct {
	options:    ^Basefind_Options,
	// Offsets of the strings in the file, as keys
	strings:    ^util.HtUU,
	// The different values of the words in the file, as keys
	pointers:   ^util.HtUU,
	io_size:    u64,
	lock:       ^util.Thread_Lock,
	// Of ^Basefind_Score
	scores:     ^util.List,
	is_stopped: bool,
}

// The candidates of one thread.
@(private = "file")
Interval :: struct {
	basefind: ^Basefind,
	begin:    u64,
	current:  u64,
	end:      u64,
}

// A file which was opened without loading it has no Bin_File. rz_bin needs one to
// search for strings.
@(private = "file")
new_temporary_file :: proc "contextless" (core: ^Core) -> ^binary.Bin_File {
	descriptor := io.rz_io_desc_get(core.io, core.file.fd)
	if descriptor == nil {
		report_error("basefind: cannot get RzIODesc from core.\n")
		return nil
	}
	file := new_zeroed(binary.Bin_File)
	if file == nil {
		report_error("basefind: cannot allocate RzBinFile structure.\n")
		return nil
	}
	file.size = c.int(io.rz_io_desc_size(descriptor))
	if file.size == -1 {
		report_error("basefind: filesize exceeds memory size (UT64_MAX).\n")
		util.free(file)
		return nil
	}
	file.file = util.rz_str_dup(descriptor.name)
	file.buf = util.rz_buf_new_with_io_fd(&core.bin.iob, core.file.fd)
	file.rbin = core.bin
	return file
}

@(private = "file")
temporary_file_free :: proc "contextless" (file: ^binary.Bin_File) {
	if file == nil {
		return
	}
	util.rz_buf_free(file.buf)
	util.free(rawptr(file.file))
	util.free(file)
}

// Returns nil if there are none.
@(private = "file")
find_string_offsets :: proc "contextless" (core: ^Core, options: ^Basefind_Options) -> ^util.HtUU {
	string_options := core.bin.str_search_cfg
	string_options.mode = .Raw_Binary
	string_options.max_threads = options.max_threads
	string_options.min_length = c.size_t(options.min_string_len)

	file := binary.rz_bin_cur(core.bin)
	temporary: ^binary.Bin_File
	defer temporary_file_free(temporary)
	if file == nil {
		temporary = new_temporary_file(core)
		file = temporary
		if file == nil {
			return nil
		}
	}
	strings := binary.rz_bin_file_strings(file, &string_options)
	defer util.rz_pvector_free(strings)
	if strings == nil || strings.v.len == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"basefind: cannot find strings in binary with a minimum size of %zu.\n",
			string_options.min_length,
		)
		return nil
	}
	offsets := util.ht_uu_new()
	if offsets == nil {
		report_error("basefind: cannot allocate array of addresses.\n")
		return nil
	}
	for text in pointers_of(strings, ^binary.Bin_String) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Verbose,
			nil,
			"basefind: 0x%016llx '%s'\n",
			text.paddr,
			text.string,
		)
		util.ht_uu_insert(offsets, text.paddr, 0)
	}
	util.rz_log(#procedure, #file, #line, .Info, nil, "basefind: located %u strings\n", u32(strings.v.len))
	return offsets
}

@(private = "file")
read_pointer :: proc "contextless" (word: []u8, is_big_endian: bool) -> (value: u64) {
	for _, i in word {
		value = value << 8 | u64(word[i if is_big_endian else len(word) - 1 - i])
	}
	return
}

@(private = "file")
collect_pointers :: proc "contextless" (core: ^Core, pointer_size: u64) -> ^util.HtUU {
	pointers := util.ht_uu_new()
	if pointers == nil {
		report_error("basefind: cannot allocate hashmap for pointer.\n")
		return nil
	}
	size := io.rz_io_size(core.io)
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	for offset := u64(0); offset < size; offset += pointer_size {
		word: [8]u8
		io.rz_io_pread_at(core.io, offset, &word[0], c.size_t(pointer_size))
		util.ht_uu_insert(pointers, read_pointer(word[:pointer_size], is_big_endian), 0)
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Info,
		nil,
		"basefind: located %u pointers\n",
		util.ht_uu_size(pointers),
	)
	return pointers
}

@(private = "file")
is_stopped :: #force_inline proc "contextless" (basefind: ^Basefind) -> bool {
	return intrinsics.atomic_load_explicit(&basefind.is_stopped, .Relaxed)
}

@(private = "file")
stop :: #force_inline proc "contextless" (basefind: ^Basefind) {
	intrinsics.atomic_store_explicit(&basefind.is_stopped, true, .Relaxed)
}

@(private = "file")
Rating :: struct {
	basefind: ^Basefind,
	base:     u64,
	score:    u32,
}

@(private = "file")
rate_pointer :: proc "c" (user: rawptr, address, _: u64) -> c.bool {
	rating := (^Rating)(user)
	if is_stopped(rating.basefind) {
		return false
	}
	offset := address - rating.base
	if address < rating.base || offset >= rating.basefind.io_size {
		return true
	}
	is_string: c.bool
	util.ht_uu_find(rating.basefind.strings, offset, &is_string)
	rating.score += u32(is_string)
	return true
}

@(private = "file")
add_score :: proc "contextless" (basefind: ^Basefind, candidate: u64, score: u32) -> bool {
	entry := new_zeroed(Basefind_Score)
	if entry == nil {
		report_error("basefind: cannot allocate RzBaseFindScore.\n")
		return false
	}
	entry^ = {candidate, score}
	when SEARCH_DEBUG_MESSAGES {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"basefind: possible candidate at 0x%016llx with score of %u\n",
			candidate,
			score,
		)
	}
	util.rz_th_lock_enter(basefind.lock)
	defer util.rz_th_lock_leave(basefind.lock)
	if util.rz_list_append(basefind.scores, entry) == nil {
		util.free(entry)
		report_error("basefind: cannot append new score to the scores list.\n")
		return false
	}
	return true
}

@(private = "file")
rate_candidates :: proc "c" (user: rawptr) -> rawptr {
	interval := (^Interval)(user)
	basefind := interval.basefind
	candidate := interval.begin
	for candidate < interval.end && !is_stopped(basefind) {
		intrinsics.atomic_store_explicit(&interval.current, candidate, .Relaxed)
		rating := Rating {
			basefind = basefind,
			base     = candidate,
		}
		util.ht_uu_foreach(basefind.pointers, rate_pointer, &rating)
		if rating.score >= basefind.options.min_score && !add_score(basefind, candidate, rating.score) {
			break
		}
		// The end can be so close to max(u64) that the next candidate would overflow
		candidate += min(basefind.options.alignment, interval.end - candidate)
	}
	intrinsics.atomic_store_explicit(&interval.current, candidate, .Relaxed)
	return nil
}

// Splits the candidates, so that all of them are aligned like the first one.
@(private = "file")
split_candidates :: proc "contextless" (basefind: ^Basefind, intervals: []Interval) {
	begin, end := basefind.options.start_address, basefind.options.end_address
	alignment := basefind.options.alignment
	count := (end - begin - 1) / alignment + 1
	threads := u64(len(intervals))
	per_thread := count / threads + u64(count % threads != 0)
	first := u64(0)
	for &interval in intervals {
		last := first + min(per_thread, count - first)
		interval = {
			basefind = basefind,
			begin    = begin + first * alignment if first < count else end,
			end      = begin + last * alignment if last < count else end,
		}
		interval.current = interval.begin
		first = last
	}
}

@(private = "file")
percentage_of :: proc "contextless" (done, total: u64) -> u32 {
	if total > max(u64) / 100 {
		return u32(min(done / (total / 100), 100))
	}
	return u32(done * 100 / total) if total > 0 else 100
}

@(private = "file")
Progress_Report :: struct {
	basefind:    ^Basefind,
	intervals:   []Interval,
	is_finished: bool,
}

// Returns false if the callback wants to stop the search.
@(private = "file")
report_interval :: proc "contextless" (report: ^Progress_Report, index: int) -> bool {
	interval := &report.intervals[index]
	current := intrinsics.atomic_load_explicit(&interval.current, .Relaxed)
	range := interval.end - interval.begin
	info := Basefind_Thread_Info {
		n_threads       = u32(len(report.intervals)),
		thread_idx      = u32(index),
		begin_address   = interval.begin,
		current_address = current,
		end_address     = interval.end,
		percentage      = percentage_of(min(current - interval.begin, range), range),
	}
	options := report.basefind.options
	return bool(options.callback(&info, options.user))
}

@(private = "file")
report_progress :: proc "c" (user: rawptr) -> rawptr {
	report := (^Progress_Report)(user)
	for {
		for i in 0 ..< len(report.intervals) {
			if !report_interval(report, i) {
				stop(report.basefind)
				return nil
			}
		}
		util.rz_sys_usleep(PROGRESS_INTERVAL_US)
		if intrinsics.atomic_load_explicit(&report.is_finished, .Relaxed) {
			return nil
		}
	}
}

// Waits for the threads of the pool.
@(private = "file")
wait_for_threads :: proc "contextless" (basefind: ^Basefind, pool: ^util.Thread_Pool, intervals: []Interval) {
	if basefind.options.callback == nil {
		util.rz_th_pool_wait(pool)
		return
	}
	report := Progress_Report {
		basefind  = basefind,
		intervals = intervals,
	}
	thread := util.rz_th_new(report_progress, &report)
	if thread == nil {
		stop(basefind)
		util.rz_th_pool_wait(pool)
		return
	}
	util.rz_th_pool_wait(pool)
	intrinsics.atomic_store_explicit(&report.is_finished, true, .Relaxed)
	util.rz_th_wait(thread)
	util.rz_th_free(thread)
	for i in 0 ..< len(intervals) {
		report_interval(&report, i)
	}
}

@(private = "file")
start_threads :: proc "contextless" (pool: ^util.Thread_Pool, intervals: []Interval) -> bool {
	for &interval in intervals {
		thread := util.rz_th_new(rate_candidates, &interval)
		if thread == nil {
			report_error("basefind: cannot allocate RzThread\n")
			return false
		}
		if !util.rz_th_pool_add_thread(pool, thread) {
			report_error("basefind: cannot add thread to pool\n")
			util.rz_th_free(thread)
			return false
		}
	}
	return true
}

@(private = "file")
search_in_threads :: proc "contextless" (basefind: ^Basefind) {
	pool := util.rz_th_pool_new(basefind.options.max_threads)
	if pool == nil {
		report_error("basefind: cannot allocate thread pool.\n")
		return
	}
	defer util.rz_th_pool_free(pool)
	count := util.rz_th_pool_size(pool)
	util.rz_log(#procedure, #file, #line, .Verbose, nil, "basefind: using %u threads\n", u32(count))

	intervals := ([^]Interval)(util.calloc(count, size_of(Interval)))[:count]
	if raw_data(intervals) == nil {
		report_error("basefind: cannot allocate BaseFindThreadData.\n")
		return
	}
	defer util.free(raw_data(intervals))
	split_candidates(basefind, intervals)
	if start_threads(pool, intervals) {
		wait_for_threads(basefind, pool, intervals)
	} else {
		stop(basefind)
		util.rz_th_pool_wait(pool)
	}
}

@(private = "file")
validate_options :: proc "contextless" (core: ^Core, options: ^Basefind_Options) -> bool {
	switch {
	case options.pointer_size != 32 && options.pointer_size != 64:
		report_error("basefind: supported pointer sizes are 32 and 64 bits.\n")
	case core.file == nil:
		report_error("basefind: the file was not opened via RzCore.\n")
	case options.start_address >= options.end_address:
		report_error("basefind: start address is greater or equal to end address.\n")
	case options.alignment < 1:
		report_error("basefind: the alignment is set to zero bytes.\n")
	case options.min_score < 1:
		report_error("basefind: the minimum score is set to zero.\n")
	case options.min_string_len < 1:
		report_error("basefind: the minimum string length is set to zero.\n")
	case:
		return true
	}
	return false
}

// The best score first, then the highest address.
@(private = "file")
compare_scores :: proc "c" (value, other, _: rawptr) -> c.int {
	a, b := (^Basefind_Score)(value)^, (^Basefind_Score)(other)^
	if a.score != b.score {
		return -1 if a.score > b.score else 1
	}
	return c.int(a.candidate < b.candidate) - c.int(a.candidate > b.candidate)
}

// Returns a list of ^Basefind_Score, or nil if there are no strings. The score is the
// number of different pointers to strings.
@(export)
rz_basefind :: proc "c" (core: ^Core, options: ^Basefind_Options) -> ^util.List {
	if !util.precondition(core != nil && options != nil) || !validate_options(core, options) {
		return nil
	}
	if options.alignment < DEFAULT_ALIGNMENT {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"basefind: the alignment is less than 0x%x bytes, which may result in a very slow search.\n",
			c.int(DEFAULT_ALIGNMENT),
		)
	}
	basefind := Basefind {
		options = options,
		strings = find_string_offsets(core, options),
	}
	if basefind.strings == nil {
		return nil
	}
	defer util.ht_uu_free(basefind.strings)
	basefind.pointers = collect_pointers(core, u64(options.pointer_size / 8))
	if basefind.pointers == nil {
		return nil
	}
	defer util.ht_uu_free(basefind.pointers)
	basefind.io_size = io.rz_io_size(core.io)
	basefind.lock = util.rz_th_lock_new(false)
	defer util.rz_th_lock_free(basefind.lock)
	basefind.scores = util.rz_list_newf(util.free)
	if basefind.lock == nil || basefind.scores == nil {
		report_error("basefind: cannot allocate new scores list.\n")
		util.rz_list_free(basefind.scores)
		return nil
	}
	search_in_threads(&basefind)
	util.rz_list_sort(basefind.scores, compare_scores, nil)
	return basefind.scores
}
