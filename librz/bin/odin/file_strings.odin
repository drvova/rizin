// SPDX-FileCopyrightText: 2022-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_object_p2v :: proc(object: ^Bin_Object, paddr: u64) -> u64 ---
	rz_bin_object_v2p :: proc(object: ^Bin_Object, vaddr: u64) -> u64 ---
	rz_bin_object_get_info :: proc(object: ^Bin_Object) -> ^Bin_Info ---
	rz_bin_string_free :: proc(string: rawptr) ---
}

// A part of the file to search. Mirrors RzInterval, so that a list of them is
// also accepted by rz_search_on_buffer().
@(private = "file")
Interval :: struct {
	paddr: u64,
	size:  u64,
}

// The names of the sections with the table of constant Objective-C strings and
// with the constants of Rust contain these.
@(private = "file")
CFSTRING_SECTION :: "__cfstring"
@(private = "file")
RUST_CONST_SECTION :: "_const"

@(export)
rz_bin_string_search_opt_init :: proc "c" (options: ^Bin_String_Search_Options) {
	if !util.precondition(options != nil) {
		return
	}
	options^ = {
		max_threads      = util.ALL_AVAILABLE_CORES,
		min_length       = BIN_STRING_SEARCH_MIN_STRING,
		max_length       = BIN_STRING_SEARCH_BUFFER_SIZE,
		max_region_size  = BIN_STRING_SEARCH_MAX_REGION_SIZE,
		raw_alignment    = BIN_STRING_SEARCH_RAW_FILE_ALIGNMENT,
		string_encoding  = .Guess,
		check_ascii_freq = BIN_STRING_SEARCH_CHECK_ASCII_FREQ,
		mode             = .Auto,
	}
}

// Returns the size of the part of an interval which is in the file.
@(private = "file")
size_in_file :: proc "contextless" (file: ^Bin_File, paddr, size: u64) -> u64 {
	file_size := u64(file.size)
	return min(size, file_size - paddr) if paddr < file_size else 0
}

@(private = "file")
is_data_section :: proc "contextless" (section: ^Bin_Section) -> bool {
	if section.has_strings || section.is_data {
		return true
	}
	return section.name != nil && util.strstr(section.name, RUST_CONST_SECTION) != nil
}

// Whether the section is too large to be searched, which is reported.
@(private = "file")
exceeds_region_size :: proc "contextless" (section: ^Bin_Section, max_region_size: u64) -> bool {
	if max_region_size == 0 || section.size <= max_region_size {
		return false
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"bin_file_strings: search interval size (0x%llx) exceeds max region size (0x%llx), skipping it.\n",
		section.size,
		max_region_size,
	)
	return true
}

@(private = "file")
add_interval :: proc "contextless" (intervals: ^util.List, paddr, size: u64) -> bool {
	interval := (^Interval)(util.calloc(1, size_of(Interval)))
	if interval == nil {
		log_error("bin_file_strings: cannot allocate SearchInterval.\n", #procedure)
		return false
	}
	interval^ = {paddr, size}
	if util.rz_list_push(intervals, interval) == nil {
		log_error("bin_file_strings: failed to push SearchInterval.\n", #procedure)
		util.free(interval)
		return false
	}
	return true
}

// Splits the whole file into aligned intervals, one for each thread.
@(private = "file")
add_raw_intervals :: proc "contextless" (
	intervals: ^util.List,
	file: ^Bin_File,
	options: ^Bin_String_Search_Options,
	thread_count: c.size_t,
) -> bool {
	alignment := u64(max(options.raw_alignment, 1))
	file_size := u64(file.size)
	interval_size := file_size / u64(thread_count)
	if interval_size & (alignment - 1) != 0 {
		interval_size += alignment
		interval_size &= ~(alignment - 1)
	}
	if interval_size == 0 {
		interval_size = alignment
	}
	if options.max_region_size != 0 && interval_size > u64(options.max_region_size) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"bin_file_strings: search interval size (0x%llx) exceeds max region size (0x%zx).\n",
			interval_size,
			options.max_region_size,
		)
		return false
	}
	size: u64
	for paddr := u64(0); paddr < file_size; paddr += size {
		size = size_in_file(file, paddr, interval_size)
		if !add_interval(intervals, paddr, size) {
			return false
		}
	}
	return true
}

@(private = "file")
add_section_intervals :: proc "contextless" (
	intervals: ^util.List,
	file: ^Bin_File,
	options: ^Bin_String_Search_Options,
) -> bool {
	for section in elements(file.o.sections, Bin_Section) {
		if section.paddr >= u64(file.size) ||
		   exceeds_region_size(section, u64(options.max_region_size)) ||
		   !is_data_section(section) {
			continue
		}
		if !add_interval(intervals, section.paddr, size_in_file(file, section.paddr, section.size)) {
			return false
		}
	}
	return true
}

// Returns the list of ^Interval to search, which owns them.
@(private = "file")
new_intervals :: proc "contextless" (
	file: ^Bin_File,
	options: ^Bin_String_Search_Options,
	thread_count: c.size_t,
) -> ^util.List {
	intervals := util.rz_list_newf(util.free)
	if intervals == nil {
		return nil
	}
	has_sections := file.o != nil && vector_length(file.o.sections) != 0
	ok := true
	switch {
	case options.mode == .Raw_Binary || (options.mode == .Auto && !has_sections):
		ok = add_raw_intervals(intervals, file, options, thread_count)
	case has_sections:
		ok = add_section_intervals(intervals, file, options)
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"The binary loader searches strings only in the read only sections, but the binary has no sections.\n Please search strings manually with /z.\n",
		)
	}
	if !ok {
		util.rz_list_free(intervals)
		return nil
	}
	return intervals
}

// Sets the addresses of a string at an offset into the buffer of the file.
// Without an object the vaddr is unknown_vaddr.
@(private = "file")
set_address :: proc "contextless" (file: ^Bin_File, string: ^Bin_String, offset, unknown_vaddr: u64) {
	string.paddr = offset
	string.vaddr = unknown_vaddr
	if file.o != nil {
		string.paddr += file.o.boffset
		string.vaddr = rz_bin_object_p2v(file.o, string.paddr)
	}
}

// Encodings with a fixed set of characters: search a pattern for any text.

@(private = "file")
new_wildcard_options :: proc "contextless" (
	options: ^Bin_String_Search_Options,
	thread_count, alignment: c.size_t,
) -> ^search.Options {
	search_options := search.rz_search_opt_new()
	if search_options == nil {
		log_error("bin_file_strings: search_opts NULL check failed!\n", #procedure)
		return nil
	}
	search.rz_search_opt_set_max_threads(search_options, util.Thread_Count(thread_count))
	search.rz_search_opt_set_show_progress(search_options, .Disabled)
	if options.max_region_size != 0 {
		search.rz_search_opt_set_chunk_size(search_options, u64(options.max_region_size))
	}
	find_options := search.rz_search_find_opt_new()
	if find_options == nil {
		search.rz_search_opt_free(search_options)
		log_error("bin_file_strings: find_opts NULL check failed!\n", #procedure)
		return nil
	}
	search.rz_search_find_opt_set_alignment(find_options, alignment)
	search.rz_search_find_opt_set_overlap_match(find_options, false)
	search.rz_search_opt_set_find_options(search_options, find_options)
	return search_options
}

@(private = "file")
new_wildcard_collection :: proc "contextless" (
	options: ^Bin_String_Search_Options,
	thread_count, alignment: c.size_t,
) -> ^search.Collection {
	collection := search.rz_search_collection_strings(nil, thread_count)
	if collection == nil {
		log_error("bin_file_strings: Collection NULL check failed!\n", #procedure)
		return nil
	}
	pattern := util.rz_regex_create_wildcard_pattern(options.min_length, 0)
	if pattern == nil {
		log_error("bin_file_strings: Failed to create wildcard pattern!\n", #procedure)
		search.rz_search_collection_free(collection)
		return nil
	}
	defer util.free(rawptr(pattern))
	if !search.rz_search_collection_string_add(
		collection,
		pattern,
		util.REGEX_EXTENDED,
		alignment,
		options.string_encoding,
	) {
		log_error("bin_file_strings: Failed to add wildcard pattern!\n", #procedure)
		search.rz_search_collection_free(collection)
		return nil
	}
	return collection
}

// Returns a new UTF-8 string, or nil if the text needs no conversion or can't
// be converted.
@(private = "file")
convert_to_utf8 :: proc "contextless" (text: [^]u8, size: c.size_t, encoding: util.String_Encoding) -> [^]u8 {
	#partial switch encoding {
	case .Ascii, .Utf8:
		return nil
	case .Utf16_LE, .Utf16_BE:
		return util.rz_str_utf16_to_utf8(text, size, encoding == .Utf16_BE)
	case .Utf32_LE, .Utf32_BE:
		return util.rz_str_utf32_to_utf8(text, size, encoding == .Utf32_BE)
	}
	util.warn_if_reached()
	return nil
}

// Appends the string of a hit. A hit which can't be read is skipped. Returns
// false if there is no memory.
@(private = "file")
append_hit :: proc "contextless" (
	strings: ^util.Pointer_Vector,
	file: ^Bin_File,
	hit: ^search.Hit,
	encoding: util.String_Encoding,
) -> bool {
	string := (^Bin_String)(util.calloc(1, size_of(Bin_String)))
	text := ([^]u8)(util.calloc(hit.size + 1, 1))
	if string == nil || text == nil {
		util.free(string)
		util.free(text)
		return false
	}
	if util.rz_buf_read_at(file.buf, hit.address, text, u64(hit.size)) == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"bin_file_strings: Failed read RzBinString data at paddr: 0x%llx\n",
			hit.address,
		)
		util.free(string)
		util.free(text)
		return true
	}
	if converted := convert_to_utf8(text, hit.size, encoding); converted != nil {
		util.free(text)
		text = converted
	}
	length: u64
	search.rz_search_hit_detail_get_unsigned(hit.detail, &length)
	string.string = cstring(text)
	string.size = u32(hit.size)
	string.length = u32(length)
	string.type = encoding
	set_address(file, string, hit.address, 0)
	util.rz_vector_push(&strings.v, &string)
	return true
}

@(private = "file")
search_wildcard :: proc "contextless" (
	file: ^Bin_File,
	intervals: ^util.List,
	options: ^Bin_String_Search_Options,
) -> ^util.Pointer_Vector {
	thread_count := c.size_t(options.max_threads)
	if thread_count == 0 {
		thread_count = c.size_t(util.rz_th_max_threads(util.ALL_AVAILABLE_CORES))
	}
	alignment := util.rz_string_enc_code_point_width(options.string_encoding)
	if alignment == 0 {
		util.warn_if_reached()
		alignment = 1
	}
	search_options := new_wildcard_options(options, thread_count, alignment)
	if search_options == nil {
		return nil
	}
	defer search.rz_search_opt_free(search_options)
	collection := new_wildcard_collection(options, thread_count, alignment)
	if collection == nil {
		return nil
	}
	defer search.rz_search_collection_free(collection)

	hits := search.rz_search_on_buffer(search_options, collection, file.buf, intervals)
	if hits == nil {
		log_error("bin_file_strings: rz_search_on_buffer() failed!\n", #procedure)
		return nil
	}
	defer util.rz_list_free(hits)
	strings := util.rz_pvector_new(rz_bin_string_free)
	if strings == nil {
		return nil
	}
	node := hits.head
	for hit in next_value(&node) {
		if !append_hit(strings, file, (^search.Hit)(hit), options.string_encoding) {
			util.rz_pvector_free(strings)
			log_error("bin_file_strings: Critical convert error.\n", #procedure)
			return nil
		}
	}
	return strings
}

// Other encodings: several threads decode the intervals.

// What the threads have in common. Only reads of the buffer need the lock.
@(private = "file")
Scan :: struct {
	lock:       ^util.Thread_Lock,
	file:       ^Bin_File,
	encoding:   util.String_Encoding,
	max_length: c.size_t,
	options:    util.Scan_Options,
	// Elements are ^Interval.
	intervals:  ^util.Thread_Queue,
}

@(private = "file")
Scan_Thread :: struct {
	scan:       ^Scan,
	// Elements are ^Bin_String.
	results:    ^util.Pointer_Vector,
	is_running: ^util.Atomic_Bool,
}

@(private = "file")
free_detected_string :: proc "c" (detected: rawptr) {
	util.rz_detected_string_free((^util.Detected_String)(detected))
}

// Returns a new list of ^util.Detected_String, or nil if there are none.
@(private = "file")
scan_interval :: proc "contextless" (scan: ^Scan, interval: Interval) -> ^util.List {
	found := util.rz_list_newf(free_detected_string)
	if found == nil {
		return nil
	}
	data := ([^]u8)(util.calloc(c.size_t(interval.size), 1))
	if data == nil {
		log_error("bin_file_strings: cannot allocate string seac buffer.\n", #procedure)
		util.rz_list_free(found)
		return nil
	}
	defer util.free(data)
	util.rz_th_lock_enter(scan.lock)
	util.rz_buf_read_at(scan.file.buf, interval.paddr, data, interval.size)
	util.rz_th_lock_leave(scan.lock)

	options := scan.options
	options.max_str_length = min(scan.max_length, c.size_t(interval.size))
	end := interval.paddr + interval.size
	if util.rz_scan_strings_raw(data, found, &options, interval.paddr, end, scan.encoding) <= 0 {
		util.rz_list_free(found)
		return nil
	}
	return found
}

// Takes ownership of the detected string.
@(private = "file")
append_detected :: proc "contextless" (
	results: ^util.Pointer_Vector,
	file: ^Bin_File,
	detected: ^util.Detected_String,
) -> bool {
	string := (^Bin_String)(util.calloc(1, size_of(Bin_String)))
	if string == nil {
		util.rz_detected_string_free(detected)
		log_error("bin_file_strings: cannot allocate RzBinString.\n", #procedure)
		return false
	}
	string^ = {
		string = cstring(detected.text),
		size   = detected.size,
		length = detected.length,
		type   = detected.encoding,
	}
	set_address(file, string, detected.address, detected.address)
	util.free(detected.byte_mem_map)
	util.free(detected)
	if util.rz_vector_push(&results.v, &string) == nil {
		rz_bin_string_free(string)
		return false
	}
	return true
}

@(private = "file")
run_scan_thread :: proc "c" (user: rawptr) -> rawptr {
	thread := (^Scan_Thread)(user)
	scan := thread.scan
	intervals: for {
		element: rawptr
		if !util.rz_th_queue_pop(scan.intervals, false, &element) || element == nil {
			break
		}
		interval := (^Interval)(element)^
		util.free(element)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"[%p] searching between [0x%08llx : 0x%08llx]\n",
			thread,
			interval.paddr,
			interval.paddr + interval.size,
		)
		found := scan_interval(scan, interval)
		defer util.rz_list_free(found)
		for found != nil && util.rz_atomic_bool_get(thread.is_running) {
			detected := (^util.Detected_String)(util.rz_list_pop_head(found))
			if detected == nil {
				break
			}
			if !append_detected(thread.results, scan.file, detected) {
				// The caller waits until the queue is empty or closed.
				util.rz_th_queue_close(scan.intervals)
				break intervals
			}
		}
		if !util.rz_atomic_bool_get(thread.is_running) {
			break
		}
	}
	util.rz_log(#procedure, #file, #line, .Debug, nil, "[%p] died\n", thread)
	return nil
}

@(private = "file")
free_scan_thread :: proc "contextless" (thread: ^Scan_Thread) {
	if thread == nil {
		return
	}
	util.rz_pvector_free(thread.results)
	util.rz_atomic_bool_free(thread.is_running)
	util.free(thread)
}

@(private = "file")
stop_thread :: proc "contextless" (thread: ^util.Thread) {
	util.rz_atomic_bool_set((^Scan_Thread)(util.rz_th_get_user(thread)).is_running, false)
	util.rz_th_wait(thread)
}

@(private = "file")
start_scan_thread :: proc "contextless" (pool: ^util.Thread_Pool, scan: ^Scan) -> bool {
	data := (^Scan_Thread)(util.calloc(1, size_of(Scan_Thread)))
	if data == nil {
		log_error("bin_file_strings: cannot allocate SearchThreadData.\n", #procedure)
		return false
	}
	data^ = {
		scan       = scan,
		results    = util.rz_pvector_new(rz_bin_string_free),
		is_running = util.rz_atomic_bool_new(true),
	}
	if data.results == nil || data.is_running == nil {
		free_scan_thread(data)
		return false
	}
	thread := util.rz_th_new(run_scan_thread, data)
	if thread == nil {
		log_error("bin_file_strings: cannot allocate RzThread\n", #procedure)
		free_scan_thread(data)
		return false
	}
	if !util.rz_th_pool_add_thread(pool, thread) {
		log_error("bin_file_strings: cannot add thread to pool\n", #procedure)
		stop_thread(thread)
		free_scan_thread(data)
		util.rz_th_free(thread)
		return false
	}
	return true
}

// Frees the pool with its threads, which must have ended, and their data.
@(private = "file")
free_pool :: proc "contextless" (pool: ^util.Thread_Pool) {
	for i in 0 ..< util.rz_th_pool_size(pool) {
		if thread := util.rz_th_pool_get_thread(pool, i); thread != nil {
			free_scan_thread((^Scan_Thread)(util.rz_th_get_user(thread)))
		}
	}
	util.rz_th_pool_free(pool)
}

// Overlapping sections have several strings at one address. Their order must
// not depend on the threads, so all members which can differ are compared.
@(private = "file")
compare_strings :: proc "c" (a, b, _: rawptr) -> c.int {
	order :: #force_inline proc "contextless" (a, b: $T) -> c.int {
		return c.int(a > b) - c.int(a < b)
	}
	a, b := (^Bin_String)(a), (^Bin_String)(b)
	switch {
	case a.paddr != b.paddr:
		return order(a.paddr, b.paddr)
	case a.vaddr != b.vaddr:
		return order(a.vaddr, b.vaddr)
	case a.size != b.size:
		return order(a.size, b.size)
	}
	return order(a.type, b.type)
}

// Returns the strings of the intervals in the order of compare_strings(). Takes
// the ^Interval out of the list.
@(private = "file")
scan_strings :: proc "contextless" (
	file: ^Bin_File,
	intervals: ^util.List,
	options: ^Bin_String_Search_Options,
	pool: ^util.Thread_Pool,
) -> ^util.Pointer_Vector {
	scan := Scan {
		lock       = util.rz_th_lock_new(false),
		file       = file,
		encoding   = options.string_encoding,
		max_length = options.max_length,
		options    = {
			min_str_length   = options.min_length if options.min_length != 0 else BIN_STRING_SEARCH_MIN_STRING,
			check_ascii_freq = options.check_ascii_freq,
			user_unprintable = options.user_unprintable,
		},
	}
	if scan.lock == nil {
		log_error("bin_file_strings: cannot allocate thread lock.\n", #procedure)
		return nil
	}
	defer util.rz_th_lock_free(scan.lock)
	scan.intervals = util.rz_th_queue_new(util.UNLIMITED_QUEUE, util.free)
	if scan.intervals == nil {
		log_error("bin_file_strings: cannot allocate intervals queue.\n", #procedure)
		return nil
	}
	defer util.rz_th_queue_free(scan.intervals)
	for intervals.length > 0 {
		interval := util.rz_list_pop_head(intervals)
		if !util.rz_th_queue_push(scan.intervals, interval, true) {
			util.free(interval)
			log_error("bin_file_strings: cannot append SearchInterval to list.\n", #procedure)
			return nil
		}
	}
	if util.rz_th_queue_is_empty(scan.intervals) {
		return nil
	}
	if file.o != nil {
		// The byte order is only known if the architecture is.
		info := rz_bin_object_get_info(file.o)
		scan.options.prefer_big_endian = info != nil && info.arch != nil && info.big_endian
	}

	thread_count := util.rz_th_pool_size(pool)
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Verbose,
		nil,
		"bin_file_strings: using %u threads\n",
		c.uint(thread_count),
	)
	for _ in 0 ..< thread_count {
		if start_scan_thread(pool, &scan) {
			continue
		}
		// Wakes up the threads which wait for intervals.
		util.rz_th_queue_close(scan.intervals)
		for i in 0 ..< thread_count {
			if thread := util.rz_th_pool_get_thread(pool, i); thread != nil {
				stop_thread(thread)
			}
		}
		return nil
	}
	util.rz_th_queue_close_when_empty(scan.intervals)
	util.rz_th_pool_wait(pool)

	results := util.rz_pvector_new(rz_bin_string_free)
	if results == nil {
		log_error("bin_file_strings: cannot allocate results list.\n", #procedure)
		return nil
	}
	for i in 0 ..< thread_count {
		if thread := util.rz_th_pool_get_thread(pool, i); thread != nil {
			util.rz_pvector_join(results, (^Scan_Thread)(util.rz_th_get_user(thread)).results)
		}
	}
	util.rz_pvector_sort(results, compare_strings, nil)
	return results
}

// Returns the strings by their vaddr. The longest one is used if there are
// several, because they are sorted.
@(private = "file")
index_by_vaddr :: proc "contextless" (strings: ^util.Pointer_Vector) -> ^util.HtUP {
	index := util.ht_up_new(nil, nil)
	if index == nil {
		log_error("bin_file_strings: cannot allocate string map.\n", #procedure)
		return nil
	}
	for string in elements(strings, Bin_String) {
		util.ht_up_update(index, string.vaddr, string)
	}
	return index
}

// Appends a string for each entry of a CFString table which points to one.
@(private = "file")
append_cfstrings :: proc "contextless" (
	strings: ^util.Pointer_Vector,
	by_vaddr: ^util.HtUP,
	file: ^Bin_File,
	section: ^Bin_Section,
) {
	object := file.o
	is_64_bit := object.info != nil && object.info.bits == 64
	entry_size, pointer_offset, pointer_size: u64 = 16, 8, 4
	if is_64_bit {
		entry_size, pointer_offset, pointer_size = 32, 16, 8
	}
	size := size_in_file(file, section.paddr, section.size)
	data := ([^]u8)(util.calloc(c.size_t(size), 1))
	if data == nil {
		log_error("bin_file_strings: cannot allocate RzBinString.\n", #procedure)
		return
	}
	defer util.free(data)
	util.rz_buf_read_at(file.buf, section.paddr + pointer_offset, data, size)
	for offset := u64(0); offset + pointer_size < size; offset += entry_size {
		pointer := read_little_endian(data[offset:][:pointer_size])
		if pointer == 0 || pointer == max(u64) {
			continue
		}
		target := (^Bin_String)(util.ht_up_find(by_vaddr, pointer, nil))
		if target == nil {
			continue
		}
		string := (^Bin_String)(util.calloc(1, size_of(Bin_String)))
		if string == nil {
			log_error("bin_file_strings: cannot allocate RzBinString\n", #procedure)
			return
		}
		vaddr := section.vaddr + offset
		string^ = {
			string = util.rz_str_newf("cstr.%s", target.string),
			vaddr  = vaddr,
			paddr  = rz_bin_object_v2p(object, vaddr),
			size   = target.size,
			length = target.length,
			type   = target.type,
		}
		util.rz_vector_push(&strings.v, &string)
		util.ht_up_insert(by_vaddr, vaddr, string)
	}
}

@(private = "file")
read_little_endian :: proc "contextless" (bytes: []u8) -> (value: u64) {
	#reverse for byte in bytes {
		value = value << 8 | u64(byte)
	}
	return value
}

@(private = "file")
append_all_cfstrings :: proc "contextless" (strings: ^util.Pointer_Vector, file: ^Bin_File, max_region_size: u64) {
	if file.o == nil {
		return
	}
	by_vaddr: ^util.HtUP
	for section in elements(file.o.sections, Bin_Section) {
		if section.name == nil ||
		   section.paddr >= u64(file.size) ||
		   exceeds_region_size(section, max_region_size) ||
		   util.strstr(section.name, CFSTRING_SECTION) == nil {
			continue
		}
		if by_vaddr == nil {
			by_vaddr = index_by_vaddr(strings)
			if by_vaddr == nil {
				return
			}
		}
		append_cfstrings(strings, by_vaddr, file, section)
	}
	util.ht_up_free(by_vaddr)
}

// Searches the file for strings with several threads. Returns new ^Bin_String
// ordered by address, or nil if nothing can be searched.
@(export)
rz_bin_file_strings :: proc "c" (file: ^Bin_File, options: ^Bin_String_Search_Options) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && options != nil) {
		return nil
	}
	pool := util.rz_th_pool_new(options.max_threads)
	if pool == nil {
		log_error("bin_file_strings: cannot allocate thread pool.\n", #procedure)
		return nil
	}
	defer free_pool(pool)
	intervals := new_intervals(file, options, util.rz_th_pool_size(pool))
	if intervals == nil {
		log_error("bin_file_strings: Failed to generate interval list.\n", #procedure)
		return nil
	}
	defer util.rz_list_free(intervals)

	if !search.rz_search_str_enc_needs_scanning(options.string_encoding) {
		// Searching a pattern is much faster than decoding all characters.
		return search_wildcard(file, intervals, options)
	}
	strings := scan_strings(file, intervals, options, pool)
	if strings == nil || options.mode == .Raw_Binary {
		return strings
	}
	count := strings.v.len
	append_all_cfstrings(strings, file, u64(options.max_region_size))
	if strings.v.len != count {
		util.rz_pvector_sort(strings, compare_strings, nil)
	}
	return strings
}
