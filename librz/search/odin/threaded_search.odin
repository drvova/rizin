// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024-2025 Rot127 <rot127@posteo.com>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// The search for a collection in several threads, each of which reads and
// searches one window of the memory at a time.
package rz_search

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Functions of rz_io, which is still written in C.
@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_nread_at_new_buf :: proc(io: ^util.Io, address: u64, length: c.size_t) -> ^util.Buffer ---
}

@(private = "file")
CANCEL_CHECK_MICROSECONDS :: 100 * 1000

// Shared by all threads of a search.
@(private = "file")
Search_Context :: struct {
	// The memory to search, either one is nil.
	io:                 ^util.Io,
	buffer:             ^util.Buffer,
	// Held while reading.
	lock:               ^util.Thread_Lock,
	collection:         ^Collection,
	options:            ^Options,
	// ^Hit
	hits:               ^util.Thread_Queue,
	// ^Interval
	finished_intervals: ^util.Thread_Queue,
	// Unset to cancel the search.
	is_running:         ^util.Atomic_Bool,
}

rz_search_interval_new :: proc "c" (range: Address_Range, hit_count: c.size_t) -> ^Interval {
	interval := (^Interval)(util.malloc(size_of(Interval)))
	if interval != nil {
		interval^ = {range, hit_count}
	}
	return interval
}

rz_search_interval_free :: proc "c" (interval: ^Interval) {
	util.free(interval)
}

// Order by address and size. nil comes first.
rz_search_hit_cmp :: proc "c" (a, b: ^Hit, user: rawptr) -> c.int {
	switch {
	case a == nil || b == nil:
		return c.int(a != nil) - c.int(b != nil)
	case a.address != b.address:
		return -1 if a.address < b.address else 1
	case a.size != b.size:
		return -1 if a.size < b.size else 1
	}
	return 0
}

@(private = "file")
free_hit :: proc "c" (hit: rawptr) {
	rz_search_hit_free((^Hit)(hit))
}

@(private = "file")
compare_hits :: proc "c" (a, b, user: rawptr) -> c.int {
	return rz_search_hit_cmp((^Hit)(a), (^Hit)(b), user)
}

// Print the finished intervals. If wait is set, this returns only after the queue
// was closed.
@(private = "file")
print_intervals :: proc "contextless" (intervals: ^util.Thread_Queue, wait: bool) {
	// Popping from an empty queue waits until it is closed.
	for wait || !util.rz_th_queue_is_empty(intervals) {
		element: rawptr
		if !util.rz_th_queue_pop(intervals, false, &element) || element == nil {
			return
		}
		interval := (^Interval)(element)
		range := interval.range
		libc.fprintf(
			libc.stderr,
			"[0x%llx, 0x%llx): %zu\n",
			range.address,
			range.address + range.size,
			interval.hit_count,
		)
		rz_search_interval_free(interval)
	}
}

// Shows the progress and cancels the search because of the interrupt or the
// number of hits.
@(private = "file")
watch_search :: proc "c" (user: rawptr) -> rawptr {
	ctx := (^Search_Context)(user)
	options := ctx.options
	for {
		util.rz_sys_usleep(CANCEL_CHECK_MICROSECONDS)
		if !util.rz_atomic_bool_get(ctx.is_running) {
			break
		}
		if options.max_hits != 0 && util.rz_th_queue_size(ctx.hits) >= options.max_hits {
			util.rz_atomic_bool_set(ctx.is_running, false)
			break
		}
		print_intervals(ctx.finished_intervals, false)
		if options.progress == .Hit_Count {
			libc.fprintf(libc.stderr, "Searching... hits: %zu\r", util.rz_th_queue_size(ctx.hits))
		}
		if util.rz_interrupt_is_breaked(options.interrupt) {
			util.rz_atomic_bool_set(ctx.is_running, false)
			break
		}
	}
	print_intervals(ctx.finished_intervals, true)
	return nil
}

// Returns nil if the memory cannot be read. An RzBuffer may have less bytes than
// the window.
@(private = "file")
read_window :: proc "contextless" (ctx: ^Search_Context, window: Address_Range) -> ^util.Buffer {
	if ctx.io != nil {
		util.rz_th_lock_enter(ctx.lock)
		defer util.rz_th_lock_leave(ctx.lock)
		buffer := rz_io_nread_at_new_buf(ctx.io, window.address, c.size_t(window.size))
		if buffer != nil && util.rz_buf_size(buffer) != window.size {
			util.rz_buf_free(buffer)
			return nil
		}
		return buffer
	}
	data := ([^]u8)(util.malloc(c.size_t(window.size)))
	if data == nil {
		return nil
	}
	defer util.free(data)
	util.rz_th_lock_enter(ctx.lock)
	length := util.rz_buf_read_at(ctx.buffer, window.address, data, window.size)
	util.rz_th_lock_leave(ctx.lock)
	return util.rz_buf_new_with_bytes(data, u64(length)) if length >= 0 else nil
}

@(private = "file")
search_window :: proc "contextless" (ctx: ^Search_Context, window: Address_Range) -> bool {
	buffer := read_window(ctx, window)
	if buffer == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: failed to read at 0x%08llx (0x%08llx bytes)\n",
			window.address,
			window.size,
		)
		return false
	}
	defer util.rz_buf_free(buffer)

	collection := ctx.collection
	hit_count: c.size_t
	find := (Find_Bytes)(collection.find)
	if !find(ctx.options.find_options, collection.user, window.address, buffer, ctx.hits, &hit_count) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: failed search at 0x%08llx\n",
			window.address,
		)
		return false
	}
	if ctx.options.progress == .Intervals {
		interval := rz_search_interval_new(window, hit_count)
		if interval == nil || !util.rz_th_queue_push(ctx.finished_intervals, interval, true) {
			log_error("search: failed to push search interval to queue\n")
			rz_search_interval_free(interval)
			return false
		}
	}
	return true
}

// Returns false to stop the search in all threads.
@(private = "file")
search_element :: proc "c" (element, user: rawptr) -> c.bool {
	ctx := (^Search_Context)(user)
	if element != nil && !search_window(ctx, (^Address_Range)(element)^) {
		util.rz_atomic_bool_set(ctx.is_running, false)
	}
	return util.rz_atomic_bool_get(ctx.is_running)
}

// Append the chunks of a range as ^Address_Range. They overlap, so that every
// element is in one of them as a whole.
@(private = "file")
append_windows :: proc "contextless" (windows: ^util.List, range: Address_Range, options: ^Options) -> bool {
	// Offsets, because the range can end with the address space.
	for offset: u64 = 0; offset < range.size; {
		left := range.size - offset
		window := (^Address_Range)(util.malloc(size_of(Address_Range)))
		if window == nil {
			return false
		}
		window^ = {range.address + offset, min(options.chunk_size + options.element_size - 1, left)}
		util.rz_list_append(windows, window)
		offset += min(options.chunk_size, left)
	}
	return true
}

@(private = "file")
can_search :: proc "contextless" (options: ^Options, collection: ^Collection) -> bool {
	if collection.space != .Bytes {
		log_error("search: The search collection is not initialized for byte space.\n")
		return false
	}
	if options.chunk_size < MIN_CHUNK_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"search: cannot search when buffer size is less than %#llx bytes.\n",
			u64(MIN_CHUNK_SIZE),
		)
		return false
	}
	if rz_search_collection_is_empty(collection) {
		log_error("search: cannot perform the search when the search collection is empty.\n")
		return false
	}
	return true
}

// Returns the new hits of all windows, or nil on failure. ctx has the memory, the
// collection and the options.
@(private = "file")
run_search :: proc "contextless" (ctx: ^Search_Context, windows: ^util.List) -> ^util.List {
	ctx.hits = util.rz_th_queue_new(util.UNLIMITED_QUEUE, free_hit)
	if ctx.hits == nil {
		log_error("search: cannot allocate RzSearchHit queue.\n")
		return nil
	}
	defer util.rz_th_queue_free(ctx.hits)
	ctx.finished_intervals = util.rz_th_queue_new(util.UNLIMITED_QUEUE, util.free)
	if ctx.finished_intervals == nil {
		log_error("search: cannot allocate RzSearchInterval queue.\n")
		return nil
	}
	defer util.rz_th_queue_free(ctx.finished_intervals)
	ctx.lock = util.rz_th_lock_new(false)
	defer util.rz_th_lock_free(ctx.lock)
	ctx.is_running = util.rz_atomic_bool_new(true)
	defer util.rz_atomic_bool_free(ctx.is_running)

	watcher: ^util.Thread
	if ctx.lock != nil && ctx.is_running != nil {
		watcher = util.rz_th_new(watch_search, ctx)
	}
	if watcher == nil {
		log_error("search: cannot allocate cancel thread.\n")
		return nil
	}
	hits: ^util.List
	if util.rz_th_iterate_list(windows, search_element, ctx.options.max_threads, ctx) {
		hits = util.rz_th_queue_pop_all(ctx.hits)
	} else {
		log_error("search: cannot iterate over list.\n")
	}
	util.rz_atomic_bool_set(ctx.is_running, false)
	util.rz_th_queue_close_when_empty(ctx.finished_intervals)
	util.rz_th_wait(watcher)
	util.rz_th_free(watcher)
	return hits
}

// Sort the hits of overlapping windows, and remove duplicates and those above the
// limit.
@(private = "file")
finish_hits :: proc "contextless" (hits: ^util.List, max_hits: c.size_t) -> ^util.List {
	if hits == nil {
		return nil
	}
	util.rz_list_sort(hits, compare_hits, nil)
	util.rz_list_sorted_uniq(hits, compare_hits, nil)
	for max_hits != 0 && c.size_t(hits.length) > max_hits {
		rz_search_hit_free((^Hit)(util.rz_list_pop(hits)))
	}
	return hits
}

// Returns an empty list for the windows, or nil if the options are not complete.
@(private = "file")
new_windows :: proc "contextless" (options: ^Options) -> ^util.List {
	return util.rz_list_newf(util.free) if util.precondition(options.element_size != 0) else nil
}

// Returns the sorted hits as a list of ^Hit, which the caller owns, or nil on
// failure. search_in is a list of ^Io_Map with the ranges to search.
@(export)
rz_search_on_io :: proc "c" (
	options: ^Options,
	collection: ^Collection,
	io: ^util.Io,
	search_in: ^util.List,
) -> ^util.List {
	if !util.precondition(options != nil && collection != nil && io != nil && search_in != nil) ||
	   !can_search(options, collection) {
		return nil
	}
	if search_in.length == 0 {
		log_error("search: cannot search in an empty RzIOMap list.\n")
		return nil
	}
	windows := new_windows(options)
	defer util.rz_list_free(windows)
	is_complete := windows != nil
	for node := search_in.head; node != nil && is_complete; node = node.next {
		is_complete = append_windows(windows, (^Io_Map)(node.val).range, options)
	}
	if !is_complete {
		log_error("search: Could not prepare search window queue.\n")
		return nil
	}
	ctx := Search_Context {
		io         = io,
		collection = collection,
		options    = options,
	}
	// The threads which use the context end before run_search() returns.
	hits := run_search((^Search_Context)(rawptr(&ctx)), windows)
	return finish_hits(hits, options.max_hits)
}

// Same as rz_search_on_io() for a buffer. ranges is a list of ^Address_Range, or
// nil to search all of it.
@(export)
rz_search_on_buffer :: proc "c" (
	options: ^Options,
	collection: ^Collection,
	buffer: ^util.Buffer,
	ranges: ^util.List,
) -> ^util.List {
	if !util.precondition(options != nil && collection != nil && buffer != nil) || !can_search(options, collection) {
		return nil
	}
	windows := new_windows(options)
	defer util.rz_list_free(windows)
	is_complete := windows != nil
	if ranges != nil {
		for node := ranges.head; node != nil && is_complete; node = node.next {
			is_complete = append_windows(windows, (^Address_Range)(node.val)^, options)
		}
	} else if is_complete {
		is_complete = append_windows(windows, {0, util.rz_buf_size(buffer)}, options)
	}
	if !is_complete {
		log_error("search: Could not prepare search window queue.\n")
		return nil
	}
	ctx := Search_Context {
		buffer     = buffer,
		collection = collection,
		options    = options,
	}
	// The threads which use the context end before run_search() returns.
	hits := run_search((^Search_Context)(rawptr(&ctx)), windows)
	return finish_hits(hits, options.max_hits)
}
