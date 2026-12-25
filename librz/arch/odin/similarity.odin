// SPDX-FileCopyrightText: 2022-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2022-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// Similarity of basic blocks and functions, which is the one of their bytes
// according to the levenshtein distance. The bytes of a function are the ones of
// its blocks one after another.
package rz_arch

import "core:c"
import diff "rz:diff/odin"
import util "rz:util/odin"

// How often the callback of Analysis_Match_Opt is called, in microseconds
@(private = "file")
CALLBACK_INTERVAL :: 100_000

// Of the names which the analysis makes up
@(private = "file")
AUTONAMED_PREFIX :: "fcn."

// Returns new memory with the bytes of the item, a block or function. ok is false
// if it is empty or cannot be read.
@(private = "file")
Read_Item :: proc "contextless" (analysis: ^Analysis, item: rawptr) -> (bytes: []u8, ok: bool)

@(private = "file")
Match_Context :: struct {
	// The elements of the first input which are left.
	queue:      ^util.Thread_Queue,
	list_b:     ^util.List,
	// Of ^Analysis_Match_Pair
	matches:    ^util.Thread_Queue,
	// The elements of the first input which have no match.
	unmatched:  ^util.Thread_Queue,
	read:       Read_Item,
	// Held while an analysis is used. Both are the same if the analysis is.
	lock_a:     ^util.Thread_Lock,
	lock_b:     ^util.Thread_Lock,
	analysis_a: ^Analysis,
	analysis_b: ^Analysis,
	// False if the callback cancelled the search.
	is_running: ^util.Atomic_Bool,
	options:    ^Analysis_Match_Opt,
}

// Returns false if something cannot be allocated. match_context_fini() must be
// called in any case.
@(private = "file")
match_context_init :: proc "contextless" (
	ctx: ^Match_Context,
	options: ^Analysis_Match_Opt,
	list_a, list_b: ^util.List,
	read: Read_Item,
) -> bool {
	lock_a := util.rz_th_lock_new(true)
	ctx^ = {
		queue      = util.rz_th_queue_from_list(list_a, nil),
		list_b     = list_b,
		matches    = util.rz_th_queue_new(util.UNLIMITED_QUEUE, util.free),
		unmatched  = util.rz_th_queue_new(util.UNLIMITED_QUEUE, nil),
		read       = read,
		lock_a     = lock_a,
		lock_b     = lock_a if options.analysis_a == options.analysis_b else util.rz_th_lock_new(true),
		analysis_a = options.analysis_a,
		analysis_b = options.analysis_b,
		is_running = util.rz_atomic_bool_new(true),
		options    = options,
	}
	return(
		ctx.queue != nil &&
		ctx.matches != nil &&
		ctx.unmatched != nil &&
		ctx.lock_a != nil &&
		ctx.lock_b != nil &&
		ctx.is_running != nil \
	)
}

@(private = "file")
match_context_fini :: proc "contextless" (ctx: ^Match_Context) {
	util.rz_th_queue_free(ctx.queue)
	util.rz_th_queue_free(ctx.matches)
	util.rz_th_queue_free(ctx.unmatched)
	util.rz_th_lock_free(ctx.lock_a)
	if ctx.lock_b != ctx.lock_a {
		util.rz_th_lock_free(ctx.lock_b)
	}
	util.rz_atomic_bool_free(ctx.is_running)
}

@(private = "file")
read_locked :: proc "contextless" (
	ctx: ^Match_Context,
	analysis: ^Analysis,
	lock: ^util.Thread_Lock,
	item: rawptr,
) -> (
	bytes: []u8,
	ok: bool,
) {
	util.rz_th_lock_enter(lock)
	defer util.rz_th_lock_leave(lock)
	return ctx.read(analysis, item)
}

@(private = "file")
read_at :: #force_inline proc "contextless" (analysis: ^Analysis, addr: u64, output: [^]u8, size: u64) -> bool {
	return bool(analysis.iob.read_at(analysis.iob.io, addr, output, c.size_t(size)))
}

@(private = "file")
read_block :: proc "contextless" (analysis: ^Analysis, item: rawptr) -> (bytes: []u8, ok: bool) {
	block := (^Analysis_Block)(item)
	if block.size < 1 {
		return
	}
	data := ([^]u8)(util.malloc(c.size_t(block.size)))
	if data == nil {
		return
	}
	if !read_at(analysis, block.addr, data, block.size) {
		util.free(data)
		return
	}
	return data[:u32(block.size)], true
}

@(private = "file")
read_function :: proc "contextless" (analysis: ^Analysis, item: rawptr) -> (bytes: []u8, ok: bool) {
	fcn := (^Analysis_Function)(item)
	blocks := util.pointers(fcn.bbs) if fcn.bbs != nil else nil
	size: u64
	for block in blocks {
		size += (^Analysis_Block)(block).size
	}
	if size < 1 {
		return
	}
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return
	}
	position: u64
	for element in blocks {
		block := (^Analysis_Block)(element)
		if block.size > 0 && !read_at(analysis, block.addr, data[position:], block.size) {
			util.free(data)
			return
		}
		position += block.size
	}
	return data[:u32(size)], true
}

@(private = "file")
compare_bytes :: proc "contextless" (a, b: []u8) -> (similarity: f64) {
	if len(a) == len(b) && util.memcmp(raw_data(a), raw_data(b), len(a)) == 0 {
		return 1
	}
	if !diff.rz_diff_levenshtein_distance(raw_data(a), u32(len(a)), raw_data(b), u32(len(b)), nil, &similarity) {
		return 0
	}
	return
}

// Returns -1 if one of the items cannot be read.
@(private = "file")
compare_items :: proc "contextless" (
	analysis_a: ^Analysis,
	item_a: rawptr,
	analysis_b: ^Analysis,
	item_b: rawptr,
	read: Read_Item,
) -> f64 {
	a, ok_a := read(analysis_a, item_a)
	if !ok_a {
		return -1
	}
	defer util.free(raw_data(a))
	b, ok_b := read(analysis_b, item_b)
	if !ok_b {
		return -1
	}
	defer util.free(raw_data(b))
	return compare_bytes(a, b)
}

// These functions return a similarity from 0 to 1, or a negative number on failure.
@(export)
rz_analysis_similarity_basic_block :: proc "c" (analysis: ^Analysis, block_a, block_b: ^Analysis_Block) -> f64 {
	if !util.precondition(analysis != nil && block_a != nil && block_b != nil) {
		return -1
	}
	return compare_items(analysis, block_a, analysis, block_b, read_block)
}

@(export)
rz_analysis_similarity_function :: proc "c" (analysis: ^Analysis, fcn_a, fcn_b: ^Analysis_Function) -> f64 {
	if !util.precondition(analysis != nil && fcn_a != nil && fcn_b != nil) {
		return -1
	}
	return compare_items(analysis, fcn_a, analysis, fcn_b, read_function)
}

@(export)
rz_analysis_similarity_basic_block_2 :: proc "c" (
	analysis_a: ^Analysis,
	block_a: ^Analysis_Block,
	analysis_b: ^Analysis,
	block_b: ^Analysis_Block,
) -> f64 {
	if !util.precondition(analysis_a != nil && analysis_b != nil && block_a != nil && block_b != nil) {
		return -1
	}
	return compare_items(analysis_a, block_a, analysis_b, block_b, read_block)
}

@(export)
rz_analysis_similarity_function_2 :: proc "c" (
	analysis_a: ^Analysis,
	fcn_a: ^Analysis_Function,
	analysis_b: ^Analysis,
	fcn_b: ^Analysis_Function,
) -> f64 {
	if !util.precondition(analysis_a != nil && analysis_b != nil && fcn_a != nil && fcn_b != nil) {
		return -1
	}
	return compare_items(analysis_a, fcn_a, analysis_b, fcn_b, read_function)
}

// Moves item to the results, as a pair with match unless that is nil.
@(private = "file")
push_result :: proc "contextless" (ctx: ^Match_Context, item, match: rawptr, similarity: f64) {
	if match != nil {
		pair := (^Analysis_Match_Pair)(util.malloc(size_of(Analysis_Match_Pair)))
		if pair != nil {
			pair^ = {item, match, similarity}
			util.rz_th_queue_push(ctx.matches, pair, true)
			return
		}
	}
	util.rz_th_queue_push(ctx.unmatched, item, true)
}

// Returns nil if there is nothing left or the search was cancelled.
@(private = "file")
pop_item :: proc "contextless" (ctx: ^Match_Context) -> rawptr {
	item: rawptr
	if !util.rz_atomic_bool_get(ctx.is_running) || !util.rz_th_queue_pop(ctx.queue, false, &item) {
		return nil
	}
	return item
}

@(private = "file")
has_same_name :: proc "contextless" (a, b: ^Analysis_Function) -> bool {
	return(
		!util.str_is_empty(a.name) &&
		!util.str_is_empty(b.name) &&
		!util.rz_str_startswith(a.name, AUTONAMED_PREFIX) &&
		util.strcmp(a.name, b.name) == 0 \
	)
}

@(private = "file")
log_unreadable_block :: proc "contextless" (item: rawptr, input: cstring) {
	util.rz_log(
		"analysis_match_basic_blocks",
		#file,
		#line,
		.Error,
		nil,
		"analysis_match: cannot allocate buffer for block 0x%08llx (%s)\n",
		c.ulonglong((^Analysis_Block)(item).addr),
		input,
	)
}

@(private = "file")
log_unreadable_function :: proc "contextless" (item: rawptr, input, caller: cstring) {
	util.rz_log(
		caller,
		#file,
		#line,
		.Error,
		nil,
		"analysis_match: cannot allocate buffer for function %s (%s)\n",
		(^Analysis_Function)(item).name,
		input,
	)
}

// A block matches the most similar one, even if that is below the threshold.
@(private = "file")
match_blocks_thread :: proc "c" (user: rawptr) -> rawptr {
	ctx := (^Match_Context)(user)
	for {
		item := pop_item(ctx)
		if item == nil {
			return nil
		}
		bytes_a, ok_a := read_locked(ctx, ctx.analysis_a, ctx.lock_a, item)
		if !ok_a {
			log_unreadable_block(item, "A")
			push_result(ctx, item, nil, 0)
			continue
		}
		match: rawptr
		best: f64
		for node := ctx.list_b.head; node != nil && bool(util.rz_atomic_bool_get(ctx.is_running)); node = node.next {
			bytes_b, ok_b := read_locked(ctx, ctx.analysis_b, ctx.lock_b, node.val)
			if !ok_b {
				log_unreadable_block(node.val, "B")
				continue
			}
			similarity := compare_bytes(bytes_a, bytes_b)
			util.free(raw_data(bytes_b))
			if similarity > best {
				best = similarity
				match = node.val
				if best >= 1 {
					break
				}
			}
		}
		util.free(raw_data(bytes_a))
		push_result(ctx, item, match, best)
	}
}

// A function matches the one with the same name, or else the most similar one
// which reaches the threshold.
@(private = "file")
match_functions_thread :: proc "c" (user: rawptr) -> rawptr {
	ctx := (^Match_Context)(user)
	for {
		item := pop_item(ctx)
		if item == nil {
			return nil
		}
		bytes_a, ok_a := read_locked(ctx, ctx.analysis_a, ctx.lock_a, item)
		if !ok_a {
			log_unreadable_function(item, "A", "analysis_match_functions")
			push_result(ctx, item, nil, 0)
			continue
		}
		match: rawptr
		best: f64
		for node := ctx.list_b.head; node != nil && bool(util.rz_atomic_bool_get(ctx.is_running)); node = node.next {
			bytes_b, ok_b := read_locked(ctx, ctx.analysis_b, ctx.lock_b, node.val)
			if !ok_b {
				log_unreadable_function(node.val, "B", "analysis_match_functions")
				continue
			}
			similarity := compare_bytes(bytes_a, bytes_b)
			util.free(raw_data(bytes_b))
			if has_same_name((^Analysis_Function)(item), (^Analysis_Function)(node.val)) {
				best = similarity
				match = node.val
				break
			}
			if similarity >= SIMILARITY_THRESHOLD && similarity > best {
				best = similarity
				match = node.val
				if best >= 1 {
					break
				}
			}
		}
		util.free(raw_data(bytes_a))
		push_result(ctx, item, match, best)
	}
}

// Compares each element of the queue with the only one of list_b, which belongs
// to the input A.
@(private = "file")
match_one_function_thread :: proc "c" (user: rawptr) -> rawptr {
	ctx := (^Match_Context)(user)
	fcn_a := ctx.list_b.head.val
	bytes_a, ok_a := read_locked(ctx, ctx.analysis_a, ctx.lock_a, fcn_a)
	if !ok_a {
		log_unreadable_function(fcn_a, "A", "analysis_match_one_function")
	}
	defer util.free(raw_data(bytes_a))
	// The queue must become empty in any case, because the other threads wait for
	// that.
	for {
		item := pop_item(ctx)
		if item == nil {
			return nil
		}
		if !ok_a {
			push_result(ctx, item, nil, 0)
			continue
		}
		bytes_b, ok_b := read_locked(ctx, ctx.analysis_b, ctx.lock_b, item)
		if !ok_b {
			log_unreadable_function(item, "B", "analysis_match_one_function")
			push_result(ctx, item, nil, 0)
			continue
		}
		similarity := compare_bytes(bytes_b, bytes_a)
		util.free(raw_data(bytes_b))
		push_result(ctx, item, fcn_a, similarity)
	}
}

// Reports the progress and cancels the search if the callback asks for it.
@(private = "file")
callback_thread :: proc "c" (user: rawptr) -> rawptr {
	ctx := (^Match_Context)(user)
	options := ctx.options
	for {
		left := util.rz_th_queue_size(ctx.queue)
		found := util.rz_th_queue_size(ctx.matches)
		if !options.callback(left, found, options.user) {
			cancel(ctx)
			return nil
		}
		util.rz_sys_usleep(CALLBACK_INTERVAL)
		if util.rz_th_queue_is_empty(ctx.queue) {
			return nil
		}
	}
}

@(private = "file")
cancel :: proc "contextless" (ctx: ^Match_Context) {
	util.rz_atomic_bool_set(ctx.is_running, false)
	util.rz_list_free(util.rz_th_queue_pop_all(ctx.queue))
}

// Runs the search in the threads of pool. Returns false if it was cancelled.
@(private = "file")
run_search :: proc "contextless" (ctx: ^Match_Context, pool: ^util.Thread_Pool, search: util.Thread_Function) -> bool {
	thread_count := util.rz_th_pool_size(pool)
	util.rz_log(
		"analysis_match_result_new",
		#file,
		#line,
		.Verbose,
		nil,
		"analysis_match: using %u threads\n",
		c.uint(thread_count),
	)
	for _ in 0 ..< thread_count {
		util.rz_th_pool_add_thread(pool, util.rz_th_new(search, ctx))
	}
	reporter: ^util.Thread
	if ctx.options.callback != nil {
		reporter = util.rz_th_new(callback_thread, ctx)
		if reporter == nil {
			cancel(ctx)
		}
	}
	util.rz_th_queue_close_when_empty(ctx.queue)
	util.rz_th_pool_wait(pool)
	if reporter != nil {
		util.rz_th_wait(reporter)
		util.rz_th_free(reporter)
	}
	return bool(util.rz_atomic_bool_get(ctx.is_running))
}

// Searches a match in list_b for each element of list_a.
@(private = "file")
match_lists :: proc "contextless" (
	options: ^Analysis_Match_Opt,
	list_a, list_b: ^util.List,
	search: util.Thread_Function,
	read: Read_Item,
) -> ^Analysis_Match_Result {
	unmatched_b := util.rz_list_clone(list_b)
	pool := util.rz_th_pool_new(util.ALL_AVAILABLE_CORES)
	defer util.rz_th_pool_free(pool)
	ctx: Match_Context
	defer match_context_fini(&ctx)
	is_ready := match_context_init(&ctx, options, list_a, list_b, read)
	if !is_ready || unmatched_b == nil || pool == nil {
		util.rz_log(
			"analysis_match_result_new",
			#file,
			#line,
			.Error,
			nil,
			"analysis_match: cannot initialize search context\n",
		)
		util.rz_list_free(unmatched_b)
		return nil
	}
	if !run_search(&ctx, pool, search) {
		util.rz_list_free(unmatched_b)
		return nil
	}
	result := (^Analysis_Match_Result)(util.malloc(size_of(Analysis_Match_Result)))
	if result == nil {
		util.rz_list_free(unmatched_b)
		return nil
	}
	result^ = {
		matches   = util.rz_th_queue_pop_all(ctx.matches),
		unmatch_a = util.rz_th_queue_pop_all(ctx.unmatched),
		unmatch_b = unmatched_b,
	}
	if options.callback != nil {
		options.callback(0, c.size_t(result.matches.length), options.user)
	}
	for node := result.matches.head; node != nil; node = node.next {
		util.rz_list_delete_val(unmatched_b, (^Analysis_Match_Pair)(node.val).pair_b)
	}
	return result
}

@(export)
rz_analysis_match_result_free :: proc "c" (result: ^Analysis_Match_Result) {
	if result != nil {
		util.rz_list_free(result.matches)
		util.rz_list_free(result.unmatch_a)
		util.rz_list_free(result.unmatch_b)
		util.free(result)
	}
}

// Searches the most similar block of fcn_b for each block of fcn_a. Returns nil on
// failure or if the callback cancels.
@(export)
rz_analysis_match_basic_blocks :: proc "c" (
	fcn_a, fcn_b: ^Analysis_Function,
	options: ^Analysis_Match_Opt,
) -> ^Analysis_Match_Result {
	if !util.precondition(
		options != nil && options.analysis_a != nil && options.analysis_b != nil && fcn_a != nil && fcn_b != nil,
	) {
		return nil
	}
	list_a := list_of_blocks(fcn_a)
	defer util.rz_list_free(list_a)
	list_b := list_of_blocks(fcn_b)
	defer util.rz_list_free(list_b)
	if list_a == nil || list_b == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "analysis_match: cannot allocate basic block lists\n")
		return nil
	}
	return match_lists(options, list_a, list_b, match_blocks_thread, read_block)
}

@(private = "file")
list_of_blocks :: proc "contextless" (fcn: ^Analysis_Function) -> ^util.List {
	if fcn.bbs == nil {
		return util.rz_list_new()
	}
	return util.rz_list_new_from_array(([^]rawptr)(fcn.bbs.v.a), fcn.bbs.v.len)
}

// Searches the function of list_b with the same name or the most similar bytes for
// each one of list_a. Returns nil on failure or if the callback cancels.
//
// If list_a has only one function, then the result has a pair of it with each one
// of list_b that can be read, also with the ones that are not similar. The inputs
// are swapped in this result: pair_a and unmatch_a are from list_b, pair_b and
// unmatch_b from list_a.
@(export)
rz_analysis_match_functions :: proc "c" (
	list_a, list_b: ^util.List,
	options: ^Analysis_Match_Opt,
) -> ^Analysis_Match_Result {
	if !util.precondition(
		options != nil && options.analysis_a != nil && options.analysis_b != nil && list_a != nil && list_b != nil,
	) {
		return nil
	}
	if list_a.length == 1 {
		// The threads share the work of list_b.
		return match_lists(options, list_b, list_a, match_one_function_thread, read_function)
	}
	return match_lists(options, list_a, list_b, match_functions_thread, read_function)
}

// Whether both functions have the same blocks in the same order, according to the
// hashes of the blocks.
@(export)
rz_analysis_function_eq :: proc "c" (fcn_a, fcn_b: ^Analysis_Function) -> c.bool {
	if !util.precondition(fcn_a != nil && fcn_b != nil) {
		return false
	}
	blocks_a := util.pointers(fcn_a.bbs)
	blocks_b := util.pointers(fcn_b.bbs)
	if len(blocks_a) != len(blocks_b) {
		return false
	}
	for i in 0 ..< len(blocks_a) {
		a, b := (^Analysis_Block)(blocks_a[i]), (^Analysis_Block)(blocks_b[i])
		if a == nil || b == nil || (a.size != b.size && a.ninstr != b.ninstr) || a.bbhash != b.bbhash {
			return false
		}
	}
	return true
}
