// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Runs interpreters for many entry points in threads and serves them.
//
// rz_absint_driver_run() has the only loop with access to Rizin. The interpreter
// threads send requests for memory and lifted blocks to it, and their results.
//
// Channels:
// - Driver.entry_points, from the driver to all threads, which pop and interpret
//   the entry points until it is empty.
// - Driver.messages, from all threads to the driver.
// - Interpreter_Thread.answers, from the driver to one thread, in the order of
//   its requests.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_loadw_into :: proc(buffer: ^util.Buffer, output, key: ^util.Bit_Vector, n_bits: u32, big_endian: c.bool) -> c.bool ---
}

// Not tuned: a larger one would make threads block less often.
@(private = "file")
MESSAGES_SIZE :: 16

// Threads wait for the answer after each request.
@(private = "file")
ANSWERS_SIZE :: 1

@(private = "file")
Driver :: struct {
	// Of owned ^u64. A queue needs heap data, but a ring buffer may lead to
	// starvation.
	entry_points:  ^util.Thread_Queue,
	// Of Message
	messages:      ^util.Thread_Ring_Buffer,
	dimensions:    Result_Dimensions,
	trace_options: Trace_Options,
}

@(private = "file")
Interpreter_Thread :: struct {
	driver:   ^Driver,
	thread:   ^util.Thread,
	instance: ^Instance,
	// Of Answer
	answers:  ^util.Thread_Ring_Buffer,
}

@(private = "file")
Message_Type :: enum {
	Read,
	Lift_Block,
	Result,
	// The last message of a thread
	Exit,
}

@(private = "file")
Message :: struct {
	type:   Message_Type,
	sender: ^Interpreter_Thread,
	using payload: struct #raw_union {
		read:   ^Read_Request,
		// The start of the block
		addr:   u64,
		result: struct {
			entry:  u64,
			// nil after a failure
			result: ^Result,
		},
	},
}

@(private = "file")
Answer :: struct #raw_union {
	read:  Read_Result,
	// nil after a failure
	block: ^IL_Block,
}

@(private = "file")
interpret_entry_points :: proc "c" (user: rawptr) -> rawptr {
	thread := (^Interpreter_Thread)(user)
	for {
		entry_point: ^u64
		if !util.rz_th_queue_pop(thread.driver.entry_points, false, (^rawptr)(&entry_point)) {
			break
		}
		message := Message {
			type   = .Result,
			sender = thread,
		}
		message.result.entry = entry_point^
		util.free(entry_point)
		code := rz_absint_run(
			thread.instance,
			message.result.entry,
			thread.driver.dimensions,
			&message.result.result,
		)
		if code == .Break {
			break
		}
		if util.rz_th_ring_buf_put(thread.driver.messages, &message) != .Ok {
			rz_absint_result_free(thread.instance, message.result.result)
			break
		}
	}
	message := Message {
		type   = .Exit,
		sender = thread,
	}
	util.rz_th_ring_buf_put(thread.driver.messages, &message)
	return nil
}

// Sends a request to the driver and waits for the answer. Returns false if the
// driver stops.
@(private = "file")
request_answer :: proc "contextless" (message: ^Message) -> (answer: Answer, ok: bool) {
	thread := message.sender
	ok =
		util.rz_th_ring_buf_put(thread.driver.messages, message) == .Ok &&
		util.rz_th_ring_buf_take_blocking(thread.answers, &answer) == .Ok
	return
}

@(private = "file")
request_read :: proc "c" (request: ^Read_Request, user: rawptr) -> Read_Result {
	message := Message {
		type   = .Read,
		sender = (^Interpreter_Thread)(user),
	}
	message.read = request
	answer, ok := request_answer(&message)
	return answer.read if ok else .Break
}

@(private = "file")
request_block :: proc "c" (addr: u64, block: ^^IL_Block, user: rawptr) -> Lift_Result {
	message := Message {
		type   = .Lift_Block,
		sender = (^Interpreter_Thread)(user),
	}
	message.addr = addr
	answer, ok := request_answer(&message)
	if !ok {
		return .Break
	}
	if answer.block == nil {
		return .Failed
	}
	block^ = answer.block
	return .Ok
}

@(private = "file")
thread_new :: proc "contextless" (analysis: ^Analysis, driver: ^Driver) -> ^Interpreter_Thread {
	thread := (^Interpreter_Thread)(util.calloc(1, size_of(Interpreter_Thread)))
	if thread == nil {
		return nil
	}
	thread.driver = driver
	thread.answers = util.rz_th_ring_buf_new(ANSWERS_SIZE, size_of(Answer))
	if thread.answers != nil {
		config := Config {
			value_domain  = rz_absint_builtin_value_domain(.Const),
			trace_options = driver.trace_options,
			user          = thread,
			io_read       = request_read,
			lift_block    = request_block,
		}
		thread.instance = rz_absint_instance_new(analysis, &config)
	}
	if thread.instance != nil {
		thread.thread = util.rz_th_new(interpret_entry_points, thread)
	}
	if thread.thread == nil {
		rz_absint_instance_free(thread.instance)
		util.rz_th_ring_buf_free(thread.answers)
		util.free(thread)
		return nil
	}
	return thread
}

@(private = "file")
thread_free :: proc "contextless" (thread: ^Interpreter_Thread) {
	util.rz_th_wait(thread.thread)
	util.rz_th_free(thread.thread)
	util.rz_th_ring_buf_free(thread.answers)
	rz_absint_instance_free(thread.instance)
	util.free(thread)
}

// Makes all threads exit, and drops what they still send. Driver.messages must
// stay open until the last thread has exited: a closed ring buffer can't be read
// anymore, and the results in it would be leaked when the driver is interrupted.
@(private = "file")
stop_threads :: proc "contextless" (driver: ^Driver, threads: []^Interpreter_Thread) {
	util.rz_th_queue_close(driver.entry_points)
	for thread in threads {
		util.rz_th_ring_buf_close(thread.answers)
	}
	for running := len(threads); running > 0; {
		message: Message
		if util.rz_th_ring_buf_take_blocking(driver.messages, &message) != .Ok {
			break
		}
		#partial switch message.type {
		case .Exit:
			running -= 1
		case .Result:
			rz_absint_result_free(message.sender.instance, message.result.result)
		}
	}
	for thread in threads {
		thread_free(thread)
	}
}

@(private = "file")
read_memory :: proc "contextless" (il_context: ^Analysis_IL_Context, request: ^Read_Request) -> Read_Result {
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"inquiry: Received IO read request: mem:%zu 0x%llx\n",
			request.memory,
			util.rz_bv_to_ut64(request.addr),
		)
	}
	if request.memory >= il_context.memory.len {
		util.warn_if_reached()
		return .Top
	}
	if request.addr.len == 64 && util.rz_bv_msb(request.addr) {
		// See https://github.com/rizinorg/rizin/issues/5806
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Due to the Unix seek() implementation, addresses with the 63 bit set can't be addresses.\n",
		)
		return .Top
	}
	buffer := ([^]Analysis_IL_Memory)(il_context.memory.a)[request.memory].buffer
	if buffer == nil {
		return .Top
	}
	// This also reads memory that can't be assumed to be constant, see
	// https://github.com/rizinorg/rizin/issues/6655
	ok := rz_il_loadw_into(buffer, request.data, request.addr, u32(request.n_bits), request.big_endian)
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"inquiry: Sent IO read result. Success = %s.\n",
			cstring("true") if ok else cstring("false"),
		)
	}
	return .Ok if ok else .Top
}

@(private = "file")
apply_result :: proc "contextless" (config: ^Driver_Config, message: ^Message) {
	result := message.result.result
	if result == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Failed to analyze entry point 0x%llx\n",
			message.result.entry,
		)
		return
	}
	name: cstring
	if config.choose_function_name != nil {
		name = config.choose_function_name(result.entry, config.choose_function_user)
	}
	if !rz_absint_result_apply_to_analysis(result, config.analysis, name) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Failed to apply to analysis\n")
	}
	util.free(rawptr(name))
	rz_absint_result_free(message.sender.instance, result)
}

@(private = "file")
send_answer :: proc "contextless" (thread: ^Interpreter_Thread, answer: Answer) {
	answer := answer
	if util.rz_th_ring_buf_put(thread.answers, &answer) != .Ok {
		util.warn_if_reached()
	}
}

// Serves the threads until they have interpreted n_entries. Returns false if the
// user interrupts it.
@(private = "file")
serve_threads :: proc "contextless" (config: ^Driver_Config, driver: ^Driver, cache: ^IL_Cache, n_entries: int) -> bool {
	for finished := 0; finished < n_entries; {
		if util.rz_interrupt_is_breaked(config.interrupt) {
			return false
		}
		message: Message
		if util.rz_th_ring_buf_take_blocking(driver.messages, &message) != .Ok {
			break
		}
		if util.rz_interrupt_is_breaked(config.interrupt) {
			if message.type == .Result {
				rz_absint_result_free(message.sender.instance, message.result.result)
			}
			return false
		}
		switch message.type {
		case .Read:
			send_answer(message.sender, {read = read_memory(message.sender.instance.il_context, message.read)})
		case .Lift_Block:
			send_answer(message.sender, {block = rz_il_cache_lift_il_block(cache, message.addr)})
		case .Result:
			apply_result(config, &message)
			finished += 1
		case .Exit:
			// Threads only exit when the queue is closed.
			util.warn_if_reached()
		}
	}
	return true
}

// Returns the number of queued entry points, or false without memory.
@(private = "file")
queue_entry_points :: proc "contextless" (driver: ^Driver, entry_points: ^util.Integer_Set) -> (count: int, ok: bool) {
	iterator: util.Iterator
	if !util.rz_set_u_as_iter(entry_points, &iterator) {
		return 0, false
	}
	defer util.rz_iterator_fini(&iterator)
	for {
		entry := (^u64)(util.rz_iterator_next(&iterator))
		if entry == nil {
			return count, true
		}
		queued := (^u64)(util.malloc(size_of(u64)))
		if queued == nil {
			return count, false
		}
		queued^ = entry^
		if !util.rz_th_queue_push(driver.entry_points, queued, true) {
			util.free(queued)
			return count, false
		}
		count += 1
	}
}

// Interprets all entry points and adds the results to the analysis. Returns
// false if this fails or if the user interrupts it.
@(export)
rz_absint_driver_run :: proc "c" (config: ^Driver_Config) -> c.bool {
	if !util.precondition(
		config != nil &&
		config.analysis != nil &&
		config.io != nil &&
		config.function_entry_points != nil &&
		config.n_threads > 0,
	) {
		return false
	}
	options := IL_Cache_Options{.Nop_Unlifted}
	if .IL_Block in config.trace_options {
		options += {.Trace}
	}
	cache := rz_il_cache_new(config.analysis, config.io, options)
	if cache == nil {
		return false
	}
	defer rz_il_cache_free(cache)

	driver := Driver {
		dimensions    = config.dimensions,
		trace_options = config.trace_options,
	}
	driver.entry_points = util.rz_th_queue_new(util.UNLIMITED_QUEUE, util.free)
	if driver.entry_points == nil {
		return false
	}
	defer util.rz_th_queue_free(driver.entry_points)
	driver.messages = util.rz_th_ring_buf_new(MESSAGES_SIZE, size_of(Message))
	if driver.messages == nil {
		return false
	}
	defer util.rz_th_ring_buf_free(driver.messages)
	n_entries, queued := queue_entry_points(&driver, config.function_entry_points)
	if !queued {
		return false
	}

	threads := ([^]^Interpreter_Thread)(util.calloc(config.n_threads, size_of(^Interpreter_Thread)))
	if threads == nil {
		return false
	}
	defer util.free(threads)
	started := 0
	defer stop_threads(&driver, threads[:started])
	for started < int(config.n_threads) {
		threads[started] = thread_new(config.analysis, &driver)
		if threads[started] == nil {
			return false
		}
		started += 1
	}

	util.rz_interrupt_break_push(config.interrupt, nil, nil)
	completed := serve_threads(config, &driver, cache, n_entries)
	util.rz_interrupt_break_pop(config.interrupt)
	return c.bool(completed)
}
