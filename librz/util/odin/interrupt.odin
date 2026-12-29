// SPDX-FileCopyrightText: 2026 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

// Windows has console control handlers instead of SIGINT.
when ODIN_OS != .Linux {
	#panic("Interrupts were only ported for Linux")
}

Interrupt_Callback :: proc "c" (user: rawptr)

// Mirrors RzInterrupt in rz_interrupt.h, whose inline functions access the
// fields directly.
Interrupt :: struct {
	is_breaked:     bool,
	hook_signals:   bool,
	// In terms of rz_time_now_mono(), 0 to disable it.
	timeout:        u64,
	// The callbacks which are replaced by the current one, as ^Interrupt_Frame.
	break_stack:    ^Pointer_Stack,
	current:        Interrupt_Callback,
	current_user:   rawptr,
	user:           rawptr,
	sleep_begin:    proc "c" (user: rawptr) -> rawptr,
	sleep_end:      proc "c" (user, bed: rawptr),
	break_callback: Interrupt_Callback,
	// State of the running task, nil if this one is used.
	task:           ^Interrupt,
	// Signals were hooked for the task.
	task_hooked:    bool,
}

// test_rz_interrupt_layout checks the C side of the same layout.
#assert(offset_of(Interrupt, is_breaked) == 0)
#assert(offset_of(Interrupt, hook_signals) == 1)
#assert(offset_of(Interrupt, timeout) == align_of(u64))
#assert(offset_of(Interrupt, break_stack) == align_of(u64) + 8)
#assert(offset_of(Interrupt, current) == align_of(u64) + 8 + size_of(rawptr))
#assert(offset_of(Interrupt, current_user) == align_of(u64) + 8 + 2 * size_of(rawptr))
#assert(offset_of(Interrupt, user) == align_of(u64) + 8 + 3 * size_of(rawptr))
#assert(offset_of(Interrupt, sleep_begin) == align_of(u64) + 8 + 4 * size_of(rawptr))
#assert(offset_of(Interrupt, sleep_end) == align_of(u64) + 8 + 5 * size_of(rawptr))
#assert(offset_of(Interrupt, break_callback) == align_of(u64) + 8 + 6 * size_of(rawptr))
#assert(offset_of(Interrupt, task) == align_of(u64) + 8 + 7 * size_of(rawptr))
#assert(offset_of(Interrupt, task_hooked) == align_of(u64) + 8 + 8 * size_of(rawptr))
#assert(size_of(Interrupt) == align_of(u64) + 8 + 9 * size_of(rawptr))

@(private = "file")
Interrupt_Frame :: struct {
	callback: Interrupt_Callback,
	user:     rawptr,
	// Signals were hooked with this frame. hook_signals may have changed since.
	hooked:   bool,
}

@(private = "file")
STACK_CAPACITY :: 6

// A timeout of 1 is this many microseconds, which is about one second.
@(private = "file")
TIMEOUT_SHIFT :: 20

// SIGINT was received. It is written by the signal handler, so it is only
// accessed with volatile operations.
@(private = "file")
sigint_received: c.int

// Number of interrupts which currently need the signal handler.
@(private = "file")
hook_count: c.int

@(private = "file")
handle_sigint :: proc "c" (_: c.int) {
	intrinsics.volatile_store(&sigint_received, 1)
}

@(private = "file")
hook_sigint :: proc "contextless" () {
	if intrinsics.atomic_add(&hook_count, 1) == 0 {
		intrinsics.volatile_store(&sigint_received, 0)
		rz_sys_signal(libc.SIGINT, handle_sigint)
	}
}

@(private = "file")
unhook_sigint :: proc "contextless" () {
	if intrinsics.atomic_sub(&hook_count, 1) == 1 {
		rz_sys_signal(libc.SIGINT, (proc "c" (_: c.int))(libc.SIG_IGN))
		intrinsics.volatile_store(&sigint_received, 0)
	}
}

@(private = "file")
is_first_frame_hooked :: proc "contextless" (interrupt: ^Interrupt) -> bool {
	stack := interrupt.break_stack
	return stack != nil && !rz_stack_is_empty(stack) && (^Interrupt_Frame)(stack.elements[0]).hooked
}

// Unhook signals if they were hooked together with the first frame.
@(private = "file")
unhook_first_frame :: proc "contextless" (interrupt: ^Interrupt) {
	if is_first_frame_hooked(interrupt) {
		unhook_sigint()
	}
}

@(private = "file")
current_state :: proc "contextless" (interrupt: ^Interrupt) -> ^Interrupt {
	return interrupt.task if interrupt.task != nil else interrupt
}

// Mirrors rz_interrupt_set_breaked() of the header.
interrupt_set_breaked :: proc "contextless" (interrupt: ^Interrupt, is_breaked: bool) {
	if interrupt != nil {
		current_state(interrupt).is_breaked = is_breaked
	}
}

// Use the state of another task until the next call, nil for that of the main task, which
// the interrupt has itself.
//
// All functions work on the state of the task then, so that an interruption of one task
// does not reach another one. rz_interrupt_raise() can be called with the task itself at
// any time. Only the state in use hooks signals: a SIGINT belongs to the task which was
// running when it arrived.
@(export)
rz_interrupt_set_task :: proc "c" (interrupt: ^Interrupt, task: ^Interrupt) {
	if interrupt == nil || interrupt.task == task {
		return
	}
	was_hooked := interrupt.task_hooked if interrupt.task != nil else is_first_frame_hooked(interrupt)
	if was_hooked && intrinsics.volatile_load(&sigint_received) != 0 {
		current_state(interrupt).is_breaked = true
		intrinsics.volatile_store(&sigint_received, 0)
	}
	interrupt.task_hooked = task != nil && interrupt.hook_signals
	// In this order there is no moment without the handler between two tasks.
	if interrupt.task_hooked || task == nil && is_first_frame_hooked(interrupt) {
		hook_sigint()
	}
	if was_hooked {
		unhook_sigint()
	}
	interrupt.task = task
}

// Send SIGINT to this process.
@(export)
rz_interrupt_raise_sigint :: proc "c" () {
	libc.raise(libc.SIGINT)
}

@(export)
rz_interrupt_new :: proc "c" () -> ^Interrupt {
	interrupt := (^Interrupt)(calloc(1, size_of(Interrupt)))
	if interrupt == nil {
		return nil
	}
	interrupt.break_stack = rz_stack_newf(STACK_CAPACITY, free)
	if interrupt.break_stack == nil {
		free(interrupt)
		return nil
	}
	return interrupt
}

@(export)
rz_interrupt_free :: proc "c" (interrupt: ^Interrupt) {
	if interrupt != nil {
		rz_interrupt_set_task(interrupt, nil)
		unhook_first_frame(interrupt)
		rz_stack_free(interrupt.break_stack)
		free(interrupt)
	}
}

// Set the state to interrupted and invoke the current callback.
@(export)
rz_interrupt_raise :: proc "c" (interrupt: ^Interrupt) {
	if interrupt == nil {
		return
	}
	state := current_state(interrupt)
	state.is_breaked = true
	if state.current != nil {
		state.current(state.current_user)
	}
}

// Use callback until the matching rz_interrupt_break_pop(). The first call hooks
// signals if hook_signals is set.
@(export)
rz_interrupt_break_push :: proc "c" (interrupt: ^Interrupt, callback: Interrupt_Callback, user: rawptr) {
	if interrupt == nil {
		return
	}
	state := current_state(interrupt)
	if state.break_stack == nil {
		return
	}
	frame := (^Interrupt_Frame)(calloc(1, size_of(Interrupt_Frame)))
	if frame == nil {
		return
	}
	is_first := bool(rz_stack_is_empty(state.break_stack))
	frame^ = {
		callback = state.current,
		user     = state.current_user,
		hooked   = is_first && state.hook_signals,
	}
	if !rz_stack_push(state.break_stack, frame) {
		free(frame)
		return
	}
	if is_first {
		if frame.hooked {
			hook_sigint()
		}
		state.is_breaked = false
	}
	state.current = callback
	state.current_user = user
}

@(export)
rz_interrupt_break_pop :: proc "c" (interrupt: ^Interrupt) {
	if interrupt == nil {
		return
	}
	state := current_state(interrupt)
	if state.break_stack == nil || rz_stack_is_empty(state.break_stack) {
		return
	}
	if rz_stack_size(state.break_stack) == 1 {
		unhook_first_frame(state)
		state.is_breaked = false
	}
	frame := (^Interrupt_Frame)(rz_stack_pop(state.break_stack))
	state.current = frame.callback
	state.current_user = frame.user
	free(frame)
}

// Interrupt after timeout units of 2^20 microseconds. A timeout of 0 disables it,
// and so does any value if a timeout is already set.
@(export)
rz_interrupt_timeout :: proc "c" (interrupt: ^Interrupt, timeout: c.int) {
	if interrupt == nil {
		return
	}
	state := current_state(interrupt)
	if timeout == 0 || state.timeout != 0 {
		state.timeout = 0
	} else {
		state.timeout = rz_time_now_mono() + u64(timeout) << TIMEOUT_SHIFT
	}
}

// Same as rz_interrupt_timeout().
@(export)
rz_interrupt_break_timeout :: proc "c" (interrupt: ^Interrupt, timeout: c.int) {
	rz_interrupt_timeout(interrupt, timeout)
}

// Forget an interruption, including a SIGINT if signals are hooked.
@(export)
rz_interrupt_break_clear :: proc "c" (interrupt: ^Interrupt) {
	if !precondition(interrupt != nil) {
		return
	}
	if interrupt.hook_signals {
		intrinsics.volatile_store(&sigint_received, 0)
	}
	current_state(interrupt).is_breaked = false
}

// Remove all callbacks and the timeout, and unhook signals.
@(export)
rz_interrupt_break_end :: proc "c" (interrupt: ^Interrupt) {
	if interrupt == nil {
		return
	}
	state := current_state(interrupt)
	state.is_breaked = false
	state.timeout = 0
	unhook_first_frame(state)
	if state.break_stack != nil {
		rz_stack_free(state.break_stack)
		state.break_stack = rz_stack_newf(STACK_CAPACITY, free)
	}
	state.current = nil
	state.current_user = nil
}

// Check for an interruption, an expired timeout or a received SIGINT. Loops call
// this for every element.
@(export)
rz_interrupt_is_breaked :: proc "c" (interrupt: ^Interrupt) -> c.bool {
	if interrupt == nil {
		return false
	}
	state := current_state(interrupt)
	if interrupt.hook_signals && intrinsics.volatile_load(&sigint_received) != 0 {
		state.is_breaked = true
	}
	if state.timeout > 0 && rz_time_now_mono() > state.timeout {
		state.is_breaked = true
		state.timeout = 0
	}
	return state.is_breaked
}
