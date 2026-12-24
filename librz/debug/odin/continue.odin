// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 jduck <github.jdrake@qoop.org>
// SPDX-FileCopyrightText: 2009-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 saucec0de
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import reg "rz:reg/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_bp_get_at :: proc(bp: ^Breakpoint, addr: u64) -> ^Breakpoint_Item ---
	rz_bp_get_in :: proc(bp: ^Breakpoint, addr: u64, perm: c.int) -> ^Breakpoint_Item ---
	rz_bp_add_sw :: proc(bp: ^Breakpoint, addr: u64, size, perm: c.int) -> ^Breakpoint_Item ---
	rz_bp_del :: proc(bp: ^Breakpoint, addr: u64) -> c.bool ---
	rz_bp_restore :: proc(bp: ^Breakpoint, set: c.bool) -> c.int ---
	rz_debug_add_checkpoint :: proc(debug: ^Debug) -> c.bool ---
}

// Decides what to do after the target has stopped.
@(private = "file")
Stop_Action :: enum {
	// Return to the user.
	Stop,
	Resume,
	// Return without a thread, because there is no process.
	Dead,
}

@(private = "file")
skip_instruction :: proc "contextless" (debug: ^Debug) -> bool {
	pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
	data: [64]u8
	debug.iob.read_at(debug.iob.io, pc, raw_data(&data), len(data))
	op: Analysis_Op
	rz_analysis_op_init(&op)
	rz_analysis_op(debug.analysis, &op, pc, raw_data(&data), len(data), {})
	size := op.size
	rz_analysis_op_fini(&op)
	if size <= 0 {
		return false
	}
	rz_debug_reg_set_by_role(debug, ROLE_PC, pc + u64(size))
	return true
}

// Handles the signal in debug.reason as the user has configured it. Returns the
// signal to pass on, and whether to resume.
@(private = "file")
handle_signal :: proc "contextless" (debug: ^Debug) -> (signal: c.int, resumes: bool) {
	number := debug.reason.signum
	if number == -1 {
		return 0, false
	}
	options := rz_debug_signal_what(debug, number)
	if options & SIGNAL_CONT != 0 {
		libc.fprintf(libc.stderr, "Continue into the signal %d handler\n", number)
		return number, true
	}
	if options & SIGNAL_SKIP == 0 {
		return 0, false
	}
	// A signal from another process is not caused by the current instruction, which
	// must be executed. Otherwise, it would only cause the same signal again.
	if debug.reason.sig_source == .External || skip_instruction(debug) {
		libc.fprintf(
			libc.stderr,
			"Skipped signal handler for %d (%s)\n",
			number,
			util.rz_signal_to_string(number),
		)
		return 0, true
	}
	pc := rz_debug_reg_get(debug, "PC")
	libc.fprintf(libc.stderr, "Stalled with an exception at 0x%08llx\n", c.ulonglong(pc))
	return 0, false
}

// Runs until the next event. Returns false if that is not possible.
@(private = "file")
run_until_event :: proc "contextless" (
	debug: ^Debug,
	signal: c.int,
	in_step: bool,
) -> (
	reason: Reason_Type,
	item: ^Breakpoint_Item,
	ok: bool,
) {
	// A session records each step, but a step cannot consist of steps.
	if debug.session != nil && debug.trace_continue && !in_step {
		for !util.rz_interrupt_is_breaked(debug.intr) {
			if rz_debug_step(debug, 1) != 1 {
				// The reason in the session is that of an earlier step.
				return
			}
			if debug.session.reasontype != .Step {
				break
			}
		}
		return debug.session.reasontype, debug.session.bp, true
	}
	if debug.cur == nil || debug.cur.cont == nil {
		return
	}
	recoil(debug, .Continue) or_return
	debug.cur.cont(debug, debug.pid, debug.tid, signal)
	reason = rz_debug_wait(debug, &item)
	return reason, item, true
}

// Whether the user does not want to know of this breakpoint.
@(private = "file")
is_ignored :: proc "contextless" (debug: ^Debug, reason: Reason_Type, item: ^Breakpoint_Item) -> bool {
	bind := &debug.corebind
	if reason == .Cond && bind.core != nil {
		// The command sets the value to 0 if the condition is met.
		num := (^Core)(bind.core).num
		if item != nil && item.cond != nil && bind.cmd != nil {
			bind.cmd(bind.core, item.cond)
		}
		return num.value != 0
	}
	if reason != .Breakpoint {
		return false
	}
	if item != nil {
		return item.enabled == 0
	}
	// A trap instruction of the program
	return(
		!util.rz_interrupt_is_breaked(debug.intr) &&
		bind.core != nil &&
		bind.cfggeti(bind.core, "dbg.bpsysign") != 0 \
	)
}

// The procedure is hidden in a build without the native debugger, so it is
// looked up at run time.
@(private = "file")
attach_to_child :: proc "contextless" (debug: ^Debug) {
	when DEBUGGER {
		attach := (proc "c" (debug: ^Debug, pid: c.int) -> c.bool)(util.rz_sys_dlsym(nil, "linux_attach_new_process"))
		if attach != nil {
			attach(debug, debug.forked_pid)
		}
	}
}

@(private = "file")
handle_event :: proc "contextless" (debug: ^Debug, reason: Reason_Type, item: ^Breakpoint_Item) -> Stop_Action {
	if is_ignored(debug, reason, item) {
		return .Resume
	}
	#partial switch reason {
	case .New_Pid:
		if debug.follow_child != 0 {
			attach_to_child(debug)
			return .Resume
		}
	case .New_Tid:
		if debug.trace_clone == 0 {
			return .Resume
		}
	case .Exit_Tid:
		return .Resume
	case .Exit_Pid:
		rz_debug_bp_update(debug)
		rz_bp_restore(debug.bp, false)
	}
	if reason == .Dead || bool(rz_debug_is_dead(debug)) {
		return .Dead
	}
	if reason == .Tracepoint {
		rz_debug_step(debug, 1)
		return .Resume
	}
	return .Stop
}

// Resumes the target with a signal, or none if it is 0, until an event which the
// user wants to see. Threads, conditions, tracepoints, ignored signals and so on
// are handled without stopping. Returns the thread, or 0 if there is none. In the
// past of a session, only its record is played until the next breakpoint.
@(export)
rz_debug_continue_kill :: proc "c" (debug: ^Debug, signal: c.int) -> c.int {
	return resume(debug, signal, false)
}

// Implements rz_debug_continue_kill(). in_step is whether this is a step with
// software breakpoints.
resume :: proc "contextless" (debug: ^Debug, signal: c.int, in_step: bool) -> c.int {
	if debug == nil {
		return 0
	}
	if debug.session != nil && debug.session.cnum != debug.session.maxcnum {
		return forward_to_breakpoint(debug)
	}

	signal := signal
	reason: Reason_Type
	for {
		if rz_debug_is_dead(debug) {
			return 0
		}
		item: ^Breakpoint_Item
		ok: bool
		reason, item, ok = run_until_event(debug, signal, in_step)
		if !ok {
			return 0
		}
		action := handle_event(debug, reason, item)
		if action == .Dead {
			return 0
		}
		if action == .Resume {
			continue
		}
		resumes: bool
		signal, resumes = handle_signal(debug)
		if !resumes {
			break
		}
	}
	thread := debug.tid

	if reason != .Breakpoint {
		rz_bp_restore(debug.bp, false)
	}
	if debug.session != nil && !debug.trace_continue && !in_step {
		debug.session.cnum += 1
		debug.session.maxcnum += 1
		rz_debug_add_checkpoint(debug)
	}
	return thread
}

@(export)
rz_debug_continue :: proc "c" (debug: ^Debug) -> c.int {
	return rz_debug_continue_kill(debug, 0)
}

@(export)
rz_debug_continue_pass_exception :: proc "c" (debug: ^Debug) -> c.int {
	return rz_debug_continue_kill(debug, debug.reason.signum)
}

@(export)
rz_debug_continue_until_nontraced :: proc "c" (debug: ^Debug) -> c.int {
	libc.fprintf(libc.stderr, "TODO\n")
	return 0
}

// Steps to the next instruction with this OP_TYPE_*, but at least once. Returns
// the number of steps after the first one. over is whether to step over calls.
@(export)
rz_debug_continue_until_optype :: proc "c" (debug: ^Debug, type, over: c.int) -> c.int {
	if rz_debug_is_dead(debug) {
		return 0
	}
	if debug.analysis == nil || debug.reg == nil {
		libc.fprintf(libc.stderr, "Undefined pointer at dbg->analysis\n")
		return 0
	}
	rz_debug_step(debug, 1)
	rz_debug_reg_sync(debug, REGISTERS_GPR, 0)

	code: Lookahead
	fill_lookahead(debug, &code, rz_debug_reg_get_by_role(debug, ROLE_PC))
	steps: c.int
	for rz_debug_reg_sync(debug, REGISTERS_GPR, 0) {
		pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
		op: Analysis_Op
		ok := decode_ahead(debug, &code, pc, &op)
		is_found := op.type == u32(type)
		rz_analysis_op_fini(&op)
		if !ok {
			libc.fprintf(libc.stderr, "Decode error at %llx\n", c.ulonglong(pc))
			return 0
		}
		if is_found {
			break
		}
		taken := rz_debug_step_over(debug, 1) if over != 0 else rz_debug_step(debug, 1)
		if taken == 0 {
			libc.fprintf(libc.stderr, "rz_debug_step: failed\n")
			break
		}
		steps += 1
	}
	return steps
}

// Returns false if the address will never be reached. leaves is whether to leave
// the current instruction, even if a breakpoint is there.
continue_until :: proc "contextless" (debug: ^Debug, addr: u64, stops_at_breakpoints, leaves: bool) -> bool {
	if rz_debug_is_dead(debug) {
		return false
	}
	if reg.rz_reg_get_by_role(debug.reg, ROLE_PC) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "debug: no PC register known\n")
		return false
	}
	has_breakpoint := rz_bp_get_in(debug.bp, addr, PERMISSION_EXECUTE) != nil
	if !has_breakpoint {
		rz_bp_add_sw(debug.bp, addr, 0, PERMISSION_EXECUTE)
	}
	defer if !has_breakpoint {
		rz_bp_del(debug.bp, addr)
	}

	debug.reason.type = .None
	is_leaving := leaves
	for !rz_debug_is_dead(debug) && debug.reason.type == .None {
		pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
		if pc == addr {
			break
		}
		if stops_at_breakpoints && rz_bp_get_at(debug.bp, pc) != nil {
			if !is_leaving {
				break
			}
			if debug.session == nil || debug.session.cnum == debug.session.maxcnum {
				// Let recoil() step past it, as if it had been hit.
				debug.reason.bp_addr = pc
			}
		}
		is_leaving = false
		if rz_debug_continue(debug) != 0 {
			continue
		}
		// The result is the thread, which is 0 for some remote targets.
		if debug.cur == nil || debug.cur.cont == nil || debug.tid != 0 && !rz_debug_is_dead(debug) {
			return false
		}
	}
	return true
}

// Continues until the address or another breakpoint.
@(export)
rz_debug_continue_until :: proc "c" (debug: ^Debug, addr: u64) -> c.int {
	return 1 if continue_until(debug, addr, true, false) else 0
}

@(export)
rz_debug_continue_until_nonblock :: proc "c" (debug: ^Debug, addr: u64) -> c.int {
	return 1 if continue_until(debug, addr, false, false) else 0
}

// Prints the system call whose number is in the register, and returns the number.
@(private = "file")
show_syscall :: proc "contextless" (debug: ^Debug, register: cstring) -> c.int {
	calls := rz_analysis_get_syscall(debug.analysis)
	number := c.int(rz_debug_reg_get(debug, register))
	name: cstring = "unknown"
	count: c.int = 3
	item := syscall.rz_syscall_get(calls, number, -1)
	defer syscall.rz_syscall_item_free(item)
	if item != nil {
		count = item.args
		if item.name != nil {
			name = item.name
		}
	}
	pc := rz_debug_reg_get(debug, "PC")
	libc.fprintf(libc.stderr, "--> %s 0x%08llx syscall %d %s (", register, c.ulonglong(pc), number, name)
	for i in 0 ..< count {
		argument: [32]u8
		libc.snprintf(raw_data(&argument), len(argument) - 1, "A%d", i)
		value := rz_debug_reg_get(debug, cstring(raw_data(&argument)))
		separator: cstring = "" if i + 1 == count else " "
		if i64(value) < 0 && i64(value) > -0xffff {
			libc.fprintf(libc.stderr, "%lld%s", c.longlong(value), separator)
		} else {
			libc.fprintf(libc.stderr, "0x%llx%s", c.ulonglong(value), separator)
		}
	}
	libc.fprintf(libc.stderr, ")\n")
	return number
}

// Continues until one of the system calls, until the first one if count is 0,
// or until the process ends if it is -1. Returns the number of the system call,
// 0 if there was none and -1 on failure.
@(export)
rz_debug_continue_syscalls :: proc "c" (debug: ^Debug, numbers: [^]c.int, count: c.int) -> c.int {
	if debug == nil || debug.cur == nil || bool(rz_debug_is_dead(debug)) {
		return 0
	}
	if debug.cur.contsc == nil {
		rz_debug_continue_until_optype(debug, OP_TYPE_SWI, 0)
		return show_syscall(debug, "A0")
	}
	if !rz_debug_reg_sync(debug, REGISTERS_GPR, 0) {
		libc.fprintf(libc.stderr, "--> cannot read registers\n")
		return -1
	}
	if reg.rz_reg_get_by_role(debug.reg, ROLE_SN) == nil {
		libc.fprintf(libc.stderr, "Cannot find 'sn' register for current arch-os.\n")
		return -1
	}

	for !util.rz_interrupt_is_breaked(debug.intr) {
		// The target stops before and after a system call. The step skips the latter.
		rz_debug_step(debug, 1)
		debug.cur.contsc(debug, debug.pid, 0)
		if rz_debug_wait(debug, nil) == .Dead || bool(rz_debug_is_dead(debug)) {
			break
		}
		if !rz_debug_reg_sync(debug, REGISTERS_GPR, 0) {
			libc.fprintf(libc.stderr, "--> cannot sync regs, process is probably dead\n")
			return -1
		}
		number := show_syscall(debug, "SN")
		if debug.corebind.core != nil && debug.corebind.syshit != nil {
			debug.corebind.syshit(debug.corebind.core)
		}
		if count == 0 {
			break
		}
		for i in 0 ..< count {
			if numbers[i] == number {
				return number
			}
		}
	}
	return 0
}

@(export)
rz_debug_continue_syscall :: proc "c" (debug: ^Debug, number: c.int) -> c.int {
	number := number
	return rz_debug_continue_syscalls(debug, &number, 1)
}

@(export)
rz_debug_syscall :: proc "c" (debug: ^Debug, number: c.int) -> c.int {
	ok := debug.cur.contsc == nil || debug.cur.contsc(debug, debug.pid, number) != 0
	libc.fprintf(libc.stderr, "TODO: show syscall information\n")
	return 1 if ok else 0
}
