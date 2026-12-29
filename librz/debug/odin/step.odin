// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 jduck <github.jdrake@qoop.org>
// SPDX-FileCopyrightText: 2009-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2009-2018 saucec0de
// SPDX-License-Identifier: LGPL-3.0-only

package rz_debug

import "core:c"
import "core:c/libc"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RZ_ANALYSIS_STACK_DEC, which a pop has.
@(private = "file")
OP_STACK_DEC :: 3

// The size of the longest instruction, with room to spare.
@(private = "file")
MIN_LEFT :: 32

// The code at the program counter, read ahead for the analysis of several instructions.
Lookahead :: struct {
	addr: u64,
	data: [512]u8,
}

fill_lookahead :: proc "contextless" (debug: ^Debug, code: ^Lookahead, pc: u64) {
	code.addr = pc
	debug.iob.read_at(debug.iob.io, pc, raw_data(&code.data), len(code.data))
}

// Initializes op with the instruction at pc, and always needs rz_analysis_op_fini().
decode_ahead :: proc "contextless" (debug: ^Debug, code: ^Lookahead, pc: u64, op: ^Analysis_Op) -> bool {
	// This is also the case if pc is before the code.
	if pc - code.addr > len(code.data) - MIN_LEFT {
		fill_lookahead(debug, code, pc)
	}
	rest := code.data[pc - code.addr:]
	rz_analysis_op_init(op)
	return rz_analysis_op(debug.analysis, op, pc, raw_data(rest), u64(len(rest)), {}) >= 1
}

// Runs code at the program counter and returns the value of the register A0.
// The memory of the code is always restored, that of the stack and the registers
// only if restore is not 0.
@(export)
rz_debug_execute :: proc "c" (debug: ^Debug, code: [^]u8, length: c.int, restore: c.int) -> u64 {
	if rz_debug_is_dead(debug) {
		return 0
	}
	// This can replace the register profile and all of its items.
	rz_debug_reg_sync(debug, REGISTERS_GPR, 0)
	pc_item := reg.rz_reg_get_by_role(debug.reg, ROLE_PC)
	if pc_item == nil {
		libc.fprintf(libc.stderr, "rz_debug_execute: Cannot get program counter\n")
		return 0
	}
	sp_item := reg.rz_reg_get_by_role(debug.reg, ROLE_SP)
	registers_size: c.int
	registers := reg.rz_reg_get_bytes(debug.reg, REGISTERS_ANY, &registers_size)
	if registers == nil {
		libc.fprintf(libc.stderr, "Cannot get register arena bytes\n")
		return 0
	}
	defer util.free(registers)
	pc := reg.rz_reg_get_value(debug.reg, pc_item)
	sp := reg.rz_reg_get_value(debug.reg, sp_item)

	size := c.size_t(length)
	old_code := ([^]u8)(util.malloc(size))
	defer util.free(old_code)
	old_stack := ([^]u8)(util.malloc(size))
	defer util.free(old_stack)
	if old_code == nil || old_stack == nil {
		return 0
	}
	iob := &debug.iob
	iob.read_at(iob.io, pc, old_code, size)
	iob.read_at(iob.io, sp, old_stack, size)

	// Keep a breakpoint of the user at the same address.
	end := pc + u64(length)
	has_breakpoint := rz_bp_get_at(debug.bp, end) != nil
	if !has_breakpoint {
		rz_bp_add_sw(debug.bp, end, 0, PERMISSION_EXECUTE)
	}
	iob.write_at(iob.io, pc, code, size)
	rz_debug_continue(debug)
	if !has_breakpoint {
		rz_bp_del(debug.bp, end)
	}
	iob.write_at(iob.io, pc, old_code, size)
	if restore != 0 {
		iob.write_at(iob.io, sp, old_stack, size)
	}

	rz_debug_reg_sync(debug, REGISTERS_GPR, 0)
	result := reg.rz_reg_get_value(debug.reg, reg.rz_reg_get_by_role(debug.reg, ROLE_A0))
	if restore != 0 {
		reg.rz_reg_read_regs(debug.reg, registers, registers_size)
	} else {
		reg.rz_reg_set_value(debug.reg, pc_item, pc)
	}
	rz_debug_reg_sync(debug, REGISTERS_GPR, 1)
	libc.fprintf(libc.stderr, "ra0=0x%08llx\n", c.ulonglong(result))
	return result
}

// Reads a pointer of the target, which has the byte order of the host.
@(private = "file")
read_pointer :: proc "contextless" (debug: ^Debug, addr: u64) -> (value: u64, ok: bool) {
	ok = bool(debug.iob.read_at(debug.iob.io, addr, ([^]u8)(&value), size_of(value)))
	if debug.bits <= BITS_32 {
		value = u64((^[2]u32)(&value)[0])
	}
	return
}

// Returns the addresses where the execution can continue after the instruction.
@(private = "file")
next_addresses :: proc "contextless" (debug: ^Debug, op: ^Analysis_Op, sp: u64) -> (next: [2]u64, count: int) {
	count = 1
	following := op.addr + u64(op.size)
	switch op.type {
	case OP_TYPE_RET:
		link := reg.rz_reg_get_by_role(debug.reg, ROLE_LR)
		returns_with_pop := libc.strcmp(debug.arch, "arm") == 0 && debug.bits <= BITS_32
		if returns_with_pop && op.stackop == OP_STACK_DEC {
			value: u32
			debug.iob.read_at(debug.iob.io, sp - u64(op.stackptr) - 4, ([^]u8)(&value), size_of(value))
			next[0] = u64(value)
		} else if link != nil && link.name != nil {
			next[0] = rz_debug_reg_get(debug, link.name)
		} else {
			next[0], _ = read_pointer(debug, sp)
		}
	case OP_TYPE_CJMP, OP_TYPE_CCALL:
		next = {op.jump, op.fail}
		count = 2
	case OP_TYPE_CALL, OP_TYPE_JMP:
		next[0] = op.jump
	case OP_TYPE_RJMP, OP_TYPE_RCALL:
		next[0] = rz_debug_reg_get(debug, op.reg)
	case OP_TYPE_IRCALL, OP_TYPE_IRJMP:
		next[0] = read_pointer(debug, rz_debug_reg_get(debug, op.reg)) or_else following
	case OP_TYPE_UJMP, OP_TYPE_UCALL, OP_TYPE_MJMP:
		index := rz_debug_reg_get(debug, op.ireg) if op.ireg != nil else 0
		next[0] = read_pointer(debug, index * op.scale + op.disp) or_else following
	case:
		next[0] = following
	}
	return
}

// Steps with software breakpoints at all addresses which can be next.
@(export)
rz_debug_step_soft :: proc "c" (debug: ^Debug) -> c.int {
	is_recoiling := debug.recoil_mode != .None
	if !is_recoiling {
		debug.recoil_mode = .Step
	}
	// Otherwise a session would not record this step and the next one.
	defer if !is_recoiling {
		debug.recoil_mode = .None
	}
	if rz_debug_is_dead(debug) {
		return 0
	}
	pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
	sp := rz_debug_reg_get_by_role(debug, ROLE_SP)
	data: [32]u8
	if debug.iob.read_at == nil || !debug.iob.read_at(debug.iob.io, pc, raw_data(&data), len(data)) {
		return 0
	}

	op: Analysis_Op
	rz_analysis_op_init(&op)
	if rz_analysis_op(debug.analysis, &op, pc, raw_data(&data), len(data), {}) < 1 || op.type == OP_TYPE_ILL {
		rz_analysis_op_fini(&op)
		return 0
	}
	next, count := next_addresses(debug, &op, sp)
	rz_analysis_op_fini(&op)

	align := rz_analysis_archinfo(debug.analysis, ARCHINFO_TEXT_ALIGN)
	is_added: [2]bool
	for &addr, i in next[:count] {
		if align > 1 {
			addr -= addr % u64(align)
		}
		// This fails if the user has a breakpoint there, which must be kept.
		if item := rz_bp_add_sw(debug.bp, addr, 0, PERMISSION_EXECUTE); item != nil {
			item.swstep = true
			is_added[i] = true
		}
	}
	result := resume(debug, 0, true)
	for addr, i in next[:count] {
		if is_added[i] {
			rz_bp_del(debug.bp, addr)
		}
	}
	return result
}

// Steps with the plugin. hit is set to the breakpoint that was hit, or nil.
@(export)
rz_debug_step_hard :: proc "c" (debug: ^Debug, hit: ^^Breakpoint_Item) -> c.int {
	debug.reason.type = .Step
	if rz_debug_is_dead(debug) {
		return 0
	}
	if debug.recoil_mode == .None {
		if !recoil(debug, .Step) {
			return 0
		}
		if debug.recoil_mode == .Step {
			debug.recoil_mode = .None
			return 1
		}
	}
	if debug.cur.step == nil || !debug.cur.step(debug) {
		// recoil() has written them.
		rz_bp_restore(debug.bp, false)
		return 0
	}

	// Only wait for the thread that made the step.
	continues_all := debug.continue_all_threads
	debug.continue_all_threads = false
	reason := rz_debug_wait(debug, hit)
	debug.continue_all_threads = continues_all

	if reason == .Dead || bool(rz_debug_is_dead(debug)) {
		return 0
	}
	if reason != .Breakpoint && reason != .Cond && reason != .Tracepoint {
		rz_bp_restore(debug.bp, false)
	}
	return 0 if reason == .Error else 1
}

@(private = "file")
is_recording :: proc "contextless" (debug: ^Debug) -> bool {
	return debug.session != nil && debug.recoil_mode == .None
}

@(private = "file")
trace_next_instruction :: proc "contextless" (debug: ^Debug) {
	if debug.trace.enabled != 0 {
		rz_debug_trace_pc(debug, rz_debug_reg_get_by_role(debug, ROLE_PC))
	}
}

// Returns the number of steps that were taken, which is less on failure. In the
// past of a session, the steps are taken from its record.
@(export)
rz_debug_step :: proc "c" (debug: ^Debug, steps: c.int) -> c.int {
	if debug == nil || debug.cur == nil || bool(rz_debug_is_dead(debug)) {
		return 0
	}
	count := max(steps, 1)
	taken: c.int
	hit: ^Breakpoint_Item
	debug.reason.type = .Step
	if debug.session != nil && debug.session.cnum != debug.session.maxcnum {
		taken = rz_debug_step_cnum(debug, count)
	}

	for ; taken < count; taken += 1 {
		if is_recording(debug) {
			debug.session.cnum += 1
			debug.session.maxcnum += 1
			debug.session.bp = nil
			if !rz_debug_trace_ins_before(debug) {
				util.rz_log(#procedure, #file, #line, .Error, nil, "debug: trace insert before has failed\n")
			}
		}
		// Otherwise this is a part of a step that is already traced.
		if debug.recoil_mode != .Step {
			trace_next_instruction(debug)
		}
		result := rz_debug_step_soft(debug) if debug.swstep else rz_debug_step_hard(debug, &hit)
		if result == 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "debug: failed to step\n")
			return taken
		}
		if is_recording(debug) {
			if !rz_debug_trace_ins_after(debug) {
				util.rz_log(#procedure, #file, #line, .Error, nil, "debug: trace insert after has failed\n")
			}
			debug.session.reasontype = debug.reason.type
			debug.session.bp = hit
		}
		debug.steps += 1
		if debug.reason.type != .Exit_Pid {
			debug.reason.type = .Step
		}
	}
	return taken
}

// Steps one instruction like rz_debug_step() and passes a signal to the program,
// or none if it is 0. If the program handles it, the step ends in the handler. There
// is a warning if the plugin can not pass the signal with a step.
@(export)
rz_debug_step_kill :: proc "c" (debug: ^Debug, signal: c.int) -> c.int {
	if !util.precondition(debug != nil) {
		return 0
	}
	debug.step_signum = signal
	steps := rz_debug_step(debug, 1)
	if debug.step_signum != 0 {
		debug.step_signum = 0
		if steps != 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"debug: the signal %d is not passed to the program with a step\n",
				signal,
			)
		}
	}
	return steps
}

// Whether the last step ended with a fault of the instruction at pc. Steps do not
// pass signals to the program, so another one would end there again.
@(private = "file")
has_faulted :: proc "contextless" (debug: ^Debug, pc: u64) -> bool {
	if rz_debug_reg_get_by_role(debug, ROLE_PC) != pc {
		return false
	}
	switch util.rz_signal_to_string(debug.reason.signum) {
	case "SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE":
		return true
	}
	return false
}

// Makes one step for a caller that repeats it until some condition, over calls and
// repeated instructions if wanted. Returns false if there is no use to go on, because
// the step has failed or the instruction has raised a fault.
@(export)
rz_debug_step_advance :: proc "c" (debug: ^Debug, over: c.bool) -> c.bool {
	if !util.precondition(debug != nil) {
		return false
	}
	pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
	steps := rz_debug_step_over(debug, 1) if over else rz_debug_step(debug, 1)
	return steps == 1 && !has_faulted(debug, pc)
}

@(private = "file")
step_over_with_plugin :: proc "contextless" (debug: ^Debug, steps: c.int) -> c.int {
	for i in 0 ..< steps {
		if is_recording(debug) {
			debug.session.cnum += 1
			debug.session.maxcnum += 1
			rz_debug_trace_ins_before(debug)
		}
		trace_next_instruction(debug)
		if !debug.cur.step_over(debug) {
			return i
		}
		if is_recording(debug) {
			rz_debug_trace_ins_after(debug)
		}
	}
	return steps
}

@(private = "file")
step_over_op :: proc "contextless" (debug: ^Debug, op: ^Analysis_Op, pc: u64) -> bool {
	// Some analysis plugins only set the size, and others only the address.
	next := op.fail if op.fail != max(u64) else pc + u64(op.size)
	is_repeated := op.prefix & (OP_PREFIX_REP | OP_PREFIX_REPNE | OP_PREFIX_LOCK) != 0
	is_call: bool
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_SWI, OP_TYPE_CALL, OP_TYPE_UCALL:
		is_call = true
	}
	if (is_call || is_repeated) && debug.reason.bp_addr == 0 {
		// All other instructions are executed by rz_debug_step(), which traces them.
		trace_next_instruction(debug)
	}
	if is_call {
		if !continue_until(debug, next, stops_at_breakpoints = true, leaves = true) {
			libc.fprintf(libc.stderr, "Could not step over call @ 0x%llx\n", c.ulonglong(pc))
			return false
		}
		return true
	}
	if is_repeated {
		if !continue_until(debug, next, stops_at_breakpoints = true, leaves = true) {
			libc.fprintf(libc.stderr, "step over failed over rep\n")
			return false
		}
		return true
	}
	return rz_debug_step(debug, 1) == 1
}

// Like rz_debug_step(), but calls and repeated instructions are one step.
@(export)
rz_debug_step_over :: proc "c" (debug: ^Debug, steps: c.int) -> c.int {
	if rz_debug_is_dead(debug) {
		return 0
	}
	count := max(steps, 1)
	if debug.cur != nil && debug.cur.step_over != nil {
		return step_over_with_plugin(debug, count)
	}
	if debug.analysis == nil || debug.reg == nil {
		return 0
	}

	code: Lookahead
	fill_lookahead(debug, &code, rz_debug_reg_get_by_role(debug, ROLE_PC))
	for i in 0 ..< count {
		pc := rz_debug_reg_get_by_role(debug, ROLE_PC)
		op: Analysis_Op
		ok := decode_ahead(debug, &code, pc, &op)
		if ok {
			ok = step_over_op(debug, &op, pc)
		} else {
			libc.fprintf(libc.stderr, "debug-step-over: Decode error at %llx\n", c.ulonglong(pc))
		}
		rz_analysis_op_fini(&op)
		if !ok {
			return i
		}
	}
	return count
}
