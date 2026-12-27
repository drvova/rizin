// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dc, which continue the debugged program.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import util "rz:util/odin"

// Number for rz_debug_continue_syscalls() which stands for all system calls.
@(private = "file")
ALL_SYSCALLS :: "-1"

// Number of a system call. The result is not ok if it is unknown.
@(private = "file")
syscall_number :: proc "contextless" (core: ^Core, text: cstring) -> (number: c.int, ok: bool) {
	number = int_argument(core, text)
	if number == 0 {
		table := arch.rz_analysis_get_syscall(core.analysis)
		if !syscall.rz_syscall_get_num(table, text, &number) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Unknown syscall number\n")
			return
		}
	}
	return number, true
}

// Continues until one of the system calls, separated by spaces, or until any of them if there are
// no names.
@(private = "file")
continue_until_syscalls :: proc "contextless" (core: ^Core, names: cstring) {
	numbers: [^]c.int
	count: c.int
	defer util.free(numbers)
	if util.str_is_empty(names) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Running child until next syscall\n")
	} else {
		words := util.rz_str_dup(names)
		defer util.free(rawptr(words))
		count = util.rz_str_word_set0(([^]u8)(words))
		numbers = ([^]c.int)(util.calloc(uint(count), size_of(c.int)))
		for i in 0 ..< count {
			ok: bool
			numbers[i], ok = syscall_number(core, util.rz_str_word_get0(words, i))
			if !ok {
				return
			}
		}
		cons.rz_cons_printf(core.cons, "Running child until syscalls:")
		for number in numbers[:count] {
			cons.rz_cons_printf(core.cons, "%d ", number)
		}
		cons.rz_cons_newline(core.cons)
	}
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	debug.rz_debug_continue_syscalls(core.dbg, numbers, count)
}

// The end of all commands which continue the program with push_debug_stop().
@(private = "file")
finish_continue :: proc "contextless" (core: ^Core) {
	util.rz_interrupt_break_pop(core.intr)
	rz_core_dbg_follow_seek_register(core)
}

// dc
@(export)
rz_cmd_debug_continue_execution_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	if argc != 2 {
		rz_core_debug_continue(core)
		return .Ok
	}
	previous := core.dbg.pid
	debug.rz_debug_select(core.dbg, int_argument(core, argv[1]), core.dbg.tid)
	rz_core_debug_continue(core)
	debug.rz_debug_select(core.dbg, previous, core.dbg.tid)
	return .Ok
}

// dcb
@(export)
rz_cmd_debug_continue_back_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	if core.dbg.session == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: session has not started\n")
		return .Error
	}
	push_debug_stop(core)
	if !debug.rz_debug_continue_back(core.dbg) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot continue back\n")
		util.rz_interrupt_break_pop(core.intr)
		return .Error
	}
	finish_continue(core)
	return .Ok
}

@(private = "file")
continue_until_type :: proc "contextless" (core: ^Core, type: c.int, step_over: bool) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	debug.rz_debug_continue_until_optype(core.dbg, type, c.int(step_over))
	return .Ok
}

// dcc
@(export)
rz_cmd_debug_continue_call_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return continue_until_type(core, arch.OP_TYPE_CALL, false)
}

// dcco
@(export)
rz_cmd_debug_continue_call_over_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return continue_until_type(core, arch.OP_TYPE_CALL, true)
}

// dcr
@(export)
rz_cmd_debug_continue_ret_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return continue_until_type(core, arch.OP_TYPE_RET, true)
}

// dccu
@(export)
rz_cmd_debug_continue_unknown_call_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	debug.rz_debug_continue_until_optype(core.dbg, arch.OP_TYPE_UCALL, 0)
	return .Ok
}

// dce
@(export)
rz_cmd_debug_continue_exception_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	debug.rz_debug_continue_pass_exception(core.dbg)
	return .Ok
}

// dcf
@(export)
rz_cmd_debug_continue_fork_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	message := cstring("core: Running 'dcs vfork fork clone' behind the scenes...\n")
	util.rz_log(#procedure, #file, #line, .Warn, nil, message)
	continue_until_syscalls(core, "vfork fork clone")
	return .Ok
}

// dck
@(export)
rz_cmd_debug_continue_send_signal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	signal := int_argument(core, argv[1])
	if argc != 3 {
		debug.rz_debug_continue_kill(core.dbg, signal)
		return .Ok
	}
	previous_pid, previous_tid := core.dbg.pid, core.dbg.tid
	pid := int_argument(core, argv[2])
	debug.rz_debug_select(core.dbg, pid, pid)
	debug.rz_debug_continue_kill(core.dbg, signal)
	debug.rz_debug_select(core.dbg, previous_pid, previous_tid)
	return .Ok
}

// dcp
@(export)
rz_cmd_debug_continue_mapped_io_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	trace := core.dbg.trace
	was_enabled := trace.enabled != 0
	trace.enabled = 0
	defer trace.enabled = c.int(was_enabled)
	push_debug_stop(core)
	defer util.rz_interrupt_break_pop(core.intr)
	steps: c.int
	for debug.rz_debug_step(core.dbg, 1) != 0 && !debug.rz_debug_is_dead(core.dbg) {
		debug.rz_debug_reg_sync(core.dbg, c.int(regs.Register_Type.Gpr), 0)
		pc := debug.rz_debug_reg_get(core.dbg, "PC")
		cons.rz_cons_printf(core.cons, " %d %llx\r", steps, pc)
		cons.rz_cons_flush(core.cons)
		steps += 1
		if util.rz_interrupt_is_breaked(core.intr) || io.rz_io_map_get(core.io, pc) != nil {
			break
		}
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

// Size of the instruction, 0 if it cannot be decoded.
@(private = "file")
instruction_size :: proc "contextless" (core: ^Core, addr: u64) -> c.int {
	code: [32]u8
	op: arch.Analysis_Op
	io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code))
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	arch.rz_analysis_op(core.analysis, &op, addr, &code[0], len(code), arch.OP_MASK_BASIC)
	return op.size
}

// Continues with traps on the instructions of the range until the program leaves it.
@(private = "file")
trace_with_traps :: proc "contextless" (core: ^Core, length: u64) {
	from, to := core.offset, core.offset + length
	breakpoints := core.dbg.bp
	cons.rz_cons_printf(core.cons, "Trap tracing 0x%08llx-0x%08llx\n", from, to)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	debug.rz_bp_traptrace_reset(breakpoints, 1)
	debug.rz_bp_traptrace_add(breakpoints, from, to)
	debug.rz_bp_traptrace_enable(breakpoints, 1)
	defer debug.rz_bp_traptrace_enable(breakpoints, 0)
	previous := u64(0)
	for {
		debug.rz_debug_continue(core.dbg)
		addr := debug.rz_debug_reg_get(core.dbg, "PC")
		if addr == 0 {
			cons.rz_cons_printf(core.cons, "pc=0\n")
			return
		}
		if addr == previous {
			cons.rz_cons_printf(core.cons, "pc=opc\n")
			return
		}
		previous = addr
		if debug.rz_bp_traptrace_at(breakpoints, addr, instruction_size(core, addr)) == 0 {
			return
		}
	}
}

// dct
@(export)
rz_cmd_debug_continue_traptrace_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	length := util.rz_num_math_ut64(core.num, argv[1]) if argc > 1 else 0
	if length == 0 {
		debug.rz_bp_traptrace_list(core.dbg.bp)
	} else {
		trace_with_traps(core, length)
	}
	return .Ok
}

// dcs
@(export)
rz_cmd_debug_continue_syscall_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	names := argv[1] if argc > 1 else ""
	continue_until_syscalls(core, ALL_SYSCALLS if names == "*" else names)
	return .Ok
}

// dcu
@(export)
rz_cmd_debug_continue_until_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	push_debug_stop(core)
	defer finish_continue(core)
	addr := util.rz_num_math_ut64(core.num, argv[1])
	util.rz_log(#procedure, #file, #line, .Info, nil, "Continue until 0x%llx\n", addr)
	return debug_status(bool(rz_core_debug_continue_until(core, addr)))
}
