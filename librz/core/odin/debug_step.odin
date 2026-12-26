// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Steps and continuation of the debugged program or, without one, of the emulation.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cmd/cmd_debug.c
	rz_core_static_debug_stop :: proc(user: rawptr) ---
	// cmd/cmd_seek.c
	rz_core_seek_to_register :: proc(core: ^Core, name: cstring, is_silent: c.bool) -> c.bool ---
}

@(private = "file")
GENERAL_REGISTERS :: c.int(regs.Register_Type.Gpr)

@(private = "file")
MAX_STEPS_UNTIL_FRAME :: 200000

// Enough bytes for an instruction, or for a packet of instructions.
@(private = "file")
CODE_SIZE :: 64

// Whether there is a debugged program, equivalent to cfg.debug.
@(export)
rz_core_is_debug :: proc "c" (core: ^Core) -> c.bool {
	return core.bin.is_debugger != 0
}

@(private = "file")
is_x86_call :: proc "contextless" (dbg: ^debug.Debug, addr: u64) -> bool {
	code: [3]u8
	dbg.iob.read_at(dbg.iob.io, addr, &code[0], len(code))
	position := 0
	switch code[0] {
	case 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65:
		// Segment override prefix
		position = 1
	}
	// For 0xff, bits 4 and 5 of the next byte select the call
	opcode, operand := code[position], code[position + 1]
	return opcode == 0xe8 || (opcode == 0xff && operand & 0x30 == 0x10)
}

@(private = "file")
is_x86_return :: proc "contextless" (dbg: ^debug.Debug, addr: u64) -> bool {
	code: [1]u8
	dbg.iob.read_at(dbg.iob.io, addr, &code[0], len(code))
	switch code[0] {
	case 0xc2, 0xc3, 0xca, 0xcb:
		return true
	}
	return false
}

@(export)
rz_core_debug_step_one :: proc "c" (core: ^Core, count: c.int) -> c.bool {
	if !rz_core_is_debug(core) {
		for _ in 0 ..< max(1, count) {
			rz_core_esil_step(core, max(u64), nil, nil, false)
			rz_core_reg_update_flags(core)
		}
		return true
	}
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	// The BSD systems need the registers for a step
	debug.rz_debug_reg_sync(core.dbg, GENERAL_REGISTERS, 0)
	debug.rz_debug_trace_pc(core.dbg, debug.rz_debug_reg_get(core.dbg, "PC"))
	ok := debug.rz_debug_step(core.dbg, count) != 0
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: failed to step\n")
		core.break_loop = true
	}
	rz_core_reg_update_flags(core)
	return c.bool(ok)
}

@(export)
rz_core_debug_continue :: proc "c" (core: ^Core) {
	if !rz_core_is_debug(core) {
		rz_core_esil_step(core, max(u64), "0", nil, false)
		rz_core_reg_update_flags(core)
		return
	}
	util.rz_interrupt_break_push(core.intr, rz_core_static_debug_stop, core.dbg)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	when ODIN_OS == .Linux {
		core.dbg.continue_all_threads = true
	}
	debug.rz_debug_continue(core.dbg)
	rz_core_reg_update_flags(core)
	util.rz_interrupt_break_pop(core.intr)
	rz_core_dbg_follow_seek_register(core)
}

@(private = "file")
free_frame :: proc "c" (frame: rawptr) {
	util.free(frame)
}

// Steps until the address and records the frames of the calls.
@(private = "file")
trace_until :: proc "contextless" (core: ^Core, addr: u64) {
	dbg := core.dbg
	util.rz_interrupt_break_push(core.intr, nil, nil)
	util.rz_list_free(dbg.call_frames)
	dbg.call_frames = util.rz_list_newf(free_frame)
	debug.rz_debug_reg_sync(dbg, GENERAL_REGISTERS, 0)
	previous_stack := debug.rz_debug_reg_get_by_role(dbg, debug.ROLE_SP)
	was_call, was_return := false, false
	when arch.BUILD_DEBUG {
		level: c.long
		steps: c.ulong
		previous_pc := max(u64)
	}
	for {
		debug.rz_debug_reg_sync(dbg, GENERAL_REGISTERS, 0)
		pc := debug.rz_debug_reg_get_by_role(dbg, debug.ROLE_PC)
		if was_call {
			return_addr: u32le
			stack := debug.rz_debug_reg_get_by_role(dbg, debug.ROLE_SP)
			dbg.iob.read_at(dbg.iob.io, stack, ([^]u8)(&return_addr), size_of(return_addr))
			frame := (^debug.Debug_Frame)(util.calloc(1, size_of(debug.Debug_Frame)))
			frame.addr = u64(return_addr)
			frame.size = c.int(previous_stack - stack)
			frame.sp = stack
			frame.bp = previous_stack
			util.rz_list_prepend(dbg.call_frames, frame)
			when arch.BUILD_DEBUG {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					"%ld Call from 0x%08llx to 0x%08llx ret 0x%08x\n",
					level,
					previous_pc,
					pc,
					u32(return_addr),
				)
				level += 1
			}
			previous_stack = stack
		} else if was_return {
			// A jump with a return instruction does not leave a frame
			first := dbg.call_frames.head
			is_jump := first != nil && (^debug.Debug_Frame)(first.val).addr != pc
			if !is_jump {
				util.free(util.rz_list_pop_head(dbg.call_frames))
			}
			when arch.BUILD_DEBUG {
				if is_jump {
					util.rz_log(#procedure, #file, #line, .Debug, nil, "*")
				} else {
					util.rz_log(#procedure, #file, #line, .Debug, nil, "%ld", level)
					level -= 1
				}
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Debug,
					nil,
					" Ret from 0x%08llx to 0x%08llx\n",
					previous_pc,
					pc,
				)
			}
		}
		when arch.BUILD_DEBUG {
			if steps % 500 == 0 || pc == addr {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "At 0x%08llx after %lu steps\n", pc, steps)
			}
			steps += 1
		}
		if util.rz_interrupt_is_breaked(core.intr) || debug.rz_debug_is_dead(dbg) || pc == addr {
			break
		}
		was_call = is_x86_call(dbg, pc)
		was_return = !was_call && is_x86_return(dbg, pc)
		when arch.BUILD_DEBUG {
			if was_call || was_return {
				previous_pc = pc
			}
		}
		debug.rz_debug_step(dbg, 1)
	}
	rz_core_reg_update_flags(core)
	util.rz_interrupt_break_pop(core.intr)
}

@(export)
rz_core_debug_continue_until :: proc "c" (core: ^Core, addr: u64) -> c.bool {
	dbg := core.dbg
	is_x86 := dbg.arch != nil && dbg.arch == "x86" && dbg.bits == debug.BITS_32
	if is_x86 && dbg.btalgo == "trace" {
		trace_until(core, addr)
		return true
	}
	when arch.BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Continue until 0x%08llx\n", addr)
	}
	regs.rz_reg_arena_swap(dbg.reg, 1)
	if debug.rz_bp_add_sw(dbg.bp, addr, 0, io.PERM_X) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot set breakpoint for continuing until 0x%08llx\n",
			addr,
		)
		return false
	}
	if debug.rz_debug_is_dead(dbg) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot continue, run ood?\n")
	} else {
		debug.rz_debug_continue(dbg)
		rz_core_reg_update_flags(core)
	}
	debug.rz_bp_del(dbg.bp, addr)
	return true
}

// Returns the address behind the instruction or the packet at the program counter of the VM, or
// max(u64) if it cannot be decoded.
@(private = "file")
fall_through :: proc "contextless" (core: ^Core, vm: ^arch.Analysis_IL_VM) -> u64 {
	code: [CODE_SIZE]u8
	addr := util.rz_bv_to_ut64(vm.vm.pc)
	arch.rz_analysis_get_callbacks(core.analysis).read_at(core.analysis, addr, &code[0], len(code))
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	size := arch.rz_analysis_op(
		core.analysis,
		&op,
		addr,
		&code[0],
		len(code),
		arch.OP_MASK_INSN_PKT,
	)
	next := addr + u64(op.size)
	arch.rz_analysis_op_fini(&op)
	if size < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to decode instruction packet.\n")
		next = max(u64)
	}
	if next == max(u64) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to get fall through address.\n")
	}
	return next
}

// Updates the flags and goes to the program counter of the VM unless it is the expected address.
@(private = "file")
follow_vm :: proc "contextless" (core: ^Core, vm: ^arch.Analysis_IL_VM, expected: u64) {
	rz_core_reg_update_flags(core)
	pc := util.rz_bv_to_ut64(vm.vm.pc)
	if pc != expected {
		rz_core_seek_and_save(core, pc, false)
	}
}

// Executes one instruction, or continues until the cursor.
@(export)
rz_core_debug_single_step_in :: proc "c" (core: ^Core) {
	if rz_core_is_debug(core) {
		if core.print.cur_enabled {
			rz_core_debug_continue_until(core, core.offset)
			core.print.cur_enabled = false
		} else {
			rz_core_debug_step_one(core, 1)
		}
		return
	}
	vm := arch.rz_analysis_get_il_vm(core.analysis)
	if vm == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No RzIL VM initialized! Run aezi\n")
		return
	}
	next := fall_through(core, vm)
	if next != max(u64) {
		rz_core_il_step(core, 1)
		follow_vm(core, vm, next)
	}
}

// Executes one instruction including a called function, or continues until the function returns if
// the cursor is enabled.
@(export)
rz_core_debug_single_step_over :: proc "c" (core: ^Core) {
	if !rz_core_is_debug(core) {
		vm := arch.rz_analysis_get_il_vm(core.analysis)
		if vm == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "No IL VM initialzied.\n")
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to get fall through address.\n")
			return
		}
		next := fall_through(core, vm)
		if next != max(u64) {
			rz_core_il_step_until(core, next)
			follow_vm(core, vm, next)
		}
		return
	}
	use_cache := config.rz_config_get_b(core.config, "io.cache")
	config.rz_config_set_b(core.config, "io.cache", false)
	if core.print.cur_enabled {
		util.rz_interrupt_break_push(core.intr, rz_core_static_debug_stop, core.dbg)
		regs.rz_reg_arena_swap(core.dbg.reg, 1)
		debug.rz_debug_continue_until_optype(core.dbg, arch.OP_TYPE_RET, 1)
		rz_core_reg_update_flags(core)
		util.rz_interrupt_break_pop(core.intr)
		rz_core_dbg_follow_seek_register(core)
		core.print.cur_enabled = false
	} else {
		rz_core_debug_step_over(core, 1)
		rz_core_dbg_follow_seek_register(core)
		rz_core_reg_update_flags(core)
	}
	config.rz_config_set_b(core.config, "io.cache", use_cache)
}

// Steps over calls until the stack pointer is above its current value.
@(export)
rz_core_debug_step_until_frame :: proc "c" (core: ^Core) -> c.bool {
	if !util.precondition(core != nil && core.dbg != nil) {
		return false
	}
	start := debug.rz_debug_reg_get(core.dbg, "SP")
	count := 0
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for !util.rz_interrupt_is_breaked(core.intr) && !debug.rz_debug_is_dead(core.dbg) {
		debug.rz_debug_step_over(core.dbg, 1)
		stack := debug.rz_debug_reg_get(core.dbg, "SP")
		count += 1
		if count > MAX_STEPS_UNTIL_FRAME {
			util.rz_log(#procedure, #file, #line, .Info, nil, "step loop limit exceeded\n")
			break
		}
		if stack > start {
			break
		}
	}
	rz_core_reg_update_flags(core)
	util.rz_interrupt_break_pop(core.intr)
	return true
}

@(export)
rz_core_debug_step_back :: proc "c" (core: ^Core, count: c.int) -> c.bool {
	if !rz_core_is_debug(core) {
		if rz_core_esil_step_back(core) == 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "cannot step back\n")
			return false
		}
		return true
	}
	if core.dbg.session == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "session has not started\n")
		return false
	}
	if debug.rz_debug_step_back(core.dbg, count) < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "stepping back failed\n")
		return false
	}
	rz_core_reg_update_flags(core)
	return true
}

@(private = "file")
add_breakpoint :: proc "contextless" (core: ^Core, addr: u64) -> ^debug.Breakpoint_Item {
	use_hardware := config.rz_config_get_b(core.config, "dbg.hwbp")
	return debug.rz_debug_bp_add(core.dbg, addr, 0, use_hardware, false, 0, nil, 0)
}

// Steps over calls, or skips the instructions if dbg.skipover is set.
@(export)
rz_core_debug_step_over :: proc "c" (core: ^Core, count: c.int) -> c.bool {
	if config.rz_config_get_i(core.config, "dbg.skipover") != 0 {
		rz_core_debug_step_skip(core, count)
		return true
	}
	if !rz_core_is_debug(core) {
		for _ in 0 ..< count {
			rz_core_analysis_esil_step_over(core)
		}
		return true
	}
	addr := debug.rz_debug_reg_get(core.dbg, "PC")
	had_breakpoint := debug.rz_bp_get_at(core.dbg.bp, addr) != nil
	debug.rz_bp_del(core.dbg.bp, addr)
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	debug.rz_debug_step_over(core.dbg, count)
	if had_breakpoint {
		add_breakpoint(core, addr)
	}
	rz_core_reg_update_flags(core)
	return true
}

// Moves the program counter behind the instructions without executing them.
@(export)
rz_core_debug_step_skip :: proc "c" (core: ^Core, count: c.int) -> c.bool {
	addr := debug.rz_debug_reg_get(core.dbg, "PC")
	had_breakpoint := debug.rz_bp_get_at(core.dbg.bp, addr) != nil
	regs.rz_reg_arena_swap(core.dbg.reg, 1)
	for _ in 0 ..< count {
		code: [CODE_SIZE]u8
		op: arch.Analysis_Op
		debug.rz_debug_reg_sync(core.dbg, GENERAL_REGISTERS, 0)
		io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code))
		arch.rz_analysis_op_init(&op)
		arch.rz_analysis_op(core.analysis, &op, addr, &code[0], len(code), arch.OP_MASK_BASIC)
		addr += u64(op.size)
		arch.rz_analysis_op_fini(&op)
	}
	debug.rz_debug_reg_set(core.dbg, "PC", addr)
	regs.rz_reg_setv(arch.rz_analysis_get_reg(core.analysis), "PC", addr)
	rz_core_reg_update_flags(core)
	if had_breakpoint {
		add_breakpoint(core, addr)
	}
	return true
}

// Goes to the program counter if dbg.follow is set and it is further away than that.
@(export)
rz_core_dbg_follow_seek_register :: proc "c" (core: ^Core) {
	follow := config.rz_config_get_i(core.config, "dbg.follow")
	if follow == 0 {
		return
	}
	pc := debug.rz_debug_reg_get(core.dbg, "PC")
	if pc < core.offset || pc >= core.offset + follow {
		rz_core_seek_to_register(core, "PC", false)
	}
}

// Adds a breakpoint at the address, or removes the one which is there.
@(export)
rz_core_debug_breakpoint_toggle :: proc "c" (core: ^Core, addr: u64) {
	if !util.precondition(core != nil && core.dbg != nil) {
		return
	}
	if debug.rz_bp_get_at(core.dbg.bp, addr) != nil {
		debug.rz_bp_del(core.dbg.bp, addr)
	} else if add_breakpoint(core, addr) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot set breakpoint at 0x%llx\n", addr)
	}
	debug.rz_bp_enable(core.dbg.bp, addr, 1, 0)
}
