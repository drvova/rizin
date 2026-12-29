// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Single steps of the ESIL emulation.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import bin "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Number of bytes which are enough for an instruction.
@(private = "file")
CODE_SIZE :: 32

@(private = "file")
OP_MASK :: arch.OP_MASK_ESIL | arch.OP_MASK_HINT

// Runs the command of a callback with two arguments. Returns whether its result is not 0.
@(export)
rz_core_esil_cmd :: proc "c" (esil: ^arch.Esil, command: cstring, first, second: u64) -> c.bool {
	if util.str_is_empty(command) {
		return false
	}
	core := (^Core)(esil.pcore)
	rz_core_cmdf(core, "%s %lld %lld", command, i64(first), i64(second))
	return core.num.value != 0
}

// Creates the emulator. Returns it and the address where the emulation starts.
@(private = "file")
start_esil :: proc "contextless" (core: ^Core) -> (^arch.Esil, u64) {
	esil := arch.rz_analysis_esil_new(arch.rz_analysis_get_esil_config(core.analysis))
	if esil == nil {
		return nil, max(u64)
	}
	arch.rz_analysis_set_esil(core.analysis, esil)
	esil.cmd = rz_core_esil_cmd
	arch.rz_analysis_esil_setup(esil, core.analysis, core)

	object := bin.rz_bin_cur_object(core.bin)
	entries := bin.rz_bin_object_get_entries(object) if object != nil else nil
	if entries == nil || entries.v.len == 0 {
		return esil, core.offset
	}
	entry := ([^]^bin.Bin_Addr)(entries.v.a)[0]
	info := bin.rz_bin_object_get_info(object)
	return esil, entry.vaddr if info != nil && info.has_va else entry.paddr
}

@(private = "file")
esil_text :: proc "contextless" (op: ^arch.Analysis_Op) -> cstring {
	return cstring(util.rz_strbuf_get(&op.esil))
}

@(private = "file")
is_skipped_by_step_over :: proc "contextless" (type: u32) -> bool {
	switch type {
	case arch.OP_TYPE_SWI, arch.OP_TYPE_UCALL, arch.OP_TYPE_CALL, arch.OP_TYPE_RCALL:
		return true
	case arch.OP_TYPE_JMP, arch.OP_TYPE_RJMP, arch.OP_TYPE_CJMP, arch.OP_TYPE_UJMP:
		return true
	case arch.OP_TYPE_RET, arch.OP_TYPE_CRET:
		return true
	}
	return false
}

// Emulates the instruction in the delay slot. Returns false if it is a branch, which is illegal.
@(private = "file")
step_delay_slot :: proc "contextless" (core: ^Core, esil: ^arch.Esil, addr, slot: u64) -> bool {
	code: [CODE_SIZE]u8
	op: arch.Analysis_Op
	arch.rz_analysis_esil_set_pc(esil, slot)
	io.rz_io_read_at_mapped(core.io, slot, &code[0], len(code))
	arch.rz_analysis_op_init(&op)
	size := arch.rz_analysis_op(core.analysis, &op, slot, &code[0], len(code), OP_MASK)
	if size <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid instruction at 0x%08llx\n", slot)
		arch.rz_analysis_op_fini(&op)
		return true
	}
	switch op.type {
	case arch.OP_TYPE_CJMP, arch.OP_TYPE_JMP, arch.OP_TYPE_CRET, arch.OP_TYPE_RET:
		esil.trap = arch.TRAP_EXEC_ERR
		esil.trap_code = u32(addr)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"core: ESIL: Trap, trying to execute a branch in a delay slot\n",
		)
		arch.rz_analysis_op_fini(&op)
		return false
	}
	text := esil_text(&op)
	if !util.str_is_empty(text) {
		arch.rz_analysis_esil_parse(esil, text)
	}
	arch.rz_analysis_op_fini(&op)
	return true
}

@(private = "file")
Step_Options :: struct {
	until_addr:       u64,
	// Can be nil
	until_expression: cstring,
	is_step_over:     bool,
}

@(private = "file")
Step_Result :: enum {
	// Stopped because of an error, a trap or because the target is reached
	Stopped,
	// The expression to stop at has no value
	No_Value,
	Done,
	Continue,
}

log_no_value :: proc "contextless" (expression: cstring) {
	message := cstring("core: The ESIL expression '%s' has no value\n")
	util.rz_log(#procedure, #file, #line, .Error, nil, message, expression)
}

@(private = "file")
emulate_instruction :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	addr: u64,
	options: Step_Options,
) -> Step_Result {
	reg := arch.rz_analysis_get_reg(core.analysis)
	pc_name := regs.rz_reg_get_name(reg, debug.ROLE_PC)
	esil_config := arch.rz_analysis_get_esil_config(core.analysis)
	code: [CODE_SIZE]u8
	io.rz_io_read_at_mapped(core.io, addr, &code[0], len(code))
	size := arch.rz_analysis_op(core.analysis, op, addr, &code[0], len(code), OP_MASK)
	// The decoder can replace it
	esil := arch.rz_analysis_get_esil(core.analysis)
	if op.size < 1 || size < 1 {
		arch.rz_analysis_esil_call_cmd(esil, esil.config.cmd_trap, addr, arch.TRAP_INVALID)
		if esil_config.breakoninvalid {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: esil: Stopped execution in an invalid instruction (see e??esil.breakoninvalid)\n",
			)
			return .Stopped
		}
		// Never step backwards
		op.size = 1
	}
	next := addr + u64(op.size)
	if options.is_step_over && is_skipped_by_step_over(op.type) {
		if addr == options.until_addr {
			return .Stopped
		}
		regs.rz_reg_setv(reg, "PC", op.addr + u64(op.size))
		return .Done
	}
	regs.rz_reg_setv(reg, pc_name, next)
	result := Step_Result.Stopped
	if size != 0 {
		arch.rz_analysis_esil_set_pc(esil, addr)
		text := esil_text(op)
		if core.dbg.trace.enabled != 0 {
			// The trace runs the expression on the registers of the emulation
			debug_reg := core.dbg.reg
			core.dbg.reg = reg
			debug.rz_debug_trace_op(core.dbg, (^debug.Analysis_Op)(op))
			core.dbg.reg = debug_reg
		} else if !util.str_is_empty(text) {
			arch.rz_analysis_esil_parse(esil, text)
			arch.rz_analysis_esil_stack_free(esil)
		}
		// A conditional jump which is not taken has no delay
		is_not_taken := op.type == arch.OP_TYPE_CJMP && regs.rz_reg_getv(reg, pc_name) == next
		if op.delay != 0 && !is_not_taken && !step_delay_slot(core, esil, addr, next) {
			return .Done
		}
		result = .Done
	}

	pc := regs.rz_reg_getv(reg, pc_name)
	alignment := i32(arch.rz_analysis_get_pc_align(core.analysis))
	if alignment > 1 {
		pc -= pc % u64(alignment)
		regs.rz_reg_setv(reg, pc_name, pc)
	}
	follow := i64(config.rz_config_get_i(core.config, "dbg.follow"))
	if follow > 0 && (pc < core.offset || pc >= core.offset + u64(follow)) {
		rz_core_seek_to_register(core, "PC", false)
	}
	if debug.rz_bp_get_at(core.dbg.bp, pc) != nil {
		cons.rz_cons_printf(core.cons, "[ESIL] hit breakpoint at 0x%llx\n", pc)
		return .Stopped
	}
	if options.until_addr != max(u64) {
		return .Stopped if pc == options.until_addr else .Continue
	}
	if esil.trap != 0 {
		if esil.config.verbose != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "core: TRAP\n")
		}
		return .Stopped
	}
	if options.until_expression != nil {
		condition := arch.rz_analysis_esil_condition(esil, options.until_expression)
		if condition < 0 {
			log_no_value(options.until_expression)
			return .No_Value
		}
		if condition == 0 {
			return .Continue
		}
		if esil.config.verbose != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "core: ESIL BREAK!\n")
		}
		return .Stopped
	}
	return result
}

// Emulates one instruction, or as many as needed until the address or until the expression is true.
// previous_addr gets the address of the last emulated instruction. Returns 0 if the emulation
// stopped, 1 if it can go on, -1 if the expression has no value.
@(export)
rz_core_esil_step :: proc "c" (
	core: ^Core,
	until_addr: u64,
	until_expression: cstring,
	previous_addr: ^u64,
	step_over: c.bool,
) -> c.int {
	registers := arch.rz_analysis_get_reg(core.analysis)
	if regs.rz_reg_get_name(registers, debug.ROLE_PC) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: esil: The architecture has no program counter\n",
		)
		return 0
	}
	esil_config := arch.rz_analysis_get_esil_config(core.analysis)
	timeout := esil_config.timeout_sec
	start_time := util.rz_time_now_mono() if timeout > 0 else 0
	addr: u64
	result := Step_Result.Continue
	util.rz_interrupt_break_push(core.intr, nil, nil)
	for result == .Continue {
		if util.rz_interrupt_is_breaked(core.intr) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"core: esil: emulation interrupted at 0x%08llx\n",
				addr,
			)
			result = .Stopped
			break
		}
		// 2^20 microseconds are close enough to a second
		if timeout > 0 && (util.rz_time_now_mono() - start_time) >> 20 >= timeout {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "core: esil: timeout exceeded.\n")
			result = .Stopped
			break
		}
		esil := arch.rz_analysis_get_esil(core.analysis)
		if esil == nil {
			esil, addr = start_esil(core)
			if esil == nil {
				result = .Stopped
				break
			}
		} else {
			reg := arch.rz_analysis_get_reg(core.analysis)
			esil.trap = arch.TRAP_NONE
			addr = regs.rz_reg_getv(reg, regs.rz_reg_get_name(reg, debug.ROLE_PC))
		}
		if previous_addr != nil {
			previous_addr^ = addr
		}
		if esil.config.exectrap && !io.rz_io_is_valid_offset(core.io, addr, io.PERM_X) {
			esil.trap = arch.TRAP_EXEC_ERR
			esil.trap_code = u32(addr)
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: esil: Trap, trying to execute on non-executable memory\n",
			)
			result = .Done
			break
		}
		arch.rz_asm_set_pc(core.rasm, addr)
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		options := Step_Options{until_addr, until_expression, bool(step_over)}
		result = emulate_instruction(core, &op, addr, options)
		arch.rz_analysis_op_fini(&op)
	}
	util.rz_interrupt_break_pop(core.intr)
	#partial switch result {
	case .Done:
		return 1
	case .No_Value:
		return -1
	}
	return 0
}

// Restores the state before the last step of the trace. Returns 0 if there is none.
@(export)
rz_core_esil_step_back :: proc "c" (core: ^Core) -> c.int {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil || esil.trace == nil || esil.trace.idx <= 0 {
		return 0
	}
	arch.rz_analysis_esil_trace_restore(esil, esil.trace.idx - 1)
	rz_core_reg_update_flags(core)
	return 1
}

// Goes back in the trace to the previous breakpoint, or to the start if there is none.
@(export)
rz_core_esil_continue_back :: proc "c" (core: ^Core) -> c.bool {
	esil := arch.rz_analysis_get_esil(core.analysis)
	if esil == nil || esil.trace == nil {
		return false
	}
	trace := esil.trace
	if trace.idx == 0 {
		return true
	}
	item := regs.rz_reg_get(arch.rz_analysis_get_reg(core.analysis), "PC", c.int(regs.Register_Type.Any))
	if item == nil {
		return false
	}
	key := u64(i64(item.offset | item.arena << 16))
	changes := (^util.Vector)(util.ht_up_find(trace.registers, key, nil))
	if changes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "failed to find PC change vector\n")
		return false
	}
	target: c.int
	#reverse for change in ([^]arch.Esil_Reg_Change)(changes.a)[:changes.len] {
		if change.idx >= trace.idx || debug.rz_bp_get_in(core.dbg.bp, change.data, io.PERM_X) == nil {
			continue
		}
		target = change.idx
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"core: hit breakpoint at: 0x%llx idx: %d\n",
			change.data,
			change.idx,
		)
		break
	}
	arch.rz_analysis_esil_trace_restore(esil, target)
	rz_core_reg_update_flags(core)
	return true
}

// Prints the stack from its top. Returns false if it is empty.
@(export)
rz_core_esil_dumpstack :: proc "c" (esil: ^arch.Esil, console: ^cons.Cons) -> c.bool {
	if !util.precondition(esil != nil && console != nil) {
		return false
	}
	if esil.trap != 0 {
		cons.rz_cons_printf(
			console,
			"ESIL TRAP type %d code 0x%08x %s\n",
			esil.trap,
			esil.trap_code,
			arch.rz_analysis_esil_trapstr(esil.trap),
		)
	}
	if esil.stackptr < 1 {
		return false
	}
	#reverse for text in esil.stack[:esil.stackptr] {
		cons.rz_cons_printf(console, "%s\n", text)
	}
	return true
}

rz_core_debug_esil_watch_print :: proc "c" (dbg: ^debug.Debug, state: ^Command_Output) {
	list := debug.rz_debug_esil_watch_list(dbg)
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		"sss",
		cstring("permissions"),
		cstring("kind"),
		cstring("expression"),
	)
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		watchpoint := (^debug.Esil_Watchpoint)(node.val)
		permissions := util.rz_str_rwx_i(watchpoint.rwx)
		kind: cstring = "reg" if watchpoint.dev == 'r' else "mem"
		#partial switch state.mode {
		case .Json:
			util.pj_o(state.d.pj)
			util.pj_ks(state.d.pj, "permissions", permissions)
			util.pj_ks(state.d.pj, "kind", kind)
			util.pj_ks(state.d.pj, "expression", watchpoint.expr)
			util.pj_end(state.d.pj)
		case .Table:
			util.rz_table_add_rowf(state.d.t, "sss", permissions, kind, watchpoint.expr)
		case .Standard:
			cons.rz_cons_printf(
				(^cons.Cons)(dbg.cons),
				"%s %c %s\n",
				permissions,
				watchpoint.dev,
				watchpoint.expr,
			)
		case:
			util.warn_if_reached()
		}
	}
	rz_cmd_state_output_array_end(state)
}

// Steps over a call by running until it returns.
@(export)
rz_core_analysis_esil_step_over :: proc "c" (core: ^Core) {
	reg := arch.rz_analysis_get_reg(core.analysis)
	addr := regs.rz_reg_getv(reg, regs.rz_reg_get_name(reg, debug.ROLE_PC))
	op := rz_core_analysis_op(core, addr, arch.OP_MASK_BASIC | arch.OP_MASK_HINT)
	until_addr := max(u64)
	if op != nil && op.type == arch.OP_TYPE_CALL {
		until_addr = op.addr + u64(op.size)
	}
	rz_core_esil_step(core, until_addr, nil, nil, false)
	arch.rz_analysis_op_free(op)
	rz_core_reg_update_flags(core)
}

rz_core_analysis_esil_step_over_until :: proc "c" (core: ^Core, addr: u64) {
	rz_core_esil_step(core, addr, nil, nil, true)
	rz_core_reg_update_flags(core)
}

// Returns false if the expression has no value.
rz_core_analysis_esil_step_over_untilexpr :: proc "c" (core: ^Core, expression: cstring) -> c.bool {
	result := rz_core_esil_step(core, max(u64), expression, nil, true)
	rz_core_reg_update_flags(core)
	return result >= 0
}
