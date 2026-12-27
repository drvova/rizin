// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dbt for the frames of the stack.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
BACKTRACE_COLUMNS :: "dxxdss"

@(private = "file")
print_backtrace_entry :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	entry: ^debug.Backtrace,
	index: c.int,
) {
	frame := entry.frame
	#partial switch state.mode {
	case .Standard:
		name := entry.fcn.name if entry.fcn != nil else "??"
		separator := cstring("  ") if entry.flagdesc != nil else ""
		separator2 := cstring(" ") if entry.flagdesc2 != nil else ""
		cons.rz_cons_printf(
			core.cons,
			"%d  %s sp: %s  %-5d[%s]%s%s%s%s\n",
			index,
			entry.pcstr,
			entry.spstr,
			frame.size,
			name,
			separator,
			text_or_empty(entry.flagdesc),
			separator2,
			text_or_empty(entry.flagdesc2),
		)
	case .Quiet:
		cons.rz_cons_printf(core.cons, "%s\n", entry.pcstr)
	case .Json:
		json := state.d.pj
		util.pj_o(json)
		util.pj_ki(json, "idx", index)
		util.pj_kn(json, "pc", frame.addr)
		util.pj_kn(json, "sp", frame.sp)
		util.pj_ki(json, "frame_size", frame.size)
		util.pj_ks(json, "fname", entry.fcn.name if entry.fcn != nil else "")
		util.pj_ks(json, "desc", entry.desc)
		util.pj_end(json)
	case .Table:
		name := entry.fcn.name if entry.fcn != nil else ""
		util.rz_table_add_rowf(
			state.d.t,
			BACKTRACE_COLUMNS,
			index,
			frame.addr,
			frame.sp,
			frame.size,
			name,
			entry.desc,
		)
	}
}

// dbt
@(export)
rz_cmd_debug_display_bt_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	entries := rz_core_debug_backtraces(core)
	if entries == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to find debug backtrace frames\n")
		return .Error
	}
	defer util.rz_list_free(entries)
	rz_cmd_state_output_array_start(state)
	rz_cmd_state_output_set_columnsf(
		state,
		BACKTRACE_COLUMNS,
		cstring("idx"),
		cstring("pc"),
		cstring("sp"),
		cstring("frame_size"),
		cstring("fname"),
		cstring("desc"),
	)
	index: c.int
	for node := entries.head; node != nil; node = node.next {
		print_backtrace_entry(core, state, (^debug.Backtrace)(node.val), index)
		index += 1
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

// The caller owns the result, a list of ^debug.Debug_Frame. Logs an error if it is nil.
@(private = "file")
read_frames :: proc "contextless" (core: ^Core) -> ^util.List {
	frames := debug.rz_debug_frames(core.dbg, max(u64))
	if frames == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unable to find debug backtrace frames\n")
	}
	return frames
}

// dbt=: the addresses of the frames, or their base pointers (b) or stack pointers (s)
@(export)
rz_cmd_debug_display_bt_oneline_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	frames := read_frames(core)
	if frames == nil {
		return .Error
	}
	defer util.rz_list_free(frames)
	selection := argv[1] if argc > 1 else ""
	for node := frames.tail; node != nil; node = node.prev {
		if node != frames.tail {
			cons.rz_cons_strcat(core.cons, " ")
		}
		frame := (^debug.Debug_Frame)(node.val)
		value := frame.addr
		switch selection {
		case "b":
			value = frame.bp
		case "s":
			value = frame.sp
		}
		cons.rz_cons_printf(core.cons, "0x%08llx", value)
	}
	cons.rz_cons_newline(core.cons)
	return .Ok
}

// The registers which select a frame, with their current values.
@(private = "file")
Frame_Registers :: struct {
	registers:                    ^regs.Reg,
	stack_name, base_name:        cstring,
	stack_pointer, base_pointer:  u64,
}

@(private = "file")
read_frame_registers :: proc "contextless" (core: ^Core) -> (current: Frame_Registers) {
	registers := arch.rz_analysis_get_reg(core.analysis)
	current.registers = registers
	current.stack_name = regs.rz_reg_get_name(registers, debug.ROLE_SP)
	current.base_name = regs.rz_reg_get_name(registers, debug.ROLE_BP)
	if current.stack_name == nil {
		current.stack_name = "SP"
	}
	if current.base_name == nil {
		current.base_name = "BP"
	}
	current.stack_pointer = regs.rz_reg_getv(registers, current.stack_name)
	current.base_pointer = regs.rz_reg_getv(registers, current.base_name)
	return
}

// The pointers of a frame, or the current ones if it does not know them.
@(private = "file")
frame_pointers :: proc "contextless" (
	current: Frame_Registers,
	frame: ^debug.Debug_Frame,
) -> (stack_pointer, base_pointer: u64) {
	stack_pointer = frame.sp if frame.sp != 0 else current.stack_pointer
	base_pointer = frame.bp if frame.bp != 0 else current.base_pointer
	return
}

@(private = "file")
write_frame_registers :: proc "contextless" (current: Frame_Registers, stack_pointer, base_pointer: u64) {
	regs.rz_reg_setv(current.registers, current.base_name, base_pointer)
	regs.rz_reg_setv(current.registers, current.stack_name, stack_pointer)
}

@(private = "file")
print_frame_variables :: proc "contextless" (core: ^Core, frame: ^debug.Debug_Frame, index: c.int) {
	flag_text := rz_core_addr_get_flag_offset(core.flags, frame.addr)
	defer util.free(rawptr(flag_text))
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, frame.addr, 0)
	name := fcn.name if fcn != nil else "??"
	cons.rz_cons_printf(
		core.cons,
		"%d  0x%08llx sp: 0x%08llx %-5d[%s]  %s\n",
		index,
		frame.addr,
		frame.sp,
		frame.size,
		name,
		text_or_empty(flag_text),
	)
	if fcn == nil {
		return
	}
	cons.rz_cons_push(core.cons)
	variables := rz_core_analysis_all_vars_display(core, fcn, true)
	cons.rz_cons_pop(core.cons)
	defer util.free(rawptr(variables))
	cons.rz_cons_strcat(core.cons, text_or_empty(variables))
}

// dbtv
@(export)
rz_cmd_debug_display_bt_local_vars_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	frames := read_frames(core)
	if frames == nil {
		return .Error
	}
	defer util.rz_list_free(frames)
	// The variables are read relative to the registers
	current := read_frame_registers(core)
	index: c.int
	for node := frames.head; node != nil; node = node.next {
		frame := (^debug.Debug_Frame)(node.val)
		write_frame_registers(current, frame_pointers(current, frame))
		print_frame_variables(core, frame, index)
		index += 1
	}
	write_frame_registers(current, current.stack_pointer, current.base_pointer)
	return .Ok
}

// dbta
@(export)
rz_cmd_debug_display_bt_ascii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	frames := read_frames(core)
	if frames == nil {
		return .Error
	}
	defer util.rz_list_free(frames)
	current := read_frame_registers(core)
	stack_from, stack_to := max(u64), max(u64)
	if stack := debug.rz_debug_map_get(core.dbg, current.stack_pointer); stack != nil {
		stack_from, stack_to = stack.addr, stack.addr_end
	}
	cons.rz_cons_printf(core.cons, "0x%016llx  STACK END  ^^^\n", stack_from)
	cons.rz_cons_printf(
		core.cons,
		"0x%016llx  STACK POINTER: %s\n",
		current.stack_pointer,
		current.stack_name,
	)
	cons.rz_cons_printf(core.cons, "                    .------------------------.\n")
	index: c.int
	for node := frames.head; node != nil; node = node.next {
		frame := (^debug.Debug_Frame)(node.val)
		stack_pointer, base_pointer := frame_pointers(current, frame)
		title := util.rz_str_newf("[frame %d]", index)
		cons.rz_cons_printf(
			core.cons,
			"0x%016llx  |%4s    %10s      | ; size %lld\n",
			stack_pointer,
			current.stack_name,
			title,
			i64(stack_pointer - base_pointer),
		)
		util.free(rawptr(title))
		cons.rz_cons_printf(core.cons, "                    |            ...         |\n")
		cons.rz_cons_printf(
			core.cons,
			"0x%016llx  |%4s 0x%016llx | ; return address\n",
			base_pointer,
			current.base_name,
			frame.addr,
		)
		cons.rz_cons_printf(core.cons, "                    )------------------------(\n")
		index += 1
	}
	cons.rz_cons_printf(core.cons, "                    |           ...          |\n")
	cons.rz_cons_printf(core.cons, "                    `------------------------'\n")
	cons.rz_cons_printf(core.cons, "0x%016llx  STACK BOTTOM\n", stack_to)
	return .Ok
}
