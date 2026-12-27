// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ara for the emulation and dra for the debugger have in common: the bytes of the
// registers and the stack of their saved states.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
report_unknown_type :: proc "contextless" (name: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "No such register type: \"%s\"\n", name)
}

// The type which the argument at the index names, or the default without this argument.
@(private = "file")
type_argument :: proc "contextless" (
	argc: c.int,
	argv: [^]cstring,
	index: c.int,
	default: regs.Register_Type,
) -> (
	type: regs.Register_Type,
	ok: bool,
) {
	if argc <= index {
		return default, true
	}
	number := regs.rz_reg_type_by_name(argv[index])
	if number < 0 {
		report_unknown_type(argv[index])
		return .Any, false
	}
	return regs.Register_Type(number), true
}

@(private = "file")
print_arena :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	type, index: c.int,
	arena: ^regs.Arena,
	is_current: bool,
) {
	type_name := regs.rz_reg_get_type(type)
	if state.mode != .Json {
		mark := cstring("*") if is_current else cstring(".")
		message := cstring("%s %p %d %d %s %d\n")
		cons.rz_cons_printf(core.cons, message, mark, arena, type, index, type_name, arena.size)
		return
	}
	// The address is of no use for a consumer of JSON
	json := state.d.pj
	util.pj_o(json)
	util.pj_kn(json, "type", u64(type))
	util.pj_ks(json, "type_str", type_name)
	util.pj_kn(json, "index", u64(index))
	util.pj_kn(json, "size", u64(arena.size))
	util.pj_kb(json, "current", c.bool(is_current))
	util.pj_end(json)
}

@(export)
rz_reg_arenas_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	for &set, type in reg.sets {
		index := c.int(0)
		node := regs.first_node(set.pool)
		for arena in regs.next_value(&node, ^regs.Arena) {
			print_arena(core, state, c.int(type), index, arena, arena == set.arena)
			index += 1
		}
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_reg_arenas_push_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !read_registers(core, sync, .Any) {
		return .Error
	}
	regs.rz_reg_arena_push(reg)
	return .Ok if write_registers(core, sync, .Any) else .Error
}

@(export)
rz_reg_arenas_pop_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	regs.rz_reg_arena_pop(reg)
	return .Ok if write_registers(core, sync, .Any) else .Error
}

@(export)
rz_reg_arenas_swap_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !read_registers(core, sync, .Any) {
		return .Error
	}
	regs.rz_reg_arena_swap(reg, 0)
	return .Ok if write_registers(core, sync, .Any) else .Error
}

@(export)
rz_reg_arenas_zero_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	type, ok := type_argument(argc, argv, 1, .Any)
	if !ok {
		return .Error
	}
	regs.rz_reg_arena_zero(reg, c.int(type))
	return .Ok if write_registers(core, sync, type) else .Error
}

@(export)
rz_reg_arenas_hexdump_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	type, ok := type_argument(argc, argv, 1, .Gpr)
	if !ok || !read_registers(core, sync, type) {
		return .Error
	}
	size: c.int
	if data := regs.rz_reg_get_bytes(reg, c.int(type), &size); data != nil {
		rz_core_print_hexdump(core, 0, data, size, 32, 4, 1)
		util.free(data)
	}
	return .Ok
}

@(export)
rz_reg_arenas_stack_size_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	cons.rz_cons_printf(core.cons, "%d\n", c.int(list_length(reg.sets[0].pool)))
	return .Ok
}

// Overwrites the start of the bytes of a type, the general purpose registers by default.
@(export)
rz_reg_arenas_write_hex_handler :: proc "c" (
	core: ^Core,
	reg: ^regs.Reg,
	sync: Register_Sync,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !util.precondition(argc > 1) {
		return .Wrong_Args
	}
	type, ok := type_argument(argc, argv, 2, .Gpr)
	if !ok || !read_registers(core, sync, type) {
		return .Error
	}
	digits := argv[1]
	if util.str_is_empty(digits) {
		return .Error
	}
	data := ([^]u8)(util.malloc(uint(len(digits) + 1) / 2))
	if data == nil {
		return .Error
	}
	defer util.free(data)
	size := util.rz_hex_str2bin(([^]u8)(digits), data)
	if size <= 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid hex string given.\n")
		return .Error
	}
	arena := reg.sets[type].arena
	if arena == nil || arena.bytes == nil {
		// There is nothing to write to, which is fine
		return .Ok
	}
	size = min(size, arena.size)
	copy(arena.bytes[:size], data[:size])
	return .Ok if write_registers(core, sync, type) else .Error
}
