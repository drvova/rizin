// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dr: those of register_*.odin with the registers of the debugged program.
package rz_core

import "core:c"
import debug "rz:debug/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
sync_registers :: proc "c" (core: ^Core, type: regs.Register_Type, write: c.bool) -> c.bool {
	return debug.rz_debug_reg_sync(core.dbg, c.int(type), c.int(write))
}

@(export)
rz_debug_regs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_regs_handler(core, core.dbg.reg, sync_registers, argc, argv, state)
}

@(export)
rz_debug_regs_columns_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_columns_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_regs_references_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return rz_regs_references_handler(core, core.dbg.reg, sync_registers, argc, argv, mode)
}

@(export)
rz_debug_regs_valgroup_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_valgroup_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_arenas_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_arenas_handler(core, core.dbg.reg, argc, argv, state)
}

@(export)
rz_debug_reg_arenas_push_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_push_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_arenas_pop_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_pop_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_arenas_swap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_swap_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_arenas_zero_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_zero_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_arenas_hexdump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_hexdump_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_arenas_stack_size_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_stack_size_handler(core, core.dbg.reg, argc, argv)
}

@(export)
rz_debug_reg_arenas_write_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_write_hex_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_regs_args_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return rz_regs_args_handler(core, core.dbg.reg, sync_registers, argc, argv, mode)
}

@(export)
rz_debug_reg_types_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_types_handler(core, core.dbg.reg, argc, argv, state)
}

@(export)
rz_debug_reg_roles_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_roles_handler(core, core.dbg.reg, argc, argv, state)
}

@(export)
rz_debug_reg_flags_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_flags_handler(core, core.dbg.reg, sync_registers, argc, argv, false)
}

@(export)
rz_debug_reg_flags_unset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_flags_handler(core, core.dbg.reg, sync_registers, argc, argv, true)
}

@(export)
rz_debug_reg_profile_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_profile_handler(core, core.dbg.reg, argc, argv, state)
}

@(export)
rz_debug_reg_profile_comments_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_profile_comments_handler(core, core.dbg.reg, argc, argv, state)
}

@(export)
rz_debug_reg_profile_open_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_profile_open_handler(core, core.dbg.reg, argc, argv)
}

@(export)
rz_debug_reg_profile_gdb_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_profile_gdb_handler(core, core.dbg.reg, argc, argv)
}

@(export)
rz_debug_reg_cond_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_cond_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_reg_cc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_cc_handler(core, core.dbg.reg, argc, argv)
}

@(export)
rz_debug_regs_diff_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_diff_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

@(export)
rz_debug_regs_prev_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_regs_prev_handler(core, core.dbg.reg, argc, argv, state)
}

@(export)
rz_debug_regs_fpu_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_fpu_handler(core, core.dbg.reg, sync_registers, argc, argv)
}

// Prints the registers grouped by their values.
@(export)
rz_core_debug_ri :: proc "c" (core: ^Core) {
	items := regs.rz_reg_get_list(core.dbg.reg, c.int(regs.Register_Type.Gpr))
	rz_regs_show_valgroup(core, core.dbg.reg, sync_registers, items)
}

// drx: lists the hardware breakpoints, or sets one
@(export)
rz_debug_drx_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	dbg := core.dbg
	if argc <= 1 {
		debug.rz_debug_reg_sync(dbg, c.int(regs.Register_Type.Drx), 0)
		debug.rz_debug_drx_list(dbg)
		return .Ok
	}
	if argc != 5 {
		return .Wrong_Args
	}
	index := int_argument(core, argv[1])
	addr := util.rz_num_math_ut64(core.num, argv[2])
	length := int_argument(core, argv[3])
	permissions := util.rz_str_rwx(argv[4])
	if length == -1 {
		// Clears the register
		addr, length, permissions = 0, 0, 0
	}
	debug.rz_debug_reg_sync(dbg, c.int(regs.Register_Type.Drx), 0)
	debug.rz_debug_drx_set(dbg, index, addr, length, permissions, 0)
	debug.rz_debug_reg_sync(dbg, c.int(regs.Register_Type.Drx), 1)
	return .Ok
}

// drx-
@(export)
rz_debug_drx_unset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !util.precondition(argc > 1) {
		return .Wrong_Args
	}
	debug.rz_debug_reg_sync(core.dbg, c.int(regs.Register_Type.Drx), 0)
	debug.rz_debug_drx_unset(core.dbg, int_argument(core, argv[1]))
	debug.rz_debug_reg_sync(core.dbg, c.int(regs.Register_Type.Drx), 1)
	return .Ok
}
