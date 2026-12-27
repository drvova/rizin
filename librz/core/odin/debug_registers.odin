// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dr: those of register_*.odin with the registers of the debugged program.
package rz_core

import "core:c"
import debug "rz:debug/odin"
import regs "rz:reg/odin"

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
