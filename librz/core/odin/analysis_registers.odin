// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ar: those of register_*.odin with the registers of the analysis.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import regs "rz:reg/odin"

@(private = "file")
registers_of :: #force_inline proc "contextless" (core: ^Core) -> ^regs.Reg {
	return arch.rz_analysis_get_reg(core.analysis)
}

@(export)
rz_analysis_regs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_regs_handler(core, registers_of(core), nil, argc, argv, state)
}

@(export)
rz_analysis_regs_columns_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_columns_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_regs_references_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return rz_regs_references_handler(core, registers_of(core), nil, argc, argv, mode)
}

@(export)
rz_analysis_regs_valgroup_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_valgroup_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_arenas_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_arenas_handler(core, registers_of(core), argc, argv, state)
}

@(export)
rz_analysis_reg_arenas_push_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_push_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_arenas_pop_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_pop_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_arenas_swap_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_swap_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_arenas_zero_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_zero_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_arenas_hexdump_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_hexdump_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_arenas_stack_size_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_stack_size_handler(core, registers_of(core), argc, argv)
}

@(export)
rz_analysis_reg_arenas_write_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_arenas_write_hex_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_regs_args_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return rz_regs_args_handler(core, registers_of(core), nil, argc, argv, mode)
}

@(export)
rz_analysis_reg_types_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_types_handler(core, registers_of(core), argc, argv, state)
}

@(export)
rz_analysis_reg_roles_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_roles_handler(core, registers_of(core), argc, argv, state)
}

@(export)
rz_analysis_reg_flags_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_flags_handler(core, registers_of(core), nil, argc, argv, false)
}

@(export)
rz_analysis_reg_flags_unset_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_flags_handler(core, registers_of(core), nil, argc, argv, true)
}

@(export)
rz_analysis_reg_profile_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_profile_handler(core, registers_of(core), argc, argv, state)
}

@(export)
rz_analysis_reg_profile_comments_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_reg_profile_comments_handler(core, registers_of(core), argc, argv, state)
}

@(export)
rz_analysis_reg_profile_open_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_profile_open_handler(core, registers_of(core), argc, argv)
}

@(export)
rz_analysis_reg_profile_gdb_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_profile_gdb_handler(core, registers_of(core), argc, argv)
}

@(export)
rz_analysis_reg_cond_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_cond_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_reg_cc_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_reg_cc_handler(core, registers_of(core), argc, argv)
}

@(export)
rz_analysis_regs_diff_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_diff_handler(core, registers_of(core), nil, argc, argv)
}

@(export)
rz_analysis_regs_prev_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_regs_prev_handler(core, registers_of(core), argc, argv, state)
}

@(export)
rz_analysis_regs_fpu_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_regs_fpu_handler(core, registers_of(core), nil, argc, argv)
}
