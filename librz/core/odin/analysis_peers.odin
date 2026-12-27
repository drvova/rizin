// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of the modules which are ported at the same time.
package rz_core

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Gets or sets the registers of a process.
Register_Sync :: proc "c" (core: ^Core, type: regs.Register_Type, write: c.bool) -> c.bool

@(default_calling_convention = "c")
foreign _ {
	rz_core_cmd_help :: proc(core: ^Core, help: [^]cstring) ---
	rz_core_debug_step_until_optype :: proc(core: ^Core, op_types: ^util.List) -> c.bool ---
	rz_core_disassemble_instr :: proc(core: ^Core, addr: u64, count: c.int) -> cstring ---
	rz_core_flag_describe_str :: proc(core: ^Core, addr: u64, is_strict: c.bool) -> cstring ---
	rz_reg_arenas_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_reg_arenas_hexdump_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_arenas_pop_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_arenas_push_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_arenas_stack_size_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_arenas_swap_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_arenas_write_hex_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_arenas_zero_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_cc_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_cond_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_flags_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring, unset: c.bool) -> Command_Status ---
	rz_reg_profile_comments_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_reg_profile_gdb_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_profile_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_reg_profile_open_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_reg_roles_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_reg_types_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_regs_args_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_regs_columns_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_regs_diff_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_regs_fpu_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_regs_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_regs_prev_handler :: proc(core: ^Core, registers: ^regs.Reg, argc: c.int, argv: [^]cstring, state: ^Command_Output) -> Command_Status ---
	rz_regs_references_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status ---
	rz_regs_valgroup_handler :: proc(core: ^Core, registers: ^regs.Reg, sync: Register_Sync, argc: c.int, argv: [^]cstring) -> Command_Status ---
	rz_core_search_preludes :: proc(core: ^Core, logs: c.bool) -> c.int ---
}
