// SPDX-FileCopyrightText: 2009-2024 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of the core which are ported in parallel. This file goes away when they are.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	// creg.c
	rz_core_reg_update_flags :: proc(core: ^Core) ---
	rz_core_reg_default :: proc(core: ^Core) -> ^regs.Reg ---
	rz_core_reg_getv_by_role_or_name :: proc(core: ^Core, name: cstring) -> u64 ---
	rz_core_reg_set_by_role_or_name :: proc(core: ^Core, name: cstring, value: u64) -> c.bool ---
	// cesil.c
	rz_core_esil_step :: proc(core: ^Core, until_addr: u64, until_expression: cstring, previous_addr: ^u64, step_over: c.bool) -> c.int ---
	rz_core_analysis_esil_references_all_functions :: proc(core: ^Core) ---
	rz_core_analysis_esil_init :: proc(core: ^Core) ---
	rz_core_analysis_esil_init_mem :: proc(core: ^Core, name: cstring, addr: u64, size: u32) ---
	rz_core_analysis_esil_init_mem_del :: proc(core: ^Core, name: cstring, addr: u64, size: u32) ---
	// cdebug.c
	rz_core_debug_clear_register_flags :: proc(core: ^Core) ---
	rz_core_is_debug :: proc(core: ^Core) -> c.bool ---

	// core.c
	rz_core_table :: proc(core: ^Core) -> ^util.Table ---
	rz_core_debug_listinfo_to_table :: proc(table: ^util.Table, list: ^util.List, seek, length: u64, width: c.int, va: c.bool) ---
	rz_core_op_analysis :: proc(core: ^Core, addr: u64, mask: c.uint) -> ^arch.Analysis_Op ---
	rz_core_flag_get_by_spaces :: proc(flags: ^flag.Flag, addr: u64) -> ^flag.Flag_Item ---
	rz_core_notify_begin :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) ---
	rz_core_notify_done :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) ---
	rz_core_notify_error :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) ---
	rz_core_editor :: proc(core: ^Core, file, text: cstring) -> cstring ---
	rz_core_getreloc :: proc(core: ^Core, addr: u64, size: c.int) -> ^binary.Bin_Reloc ---
	// task.c
	rz_core_task_yield :: proc(scheduler: ^Task_Scheduler) ---
	// cio.c
	rz_core_seek_arch_bits :: proc(core: ^Core, addr: u64) ---
	// golang.c
	rz_core_analysis_recover_golang_functions :: proc(core: ^Core) -> c.bool ---
	rz_core_analysis_resolve_golang_strings :: proc(core: ^Core) ---
	rz_core_analysis_is_golang_abi0_addr :: proc(core: ^Core, addr: u64) -> c.bool ---
	rz_core_analysis_is_golang_fcn :: proc(core: ^Core, fcn: ^arch.Analysis_Function) -> c.bool ---
	rz_core_analysis_resolve_golang_fcn_strings :: proc(core: ^Core, fcn: ^arch.Analysis_Function) ---
	// cmeta.c
	rz_core_meta_comment_add :: proc(core: ^Core, comment: cstring, addr: u64) ---
	// csearch.c
	rz_core_search_shows_hit_count :: proc(core: ^Core) -> c.bool ---
	// cbin.c
	rz_core_bin_set_string_flag :: proc(core: ^Core, text: cstring, addr: u64, size: u32) -> ^flag.Flag_Item ---
	// seek.c
	rz_core_seek_undo :: proc(core: ^Core) -> c.bool ---
	rz_core_seek :: proc(core: ^Core, addr: u64, read_block: c.bool) -> c.bool ---
	rz_core_seek_and_save :: proc(core: ^Core, addr: u64, read_block: c.bool) -> c.bool ---
	// analysis_objc.c
	rz_core_analysis_objc_refs :: proc(core: ^Core, auto_analysis: c.bool) -> c.bool ---
	rz_core_analysis_objc_stubs :: proc(core: ^Core) ---
	// csign.c
	rz_core_flirt_arch_from_name :: proc(name: cstring) -> u8 ---
	// cplugin.c
	rz_core_plugin_context_get :: proc(core: ^Core, plugin: ^Core_Plugin) -> rawptr ---
}
