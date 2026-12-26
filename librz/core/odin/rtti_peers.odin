// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of other files of rz_core which are ported at the same time. Delete
// this file when they are in the package.
package rz_core

import "core:c"
import arch "rz:arch/odin"

@(default_calling_convention = "c")
foreign _ {
	// canalysis.c
	rz_core_analysis_fcn :: proc(core: ^Core, at, from: u64, reftype, depth: c.int) -> c.int ---
	rz_core_analysis_function_rename :: proc(core: ^Core, addr: u64, name: cstring) -> c.bool ---
	rz_core_analysis_op :: proc(core: ^Core, addr: u64, mask: c.int) -> ^arch.Analysis_Op ---
	rz_core_analysis_refs :: proc(core: ^Core, nbytes: c.size_t) -> c.bool ---

	// cesil.c, cil.c, cio.c
	rz_core_analysis_esil_default :: proc(core: ^Core) ---
	rz_core_analysis_esil_init_mem :: proc(core: ^Core, name: cstring, addr: u64, size: u32) ---
	rz_core_analysis_esil_init_mem_del :: proc(core: ^Core, name: cstring, addr: u64, size: u32) ---
	rz_core_analysis_il_reinit :: proc(core: ^Core) ---
	rz_core_il_step :: proc(core: ^Core, n: u64) -> c.bool ---
	rz_core_write_hexpair :: proc(core: ^Core, addr: u64, pairs: cstring) -> c.int ---

	// core.c, carch.c, cplugin.c, seek.c
	rz_core_get_arch :: proc(core: ^Core) -> cstring ---
	rz_core_notify_begin :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) ---
	rz_core_notify_done :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) ---
	rz_core_notify_error :: proc(core: ^Core, format: cstring, #c_vararg args: ..any) ---
	rz_core_plugin_cmd_desc_group_new :: proc(core: ^Core, name: cstring, cb: Argv_Callback, help, group_help: ^Descriptor_Help) -> ^Command_Descriptor ---
	rz_core_plugin_cmd_desc_remove :: proc(core: ^Core, descriptor: ^Command_Descriptor) -> c.bool ---
	rz_core_seek :: proc(core: ^Core, addr: u64, read_block: c.bool) -> c.bool ---
}
