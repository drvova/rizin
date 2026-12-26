// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_main

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_new :: proc() -> ^core.Core ---
	rz_core_free :: proc(target: ^core.Core) ---
	rz_core_init :: proc(target: ^core.Core) -> c.bool ---
	rz_core_fini :: proc(target: ^core.Core) ---
	rz_core_file_open :: proc(target: ^core.Core, uri: cstring, perm: c.int, address: u64) -> ^core.Core_File ---
	rz_core_file_close :: proc(file: ^core.Core_File) ---
	rz_core_bin_update_arch_bits :: proc(target: ^core.Core) -> c.int ---
	rz_core_bin_apply_config :: proc(target: ^core.Core, file: ^binary.Bin_File) -> c.bool ---
	rz_core_bin_plugins_print :: proc(bin: ^binary.Bin, state: ^core.Command_Output, console: ^cons.Cons) -> core.Command_Status ---
	rz_core_bin_archs_print :: proc(target: ^core.Core, bin: ^binary.Bin, state: ^core.Command_Output) -> c.bool ---
	rz_core_bin_class_as_source_print :: proc(target: ^core.Core, file: ^binary.Bin_File, class_name: cstring) -> c.bool ---
	rz_core_bin_print :: proc(target: ^core.Core, file: ^binary.Bin_File, mask: u32, filter: ^core.Bin_Filter, state: ^core.Command_Output, hashes: ^util.List) -> c.bool ---
	rz_core_asm_plugins_print :: proc(target: ^core.Core, state: ^core.Command_Output, flags: cstring) -> core.Command_Status ---
	rz_core_asm_cpu_plugin_print :: proc(target: ^core.Core, state: ^core.Command_Output, arch: cstring) -> core.Command_Status ---
	rz_core_cpu_descs_print :: proc(target: ^core.Core, plugin: cstring) -> core.Command_Status ---
}
