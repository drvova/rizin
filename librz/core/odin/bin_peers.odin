// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_core

import "core:c"
import binary "rz:bin/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_plugin_add :: proc(core: ^Core, plugin: ^Core_Plugin) -> c.bool ---
	rz_core_plugin_del :: proc(core: ^Core, plugin: ^Core_Plugin) -> c.bool ---
	rz_core_analysis_fcn :: proc(core: ^Core, address, from: u64, reference: c.int, depth: c.int) -> c.int ---
	rz_core_bin_set_by_fd :: proc(core: ^Core, fd: u64) -> c.int ---
	rz_core_bin_apply_all_info :: proc(core: ^Core, file: ^binary.Bin_File) -> c.bool ---
	rz_core_bin_options_init :: proc(core: ^Core, options: ^binary.Bin_Options, fd: c.int, base, address: u64) ---
	rz_core_bin_set_arch_bits :: proc(core: ^Core, name, arch: cstring, bits: u16) -> c.bool ---
	rz_core_bin_update_arch_bits :: proc(core: ^Core) -> c.int ---
	rz_core_bin_raise :: proc(core: ^Core, id: u32) -> c.bool ---
	rz_core_seek :: proc(core: ^Core, address: u64, read_block: c.bool) -> c.bool ---
	rz_core_seek_opt :: proc(core: ^Core, address: u64, read_block, save: c.bool) -> c.bool ---
	rz_core_seek_to_register :: proc(core: ^Core, name: cstring, is_silent: c.bool) -> c.bool ---
	rz_core_block_read :: proc(core: ^Core) -> c.int ---
	rz_core_debug_step_one :: proc(core: ^Core, times: c.int) -> c.bool ---
	rz_core_debug_map_update_flags :: proc(core: ^Core) ---
	rz_core_reg_update_flags :: proc(core: ^Core) ---
	rz_core_setup_debugger :: proc(core: ^Core, backend: cstring, attach: c.bool) -> c.int ---
}
