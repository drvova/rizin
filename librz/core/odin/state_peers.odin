// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"

@(default_calling_convention = "c")
foreign _ {
	rz_core_block_read :: proc(core: ^Core) -> c.int ---
	rz_core_write_at :: proc(core: ^Core, addr: u64, data: [^]u8, length: c.int) -> c.bool ---
	rz_core_file_open :: proc(core: ^Core, file: cstring, flags: c.int, loadaddr: u64) -> ^Core_File ---
	rz_core_file_close_fd :: proc(core: ^Core, fd: c.int) -> c.bool ---
	rz_core_bin_load :: proc(core: ^Core, file: cstring, base_address: u64) -> c.bool ---
	rz_core_analysis_cc_init :: proc(core: ^Core) ---
	rz_core_analysis_type_init :: proc(core: ^Core) ---
	rz_core_reg_default :: proc(core: ^Core) -> ^reg.Reg ---
	rz_core_reg_getv_by_role_or_name :: proc(core: ^Core, name: cstring) -> u64 ---
	rz_core_analysis_address :: proc(core: ^Core, addr: u64) -> u64 ---
	rz_core_debug_print_status :: proc(core: ^Core) ---
	rz_core_bin_apply_info :: proc(core: ^Core, file: ^binary.Bin_File, mask: u32) -> c.bool ---
	rz_core_seek_arch_bits :: proc(core: ^Core, addr: u64) ---
	rz_core_arch_bits_at :: proc(core: ^Core, addr: u64, bits: ^c.int, arch: ^cstring) ---
	rz_core_cmpwatch_free :: proc(watcher: rawptr) ---
	rz_core_file_free :: proc(file: ^Core_File) ---
	rz_core_file_io_desc_closed :: proc(core: ^Core, descriptor: ^io.Descriptor) ---
	rz_core_file_io_map_deleted :: proc(core: ^Core, mapped: ^io.Map) ---
	rz_core_file_bin_file_deleted :: proc(core: ^Core, file: ^binary.Bin_File) ---
	rz_core_vfile_bin_file_deleted :: proc(core: ^Core, file: ^binary.Bin_File) ---
	rz_core_vfile_bin_object_replaced :: proc(core: ^Core, file: ^binary.Bin_File) ---
	rz_core_is_debug :: proc(core: ^Core) -> c.bool ---
	rz_core_loadlibs_init :: proc(core: ^Core) ---
	rz_core_io_plugin_vfile: io.Plugin
}
