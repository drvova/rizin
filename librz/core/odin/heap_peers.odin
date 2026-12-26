// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of modules which are ported at the same time.
package rz_core

import "core:c"
import io "rz:io/odin"

@(default_calling_convention = "c")
foreign _ {
	// cio.c
	rz_core_write_hexpair :: proc(core: ^Core, addr: u64, pairs: cstring) -> c.int ---
	rz_core_write_assembly :: proc(core: ^Core, addr: u64, instructions: cstring) -> c.int ---
	// cfile.c
	rz_core_is_core_dump :: proc(core: ^Core) -> c.bool ---
	rz_core_io_map_strip_prefix :: proc(mapped: ^io.Map) -> cstring ---
	rz_core_io_map_file_path_or_relative :: proc(mapped: ^io.Map) -> cstring ---
}
