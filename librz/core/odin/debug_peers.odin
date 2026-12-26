// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Functions of rz_core which other files of the port define. The integrator removes this file.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(default_calling_convention = "c")
foreign _ {
	// canalysis.c
	bb_cmpaddr :: proc(a, b, user: rawptr) -> c.int ---
	rz_core_add_string_ref :: proc(core: ^Core, from, to: u64) ---
	rz_core_analysis_cc_print :: proc(core: ^Core, name: cstring, pj: ^util.Pj) ---
	rz_core_analysis_fcn :: proc(core: ^Core, at, from: u64, reftype, depth: c.int) -> c.int ---
	rz_core_analysis_op :: proc(core: ^Core, addr: u64, mask: c.int) -> ^arch.Analysis_Op ---
	rz_core_get_stacksz :: proc(core: ^Core, from, to: u64) -> c.int ---
	rz_core_get_string_at :: proc(
		core: ^Core,
		addr: u64,
		text: ^cstring,
		length: ^c.size_t,
		encoding: ^util.String_Encoding,
		can_search: c.bool,
	) -> c.bool ---
	// cannotated_code.c
	rz_core_annotated_code_print :: proc(
		code: ^util.Annotated_Code,
		line_offsets: ^util.Vector,
		console: ^cons.Cons,
	) ---
	// carg.c
	rz_core_arg_get :: proc(core: ^Core, convention: cstring, index: c.int) -> u64 ---
	// cbounds.c
	rz_core_get_boundaries_select :: proc(core: ^Core, from_key, to_key, in_key: cstring) -> ^util.List ---
	// cfile.c
	rz_core_file_open :: proc(core: ^Core, path: cstring, flags: c.int, load_addr: u64) -> ^Core_File ---
	rz_core_io_file_open :: proc(core: ^Core, fd: c.int) ---
	// core.c
	rz_core_flag_get_by_spaces :: proc(flags: ^flag.Flag, addr: u64) -> ^flag.Flag_Item ---
	rz_core_editor :: proc(core: ^Core, path, text: cstring) -> cstring ---
	// hack.c
	rz_core_hack :: proc(core: ^Core, operation: cstring) -> c.bool ---
	// seek.c
	rz_core_seek :: proc(core: ^Core, addr: u64, read_block: c.bool) -> c.bool ---
	rz_core_seek_and_save :: proc(core: ^Core, addr: u64, read_block: c.bool) -> c.bool ---
	rz_core_seek_delta :: proc(core: ^Core, delta: i64, save: c.bool) -> c.bool ---
}
