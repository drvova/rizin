// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_main, exported through the C ABI declared in
// librz/include/rz_main.h. See doc/odin.md for the porting rules.
package rz_main

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_main was only ported for Linux")
}

// Mirrors RzMainCallback, the main procedure of a program.
Main :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_version_str :: proc(sys_path: ^util.Path, program: cstring) -> cstring ---
	rz_main_rizin :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_ar :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_asm :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_ax :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_bin :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_diff :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_find :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_gg :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_hash :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_run :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
	rz_main_rz_sign :: proc(argc: c.int, argv: [^]cstring) -> c.int ---
}

@(export)
rz_main_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

@(export)
rz_main_find :: proc "c" (name: cstring) -> Main {
	switch name {
	case "rizin":
		return rz_main_rizin
	case "rz-ar":
		return rz_main_rz_ar
	case "rz-asm":
		return rz_main_rz_asm
	case "rz-ax":
		return rz_main_rz_ax
	case "rz-bin":
		return rz_main_rz_bin
	case "rz-diff":
		return rz_main_rz_diff
	case "rz-find":
		return rz_main_rz_find
	case "rz-gg":
		return rz_main_rz_gg
	case "rz-hash":
		return rz_main_rz_hash
	case "rz-run":
		return rz_main_rz_run
	case "rz-sign":
		return rz_main_rz_sign
	}
	return nil
}

@(export)
rz_main_version_print :: proc "c" (sys_path: ^util.Path, program: cstring) -> c.int {
	if !util.precondition(sys_path != nil) {
		return -1
	}
	text := rz_version_str(sys_path, program)
	defer util.free(rawptr(text))
	libc.printf("%s\n", text)
	return 0
}
