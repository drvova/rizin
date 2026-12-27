// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles text and disassembles hexadecimal digits.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c. The results are released with free().
	rz_core_assembly_of_hex :: proc(core: ^Core, bytes: [^]u8, length: c.int) -> [^]u8 ---
	rz_core_esil_of_assembly :: proc(core: ^Core, assembly: cstring) -> [^]u8 ---
	rz_core_esil_of_hex :: proc(core: ^Core, bytes: [^]u8, length: c.int) -> [^]u8 ---
	rz_core_hex_of_assembly :: proc(core: ^Core, assembly: cstring) -> [^]u8 ---
}

@(private = "file")
Hex_Translation :: proc "c" (core: ^Core, bytes: [^]u8, length: c.int) -> [^]u8

@(private = "file")
print_translation :: proc "contextless" (core: ^Core, digits: cstring, translate: Hex_Translation) -> Command_Status {
	bytes := ([^]u8)(util.calloc(1, len(digits) + 1))
	if bytes == nil {
		report_error("Fail to allocate memory\n")
		return .Error
	}
	defer util.free(bytes)
	length := util.rz_hex_str2bin(([^]u8)(digits), bytes)
	if length < 1 {
		report_error("rz_hex_str2bin: invalid hexstr\n")
		return .Error
	}
	return print_owned_text(core, translate(core, bytes, length))
}

@(export)
rz_hex_of_assembly_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_owned_line(core, rz_core_hex_of_assembly(core, argv[1]))
}

@(export)
rz_esil_of_assembly_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_owned_text(core, rz_core_esil_of_assembly(core, argv[1]))
}

@(export)
rz_assembly_of_hex_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_translation(core, argv[1], rz_core_assembly_of_hex)
}

@(export)
rz_assembly_of_hex_alias_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return print_translation(core, argv[1], rz_core_assembly_of_hex)
}

@(export)
rz_esil_of_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	return print_translation(core, argv[1], rz_core_esil_of_hex)
}
