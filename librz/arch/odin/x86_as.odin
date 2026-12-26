// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles x86 with the assembler of GNU binutils.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
VARIABLE :: "RZ_X86_AS"

// The assembler of the host works for x86, too.
@(private = "file")
PROGRAM :: "as" when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 else ""

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, instructions: cstring) -> c.int {
	syntax: cstring = ""
	#partial switch Asm_Syntax(a.syntax) {
	case .Intel:
		syntax = ".intel_syntax noprefix\n"
	case .Att:
		syntax = ".att_syntax\n"
	}
	header: [64]u8
	util.snprintf(raw_data(header[:]), len(header), "%s.code%i\n", syntax, a.bits)
	return binutils_assemble(a, op, instructions, PROGRAM, VARIABLE, cstring(raw_data(header[:])), "")
}

@(export)
rz_asm_plugin_x86_as: Asm_Plugin = {
	name     = "x86.as",
	desc     = "Intel X86 GNU Assembler (Use " + VARIABLE + " env)",
	arch     = "x86",
	license  = "LGPL3",
	bits     = 16 | 32 | 64,
	endian   = SYSTEM_ENDIAN_LITTLE,
	assemble = assemble,
}
