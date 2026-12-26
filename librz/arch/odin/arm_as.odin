// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Assembles ARM and AArch64 with GNU as.
package rz_arch

import "core:c"

@(private = "file")
ARM32_VARIABLE :: "RZ_ARM32_AS"
@(private = "file")
ARM64_VARIABLE :: "RZ_ARM64_AS"

// The assemblers of the host, if they are for ARM.
@(private = "file")
ARM32_PROGRAM: cstring : "as" when ODIN_ARCH == .arm32 else ""
@(private = "file")
ARM64_PROGRAM: cstring : "as" when ODIN_ARCH == .arm64 else ""

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	is_big_endian := a.big_endian != 0
	if a.bits == 64 {
		return binutils_assemble(a, op, text, ARM64_PROGRAM, ARM64_VARIABLE, "", " -EB" if is_big_endian else " -EL")
	}
	program := ARM32_PROGRAM if a.bits <= 32 else ""
	header: cstring = ".syntax unified\n" if a.bits <= 32 else ""
	options: cstring
	if a.bits == 16 {
		options = "-mthumb -EB" if is_big_endian else "-mthumb -EL"
	} else {
		options = " -EB" if is_big_endian else " -EL"
	}
	return binutils_assemble(a, op, text, program, ARM32_VARIABLE, header, options)
}

@(export)
rz_asm_plugin_arm_as: Asm_Plugin = {
	name     = "arm.as",
	desc     = "as ARM Assembler (use " + ARM32_VARIABLE + " and " + ARM64_VARIABLE + " environment)",
	arch     = "arm",
	author   = "pancake",
	license  = "LGPL3",
	bits     = 16 | 32 | 64,
	endian   = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	assemble = assemble,
}
