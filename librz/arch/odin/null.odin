// SPDX-FileCopyrightText: 2014 jn <j.neuschaefer@gmx.net>
// SPDX-FileCopyrightText: 2014 maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The fallback plugin, which knows no instructions.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	util.rz_strbuf_set(&op.buf_asm, "")
	op.size = 0
	return 0
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	return 0
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = 1
	return 1
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup("")
}

@(export)
rz_asm_plugin_null: Asm_Plugin = {
	name        = "null",
	author      = "pancake",
	version     = "1.0.0",
	arch        = "null",
	license     = "MIT",
	bits        = 16 | 32 | 64,
	endian      = SYSTEM_ENDIAN_NONE,
	desc        = "NULL (empty) disassembler",
	disassemble = disassemble,
	assemble    = assemble,
}

@(export)
rz_analysis_plugin_null: Analysis_Plugin = {
	name            = "null",
	desc            = "Fallback/Null analysis plugin",
	arch            = "none",
	license         = "LGPL3",
	bits            = 8 | 16 | 32 | 64,
	op              = analyze,
	get_reg_profile = reg_profile,
}
