// SPDX-FileCopyrightText: 2008-2020 pancake
// SPDX-FileCopyrightText: 2008-2020 unlogic
// SPDX-FileCopyrightText: 2008-2020 emvivre
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin of the built-in x86 assembler.
package rz_arch

import "core:c"

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	e := X86nz_Encoder {
		bits = int(a.bits),
		pc   = a.pc,
	}
	if !x86nz_encode_line(&e, string(text)) {
		return -1
	}
	rz_asm_op_set_buf(op, raw_data(e.data[:]), c.int(e.length))
	return c.int(e.length)
}

@(export)
rz_asm_plugin_x86_nz: Asm_Plugin = {
	name     = "x86.nz",
	desc     = "x86 handmade assembler",
	license  = "LGPL3",
	arch     = "x86",
	bits     = 16 | 32 | 64,
	endian   = SYSTEM_ENDIAN_LITTLE,
	assemble = assemble,
}
