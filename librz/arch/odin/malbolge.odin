// SPDX-FileCopyrightText: 2014-2018 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for Malbolge. The meaning of a byte depends on its address.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Operation :: enum u64 {
	Jump   = 4,
	Out    = 5,
	In     = 23,
	Rotate = 39,
	Move   = 40,
	Crazy  = 62,
	End    = 81,
}

@(private = "file")
decode :: proc "contextless" (byte: u8, address: u64) -> Operation {
	return Operation((u64(byte) + address) % 94)
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length <= 0 {
		op.size = 0
		return 0
	}
	text: cstring = "nop"
	#partial switch decode(data[0], a.pc) {
	case .Jump:
		text = "jmp [d]"
	case .Out:
		text = "out a"
	case .In:
		text = "in a"
	case .Rotate:
		text = "rotr [d], mov a, [d]"
	case .Move:
		text = "mov d, [d]"
	case .Crazy:
		text = "crz [d], a, mov a, [d]"
	case .End:
		text = "end"
	}
	util.rz_strbuf_set(&op.buf_asm, text)
	op.size = 1
	return 1
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if length == 0 {
		return 0
	}
	#partial switch decode(data[0], address) {
	case .Jump:
		op.type = OP_TYPE_UJMP
	case .Out, .In:
		op.type = OP_TYPE_IO
	case .Rotate:
		op.type = OP_TYPE_ROR
		op.type2 = OP_TYPE_LOAD
	case .Move:
		op.type = OP_TYPE_LOAD
	case .Crazy:
		op.type = OP_TYPE_XOR
		op.type2 = OP_TYPE_LOAD
	case .End:
		op.type = OP_TYPE_TRAP
	case:
		op.type = OP_TYPE_NOP
	}
	op.size = 1
	return 1
}

@(export)
rz_asm_plugin_malbolge: Asm_Plugin = {
	name        = "malbolge",
	desc        = "Malbolge Ternary VM bytecode disassembler",
	arch        = "malbolge",
	author      = "condret",
	license     = "LGPL3",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_NONE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_malbolge: Analysis_Plugin = {
	name    = "malbolge",
	desc    = "Malbolge analysis plugin",
	arch    = "malbolge",
	license = "LGPL3",
	bits    = 32,
	op      = analyze,
}
