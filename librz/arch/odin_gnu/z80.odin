// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2016 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Zilog Z80. The assembler is under the GPL.
package rz_arch_gnu

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC	mpc\n" +
	"=SP	sp\n" +
	"=A0	af\n" +
	"=A1	bc\n" +
	"=A2	de\n" +
	"=A3	hl\n" +
	"gpr	mpc	.32	0	0\n" +
	"gpr	pc	.16	0	0\n" +
	"gpr	m	.16	2	0\n" +
	"gpr	sp	.16	4	0\n" +
	"gpr	af	.16	6	0\n" +
	"gpr	f	.8	6	0\n" +
	"gpr	a	.8	7	0\n" +
	"gpr	Z	.1	.55	0\n" +
	"gpr	N	.1	.54	0\n" +
	"gpr	H	.1	.53	0\n" +
	"gpr	C	.1	.52	0\n" +
	"gpr	bc	.16	8	0\n" +
	"gpr	c	.8	8	0\n" +
	"gpr	b	.8	9	0\n" +
	"gpr	de	.16	10	0\n" +
	"gpr	e	.8	10	0\n" +
	"gpr	d	.8	11	0\n" +
	"gpr	hl	.16	12	0\n" +
	"gpr	l	.8	12	0\n" +
	"gpr	h	.8	13	0\n" +
	"gpr	mbcrom	.16	14	0\n" +
	"gpr	mbcram	.16	16	0\n" +
	"gpr	ime	.1	18	0\n"

@(private = "file")
get_register_profile :: proc "c" (_: ^arch.Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_info :: proc "c" (_: ^arch.Analysis, query: arch.Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Max_Op_Size:
		// Two bytes of a prefix and an opcode and two of operands
		return 4
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
disassemble :: proc "c" (_: ^arch.Asm, op: ^arch.Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = c.int(z80_disassemble(&op.buf_asm, data[:max(length, 0)]))
	return op.size
}

@(private = "file")
assemble :: proc "c" (a: ^arch.Asm, op: ^arch.Asm_Op, text: cstring) -> c.int {
	op.size = c.int(z80_assemble(&op.buf, text, u32(a.pc)))
	return op.size
}

@(export)
rz_asm_plugin_z80_gnu: arch.Asm_Plugin = {
	name        = "z80",
	desc        = "Zilog Z80 disassembler",
	license     = "GPL3",
	author      = "condret",
	arch        = "z80",
	bits        = 8,
	endian      = arch.SYSTEM_ENDIAN_NONE,
	disassemble = disassemble,
	assemble    = assemble,
}

@(export)
rz_analysis_plugin_z80_gnu: arch.Analysis_Plugin = {
	name            = "z80",
	arch            = "z80",
	license         = "LGPL3",
	bits            = 16,
	get_reg_profile = get_register_profile,
	desc            = "Z80 CPU code analysis plugin",
	archinfo        = get_info,
	op              = z80_analyze,
}
