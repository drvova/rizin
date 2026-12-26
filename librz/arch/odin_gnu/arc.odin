// SPDX-FileCopyrightText: 1994-2012 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2008-2012 Synopsys Inc.
// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: GPL-3.0-or-later

// The disassembler plugin for the ARC, from the one of GNU Binutils by Doug
// Evans. 32 bits select the instruction set ARCtangent-A4 (arc_tangent.odin),
// 16 bits its successor ARCompact (arc_compact.odin, arc_compact16.odin).
package rz_arch_gnu

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

// The number of this register stands for the long immediate behind the instruction.
ARC_LONG_IMMEDIATE :: 62

ARC_REGISTER_GP :: 26
ARC_REGISTER_SP :: 28
// ilink1, ilink2 and blink have the return addresses.
ARC_REGISTER_ILINK1 :: 29
ARC_REGISTER_BLINK :: 31
ARC_REGISTER_PCL :: 63

// The names of the condition codes. ARCtangent-A4 has only the first 16.
@(private = "file", rodata)
condition_names := [18]cstring {
	"", "z", "nz", "p", "n", "c", "nc", "v", "nv", "gt", "ge", "lt", "le", "hi", "ls", "pnz", "ss", "sc",
}

@(private = "file", rodata)
register_names := [64]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
	"r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "gp", "fp", "sp", "ilink1", "ilink2", "blink",
	"r32", "r33", "r34", "r35", "r36", "r37", "r38", "r39", "r40", "r41", "r42", "r43", "r44", "r45", "r46", "r47",
	"r48", "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58", "r59", "lp_count", "r61", "r62", "pcl",
}

// The register with the number value, or the value itself.
Arc_Operand :: struct {
	value:       u32,
	is_register: bool,
}

// What the text of an instruction has behind its name.
Arc_Suffixes :: struct {
	condition:         u32, // 0 is always
	condition_in_name: bool, // bnz instead of add.nz
	sets_flags:        bool,
	delay:             cstring,
	sign_extends:      bool,
	write_back:        cstring,
	uncached:          bool,
}

arc_sign_extend :: proc "contextless" (value: u32, bits: uint) -> u32 {
	return u32(i32(value << (32 - bits)) >> (32 - bits))
}

arc_register :: proc "contextless" (number: u32) -> Arc_Operand {
	return {value = number, is_register = true}
}

arc_number :: proc "contextless" (value: u32) -> Arc_Operand {
	return {value = value}
}

arc_write_mnemonic :: proc "contextless" (
	text: ^util.String_Buffer,
	name: cstring,
	suffixes: Arc_Suffixes = {},
	condition_count: u32 = len(condition_names),
) {
	util.rz_strbuf_append(text, name)
	if suffixes.condition != 0 {
		if !suffixes.condition_in_name {
			util.rz_strbuf_append(text, ".")
		}
		known := suffixes.condition < condition_count
		util.rz_strbuf_append(text, condition_names[suffixes.condition] if known else "???")
	}
	if suffixes.sets_flags {
		util.rz_strbuf_append(text, ".f")
	}
	if suffixes.delay != nil {
		util.rz_strbuf_append(text, suffixes.delay)
	}
	if suffixes.sign_extends {
		util.rz_strbuf_append(text, ".x")
	}
	if suffixes.write_back != nil {
		util.rz_strbuf_append(text, suffixes.write_back)
	}
	if suffixes.uncached {
		util.rz_strbuf_append(text, ".di")
	}
	util.rz_strbuf_append(text, " ")
}

arc_write_register :: proc "contextless" (text: ^util.String_Buffer, number: u32) {
	util.rz_strbuf_append(text, register_names[number])
}

arc_write_address :: proc "contextless" (text: ^util.String_Buffer, address: u32) {
	util.rz_strbuf_appendf(text, "0x%08x", address)
}

@(private = "file")
disassemble :: proc "c" (a: ^arch.Asm, op: ^arch.Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < 2 {
		return -1
	}
	is_compact := a.bits == 16
	decode := arc_compact_disassemble if is_compact else arc_tangent_disassemble
	util.rz_strbuf_set(&op.buf_asm, "")
	size, ok := decode(&op.buf_asm, data[:length], u32(a.pc), a.big_endian != 0)
	if !ok {
		util.rz_strbuf_set(&op.buf_asm, "(data)")
		size = -1
	}
	op.size = c.int(size)
	return op.size
}

@(export)
rz_asm_plugin_arc_gnu: arch.Asm_Plugin = {
	name        = "arc",
	arch        = "arc",
	license     = "GPL3",
	bits        = 16 | 32,
	endian      = arch.SYSTEM_ENDIAN_LITTLE | arch.SYSTEM_ENDIAN_BIG,
	desc        = "Argonaut RISC Core",
	disassemble = disassemble,
}
