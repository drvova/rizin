// SPDX-FileCopyrightText: 2012-2014 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2020 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Sony SPC700, the sound chip of the SNES.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Operands :: enum u8 {
	None,
	Byte,
	// The second byte is before the first one in the text
	Byte_Byte,
	Word,
	// An address of 13 bits and the number of a bit
	Address_Bit,
	// The distance to the next instruction
	Relative,
	Byte_Relative,
}

@(rodata, private = "file")
SIZES := [Operands]c.int {
	.None          = 1,
	.Byte          = 2,
	.Relative      = 2,
	.Byte_Byte     = 3,
	.Word          = 3,
	.Address_Bit   = 3,
	.Byte_Relative = 3,
}

@(private = "file")
Instruction :: struct {
	// Text of the instruction, which formats the operands
	format:   cstring,
	operands: Operands,
}

// By opcode
@(rodata, private = "file")
INSTRUCTIONS := [256]Instruction {
	{"nop", .None},
	{"tcall 0", .None},
	{"set1 0x%02x.0", .Byte},
	{"bbs 0x%02x.0, 0x%04x", .Byte_Relative},
	{"or a, 0x%02x", .Byte},
	{"or a, 0x%04x", .Word},
	{"or a, (x)", .None},
	{"or a, [0x%02x+x]", .Byte},
	{"or a, #0x%02x", .Byte},
	{"or 0x%02x, 0x%02x", .Byte_Byte},
	{"or1 c, 0x%04x.%u", .Address_Bit},
	{"asl 0x%02x", .Byte},
	{"asl 0x%04x", .Word},
	{"push psw", .None},
	{"tset1 0x%04x", .Word},
	{"brk", .None},
	{"bpl 0x%04x", .Relative},
	{"tcall 1", .None},
	{"clr1 0x%02x.0", .Byte},
	{"bbc 0x%02x.0, 0x%04x", .Byte_Relative},
	{"or a, 0x%02x+x", .Byte},
	{"or a, 0x%04x+x", .Word},
	{"or a, 0x%04x+y", .Word},
	{"or a, [0x%02x]+y", .Byte},
	{"or 0x%02x, #0x%02x", .Byte_Byte},
	{"or (x), (y)", .None},
	{"decw 0x%02x", .Byte},
	{"asl 0x%02x+x", .Byte},
	{"asl a", .None},
	{"dec x", .None},
	{"cmp x, 0x%04x", .Word},
	{"jmp [0x%04x+x]", .Word},
	{"clrp", .None},
	{"tcall 2", .None},
	{"set1 0x%02x.1", .Byte},
	{"bbs 0x%02x.1, 0x%04x", .Byte_Relative},
	{"and a, 0x%02x", .Byte},
	{"and a, 0x%04x", .Word},
	{"and a, (x)", .None},
	{"and a, [0x%02x+x]", .Byte},
	{"and a, #0x%02x", .Byte},
	{"and 0x%02x, 0x%02x", .Byte_Byte},
	{"or1 c, ~0x%04x.%u", .Address_Bit},
	{"rol 0x%02x", .Byte},
	{"rol 0x%04x", .Word},
	{"push a", .None},
	{"cbne 0x%02x, 0x%04x", .Byte_Relative},
	{"bra 0x%04x", .Relative},
	{"bmi 0x%04x", .Relative},
	{"tcall 3", .None},
	{"clr1 0x%02x.1", .Byte},
	{"bbc 0x%02x.1, 0x%04x", .Byte_Relative},
	{"and a, 0x%02x+x", .Byte},
	{"and a, 0x%04x+x", .Word},
	{"and a, 0x%04x+y", .Word},
	{"and a, [0x%02x]+y", .Byte},
	{"and 0x%02x, #0x%02x", .Byte_Byte},
	{"and (x), (y)", .None},
	{"incw 0x%02x", .Byte},
	{"rol 0x%02x+x", .Byte},
	{"rol a", .None},
	{"inc x", .None},
	{"cmp x, 0x%02x", .Byte},
	{"call 0x%04x", .Word},
	{"setp", .None},
	{"tcall 4", .None},
	{"set1 0x%02x.2", .Byte},
	{"bbs 0x%02x.2, 0x%04x", .Byte_Relative},
	{"eor a, 0x%02x", .Byte},
	{"eor a, 0x%04x", .Word},
	{"eor a, (x)", .None},
	{"eor a, [0x%02x+x]", .Byte},
	{"eor a, #0x%02x", .Byte},
	{"eor 0x%02x, 0x%02x", .Byte_Byte},
	{"and1 c, 0x%04x.%u", .Address_Bit},
	{"lsr 0x%02x", .Byte},
	{"lsr 0x%04x", .Word},
	{"push x", .None},
	{"tclr1 0x%04x", .Word},
	{"pcall 0x%02x", .Byte},
	{"bvc 0x%04x", .Relative},
	{"tcall 5", .None},
	{"clr1 0x%02x.2", .Byte},
	{"bbc 0x%02x.2, 0x%04x", .Byte_Relative},
	{"eor a, 0x%02x+x", .Byte},
	{"eor a, 0x%04x+x", .Word},
	{"eor a, 0x%04x+y", .Word},
	{"eor a, [0x%02x]+y", .Byte},
	{"eor 0x%02x, #0x%02x", .Byte_Byte},
	{"eor (x), (y)", .None},
	{"cmpw ya, 0x%02x", .Byte},
	{"lsr 0x%02x+x", .Byte},
	{"lsr a", .None},
	{"mov x, a", .None},
	{"cmp y, 0x%04x", .Word},
	{"jmp 0x%04x", .Word},
	{"clrc", .None},
	{"tcall 6", .None},
	{"set1 0x%02x.3", .Byte},
	{"bbs 0x%02x.3, 0x%04x", .Byte_Relative},
	{"cmp a, 0x%02x", .Byte},
	{"cmp a, 0x%04x", .Word},
	{"cmp a, (x)", .None},
	{"cmp a, [0x%02x+x]", .Byte},
	{"cmp a, #0x%02x", .Byte},
	{"cmp 0x%02x, 0x%02x", .Byte_Byte},
	{"and1 c, ~0x%04x.%u", .Address_Bit},
	{"ror 0x%02x", .Byte},
	{"ror 0x%04x", .Word},
	{"push y", .None},
	{"dbnz 0x%02x, 0x%04x", .Byte_Relative},
	{"ret", .None},
	{"bvs 0x%04x", .Relative},
	{"tcall 7", .None},
	{"clr1 0x%02x.3", .Byte},
	{"bbc 0x%02x.3, 0x%04x", .Byte_Relative},
	{"cmp a, 0x%02x+x", .Byte},
	{"cmp a, 0x%04x+x", .Word},
	{"cmp a, 0x%04x+y", .Word},
	{"cmp a, [0x%02x]+y", .Byte},
	{"cmp 0x%02x, #0x%02x", .Byte_Byte},
	{"cmp (x), (y)", .None},
	{"addw ya, 0x%02x", .Byte},
	{"ror 0x%02x+x", .Byte},
	{"ror a", .None},
	{"mov a, x", .None},
	{"cmp y, 0x%02x", .Byte},
	{"ret1", .None},
	{"setc", .None},
	{"tcall 8", .None},
	{"set1 0x%02x.4", .Byte},
	{"bbs 0x%02x.4, 0x%04x", .Byte_Relative},
	{"adc a, 0x%02x", .Byte},
	{"adc a, 0x%04x", .Word},
	{"adc a, (x)", .None},
	{"adc a, [0x%02x+x]", .Byte},
	{"adc a, #0x%02x", .Byte},
	{"adc 0x%02x, 0x%02x", .Byte_Byte},
	{"eor1 c, 0x%04x.%u", .Address_Bit},
	{"dec 0x%02x", .Byte},
	{"dec 0x%04x", .Word},
	{"mov y, #0x%02x", .Byte},
	{"pop psw", .None},
	{"mov 0x%02x, #0x%02x", .Byte_Byte},
	{"bcc 0x%04x", .Relative},
	{"tcall 9", .None},
	{"clr1 0x%02x.4", .Byte},
	{"bbc 0x%02x.4, 0x%04x", .Byte_Relative},
	{"adc a, 0x%02x+x", .Byte},
	{"adc a, 0x%04x+x", .Word},
	{"adc a, 0x%04x+y", .Word},
	{"adc a, [0x%02x]+y", .Byte},
	{"adc 0x%02x, #0x%02x", .Byte_Byte},
	{"adc (x), (y)", .None},
	{"subw ya, 0x%02x", .Byte},
	{"dec 0x%02x+x", .Byte},
	{"dec a", .None},
	{"mov x, sp", .None},
	{"div ya, x", .None},
	{"xcn a", .None},
	{"ei", .None},
	{"tcall 10", .None},
	{"set1 0x%02x.5", .Byte},
	{"bbs 0x%02x.5, 0x%04x", .Byte_Relative},
	{"sbc a, 0x%02x", .Byte},
	{"sbc a, 0x%04x", .Word},
	{"sbc a, (x)", .None},
	{"sbc a, [0x%02x+x]", .Byte},
	{"sbc a, #0x%02x", .Byte},
	{"sbc 0x%02x, 0x%02x", .Byte_Byte},
	{"mov1 c, 0x%04x.%u", .Address_Bit},
	{"inc 0x%02x", .Byte},
	{"inc 0x%04x", .Word},
	{"cmp y, #0x%02x", .Byte},
	{"pop a", .None},
	{"mov (x)+, a", .None},
	{"bcs 0x%04x", .Relative},
	{"tcall 11", .None},
	{"clr1 0x%02x.5", .Byte},
	{"bbc 0x%02x.5, 0x%04x", .Byte_Relative},
	{"sbc a, 0x%02x+x", .Byte},
	{"sbc a, 0x%04x+x", .Word},
	{"sbc a, 0x%04x+y", .Word},
	{"sbc a, [0x%02x]+y", .Byte},
	{"sbc 0x%02x, #0x%02x", .Byte_Byte},
	{"sbc (x), (y)", .None},
	{"movw ya, 0x%02x", .Byte},
	{"inc 0x%02x+x", .Byte},
	{"inc a", .None},
	{"mov sp, x", .None},
	{"das a", .None},
	{"mov a, (x)+", .None},
	{"di", .None},
	{"tcall 12", .None},
	{"set1 0x%02x.6", .Byte},
	{"bbs 0x%02x.6, 0x%04x", .Byte_Relative},
	{"mov 0x%02x, a", .Byte},
	{"mov 0x%04x, a", .Word},
	{"mov (x), a", .None},
	{"mov [0x%02x+x], a", .Byte},
	{"cmp x, #0x%02x", .Byte},
	{"mov 0x%04x, x", .Word},
	{"mov1 0x%04x.%u, c", .Address_Bit},
	{"mov 0x%02x, y", .Byte},
	{"mov 0x%04x, y", .Word},
	{"mov x, #0x%02x", .Byte},
	{"pop x", .None},
	{"mul ya", .None},
	{"bne 0x%04x", .Relative},
	{"tcall 13", .None},
	{"clr1 0x%02x.6", .Byte},
	{"bbc 0x%02x.6, 0x%04x", .Byte_Relative},
	{"mov 0x%02x+x, a", .Byte},
	{"mov 0x%04x+x, a", .Word},
	{"mov 0x%04x+y, a", .Word},
	{"mov [0x%02x]+y, a", .Byte},
	{"mov 0x%02x, x", .Byte},
	{"mov 0x%02x+y, x", .Byte},
	{"movw 0x%02x, ya", .Byte},
	{"mov 0x%02x+x, y", .Byte},
	{"dec y", .None},
	{"mov a, y", .None},
	{"cbne 0x%02x+x, 0x%04x", .Byte_Relative},
	{"daa a", .None},
	{"clrv", .None},
	{"tcall 14", .None},
	{"set1 0x%02x.7", .Byte},
	{"bbs 0x%02x.7, 0x%04x", .Byte_Relative},
	{"mov a, 0x%02x", .Byte},
	{"mov a, 0x%04x", .Word},
	{"mov a, (x)", .None},
	{"mov a, [0x%02x+x]", .Byte},
	{"mov a, #0x%02x", .Byte},
	{"mov x, 0x%04x", .Word},
	{"not1 0x%04x.%u", .Address_Bit},
	{"mov y, 0x%02x", .Byte},
	{"mov y, 0x%04x", .Word},
	{"notc", .None},
	{"pop y", .None},
	{"sleep", .None},
	{"beq 0x%04x", .Relative},
	{"tcall 15", .None},
	{"clr1 0x%02x.7", .Byte},
	{"bbc 0x%02x.7, 0x%04x", .Byte_Relative},
	{"mov a, 0x%02x+x", .Byte},
	{"mov a, 0x%04x+x", .Word},
	{"mov a, 0x%04x+y", .Word},
	{"mov a, [0x%02x]+y", .Byte},
	{"mov x, 0x%02x", .Byte},
	{"mov x, 0x%02x+y", .Byte},
	{"mov 0x%02x, 0x%02x", .Byte_Byte},
	{"mov y, 0x%02x+x", .Byte},
	{"inc y", .None},
	{"mov y, a", .None},
	{"dbnz y, 0x%04x", .Relative},
	{"stop", .None},
}

// Returns 0 if the instruction does not fit into the bytes.
@(private = "file")
instruction_size :: proc "contextless" (data: [^]u8, length: c.int) -> c.int {
	if length < 1 {
		return 0
	}
	size := SIZES[INSTRUCTIONS[data[0]].operands]
	return size if size <= length else 0
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	// The program counter has 16 bits.
	resolve :: proc "contextless" (next: u64, distance: u8) -> c.uint {
		return c.uint(u16(next) + u16(i8(distance)))
	}
	op.size = instruction_size(data, length)
	if op.size == 0 {
		return 0
	}
	next := a.pc + u64(op.size)
	text := &op.buf_asm
	format := INSTRUCTIONS[data[0]].format
	switch INSTRUCTIONS[data[0]].operands {
	case .None:
		util.rz_strbuf_set(text, format)
	case .Byte:
		util.rz_strbuf_setf(text, format, c.uint(data[1]))
	case .Byte_Byte:
		util.rz_strbuf_setf(text, format, c.uint(data[2]), c.uint(data[1]))
	case .Word:
		util.rz_strbuf_setf(text, format, c.uint(data[1]) | c.uint(data[2]) << 8)
	case .Address_Bit:
		util.rz_strbuf_setf(text, format, c.uint(data[1]) | c.uint(data[2] & 0x1f) << 8, c.uint(data[2] >> 5))
	case .Relative:
		util.rz_strbuf_setf(text, format, resolve(next, data[1]))
	case .Byte_Relative:
		util.rz_strbuf_setf(text, format, c.uint(data[1]), resolve(next, data[2]))
	}
	return op.size
}

// Only the size of an instruction is known.
@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = instruction_size(data, length)
	op.addr = address
	op.type = OP_TYPE_UNK
	return op.size
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	pc\n" +
		"=SP	sp\n" +
		"=A0	a\n" +
		"=A1	x\n" +
		"=A2	y\n" +
		"gpr	a	.8	0	0\n" +
		"gpr	x	.8	1	0\n" +
		"gpr	y	.8	2	0\n" +
		"gpr	flags	.8	3	0\n" +
		"gpr	C	.1	.24	0\n" +
		"gpr	Z	.1	.25	0\n" +
		"gpr	I	.1	.26	0\n" +
		"gpr	H	.1	.27	0\n" +
		"gpr	B	.1	.28	0\n" +
		"gpr	P	.1	.29	0\n" +
		"gpr	V	.1	.30	0\n" +
		"gpr	N	.1	.31	0\n" +
		"gpr	sp	.8	4	0\n" +
		"gpr	pc	.16	5	0\n",
	)
}

@(export)
rz_asm_plugin_spc700: Asm_Plugin = {
	name        = "spc700",
	desc        = "Sony SPC700 (Nintendo SuperNES sound-chip) disassembler",
	arch        = "spc700",
	license     = "LGPL3",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_spc700: Analysis_Plugin = {
	name            = "spc700",
	desc            = "spc700, snes' sound-chip",
	arch            = "spc700",
	license         = "LGPL3",
	bits            = 16,
	op              = analyze,
	get_reg_profile = reg_profile,
}
