/* Table of opcodes for the CRIS processor.
   Copyright (C) 2000-2022 Free Software Foundation, Inc.
   Contributed by Axis Communications AB, Lund, Sweden.
   Originally written for GAS 1.38.1 by Mikael Asker.
   Reorganized by Hans-Peter Nilsson. */
// SPDX-FileCopyrightText: 2000-2022 Free Software Foundation, Inc.
// SPDX-FileCopyrightText: 2014-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: GPL-3.0-or-later

package rz_arch_gnu

import arch "rz:arch/odin"

// The size of a number behind the opcode
Cris_Immediate :: enum u8 {
	None,
	Fixed, // 4 bytes
	Special_Register, // The size of this register
	Field, // In the opcode
}

Cris_Versions :: enum u8 {
	All,
	Old, // v0 to v10
	New, // v32
}

Cris_Kind :: enum u8 {
	Other,
	Branch, // With the distance in the opcode
	Long_Branch, // With the distance behind the opcode
	Jump,
	Call,
	Load_Address, // Relative to the instruction
}

// The operands have one character for each part. In the opcode, the fields are
// the bits 0 to 3, 4 and 5, and 12 to 15.
//
//	[ ] ,  printed as they are
//	!      no instruction if there is a prefix, or for more than v0 to v10
//	A      the register acr
//	B      the prefix makes a push of this instruction, followed by R or P
//	b      distance of a branch in 16 bits behind the opcode
//	C c    unsigned number in the bits 0 to 3 or 0 to 4
//	D      the general register that is in both fields
//	d      nothing
//	f      flags in both fields
//	I i    unsigned or signed number in the bits 0 to 5
//	M      size of clear, from the number of the special register
//	m z    size in the bits 4 and 5 or only in the bit 4
//	N n    number of 32 bits, which is relative to the instruction for n
//	O Q    signed number in the bits 0 to 7 and a general register
//	o      distance of a branch in the bits 1 to 7, with its sign in the bit 0
//	P T    special register or support register in the bits 12 to 15
//	p      this is a prefix
//	R r    general register in the bits 12 to 15 or 0 to 3
//	S      place in the memory with a prefix that is not written back
//	s y Y  place in the memory, or a number for r15 with increment
//	u      unsigned distance in words in the bits 0 to 3
//	x      general register in the bits 12 to 15 and size in the bits 4 and 5
Cris_Opcode :: struct {
	name:       cstring,
	set, clear: u16, // The bits that have to be 1 or 0
	operands:   string,
	immediate:  Cris_Immediate,
	versions:   Cris_Versions,
	kind:       Cris_Kind,
	type:       u32, // One of arch.OP_TYPE_*
}

CRIS_BDAP_QUICK :: 0x0100
CRIS_BIAP :: 0x0540
CRIS_BDAP_INDIRECT :: 0x0940
CRIS_DIP :: 0x0970

// The first one of the best matches is used, see cris_decode().
@(rodata)
cris_opcodes := [?]Cris_Opcode {
	{"abs", 0x06b0, 0x0940, "r,R", .None, .All, .Other, arch.OP_TYPE_ABS},
	{"add", 0x0600, 0x09c0, "m r,R", .None, .All, .Other, arch.OP_TYPE_ADD},
	{"add", 0x0a00, 0x01c0, "m s,R", .Field, .All, .Other, arch.OP_TYPE_ADD},
	{"add", 0x0a00, 0x01c0, "m S,D", .None, .Old, .Other, arch.OP_TYPE_ADD},
	{"add", 0x0a00, 0x05c0, "m S,R,r", .None, .Old, .Other, arch.OP_TYPE_ADD},
	{"add", 0x0a00, 0x01c0, "m s,R", .Field, .New, .Other, arch.OP_TYPE_ADD},
	{"addc", 0x0570, 0x0a80, "r,R", .Fixed, .New, .Other, arch.OP_TYPE_ADD},
	{"addc", 0x09a0, 0x0250, "s,R", .Fixed, .New, .Other, arch.OP_TYPE_ADD},
	{"addi", 0x0540, 0x0a80, "x,r,A", .None, .New, .Other, arch.OP_TYPE_ADD},
	{"addi", 0x0500, 0x0ac0, "x,r", .None, .All, .Other, arch.OP_TYPE_ADD},
	{"addoq", 0x0100, 0x0e00, "Q,A", .None, .New, .Other, arch.OP_TYPE_ADD},
	{"addo", 0x0940, 0x0280, "m s,R,A", .Field, .New, .Other, arch.OP_TYPE_ADD},
	{"addo", 0x0100, 0x0e00, "O,A", .None, .New, .Other, arch.OP_TYPE_ADD},
	{"addq", 0x0200, 0x0dc0, "I,R", .None, .All, .Other, arch.OP_TYPE_ADD},
	{"adds", 0x0420, 0x0bc0, "z r,R", .None, .All, .Other, arch.OP_TYPE_ADD},
	{"adds", 0x0820, 0x03c0, "z s,R", .Field, .All, .Other, arch.OP_TYPE_ADD},
	{"adds", 0x0820, 0x03c0, "z S,D", .None, .Old, .Other, arch.OP_TYPE_ADD},
	{"adds", 0x0820, 0x07c0, "z S,R,r", .None, .Old, .Other, arch.OP_TYPE_ADD},
	{"addu", 0x0400, 0x0be0, "z r,R", .None, .All, .Other, arch.OP_TYPE_ADD},
	{"addu", 0x0800, 0x03e0, "z s,R", .Field, .All, .Other, arch.OP_TYPE_ADD},
	{"addu", 0x0800, 0x03e0, "z S,D", .None, .Old, .Other, arch.OP_TYPE_ADD},
	{"addu", 0x0800, 0x07e0, "z S,R,r", .None, .Old, .Other, arch.OP_TYPE_ADD},
	{"and", 0x0700, 0x08c0, "m r,R", .None, .All, .Other, arch.OP_TYPE_AND},
	{"and", 0x0b00, 0x00c0, "m s,R", .Field, .All, .Other, arch.OP_TYPE_AND},
	{"and", 0x0b00, 0x00c0, "m S,D", .None, .Old, .Other, arch.OP_TYPE_AND},
	{"and", 0x0b00, 0x04c0, "m S,R,r", .None, .Old, .Other, arch.OP_TYPE_AND},
	{"andq", 0x0300, 0x0cc0, "i,R", .None, .All, .Other, arch.OP_TYPE_AND},
	{"asr", 0x0780, 0x0840, "m r,R", .None, .All, .Other, arch.OP_TYPE_SAR},
	{"asrq", 0x03a0, 0x0c40, "c,R", .None, .All, .Other, arch.OP_TYPE_SAR},
	{"ax", 0x15b0, 0xea4f, "", .None, .All, .Other, arch.OP_TYPE_UNK},
	{"b", 0x0dff, 0x0200, "b", .None, .All, .Long_Branch, arch.OP_TYPE_CJMP},
	{"ba", 0xe000, 0x1f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"ba", 0x0ebf, 0xf140, "n", .Fixed, .New, .Jump, arch.OP_TYPE_UJMP},
	{"bas", 0x0ebf, 0x0140, "n,P", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"basc", 0x0eff, 0x0100, "n,P", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"bcc", 0x0000, 0xff00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bcs", 0x1000, 0xef00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bdap", 0x0940, 0x0280, "pm s,R", .Field, .Old, .Other, arch.OP_TYPE_LEA},
	{"bdap", 0x0100, 0x0e00, "pO", .None, .Old, .Other, arch.OP_TYPE_LEA},
	{"beq", 0x3000, 0xcf00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bwf", 0xf000, 0x0f00, "o", .None, .Old, .Branch, arch.OP_TYPE_CJMP},
	{"bext", 0xf000, 0x0f00, "o", .None, .Old, .Branch, arch.OP_TYPE_CJMP},
	{"bge", 0xa000, 0x5f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bgt", 0xc000, 0x3f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bhi", 0x9000, 0x6f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bhs", 0x0000, 0xff00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"biap", 0x0540, 0x0a80, "pm r,R", .None, .Old, .Other, arch.OP_TYPE_LEA},
	{"ble", 0xd000, 0x2f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"blo", 0x1000, 0xef00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bls", 0x8000, 0x7f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"blt", 0xb000, 0x4f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bmi", 0x7000, 0x8f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bmod", 0x0ab0, 0x0140, "s,R", .Fixed, .Old, .Other, arch.OP_TYPE_UNK},
	{"bmod", 0x0ab0, 0x0140, "S,D", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"bmod", 0x0ab0, 0x0540, "S,R,r", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"bne", 0x2000, 0xdf00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bound", 0x05c0, 0x0a00, "m r,R", .None, .All, .Other, arch.OP_TYPE_UNK},
	{"bound", 0x09c0, 0x0200, "m s,R", .Field, .Old, .Other, arch.OP_TYPE_UNK},
	{"bound", 0x0dcf, 0x0200, "m Y,R", .Field, .All, .Other, arch.OP_TYPE_UNK},
	{"bound", 0x09c0, 0x0200, "m S,D", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"bound", 0x09c0, 0x0600, "m S,R,r", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"bpl", 0x6000, 0x9f00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"break", 0xe930, 0x16c0, "C", .None, .All, .Other, arch.OP_TYPE_SWI},
	{"bsb", 0xf000, 0x0f00, "o", .None, .New, .Branch, arch.OP_TYPE_CJMP},
	{"bsr", 0xbebf, 0x4140, "n", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"bsrc", 0xbeff, 0x4100, "n", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"bstore", 0x0af0, 0x0100, "s,R", .Fixed, .Old, .Other, arch.OP_TYPE_UNK},
	{"bstore", 0x0af0, 0x0100, "S,D", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"bstore", 0x0af0, 0x0500, "S,R,r", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"btst", 0x04f0, 0x0b00, "r,R", .None, .All, .Other, arch.OP_TYPE_ACMP},
	{"btstq", 0x0380, 0x0c60, "c,R", .None, .All, .Other, arch.OP_TYPE_ACMP},
	{"bvc", 0x4000, 0xbf00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"bvs", 0x5000, 0xaf00, "o", .None, .All, .Branch, arch.OP_TYPE_CJMP},
	{"clear", 0x0670, 0x3980, "M r", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"clear", 0x0a70, 0x3180, "M y", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"clear", 0x0a70, 0x3180, "M S", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"clearf", 0x05f0, 0x0a00, "f", .None, .All, .Other, arch.OP_TYPE_UNK},
	{"cmp", 0x06c0, 0x0900, "m r,R", .None, .All, .Other, arch.OP_TYPE_CMP},
	{"cmp", 0x0ac0, 0x0100, "m s,R", .Field, .All, .Other, arch.OP_TYPE_CMP},
	{"cmp", 0x0ac0, 0x0100, "m S,D", .None, .Old, .Other, arch.OP_TYPE_CMP},
	{"cmpq", 0x02c0, 0x0d00, "i,R", .None, .All, .Other, arch.OP_TYPE_CMP},
	{"cmps", 0x08e0, 0x0300, "z s,R", .Field, .All, .Other, arch.OP_TYPE_CMP},
	{"cmps", 0x08e0, 0x0300, "z S,D", .None, .Old, .Other, arch.OP_TYPE_CMP},
	{"cmpu", 0x08c0, 0x0320, "z s,R", .Field, .All, .Other, arch.OP_TYPE_CMP},
	{"cmpu", 0x08c0, 0x0320, "z S,D", .None, .Old, .Other, arch.OP_TYPE_CMP},
	{"di", 0x25f0, 0xda0f, "", .None, .All, .Other, arch.OP_TYPE_UNK},
	{"dip", 0x0970, 0xf280, "ps", .Fixed, .Old, .Other, arch.OP_TYPE_LEA},
	{"div", 0x0980, 0x0640, "m R,r", .Field, .All, .Other, arch.OP_TYPE_DIV},
	{"dstep", 0x06f0, 0x0900, "r,R", .None, .All, .Other, arch.OP_TYPE_DIV},
	{"ei", 0x25b0, 0xda4f, "", .None, .All, .Other, arch.OP_TYPE_UNK},
	{"fidxd", 0x0ab0, 0xf540, "[r]", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"fidxi", 0x0d30, 0xf2c0, "[r]", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"ftagd", 0x1ab0, 0xe540, "[r]", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"ftagi", 0x1d30, 0xe2c0, "[r]", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"halt", 0xf930, 0x06cf, "", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"jas", 0x09b0, 0x0640, "r,P", .None, .New, .Call, arch.OP_TYPE_UCALL},
	{"jas", 0x0dbf, 0x0240, "N,P", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"jasc", 0x0b30, 0x04c0, "r,P", .None, .New, .Call, arch.OP_TYPE_UCALL},
	{"jasc", 0x0f3f, 0x00c0, "N,P", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"jbrc", 0x69b0, 0x9640, "r", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jbrc", 0x6930, 0x92c0, "s", .Fixed, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jbrc", 0x6930, 0x92c0, "S", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jir", 0xa9b0, 0x5640, "r", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jir", 0xa930, 0x52c0, "s", .Fixed, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jir", 0xa930, 0x52c0, "S", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jirc", 0x29b0, 0xd640, "r", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jirc", 0x2930, 0xd2c0, "s", .Fixed, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jirc", 0x2930, 0xd2c0, "S", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jsr", 0xb9b0, 0x4640, "r", .None, .All, .Call, arch.OP_TYPE_UCALL},
	{"jsr", 0xb930, 0x42c0, "s", .Fixed, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jsr", 0xbdbf, 0x4240, "N", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"jsr", 0xb930, 0x42c0, "S", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jsrc", 0x39b0, 0xc640, "r", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jsrc", 0x3930, 0xc2c0, "s", .Fixed, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jsrc", 0x3930, 0xc2c0, "S", .None, .Old, .Call, arch.OP_TYPE_UCALL},
	{"jsrc", 0xbb30, 0x44c0, "r", .None, .New, .Call, arch.OP_TYPE_UCALL},
	{"jsrc", 0xbf3f, 0x40c0, "N", .Fixed, .New, .Call, arch.OP_TYPE_UCALL},
	{"jump", 0x09b0, 0xf640, "r", .None, .All, .Jump, arch.OP_TYPE_UJMP},
	{"jump", 0x0930, 0xf2c0, "s", .Fixed, .Old, .Jump, arch.OP_TYPE_UJMP},
	{"jump", 0x0930, 0xf2c0, "S", .None, .Old, .Jump, arch.OP_TYPE_UJMP},
	{"jump", 0x09f0, 0x060f, "P", .None, .New, .Jump, arch.OP_TYPE_UJMP},
	{"jump", 0x0dbf, 0xf240, "N", .Fixed, .New, .Jump, arch.OP_TYPE_UJMP},
	{"jmpu", 0x8930, 0x72c0, "s", .Fixed, .Old, .Jump, arch.OP_TYPE_UJMP},
	{"jmpu", 0x8930, 0x72c0, "S", .None, .Old, .Jump, arch.OP_TYPE_UJMP},
	{"lapc", 0x0d7f, 0x0280, "dn,R", .Fixed, .New, .Load_Address, arch.OP_TYPE_LEA},
	{"lapcq", 0x0970, 0x0680, "u,R", .None, .New, .Load_Address, arch.OP_TYPE_LEA},
	{"lsl", 0x04c0, 0x0b00, "m r,R", .None, .All, .Other, arch.OP_TYPE_SHL},
	{"lslq", 0x03c0, 0x0c20, "c,R", .None, .All, .Other, arch.OP_TYPE_SHL},
	{"lsr", 0x07c0, 0x0800, "m r,R", .None, .All, .Other, arch.OP_TYPE_SHR},
	{"lsrq", 0x03e0, 0x0c00, "c,R", .None, .All, .Other, arch.OP_TYPE_SHR},
	{"lz", 0x0730, 0x08c0, "r,R", .None, .All, .Other, arch.OP_TYPE_BCNT},
	{"mcp", 0x07f0, 0x0800, "P,r", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"move", 0x0640, 0x0980, "m r,R", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0a40, 0x0180, "m s,R", .Field, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0a40, 0x0180, "m S,D", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0630, 0x09c0, "r,P", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0670, 0x0980, "P,r", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0bc0, 0x0000, "m R,y", .Field, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0bc0, 0x0000, "m D,S", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0a30, 0x01c0, "s,P", .Special_Register, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0a30, 0x01c0, "S,P", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0a70, 0x0180, "P,y", .Special_Register, .All, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0a70, 0x0180, "P,S", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0b70, 0x0480, "r,T", .None, .New, .Other, arch.OP_TYPE_MOV},
	{"move", 0x0f70, 0x0080, "T,r", .None, .New, .Other, arch.OP_TYPE_MOV},
	{"movem", 0x0bf0, 0x0000, "R,y", .Fixed, .All, .Other, arch.OP_TYPE_MOV},
	{"movem", 0x0bf0, 0x0000, "D,S", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"movem", 0x0bb0, 0x0040, "s,R", .Fixed, .All, .Other, arch.OP_TYPE_MOV},
	{"movem", 0x0bb0, 0x0040, "S,D", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"moveq", 0x0240, 0x0d80, "i,R", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"movs", 0x0460, 0x0b80, "z r,R", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"movs", 0x0860, 0x0380, "z s,R", .Field, .All, .Other, arch.OP_TYPE_MOV},
	{"movs", 0x0860, 0x0380, "z S,D", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"movu", 0x0440, 0x0ba0, "z r,R", .None, .All, .Other, arch.OP_TYPE_MOV},
	{"movu", 0x0840, 0x03a0, "z s,R", .Field, .All, .Other, arch.OP_TYPE_MOV},
	{"movu", 0x0840, 0x03a0, "z S,D", .None, .Old, .Other, arch.OP_TYPE_MOV},
	{"mstep", 0x07f0, 0x0800, "r,R", .None, .Old, .Other, arch.OP_TYPE_MUL},
	{"muls", 0x0d00, 0x02c0, "m r,R", .None, .All, .Other, arch.OP_TYPE_MUL},
	{"mulu", 0x0900, 0x06c0, "m r,R", .None, .All, .Other, arch.OP_TYPE_MUL},
	{"neg", 0x0580, 0x0a40, "m r,R", .None, .All, .Other, arch.OP_TYPE_SUB},
	{"nop", 0x050f, 0xfaf0, "", .None, .Old, .Other, arch.OP_TYPE_NOP},
	{"nop", 0x05b0, 0xfa4f, "", .None, .New, .Other, arch.OP_TYPE_NOP},
	{"not", 0x8770, 0x7880, "r", .None, .All, .Other, arch.OP_TYPE_NOT},
	{"or", 0x0740, 0x0880, "m r,R", .None, .All, .Other, arch.OP_TYPE_OR},
	{"or", 0x0b40, 0x0080, "m s,R", .Field, .All, .Other, arch.OP_TYPE_OR},
	{"or", 0x0b40, 0x0080, "m S,D", .None, .Old, .Other, arch.OP_TYPE_OR},
	{"or", 0x0b40, 0x0480, "m S,R,r", .None, .Old, .Other, arch.OP_TYPE_OR},
	{"orq", 0x0340, 0x0c80, "i,R", .None, .All, .Other, arch.OP_TYPE_OR},
	{"pop", 0x0e6e, 0x0191, "!R", .None, .Old, .Other, arch.OP_TYPE_POP},
	{"pop", 0x0e3e, 0x01c1, "!P", .None, .Old, .Other, arch.OP_TYPE_POP},
	{"push", 0x0fee, 0x0011, "BR", .None, .Old, .Other, arch.OP_TYPE_PUSH},
	{"push", 0x0e7e, 0x0181, "BP", .None, .Old, .Other, arch.OP_TYPE_PUSH},
	{"rbf", 0x3b30, 0xc0c0, "y", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"rbf", 0x3b30, 0xc0c0, "S", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"rfe", 0x2930, 0xd6cf, "", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"rfg", 0x4930, 0xb6cf, "", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"rfn", 0x5930, 0xa6cf, "", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"ret", 0xb67f, 0x4980, "", .None, .Old, .Other, arch.OP_TYPE_RET},
	{"ret", 0xb9f0, 0x460f, "", .None, .New, .Other, arch.OP_TYPE_RET},
	{"retb", 0xe67f, 0x1980, "", .None, .Old, .Other, arch.OP_TYPE_RET},
	{"rete", 0xa9f0, 0x560f, "", .None, .New, .Other, arch.OP_TYPE_RET},
	{"reti", 0xa67f, 0x5980, "", .None, .Old, .Other, arch.OP_TYPE_RET},
	{"retn", 0xc9f0, 0x360f, "", .None, .New, .Other, arch.OP_TYPE_RET},
	{"sbfs", 0x3b70, 0xc080, "y", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"sbfs", 0x3b70, 0xc080, "S", .None, .Old, .Other, arch.OP_TYPE_UNK},
	{"sa", 0xe530, 0x1ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"ssb", 0xf530, 0x0ac0, "r", .None, .New, .Other, arch.OP_TYPE_CMOV},
	{"scc", 0x0530, 0xfac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"scs", 0x1530, 0xeac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"seq", 0x3530, 0xcac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"setf", 0x05b0, 0x0a40, "f", .None, .All, .Other, arch.OP_TYPE_UNK},
	{"sfe", 0x3930, 0xc6cf, "", .None, .New, .Other, arch.OP_TYPE_UNK},
	{"swf", 0xf530, 0x0ac0, "r", .None, .Old, .Other, arch.OP_TYPE_CMOV},
	{"sext", 0xf530, 0x0ac0, "r", .None, .Old, .Other, arch.OP_TYPE_CMOV},
	{"sge", 0xa530, 0x5ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"sgt", 0xc530, 0x3ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"shi", 0x9530, 0x6ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"shs", 0x0530, 0xfac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"sle", 0xd530, 0x2ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"slo", 0x1530, 0xeac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"sls", 0x8530, 0x7ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"slt", 0xb530, 0x4ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"smi", 0x7530, 0x8ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"sne", 0x2530, 0xdac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"spl", 0x6530, 0x9ac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"sub", 0x0680, 0x0940, "m r,R", .None, .All, .Other, arch.OP_TYPE_SUB},
	{"sub", 0x0a80, 0x0140, "m s,R", .Field, .All, .Other, arch.OP_TYPE_SUB},
	{"sub", 0x0a80, 0x0140, "m S,D", .None, .Old, .Other, arch.OP_TYPE_SUB},
	{"sub", 0x0a80, 0x0540, "m S,R,r", .None, .Old, .Other, arch.OP_TYPE_SUB},
	{"subq", 0x0280, 0x0d40, "I,R", .None, .All, .Other, arch.OP_TYPE_SUB},
	{"subs", 0x04a0, 0x0b40, "z r,R", .None, .All, .Other, arch.OP_TYPE_SUB},
	{"subs", 0x08a0, 0x0340, "z s,R", .Field, .All, .Other, arch.OP_TYPE_SUB},
	{"subs", 0x08a0, 0x0340, "z S,D", .None, .Old, .Other, arch.OP_TYPE_SUB},
	{"subs", 0x08a0, 0x0740, "z S,R,r", .None, .Old, .Other, arch.OP_TYPE_SUB},
	{"subu", 0x0480, 0x0b60, "z r,R", .None, .All, .Other, arch.OP_TYPE_SUB},
	{"subu", 0x0880, 0x0360, "z s,R", .Field, .All, .Other, arch.OP_TYPE_SUB},
	{"subu", 0x0880, 0x0360, "z S,D", .None, .Old, .Other, arch.OP_TYPE_SUB},
	{"subu", 0x0880, 0x0760, "z S,R,r", .None, .Old, .Other, arch.OP_TYPE_SUB},
	{"svc", 0x4530, 0xbac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"svs", 0x5530, 0xaac0, "r", .None, .All, .Other, arch.OP_TYPE_CMOV},
	{"swapn", 0x8770, 0x7880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapw", 0x4770, 0xb880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnw", 0xc770, 0x3880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapb", 0x2770, 0xd880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnb", 0xa770, 0x5880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapwb", 0x6770, 0x9880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnwb", 0xe770, 0x1880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapr", 0x1770, 0xe880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnr", 0x9770, 0x6880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapwr", 0x5770, 0xa880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnwr", 0xd770, 0x2880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapbr", 0x3770, 0xc880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnbr", 0xb770, 0x4880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapwbr", 0x7770, 0x8880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"swapnwbr", 0xf770, 0x0880, "r", .None, .All, .Other, arch.OP_TYPE_REV},
	{"test", 0x0640, 0x0980, "m D", .None, .Old, .Other, arch.OP_TYPE_ACMP},
	{"test", 0x0b80, 0xf040, "m y", .Field, .All, .Other, arch.OP_TYPE_ACMP},
	{"test", 0x0b80, 0xf040, "m S", .None, .Old, .Other, arch.OP_TYPE_ACMP},
	{"xor", 0x07b0, 0x0840, "r,R", .None, .All, .Other, arch.OP_TYPE_XOR},
}
