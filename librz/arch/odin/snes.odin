// SPDX-FileCopyrightText: 2012-2015 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012-2015 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013 condret <condret@runas-racer.com>
// SPDX-FileCopyrightText: 2015 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2015-2018 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the 65C816 of the SNES. The size of some immediates depends
// on the widths of the registers, which rep, sep and plp change.
package rz_arch

import "core:c"
import "core:encoding/endian"
import types "rz:type/odin"
import util "rz:util/odin"

// Widths which php saved.
@(private = "file")
Saved_Widths :: bit_field u16 {
	is_used: bool | 1,
	m:       bool | 1,
	x:       bool | 1,
	// The ones which were saved before
	rest:    u16  | 12,
}

@(private = "file")
SAVED_REST_MASK :: 0xfff

@(private = "file")
Widths :: struct {
	// The accumulator has 8 bits instead of 16
	m:     bool,
	// The index registers have 8 bits instead of 16
	x:     bool,
	saved: Saved_Widths,
	// The CPU is certainly in emulation mode, where m and x can not be cleared
	is_emulation: bool,
	// Set by the previous instruction for xce, which exchanges it with the emulation mode
	carry: Carry,
}

@(private = "file")
Carry :: enum u8 {
	Unknown,
	Clear,
	Set,
}

@(private = "file")
Asm_Context :: struct {
	// On entry of the instruction at next
	widths: Widths,
	// Address behind the instruction which was disassembled last
	next:   u64,
}

// The register widths on entry of the instructions which decoded ones lead to.
//
// The analysis decodes in no particular order, and the same instruction many times.
// So the widths follow the control flow, and not the order of the calls.
@(private = "file")
Analysis_Context :: struct {
	// Address => Entry
	entries: ^util.HtUU,
}

// SNES addresses have 24 bits, so they fit into the source.
@(private = "file")
Entry :: bit_field u64 {
	m:      bool | 1,
	x:      bool | 1,
	// Saved_Widths
	saved:  u16  | 15,
	is_emulation: bool | 1,
	carry: Carry | 2,
	// Address of the instruction which set the widths
	source: u64  | 44,
}

@(private = "file")
Operands :: enum u8 {
	None,
	One,
	Two,
	Three,
	// One byte if the accumulator has 8 bits, otherwise two
	Immediate_M,
	// One byte if the index registers have 8 bits, otherwise two
	Immediate_X,
}

@(private = "file")
Instruction :: struct {
	// Format of the text, only the mnemonic of the ones with a variable size
	format:   cstring,
	operands: Operands,
	type:     u32,
}

@(private = "file")
OPCODE_PHP :: 0x08
@(private = "file")
OPCODE_CLC :: 0x18
@(private = "file")
OPCODE_TCS :: 0x1b
@(private = "file")
OPCODE_JSR :: 0x20
@(private = "file")
OPCODE_JSR_LONG :: 0x22
@(private = "file")
OPCODE_PLP :: 0x28
@(private = "file")
OPCODE_SEC :: 0x38
@(private = "file")
OPCODE_RTI :: 0x40
@(private = "file")
OPCODE_MVP :: 0x44
@(private = "file")
OPCODE_JMP :: 0x4c
@(private = "file")
OPCODE_MVN :: 0x54
@(private = "file")
OPCODE_JMP_LONG :: 0x5c
@(private = "file")
OPCODE_RTS :: 0x60
@(private = "file")
OPCODE_PER :: 0x62
@(private = "file")
OPCODE_RTL :: 0x6b
@(private = "file")
OPCODE_JMP_INDIRECT :: 0x6c
@(private = "file")
OPCODE_JMP_INDEXED :: 0x7c
@(private = "file")
OPCODE_BRA :: 0x80
@(private = "file")
OPCODE_BRL :: 0x82
@(private = "file")
OPCODE_TXS :: 0x9a
@(private = "file")
OPCODE_REP :: 0xc2
@(private = "file")
OPCODE_BNE :: 0xd0
@(private = "file")
OPCODE_PEI :: 0xd4
@(private = "file")
OPCODE_STP :: 0xdb
@(private = "file")
OPCODE_JMP_INDIRECT_LONG :: 0xdc
@(private = "file")
OPCODE_SEP :: 0xe2
@(private = "file")
OPCODE_BEQ :: 0xf0
@(private = "file")
OPCODE_PEA :: 0xf4
@(private = "file")
OPCODE_XCE :: 0xfb
@(private = "file")
OPCODE_JSR_INDEXED :: 0xfc

@(rodata, private = "file")
instructions := [256]Instruction {
	0x00 = {"brk 0x%02x", .One, OP_TYPE_SWI},
	0x01 = {"ora (0x%02x,x)", .One, OP_TYPE_OR},
	0x02 = {"cop 0x%02x", .One, OP_TYPE_SWI},
	0x03 = {"ora 0x%02x,s", .One, OP_TYPE_OR},
	0x04 = {"tsb 0x%02x", .One, OP_TYPE_UNK},
	0x05 = {"ora 0x%02x", .One, OP_TYPE_OR},
	0x06 = {"asl 0x%02x", .One, OP_TYPE_SAL},
	0x07 = {"ora [0x%02x]", .One, OP_TYPE_OR},
	0x08 = {"php", .None, OP_TYPE_PUSH},
	0x09 = {"ora", .Immediate_M, OP_TYPE_OR},
	0x0a = {"asl a", .None, OP_TYPE_SAL},
	0x0b = {"phd", .None, OP_TYPE_PUSH},
	0x0c = {"tsb 0x%04x", .Two, OP_TYPE_UNK},
	0x0d = {"ora 0x%04x", .Two, OP_TYPE_OR},
	0x0e = {"asl 0x%04x", .Two, OP_TYPE_SAL},
	0x0f = {"ora 0x%06x", .Three, OP_TYPE_OR},
	0x10 = {"bpl 0x%04x", .One, OP_TYPE_CJMP},
	0x11 = {"ora (0x%02x),y", .One, OP_TYPE_OR},
	0x12 = {"ora (0x%02x)", .One, OP_TYPE_OR},
	0x13 = {"ora (0x%02x,s),y", .One, OP_TYPE_OR},
	0x14 = {"trb 0x%02x", .One, OP_TYPE_UNK},
	0x15 = {"ora 0x%02x,x", .One, OP_TYPE_OR},
	0x16 = {"asl 0x%02x,x", .One, OP_TYPE_SAL},
	0x17 = {"ora [0x%02x],y", .One, OP_TYPE_OR},
	0x18 = {"clc", .None, OP_TYPE_UNK},
	0x19 = {"ora 0x%04x,y", .Two, OP_TYPE_OR},
	0x1a = {"inc a", .None, OP_TYPE_ADD},
	0x1b = {"tas", .None, OP_TYPE_MOV},
	0x1c = {"trb 0x%04x", .Two, OP_TYPE_UNK},
	0x1d = {"ora 0x%04x,x", .Two, OP_TYPE_OR},
	0x1e = {"asl 0x%04x,x", .Two, OP_TYPE_SAL},
	0x1f = {"ora 0x%06x,x", .Three, OP_TYPE_OR},
	0x20 = {"jsr 0x%04x", .Two, OP_TYPE_CALL},
	0x21 = {"and (0x%02x,x)", .One, OP_TYPE_AND},
	0x22 = {"jsr 0x%06x", .Three, OP_TYPE_CALL},
	0x23 = {"and 0x%02x,s", .One, OP_TYPE_AND},
	0x24 = {"bit 0x%02x", .One, OP_TYPE_ACMP},
	0x25 = {"and 0x%02x", .One, OP_TYPE_AND},
	0x26 = {"rol 0x%02x", .One, OP_TYPE_ROL},
	0x27 = {"and [0x%02x]", .One, OP_TYPE_AND},
	0x28 = {"plp", .None, OP_TYPE_POP},
	0x29 = {"and", .Immediate_M, OP_TYPE_AND},
	0x2a = {"rol a", .None, OP_TYPE_ROL},
	0x2b = {"pld", .None, OP_TYPE_POP},
	0x2c = {"bit 0x%04x", .Two, OP_TYPE_ACMP},
	0x2d = {"and 0x%04x", .Two, OP_TYPE_AND},
	0x2e = {"rol 0x%04x", .Two, OP_TYPE_ROL},
	0x2f = {"and 0x%06x", .Three, OP_TYPE_AND},
	0x30 = {"bmi 0x%04x", .One, OP_TYPE_CJMP},
	0x31 = {"and (0x%02x),y", .One, OP_TYPE_AND},
	0x32 = {"and (0x%02x)", .One, OP_TYPE_AND},
	0x33 = {"and (0x%02x,s),y", .One, OP_TYPE_AND},
	0x34 = {"bit 0x%02x,x", .One, OP_TYPE_ACMP},
	0x35 = {"and 0x%02x,x", .One, OP_TYPE_AND},
	0x36 = {"rol 0x%02x,x", .One, OP_TYPE_ROL},
	0x37 = {"and [0x%02x],y", .One, OP_TYPE_AND},
	0x38 = {"sec", .None, OP_TYPE_UNK},
	0x39 = {"and 0x%04x,y", .Two, OP_TYPE_AND},
	0x3a = {"dec a", .None, OP_TYPE_SUB},
	0x3b = {"tsa", .None, OP_TYPE_MOV},
	0x3c = {"bit 0x%04x,x", .Two, OP_TYPE_ACMP},
	0x3d = {"and 0x%04x,x", .Two, OP_TYPE_AND},
	0x3e = {"rol 0x%04x,x", .Two, OP_TYPE_ROL},
	0x3f = {"and 0x%06x,x", .Three, OP_TYPE_AND},
	0x40 = {"rti", .None, OP_TYPE_RET},
	0x41 = {"eor (0x%02x,x)", .One, OP_TYPE_XOR},
	0x42 = {"wdm 0x%02X", .One, OP_TYPE_UNK},
	0x43 = {"eor 0x%02x,s", .One, OP_TYPE_XOR},
	0x44 = {"mvp 0x%02x,0x%02x", .Two, OP_TYPE_UNK},
	0x45 = {"eor 0x%02x", .One, OP_TYPE_XOR},
	0x46 = {"lsr 0x%02x", .One, OP_TYPE_SHR},
	0x47 = {"eor [0x%02x]", .One, OP_TYPE_XOR},
	0x48 = {"pha", .None, OP_TYPE_PUSH},
	0x49 = {"eor", .Immediate_M, OP_TYPE_XOR},
	0x4a = {"lsr a", .None, OP_TYPE_SHR},
	0x4b = {"phk", .None, OP_TYPE_PUSH},
	0x4c = {"jmp 0x%04x", .Two, OP_TYPE_JMP},
	0x4d = {"eor 0x%04x", .Two, OP_TYPE_XOR},
	0x4e = {"lsr 0x%04x", .Two, OP_TYPE_SHR},
	0x4f = {"eor 0x%06x", .Three, OP_TYPE_XOR},
	0x50 = {"bvc 0x%04x", .One, OP_TYPE_CJMP},
	0x51 = {"eor (0x%02x),y", .One, OP_TYPE_XOR},
	0x52 = {"eor (0x%02x)", .One, OP_TYPE_XOR},
	0x53 = {"eor (0x%02x,s),y", .One, OP_TYPE_XOR},
	0x54 = {"mvn 0x%02x,0x%02x", .Two, OP_TYPE_UNK},
	0x55 = {"eor 0x%02x,x", .One, OP_TYPE_XOR},
	0x56 = {"lsr 0x%02x,x", .One, OP_TYPE_SHR},
	0x57 = {"eor [0x%02x],y", .One, OP_TYPE_XOR},
	0x58 = {"cli", .None, OP_TYPE_UNK},
	0x59 = {"eor 0x%04x,y", .Two, OP_TYPE_XOR},
	0x5a = {"phy", .None, OP_TYPE_PUSH},
	0x5b = {"tad", .None, OP_TYPE_MOV},
	0x5c = {"jmp 0x%06x", .Three, OP_TYPE_JMP},
	0x5d = {"eor 0x%04x,x", .Two, OP_TYPE_XOR},
	0x5e = {"lsr 0x%04x,x", .Two, OP_TYPE_SHR},
	0x5f = {"eor 0x%06x,x", .Three, OP_TYPE_XOR},
	0x60 = {"rts", .None, OP_TYPE_RET},
	0x61 = {"adc (0x%02x,x)", .One, OP_TYPE_ADD},
	0x62 = {"per 0x%04x", .Two, OP_TYPE_UNK},
	0x63 = {"adc 0x%02x,s", .One, OP_TYPE_ADD},
	0x64 = {"stz 0x%02x", .One, OP_TYPE_STORE},
	0x65 = {"adc 0x%02x", .One, OP_TYPE_ADD},
	0x66 = {"ror 0x%02x", .One, OP_TYPE_ROR},
	0x67 = {"adc [0x%02x]", .One, OP_TYPE_ADD},
	0x68 = {"pla", .None, OP_TYPE_POP},
	0x69 = {"adc", .Immediate_M, OP_TYPE_ADD},
	0x6a = {"ror a", .None, OP_TYPE_ROR},
	0x6b = {"rtl", .None, OP_TYPE_RET},
	0x6c = {"jmp (0x%04x)", .Two, OP_TYPE_UJMP},
	0x6d = {"adc 0x%04x", .Two, OP_TYPE_ADD},
	0x6e = {"ror 0x%04x", .Two, OP_TYPE_ROR},
	0x6f = {"adc 0x%06x", .Three, OP_TYPE_ADD},
	0x70 = {"bvs 0x%04x", .One, OP_TYPE_CJMP},
	0x71 = {"adc (0x%02x),y", .One, OP_TYPE_ADD},
	0x72 = {"adc (0x%02x)", .One, OP_TYPE_ADD},
	0x73 = {"adc (0x%02x,s),y", .One, OP_TYPE_ADD},
	0x74 = {"stz 0x%02x,x", .One, OP_TYPE_STORE},
	0x75 = {"adc 0x%02x,x", .One, OP_TYPE_ADD},
	0x76 = {"ror 0x%02x,x", .One, OP_TYPE_ROR},
	0x77 = {"adc [0x%02x],y", .One, OP_TYPE_ADD},
	0x78 = {"sei", .None, OP_TYPE_UNK},
	0x79 = {"adc 0x%04x,y", .Two, OP_TYPE_ADD},
	0x7a = {"ply", .None, OP_TYPE_POP},
	0x7b = {"tda", .None, OP_TYPE_MOV},
	0x7c = {"jmp (0x%04x,x)", .Two, OP_TYPE_UJMP},
	0x7d = {"adc 0x%04x,x", .Two, OP_TYPE_ADD},
	0x7e = {"ror 0x%04x,x", .Two, OP_TYPE_ROR},
	0x7f = {"adc 0x%06x,x", .Three, OP_TYPE_ADD},
	0x80 = {"bra 0x%06x", .One, OP_TYPE_JMP},
	0x81 = {"sta (0x%02x,x)", .One, OP_TYPE_STORE},
	0x82 = {"brl 0x%06x", .Two, OP_TYPE_JMP},
	0x83 = {"sta 0x%02x,s", .One, OP_TYPE_STORE},
	0x84 = {"sty 0x%02x", .One, OP_TYPE_STORE},
	0x85 = {"sta 0x%02x", .One, OP_TYPE_STORE},
	0x86 = {"stx 0x%02x", .One, OP_TYPE_STORE},
	0x87 = {"sta [0x%02x]", .One, OP_TYPE_STORE},
	0x88 = {"dey", .None, OP_TYPE_SUB},
	0x89 = {"bit", .Immediate_M, OP_TYPE_ACMP},
	0x8a = {"txa", .None, OP_TYPE_MOV},
	0x8b = {"phb", .None, OP_TYPE_PUSH},
	0x8c = {"sty 0x%04x", .Two, OP_TYPE_STORE},
	0x8d = {"sta 0x%04x", .Two, OP_TYPE_STORE},
	0x8e = {"stx 0x%04x", .Two, OP_TYPE_STORE},
	0x8f = {"sta 0x%06x", .Three, OP_TYPE_STORE},
	0x90 = {"bcc 0x%04x", .One, OP_TYPE_CJMP},
	0x91 = {"sta (0x%02x),y", .One, OP_TYPE_STORE},
	0x92 = {"sta (0x%02x)", .One, OP_TYPE_STORE},
	0x93 = {"sta (0x%02x,s),y", .One, OP_TYPE_STORE},
	0x94 = {"sty 0x%02x,x", .One, OP_TYPE_STORE},
	0x95 = {"sta 0x%02x,x", .One, OP_TYPE_STORE},
	0x96 = {"stx 0x%02x,y", .One, OP_TYPE_STORE},
	0x97 = {"sta [0x%02x],y", .One, OP_TYPE_STORE},
	0x98 = {"tya", .None, OP_TYPE_MOV},
	0x99 = {"sta 0x%04x,y", .Two, OP_TYPE_STORE},
	0x9a = {"txs", .None, OP_TYPE_MOV},
	0x9b = {"txy", .None, OP_TYPE_MOV},
	0x9c = {"stz 0x%04x", .Two, OP_TYPE_STORE},
	0x9d = {"sta 0x%04x,x", .Two, OP_TYPE_STORE},
	0x9e = {"stz 0x%04x,x", .Two, OP_TYPE_STORE},
	0x9f = {"sta 0x%06x,x", .Three, OP_TYPE_STORE},
	0xa0 = {"ldy", .Immediate_X, OP_TYPE_LOAD},
	0xa1 = {"lda (0x%02x,x)", .One, OP_TYPE_LOAD},
	0xa2 = {"ldx", .Immediate_X, OP_TYPE_LOAD},
	0xa3 = {"lda 0x%02x,s", .One, OP_TYPE_LOAD},
	0xa4 = {"ldy 0x%02x", .One, OP_TYPE_LOAD},
	0xa5 = {"lda 0x%02x", .One, OP_TYPE_LOAD},
	0xa6 = {"ldx 0x%02x", .One, OP_TYPE_LOAD},
	0xa7 = {"lda [0x%02x]", .One, OP_TYPE_LOAD},
	0xa8 = {"tay", .None, OP_TYPE_MOV},
	0xa9 = {"lda", .Immediate_M, OP_TYPE_LOAD},
	0xaa = {"tax", .None, OP_TYPE_MOV},
	0xab = {"plb", .None, OP_TYPE_POP},
	0xac = {"ldy 0x%04x", .Two, OP_TYPE_LOAD},
	0xad = {"lda 0x%04x", .Two, OP_TYPE_LOAD},
	0xae = {"ldx 0x%04x", .Two, OP_TYPE_LOAD},
	0xaf = {"lda 0x%06x", .Three, OP_TYPE_LOAD},
	0xb0 = {"bcs 0x%04x", .One, OP_TYPE_CJMP},
	0xb1 = {"lda (0x%02x),y", .One, OP_TYPE_LOAD},
	0xb2 = {"lda (0x%02x)", .One, OP_TYPE_LOAD},
	0xb3 = {"lda (0x%02x,s),y", .One, OP_TYPE_LOAD},
	0xb4 = {"ldy 0x%02x,x", .One, OP_TYPE_LOAD},
	0xb5 = {"lda 0x%02x,x", .One, OP_TYPE_LOAD},
	0xb6 = {"ldx 0x%02x,y", .One, OP_TYPE_LOAD},
	0xb7 = {"lda [0x%02x],y", .One, OP_TYPE_LOAD},
	0xb8 = {"clv", .None, OP_TYPE_UNK},
	0xb9 = {"lda 0x%04x,y", .Two, OP_TYPE_LOAD},
	0xba = {"tsx", .None, OP_TYPE_MOV},
	0xbb = {"tyx", .None, OP_TYPE_MOV},
	0xbc = {"ldy 0x%04x,x", .Two, OP_TYPE_LOAD},
	0xbd = {"lda 0x%04x,x", .Two, OP_TYPE_LOAD},
	0xbe = {"ldx 0x%04x,y", .Two, OP_TYPE_LOAD},
	0xbf = {"lda 0x%06x,x", .Three, OP_TYPE_LOAD},
	0xc0 = {"cpy", .Immediate_X, OP_TYPE_CMP},
	0xc1 = {"cmp (0x%02x,x)", .One, OP_TYPE_CMP},
	0xc2 = {"rep #0x%02x", .One, OP_TYPE_UNK},
	0xc3 = {"cmp 0x%02x,s", .One, OP_TYPE_CMP},
	0xc4 = {"cpy 0x%02x", .One, OP_TYPE_CMP},
	0xc5 = {"cmp 0x%02x", .One, OP_TYPE_CMP},
	0xc6 = {"dec 0x%02x", .One, OP_TYPE_SUB},
	0xc7 = {"cmp [0x%02x]", .One, OP_TYPE_CMP},
	0xc8 = {"iny", .None, OP_TYPE_ADD},
	0xc9 = {"cmp", .Immediate_M, OP_TYPE_CMP},
	0xca = {"dex", .None, OP_TYPE_SUB},
	0xcb = {"wai", .None, OP_TYPE_UNK},
	0xcc = {"cpy 0x%04x", .Two, OP_TYPE_CMP},
	0xcd = {"cmp 0x%04x", .Two, OP_TYPE_CMP},
	0xce = {"dec 0x%04x", .Two, OP_TYPE_SUB},
	0xcf = {"cmp 0x%06x", .Three, OP_TYPE_CMP},
	0xd0 = {"bne 0x%04x", .One, OP_TYPE_CJMP},
	0xd1 = {"cmp (0x%02x),y", .One, OP_TYPE_CMP},
	0xd2 = {"cmp (0x%02x)", .One, OP_TYPE_CMP},
	0xd3 = {"cmp (0x%02x,s),y", .One, OP_TYPE_CMP},
	0xd4 = {"pei (0x%02x)", .One, OP_TYPE_UNK},
	0xd5 = {"cmp 0x%02x,x", .One, OP_TYPE_CMP},
	0xd6 = {"dec 0x%02x,x", .One, OP_TYPE_SUB},
	0xd7 = {"cmp [0x%02x],y", .One, OP_TYPE_CMP},
	0xd8 = {"cld", .None, OP_TYPE_UNK},
	0xd9 = {"cmp 0x%04x,y", .Two, OP_TYPE_CMP},
	0xda = {"phx", .None, OP_TYPE_PUSH},
	0xdb = {"stp", .None, OP_TYPE_UNK},
	0xdc = {"jmp [0x%04x]", .Two, OP_TYPE_UJMP},
	0xdd = {"cmp 0x%04x,x", .Two, OP_TYPE_CMP},
	0xde = {"dec 0x%04x,x", .Two, OP_TYPE_SUB},
	0xdf = {"cmp 0x%06x,x", .Three, OP_TYPE_CMP},
	0xe0 = {"cpx", .Immediate_X, OP_TYPE_CMP},
	0xe1 = {"sbc (0x%02x,x)", .One, OP_TYPE_SUB},
	0xe2 = {"sep #0x%02x", .One, OP_TYPE_UNK},
	0xe3 = {"sbc 0x%02x,s", .One, OP_TYPE_SUB},
	0xe4 = {"cpx 0x%02x", .One, OP_TYPE_CMP},
	0xe5 = {"sbc 0x%02x", .One, OP_TYPE_SUB},
	0xe6 = {"inc 0x%02x", .One, OP_TYPE_ADD},
	0xe7 = {"sbc [0x%02x]", .One, OP_TYPE_SUB},
	0xe8 = {"inx", .None, OP_TYPE_ADD},
	0xe9 = {"sbc", .Immediate_M, OP_TYPE_SUB},
	0xea = {"nop", .None, OP_TYPE_NOP},
	0xeb = {"swa", .None, OP_TYPE_UNK},
	0xec = {"cpx 0x%04x", .Two, OP_TYPE_CMP},
	0xed = {"sbc 0x%04x", .Two, OP_TYPE_SUB},
	0xee = {"inc 0x%04x", .Two, OP_TYPE_ADD},
	0xef = {"sbc 0x%06x", .Three, OP_TYPE_SUB},
	0xf0 = {"beq 0x%04x", .One, OP_TYPE_CJMP},
	0xf1 = {"sbc (0x%02x),y", .One, OP_TYPE_SUB},
	0xf2 = {"sbc (0x%02x)", .One, OP_TYPE_SUB},
	0xf3 = {"sbc (0x%02x,s),y", .One, OP_TYPE_SUB},
	0xf4 = {"pea 0x%04x", .Two, OP_TYPE_UNK},
	0xf5 = {"sbc 0x%02x,x", .One, OP_TYPE_SUB},
	0xf6 = {"inc 0x%02x,x", .One, OP_TYPE_ADD},
	0xf7 = {"sbc [0x%02x],y", .One, OP_TYPE_SUB},
	0xf8 = {"sed", .None, OP_TYPE_UNK},
	0xf9 = {"sbc 0x%04x,y", .Two, OP_TYPE_SUB},
	0xfa = {"plx", .None, OP_TYPE_POP},
	0xfb = {"xce", .None, OP_TYPE_XCHG},
	0xfc = {"jsr (0x%04x,x)", .Two, OP_TYPE_UCALL},
	0xfd = {"sbc 0x%04x,x", .Two, OP_TYPE_SUB},
	0xfe = {"inc 0x%04x,x", .Two, OP_TYPE_ADD},
	0xff = {"sbc 0x%06x,x", .Three, OP_TYPE_SUB},
}

@(private = "file")
instruction_size :: proc "contextless" (operands: Operands, widths: Widths) -> c.int {
	switch operands {
	case .None:
		return 1
	case .One:
		return 2
	case .Two:
		return 3
	case .Three:
		return 4
	case .Immediate_M:
		return 2 if widths.m else 3
	case .Immediate_X:
		return 2 if widths.x else 3
	}
	return 0
}

@(private = "file")
is_conditional_branch :: proc "contextless" (opcode: u8) -> bool {
	return opcode & 0x1f == 0x10
}

@(private = "file")
branch_target :: proc "contextless" (address: u64, offset: u8) -> u64 {
	return address + 2 + u64(i8(offset))
}

@(private = "file")
long_branch_target :: proc "contextless" (address: u64, data: [^]u8) -> u64 {
	return address + 3 + u64(i16(endian.unchecked_get_u16le(data[1:3])))
}

// The target of a jump inside of the bank of the instruction.
@(private = "file")
bank_address :: proc "contextless" (address: u64, data: [^]u8) -> u64 {
	return address & 0xff0000 | u64(endian.unchecked_get_u16le(data[1:3]))
}

@(private = "file")
long_address :: proc "contextless" (data: [^]u8) -> u32 {
	return u32(data[1]) | u32(data[2]) << 8 | u32(data[3]) << 16
}

// Applies the complete instruction to the widths. The mode after xce is only certain if the
// previous instruction set the carry. In emulation mode both widths are 8 bits, and they stay so
// when it is left.
@(private = "file")
step_widths :: proc "contextless" (widths: ^Widths, data: [^]u8) {
	carry := widths.carry
	widths.carry = .Unknown
	switch data[0] {
	case OPCODE_CLC:
		widths.carry = .Clear
	case OPCODE_SEC:
		widths.carry = .Set
	case OPCODE_XCE:
		widths.is_emulation = carry == .Set
	case OPCODE_PHP:
		widths.saved = {
			is_used = true,
			m       = widths.m,
			x       = widths.x,
			rest    = u16(widths.saved) & SAVED_REST_MASK,
		}
	case OPCODE_PLP:
		if saved := widths.saved; saved.is_used {
			widths.m = saved.m
			widths.x = saved.x
			widths.saved = Saved_Widths(saved.rest)
		}
	case OPCODE_REP, OPCODE_SEP:
		is_short := data[0] == OPCODE_SEP
		if data[1] & 0x10 != 0 {
			widths.x = is_short
		}
		if data[1] & 0x20 != 0 {
			widths.m = is_short
		}
	}
	if widths.is_emulation {
		widths.m = true
		widths.x = true
	}
}

// Returns the widths on entry of the instruction at the PC.
//
// The ones which the analysis found take precedence, so its sizes and the text agree.
@(private = "file")
asm_widths :: proc "contextless" (a: ^Asm, ctx: ^Asm_Context) -> Widths {
	if core := (^Core)(a.core); core != nil {
		analysis := core.analysis
		if analysis != nil && analysis.cur == &rz_analysis_plugin_snes {
			if widths, is_known := widths_at((^Analysis_Context)(analysis.plugin_data), a.pc); is_known {
				return widths
			}
		}
	}
	return ctx.widths if a.pc == ctx.next else {}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	ctx := (^Asm_Context)(a.plugin_data)
	widths := asm_widths(a, ctx)
	opcode := data[0]
	instruction := &instructions[opcode]
	size := instruction_size(instruction.operands, widths)
	if length < size {
		return 0
	}
	address := a.pc
	text := &op.buf_asm
	switch instruction.operands {
	case .None:
		util.rz_strbuf_set(text, instruction.format)
	case .One:
		value := u32(data[1])
		if is_conditional_branch(opcode) || opcode == OPCODE_BRA {
			value = u32(branch_target(address, data[1]))
		}
		util.rz_strbuf_setf(text, instruction.format, value)
	case .Two:
		switch opcode {
		case OPCODE_MVP, OPCODE_MVN:
			util.rz_strbuf_setf(text, instruction.format, u32(data[1]), u32(data[2]))
		case OPCODE_BRL:
			util.rz_strbuf_setf(text, instruction.format, u32(long_branch_target(address, data)))
		case:
			util.rz_strbuf_setf(text, instruction.format, u32(endian.unchecked_get_u16le(data[1:3])))
		}
	case .Three:
		util.rz_strbuf_setf(text, instruction.format, long_address(data))
	case .Immediate_M, .Immediate_X:
		if size == 2 {
			util.rz_strbuf_setf(text, "%s #0x%02x", instruction.format, u32(data[1]))
		} else {
			value := endian.unchecked_get_u16le(data[1:3])
			util.rz_strbuf_setf(text, "%s #0x%04x", instruction.format, u32(value))
		}
	}
	op.size = size
	step_widths(&widths, data)
	ctx^ = {widths, address + u64(size)}
	return size
}

// Returns the widths on entry of the address, 16 bits for both if nothing is known to
// lead there, and whether something is.
@(private = "file")
widths_at :: proc "contextless" (ctx: ^Analysis_Context, address: u64) -> (widths: Widths, is_known: bool) {
	found: c.bool
	entry := Entry(util.ht_uu_find(ctx.entries, address, &found))
	widths = {
		m            = entry.m,
		x            = entry.x,
		saved        = Saved_Widths(entry.saved),
		is_emulation = entry.is_emulation,
		carry        = entry.carry,
	}
	return widths, bool(found)
}

@(private = "file")
no_op_starts_at :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	return !rz_analysis_block_op_starts_at(block, (^u64)(user)^)
}

// Sets the widths on entry of the address, to which the instruction at source leads.
//
// The first source which is an instruction of an analyzed block wins, so decoding again
// never changes the size of an analyzed instruction. Any other source is a guess, like a
// listing which started in data. The same source can replace its widths, because its
// bytes may have changed.
@(private = "file")
propagate_widths :: proc "contextless" (analysis: ^Analysis, source, address: u64, widths: Widths) {
	ctx := (^Analysis_Context)(analysis.plugin_data)
	entry := Entry {
		m            = widths.m,
		x            = widths.x,
		saved        = u16(widths.saved),
		is_emulation = widths.is_emulation,
		carry        = widths.carry,
		source       = source,
	}
	found: c.bool
	known := Entry(util.ht_uu_find(ctx.entries, address, &found))
	known_source := known.source
	if found && known_source != source && !rz_analysis_blocks_foreach_in(analysis, known_source, no_op_starts_at, &known_source) {
		return
	}
	util.ht_uu_update(ctx.entries, address, u64(entry))
}

// Limits for the search of the widths which a called function returns with
@(private = "file")
CALLEE_MAX_STATES :: 512
@(private = "file")
CALLEE_MAX_DEPTH :: 8

// The state on entry of an instruction of a called function
@(private = "file")
Callee_State :: struct {
	address: u64,
	widths:  Widths,
	// Number of values on the stack above the return address
	pushes:  u8,
}

@(private = "file")
Callee_Search :: struct {
	analysis: ^Analysis,
	states:   [CALLEE_MAX_STATES]Callee_State,
	count:    int,
	// Number of instructions which may still be decoded
	budget:   int,
}

@(private = "file")
reach_state :: proc "contextless" (search: ^Callee_Search, first: int, state: Callee_State) -> bool {
	for known in search.states[first:search.count] {
		if known == state {
			return true
		}
	}
	if search.count >= CALLEE_MAX_STATES {
		return false
	}
	search.states[search.count] = state
	search.count += 1
	return true
}

// Tracks the number of pushed values. Returns false if the stack is not used in pairs.
@(private = "file")
step_stack :: proc "contextless" (state: ^Callee_State, opcode: u8) -> bool {
	type := instructions[opcode].type
	switch opcode {
	case OPCODE_TCS, OPCODE_TXS:
		return false
	case OPCODE_PLP:
		if !state.widths.saved.is_used {
			return false
		}
	case OPCODE_PEA, OPCODE_PEI, OPCODE_PER:
		type = OP_TYPE_PUSH
	}
	switch type {
	case OP_TYPE_PUSH:
		if state.pushes == max(u8) {
			return false
		}
		state.pushes += 1
	case OP_TYPE_POP:
		if state.pushes == 0 {
			return false
		}
		state.pushes -= 1
	}
	return true
}

// Whether instructions have the same sizes with both widths, now and after rep.
@(private = "file")
has_same_mode :: proc "contextless" (a, b: Widths) -> bool {
	return a.m == b.m && a.x == b.x && a.is_emulation == b.is_emulation
}

// Finds the widths which the function at the address returns with, if it is called with the
// given ones. Follows all paths of the function and of the ones which it calls.
//
// They are not known if the function is too long, has an indirect jump or call, uses its
// return address, never returns, or returns with different widths.
@(private = "file")
callee_widths :: proc "contextless" (
	search: ^Callee_Search,
	address: u64,
	entry: Widths,
	depth := 0,
) -> (
	result: Widths,
	is_known: bool,
) {
	if depth >= CALLEE_MAX_DEPTH {
		return
	}
	iob := &search.analysis.iob
	first := search.count
	defer search.count = first
	returns: bool
	initial := entry
	initial.saved = {}
	reach_state(search, first, {address = address, widths = initial}) or_return
	for i := first; i < search.count; i += 1 {
		state := search.states[i]
		data: [4]u8
		if search.budget == 0 ||
		   !iob.is_valid_offset(iob.io, state.address, 0) ||
		   !iob.read_at(iob.io, state.address, raw_data(&data), len(data)) {
			return
		}
		search.budget -= 1
		opcode := data[0]
		size := instruction_size(instructions[opcode].operands, state.widths)
		step_stack(&state, opcode) or_return
		step_widths(&state.widths, raw_data(&data))
		next, target := state, state
		next.address += u64(size)
		switch opcode {
		case OPCODE_RTI, OPCODE_JMP_INDIRECT, OPCODE_JMP_INDEXED, OPCODE_JMP_INDIRECT_LONG, OPCODE_JSR_INDEXED:
			return
		case OPCODE_STP:
		case OPCODE_RTS, OPCODE_RTL:
			// Values above the return address are the target of a jump
			if state.pushes != 0 || returns && !has_same_mode(result, state.widths) {
				return
			}
			result = state.widths
			returns = true
		case OPCODE_JMP:
			target.address = bank_address(state.address, raw_data(&data))
			reach_state(search, first, target) or_return
		case OPCODE_JMP_LONG:
			target.address = u64(long_address(raw_data(&data)))
			reach_state(search, first, target) or_return
		case OPCODE_BRA:
			target.address = branch_target(state.address, data[1])
			reach_state(search, first, target) or_return
		case OPCODE_BRL:
			target.address = long_branch_target(state.address, raw_data(&data))
			reach_state(search, first, target) or_return
		case OPCODE_JSR, OPCODE_JSR_LONG:
			called :=
				bank_address(state.address, raw_data(&data)) if opcode == OPCODE_JSR else u64(long_address(raw_data(&data)))
			returned := callee_widths(search, called, state.widths, depth + 1) or_return
			next.widths.m = returned.m
			next.widths.x = returned.x
			next.widths.is_emulation = returned.is_emulation
			reach_state(search, first, next) or_return
		case:
			if is_conditional_branch(opcode) {
				target.address = branch_target(state.address, data[1])
				reach_state(search, first, target) or_return
			}
			reach_state(search, first, next) or_return
		}
	}
	return result, returns
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	ctx := (^Analysis_Context)(analysis.plugin_data)
	widths, _ := widths_at(ctx, address)
	opcode := data[0]
	instruction := &instructions[opcode]
	size := instruction_size(instruction.operands, widths)
	if size > length {
		return 0
	}
	op.size = size
	op.nopcode = 1
	op.addr = address
	op.type = instruction.type
	switch op.type {
	case OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_CJMP, OP_TYPE_RET:
		op.eob = true
	}
	switch opcode {
	case OPCODE_JMP, OPCODE_JSR:
		op.jump = bank_address(address, data)
	case OPCODE_JMP_LONG, OPCODE_JSR_LONG:
		op.jump = u64(long_address(data))
	case OPCODE_BRA:
		op.jump = branch_target(address, data[1])
	case OPCODE_BRL:
		op.jump = long_branch_target(address, data)
	case OPCODE_BNE:
		op.cond = types.Condition.Ne
	case OPCODE_BEQ:
		op.cond = types.Condition.Eq
	}
	if is_conditional_branch(opcode) {
		op.jump = branch_target(address, data[1])
		op.fail = address + 2
	}
	step_widths(&widths, data)
	if !op.eob || op.fail != max(u64) {
		next := widths
		if op.type == OP_TYPE_CALL && analysis.iob.io != nil {
			search: Callee_Search = ---
			search.analysis = analysis
			search.count = 0
			search.budget = CALLEE_MAX_STATES
			// A function which can not be followed is expected to restore the widths.
			if returned, is_known := callee_widths(&search, op.jump, widths); is_known {
				next.m = returned.m
				next.x = returned.x
				next.is_emulation = returned.is_emulation
			}
		}
		propagate_widths(analysis, address, address + u64(size), next)
	}
	if op.jump != max(u64) {
		if op.type == OP_TYPE_CALL {
			// The return address is above the saved widths.
			widths.saved = {}
		}
		propagate_widths(analysis, address, op.jump, widths)
	}
	return size
}

@(private = "file")
init_analysis :: proc "c" (user: ^rawptr) -> c.bool {
	ctx := (^Analysis_Context)(util.calloc(1, size_of(Analysis_Context)))
	if ctx == nil {
		return false
	}
	ctx.entries = util.ht_uu_new()
	if ctx.entries == nil {
		util.free(ctx)
		return false
	}
	user^ = ctx
	return true
}

@(private = "file")
fini_analysis :: proc "c" (user: rawptr) -> c.bool {
	if !util.precondition(user != nil) {
		return false
	}
	ctx := (^Analysis_Context)(user)
	util.ht_uu_free(ctx.entries)
	util.free(ctx)
	return true
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Asm_Context))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	if !util.precondition(user != nil) {
		return false
	}
	util.free(user)
	return true
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 4
	}
	return -1
}

@(export)
rz_asm_plugin_snes: Asm_Plugin = {
	name        = "snes",
	desc        = "SuperNES CPU disassembler",
	arch        = "snes",
	license     = "LGPL3",
	bits        = 8 | 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	init        = init,
	fini        = fini,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_snes: Analysis_Plugin = {
	name     = "snes",
	desc     = "SNES analysis plugin",
	arch     = "snes",
	license  = "LGPL3",
	bits     = 16,
	init     = init_analysis,
	fini     = fini_analysis,
	op       = analyze,
	archinfo = arch_info,
}
