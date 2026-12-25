// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the CPU of the Game Boy.
package rz_arch

import "core:c"
import "core:encoding/endian"
import util "rz:util/odin"

// The names are the mnemonics as far as possible.
Gb_Operation :: enum u8 {
	Invalid,
	// The second byte has the instruction
	Prefix,
	Nop, Stop, Halt, Di, Ei,
	// Also ldi and ldd
	Ld,
	// ld hl, sp + a signed byte
	Ld_HL_SP,
	Push, Pop, Inc, Dec,
	Add, Adc, Sub, Sbc, And, Xor, Or, Cp,
	// The sum has 16 bits
	Add_HL, Add_SP,
	Rlca, Rrca, Rla, Rra, Daa, Cpl, Scf, Ccf,
	Jp, Jr, Call, Rst, Ret, Reti,
	// After the prefix, in the order of the opcodes
	Rlc, Rrc, Rl, Rr, Sla, Sra, Swap, Srl, Bit, Res, Set,
}

Gb_Operand :: enum u8 {
	None,
	A, B, C, D, E, H, L,
	AF, BC, DE, HL, SP,
	// In the memory at the address in a register, or at 0xff00 + c
	At_BC, At_DE, At_HL, At_C,
	// hl changes after the access
	At_HL_Inc, At_HL_Dec,
	// At 0xff00 + the byte after the opcode
	High_Page,
	// At the word after the opcode
	At_Word,
	// The byte or word after the opcode
	Byte, Word,
}

Gb_Condition :: enum u8 {
	Always,
	NZ,
	Z,
	NC,
	C,
}

Gb_Opcode :: struct {
	// Of the text. The argument is number, or the name of the address for High_Page.
	format:              cstring,
	operation:           Gb_Operation,
	destination, source: Gb_Operand,
	condition:           Gb_Condition,
	cycles:              u8,
	// If the condition is false
	fail_cycles:         u8,
}

Gb_Instruction :: struct {
	using opcode: Gb_Opcode,
	size:         c.int,
	// The byte or word after the opcode. For bit, res and set the number of the bit.
	number:       u16,
}

@(rodata, private = "file")
OPCODES := [256]Gb_Opcode {
	0x00 = {"nop", .Nop, .None, .None, .Always, 4, 0},
	0x01 = {"ld bc, 0x%04x", .Ld, .BC, .Word, .Always, 12, 0},
	0x02 = {"ld [bc], a", .Ld, .At_BC, .A, .Always, 8, 0},
	0x03 = {"inc bc", .Inc, .BC, .None, .Always, 8, 0},
	0x04 = {"inc b", .Inc, .B, .None, .Always, 4, 0},
	0x05 = {"dec b", .Dec, .B, .None, .Always, 4, 0},
	0x06 = {"ld b, 0x%02x", .Ld, .B, .Byte, .Always, 8, 0},
	0x07 = {"rlca", .Rlca, .None, .None, .Always, 4, 0},
	0x08 = {"ld [0x%04x], sp", .Ld, .At_Word, .SP, .Always, 20, 0},
	0x09 = {"add hl, bc", .Add_HL, .HL, .BC, .Always, 8, 0},
	0x0a = {"ld a, [bc]", .Ld, .A, .At_BC, .Always, 8, 0},
	0x0b = {"dec bc", .Dec, .BC, .None, .Always, 8, 0},
	0x0c = {"inc c", .Inc, .C, .None, .Always, 4, 0},
	0x0d = {"dec c", .Dec, .C, .None, .Always, 4, 0},
	0x0e = {"ld c, 0x%02x", .Ld, .C, .Byte, .Always, 8, 0},
	0x0f = {"rrca", .Rrca, .None, .None, .Always, 4, 0},
	0x10 = {"stop", .Stop, .None, .None, .Always, 0, 0},
	0x11 = {"ld de, 0x%04x", .Ld, .DE, .Word, .Always, 12, 0},
	0x12 = {"ld [de], a", .Ld, .At_DE, .A, .Always, 8, 0},
	0x13 = {"inc de", .Inc, .DE, .None, .Always, 8, 0},
	0x14 = {"inc d", .Inc, .D, .None, .Always, 4, 0},
	0x15 = {"dec d", .Dec, .D, .None, .Always, 4, 0},
	0x16 = {"ld d, 0x%02x", .Ld, .D, .Byte, .Always, 8, 0},
	0x17 = {"rla", .Rla, .None, .None, .Always, 4, 0},
	0x18 = {"jr 0x%02x", .Jr, .None, .Byte, .Always, 12, 0},
	0x19 = {"add hl, de", .Add_HL, .HL, .DE, .Always, 8, 0},
	0x1a = {"ld a, [de]", .Ld, .A, .At_DE, .Always, 8, 0},
	0x1b = {"dec de", .Dec, .DE, .None, .Always, 8, 0},
	0x1c = {"inc e", .Inc, .E, .None, .Always, 4, 0},
	0x1d = {"dec e", .Dec, .E, .None, .Always, 4, 0},
	0x1e = {"ld e, 0x%02x", .Ld, .E, .Byte, .Always, 8, 0},
	0x1f = {"rra", .Rra, .None, .None, .Always, 4, 0},
	0x20 = {"jr nZ, 0x%02x", .Jr, .None, .Byte, .NZ, 12, 8},
	0x21 = {"ld hl, 0x%04x", .Ld, .HL, .Word, .Always, 12, 0},
	0x22 = {"ldi [hl], a", .Ld, .At_HL_Inc, .A, .Always, 8, 0},
	0x23 = {"inc hl", .Inc, .HL, .None, .Always, 8, 0},
	0x24 = {"inc h", .Inc, .H, .None, .Always, 4, 0},
	0x25 = {"dec h", .Dec, .H, .None, .Always, 4, 0},
	0x26 = {"ld h, 0x%02x", .Ld, .H, .Byte, .Always, 8, 0},
	0x27 = {"daa", .Daa, .None, .None, .Always, 4, 0},
	0x28 = {"jr Z, 0x%02x", .Jr, .None, .Byte, .Z, 12, 8},
	0x29 = {"add hl, hl", .Add_HL, .HL, .HL, .Always, 8, 0},
	0x2a = {"ldi a, [hl]", .Ld, .A, .At_HL_Inc, .Always, 8, 0},
	0x2b = {"dec hl", .Dec, .HL, .None, .Always, 8, 0},
	0x2c = {"inc l", .Inc, .L, .None, .Always, 4, 0},
	0x2d = {"dec l", .Dec, .L, .None, .Always, 4, 0},
	0x2e = {"ld l, 0x%02x", .Ld, .L, .Byte, .Always, 8, 0},
	0x2f = {"cpl", .Cpl, .None, .None, .Always, 4, 0},
	0x30 = {"jr nC, 0x%02x", .Jr, .None, .Byte, .NC, 12, 8},
	0x31 = {"ld sp, 0x%04x", .Ld, .SP, .Word, .Always, 12, 0},
	0x32 = {"ldd [hl], a", .Ld, .At_HL_Dec, .A, .Always, 8, 0},
	0x33 = {"inc sp", .Inc, .SP, .None, .Always, 8, 0},
	0x34 = {"inc [hl]", .Inc, .At_HL, .None, .Always, 12, 0},
	0x35 = {"dec [hl]", .Dec, .At_HL, .None, .Always, 12, 0},
	0x36 = {"ld [hl], 0x%02x", .Ld, .At_HL, .Byte, .Always, 8, 0},
	0x37 = {"scf", .Scf, .None, .None, .Always, 4, 0},
	0x38 = {"jr C, 0x%02x", .Jr, .None, .Byte, .C, 12, 8},
	0x39 = {"add hl, sp", .Add_HL, .HL, .SP, .Always, 8, 0},
	0x3a = {"ldd a, [hl]", .Ld, .A, .At_HL_Dec, .Always, 8, 0},
	0x3b = {"dec sp", .Dec, .SP, .None, .Always, 8, 0},
	0x3c = {"inc a", .Inc, .A, .None, .Always, 4, 0},
	0x3d = {"dec a", .Dec, .A, .None, .Always, 4, 0},
	0x3e = {"ld a, 0x%02x", .Ld, .A, .Byte, .Always, 8, 0},
	0x3f = {"ccf", .Ccf, .None, .None, .Always, 4, 0},
	0x40 = {"ld b, b", .Nop, .None, .None, .Always, 4, 0},
	0x41 = {"ld b, c", .Ld, .B, .C, .Always, 4, 0},
	0x42 = {"ld b, d", .Ld, .B, .D, .Always, 4, 0},
	0x43 = {"ld b, e", .Ld, .B, .E, .Always, 4, 0},
	0x44 = {"ld b, h", .Ld, .B, .H, .Always, 4, 0},
	0x45 = {"ld b, l", .Ld, .B, .L, .Always, 4, 0},
	0x46 = {"ld b, [hl]", .Ld, .B, .At_HL, .Always, 8, 0},
	0x47 = {"ld b, a", .Ld, .B, .A, .Always, 4, 0},
	0x48 = {"ld c, b", .Ld, .C, .B, .Always, 4, 0},
	0x49 = {"ld c, c", .Nop, .None, .None, .Always, 4, 0},
	0x4a = {"ld c, d", .Ld, .C, .D, .Always, 4, 0},
	0x4b = {"ld c, e", .Ld, .C, .E, .Always, 4, 0},
	0x4c = {"ld c, h", .Ld, .C, .H, .Always, 4, 0},
	0x4d = {"ld c, l", .Ld, .C, .L, .Always, 4, 0},
	0x4e = {"ld c, [hl]", .Ld, .C, .At_HL, .Always, 8, 0},
	0x4f = {"ld c, a", .Ld, .C, .A, .Always, 4, 0},
	0x50 = {"ld d, b", .Ld, .D, .B, .Always, 4, 0},
	0x51 = {"ld d, c", .Ld, .D, .C, .Always, 4, 0},
	0x52 = {"ld d, d", .Nop, .None, .None, .Always, 4, 0},
	0x53 = {"ld d, e", .Ld, .D, .E, .Always, 4, 0},
	0x54 = {"ld d, h", .Ld, .D, .H, .Always, 4, 0},
	0x55 = {"ld d, l", .Ld, .D, .L, .Always, 4, 0},
	0x56 = {"ld d, [hl]", .Ld, .D, .At_HL, .Always, 8, 0},
	0x57 = {"ld d, a", .Ld, .D, .A, .Always, 4, 0},
	0x58 = {"ld e, b", .Ld, .E, .B, .Always, 4, 0},
	0x59 = {"ld e, c", .Ld, .E, .C, .Always, 4, 0},
	0x5a = {"ld e, d", .Ld, .E, .D, .Always, 4, 0},
	0x5b = {"ld e, e", .Nop, .None, .None, .Always, 4, 0},
	0x5c = {"ld e, h", .Ld, .E, .H, .Always, 4, 0},
	0x5d = {"ld e, l", .Ld, .E, .L, .Always, 4, 0},
	0x5e = {"ld e, [hl]", .Ld, .E, .At_HL, .Always, 8, 0},
	0x5f = {"ld e, a", .Ld, .E, .A, .Always, 4, 0},
	0x60 = {"ld h, b", .Ld, .H, .B, .Always, 4, 0},
	0x61 = {"ld h, c", .Ld, .H, .C, .Always, 4, 0},
	0x62 = {"ld h, d", .Ld, .H, .D, .Always, 4, 0},
	0x63 = {"ld h, e", .Ld, .H, .E, .Always, 4, 0},
	0x64 = {"ld h, h", .Nop, .None, .None, .Always, 4, 0},
	0x65 = {"ld h, l", .Ld, .H, .L, .Always, 4, 0},
	0x66 = {"ld h, [hl]", .Ld, .H, .At_HL, .Always, 8, 0},
	0x67 = {"ld h, a", .Ld, .H, .A, .Always, 4, 0},
	0x68 = {"ld l, b", .Ld, .L, .B, .Always, 4, 0},
	0x69 = {"ld l, c", .Ld, .L, .C, .Always, 4, 0},
	0x6a = {"ld l, d", .Ld, .L, .D, .Always, 4, 0},
	0x6b = {"ld l, e", .Ld, .L, .E, .Always, 4, 0},
	0x6c = {"ld l, h", .Ld, .L, .H, .Always, 4, 0},
	0x6d = {"ld l, l", .Nop, .None, .None, .Always, 4, 0},
	0x6e = {"ld l, [hl]", .Ld, .L, .At_HL, .Always, 8, 0},
	0x6f = {"ld l, a", .Ld, .L, .A, .Always, 4, 0},
	0x70 = {"ld [hl], b", .Ld, .At_HL, .B, .Always, 8, 0},
	0x71 = {"ld [hl], c", .Ld, .At_HL, .C, .Always, 8, 0},
	0x72 = {"ld [hl], d", .Ld, .At_HL, .D, .Always, 8, 0},
	0x73 = {"ld [hl], e", .Ld, .At_HL, .E, .Always, 8, 0},
	0x74 = {"ld [hl], h", .Ld, .At_HL, .H, .Always, 8, 0},
	0x75 = {"ld [hl], l", .Ld, .At_HL, .L, .Always, 8, 0},
	0x76 = {"halt", .Halt, .None, .None, .Always, 0, 0},
	0x77 = {"ld [hl], a", .Ld, .At_HL, .A, .Always, 8, 0},
	0x78 = {"ld a, b", .Ld, .A, .B, .Always, 4, 0},
	0x79 = {"ld a, c", .Ld, .A, .C, .Always, 4, 0},
	0x7a = {"ld a, d", .Ld, .A, .D, .Always, 4, 0},
	0x7b = {"ld a, e", .Ld, .A, .E, .Always, 4, 0},
	0x7c = {"ld a, h", .Ld, .A, .H, .Always, 4, 0},
	0x7d = {"ld a, l", .Ld, .A, .L, .Always, 4, 0},
	0x7e = {"ld a, [hl]", .Ld, .A, .At_HL, .Always, 8, 0},
	0x7f = {"ld a, a", .Nop, .None, .None, .Always, 4, 0},
	0x80 = {"add b", .Add, .A, .B, .Always, 4, 0},
	0x81 = {"add c", .Add, .A, .C, .Always, 4, 0},
	0x82 = {"add d", .Add, .A, .D, .Always, 4, 0},
	0x83 = {"add e", .Add, .A, .E, .Always, 4, 0},
	0x84 = {"add h", .Add, .A, .H, .Always, 4, 0},
	0x85 = {"add l", .Add, .A, .L, .Always, 4, 0},
	0x86 = {"add [hl]", .Add, .A, .At_HL, .Always, 8, 0},
	0x87 = {"add a", .Add, .A, .A, .Always, 4, 0},
	0x88 = {"adc b", .Adc, .A, .B, .Always, 4, 0},
	0x89 = {"adc c", .Adc, .A, .C, .Always, 4, 0},
	0x8a = {"adc d", .Adc, .A, .D, .Always, 4, 0},
	0x8b = {"adc e", .Adc, .A, .E, .Always, 4, 0},
	0x8c = {"adc h", .Adc, .A, .H, .Always, 4, 0},
	0x8d = {"adc l", .Adc, .A, .L, .Always, 4, 0},
	0x8e = {"adc [hl]", .Adc, .A, .At_HL, .Always, 8, 0},
	0x8f = {"adc a", .Adc, .A, .A, .Always, 4, 0},
	0x90 = {"sub b", .Sub, .A, .B, .Always, 4, 0},
	0x91 = {"sub c", .Sub, .A, .C, .Always, 4, 0},
	0x92 = {"sub d", .Sub, .A, .D, .Always, 4, 0},
	0x93 = {"sub e", .Sub, .A, .E, .Always, 4, 0},
	0x94 = {"sub h", .Sub, .A, .H, .Always, 4, 0},
	0x95 = {"sub l", .Sub, .A, .L, .Always, 4, 0},
	0x96 = {"sub [hl]", .Sub, .A, .At_HL, .Always, 8, 0},
	0x97 = {"sub a", .Sub, .A, .A, .Always, 4, 0},
	0x98 = {"sbc b", .Sbc, .A, .B, .Always, 4, 0},
	0x99 = {"sbc c", .Sbc, .A, .C, .Always, 4, 0},
	0x9a = {"sbc d", .Sbc, .A, .D, .Always, 4, 0},
	0x9b = {"sbc e", .Sbc, .A, .E, .Always, 4, 0},
	0x9c = {"sbc h", .Sbc, .A, .H, .Always, 4, 0},
	0x9d = {"sbc l", .Sbc, .A, .L, .Always, 4, 0},
	0x9e = {"sbc [hl]", .Sbc, .A, .At_HL, .Always, 8, 0},
	0x9f = {"sbc a", .Sbc, .A, .A, .Always, 4, 0},
	0xa0 = {"and b", .And, .A, .B, .Always, 4, 0},
	0xa1 = {"and c", .And, .A, .C, .Always, 4, 0},
	0xa2 = {"and d", .And, .A, .D, .Always, 4, 0},
	0xa3 = {"and e", .And, .A, .E, .Always, 4, 0},
	0xa4 = {"and h", .And, .A, .H, .Always, 4, 0},
	0xa5 = {"and l", .And, .A, .L, .Always, 4, 0},
	0xa6 = {"and [hl]", .And, .A, .At_HL, .Always, 8, 0},
	0xa7 = {"and a", .And, .A, .A, .Always, 4, 0},
	0xa8 = {"xor b", .Xor, .A, .B, .Always, 4, 0},
	0xa9 = {"xor c", .Xor, .A, .C, .Always, 4, 0},
	0xaa = {"xor d", .Xor, .A, .D, .Always, 4, 0},
	0xab = {"xor e", .Xor, .A, .E, .Always, 4, 0},
	0xac = {"xor h", .Xor, .A, .H, .Always, 4, 0},
	0xad = {"xor l", .Xor, .A, .L, .Always, 4, 0},
	0xae = {"xor [hl]", .Xor, .A, .At_HL, .Always, 8, 0},
	0xaf = {"xor a", .Xor, .A, .A, .Always, 4, 0},
	0xb0 = {"or b", .Or, .A, .B, .Always, 4, 0},
	0xb1 = {"or c", .Or, .A, .C, .Always, 4, 0},
	0xb2 = {"or d", .Or, .A, .D, .Always, 4, 0},
	0xb3 = {"or e", .Or, .A, .E, .Always, 4, 0},
	0xb4 = {"or h", .Or, .A, .H, .Always, 4, 0},
	0xb5 = {"or l", .Or, .A, .L, .Always, 4, 0},
	0xb6 = {"or [hl]", .Or, .A, .At_HL, .Always, 8, 0},
	0xb7 = {"or a", .Or, .A, .A, .Always, 4, 0},
	0xb8 = {"cp b", .Cp, .A, .B, .Always, 4, 0},
	0xb9 = {"cp c", .Cp, .A, .C, .Always, 4, 0},
	0xba = {"cp d", .Cp, .A, .D, .Always, 4, 0},
	0xbb = {"cp e", .Cp, .A, .E, .Always, 4, 0},
	0xbc = {"cp h", .Cp, .A, .H, .Always, 4, 0},
	0xbd = {"cp l", .Cp, .A, .L, .Always, 4, 0},
	0xbe = {"cp [hl]", .Cp, .A, .At_HL, .Always, 8, 0},
	0xbf = {"cp a", .Cp, .A, .A, .Always, 4, 0},
	0xc0 = {"ret nZ", .Ret, .None, .None, .NZ, 20, 8},
	0xc1 = {"pop bc", .Pop, .BC, .None, .Always, 12, 0},
	0xc2 = {"jp nZ, 0x%04x", .Jp, .None, .Word, .NZ, 16, 12},
	0xc3 = {"jp 0x%04x", .Jp, .None, .Word, .Always, 16, 0},
	0xc4 = {"call nZ, 0x%04x", .Call, .None, .Word, .NZ, 24, 12},
	0xc5 = {"push bc", .Push, .None, .BC, .Always, 16, 0},
	0xc6 = {"add 0x%02x", .Add, .A, .Byte, .Always, 8, 0},
	0xc7 = {"rst 0", .Rst, .None, .None, .Always, 16, 0},
	0xc8 = {"ret Z", .Ret, .None, .None, .Z, 20, 8},
	0xc9 = {"ret", .Ret, .None, .None, .Always, 16, 0},
	0xca = {"jp Z, 0x%04x", .Jp, .None, .Word, .Z, 16, 12},
	0xcb = {"", .Prefix, .None, .None, .Always, 0, 0},
	0xcc = {"call Z, 0x%04x", .Call, .None, .Word, .Z, 24, 12},
	0xcd = {"call 0x%04x", .Call, .None, .Word, .Always, 24, 0},
	0xce = {"adc 0x%02x", .Adc, .A, .Byte, .Always, 8, 0},
	0xcf = {"rst 8", .Rst, .None, .None, .Always, 16, 0},
	0xd0 = {"ret nC", .Ret, .None, .None, .NC, 20, 8},
	0xd1 = {"pop de", .Pop, .DE, .None, .Always, 12, 0},
	0xd2 = {"jp nC, 0x%04x", .Jp, .None, .Word, .NC, 16, 12},
	0xd3 = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xd4 = {"call nC, 0x%04x", .Call, .None, .Word, .NC, 24, 12},
	0xd5 = {"push de", .Push, .None, .DE, .Always, 16, 0},
	0xd6 = {"sub 0x%02x", .Sub, .A, .Byte, .Always, 8, 0},
	0xd7 = {"rst 16", .Rst, .None, .None, .Always, 16, 0},
	0xd8 = {"ret C", .Ret, .None, .None, .C, 20, 8},
	0xd9 = {"reti", .Reti, .None, .None, .Always, 16, 0},
	0xda = {"jp C, 0x%04x", .Jp, .None, .Word, .C, 16, 12},
	0xdb = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xdc = {"call C, 0x%04x", .Call, .None, .Word, .C, 24, 12},
	0xdd = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xde = {"sbc 0x%02x", .Sbc, .A, .Byte, .Always, 8, 0},
	0xdf = {"rst 24", .Rst, .None, .None, .Always, 16, 0},
	0xe0 = {"ld [%s], a", .Ld, .High_Page, .A, .Always, 12, 0},
	0xe1 = {"pop hl", .Pop, .HL, .None, .Always, 12, 0},
	0xe2 = {"ld [0xff00 + c], a", .Ld, .At_C, .A, .Always, 8, 0},
	0xe3 = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xe4 = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xe5 = {"push hl", .Push, .None, .HL, .Always, 16, 0},
	0xe6 = {"and 0x%02x", .And, .A, .Byte, .Always, 8, 0},
	0xe7 = {"rst 32", .Rst, .None, .None, .Always, 16, 0},
	0xe8 = {"add sp, 0x%02x", .Add_SP, .SP, .Byte, .Always, 16, 0},
	0xe9 = {"jp hl", .Jp, .None, .HL, .Always, 4, 0},
	0xea = {"ld [0x%04x], a", .Ld, .At_Word, .A, .Always, 16, 0},
	0xeb = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xec = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xed = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xee = {"xor 0x%02x", .Xor, .A, .Byte, .Always, 8, 0},
	0xef = {"rst 40", .Rst, .None, .None, .Always, 16, 0},
	0xf0 = {"ld a, [%s]", .Ld, .A, .High_Page, .Always, 12, 0},
	0xf1 = {"pop af", .Pop, .AF, .None, .Always, 12, 0},
	0xf2 = {"ld a, [0xff00 + c]", .Ld, .A, .At_C, .Always, 8, 0},
	0xf3 = {"di", .Di, .None, .None, .Always, 4, 0},
	0xf4 = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xf5 = {"push af", .Push, .None, .AF, .Always, 16, 0},
	0xf6 = {"or 0x%02x", .Or, .A, .Byte, .Always, 8, 0},
	0xf7 = {"rst 48", .Rst, .None, .None, .Always, 16, 0},
	0xf8 = {"ld hl, sp + 0x%02x", .Ld_HL_SP, .HL, .Byte, .Always, 12, 0},
	0xf9 = {"ld sp, hl", .Ld, .SP, .HL, .Always, 8, 0},
	0xfa = {"ld a, [0x%04x]", .Ld, .A, .At_Word, .Always, 16, 0},
	0xfb = {"ei", .Ei, .None, .None, .Always, 4, 0},
	0xfc = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xfd = {"invalid", .Invalid, .None, .None, .Always, 0, 0},
	0xfe = {"cp 0x%02x", .Cp, .A, .Byte, .Always, 8, 0},
	0xff = {"rst 56", .Rst, .None, .None, .Always, 16, 0},
}

@(rodata, private = "file")
OPERANDS := [8]Gb_Operand{.B, .C, .D, .E, .H, .L, .At_HL, .A}

// The registers at 0xff00 + index
@(rodata, private = "file")
HARDWARE_REGISTERS := #partial [256]cstring {
	0x00 = "rP1",
	0x01 = "rSB",
	0x02 = "rSC",
	0x04 = "rDIV",
	0x05 = "rTIMA",
	0x06 = "rTMA",
	0x07 = "rTAC",
	0x0f = "rIF",
	0x10 = "rAUD1SWEEP",
	0x11 = "rAUD1LEN",
	0x12 = "rAUD1ENV",
	0x13 = "rAUD1LOW",
	0x14 = "rAUD1HIGH",
	0x16 = "rAUD2LEN",
	0x17 = "rAUD2ENV",
	0x18 = "rAUD2LOW",
	0x19 = "rAUD2HIGH",
	0x1a = "rAUD3ENA",
	0x1b = "rAUD3LEN",
	0x1c = "rAUD3LEVEL",
	0x1d = "rAUD3LOW",
	0x1e = "rAUD3HIGH",
	0x20 = "rAUD4LEN",
	0x21 = "rAUD4ENV",
	0x22 = "rAUD4POLY",
	0x23 = "rAUD4GO",
	0x24 = "rAUDVOL",
	0x25 = "rAUDTERM",
	0x26 = "rAUDENA",
	0x40 = "rLCDC",
	0x41 = "rSTAT",
	0x42 = "rSCY",
	0x43 = "rSCX",
	0x44 = "rLY",
	0x45 = "rLYC",
	0x46 = "rDMA",
	0x47 = "rBGP",
	0x48 = "rOBP0",
	0x49 = "rOBP1",
	0x4a = "rWY",
	0x4b = "rWX",
	0x4d = "rKEY1",
	0x4f = "rVBK",
	0x51 = "rHDMA1",
	0x52 = "rHDMA2",
	0x53 = "rHDMA3",
	0x54 = "rHDMA4",
	0x55 = "rHDMA5",
	0x56 = "rRP",
	0x68 = "rBCPS",
	0x69 = "rBCPD",
	0x6a = "rOCPS",
	0x6b = "rOCPD",
	0x70 = "rSVBK",
	0x76 = "rPCM12",
	0x77 = "rPCM34",
	0xff = "rIE",
}

@(private = "file")
opcode_size :: proc "contextless" (opcode: ^Gb_Opcode) -> c.int {
	#partial switch opcode.source {
	case .Byte, .High_Page:
		return 2
	case .Word, .At_Word:
		return 3
	}
	#partial switch opcode.destination {
	case .High_Page:
		return 2
	case .At_Word:
		return 3
	}
	return 2 if opcode.operation == .Prefix else 1
}

// The size of the instruction which starts with this byte
gb_size :: proc "contextless" (first: u8) -> c.int {
	return opcode_size(&OPCODES[first])
}

// Set the parts which depend on the byte after the prefix.
@(private = "file")
decode_prefixed :: proc "contextless" (instruction: ^Gb_Instruction, second: u8) {
	field := second >> 3 & 7
	instruction.destination = OPERANDS[second & 7]
	in_memory := instruction.destination == .At_HL
	instruction.cycles = 16 if in_memory else 8
	instruction.number = u16(field)
	switch second >> 6 {
	case 0:
		instruction.operation = Gb_Operation(u8(Gb_Operation.Rlc) + field)
	case 1:
		instruction.operation = .Bit
		instruction.cycles = 12 if in_memory else 8
	case 2:
		instruction.operation = .Res
	case 3:
		instruction.operation = .Set
	}
}

// Returns false if the instruction does not fit in data, which can be empty.
gb_decode :: proc "contextless" (data: []u8) -> (instruction: Gb_Instruction, ok: bool) {
	if len(data) == 0 {
		return
	}
	instruction.opcode = OPCODES[data[0]]
	instruction.size = opcode_size(&instruction.opcode)
	if len(data) < int(instruction.size) {
		return
	}
	switch {
	case instruction.operation == .Prefix:
		decode_prefixed(&instruction, data[1])
	case instruction.size == 2:
		instruction.number = u16(data[1])
	case instruction.size == 3:
		instruction.number = endian.unchecked_get_u16le(data[1:3])
	}
	return instruction, true
}

@(rodata, private = "file")
PREFIXED_FORMATS := #partial [Gb_Operation]cstring {
	.Rlc  = "rlc %s",
	.Rrc  = "rrc %s",
	.Rl   = "rl %s",
	.Rr   = "rr %s",
	.Sla  = "sla %s",
	.Sra  = "sra %s",
	.Swap = "swap %s",
	.Srl  = "srl %s",
	.Bit  = "bit %d, %s",
	.Res  = "res %d, %s",
	.Set  = "set %d, %s",
}

gb_append_text :: proc "contextless" (output: ^util.String_Buffer, instruction: ^Gb_Instruction) {
	if instruction.operation >= .Rlc {
		operand: cstring = "[hl]" if instruction.destination == .At_HL else GB_REGISTER_NAMES[instruction.destination]
		format := PREFIXED_FORMATS[instruction.operation]
		if instruction.operation >= .Bit {
			util.rz_strbuf_appendf(output, format, c.int(instruction.number), operand)
		} else {
			util.rz_strbuf_appendf(output, format, operand)
		}
	} else if instruction.source == .High_Page || instruction.destination == .High_Page {
		unknown: [len("0xff00") + 1]u8
		name := HARDWARE_REGISTERS[instruction.number]
		if name == nil {
			util.snprintf(raw_data(&unknown), len(unknown), "0xff%02x", c.uint(instruction.number))
			name = cstring(raw_data(&unknown))
		}
		util.rz_strbuf_appendf(output, instruction.format, name)
	} else if instruction.size == 1 {
		util.rz_strbuf_append(output, instruction.format)
	} else {
		util.rz_strbuf_appendf(output, instruction.format, c.uint(instruction.number))
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction, ok := gb_decode(data[:max(length, 0)])
	op.size = 0
	if ok {
		util.rz_strbuf_set(&op.buf_asm, "")
		gb_append_text(&op.buf_asm, &instruction)
		op.size = instruction.size
	}
	return op.size
}

@(export)
rz_asm_plugin_gb: Asm_Plugin = {
	name        = "gb",
	desc        = "GameBoy(TM) (z80-like)",
	arch        = "gb",
	author      = "condret",
	license     = "LGPL3",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
	assemble    = gb_assemble,
}
