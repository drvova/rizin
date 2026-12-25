// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2015-2016 riq <ricardoquesada@gmail.com>
// SPDX-FileCopyrightText: 2015-2016 qnix <qnix@0x80.org>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the MOS 6502 with its undocumented instructions.
package rz_arch

import "core:c"
import "core:encoding/endian"
import config "rz:config/odin"
import util "rz:util/odin"

// The names are the mnemonics, except for the undocumented Usbc, which is a sbc.
Mos6502_Operation :: enum u8 {
	Adc, And, Asl, Bcc, Bcs, Beq, Bit, Bmi, Bne, Bpl, Brk, Bvc,
	Bvs, Clc, Cld, Cli, Clv, Cmp, Cpx, Cpy, Dec, Dex, Dey, Eor,
	Inc, Inx, Iny, Jmp, Jsr, Lda, Ldx, Ldy, Lsr, Ora, Pha, Php,
	Pla, Plp, Rol, Ror, Rti, Rts, Sbc, Sec, Sed, Sei, Sta, Stx,
	Sty, Tax, Tay, Tsx, Txa, Txs, Tya,
	// Undocumented, except for the nop without an operand
	Usbc, Nop,
	Anc, Ane, Arr, Asr, Dcp, Hlt, Isb, Lae, Lax, Lxa, Rla, Rra,
	Sax, Sbx, Sha, Shs, Shx, Shy, Slo, Sre,
}

Mos6502_Mode :: enum u8 {
	Implied,
	Accumulator,
	Immediate,
	Zero_Page,
	Zero_Page_X,
	Zero_Page_Y,
	Absolute,
	Absolute_X,
	Absolute_Y,
	// A pointer to the target of jmp
	Indirect,
	// A pointer in the zero page, x selects it
	Indirect_X,
	// A pointer in the zero page, y is added to its value
	Indirect_Y,
	Relative,
}

Mos6502_Instruction :: struct {
	using opcode: Mos6502_Opcode,
	size:         c.int,
	// The byte or word after the opcode, or the target of a branch
	operand:      u64,
}

Mos6502_Opcode :: struct {
	operation:   Mos6502_Operation,
	mode:        Mos6502_Mode,
	cycles:      u8,
	// If a branch is taken or the index leaves the page
	slow_cycles: u8,
}

// Shared by the plugins of rz_asm and rz_analysis
Mos6502_State :: struct {
	// Some undocumented instructions combine A with a value that depends on the
	// chip and its temperature.
	magic: u8,
}

MOS6502_DEFAULT_MAGIC :: 0xee

@(rodata, private = "file")
OPCODES := [256]Mos6502_Opcode {
	0x00 = {.Brk, .Implied, 7, 0},
	0x01 = {.Ora, .Indirect_X, 6, 0},
	0x02 = {.Hlt, .Implied, 0, 0},
	0x03 = {.Slo, .Indirect_X, 8, 0},
	0x04 = {.Nop, .Zero_Page, 3, 0},
	0x05 = {.Ora, .Zero_Page, 3, 0},
	0x06 = {.Asl, .Zero_Page, 5, 0},
	0x07 = {.Slo, .Zero_Page, 5, 0},
	0x08 = {.Php, .Implied, 3, 0},
	0x09 = {.Ora, .Immediate, 2, 0},
	0x0a = {.Asl, .Accumulator, 2, 0},
	0x0b = {.Anc, .Immediate, 2, 0},
	0x0c = {.Nop, .Absolute, 4, 0},
	0x0d = {.Ora, .Absolute, 4, 0},
	0x0e = {.Asl, .Absolute, 6, 0},
	0x0f = {.Slo, .Absolute, 6, 0},
	0x10 = {.Bpl, .Relative, 3, 4},
	0x11 = {.Ora, .Indirect_Y, 5, 6},
	0x12 = {.Hlt, .Implied, 0, 0},
	0x13 = {.Slo, .Indirect_Y, 8, 0},
	0x14 = {.Nop, .Zero_Page_X, 4, 0},
	0x15 = {.Ora, .Zero_Page_X, 4, 0},
	0x16 = {.Asl, .Zero_Page_X, 6, 0},
	0x17 = {.Slo, .Zero_Page_X, 6, 0},
	0x18 = {.Clc, .Implied, 2, 0},
	0x19 = {.Ora, .Absolute_Y, 4, 5},
	0x1a = {.Nop, .Implied, 2, 0},
	0x1b = {.Slo, .Absolute_Y, 7, 0},
	0x1c = {.Nop, .Absolute_X, 4, 5},
	0x1d = {.Ora, .Absolute_X, 4, 5},
	0x1e = {.Asl, .Absolute_X, 7, 0},
	0x1f = {.Slo, .Absolute_X, 7, 0},
	0x20 = {.Jsr, .Absolute, 6, 0},
	0x21 = {.And, .Indirect_X, 6, 0},
	0x22 = {.Hlt, .Implied, 0, 0},
	0x23 = {.Rla, .Indirect_X, 8, 0},
	0x24 = {.Bit, .Zero_Page, 5, 0},
	0x25 = {.And, .Zero_Page, 3, 0},
	0x26 = {.Rol, .Zero_Page, 5, 0},
	0x27 = {.Rla, .Zero_Page, 5, 0},
	0x28 = {.Plp, .Implied, 4, 0},
	0x29 = {.And, .Immediate, 2, 0},
	0x2a = {.Rol, .Accumulator, 2, 0},
	0x2b = {.Anc, .Immediate, 2, 0},
	0x2c = {.Bit, .Absolute, 6, 0},
	0x2d = {.And, .Absolute, 4, 0},
	0x2e = {.Rol, .Absolute, 6, 0},
	0x2f = {.Rla, .Absolute, 6, 0},
	0x30 = {.Bmi, .Relative, 3, 4},
	0x31 = {.And, .Indirect_Y, 5, 6},
	0x32 = {.Hlt, .Implied, 0, 0},
	0x33 = {.Rla, .Indirect_Y, 8, 0},
	0x34 = {.Nop, .Zero_Page_X, 4, 0},
	0x35 = {.And, .Zero_Page_X, 4, 0},
	0x36 = {.Rol, .Zero_Page_X, 6, 0},
	0x37 = {.Rla, .Zero_Page_X, 6, 0},
	0x38 = {.Sec, .Implied, 2, 0},
	0x39 = {.And, .Absolute_Y, 4, 5},
	0x3a = {.Nop, .Implied, 2, 0},
	0x3b = {.Rla, .Absolute_Y, 7, 0},
	0x3c = {.Nop, .Absolute_X, 4, 5},
	0x3d = {.And, .Absolute_X, 4, 5},
	0x3e = {.Rol, .Absolute_X, 7, 0},
	0x3f = {.Rla, .Absolute_X, 7, 0},
	0x40 = {.Rti, .Implied, 6, 0},
	0x41 = {.Eor, .Indirect_X, 6, 0},
	0x42 = {.Hlt, .Implied, 0, 0},
	0x43 = {.Sre, .Indirect_X, 8, 0},
	0x44 = {.Nop, .Zero_Page, 3, 0},
	0x45 = {.Eor, .Zero_Page, 3, 0},
	0x46 = {.Lsr, .Zero_Page, 5, 0},
	0x47 = {.Sre, .Zero_Page, 5, 0},
	0x48 = {.Pha, .Implied, 3, 0},
	0x49 = {.Eor, .Immediate, 2, 0},
	0x4a = {.Lsr, .Accumulator, 2, 0},
	0x4b = {.Asr, .Immediate, 2, 0},
	0x4c = {.Jmp, .Absolute, 3, 0},
	0x4d = {.Eor, .Absolute, 4, 0},
	0x4e = {.Lsr, .Absolute, 6, 0},
	0x4f = {.Sre, .Absolute, 6, 0},
	0x50 = {.Bvc, .Relative, 3, 4},
	0x51 = {.Eor, .Indirect_Y, 5, 6},
	0x52 = {.Hlt, .Implied, 0, 0},
	0x53 = {.Sre, .Indirect_Y, 8, 0},
	0x54 = {.Nop, .Zero_Page_X, 4, 0},
	0x55 = {.Eor, .Zero_Page_X, 4, 0},
	0x56 = {.Lsr, .Zero_Page_X, 6, 0},
	0x57 = {.Sre, .Zero_Page_X, 6, 0},
	0x58 = {.Cli, .Implied, 2, 0},
	0x59 = {.Eor, .Absolute_Y, 4, 5},
	0x5a = {.Nop, .Implied, 2, 0},
	0x5b = {.Sre, .Absolute_Y, 7, 0},
	0x5c = {.Nop, .Absolute_X, 4, 5},
	0x5d = {.Eor, .Absolute_X, 4, 5},
	0x5e = {.Lsr, .Absolute_X, 7, 0},
	0x5f = {.Sre, .Absolute_X, 7, 0},
	0x60 = {.Rts, .Implied, 6, 0},
	0x61 = {.Adc, .Indirect_X, 6, 0},
	0x62 = {.Hlt, .Implied, 0, 0},
	0x63 = {.Rra, .Indirect_X, 8, 0},
	0x64 = {.Nop, .Zero_Page, 3, 0},
	0x65 = {.Adc, .Zero_Page, 3, 0},
	0x66 = {.Ror, .Zero_Page, 5, 0},
	0x67 = {.Rra, .Zero_Page, 5, 0},
	0x68 = {.Pla, .Implied, 4, 0},
	0x69 = {.Adc, .Immediate, 2, 0},
	0x6a = {.Ror, .Accumulator, 2, 0},
	0x6b = {.Arr, .Immediate, 2, 0},
	0x6c = {.Jmp, .Indirect, 5, 0},
	0x6d = {.Adc, .Absolute, 4, 0},
	0x6e = {.Ror, .Absolute, 6, 0},
	0x6f = {.Rra, .Absolute, 6, 0},
	0x70 = {.Bvs, .Relative, 3, 4},
	0x71 = {.Adc, .Indirect_Y, 5, 6},
	0x72 = {.Hlt, .Implied, 0, 0},
	0x73 = {.Rra, .Indirect_Y, 8, 0},
	0x74 = {.Nop, .Zero_Page_X, 4, 0},
	0x75 = {.Adc, .Zero_Page_X, 4, 0},
	0x76 = {.Ror, .Zero_Page_X, 6, 0},
	0x77 = {.Rra, .Zero_Page_X, 6, 0},
	0x78 = {.Sei, .Implied, 2, 0},
	0x79 = {.Adc, .Absolute_Y, 4, 5},
	0x7a = {.Nop, .Implied, 2, 0},
	0x7b = {.Rra, .Absolute_Y, 7, 0},
	0x7c = {.Nop, .Absolute_X, 4, 5},
	0x7d = {.Adc, .Absolute_X, 4, 5},
	0x7e = {.Ror, .Absolute_X, 7, 0},
	0x7f = {.Rra, .Absolute_X, 7, 0},
	0x80 = {.Nop, .Immediate, 2, 0},
	0x81 = {.Sta, .Indirect_X, 6, 0},
	0x82 = {.Nop, .Immediate, 2, 0},
	0x83 = {.Sax, .Indirect_X, 6, 0},
	0x84 = {.Sty, .Zero_Page, 5, 0},
	0x85 = {.Sta, .Zero_Page, 3, 0},
	0x86 = {.Stx, .Zero_Page, 5, 0},
	0x87 = {.Sax, .Zero_Page, 3, 0},
	0x88 = {.Dey, .Implied, 2, 0},
	0x89 = {.Nop, .Immediate, 2, 0},
	0x8a = {.Txa, .Implied, 2, 0},
	0x8b = {.Ane, .Immediate, 2, 0},
	0x8c = {.Sty, .Absolute, 6, 0},
	0x8d = {.Sta, .Absolute, 4, 0},
	0x8e = {.Stx, .Absolute, 6, 0},
	0x8f = {.Sax, .Absolute, 4, 0},
	0x90 = {.Bcc, .Relative, 3, 4},
	0x91 = {.Sta, .Indirect_Y, 5, 6},
	0x92 = {.Hlt, .Implied, 0, 0},
	0x93 = {.Sha, .Indirect_Y, 6, 0},
	0x94 = {.Sty, .Zero_Page_X, 6, 0},
	0x95 = {.Sta, .Zero_Page_X, 4, 0},
	0x96 = {.Stx, .Zero_Page_Y, 6, 0},
	0x97 = {.Sax, .Zero_Page_Y, 4, 0},
	0x98 = {.Tya, .Implied, 2, 0},
	0x99 = {.Sta, .Absolute_Y, 4, 5},
	0x9a = {.Txs, .Implied, 2, 0},
	0x9b = {.Shs, .Absolute_Y, 5, 0},
	0x9c = {.Shy, .Absolute_X, 5, 0},
	0x9d = {.Sta, .Absolute_X, 4, 5},
	0x9e = {.Shx, .Absolute_Y, 5, 0},
	0x9f = {.Sha, .Absolute_Y, 6, 0},
	0xa0 = {.Ldy, .Immediate, 2, 0},
	0xa1 = {.Lda, .Indirect_X, 6, 0},
	0xa2 = {.Ldx, .Immediate, 2, 0},
	0xa3 = {.Lax, .Indirect_X, 6, 0},
	0xa4 = {.Ldy, .Zero_Page, 5, 0},
	0xa5 = {.Lda, .Zero_Page, 3, 0},
	0xa6 = {.Ldx, .Zero_Page, 5, 0},
	0xa7 = {.Lax, .Zero_Page, 3, 0},
	0xa8 = {.Tay, .Implied, 2, 0},
	0xa9 = {.Lda, .Immediate, 2, 0},
	0xaa = {.Tax, .Implied, 2, 0},
	0xab = {.Lxa, .Immediate, 2, 0},
	0xac = {.Ldy, .Absolute, 6, 0},
	0xad = {.Lda, .Absolute, 4, 0},
	0xae = {.Ldx, .Absolute, 6, 0},
	0xaf = {.Lax, .Absolute, 4, 0},
	0xb0 = {.Bcs, .Relative, 3, 4},
	0xb1 = {.Lda, .Indirect_Y, 5, 6},
	0xb2 = {.Hlt, .Implied, 0, 0},
	0xb3 = {.Lax, .Indirect_Y, 5, 6},
	0xb4 = {.Ldy, .Zero_Page_X, 6, 0},
	0xb5 = {.Lda, .Zero_Page_X, 4, 0},
	0xb6 = {.Ldx, .Zero_Page_Y, 6, 0},
	0xb7 = {.Lax, .Zero_Page_Y, 4, 0},
	0xb8 = {.Clv, .Implied, 2, 0},
	0xb9 = {.Lda, .Absolute_Y, 4, 5},
	0xba = {.Tsx, .Implied, 2, 0},
	0xbb = {.Lae, .Absolute_Y, 4, 5},
	0xbc = {.Ldy, .Absolute_X, 7, 0},
	0xbd = {.Lda, .Absolute_X, 4, 5},
	0xbe = {.Ldx, .Absolute_Y, 7, 0},
	0xbf = {.Lax, .Absolute_Y, 4, 5},
	0xc0 = {.Cpy, .Immediate, 2, 0},
	0xc1 = {.Cmp, .Indirect_X, 6, 0},
	0xc2 = {.Nop, .Immediate, 2, 0},
	0xc3 = {.Dcp, .Indirect_X, 8, 0},
	0xc4 = {.Cpy, .Zero_Page, 5, 0},
	0xc5 = {.Cmp, .Zero_Page, 3, 0},
	0xc6 = {.Dec, .Zero_Page, 5, 0},
	0xc7 = {.Dcp, .Zero_Page, 5, 0},
	0xc8 = {.Iny, .Implied, 2, 0},
	0xc9 = {.Cmp, .Immediate, 2, 0},
	0xca = {.Dex, .Implied, 2, 0},
	0xcb = {.Sbx, .Immediate, 2, 0},
	0xcc = {.Cpy, .Absolute, 6, 0},
	0xcd = {.Cmp, .Absolute, 4, 0},
	0xce = {.Dec, .Absolute, 6, 0},
	0xcf = {.Dcp, .Absolute, 6, 0},
	0xd0 = {.Bne, .Relative, 3, 4},
	0xd1 = {.Cmp, .Indirect_Y, 5, 6},
	0xd2 = {.Hlt, .Implied, 0, 0},
	0xd3 = {.Dcp, .Indirect_Y, 8, 0},
	0xd4 = {.Nop, .Zero_Page_X, 4, 0},
	0xd5 = {.Cmp, .Zero_Page_X, 4, 0},
	0xd6 = {.Dec, .Zero_Page_X, 6, 0},
	0xd7 = {.Dcp, .Zero_Page_X, 6, 0},
	0xd8 = {.Cld, .Implied, 2, 0},
	0xd9 = {.Cmp, .Absolute_Y, 4, 5},
	0xda = {.Nop, .Implied, 2, 0},
	0xdb = {.Dcp, .Absolute_Y, 7, 0},
	0xdc = {.Nop, .Absolute_X, 4, 5},
	0xdd = {.Cmp, .Absolute_X, 4, 5},
	0xde = {.Dec, .Absolute_X, 7, 0},
	0xdf = {.Dcp, .Absolute_X, 7, 0},
	0xe0 = {.Cpx, .Immediate, 2, 0},
	0xe1 = {.Sbc, .Indirect_X, 6, 0},
	0xe2 = {.Nop, .Immediate, 2, 0},
	0xe3 = {.Isb, .Indirect_X, 8, 0},
	0xe4 = {.Cpx, .Zero_Page, 5, 0},
	0xe5 = {.Sbc, .Zero_Page, 3, 0},
	0xe6 = {.Inc, .Zero_Page, 5, 0},
	0xe7 = {.Isb, .Zero_Page, 5, 0},
	0xe8 = {.Inx, .Implied, 2, 0},
	0xe9 = {.Sbc, .Immediate, 2, 0},
	0xea = {.Nop, .Implied, 2, 0},
	0xeb = {.Usbc, .Immediate, 0, 0},
	0xec = {.Cpx, .Absolute, 6, 0},
	0xed = {.Sbc, .Absolute, 4, 0},
	0xee = {.Inc, .Absolute, 6, 0},
	0xef = {.Isb, .Absolute, 6, 0},
	0xf0 = {.Beq, .Relative, 3, 4},
	0xf1 = {.Sbc, .Indirect_Y, 5, 6},
	0xf2 = {.Hlt, .Implied, 0, 0},
	0xf3 = {.Isb, .Indirect_Y, 8, 0},
	0xf4 = {.Nop, .Zero_Page_X, 4, 0},
	0xf5 = {.Sbc, .Zero_Page_X, 4, 0},
	0xf6 = {.Inc, .Zero_Page_X, 6, 0},
	0xf7 = {.Isb, .Zero_Page_X, 6, 0},
	0xf8 = {.Sed, .Implied, 2, 0},
	0xf9 = {.Sbc, .Absolute_Y, 4, 5},
	0xfa = {.Nop, .Implied, 2, 0},
	0xfb = {.Isb, .Absolute_Y, 7, 0},
	0xfc = {.Nop, .Absolute_X, 4, 5},
	0xfd = {.Sbc, .Absolute_X, 4, 5},
	0xfe = {.Inc, .Absolute_X, 7, 0},
	0xff = {.Isb, .Absolute_X, 7, 0},
}

@(rodata)
MOS6502_MNEMONICS := [Mos6502_Operation]cstring {
	.Adc  = "adc",
	.And  = "and",
	.Asl  = "asl",
	.Bcc  = "bcc",
	.Bcs  = "bcs",
	.Beq  = "beq",
	.Bit  = "bit",
	.Bmi  = "bmi",
	.Bne  = "bne",
	.Bpl  = "bpl",
	.Brk  = "brk",
	.Bvc  = "bvc",
	.Bvs  = "bvs",
	.Clc  = "clc",
	.Cld  = "cld",
	.Cli  = "cli",
	.Clv  = "clv",
	.Cmp  = "cmp",
	.Cpx  = "cpx",
	.Cpy  = "cpy",
	.Dec  = "dec",
	.Dex  = "dex",
	.Dey  = "dey",
	.Eor  = "eor",
	.Inc  = "inc",
	.Inx  = "inx",
	.Iny  = "iny",
	.Jmp  = "jmp",
	.Jsr  = "jsr",
	.Lda  = "lda",
	.Ldx  = "ldx",
	.Ldy  = "ldy",
	.Lsr  = "lsr",
	.Ora  = "ora",
	.Pha  = "pha",
	.Php  = "php",
	.Pla  = "pla",
	.Plp  = "plp",
	.Rol  = "rol",
	.Ror  = "ror",
	.Rti  = "rti",
	.Rts  = "rts",
	.Sbc  = "sbc",
	.Sec  = "sec",
	.Sed  = "sed",
	.Sei  = "sei",
	.Sta  = "sta",
	.Stx  = "stx",
	.Sty  = "sty",
	.Tax  = "tax",
	.Tay  = "tay",
	.Tsx  = "tsx",
	.Txa  = "txa",
	.Txs  = "txs",
	.Tya  = "tya",
	.Usbc = "sbc",
	.Nop  = "nop",
	.Anc  = "anc",
	.Ane  = "ane",
	.Arr  = "arr",
	.Asr  = "asr",
	.Dcp  = "dcp",
	.Hlt  = "hlt",
	.Isb  = "isb",
	.Lae  = "lae",
	.Lax  = "lax",
	.Lxa  = "lxa",
	.Rla  = "rla",
	.Rra  = "rra",
	.Sax  = "sax",
	.Sbx  = "sbx",
	.Sha  = "sha",
	.Shs  = "shs",
	.Shx  = "shx",
	.Shy  = "shy",
	.Slo  = "slo",
	.Sre  = "sre",
}

@(private = "file")
Mode_Info :: struct {
	size:   c.int,
	// Of the mnemonic and the operand
	format: cstring,
}

@(rodata, private = "file")
MODES := [Mos6502_Mode]Mode_Info {
	.Implied     = {1, "%s"},
	.Accumulator = {1, "%s a"},
	.Immediate   = {2, "%s #0x%02x"},
	.Zero_Page   = {2, "%s 0x%02x"},
	.Zero_Page_X = {2, "%s 0x%02x,x"},
	.Zero_Page_Y = {2, "%s 0x%02x,y"},
	.Absolute    = {3, "%s 0x%04x"},
	.Absolute_X  = {3, "%s 0x%04x,x"},
	.Absolute_Y  = {3, "%s 0x%04x,y"},
	.Indirect    = {3, "%s (0x%04x)"},
	.Indirect_X  = {2, "%s (0x%02x,x)"},
	.Indirect_Y  = {2, "%s (0x%02x),y"},
	.Relative    = {2, "%s 0x%04x"},
}

// Returns false if the instruction does not fit in data, which must not be empty.
// The opcode is valid in both cases.
mos6502_decode :: proc "contextless" (data: []u8, address: u64) -> (instruction: Mos6502_Instruction, ok: bool) {
	instruction.opcode = OPCODES[data[0]]
	instruction.size = MODES[instruction.mode].size
	if len(data) < int(instruction.size) {
		return instruction, false
	}
	switch {
	case instruction.mode == .Relative:
		instruction.operand = address + 2 + u64(i8(data[1]))
	case instruction.size == 2:
		instruction.operand = u64(data[1])
	case instruction.size == 3:
		instruction.operand = u64(endian.unchecked_get_u16le(data[1:3]))
	}
	return instruction, true
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	instruction, ok := mos6502_decode(data[:length], a.pc)
	if !ok {
		if instruction.operation == .Sbc || instruction.operation >= .Usbc {
			util.rz_strbuf_set(&op.buf_asm, "truncated")
		}
		return 0
	}
	util.rz_strbuf_setf(
		&op.buf_asm,
		MODES[instruction.mode].format,
		MOS6502_MNEMONICS[instruction.operation],
		c.uint(instruction.operand),
	)
	op.size = instruction.size
	return op.size
}

@(private = "file")
get_magic :: proc "c" (user, value: rawptr) -> c.bool {
	if user == nil {
		return false
	}
	(^u64)(value)^ = u64((^Mos6502_State)(user).magic)
	return true
}

@(private = "file")
set_magic :: proc "c" (user, value: rawptr) -> c.bool {
	if user == nil {
		return false
	}
	(^Mos6502_State)(user).magic = u8((^u64)(value)^)
	return true
}

@(private = "file")
get_config :: proc "c" (user: rawptr) -> ^config.Config {
	if !util.precondition(user != nil) {
		return nil
	}
	result := config.rz_config_new(nil)
	if result == nil {
		return nil
	}
	config.rz_config_add_bind(
		result,
		"plugins.6502.magic",
		"Determines the magic number certain illegal opcodes use.",
		u32(config.Type.Integer),
		get_magic,
		set_magic,
		nil,
		user,
	)
	return result
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := (^Mos6502_State)(util.calloc(1, size_of(Mos6502_State)))
	if state == nil {
		return false
	}
	state.magic = MOS6502_DEFAULT_MAGIC
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	util.free(user)
	return true
}

@(export)
rz_asm_plugin_6502: Asm_Plugin = {
	name        = "6502",
	desc        = "6502/NES/C64/Tamagotchi/T-1000 CPU",
	arch        = "6502",
	license     = "LGPL3",
	bits        = 8 | 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	init        = init,
	fini        = fini,
	disassemble = disassemble,
	get_config  = get_config,
}
