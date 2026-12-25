// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2025 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the Hitachi/Renesas H8/300 family. They are 1 to 5
// big-endian words long, and the first byte selects a few possible encodings.
package rz_arch

import "core:c"
import util "rz:util/odin"

H8300_Cpu :: enum u8 {
	// H8/300H in advanced mode: 24 bit addresses and 32 bit registers
	H8300h,
	H8300,
	H8300l,
}

// The values are the ids of the analysis ops.
H8300_Id :: enum u8 {
	Invalid,
	Mov_B,
	Mov_W,
	Mov_L,
	Movfpe,
	Movtpe,
	Addx,
	Add_B,
	Add_W,
	Add_L,
	Cmp_B,
	Cmp_W,
	Cmp_L,
	Subx,
	Xor_B,
	Xor_W,
	Xor_L,
	And_B,
	And_W,
	And_L,
	Nop,
	Sleep,
	Stc_B,
	Stc_W,
	Ldc_B,
	Ldc_W,
	Orc,
	Xorc,
	Andc,
	Inc_B,
	Inc_W,
	Inc_L,
	Adds,
	Daa,
	Shal_B,
	Shar_B,
	Shll_B,
	Shlr_B,
	Rotl_B,
	Rotr_B,
	Rotxl_B,
	Rotxr_B,
	Rotl_W,
	Rotr_W,
	Rotxl_W,
	Rotxr_W,
	Shal_W,
	Shar_W,
	Shll_W,
	Shlr_W,
	Rotl_L,
	Rotr_L,
	Rotxl_L,
	Rotxr_L,
	Shal_L,
	Shar_L,
	Shll_L,
	Shlr_L,
	Neg_B,
	Not_B,
	Or_B,
	Neg_W,
	Not_W,
	Or_W,
	Neg_L,
	Not_L,
	Or_L,
	Sub_B,
	Sub_W,
	Sub_L,
	Dec_B,
	Dec_W,
	Dec_L,
	Subs,
	Das,
	Bra,
	Brn,
	Bhi,
	Bls,
	Bcc,
	Bcs,
	Bne,
	Beq,
	Bvc,
	Bvs,
	Bpl,
	Bmi,
	Bge,
	Blt,
	Bgt,
	Ble,
	Mulxu_B,
	Mulxu_W,
	Mulxs_B,
	Mulxs_W,
	Divxu_B,
	Divxu_W,
	Divxs_B,
	Divxs_W,
	Rts,
	Bsr,
	Rte,
	Jmp,
	Jsr,
	Bset,
	Bnot,
	Bclr,
	Btst,
	Bst,
	Bxor,
	Band,
	Bild,
	Eepmov_B,
	Eepmov_W,
	Exts_W,
	Exts_L,
	Extu_W,
	Extu_L,
	Biand,
	Bist,
	Bor,
	Bior,
	Bixor,
	Bld,
	Pop_W,
	Push_W,
	Pop_L,
	Push_L,
	Trapa,
}

H8300_Register :: enum u8 {
	Invalid,
	R0h,
	R1h,
	R2h,
	R3h,
	R4h,
	R5h,
	R6h,
	R7h,
	R0l,
	R1l,
	R2l,
	R3l,
	R4l,
	R5l,
	R6l,
	R7l,
	R0,
	R1,
	R2,
	R3,
	R4,
	R5,
	R6,
	R7,
	E0,
	E1,
	E2,
	E3,
	E4,
	E5,
	E6,
	E7,
	Er0,
	Er1,
	Er2,
	Er3,
	Er4,
	Er5,
	Er6,
	Er7,
}

H8300_Operand_Kind :: enum u8 {
	None,
	Register_8,
	Register_16,
	Register_32,
	Ccr,
	Immediate,
	// @aa
	Absolute,
	// .+disp, from the end of the instruction
	Relative,
	// @@aa:8
	Memory_Indirect,
	// @Rn
	Indirect,
	// @(disp,Rn)
	Displacement,
	// @Rn+
	Post_Increment,
	// @-Rn
	Pre_Decrement,
}

H8300_Operand :: struct {
	kind:         H8300_Operand_Kind,
	register:     H8300_Register,
	// The immediate value or absolute address
	value:        u32,
	displacement: i32,
}

H8300_Instruction :: struct {
	id:            H8300_Id,
	cpu:           H8300_Cpu,
	size:          u8,
	operand_count: u8,
	operands:      [2]H8300_Operand,
	pc:            u64,
}

@(rodata, private = "file")
NAMES := [H8300_Id]cstring {
	.Invalid  = "invalid",
	.Mov_B    = "mov.b",
	.Mov_W    = "mov.w",
	.Mov_L    = "mov.l",
	.Movfpe   = "movfpe",
	.Movtpe   = "movtpe",
	.Addx     = "addx",
	.Add_B    = "add.b",
	.Add_W    = "add.w",
	.Add_L    = "add.l",
	.Cmp_B    = "cmp.b",
	.Cmp_W    = "cmp.w",
	.Cmp_L    = "cmp.l",
	.Subx     = "subx",
	.Xor_B    = "xor.b",
	.Xor_W    = "xor.w",
	.Xor_L    = "xor.l",
	.And_B    = "and.b",
	.And_W    = "and.w",
	.And_L    = "and.l",
	.Nop      = "nop",
	.Sleep    = "sleep",
	.Stc_B    = "stc.b",
	.Stc_W    = "stc.w",
	.Ldc_B    = "ldc.b",
	.Ldc_W    = "ldc.w",
	.Orc      = "orc",
	.Xorc     = "xorc",
	.Andc     = "andc",
	.Inc_B    = "inc.b",
	.Inc_W    = "inc.w",
	.Inc_L    = "inc.l",
	.Adds     = "adds",
	.Daa      = "daa",
	.Shal_B   = "shal.b",
	.Shar_B   = "shar.b",
	.Shll_B   = "shll.b",
	.Shlr_B   = "shlr.b",
	.Rotl_B   = "rotl.b",
	.Rotr_B   = "rotr.b",
	.Rotxl_B  = "rotxl.b",
	.Rotxr_B  = "rotxr.b",
	.Rotl_W   = "rotl.w",
	.Rotr_W   = "rotr.w",
	.Rotxl_W  = "rotxl.w",
	.Rotxr_W  = "rotxr.w",
	.Shal_W   = "shal.w",
	.Shar_W   = "shar.w",
	.Shll_W   = "shll.w",
	.Shlr_W   = "shlr.w",
	.Rotl_L   = "rotl.l",
	.Rotr_L   = "rotr.l",
	.Rotxl_L  = "rotxl.l",
	.Rotxr_L  = "rotxr.l",
	.Shal_L   = "shal.l",
	.Shar_L   = "shar.l",
	.Shll_L   = "shll.l",
	.Shlr_L   = "shlr.l",
	.Neg_B    = "neg.b",
	.Not_B    = "not.b",
	.Or_B     = "or.b",
	.Neg_W    = "neg.w",
	.Not_W    = "not.w",
	.Or_W     = "or.w",
	.Neg_L    = "neg.l",
	.Not_L    = "not.l",
	.Or_L     = "or.l",
	.Sub_B    = "sub.b",
	.Sub_W    = "sub.w",
	.Sub_L    = "sub.l",
	.Dec_B    = "dec.b",
	.Dec_W    = "dec.w",
	.Dec_L    = "dec.l",
	.Subs     = "subs",
	.Das      = "das",
	.Bra      = "bra",
	.Brn      = "brn",
	.Bhi      = "bhi",
	.Bls      = "bls",
	.Bcc      = "bcc",
	.Bcs      = "bcs",
	.Bne      = "bne",
	.Beq      = "beq",
	.Bvc      = "bvc",
	.Bvs      = "bvs",
	.Bpl      = "bpl",
	.Bmi      = "bmi",
	.Bge      = "bge",
	.Blt      = "blt",
	.Bgt      = "bgt",
	.Ble      = "ble",
	.Mulxu_B  = "mulxu.b",
	.Mulxu_W  = "mulxu.w",
	.Mulxs_B  = "mulxs.b",
	.Mulxs_W  = "mulxs.w",
	.Divxu_B  = "divxu.b",
	.Divxu_W  = "divxu.w",
	.Divxs_B  = "divxs.b",
	.Divxs_W  = "divxs.w",
	.Rts      = "rts",
	.Bsr      = "bsr",
	.Rte      = "rte",
	.Jmp      = "jmp",
	.Jsr      = "jsr",
	.Bset     = "bset",
	.Bnot     = "bnot",
	.Bclr     = "bclr",
	.Btst     = "btst",
	.Bst      = "bst",
	.Bxor     = "bxor",
	.Band     = "band",
	.Bild     = "bild",
	.Eepmov_B = "eepmov.b",
	.Eepmov_W = "eepmov.w",
	.Exts_W   = "exts.w",
	.Exts_L   = "exts.l",
	.Extu_W   = "extu.w",
	.Extu_L   = "extu.l",
	.Biand    = "biand",
	.Bist     = "bist",
	.Bor      = "bor",
	.Bior     = "bior",
	.Bixor    = "bixor",
	.Bld      = "bld",
	.Pop_W    = "pop.w",
	.Push_W   = "push.w",
	.Pop_L    = "pop.l",
	.Push_L   = "push.l",
	.Trapa    = "trapa",
}

@(rodata)
h8300_register_names := [H8300_Register]cstring {
	.Invalid = "reg_invalid",
	.R0h     = "r0h",
	.R1h     = "r1h",
	.R2h     = "r2h",
	.R3h     = "r3h",
	.R4h     = "r4h",
	.R5h     = "r5h",
	.R6h     = "r6h",
	.R7h     = "r7h",
	.R0l     = "r0l",
	.R1l     = "r1l",
	.R2l     = "r2l",
	.R3l     = "r3l",
	.R4l     = "r4l",
	.R5l     = "r5l",
	.R6l     = "r6l",
	.R7l     = "r7l",
	.R0      = "r0",
	.R1      = "r1",
	.R2      = "r2",
	.R3      = "r3",
	.R4      = "r4",
	.R5      = "r5",
	.R6      = "r6",
	.R7      = "r7",
	.E0      = "e0",
	.E1      = "e1",
	.E2      = "e2",
	.E3      = "e3",
	.E4      = "e4",
	.E5      = "e5",
	.E6      = "e6",
	.E7      = "e7",
	.Er0     = "er0",
	.Er1     = "er1",
	.Er2     = "er2",
	.Er3     = "er3",
	.Er4     = "er4",
	.Er5     = "er5",
	.Er6     = "er6",
	.Er7     = "er7",
}

// A part of the encoding which is an operand. The number of the byte in Field
// is the one of the register, or of the first byte of the value.
@(private = "file")
Part :: enum u8 {
	None,
	// The registers are in the lower or upper 4 bits
	R8_Low,
	R8_High,
	R16_Low,
	R16_High,
	R32_Low,
	R32_High,
	// ERn on the H8/300H, Rn on the others
	Pointer_Low,
	Indirect,
	Post_Increment,
	Pre_Decrement,
	// The displacement is at the end
	Displacement_16,
	Displacement_24,
	// The short addresses of data are in the upper part of the address space
	Absolute_8,
	Absolute_16,
	Absolute_24,
	Target_24,
	Memory_Indirect,
	Relative_8,
	Relative_16,
	Immediate_8,
	Immediate_16,
	Immediate_32,
	// The number of a bit, or of a trap, in the upper 4 bits
	Bit,
	Vector,
	// Implied by the opcode
	One,
	Two,
	Four,
	Ccr,
}

@(private = "file")
Field :: struct {
	part: Part,
	byte: u8,
}

// mask and bits belong to the first `size` bytes, or to the first 8 ones.
@(private = "file")
Encoding :: struct {
	mask:   u64,
	bits:   u64,
	id:     H8300_Id,
	size:   u8,
	cpus:   Cpus,
	fields: [2]Field,
}

@(private = "file")
Cpus :: bit_set[H8300_Cpu;u8]

@(private = "file")
ALL :: Cpus{.H8300h, .H8300, .H8300l}

@(private = "file")
H :: Cpus{.H8300h}

@(private = "file")
NOT_L :: Cpus{.H8300h, .H8300}

@(private = "file")
R8_R8 :: [2]Field{{.R8_High, 1}, {.R8_Low, 1}}

@(private = "file")
R16_R16 :: [2]Field{{.R16_High, 1}, {.R16_Low, 1}}

@(private = "file")
R32_R32 :: [2]Field{{.R32_High, 1}, {.R32_Low, 1}}

@(private = "file")
R8_R16 :: [2]Field{{.R8_High, 1}, {.R16_Low, 1}}

@(private = "file")
BIT_R8 :: [2]Field{{.Bit, 1}, {.R8_Low, 1}}

@(private = "file")
IMMEDIATE_R8 :: [2]Field{{.Immediate_8, 1}, {.R8_Low, 0}}

@(private = "file")
IMMEDIATE_CCR :: [2]Field{{.Immediate_8, 1}, {.Ccr, 0}}

@(private = "file")
SHORT_BRANCH :: [2]Field{{.Relative_8, 1}, {}}

@(private = "file")
LONG_BRANCH :: [2]Field{{.Relative_16, 2}, {}}

@(private = "file")
BIT_INDIRECT :: [2]Field{{.Bit, 3}, {.Indirect, 1}}

@(private = "file")
R8_INDIRECT :: [2]Field{{.R8_High, 3}, {.Indirect, 1}}

@(private = "file")
BIT_ABSOLUTE :: [2]Field{{.Bit, 3}, {.Absolute_8, 1}}

@(private = "file")
R8_ABSOLUTE :: [2]Field{{.R8_High, 3}, {.Absolute_8, 1}}

// The tables are divided by the first byte. The first encoding that fits is the
// one of the instruction.
@(rodata, private = "file")
ENCODINGS_0X := [?]Encoding {
	{0xff00, 0x0000, .Nop, 2, ALL, {}},
	{0xff00, 0x0200, .Stc_B, 2, ALL, {{.Ccr, 0}, {.R8_Low, 1}}},
	{0xff00, 0x0300, .Ldc_B, 2, ALL, {{.R8_Low, 1}, {.Ccr, 0}}},
	{0xff00, 0x0400, .Orc, 2, ALL, IMMEDIATE_CCR},
	{0xff00, 0x0500, .Xorc, 2, ALL, IMMEDIATE_CCR},
	{0xff00, 0x0600, .Andc, 2, ALL, IMMEDIATE_CCR},
	{0xff00, 0x0700, .Ldc_B, 2, ALL, IMMEDIATE_CCR},
	{0xff00, 0x0800, .Add_B, 2, ALL, R8_R8},
	{0xff00, 0x0900, .Add_W, 2, ALL, R16_R16},
	{0xfff0, 0x0a00, .Inc_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xff88, 0x0a80, .Add_L, 2, H, R32_R32},
	{0xfff8, 0x0b00, .Adds, 2, ALL, {{.One, 0}, {.Pointer_Low, 1}}},
	{0xfff8, 0x0b80, .Adds, 2, ALL, {{.Two, 0}, {.Pointer_Low, 1}}},
	{0xfff8, 0x0b90, .Adds, 2, ALL, {{.Four, 0}, {.Pointer_Low, 1}}},
	{0xfff0, 0x0b50, .Inc_W, 2, ALL, {{.One, 0}, {.R16_Low, 1}}},
	{0xfff0, 0x0bd0, .Inc_W, 2, ALL, {{.Two, 0}, {.R16_Low, 1}}},
	{0xfff8, 0x0b70, .Inc_L, 2, H, {{.One, 0}, {.R32_Low, 1}}},
	{0xfff8, 0x0bf0, .Inc_L, 2, H, {{.Two, 0}, {.R32_Low, 1}}},
	{0xff00, 0x0c00, .Mov_B, 2, ALL, R8_R8},
	{0xff00, 0x0d00, .Mov_W, 2, ALL, R16_R16},
	{0xff00, 0x0e00, .Addx, 2, ALL, R8_R8},
	{0xfff0, 0x0f00, .Daa, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xff88, 0x0f80, .Mov_L, 2, H, R32_R32},
}

// The first byte is 0x01.
@(rodata, private = "file")
PREFIXED_ENCODINGS := [?]Encoding {
	{0xffff, 0x0180, .Sleep, 2, ALL, {}},
	{0xfffffff8, 0x01006d70, .Pop_L, 4, H, {{.R32_Low, 3}, {}}},
	{0xfffffff8, 0x01006df0, .Push_L, 4, H, {{.R32_Low, 3}, {}}},
	{0xffffff88, 0x01006900, .Mov_L, 4, H, {{.Indirect, 3}, {.R32_Low, 3}}},
	{0xffffff88, 0x01006980, .Mov_L, 4, H, {{.R32_Low, 3}, {.Indirect, 3}}},
	{0xffffff88, 0x01006d00, .Mov_L, 4, H, {{.Post_Increment, 3}, {.R32_Low, 3}}},
	{0xffffff88, 0x01006d80, .Mov_L, 4, H, {{.R32_Low, 3}, {.Pre_Decrement, 3}}},
	{0xffffff880000, 0x01006f000000, .Mov_L, 6, H, {{.Displacement_16, 3}, {.R32_Low, 3}}},
	{0xffffff880000, 0x01006f800000, .Mov_L, 6, H, {{.R32_Low, 3}, {.Displacement_16, 3}}},
	{0xfffffff80000, 0x01006b000000, .Mov_L, 6, H, {{.Absolute_16, 4}, {.R32_Low, 3}}},
	{0xfffffff80000, 0x01006b800000, .Mov_L, 6, H, {{.R32_Low, 3}, {.Absolute_16, 4}}},
	{0xfffffff8ff000000, 0x01006b2000000000, .Mov_L, 8, H, {{.Absolute_24, 5}, {.R32_Low, 3}}},
	{0xfffffff8ff000000, 0x01006ba000000000, .Mov_L, 8, H, {{.R32_Low, 3}, {.Absolute_24, 5}}},
	{0xffffff8ffff8ff00, 0x010078006b200000, .Mov_L, 10, H, {{.Displacement_24, 3}, {.R32_Low, 5}}},
	// The tables of the manual do not agree on the upper bit of the register field
	{0xffffff0ffff8ff00, 0x010078006ba00000, .Mov_L, 10, H, {{.R32_Low, 5}, {.Displacement_24, 3}}},
	{0xffffff8f, 0x01406900, .Ldc_W, 4, ALL, {{.Indirect, 3}, {.Ccr, 0}}},
	{0xffffff8f, 0x01406980, .Stc_W, 4, ALL, {{.Ccr, 0}, {.Indirect, 3}}},
	{0xffffff8f, 0x01406d00, .Ldc_W, 4, ALL, {{.Post_Increment, 3}, {.Ccr, 0}}},
	{0xffffff8f, 0x01406d80, .Stc_W, 4, ALL, {{.Ccr, 0}, {.Pre_Decrement, 3}}},
	{0xffffff8f0000, 0x01406f000000, .Ldc_W, 6, ALL, {{.Displacement_16, 3}, {.Ccr, 0}}},
	{0xffffff8f0000, 0x01406f800000, .Stc_W, 6, ALL, {{.Ccr, 0}, {.Displacement_16, 3}}},
	{0xffffffff0000, 0x01406b000000, .Ldc_W, 6, ALL, {{.Absolute_16, 4}, {.Ccr, 0}}},
	{0xffffffff0000, 0x01406b800000, .Stc_W, 6, ALL, {{.Ccr, 0}, {.Absolute_16, 4}}},
	{0xffffffffff000000, 0x01406b2000000000, .Ldc_W, 8, ALL, {{.Absolute_24, 5}, {.Ccr, 0}}},
	{0xffffffffff000000, 0x01406ba000000000, .Stc_W, 8, ALL, {{.Ccr, 0}, {.Absolute_24, 5}}},
	{0xffffff8fffffff00, 0x014078006b200000, .Ldc_W, 10, ALL, {{.Displacement_24, 3}, {.Ccr, 0}}},
	{0xffffff8fffffff00, 0x014078006ba00000, .Stc_W, 10, ALL, {{.Ccr, 0}, {.Displacement_24, 3}}},
	{0xffffff00, 0x01c05000, .Mulxs_B, 4, ALL, {{.R8_High, 3}, {.R16_Low, 3}}},
	{0xffffff08, 0x01c05200, .Mulxs_W, 4, H, {{.R16_High, 3}, {.R32_Low, 3}}},
	{0xffffff00, 0x01d05100, .Divxs_B, 4, ALL, {{.R8_High, 3}, {.R16_Low, 3}}},
	{0xffffff08, 0x01d05300, .Divxs_W, 4, H, {{.R16_High, 3}, {.R32_Low, 3}}},
	{0xffffff88, 0x01f06400, .Or_L, 4, H, {{.R32_High, 3}, {.R32_Low, 3}}},
	{0xffffff88, 0x01f06500, .Xor_L, 4, H, {{.R32_High, 3}, {.R32_Low, 3}}},
	{0xffffff88, 0x01f06600, .And_L, 4, H, {{.R32_High, 3}, {.R32_Low, 3}}},
}

@(rodata, private = "file")
ENCODINGS_1X := [?]Encoding {
	{0xfff0, 0x1000, .Shll_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1010, .Shll_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x1030, .Shll_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1080, .Shal_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1090, .Shal_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x10b0, .Shal_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1100, .Shlr_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1110, .Shlr_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x1130, .Shlr_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1180, .Shar_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1190, .Shar_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x11b0, .Shar_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1200, .Rotxl_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1210, .Rotxl_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x1230, .Rotxl_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1280, .Rotl_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1290, .Rotl_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x12b0, .Rotl_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1300, .Rotxr_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1310, .Rotxr_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x1330, .Rotxr_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1380, .Rotr_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1390, .Rotr_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x13b0, .Rotr_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xff00, 0x1400, .Or_B, 2, ALL, R8_R8},
	{0xff00, 0x1500, .Xor_B, 2, ALL, R8_R8},
	{0xff00, 0x1600, .And_B, 2, ALL, R8_R8},
	{0xfff0, 0x1700, .Not_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1710, .Not_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x1730, .Not_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1750, .Extu_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x1770, .Extu_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x1780, .Neg_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xfff0, 0x1790, .Neg_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x17b0, .Neg_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xfff0, 0x17d0, .Exts_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff0, 0x17f0, .Exts_L, 2, H, {{.R32_Low, 1}, {}}},
	{0xff00, 0x1800, .Sub_B, 2, ALL, R8_R8},
	{0xff00, 0x1900, .Sub_W, 2, ALL, R16_R16},
	{0xfff0, 0x1a00, .Dec_B, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xff88, 0x1a80, .Sub_L, 2, H, R32_R32},
	{0xfff8, 0x1b00, .Subs, 2, ALL, {{.One, 0}, {.Pointer_Low, 1}}},
	{0xfff8, 0x1b80, .Subs, 2, ALL, {{.Two, 0}, {.Pointer_Low, 1}}},
	{0xfff8, 0x1b90, .Subs, 2, ALL, {{.Four, 0}, {.Pointer_Low, 1}}},
	{0xfff0, 0x1b50, .Dec_W, 2, ALL, {{.One, 0}, {.R16_Low, 1}}},
	{0xfff0, 0x1bd0, .Dec_W, 2, ALL, {{.Two, 0}, {.R16_Low, 1}}},
	{0xfff8, 0x1b70, .Dec_L, 2, H, {{.One, 0}, {.R32_Low, 1}}},
	{0xfff8, 0x1bf0, .Dec_L, 2, H, {{.Two, 0}, {.R32_Low, 1}}},
	{0xff00, 0x1c00, .Cmp_B, 2, ALL, R8_R8},
	{0xff00, 0x1d00, .Cmp_W, 2, ALL, R16_R16},
	{0xff00, 0x1e00, .Subx, 2, ALL, R8_R8},
	{0xfff0, 0x1f00, .Das, 2, ALL, {{.R8_Low, 1}, {}}},
	{0xff88, 0x1f80, .Cmp_L, 2, H, R32_R32},
}

@(rodata, private = "file")
ENCODINGS_2X_3X := [?]Encoding {
	{0xf000, 0x2000, .Mov_B, 2, ALL, {{.Absolute_8, 1}, {.R8_Low, 0}}},
	{0xf000, 0x3000, .Mov_B, 2, ALL, {{.R8_Low, 0}, {.Absolute_8, 1}}},
}

@(rodata, private = "file")
ENCODINGS_4X := [?]Encoding {
	{0xff00, 0x4000, .Bra, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4100, .Brn, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4200, .Bhi, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4300, .Bls, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4400, .Bcc, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4500, .Bcs, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4600, .Bne, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4700, .Beq, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4800, .Bvc, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4900, .Bvs, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4a00, .Bpl, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4b00, .Bmi, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4c00, .Bge, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4d00, .Blt, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4e00, .Bgt, 2, ALL, SHORT_BRANCH},
	{0xff00, 0x4f00, .Ble, 2, ALL, SHORT_BRANCH},
}

@(rodata, private = "file")
ENCODINGS_5X := [?]Encoding {
	{0xff00, 0x5000, .Mulxu_B, 2, ALL, R8_R16},
	{0xff00, 0x5100, .Divxu_B, 2, ALL, R8_R16},
	{0xff00, 0x5200, .Mulxu_W, 2, H, {{.R16_High, 1}, {.R32_Low, 1}}},
	{0xff08, 0x5300, .Divxu_W, 2, H, {{.R16_High, 1}, {.R32_Low, 1}}},
	{0xffff, 0x5470, .Rts, 2, ALL, {}},
	{0xff00, 0x5500, .Bsr, 2, ALL, SHORT_BRANCH},
	{0xffff, 0x5670, .Rte, 2, ALL, {}},
	{0xffcf, 0x5700, .Trapa, 2, ALL, {{.Vector, 1}, {}}},
	{0xffff0000, 0x58000000, .Bra, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58100000, .Brn, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58200000, .Bhi, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58300000, .Bls, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58400000, .Bcc, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58500000, .Bcs, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58600000, .Bne, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58700000, .Beq, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58800000, .Bvc, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58900000, .Bvs, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58a00000, .Bpl, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58b00000, .Bmi, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58c00000, .Bge, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58d00000, .Blt, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58e00000, .Bgt, 4, ALL, LONG_BRANCH},
	{0xffff0000, 0x58f00000, .Ble, 4, ALL, LONG_BRANCH},
	{0xff00, 0x5900, .Jmp, 2, ALL, {{.Indirect, 1}, {}}},
	{0xff000000, 0x5a000000, .Jmp, 4, ALL, {{.Target_24, 1}, {}}},
	{0xff00, 0x5b00, .Jmp, 2, ALL, {{.Memory_Indirect, 1}, {}}},
	{0xffff0000, 0x5c000000, .Bsr, 4, H, LONG_BRANCH},
	{0xff00, 0x5d00, .Jsr, 2, ALL, {{.Indirect, 1}, {}}},
	{0xff000000, 0x5e000000, .Jsr, 4, ALL, {{.Target_24, 1}, {}}},
	{0xff00, 0x5f00, .Jsr, 2, ALL, {{.Memory_Indirect, 1}, {}}},
}

@(rodata, private = "file")
ENCODINGS_6X := [?]Encoding {
	{0xff00, 0x6000, .Bset, 2, ALL, R8_R8},
	{0xff00, 0x6100, .Bnot, 2, ALL, R8_R8},
	{0xff00, 0x6200, .Bclr, 2, ALL, R8_R8},
	{0xff00, 0x6300, .Btst, 2, ALL, R8_R8},
	{0xff00, 0x6400, .Or_W, 2, ALL, R16_R16},
	{0xff00, 0x6500, .Xor_W, 2, ALL, R16_R16},
	{0xff00, 0x6600, .And_W, 2, ALL, R16_R16},
	{0xff80, 0x6700, .Bst, 2, ALL, BIT_R8},
	{0xff80, 0x6780, .Bist, 2, ALL, BIT_R8},
	{0xff80, 0x6800, .Mov_B, 2, ALL, {{.Indirect, 1}, {.R8_Low, 1}}},
	{0xff80, 0x6880, .Mov_B, 2, ALL, {{.R8_Low, 1}, {.Indirect, 1}}},
	{0xff80, 0x6900, .Mov_W, 2, ALL, {{.Indirect, 1}, {.R16_Low, 1}}},
	{0xff80, 0x6980, .Mov_W, 2, ALL, {{.R16_Low, 1}, {.Indirect, 1}}},
	{0xfff00000, 0x6a000000, .Mov_B, 4, ALL, {{.Absolute_16, 2}, {.R8_Low, 1}}},
	{0xfff00000, 0x6a800000, .Mov_B, 4, ALL, {{.R8_Low, 1}, {.Absolute_16, 2}}},
	{0xfff0ff000000, 0x6a2000000000, .Mov_B, 6, ALL, {{.Absolute_24, 3}, {.R8_Low, 1}}},
	{0xfff0ff000000, 0x6aa000000000, .Mov_B, 6, ALL, {{.R8_Low, 1}, {.Absolute_24, 3}}},
	{0xfff00000, 0x6a400000, .Movfpe, 4, NOT_L, {{.Absolute_16, 2}, {.R8_Low, 1}}},
	{0xfff00000, 0x6ac00000, .Movtpe, 4, NOT_L, {{.R8_Low, 1}, {.Absolute_16, 2}}},
	{0xfff00000, 0x6b000000, .Mov_W, 4, ALL, {{.Absolute_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x6b800000, .Mov_W, 4, ALL, {{.R16_Low, 1}, {.Absolute_16, 2}}},
	{0xfff0ff000000, 0x6b2000000000, .Mov_W, 6, ALL, {{.Absolute_24, 3}, {.R16_Low, 1}}},
	{0xfff0ff000000, 0x6ba000000000, .Mov_W, 6, ALL, {{.R16_Low, 1}, {.Absolute_24, 3}}},
	{0xff80, 0x6c00, .Mov_B, 2, ALL, {{.Post_Increment, 1}, {.R8_Low, 1}}},
	{0xff80, 0x6c80, .Mov_B, 2, ALL, {{.R8_Low, 1}, {.Pre_Decrement, 1}}},
	{0xfff8, 0x6d70, .Pop_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xfff8, 0x6df0, .Push_W, 2, ALL, {{.R16_Low, 1}, {}}},
	{0xff80, 0x6d00, .Mov_W, 2, ALL, {{.Post_Increment, 1}, {.R16_Low, 1}}},
	{0xff80, 0x6d80, .Mov_W, 2, ALL, {{.R16_Low, 1}, {.Pre_Decrement, 1}}},
	{0xff800000, 0x6e000000, .Mov_B, 4, ALL, {{.Displacement_16, 1}, {.R8_Low, 1}}},
	{0xff800000, 0x6e800000, .Mov_B, 4, ALL, {{.R8_Low, 1}, {.Displacement_16, 1}}},
	{0xff800000, 0x6f000000, .Mov_W, 4, ALL, {{.Displacement_16, 1}, {.R16_Low, 1}}},
	{0xff800000, 0x6f800000, .Mov_W, 4, ALL, {{.R16_Low, 1}, {.Displacement_16, 1}}},
}

@(rodata, private = "file")
ENCODINGS_7X := [?]Encoding {
	{0xff80, 0x7000, .Bset, 2, ALL, BIT_R8},
	{0xff80, 0x7100, .Bnot, 2, ALL, BIT_R8},
	{0xff80, 0x7200, .Bclr, 2, ALL, BIT_R8},
	{0xff80, 0x7300, .Btst, 2, ALL, BIT_R8},
	{0xff80, 0x7400, .Bor, 2, ALL, BIT_R8},
	{0xff80, 0x7480, .Bior, 2, ALL, BIT_R8},
	{0xff80, 0x7500, .Bxor, 2, ALL, BIT_R8},
	{0xff80, 0x7580, .Bixor, 2, ALL, BIT_R8},
	{0xff80, 0x7600, .Band, 2, ALL, BIT_R8},
	{0xff80, 0x7680, .Biand, 2, ALL, BIT_R8},
	{0xff80, 0x7700, .Bld, 2, ALL, BIT_R8},
	{0xff80, 0x7780, .Bild, 2, ALL, BIT_R8},
	{0xff8ffff0ff000000, 0x78006a2000000000, .Mov_B, 8, ALL, {{.Displacement_24, 1}, {.R8_Low, 3}}},
	{0xff8ffff0ff000000, 0x78006aa000000000, .Mov_B, 8, ALL, {{.R8_Low, 3}, {.Displacement_24, 1}}},
	{0xff8ffff0ff000000, 0x78006b2000000000, .Mov_W, 8, ALL, {{.Displacement_24, 1}, {.R16_Low, 3}}},
	{0xff8ffff0ff000000, 0x78006ba000000000, .Mov_W, 8, ALL, {{.R16_Low, 3}, {.Displacement_24, 1}}},
	{0xfff00000, 0x79000000, .Mov_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x79100000, .Add_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x79200000, .Cmp_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x79300000, .Sub_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x79400000, .Or_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x79500000, .Xor_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff00000, 0x79600000, .And_W, 4, ALL, {{.Immediate_16, 2}, {.R16_Low, 1}}},
	{0xfff800000000, 0x7a0000000000, .Mov_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xfff800000000, 0x7a1000000000, .Add_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xfff800000000, 0x7a2000000000, .Cmp_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xfff800000000, 0x7a3000000000, .Sub_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xfff800000000, 0x7a4000000000, .Or_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xfff800000000, 0x7a5000000000, .Xor_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xfff800000000, 0x7a6000000000, .And_L, 6, H, {{.Immediate_32, 2}, {.R32_Low, 1}}},
	{0xffffffff, 0x7b5c598f, .Eepmov_B, 4, ALL, {}},
	{0xffffffff, 0x7bd4598f, .Eepmov_W, 4, ALL, {}},
	{0xff8fff8f, 0x7c007300, .Btst, 4, ALL, BIT_INDIRECT},
	{0xff8fff0f, 0x7c006300, .Btst, 4, ALL, R8_INDIRECT},
	{0xff8fff8f, 0x7c007400, .Bor, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007480, .Bior, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007500, .Bxor, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007580, .Bixor, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007600, .Band, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007680, .Biand, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007700, .Bld, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7c007780, .Bild, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7d006700, .Bst, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7d006780, .Bist, 4, ALL, BIT_INDIRECT},
	{0xff8fff8f, 0x7d007000, .Bset, 4, ALL, BIT_INDIRECT},
	{0xff8fff0f, 0x7d006000, .Bset, 4, ALL, R8_INDIRECT},
	{0xff8fff8f, 0x7d007100, .Bnot, 4, ALL, BIT_INDIRECT},
	{0xff8fff0f, 0x7d006100, .Bnot, 4, ALL, R8_INDIRECT},
	{0xff8fff8f, 0x7d007200, .Bclr, 4, ALL, BIT_INDIRECT},
	{0xff8fff0f, 0x7d006200, .Bclr, 4, ALL, R8_INDIRECT},
	{0xff00ff8f, 0x7e007300, .Btst, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff0f, 0x7e006300, .Btst, 4, ALL, R8_ABSOLUTE},
	{0xff00ff8f, 0x7e007400, .Bor, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007480, .Bior, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007500, .Bxor, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007580, .Bixor, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007600, .Band, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007680, .Biand, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007700, .Bld, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7e007780, .Bild, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7f006700, .Bst, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7f006780, .Bist, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff8f, 0x7f007000, .Bset, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff0f, 0x7f006000, .Bset, 4, ALL, R8_ABSOLUTE},
	{0xff00ff8f, 0x7f007100, .Bnot, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff0f, 0x7f006100, .Bnot, 4, ALL, R8_ABSOLUTE},
	{0xff00ff8f, 0x7f007200, .Bclr, 4, ALL, BIT_ABSOLUTE},
	{0xff00ff0f, 0x7f006200, .Bclr, 4, ALL, R8_ABSOLUTE},
}

@(rodata, private = "file")
ENCODINGS_8X_FX := [?]Encoding {
	{0xf000, 0x8000, .Add_B, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0x9000, .Addx, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0xa000, .Cmp_B, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0xb000, .Subx, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0xc000, .Or_B, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0xd000, .Xor_B, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0xe000, .And_B, 2, ALL, IMMEDIATE_R8},
	{0xf000, 0xf000, .Mov_B, 2, ALL, IMMEDIATE_R8},
}

@(private = "file")
cpu_of :: proc "contextless" (name: cstring) -> H8300_Cpu {
	switch name {
	case "h8300h", "H8300H":
		return .H8300h
	case "h8300l", "H8300L":
		return .H8300l
	}
	return .H8300
}

// Whether the CPU is a H8/300H. An unknown CPU is a H8/300.
h8300_is_extended_cpu :: proc "contextless" (name: cstring) -> bool {
	return cpu_of(name) == .H8300h
}

@(private = "file")
read :: #force_inline proc "contextless" (data: []u8, first, count: int) -> (value: u32) {
	for byte in data[first:][:count] {
		value = value << 8 | u32(byte)
	}
	return
}

@(private = "file")
decode_register :: #force_inline proc "contextless" (kind: H8300_Operand_Kind, first: H8300_Register, number: u8) -> H8300_Operand {
	return {kind = kind, register = H8300_Register(u8(first) + number)}
}

@(private = "file")
decode_field :: proc "contextless" (data: []u8, field: Field, instruction: ^H8300_Instruction) -> H8300_Operand {
	first := int(field.byte)
	low, high := data[first] & 0xf, data[first] >> 4
	is_extended := instruction.cpu == .H8300h
	pointer := H8300_Register.Er0 if is_extended else H8300_Register.R0
	size := int(instruction.size)
	switch field.part {
	case .None:
	case .R8_Low:
		return decode_register(.Register_8, .R0h, low)
	case .R8_High:
		return decode_register(.Register_8, .R0h, high)
	case .R16_Low:
		return decode_register(.Register_16, .R0, low)
	case .R16_High:
		return decode_register(.Register_16, .R0, high)
	case .R32_Low:
		return decode_register(.Register_32, .Er0, low & 7)
	case .R32_High:
		return decode_register(.Register_32, .Er0, high & 7)
	case .Pointer_Low:
		return decode_register(.Register_32 if is_extended else .Register_16, pointer, low & 7)
	case .Indirect:
		return decode_register(.Indirect, pointer, high & 7)
	case .Post_Increment:
		return decode_register(.Post_Increment, pointer, high & 7)
	case .Pre_Decrement:
		return decode_register(.Pre_Decrement, pointer, high & 7)
	case .Displacement_16:
		operand := decode_register(.Displacement, pointer, high & 7)
		operand.displacement = i32(i16(read(data, size - 2, 2)))
		return operand
	case .Displacement_24:
		operand := decode_register(.Displacement, pointer, high & 7)
		operand.displacement = i32(read(data, size - 3, 3) << 8) >> 8
		return operand
	case .Absolute_8:
		return {kind = .Absolute, value = 0xffff00 | read(data, first, 1)}
	case .Absolute_16:
		return {kind = .Absolute, value = u32(i32(i16(read(data, first, 2)))) & 0xffffff}
	case .Absolute_24:
		return {kind = .Absolute, value = read(data, first, 3)}
	case .Target_24:
		return {kind = .Absolute, value = u32(h8300_address(instruction, u64(read(data, first, 3))))}
	case .Memory_Indirect:
		return {kind = .Memory_Indirect, value = read(data, first, 1)}
	case .Relative_8:
		return {kind = .Relative, displacement = i32(i8(data[first]))}
	case .Relative_16:
		return {kind = .Relative, displacement = i32(i16(read(data, first, 2)))}
	case .Immediate_8:
		return {kind = .Immediate, value = read(data, first, 1)}
	case .Immediate_16:
		return {kind = .Immediate, value = read(data, first, 2)}
	case .Immediate_32:
		return {kind = .Immediate, value = read(data, first, 4)}
	case .Bit:
		return {kind = .Immediate, value = u32(high & 7)}
	case .Vector:
		return {kind = .Immediate, value = u32(high & 3)}
	case .One:
		return {kind = .Immediate, value = 1}
	case .Two:
		return {kind = .Immediate, value = 2}
	case .Four:
		return {kind = .Immediate, value = 4}
	case .Ccr:
		return {kind = .Ccr}
	}
	return {}
}

@(private = "file")
encodings_of :: proc "contextless" (first: u8) -> []Encoding {
	switch first >> 4 {
	case 0x0:
		return PREFIXED_ENCODINGS[:] if first == 0x01 else ENCODINGS_0X[:]
	case 0x1:
		return ENCODINGS_1X[:]
	case 0x2, 0x3:
		return ENCODINGS_2X_3X[:]
	case 0x4:
		return ENCODINGS_4X[:]
	case 0x5:
		return ENCODINGS_5X[:]
	case 0x6:
		return ENCODINGS_6X[:]
	case 0x7:
		return ENCODINGS_7X[:]
	}
	return ENCODINGS_8X_FX[:]
}

// Not ok if the bytes are no instruction of the CPU, or if one of them is missing.
h8300_decode :: proc "contextless" (data: []u8, pc: u64, cpu: cstring) -> (instruction: H8300_Instruction, ok: bool) {
	instruction.cpu = cpu_of(cpu)
	instruction.pc = pc
	if len(data) < 2 {
		return
	}
	window: u64
	for byte, i in data[:min(len(data), 8)] {
		window |= u64(byte) << uint(56 - 8 * i)
	}
	for &encoding in encodings_of(data[0]) {
		size := int(encoding.size)
		if window >> uint(64 - 8 * min(size, 8)) & encoding.mask != encoding.bits || len(data) < size || instruction.cpu not_in encoding.cpus {
			continue
		}
		instruction.id = encoding.id
		instruction.size = encoding.size
		for field, i in encoding.fields {
			if field.part == .None {
				break
			}
			operand := decode_field(data, field, &instruction)
			if operand.register >= .E0 && instruction.cpu != .H8300h {
				// Only the H8/300H has E0 to E7
				return {cpu = instruction.cpu, pc = pc}, false
			}
			instruction.operands[i] = operand
			instruction.operand_count += 1
		}
		return instruction, true
	}
	return
}

// The CPU names select a H8/300 with 16 bit addresses, or a H8/300H in advanced
// mode. The bits of the analysis are 16 for both.
h8300_address :: #force_inline proc "contextless" (instruction: ^H8300_Instruction, address: u64) -> u64 {
	return address & (0xffffff if instruction.cpu == .H8300h else 0xffff)
}

// The target of an operand of the kind Relative.
h8300_relative_target :: proc "contextless" (instruction: ^H8300_Instruction, operand: ^H8300_Operand) -> u64 {
	return h8300_address(instruction, instruction.pc + u64(instruction.size) + u64(i64(operand.displacement)))
}

// Set the text of the buffer.
h8300_print :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^H8300_Instruction) {
	util.rz_strbuf_set(buffer, NAMES[instruction.id])
	for &operand, i in instruction.operands[:instruction.operand_count] {
		util.rz_strbuf_append(buffer, " " if i == 0 else ",")
		name := h8300_register_names[operand.register]
		switch operand.kind {
		case .None:
		case .Register_8, .Register_16, .Register_32:
			util.rz_strbuf_append(buffer, name)
		case .Ccr:
			util.rz_strbuf_append(buffer, "ccr")
		case .Immediate:
			util.rz_strbuf_appendf(buffer, "#%#x", operand.value)
		case .Absolute:
			util.rz_strbuf_appendf(buffer, "@%#x", operand.value)
		case .Relative:
			util.rz_strbuf_appendf(buffer, ".%+d", c.int(operand.displacement))
		case .Memory_Indirect:
			util.rz_strbuf_appendf(buffer, "@@%x:8", operand.value)
		case .Displacement:
			util.rz_strbuf_appendf(buffer, "@(%+d,%s)", c.int(operand.displacement), name)
		case .Indirect:
			util.rz_strbuf_appendf(buffer, "@%s", name)
		case .Post_Increment:
			util.rz_strbuf_appendf(buffer, "@%s+", name)
		case .Pre_Decrement:
			util.rz_strbuf_appendf(buffer, "@-%s", name)
		}
	}
}
