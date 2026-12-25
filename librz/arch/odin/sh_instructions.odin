// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2010-2013 eloi <limited-entropy.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the SuperH, except those of the FPU.
package rz_arch

Sh_Cpu :: enum u8 {
	Sh4,
	Sh3,
}

Sh_Cpus :: bit_set[Sh_Cpu;u8]

Sh_Register :: enum u8 {
	R0,
	R1,
	R2,
	R3,
	R4,
	R5,
	R6,
	R7,
	R8,
	R9,
	R10,
	R11,
	R12,
	R13,
	R14,
	R15,
	Pc,
	Sr,
	Gbr,
	Ssr,
	Spc,
	Sgr,
	Dbr,
	Vbr,
	Mach,
	Macl,
	Pr,
	Fpul,
	Fpscr,
	Fr0,
	Fr1,
	Fr2,
	Fr3,
	Fr4,
	Fr5,
	Fr6,
	Fr7,
	Fr8,
	Fr9,
	Fr10,
	Fr11,
	Fr12,
	Fr13,
	Fr14,
	Fr15,
	Xf0,
	Xf1,
	Xf2,
	Xf3,
	Xf4,
	Xf5,
	Xf6,
	Xf7,
	Xf8,
	Xf9,
	Xf10,
	Xf11,
	Xf12,
	Xf13,
	Xf14,
	Xf15,
	// The registers of the bank which R0 to R7 don't refer to
	R0b,
	R1b,
	R2b,
	R3b,
	R4b,
	R5b,
	R6b,
	R7b,
}

@(rodata)
sh_register_names := [Sh_Register]cstring {
	.R0    = "r0",
	.R1    = "r1",
	.R2    = "r2",
	.R3    = "r3",
	.R4    = "r4",
	.R5    = "r5",
	.R6    = "r6",
	.R7    = "r7",
	.R8    = "r8",
	.R9    = "r9",
	.R10   = "r10",
	.R11   = "r11",
	.R12   = "r12",
	.R13   = "r13",
	.R14   = "r14",
	.R15   = "r15",
	.Pc    = "pc",
	.Sr    = "sr",
	.Gbr   = "gbr",
	.Ssr   = "ssr",
	.Spc   = "spc",
	.Sgr   = "sgr",
	.Dbr   = "dbr",
	.Vbr   = "vbr",
	.Mach  = "mach",
	.Macl  = "macl",
	.Pr    = "pr",
	.Fpul  = "fpul",
	.Fpscr = "fpscr",
	.Fr0   = "fr0",
	.Fr1   = "fr1",
	.Fr2   = "fr2",
	.Fr3   = "fr3",
	.Fr4   = "fr4",
	.Fr5   = "fr5",
	.Fr6   = "fr6",
	.Fr7   = "fr7",
	.Fr8   = "fr8",
	.Fr9   = "fr9",
	.Fr10  = "fr10",
	.Fr11  = "fr11",
	.Fr12  = "fr12",
	.Fr13  = "fr13",
	.Fr14  = "fr14",
	.Fr15  = "fr15",
	.Xf0   = "xf0",
	.Xf1   = "xf1",
	.Xf2   = "xf2",
	.Xf3   = "xf3",
	.Xf4   = "xf4",
	.Xf5   = "xf5",
	.Xf6   = "xf6",
	.Xf7   = "xf7",
	.Xf8   = "xf8",
	.Xf9   = "xf9",
	.Xf10  = "xf10",
	.Xf11  = "xf11",
	.Xf12  = "xf12",
	.Xf13  = "xf13",
	.Xf14  = "xf14",
	.Xf15  = "xf15",
	.R0b   = "r0b",
	.R1b   = "r1b",
	.R2b   = "r2b",
	.R3b   = "r3b",
	.R4b   = "r4b",
	.R5b   = "r5b",
	.R6b   = "r6b",
	.R7b   = "r7b",
}

Sh_Operation :: enum u8 {
	Mov,
	Mova,
	Movt,
	Swap,
	Xtrct,
	Add,
	Addc,
	Addv,
	Cmp_Eq,
	Cmp_Hs,
	Cmp_Ge,
	Cmp_Hi,
	Cmp_Gt,
	Cmp_Pz,
	Cmp_Pl,
	Cmp_Str,
	Div1,
	Div0s,
	Div0u,
	Dmuls,
	Dmulu,
	Dt,
	Extu,
	Mac,
	Mul,
	Muls,
	Mulu,
	Neg,
	Negc,
	Sub,
	Subc,
	Subv,
	And,
	Not,
	Or,
	Tas,
	Tst,
	Xor,
	Rotl,
	Rotr,
	Rotcl,
	Rotcr,
	Shad,
	Shll,
	Shar,
	Shld,
	Shlr,
	Shll2,
	Shlr2,
	Shll8,
	Shlr8,
	Shll16,
	Shlr16,
	Bf,
	Bf_S,
	Bt,
	Bt_S,
	Bra,
	Braf,
	Bsr,
	Bsrf,
	Jmp,
	Jsr,
	Rts,
	Clrmac,
	Clrs,
	Clrt,
	// A move from or to a register which only the privileged mode can use, or GBR
	Move_Control,
	// Has no RzIL.
	Unimplemented,
	Nop,
	Rte,
	Sets,
	Sett,
	Sleep,
	Trapa,
}

Sh_Size :: enum u8 {
	// Works on whole registers
	None,
	Byte,
	Word,
	Long,
}

@(rodata)
sh_bytes := [Sh_Size]u8 {
	.None = 4,
	.Byte = 1,
	.Word = 2,
	.Long = 4,
}

Sh_Mode :: enum u8 {
	None,
	Register,
	// @Rn
	Indirect,
	// @Rn+
	Post_Increment,
	// @-Rn
	Pre_Decrement,
	// @(disp,Rn)
	Displacement,
	// @(r0,Rn)
	Indexed,
	// @(disp,gbr)
	Gbr_Displacement,
	// @(r0,gbr)
	Gbr_Indexed,
	// @(disp,pc)
	Pc_Displacement,
	// The target of a branch, with a displacement of 8 or 12 bits or a register
	Branch_8,
	Branch_12,
	Branch_Register,
	Unsigned_Immediate,
	Signed_Immediate,
}

// Where the register of an operand is encoded
Sh_Field :: enum u8 {
	// There is no register in the opcode, Sh_Format.register is used.
	None,
	// The bits 4 to 7
	M,
	// The bits 8 to 11
	N,
	// The bits 4 to 6, for a register of the other bank
	Bank,
}

// How an operand is encoded. The lowest bits of the opcode have the
// displacement or the immediate, if there is one.
Sh_Format :: struct {
	mode:     Sh_Mode,
	field:    Sh_Field,
	register: Sh_Register,
}

// Which operands are the sources and the destination of the analysis operation.
// Some of the memory operands are left out.
Sh_Values :: enum u8 {
	None,
	// The first is moved to or combined with the second, which is not a source.
	Move,
	// Like Move, but the second one is a source as well.
	Combine,
	// The first is the only source.
	Source,
	// The first or the second is the destination, without a source.
	First_Result,
	Result,
	// The destination is the register which has the target of a branch.
	Target,
	// Both are sources, in this order or for Compare in the opposite one.
	Operands,
	Compare,
}

Sh_Definition :: struct {
	name:      cstring,
	operation: Sh_Operation,
	opcode:    u16,
	// The bits of the operands, which are 0 in opcode
	mask:      u16,
	size:      Sh_Size,
	operands:  [2]Sh_Format,
	cpus:      Sh_Cpus,
	// The analysis operation
	type:      u32,
	values:    Sh_Values,
	// See sh_append_esil() for the placeholders. It is empty if there is none.
	esil:      cstring,
}

@(private = "file")
ALL :: Sh_Cpus{.Sh3, .Sh4}
@(private = "file")
SH4_ONLY :: Sh_Cpus{.Sh4}

@(private = "file")
NONE :: Sh_Format{}
@(private = "file")
RM :: Sh_Format{.Register, .M, {}}
@(private = "file")
RN :: Sh_Format{.Register, .N, {}}
@(private = "file")
BANK :: Sh_Format{.Register, .Bank, {}}
@(private = "file")
AT_RM :: Sh_Format{.Indirect, .M, {}}
@(private = "file")
AT_RN :: Sh_Format{.Indirect, .N, {}}
@(private = "file")
RM_INC :: Sh_Format{.Post_Increment, .M, {}}
@(private = "file")
RN_INC :: Sh_Format{.Post_Increment, .N, {}}
@(private = "file")
RN_DEC :: Sh_Format{.Pre_Decrement, .N, {}}
@(private = "file")
AT_R0_RM :: Sh_Format{.Indexed, .M, {}}
@(private = "file")
AT_R0_RN :: Sh_Format{.Indexed, .N, {}}
@(private = "file")
AT_R0_GBR :: Sh_Format{.Gbr_Indexed, .None, .Gbr}
@(private = "file")
DISP_RM :: Sh_Format{.Displacement, .M, {}}
@(private = "file")
DISP_RN :: Sh_Format{.Displacement, .N, {}}
@(private = "file")
DISP_GBR :: Sh_Format{.Gbr_Displacement, .None, .Gbr}
@(private = "file")
DISP_PC :: Sh_Format{.Pc_Displacement, .None, .Pc}
@(private = "file")
BRANCH_8 :: Sh_Format{.Branch_8, .None, .Pc}
@(private = "file")
BRANCH_12 :: Sh_Format{.Branch_12, .None, .Pc}
@(private = "file")
BRANCH_RN :: Sh_Format{.Branch_Register, .N, {}}
@(private = "file")
UNSIGNED :: Sh_Format{.Unsigned_Immediate, .None, {}}
@(private = "file")
SIGNED :: Sh_Format{.Signed_Immediate, .None, {}}
@(private = "file")
R0 :: Sh_Format{.Register, .None, .R0}
@(private = "file")
SR :: Sh_Format{.Register, .None, .Sr}
@(private = "file")
GBR :: Sh_Format{.Register, .None, .Gbr}
@(private = "file")
VBR :: Sh_Format{.Register, .None, .Vbr}
@(private = "file")
SSR :: Sh_Format{.Register, .None, .Ssr}
@(private = "file")
SPC :: Sh_Format{.Register, .None, .Spc}
@(private = "file")
SGR :: Sh_Format{.Register, .None, .Sgr}
@(private = "file")
DBR :: Sh_Format{.Register, .None, .Dbr}
@(private = "file")
MACH :: Sh_Format{.Register, .None, .Mach}
@(private = "file")
MACL :: Sh_Format{.Register, .None, .Macl}
@(private = "file")
PR :: Sh_Format{.Register, .None, .Pr}

// The assembler takes the first one that fits.
@(rodata)
sh_definitions := [?]Sh_Definition {
	// Fixed-point transfer instructions
	{"mov", .Mov, 0xe000, 0x0fff, .None, {SIGNED, RN}, ALL, OP_TYPE_MOV, .Move,
		"%i,%2,=,%2,0x80,&,?{,0xFFFFFF00,%2,|=,}"},
	{"mov.w", .Mov, 0x9000, 0x0fff, .Word, {DISP_PC, RN}, ALL, OP_TYPE_LOAD, .Move,
		"%a,[2],%2,=,%2,0x8000,&,?{,0xFFFF0000,%2,|=,}"},
	{"mov.l", .Mov, 0xd000, 0x0fff, .Long, {DISP_PC, RN}, ALL, OP_TYPE_LOAD, .Move,
		"%a,[4],%2,="},
	{"mov", .Mov, 0x6003, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_MOV, .Move,
		"%1,%2,="},
	{"mov.b", .Mov, 0x2000, 0x0ff0, .Byte, {RM, AT_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,%2,=[1]"},
	{"mov.w", .Mov, 0x2001, 0x0ff0, .Word, {RM, AT_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,%2,=[2]"},
	{"mov.l", .Mov, 0x2002, 0x0ff0, .Long, {RM, AT_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,%2,=[4]"},
	{"mov.b", .Mov, 0x6000, 0x0ff0, .Byte, {AT_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"%1,[1],DUP,0x80,&,?{,0xFFFFFF00,|,},%2,="},
	{"mov.w", .Mov, 0x6001, 0x0ff0, .Word, {AT_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"%1,[2],DUP,0x8000,&,?{,0xFFFF0000,|,},%2,="},
	{"mov.l", .Mov, 0x6002, 0x0ff0, .Long, {AT_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"%1,[4],%2,="},
	{"mov.b", .Mov, 0x2004, 0x0ff0, .Byte, {RM, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"1,%2,-=,%1,%2,=[1]"},
	{"mov.w", .Mov, 0x2005, 0x0ff0, .Word, {RM, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"2,%2,-=,%1,%2,=[2]"},
	{"mov.l", .Mov, 0x2006, 0x0ff0, .Long, {RM, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"mov.b", .Mov, 0x6004, 0x0ff0, .Byte, {RM_INC, RN}, ALL, OP_TYPE_POP, .Result,
		"%1,[1],DUP,0x80,&,?{,0xFFFFFF00,|,},%2,="},
	{"mov.w", .Mov, 0x6005, 0x0ff0, .Word, {RM_INC, RN}, ALL, OP_TYPE_POP, .Result,
		"%1,[2],DUP,0x8000,&,?{,0xFFFF0000,|,},%2,="},
	{"mov.l", .Mov, 0x6006, 0x0ff0, .Long, {RM_INC, RN}, ALL, OP_TYPE_POP, .Result,
		"%1,[4],%2,="},
	{"mov.b", .Mov, 0x8000, 0x00ff, .Byte, {R0, DISP_RM}, ALL, OP_TYPE_STORE, .Move,
		"%1,0xFF,&,%i,%2,+,0xFFFFFFFF,&,=[1]"},
	{"mov.w", .Mov, 0x8100, 0x00ff, .Word, {R0, DISP_RM}, ALL, OP_TYPE_STORE, .Move,
		"%1,0xFFFF,&,%i,%2,+,0xFFFFFFFF,&,=[2]"},
	{"mov.l", .Mov, 0x1000, 0x0fff, .Long, {RM, DISP_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,%2,%i,+,0xFFFFFFFF,&,=[4]"},
	{"mov.b", .Mov, 0x8400, 0x00ff, .Byte, {DISP_RM, R0}, ALL, OP_TYPE_LOAD, .Move,
		"%1,%i,+,0xFFFFFFFF,&,[1],DUP,0x80,&,?{,0xFFFFFF00,|,},%2,="},
	{"mov.w", .Mov, 0x8500, 0x00ff, .Word, {DISP_RM, R0}, ALL, OP_TYPE_LOAD, .Move,
		"%1,%i,+,0xFFFFFFFF,&,[2],DUP,0x8000,&,?{,0xFFFF0000,|,},%2,="},
	{"mov.l", .Mov, 0x5000, 0x0fff, .Long, {DISP_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"%1,%i,+,0xFFFFFFFF,&,[4],%2,="},
	{"mov.b", .Mov, 0x0004, 0x0ff0, .Byte, {RM, AT_R0_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,0xFF,&,r0,%2,+,0xFFFFFFFF,&,=[1]"},
	{"mov.w", .Mov, 0x0005, 0x0ff0, .Word, {RM, AT_R0_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,0xFFFF,&,r0,%2,+,0xFFFFFFFF,&,=[2]"},
	{"mov.l", .Mov, 0x0006, 0x0ff0, .Long, {RM, AT_R0_RN}, ALL, OP_TYPE_STORE, .Move,
		"%1,r0,%2,+,0xFFFFFFFF,&,=[4]"},
	{"mov.b", .Mov, 0x000c, 0x0ff0, .Byte, {AT_R0_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"r0,%1,+,0xFFFFFFFF,&,[1],%2,=,0x000000FF,%2,&=,%2,0x80,&,?{,0xFFFFFF00,%2,|=,}"},
	{"mov.w", .Mov, 0x000d, 0x0ff0, .Word, {AT_R0_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"r0,%1,+,0xFFFFFFFF,&,[2],%2,=,0x0000FFFF,%2,&=,%2,0x8000,&,?{,0xFFFF0000,%2,|=,}"},
	{"mov.l", .Mov, 0x000e, 0x0ff0, .Long, {AT_R0_RM, RN}, ALL, OP_TYPE_LOAD, .Move,
		"r0,%1,+,0xFFFFFFFF,&,[4],%2,="},
	{"mov.b", .Mov, 0xc000, 0x00ff, .Byte, {R0, DISP_GBR}, ALL, OP_TYPE_STORE, .Source,
		"%1,gbr,%i,+,0xFFFFFFFF,&,=[1]"},
	{"mov.w", .Mov, 0xc100, 0x00ff, .Word, {R0, DISP_GBR}, ALL, OP_TYPE_STORE, .Source,
		"%1,gbr,%i,+,0xFFFFFFFF,&,=[2]"},
	{"mov.l", .Mov, 0xc200, 0x00ff, .Long, {R0, DISP_GBR}, ALL, OP_TYPE_STORE, .Source,
		"%1,gbr,%i,+,0xFFFFFFFF,&,=[4]"},
	{"mov.b", .Mov, 0xc400, 0x00ff, .Byte, {DISP_GBR, R0}, ALL, OP_TYPE_LOAD, .Result,
		"gbr,%i,+,0xFFFFFFFF,&,[1],DUP,0x80,&,?{,0xFFFFFF00,|,},%2,="},
	{"mov.w", .Mov, 0xc500, 0x00ff, .Word, {DISP_GBR, R0}, ALL, OP_TYPE_LOAD, .Result,
		"gbr,%i,+,0xFFFFFFFF,&,[2],DUP,0x8000,&,?{,0xFFFF0000,|,},%2,="},
	{"mov.l", .Mov, 0xc600, 0x00ff, .Long, {DISP_GBR, R0}, ALL, OP_TYPE_LOAD, .Result,
		"gbr,%i,+,0xFFFFFFFF,&,[4],%2,="},
	{"mova", .Mova, 0xc700, 0x00ff, .Long, {DISP_PC, R0}, ALL, OP_TYPE_LEA, .Move,
		"%a,%2,="},
	{"movt", .Movt, 0x0029, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_MOV, .First_Result,
		"0x1,sr,&,%1,="},
	{"swap.b", .Swap, 0x6008, 0x0ff0, .Byte, {RM, RN}, ALL, OP_TYPE_MOV, .None,
		"%1,0xFFFF0000,&,8,%1,0xFF,&,<<,|,8,%1,0xFF00,&,>>,|,%2,="},
	{"swap.w", .Swap, 0x6009, 0x0ff0, .Word, {RM, RN}, ALL, OP_TYPE_MOV, .None,
		"16,%1,0xFFFF,&,<<,16,%1,0xFFFF0000,&,>>,|,%2,="},
	{"xtrct", .Xtrct, 0x200d, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_MOV, .Combine,
		"16,%1,0xFFFF,&,<<,16,%2,0xFFFF0000,&,>>,|,%2,="},
	// Arithmetic operation instructions
	{"add", .Add, 0x300c, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_ADD, .Move,
		"%1,%2,+="},
	{"add", .Add, 0x7000, 0x0fff, .None, {SIGNED, RN}, ALL, OP_TYPE_ADD, .Move,
		"%i,DUP,0x80,&,?{,0xFFFFFF00,|,},%2,+="},
	{"addc", .Addc, 0x300e, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_ADD, .Move,
		"0xFFFFFFFE,sr,&,32,sr,0x1,&,%1,+,%2,+,DUP,%2,=,>>,|,sr,="},
	{"addv", .Addv, 0x300f, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_ADD, .Move,
		"0xFFFFFFFE,sr,&=,%1,%2,+=,31,$o,sr,|="},
	{"cmp/eq", .Cmp_Eq, 0x8800, 0x00ff, .None, {SIGNED, R0}, ALL, OP_TYPE_CMP, .None,
		"0xFFFFFFFE,sr,&=,%i,DUP,0x80,&,?{,0xFFFFFF00,|,},%2,==,$z,sr,|,sr,:="},
	{"cmp/eq", .Cmp_Eq, 0x3000, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_CMP, .Compare,
		"0xFFFFFFFE,sr,&,%1,%2,^,!,|,sr,="},
	{"cmp/hs", .Cmp_Hs, 0x3002, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_CMP, .Compare,
		"0xFFFFFFFE,sr,&=,%1,0x100000000,+,%2,0x100000000,+,>=,?{,0x1,sr,|=,}"},
	{"cmp/ge", .Cmp_Ge, 0x3003, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_CMP, .Compare,
		"0xFFFFFFFE,sr,&=,%1,%2,>=,?{,0x1,sr,|=,}"},
	{"cmp/hi", .Cmp_Hi, 0x3006, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_CMP, .Compare,
		"0xFFFFFFFE,sr,&=,%1,0x100000000,+,%2,0x100000000,+,>,?{,0x1,sr,|=,}"},
	{"cmp/gt", .Cmp_Gt, 0x3007, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_CMP, .Compare,
		"0xFFFFFFFE,sr,&=,%1,%2,>,?{,0x1,sr,|=,}"},
	{"cmp/pz", .Cmp_Pz, 0x4011, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_CMP, .None,
		"0xFFFFFFFE,sr,&=,0,%1,>=,?{,0x1,sr,|=,}"},
	{"cmp/pl", .Cmp_Pl, 0x4015, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_CMP, .None,
		"0xFFFFFFFE,sr,&=,0,%1,>,?{,0x1,sr,|=,}"},
	{"cmp/str", .Cmp_Str, 0x200c, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_ACMP, .Operands,
		"0xFFFFFFFE,sr,&=,24,%1,%2,^,>>,0xFF,&,!,?{,1,sr,|=,},16,%1,%2,^,>>,0xFF,&,!,?{,1,sr,|=,},8,%1,%2,^,>>,0xFF,&,!,?{,1,sr,|=,},%1,%2,^,0xFF,&,!,?{,1,sr,|=,}"},
	{"div1", .Div1, 0x3004, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_DIV, .Compare,
		"sr,0x1,&,2,%2,*,+,1,sr,>>,sr,^,0x100,&,?{,%1,+,}{,%1,SWAP,-,},DUP,%2,=,32,SWAP,>>,0x1,&,0xFFFFFFFE,sr,&=,DUP,!,sr,|=,8,SWAP,<<,1,sr,>>,^,0x100,&,0xFFFFFEFF,sr,&=,sr,|="},
	{"div0s", .Div0s, 0x2007, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_DIV, .None,
		"0xFFFFFCFE,sr,&=,%1,0x80000000,&,?{,0x200,sr,|=,},%2,0x80000000,&,?{,0x100,sr,|=,},sr,1,sr,<<,^,0x200,&,?{,1,sr,|=,}"},
	{"div0u", .Div0u, 0x0019, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_DIV, .None,
		"0xFFFFFCFE,sr,&="},
	{"dmuls.l", .Dmuls, 0x300d, 0x0ff0, .Long, {RM, RN}, ALL, OP_TYPE_MUL, .Operands,
		"32,%1,%1,0x80000000,&,?{,0xFFFFFFFF00000000,+,},%2,%2,0x80000000,&,?{,0xFFFFFFFF00000000,+,},*,DUP,0xFFFFFFFF,&,macl,=,>>,mach,="},
	{"dmulu.l", .Dmulu, 0x3005, 0x0ff0, .Long, {RM, RN}, ALL, OP_TYPE_MUL, .Operands,
		"32,%1,%2,*,DUP,0xFFFFFFFF,&,macl,=,>>,mach,="},
	{"dt", .Dt, 0x4010, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_UNK, .None,
		"0xFFFFFFFE,sr,&=,1,%1,-=,$z,sr,|,sr,:="},
	{"exts.b", .Mov, 0x600e, 0x0ff0, .Byte, {RM, RN}, ALL, OP_TYPE_MOV, .Move,
		"%1,0xFF,&,DUP,0x80,&,?{,0xFFFFFF00,|,},%2,="},
	{"exts.w", .Mov, 0x600f, 0x0ff0, .Word, {RM, RN}, ALL, OP_TYPE_MOV, .Move,
		"%1,0xFFFF,&,DUP,0x8000,&,?{,0xFFFF0000,|,},%2,="},
	{"extu.b", .Extu, 0x600c, 0x0ff0, .Byte, {RM, RN}, ALL, OP_TYPE_MOV, .Move,
		"%1,0xFF,&,%2,="},
	{"extu.w", .Extu, 0x600d, 0x0ff0, .Word, {RM, RN}, ALL, OP_TYPE_MOV, .Move,
		"%1,0xFFFF,&,%2,="},
	{"mac.l", .Mac, 0x000f, 0x0ff0, .Long, {RM_INC, RN_INC}, ALL, OP_TYPE_MUL, .None,
		"32,%2,[4],~,4,%2,+=,32,%1,[4],~,4,%1,+=,*,DUP,0xffffffff,&,macl,+,DUP,macl,=,32,SWAP,>>,SWAP,32,SWAP,>>,32,SWAP,~,+,32,mach,~,+,DUP,mach,=,sr,0x2,&,?{,DUP,0x7fff,<,?{,0x7fff,mach,=,0xffffffff,macl,=,},DUP,0xffffffffffff8000,>,?{,0xffff8000,mach,=,0,macl,=,},},POP"},
	{"mac.w", .Mac, 0x400f, 0x0ff0, .Word, {RM_INC, RN_INC}, ALL, OP_TYPE_MUL, .None,
		"16,%2,[2],~,2,%2,+=,16,%1,[2],~,2,%1,+=,*,sr,0x2,&,?{,32,macl,~,+,DUP,macl,=,DUP,0x7fffffff,<,?{,1,mach,=,0x7fffffff,macl,=,},0xffffffff80000000,>,?{,1,mach,=,0x80000000,macl,=,},}{,32,mach,<<,macl,|,+,DUP,macl,=,32,SWAP,>>,mach,=,}"},
	{"mul.l", .Mul, 0x0007, 0x0ff0, .Long, {RM, RN}, ALL, OP_TYPE_MUL, .Compare,
		"%2,%1,*,macl,="},
	{"muls.w", .Muls, 0x200f, 0x0ff0, .Word, {RM, RN}, ALL, OP_TYPE_MUL, .Operands,
		"16,%1,~,16,%2,~,*,macl,="},
	{"mulu.w", .Mulu, 0x200e, 0x0ff0, .Word, {RM, RN}, ALL, OP_TYPE_MUL, .Operands,
		"%1,0xFFFF,&,%2,0xFFFF,&,*,macl,="},
	{"neg", .Neg, 0x600b, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_UNK, .Move,
		"%1,0,-,%2,="},
	{"negc", .Negc, 0x600a, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_UNK, .Move,
		"0xFFFFFFFE,sr,&,63,sr,0x1,&,%1,+,0,-,DUP,%2,=,>>,|,sr,="},
	{"sub", .Sub, 0x3008, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_SUB, .Move,
		"%1,%2,-="},
	{"subc", .Subc, 0x300a, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_SUB, .Move,
		"0xFFFFFFFE,sr,&,63,sr,0x1,&,%1,+,%2,-,DUP,%2,=,>>,|,sr,="},
	{"subv", .Subv, 0x300b, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_SUB, .Move,
		"0xFFFFFFFE,sr,&,31,%1,%2,^,%1,%2,-,%2,^,&,>>,0x1,&,|,sr,=,%1,%2,-="},
	// Logic operation instructions
	{"and", .And, 0x2009, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_AND, .Move,
		"%1,%2,&="},
	{"and", .And, 0xc900, 0x00ff, .None, {UNSIGNED, R0}, ALL, OP_TYPE_AND, .Combine,
		"%i,%2,&="},
	{"and.b", .And, 0xcd00, 0x00ff, .Byte, {UNSIGNED, AT_R0_GBR}, ALL, OP_TYPE_AND, .Source,
		"r0,gbr,+,0xFFFFFFFF,&,[1],%i,&,r0,gbr,+,0xFFFFFFFF,&,=[1]"},
	{"not", .Not, 0x6007, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_NOT, .Move,
		"0xFFFFFFFF,%1,^,%2,="},
	{"or", .Or, 0x200b, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_OR, .Move,
		"%1,%2,|="},
	{"or", .Or, 0xcb00, 0x00ff, .None, {UNSIGNED, R0}, ALL, OP_TYPE_OR, .Combine,
		"%i,%2,|="},
	{"or.b", .Or, 0xcf00, 0x00ff, .Byte, {UNSIGNED, AT_R0_GBR}, ALL, OP_TYPE_OR, .Source,
		"r0,gbr,+,0xFFFFFFFF,&,[1],%i,|,r0,gbr,+,0xFFFFFFFF,&,=[1]"},
	{"tas.b", .Tas, 0x401b, 0x0f00, .Byte, {AT_RN, NONE}, ALL, OP_TYPE_UNK, .None,
		"0xFFFFFFFE,sr,&=,%1,[1],DUP,!,sr,|=,0x80,|,%1,=[1]"},
	{"tst", .Tst, 0x2008, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_ACMP, .None,
		"1,sr,|=,%1,%2,&,?{,0xFFFFFFFE,sr,&=,}"},
	{"tst", .Tst, 0xc800, 0x00ff, .None, {UNSIGNED, R0}, ALL, OP_TYPE_ACMP, .Combine,
		"0xFFFFFFFE,sr,&=,%2,%i,&,!,?{,1,sr,|=,}"},
	{"tst.b", .Tst, 0xcc00, 0x00ff, .Byte, {UNSIGNED, AT_R0_GBR}, ALL, OP_TYPE_ACMP, .Source,
		"0xFFFFFFFE,sr,&=,r0,gbr,+,0xFFFFFFFF,&,[1],%i,&,!,?{,1,sr,|=,}"},
	{"xor", .Xor, 0x200a, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_XOR, .Move,
		"%1,%2,^="},
	{"xor", .Xor, 0xca00, 0x00ff, .None, {UNSIGNED, R0}, ALL, OP_TYPE_XOR, .Combine,
		"%i,%2,^="},
	{"xor.b", .Xor, 0xce00, 0x00ff, .Byte, {UNSIGNED, AT_R0_GBR}, ALL, OP_TYPE_XOR, .Source,
		"r0,gbr,+,0xFFFFFFFF,&,[1],%i,^,r0,gbr,+,0xFFFFFFFF,&,=[1]"},
	// Shift instructions
	{"rotl", .Rotl, 0x4004, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_ROL, .None,
		"0xFFFFFFFE,sr,&=,0x1,%1,<<<,%1,=,%1,0x1,&,sr,|="},
	{"rotr", .Rotr, 0x4005, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_ROR, .None,
		"0xFFFFFFFE,sr,&=,%1,0x1,&,sr,|=,0x1,%1,>>>,%1,="},
	{"rotcl", .Rotcl, 0x4024, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_ROL, .None,
		"sr,0x1,&,0xFFFFFFFE,sr,&=,%1,0x80000000,&,?{,1,sr,|=,},1,%1,<<=,%1,|="},
	{"rotcr", .Rotcr, 0x4025, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_ROR, .None,
		"0,sr,0x1,&,?{,0x80000000,},0xFFFFFFFE,sr,&=,%1,1,&,sr,|=,1,%1,>>=,%1,|="},
	{"shad", .Shad, 0x400c, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_UNK, .None,
		""},
	{"shal", .Shll, 0x4020, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SAL, .None,
		"0xFFFFFFFE,sr,&=,%1,0x80000000,&,?{,0x1,sr,|=,},1,%1,<<="},
	{"shar", .Shar, 0x4021, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SAR, .None,
		"0xFFFFFFFE,sr,&=,%1,0x1,&,?{,0x1,sr,|=,},0,%1,0x80000000,&,?{,0x80000000,+,},1,%1,>>=,%1,|="},
	{"shld", .Shld, 0x400d, 0x0ff0, .None, {RM, RN}, ALL, OP_TYPE_UNK, .None,
		""},
	{"shll", .Shll, 0x4000, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHL, .None,
		"0xFFFFFFFE,sr,&=,%1,0x80000000,&,?{,0x1,sr,|=,},1,%1,<<="},
	{"shlr", .Shlr, 0x4001, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHR, .None,
		"0xFFFFFFFE,sr,&=,%1,0x1,&,?{,0x1,sr,|=,},1,%1,>>="},
	{"shll2", .Shll2, 0x4008, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHL, .None,
		"2,%1,<<="},
	{"shlr2", .Shlr2, 0x4009, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHR, .None,
		"2,%1,>>="},
	{"shll8", .Shll8, 0x4018, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHL, .None,
		"8,%1,<<="},
	{"shlr8", .Shlr8, 0x4019, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHR, .None,
		"8,%1,>>="},
	{"shll16", .Shll16, 0x4028, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHL, .None,
		"16,%1,<<="},
	{"shlr16", .Shlr16, 0x4029, 0x0f00, .None, {RN, NONE}, ALL, OP_TYPE_SHR, .None,
		"16,%1,>>="},
	// Branch instructions
	{"bf", .Bf, 0x8b00, 0x00ff, .None, {BRANCH_8, NONE}, ALL, OP_TYPE_CJMP, .None,
		"sr,1,&,!,?{,%a,pc,=,}"},
	{"bf/s", .Bf_S, 0x8f00, 0x00ff, .None, {BRANCH_8, NONE}, ALL, OP_TYPE_CJMP, .None,
		"1,SETD,sr,1,&,!,?{,%a,pc,=,}"},
	{"bt", .Bt, 0x8900, 0x00ff, .None, {BRANCH_8, NONE}, ALL, OP_TYPE_CJMP, .None,
		"sr,1,&,?{,%a,pc,=,}"},
	{"bt/s", .Bt_S, 0x8d00, 0x00ff, .None, {BRANCH_8, NONE}, ALL, OP_TYPE_CJMP, .None,
		"1,SETD,sr,1,&,?{,%a,pc,=,}"},
	{"bra", .Bra, 0xa000, 0x0fff, .None, {BRANCH_12, NONE}, ALL, OP_TYPE_JMP, .None,
		"1,SETD,%a,pc,="},
	{"braf", .Braf, 0x0023, 0x0f00, .None, {BRANCH_RN, NONE}, ALL, OP_TYPE_UJMP, .Target,
		"1,SETD,%1,2,+,pc,+="},
	{"bsr", .Bsr, 0xb000, 0x0fff, .None, {BRANCH_12, NONE}, ALL, OP_TYPE_CALL, .None,
		"1,SETD,pc,2,+,pr,=,%a,pc,="},
	{"bsrf", .Bsrf, 0x0003, 0x0f00, .None, {BRANCH_RN, NONE}, ALL, OP_TYPE_UCALL, .Target,
		"1,SETD,pc,2,+,pr,=,%1,2,+,pc,+="},
	{"jmp", .Jmp, 0x402b, 0x0f00, .None, {AT_RN, NONE}, ALL, OP_TYPE_UJMP, .Target,
		"1,SETD,%1,pc,="},
	{"jsr", .Jsr, 0x400b, 0x0f00, .None, {AT_RN, NONE}, ALL, OP_TYPE_RCALL, .Target,
		"1,SETD,pc,2,+,pr,=,%1,pc,="},
	{"rts", .Rts, 0x000b, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_RET, .None,
		"pr,pc,="},
	// System control instructions
	{"clrmac", .Clrmac, 0x0028, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		"0,mach,=,0,macl,="},
	{"clrs", .Clrs, 0x0048, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		""},
	{"clrt", .Clrt, 0x0008, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		"0xFFFFFFFE,sr,&="},
	{"ldc", .Move_Control, 0x400e, 0x0f00, .None, {RN, SR}, ALL, OP_TYPE_MOV, .None,
		"%1,0x700083F3,&,%2,="},
	{"ldc", .Move_Control, 0x401e, 0x0f00, .None, {RN, GBR}, ALL, OP_TYPE_MOV, .None,
		"%1,%2,="},
	{"ldc", .Move_Control, 0x402e, 0x0f00, .None, {RN, VBR}, ALL, OP_TYPE_MOV, .None,
		"%1,%2,="},
	{"ldc", .Move_Control, 0x403e, 0x0f00, .None, {RN, SSR}, ALL, OP_TYPE_UNK, .None,
		""},
	{"ldc", .Move_Control, 0x404e, 0x0f00, .None, {RN, SPC}, ALL, OP_TYPE_UNK, .None,
		""},
	{"ldc", .Move_Control, 0x40fa, 0x0f00, .None, {RN, DBR}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"ldc", .Move_Control, 0x408e, 0x0f70, .None, {RN, BANK}, ALL, OP_TYPE_UNK, .None,
		""},
	{"ldc.l", .Move_Control, 0x4007, 0x0f00, .Long, {RN_INC, SR}, ALL, OP_TYPE_POP, .None,
		"%1,[4],0x700083F3,&,%2,=,4,%1,+="},
	{"ldc.l", .Move_Control, 0x4017, 0x0f00, .Long, {RN_INC, GBR}, ALL, OP_TYPE_POP, .None,
		"%1,[4],%2,=,4,%1,+="},
	{"ldc.l", .Move_Control, 0x4027, 0x0f00, .Long, {RN_INC, VBR}, ALL, OP_TYPE_POP, .None,
		"%1,[4],%2,=,4,%1,+="},
	{"ldc.l", .Move_Control, 0x4037, 0x0f00, .Long, {RN_INC, SSR}, ALL, OP_TYPE_UNK, .None,
		""},
	{"ldc.l", .Move_Control, 0x4047, 0x0f00, .Long, {RN_INC, SPC}, ALL, OP_TYPE_UNK, .None,
		""},
	{"ldc.l", .Move_Control, 0x40f6, 0x0f00, .Long, {RN_INC, DBR}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"ldc.l", .Move_Control, 0x4087, 0x0f70, .Long, {RN_INC, BANK}, ALL, OP_TYPE_UNK, .None,
		""},
	{"lds", .Mov, 0x400a, 0x0f00, .None, {RN, MACH}, ALL, OP_TYPE_MOV, .None,
		"%1,%2,="},
	{"lds", .Mov, 0x401a, 0x0f00, .None, {RN, MACL}, ALL, OP_TYPE_MOV, .None,
		"%1,%2,="},
	{"lds", .Mov, 0x402a, 0x0f00, .None, {RN, PR}, ALL, OP_TYPE_MOV, .None,
		"%1,%2,="},
	{"lds.l", .Mov, 0x4006, 0x0f00, .Long, {RN_INC, MACH}, ALL, OP_TYPE_POP, .None,
		"%1,[4],%2,="},
	{"lds.l", .Mov, 0x4016, 0x0f00, .Long, {RN_INC, MACL}, ALL, OP_TYPE_POP, .None,
		"%1,[4],%2,="},
	{"lds.l", .Mov, 0x4026, 0x0f00, .Long, {RN_INC, PR}, ALL, OP_TYPE_POP, .None,
		"%1,[4],%2,="},
	{"ldtlb", .Unimplemented, 0x0038, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		""},
	{"movca.l", .Mov, 0x00c3, 0x0f00, .Long, {R0, AT_RN}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"nop", .Nop, 0x0009, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_NOP, .None,
		" "},
	{"ocbi", .Unimplemented, 0x0093, 0x0f00, .None, {AT_RN, NONE}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"ocbp", .Unimplemented, 0x00a3, 0x0f00, .None, {AT_RN, NONE}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"ocbwb", .Unimplemented, 0x00b3, 0x0f00, .None, {AT_RN, NONE}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"pref", .Unimplemented, 0x0083, 0x0f00, .None, {AT_RN, NONE}, ALL, OP_TYPE_UNK, .None,
		""},
	{"rte", .Rte, 0x002b, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_RET, .None,
		"1,SETD,ssr,0x700083F3,&,sr,=,spc,pc,="},
	{"sets", .Sets, 0x0058, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		""},
	{"sett", .Sett, 0x0018, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		"0x1,sr,|="},
	{"sleep", .Sleep, 0x001b, 0x0000, .None, {NONE, NONE}, ALL, OP_TYPE_UNK, .None,
		"sleep_called,TRAP"},
	{"stc", .Move_Control, 0x0002, 0x0f00, .None, {SR, RN}, ALL, OP_TYPE_MOV, .Result,
		"%1,%2,="},
	{"stc", .Move_Control, 0x0012, 0x0f00, .None, {GBR, RN}, ALL, OP_TYPE_MOV, .Result,
		"%1,%2,="},
	{"stc", .Move_Control, 0x0022, 0x0f00, .None, {VBR, RN}, ALL, OP_TYPE_MOV, .Result,
		"%1,%2,="},
	{"stc", .Move_Control, 0x0032, 0x0f00, .None, {SSR, RN}, ALL, OP_TYPE_MOV, .Result,
		""},
	{"stc", .Move_Control, 0x0042, 0x0f00, .None, {SPC, RN}, ALL, OP_TYPE_UNK, .None,
		""},
	{"stc", .Move_Control, 0x003a, 0x0f00, .None, {SGR, RN}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"stc", .Move_Control, 0x00fa, 0x0f00, .None, {DBR, RN}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"stc", .Move_Control, 0x0082, 0x0f70, .None, {BANK, RN}, ALL, OP_TYPE_UNK, .None,
		""},
	{"stc.l", .Move_Control, 0x4003, 0x0f00, .Long, {SR, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"stc.l", .Move_Control, 0x4013, 0x0f00, .Long, {GBR, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"stc.l", .Move_Control, 0x4023, 0x0f00, .Long, {VBR, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"stc.l", .Move_Control, 0x4033, 0x0f00, .Long, {SSR, RN_DEC}, ALL, OP_TYPE_UNK, .None,
		""},
	{"stc.l", .Move_Control, 0x4043, 0x0f00, .Long, {SPC, RN_DEC}, ALL, OP_TYPE_UNK, .None,
		""},
	{"stc.l", .Move_Control, 0x4032, 0x0f00, .Long, {SGR, RN_DEC}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"stc.l", .Move_Control, 0x40f2, 0x0f00, .Long, {DBR, RN_DEC}, SH4_ONLY, OP_TYPE_UNK, .None,
		""},
	{"stc.l", .Move_Control, 0x4083, 0x0f70, .Long, {BANK, RN_DEC}, ALL, OP_TYPE_UNK, .None,
		""},
	{"sts", .Mov, 0x000a, 0x0f00, .None, {MACH, RN}, ALL, OP_TYPE_MOV, .Result,
		"%1,%2,="},
	{"sts", .Mov, 0x001a, 0x0f00, .None, {MACL, RN}, ALL, OP_TYPE_MOV, .Result,
		"%1,%2,="},
	{"sts", .Mov, 0x002a, 0x0f00, .None, {PR, RN}, ALL, OP_TYPE_MOV, .Result,
		"%1,%2,="},
	{"sts.l", .Mov, 0x4002, 0x0f00, .Long, {MACH, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"sts.l", .Mov, 0x4012, 0x0f00, .Long, {MACL, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"sts.l", .Mov, 0x4022, 0x0f00, .Long, {PR, RN_DEC}, ALL, OP_TYPE_PUSH, .None,
		"4,%2,-=,%1,%2,=[4]"},
	{"trapa", .Trapa, 0xc300, 0x00ff, .None, {UNSIGNED, NONE}, ALL, OP_TYPE_SWI, .None,
		"sr,ssr,=,pc,spc,=,r15,sgr,=,0x70000000,sr,|=,0x100,vbr,+,pc,="},
}
