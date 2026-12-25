// SPDX-FileCopyrightText: 2024 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the Renesas RX family.
package rz_arch

RX_Opcode :: enum u8 {
	Abs,
	Adc,
	Add,
	Add_Ub,
	And,
	And_Ub,
	Bclr,
	Bcnd_S,
	Bcnd_B,
	Bcnd_W,
	Bmcnd,
	Bnot,
	Bra_S,
	Bra_B,
	Bra_W,
	Bra_A,
	Bra_L,
	Brk,
	Bset,
	Bsr_W,
	Bsr_A,
	Bsr_L,
	Btst,
	Clrpsw,
	Cmp,
	Cmp_Ub,
	Div,
	Div_Ub,
	Divu,
	Divu_Ub,
	Emul,
	Emul_Ub,
	Emulu,
	Emulu_Ub,
	Fadd,
	Fcmp,
	Fdiv,
	Fmul,
	Fsub,
	Ftoi,
	Int,
	Itof,
	Itof_Ub,
	Jmp,
	Jsr,
	Machi,
	Maclo,
	Max,
	Max_Ub,
	Min,
	Min_Ub,
	Mov,
	Movu,
	Mul,
	Mul_Ub,
	Mulhi,
	Mullo,
	Mvfachi,
	Mvfacmi,
	Mvfc,
	Mvtachi,
	Mvtaclo,
	Mvtc,
	Mvtipl,
	Neg,
	Nop,
	Not,
	Or,
	Or_Ub,
	Pop,
	Popc,
	Popm,
	Push,
	Pushc,
	Pushm,
	Racw,
	Revl,
	Revw,
	Rmpa,
	Rolc,
	Rorc,
	Rotl,
	Rotr,
	Round,
	Rte,
	Rtfi,
	Rts,
	Rtsd,
	Sat,
	Satr,
	Sbb,
	Sccond,
	Scmpu,
	Setpsw,
	Shar,
	Shll,
	Shlr,
	Smovb,
	Smovf,
	Smovu,
	Sstr,
	Stnz,
	Stz,
	Sub,
	Sub_Ub,
	Suntil,
	Swhile,
	Tst,
	Tst_Ub,
	Wait,
	Xchg,
	Xchg_Ub,
	Xor,
	Xor_Ub,
}

RX_Operation :: struct {
	// Contains "%s" for the name of the condition
	mnemonic: cstring,
	type:     u32,
	family:   Analysis_Op_Family,
}

// The parts of an instruction. All of them consume their bits, except those
// with a note.
RX_Token_Kind :: enum u8 {
	None,
	// The bits have to be equal to the value of the token
	Code,
	Register,
	// A register which cannot be any one in a few instructions
	Limited_Register,
	Control_Register,
	// The register in front of the comma in [r1,r2]
	Index_Register,
	Immediate,
	// The length of the Immediate_Data
	Immediate_Length,
	// The length of the Displacement_Data, or 3 if the operand is a register
	Displacement_Length,
	// The same, but 3 is another instruction
	Displacement_Only,
	// The value of the token is the count of the other bits of the
	// displacement. They follow after 3 bits and are not consumed here.
	Displacement_Split,
	Condition,
	// A distance of 3 to 10
	Short_Branch,
	// No bits: it is a branch without a condition
	Jump,
	// The size of a memory operand
	Extension,
	// The size of the instruction
	Size,
	// The operand which is incremented or decremented
	Addressing,
	// No bits: this operand has to be the one which is parsed now
	Direction,
	Flag,
	Ignore,
	// Bytes behind the instruction. An immediate without bits has the length
	// of the instruction.
	Immediate_Data,
	Displacement_Data,
	Branch_Data,
}

RX_Token :: struct {
	kind:    RX_Token_Kind,
	bits:    u8,
	operand: u8,
	value:   u32,
}

// The tokens are in the order of the bits.
RX_Description :: struct {
	opcode: RX_Opcode,
	tokens: [8]RX_Token,
}

@(rodata)
RX_OPERATIONS := [RX_Opcode]RX_Operation {
	.Abs      = {"abs", OP_TYPE_ABS, .Cpu},
	.Adc      = {"adc", OP_TYPE_ADD, .Cpu},
	.Add      = {"add", OP_TYPE_ADD, .Cpu},
	.Add_Ub   = {"add.UB", OP_TYPE_ADD, .Cpu},
	.And      = {"and", OP_TYPE_AND, .Cpu},
	.And_Ub   = {"and.UB", OP_TYPE_AND, .Cpu},
	.Bclr     = {"bclr", OP_TYPE_UNK, .Cpu},
	.Bcnd_S   = {"b%s.S", OP_TYPE_CJMP, .Cpu},
	.Bcnd_B   = {"b%s.B", OP_TYPE_CJMP, .Cpu},
	.Bcnd_W   = {"b%s.W", OP_TYPE_CJMP, .Cpu},
	.Bmcnd    = {"bm%s", OP_TYPE_UNK, .Cpu},
	.Bnot     = {"bnot", OP_TYPE_UNK, .Cpu},
	.Bra_S    = {"bra.S", OP_TYPE_JMP, .Cpu},
	.Bra_B    = {"bra.B", OP_TYPE_JMP, .Cpu},
	.Bra_W    = {"bra.W", OP_TYPE_JMP, .Cpu},
	.Bra_A    = {"bra.A", OP_TYPE_JMP, .Cpu},
	.Bra_L    = {"bra.L", OP_TYPE_IRJMP, .Cpu},
	.Brk      = {"brk", OP_TYPE_UNK, .Cpu},
	.Bset     = {"bset", OP_TYPE_UNK, .Cpu},
	.Bsr_W    = {"bsr.W", OP_TYPE_CALL, .Cpu},
	.Bsr_A    = {"bsr.A", OP_TYPE_CALL, .Cpu},
	.Bsr_L    = {"bsr.L", OP_TYPE_IRCALL, .Cpu},
	.Btst     = {"btst", OP_TYPE_UNK, .Cpu},
	.Clrpsw   = {"clrpsw", OP_TYPE_UNK, .Cpu},
	.Cmp      = {"cmp", OP_TYPE_CMP, .Cpu},
	.Cmp_Ub   = {"cmp.UB", OP_TYPE_CMP, .Cpu},
	.Div      = {"div", OP_TYPE_DIV, .Cpu},
	.Div_Ub   = {"div.UB", OP_TYPE_DIV, .Cpu},
	.Divu     = {"divu", OP_TYPE_DIV, .Cpu},
	.Divu_Ub  = {"divu.UB", OP_TYPE_DIV, .Cpu},
	.Emul     = {"emul", OP_TYPE_MUL, .Cpu},
	.Emul_Ub  = {"emul.UB", OP_TYPE_MUL, .Cpu},
	.Emulu    = {"emulu", OP_TYPE_MUL, .Cpu},
	.Emulu_Ub = {"emulu.UB", OP_TYPE_MUL, .Cpu},
	.Fadd     = {"fadd", OP_TYPE_ADD, .Fpu},
	.Fcmp     = {"fcmp", OP_TYPE_CMP, .Fpu},
	.Fdiv     = {"fdiv", OP_TYPE_DIV, .Fpu},
	.Fmul     = {"fmul", OP_TYPE_MUL, .Fpu},
	.Fsub     = {"fsub", OP_TYPE_SUB, .Fpu},
	.Ftoi     = {"ftoi", OP_TYPE_CAST, .Fpu},
	.Int      = {"int", OP_TYPE_SWI, .Cpu},
	.Itof     = {"itof", OP_TYPE_CAST, .Fpu},
	.Itof_Ub  = {"itof.UB", OP_TYPE_CAST, .Fpu},
	.Jmp      = {"jmp", OP_TYPE_IRJMP, .Cpu},
	.Jsr      = {"jsr", OP_TYPE_IRCALL, .Cpu},
	.Machi    = {"machi", OP_TYPE_MUL, .Cpu},
	.Maclo    = {"maclo", OP_TYPE_MUL, .Cpu},
	.Max      = {"max", OP_TYPE_UNK, .Cpu},
	.Max_Ub   = {"max.UB", OP_TYPE_UNK, .Cpu},
	.Min      = {"min", OP_TYPE_UNK, .Cpu},
	.Min_Ub   = {"min.UB", OP_TYPE_UNK, .Cpu},
	.Mov      = {"mov", OP_TYPE_MOV, .Cpu},
	.Movu     = {"movu", OP_TYPE_MOV, .Cpu},
	.Mul      = {"mul", OP_TYPE_MUL, .Cpu},
	.Mul_Ub   = {"mul.UB", OP_TYPE_MUL, .Cpu},
	.Mulhi    = {"mulhi", OP_TYPE_MUL, .Cpu},
	.Mullo    = {"mullo", OP_TYPE_MUL, .Cpu},
	.Mvfachi  = {"mvfachi", OP_TYPE_MOV, .Cpu},
	.Mvfacmi  = {"mvfacmi", OP_TYPE_MOV, .Cpu},
	.Mvfc     = {"mvfc", OP_TYPE_MOV, .Cpu},
	.Mvtachi  = {"mvtachi", OP_TYPE_MOV, .Cpu},
	.Mvtaclo  = {"mvtaclo", OP_TYPE_MOV, .Cpu},
	.Mvtc     = {"mvtc", OP_TYPE_MOV, .Cpu},
	.Mvtipl   = {"mvtipl", OP_TYPE_MOV, .Cpu},
	.Neg      = {"neg", OP_TYPE_CPL, .Cpu},
	.Nop      = {"nop", OP_TYPE_NOP, .Cpu},
	.Not      = {"not", OP_TYPE_NOT, .Cpu},
	.Or       = {"or", OP_TYPE_OR, .Cpu},
	.Or_Ub    = {"or.UB", OP_TYPE_OR, .Cpu},
	.Pop      = {"pop", OP_TYPE_POP, .Cpu},
	.Popc     = {"popc", OP_TYPE_POP, .Cpu},
	.Popm     = {"popm", OP_TYPE_POP, .Cpu},
	.Push     = {"push", OP_TYPE_PUSH, .Cpu},
	.Pushc    = {"pushc", OP_TYPE_PUSH, .Cpu},
	.Pushm    = {"pushm", OP_TYPE_PUSH, .Cpu},
	.Racw     = {"racw", OP_TYPE_UNK, .Cpu},
	.Revl     = {"revl", OP_TYPE_UNK, .Cpu},
	.Revw     = {"revw", OP_TYPE_UNK, .Cpu},
	.Rmpa     = {"rmpa", OP_TYPE_UNK, .Cpu},
	.Rolc     = {"rolc", OP_TYPE_ROL, .Cpu},
	.Rorc     = {"rorc", OP_TYPE_ROR, .Cpu},
	.Rotl     = {"rotl", OP_TYPE_ROL, .Cpu},
	.Rotr     = {"rotr", OP_TYPE_ROR, .Cpu},
	.Round    = {"round", OP_TYPE_UNK, .Cpu},
	.Rte      = {"rte", OP_TYPE_SWI, .Cpu},
	.Rtfi     = {"rtfi", OP_TYPE_SWI, .Cpu},
	.Rts      = {"rts", OP_TYPE_RET, .Cpu},
	.Rtsd     = {"rtsd", OP_TYPE_RET, .Cpu},
	.Sat      = {"sat", OP_TYPE_UNK, .Cpu},
	.Satr     = {"satr", OP_TYPE_UNK, .Cpu},
	.Sbb      = {"sbb", OP_TYPE_UNK, .Cpu},
	.Sccond   = {"sc%s", OP_TYPE_UNK, .Cpu},
	.Scmpu    = {"scmpu", OP_TYPE_UNK, .Cpu},
	.Setpsw   = {"setpsw", OP_TYPE_UNK, .Cpu},
	.Shar     = {"shar", OP_TYPE_SAR, .Cpu},
	.Shll     = {"shll", OP_TYPE_SHL, .Cpu},
	.Shlr     = {"shlr", OP_TYPE_SHR, .Cpu},
	.Smovb    = {"smovb", OP_TYPE_UNK, .Cpu},
	.Smovf    = {"smovf", OP_TYPE_UNK, .Cpu},
	.Smovu    = {"smovu", OP_TYPE_UNK, .Cpu},
	.Sstr     = {"sstr", OP_TYPE_UNK, .Cpu},
	.Stnz     = {"stnz", OP_TYPE_UNK, .Cpu},
	.Stz      = {"stz", OP_TYPE_UNK, .Cpu},
	.Sub      = {"sub", OP_TYPE_SUB, .Cpu},
	.Sub_Ub   = {"sub.UB", OP_TYPE_SUB, .Cpu},
	.Suntil   = {"suntil", OP_TYPE_UNK, .Cpu},
	.Swhile   = {"swhile", OP_TYPE_UNK, .Cpu},
	.Tst      = {"tst", OP_TYPE_UNK, .Cpu},
	.Tst_Ub   = {"tst.UB", OP_TYPE_UNK, .Cpu},
	.Wait     = {"wait", OP_TYPE_UNK, .Cpu},
	.Xchg     = {"xchg", OP_TYPE_XCHG, .Cpu},
	.Xchg_Ub  = {"xchg.UB", OP_TYPE_XCHG, .Cpu},
	.Xor      = {"xor", OP_TYPE_XOR, .Cpu},
	.Xor_Ub   = {"xor.UB", OP_TYPE_XOR, .Cpu},
}

// The first matching description is the right one.
@(rodata)
RX_DESCRIPTIONS := [?]RX_Description {
	{.Abs, {0 = {.Code, 12, 0, 0x7e2}, 1 = {.Register, 4, 0, 0}}},
	{.Abs, {0 = {.Code, 16, 0, 0xfc0f}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Adc,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x2},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{.Adc, {0 = {.Code, 16, 0, 0xfc0b}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Adc,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Only, 2, 0, 0},
			{.Code, 8, 0, 0x2}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Add, {0 = {.Code, 8, 0, 0x62}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Add_Ub,
		{
			0 = {.Code, 6, 0, 0x12}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Add,
		{
			0 = {.Code, 8, 0, 0x6}, 1 = {.Extension, 2, 0, 0}, 2 = {.Code, 4, 0, 0x2},
			3 = {.Displacement_Length, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Add,
		{
			0 = {.Code, 6, 0, 0x1c}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 2, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Add,
		{
			0 = {.Code, 12, 0, 0xff2}, 1 = {.Register, 4, 2, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0},
		},
	},
	{.And, {0 = {.Code, 8, 0, 0x64}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.And,
		{
			0 = {.Code, 6, 0, 0x1d}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 4, 0, 0x2},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.And_Ub,
		{
			0 = {.Code, 6, 0, 0x14}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.And,
		{
			0 = {.Code, 8, 0, 0x6}, 1 = {.Extension, 2, 0, 0}, 2 = {.Code, 4, 0, 0x4},
			3 = {.Displacement_Length, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.And,
		{
			0 = {.Code, 12, 0, 0xff4}, 1 = {.Register, 4, 2, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0},
		},
	},
	{
		.Bclr,
		{
			0 = {.Code, 6, 0, 0x3c}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Code, 1, 0, 0x1}, 4 = {.Immediate, 3, 0, 0}, 5 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Bclr,
		{
			0 = {.Code, 14, 0, 0x3f19}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{.Bclr, {0 = {.Code, 7, 0, 0x3d}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Bclr, {0 = {.Code, 16, 0, 0xfc67}, 1 = {.Register, 4, 1, 0}, 2 = {.Register, 4, 0, 0}}},
	{.Bcnd_S, {0 = {.Code, 4, 0, 0x1}, 1 = {.Condition, 1, 0, 0}, 2 = {.Short_Branch, 3, 0, 0}}},
	{.Bcnd_B, {0 = {.Code, 4, 0, 0x2}, 1 = {.Condition, 4, 0, 0}, 2 = {.Branch_Data, 8, 0, 0}}},
	{.Bcnd_W, {0 = {.Code, 7, 0, 0x1d}, 1 = {.Condition, 1, 0, 0}, 2 = {.Branch_Data, 16, 0, 0}}},
	{
		.Bmcnd,
		{
			0 = {.Code, 11, 0, 0x7e7}, 1 = {.Immediate, 3, 1, 0}, 2 = {.Displacement_Only, 2, 2, 0},
			3 = {.Register, 4, 2, 0}, 4 = {.Condition, 4, 0, 0}, 5 = {.Displacement_Data, 0, 2, 0},
		},
	},
	{
		.Bmcnd,
		{
			0 = {.Code, 11, 0, 0x7ef}, 1 = {.Immediate, 5, 1, 0}, 2 = {.Condition, 4, 0, 0},
			3 = {.Register, 4, 2, 0},
		},
	},
	{
		.Bnot,
		{
			0 = {.Code, 11, 0, 0x7e7}, 1 = {.Immediate, 3, 0, 0}, 2 = {.Displacement_Only, 2, 1, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Code, 4, 0, 0xf}, 5 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Bnot,
		{
			0 = {.Code, 14, 0, 0x3f1b}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Bnot,
		{
			0 = {.Code, 11, 0, 0x7ef}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Code, 4, 0, 0xf},
			3 = {.Register, 4, 1, 0},
		},
	},
	{.Bnot, {0 = {.Code, 16, 0, 0xfc6f}, 1 = {.Register, 4, 1, 0}, 2 = {.Register, 4, 0, 0}}},
	{.Bra_S, {0 = {.Code, 5, 0, 0x1}, 1 = {.Jump, 0, 0, 0}, 2 = {.Short_Branch, 3, 0, 0}}},
	{.Bra_B, {0 = {.Code, 8, 0, 0x2e}, 1 = {.Jump, 0, 0, 0}, 2 = {.Branch_Data, 8, 0, 0}}},
	{.Bra_W, {0 = {.Code, 8, 0, 0x38}, 1 = {.Jump, 0, 0, 0}, 2 = {.Branch_Data, 16, 0, 0}}},
	{.Bra_A, {0 = {.Code, 8, 0, 0x4}, 1 = {.Jump, 0, 0, 0}, 2 = {.Branch_Data, 24, 0, 0}}},
	{.Bra_L, {0 = {.Code, 12, 0, 0x7f4}, 1 = {.Register, 4, 0, 0}}},
	{.Brk, {0 = {.Code, 8, 0, 0x0}}},
	{
		.Bset,
		{
			0 = {.Code, 6, 0, 0x3c}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Code, 1, 0, 0x0}, 4 = {.Immediate, 3, 0, 0}, 5 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Bset,
		{
			0 = {.Code, 14, 0, 0x3f18}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{.Bset, {0 = {.Code, 7, 0, 0x3c}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Bset, {0 = {.Code, 16, 0, 0xfc63}, 1 = {.Register, 4, 1, 0}, 2 = {.Register, 4, 0, 0}}},
	{.Bsr_W, {0 = {.Code, 8, 0, 0x39}, 1 = {.Jump, 0, 0, 0}, 2 = {.Branch_Data, 16, 0, 0}}},
	{.Bsr_A, {0 = {.Code, 8, 0, 0x5}, 1 = {.Jump, 0, 0, 0}, 2 = {.Branch_Data, 24, 0, 0}}},
	{.Bsr_L, {0 = {.Code, 12, 0, 0x7f5}, 1 = {.Register, 4, 0, 0}}},
	{
		.Btst,
		{
			0 = {.Code, 6, 0, 0x3d}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Code, 1, 0, 0x0}, 4 = {.Immediate, 3, 0, 0}, 5 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Btst,
		{
			0 = {.Code, 14, 0, 0x3f1a}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{.Btst, {0 = {.Code, 7, 0, 0x3e}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Btst, {0 = {.Code, 16, 0, 0xfc6b}, 1 = {.Register, 4, 1, 0}, 2 = {.Register, 4, 0, 0}}},
	{.Clrpsw, {0 = {.Code, 12, 0, 0x7fb}, 1 = {.Flag, 4, 0, 0}}},
	{.Cmp, {0 = {.Code, 8, 0, 0x61}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Cmp, {0 = {.Code, 12, 0, 0x755}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 8, 0, 0}}},
	{
		.Cmp,
		{
			0 = {.Code, 6, 0, 0x1d}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 4, 0, 0x0},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Cmp_Ub,
		{
			0 = {.Code, 6, 0, 0x11}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Cmp,
		{
			0 = {.Code, 8, 0, 0x6}, 1 = {.Extension, 2, 0, 0}, 2 = {.Code, 4, 0, 0x1},
			3 = {.Displacement_Length, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Div,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x8},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Div_Ub,
		{
			0 = {.Code, 14, 0, 0x3f08}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Div,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x8}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Divu,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x9},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Divu_Ub,
		{
			0 = {.Code, 14, 0, 0x3f09}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Divu,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x9}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Emul,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x6},
			3 = {.Limited_Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Emul_Ub,
		{
			0 = {.Code, 14, 0, 0x3f06}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Limited_Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Emul,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x6}, {.Register, 4, 0, 0}, {.Limited_Register, 4, 1, 0},
			{.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Emulu,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x7},
			3 = {.Limited_Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Emulu_Ub,
		{
			0 = {.Code, 14, 0, 0x3f07}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Limited_Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Emulu,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x7}, {.Register, 4, 0, 0}, {.Limited_Register, 4, 1, 0},
			{.Displacement_Data, 0, 0, 0},
		},
	},
	{.Fadd, {0 = {.Code, 20, 0, 0xfd722}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 32, 0, 0}}},
	{
		.Fadd,
		{
			0 = {.Code, 14, 0, 0x3f22}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Fcmp, {0 = {.Code, 20, 0, 0xfd721}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 32, 0, 0}}},
	{
		.Fcmp,
		{
			0 = {.Code, 14, 0, 0x3f21}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Fdiv, {0 = {.Code, 20, 0, 0xfd724}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 32, 0, 0}}},
	{
		.Fdiv,
		{
			0 = {.Code, 14, 0, 0x3f24}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Fmul, {0 = {.Code, 20, 0, 0xfd723}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 32, 0, 0}}},
	{
		.Fmul,
		{
			0 = {.Code, 14, 0, 0x3f23}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Fsub, {0 = {.Code, 20, 0, 0xfd720}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 32, 0, 0}}},
	{
		.Fsub,
		{
			0 = {.Code, 14, 0, 0x3f20}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Ftoi,
		{
			0 = {.Code, 14, 0, 0x3f25}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Int, {0 = {.Code, 16, 0, 0x7560}, 1 = {.Immediate_Data, 8, 0, 0}}},
	{
		.Itof_Ub,
		{
			0 = {.Code, 14, 0, 0x3f11}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Itof,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x11}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Jmp, {0 = {.Code, 12, 0, 0x7f0}, 1 = {.Register, 4, 0, 0}}},
	{.Jsr, {0 = {.Code, 12, 0, 0x7f1}, 1 = {.Register, 4, 0, 0}}},
	{
		.Mov,
		{
			0 = {.Code, 2, 0, 0x2}, 1 = {.Size, 2, 0, 0}, 2 = {.Code, 1, 0, 0x0},
			3 = {.Displacement_Split, 4, 1, 1}, 4 = {.Register, 3, 1, 0}, 5 = {.Ignore, 1, 0, 0},
			6 = {.Register, 3, 0, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 2, 0, 0x2}, 1 = {.Size, 2, 0, 0}, 2 = {.Code, 1, 0, 0x1},
			3 = {.Displacement_Split, 4, 0, 1}, 4 = {.Register, 3, 0, 0}, 5 = {.Ignore, 1, 0, 0},
			6 = {.Register, 3, 1, 0},
		},
	},
	{.Mov, {0 = {.Code, 8, 0, 0x66}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Mov,
		{
			0 = {.Code, 6, 0, 0xf}, 1 = {.Size, 2, 0, 0}, 2 = {.Displacement_Split, 1, 1, 4},
			3 = {.Register, 3, 1, 0}, 4 = {.Ignore, 4, 0, 0}, 5 = {.Immediate_Data, 8, 0, 0},
		},
	},
	{.Mov, {0 = {.Code, 12, 0, 0x754}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Data, 8, 0, 0}}},
	{
		.Mov,
		{
			0 = {.Code, 8, 0, 0xfb}, 1 = {.Register, 4, 1, 0}, 2 = {.Immediate_Length, 2, 0, 0},
			3 = {.Code, 2, 0, 0x2}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 2, 0, 0x3}, 1 = {.Size, 2, 0, 0}, 2 = {.Code, 4, 0, 0xf}, 3 = {.Register, 4, 0, 0},
			4 = {.Register, 4, 1, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 6, 0, 0x3e}, 1 = {.Displacement_Only, 2, 1, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Immediate_Length, 2, 0, 0}, 4 = {.Size, 2, 0, 0}, 5 = {.Displacement_Data, 0, 1, 0},
			6 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 2, 0, 0x3}, 1 = {.Size, 2, 0, 0}, 2 = {.Code, 2, 0, 0x3},
			3 = {.Displacement_Only, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 10, 0, 0x3f9}, 1 = {.Size, 2, 0, 0}, 2 = {.Index_Register, 4, 0, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Register, 4, 1, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 2, 0, 0x3}, 1 = {.Size, 2, 0, 0}, 2 = {.Displacement_Only, 2, 1, 0},
			3 = {.Code, 2, 0, 0x3}, 4 = {.Register, 4, 1, 0}, 5 = {.Register, 4, 0, 0},
			6 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 10, 0, 0x3f8}, 1 = {.Size, 2, 0, 0}, 2 = {.Index_Register, 4, 1, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Register, 4, 0, 0},
		},
	},
	{
		.Mov,
		{
			{.Code, 2, 0, 0x3}, {.Size, 2, 0, 0}, {.Displacement_Only, 2, 1, 0}, {.Displacement_Only, 2, 0, 0},
			{.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
			{.Displacement_Data, 0, 1, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 12, 0, 0xfd2}, 1 = {.Addressing, 2, 0, 0}, 2 = {.Size, 2, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Direction, 0, 0, 0}, 5 = {.Register, 4, 0, 0},
		},
	},
	{
		.Mov,
		{
			0 = {.Code, 12, 0, 0xfd2}, 1 = {.Addressing, 2, 0, 0}, 2 = {.Size, 2, 0, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Direction, 0, 0, 0}, 5 = {.Register, 4, 1, 0},
		},
	},
	{
		.Movu,
		{
			0 = {.Code, 4, 0, 0xb}, 1 = {.Size, 1, 0, 0}, 2 = {.Displacement_Split, 4, 0, 1},
			3 = {.Register, 3, 0, 0}, 4 = {.Ignore, 1, 0, 0}, 5 = {.Register, 3, 1, 0},
		},
	},
	{
		.Movu,
		{
			0 = {.Code, 5, 0, 0xb}, 1 = {.Size, 1, 0, 0}, 2 = {.Displacement_Length, 2, 0, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Register, 4, 1, 0}, 5 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Movu,
		{
			0 = {.Code, 11, 0, 0x7f6}, 1 = {.Size, 1, 0, 0}, 2 = {.Index_Register, 4, 0, 0},
			3 = {.Register, 4, 0, 0}, 4 = {.Register, 4, 1, 0},
		},
	},
	{
		.Movu,
		{
			0 = {.Code, 12, 0, 0xfd3}, 1 = {.Addressing, 2, 0, 0}, 2 = {.Code, 1, 0, 0x0},
			3 = {.Size, 1, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
		},
	},
	{.Machi, {0 = {.Code, 16, 0, 0xfd04}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Maclo, {0 = {.Code, 16, 0, 0xfd05}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Max,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x4},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Max_Ub,
		{
			0 = {.Code, 14, 0, 0x3f04}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Max,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x4}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Min,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x5},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Min_Ub,
		{
			0 = {.Code, 14, 0, 0x3f05}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Min,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x5}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Mul, {0 = {.Code, 8, 0, 0x63}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Mul,
		{
			0 = {.Code, 6, 0, 0x1d}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 4, 0, 0x1},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Mul_Ub,
		{
			0 = {.Code, 6, 0, 0x13}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Mul,
		{
			0 = {.Code, 8, 0, 0x6}, 1 = {.Extension, 2, 0, 0}, 2 = {.Code, 4, 0, 0x3},
			3 = {.Displacement_Length, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Mul,
		{
			0 = {.Code, 12, 0, 0xff3}, 1 = {.Register, 4, 2, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0},
		},
	},
	{.Mulhi, {0 = {.Code, 16, 0, 0xfd00}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Mullo, {0 = {.Code, 16, 0, 0xfd01}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Nop, {0 = {.Code, 8, 0, 0x3}}},
	{.Neg, {0 = {.Code, 12, 0, 0x7e1}, 1 = {.Register, 4, 0, 0}}},
	{.Neg, {0 = {.Code, 16, 0, 0xfc07}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Not, {0 = {.Code, 12, 0, 0x7e0}, 1 = {.Register, 4, 0, 0}}},
	{.Not, {0 = {.Code, 16, 0, 0xfc3b}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Or, {0 = {.Code, 8, 0, 0x65}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Or,
		{
			0 = {.Code, 6, 0, 0x1d}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 4, 0, 0x3},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Or_Ub,
		{
			0 = {.Code, 6, 0, 0x15}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Or,
		{
			0 = {.Code, 8, 0, 0x6}, 1 = {.Extension, 2, 0, 0}, 2 = {.Code, 4, 0, 0x5},
			3 = {.Displacement_Length, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Or,
		{
			0 = {.Code, 12, 0, 0xff5}, 1 = {.Register, 4, 2, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0},
		},
	},
	{.Mvfachi, {0 = {.Code, 20, 0, 0xfd1f0}, 1 = {.Register, 4, 0, 0}}},
	{.Mvfacmi, {0 = {.Code, 20, 0, 0xfd1f2}, 1 = {.Register, 4, 0, 0}}},
	{.Mvfc, {0 = {.Code, 16, 0, 0xfd6a}, 1 = {.Control_Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Mvtachi, {0 = {.Code, 20, 0, 0xfd170}, 1 = {.Register, 4, 0, 0}}},
	{.Mvtaclo, {0 = {.Code, 20, 0, 0xfd171}, 1 = {.Register, 4, 0, 0}}},
	{
		.Mvtc,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0x30},
			3 = {.Control_Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{.Mvtc, {0 = {.Code, 16, 0, 0xfd68}, 1 = {.Register, 4, 0, 0}, 2 = {.Control_Register, 4, 1, 0}}},
	{.Mvtipl, {0 = {.Code, 20, 0, 0x75700}, 1 = {.Immediate, 4, 0, 0}}},
	{.Pop, {0 = {.Code, 12, 0, 0x7eb}, 1 = {.Register, 4, 0, 0}}},
	{.Popc, {0 = {.Code, 12, 0, 0x7ee}, 1 = {.Control_Register, 4, 0, 0}}},
	{.Popm, {0 = {.Code, 8, 0, 0x6f}, 1 = {.Limited_Register, 4, 0, 0}, 2 = {.Limited_Register, 4, 1, 0}}},
	{.Push, {0 = {.Code, 10, 0, 0x1fa}, 1 = {.Size, 2, 0, 0}, 2 = {.Register, 4, 0, 0}}},
	{
		.Push,
		{
			0 = {.Code, 6, 0, 0x3d}, 1 = {.Displacement_Only, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Code, 2, 0, 0x2}, 4 = {.Size, 2, 0, 0}, 5 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Pushc, {0 = {.Code, 12, 0, 0x7ec}, 1 = {.Control_Register, 4, 0, 0}}},
	{.Pushm, {0 = {.Code, 8, 0, 0x6e}, 1 = {.Limited_Register, 4, 0, 0}, 2 = {.Limited_Register, 4, 1, 0}}},
	{.Racw, {0 = {.Code, 19, 0, 0x7e8c0}, 1 = {.Immediate, 1, 0, 0}, 2 = {.Code, 4, 0, 0x0}}},
	{.Revl, {0 = {.Code, 16, 0, 0xfd67}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Revw, {0 = {.Code, 16, 0, 0xfd65}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Rmpa, {0 = {.Code, 14, 0, 0x1fe3}, 1 = {.Size, 2, 0, 0}}},
	{.Rolc, {0 = {.Code, 12, 0, 0x7e5}, 1 = {.Register, 4, 0, 0}}},
	{.Rorc, {0 = {.Code, 12, 0, 0x7e4}, 1 = {.Register, 4, 0, 0}}},
	{.Rotl, {0 = {.Code, 15, 0, 0x7eb7}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Rotl, {0 = {.Code, 16, 0, 0xfd66}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Rotr, {0 = {.Code, 15, 0, 0x7eb6}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Rotr, {0 = {.Code, 16, 0, 0xfd64}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Round,
		{
			0 = {.Code, 14, 0, 0x3f26}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Rte, {0 = {.Code, 16, 0, 0x7f95}}},
	{.Rtfi, {0 = {.Code, 16, 0, 0x7f94}}},
	{.Rts, {0 = {.Code, 8, 0, 0x2}}},
	{.Rte, {0 = {.Code, 16, 0, 0x7f94}}},
	{.Rtsd, {0 = {.Code, 8, 0, 0x67}, 1 = {.Immediate_Data, 8, 0, 0}}},
	{
		.Rtsd,
		{
			0 = {.Code, 8, 0, 0x3f}, 1 = {.Limited_Register, 4, 1, 0}, 2 = {.Limited_Register, 4, 2, 0},
			3 = {.Immediate_Data, 8, 0, 0},
		},
	},
	{.Sat, {0 = {.Code, 12, 0, 0x7e3}, 1 = {.Register, 4, 0, 0}}},
	{.Satr, {0 = {.Code, 16, 0, 0x7f93}}},
	{.Wait, {0 = {.Code, 16, 0, 0x7f96}}},
	{
		.Sccond,
		{
			0 = {.Code, 12, 0, 0xfcd}, 1 = {.Size, 2, 0, 0}, 2 = {.Displacement_Length, 2, 1, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Condition, 4, 0, 0}, 5 = {.Displacement_Data, 0, 1, 0},
		},
	},
	{.Scmpu, {0 = {.Code, 16, 0, 0x7f83}}},
	{.Setpsw, {0 = {.Code, 12, 0, 0x7fa}, 1 = {.Flag, 4, 0, 0}}},
	{.Shar, {0 = {.Code, 7, 0, 0x35}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Shar, {0 = {.Code, 16, 0, 0xfd61}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Shar,
		{
			0 = {.Code, 11, 0, 0x7ed}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 2, 0},
		},
	},
	{.Shll, {0 = {.Code, 7, 0, 0x36}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Shll, {0 = {.Code, 16, 0, 0xfd62}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Shll,
		{
			0 = {.Code, 11, 0, 0x7ee}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 2, 0},
		},
	},
	{.Shlr, {0 = {.Code, 7, 0, 0x34}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{.Shlr, {0 = {.Code, 16, 0, 0xfd60}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Shlr,
		{
			0 = {.Code, 11, 0, 0x7ec}, 1 = {.Immediate, 5, 0, 0}, 2 = {.Register, 4, 1, 0},
			3 = {.Register, 4, 2, 0},
		},
	},
	{.Sbb, {0 = {.Code, 16, 0, 0xfc03}, 1 = {.Register, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Sbb,
		{
			0 = {.Code, 14, 0, 0x1a8}, 1 = {.Displacement_Only, 2, 0, 0}, 2 = {.Code, 8, 0, 0x0},
			3 = {.Register, 4, 0, 0}, 4 = {.Register, 4, 1, 0}, 5 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{.Sub, {0 = {.Code, 8, 0, 0x60}, 1 = {.Immediate, 4, 0, 0}, 2 = {.Register, 4, 1, 0}}},
	{
		.Sub_Ub,
		{
			0 = {.Code, 6, 0, 0x10}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Sub,
		{
			0 = {.Code, 8, 0, 0x6}, 1 = {.Extension, 2, 0, 0}, 2 = {.Code, 4, 0, 0x0},
			3 = {.Displacement_Length, 2, 0, 0}, 4 = {.Register, 4, 0, 0}, 5 = {.Register, 4, 1, 0},
			6 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Sub,
		{
			0 = {.Code, 12, 0, 0xff0}, 1 = {.Register, 4, 2, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0},
		},
	},
	{.Smovb, {0 = {.Code, 16, 0, 0x7f8b}}},
	{.Smovf, {0 = {.Code, 16, 0, 0x7f8f}}},
	{.Smovu, {0 = {.Code, 16, 0, 0x7f87}}},
	{.Sstr, {0 = {.Code, 14, 0, 0x1fe2}, 1 = {.Size, 2, 0, 0}}},
	{
		.Stnz,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0xf},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Stz,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0xe},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{.Suntil, {0 = {.Code, 14, 0, 0x1fe0}, 1 = {.Size, 2, 0, 0}}},
	{.Swhile, {0 = {.Code, 14, 0, 0x1fe1}, 1 = {.Size, 2, 0, 0}}},
	{
		.Tst,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0xc},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Tst_Ub,
		{
			0 = {.Code, 14, 0, 0x3f0c}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Tst,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0xc}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Xchg_Ub,
		{
			0 = {.Code, 14, 0, 0x3f10}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Xchg,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0x10}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Xor,
		{
			0 = {.Code, 12, 0, 0xfd7}, 1 = {.Immediate_Length, 2, 0, 0}, 2 = {.Code, 6, 0, 0xd},
			3 = {.Register, 4, 1, 0}, 4 = {.Immediate_Data, 0, 0, 0},
		},
	},
	{
		.Xor,
		{
			{.Code, 8, 0, 0x6}, {.Extension, 2, 0, 0}, {.Code, 4, 0, 0x8}, {.Displacement_Length, 2, 0, 0},
			{.Code, 8, 0, 0xd}, {.Register, 4, 0, 0}, {.Register, 4, 1, 0}, {.Displacement_Data, 0, 0, 0},
		},
	},
	{
		.Xor_Ub,
		{
			0 = {.Code, 14, 0, 0x3f0d}, 1 = {.Displacement_Length, 2, 0, 0}, 2 = {.Register, 4, 0, 0},
			3 = {.Register, 4, 1, 0}, 4 = {.Displacement_Data, 0, 0, 0},
		},
	},
}
