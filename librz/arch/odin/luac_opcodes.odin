// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The opcodes of Lua 5.0 to 5.5 and the operands of their text. The assembler
// and the disassembler use the same tables.
package rz_arch

// All instructions of all versions, the names are in luac_mnemonic_names.
Luac_Mnemonic :: enum u8 {
	Invalid,
	Move,
	Loadk,
	Loadbool,
	Loadnil,
	Getupval,
	Getglobal,
	Gettable,
	Setglobal,
	Setupval,
	Settable,
	Newtable,
	Self,
	Add,
	Sub,
	Mul,
	Div,
	Pow,
	Unm,
	Not,
	Concat,
	Jmp,
	Eq,
	Lt,
	Le,
	Test,
	Call,
	Tailcall,
	Return,
	Forloop,
	Tforloop,
	Tforprep,
	Setlist,
	Setlisto,
	Close,
	Closure,
	Mod,
	Len,
	Testset,
	Forprep,
	Vararg,
	Loadkx,
	Gettabup,
	Settabup,
	Tforcall,
	Extraarg,
	Idiv,
	Band,
	Bor,
	Bxor,
	Shl,
	Shr,
	Bnot,
	Loadi,
	Loadf,
	Loadfalse,
	Lfalseskip,
	Loadtrue,
	Geti,
	Getfield,
	Seti,
	Setfield,
	Addi,
	Addk,
	Subk,
	Mulk,
	Modk,
	Powk,
	Divk,
	Idivk,
	Bandk,
	Bork,
	Bxork,
	Shri,
	Shli,
	Mmbin,
	Mmbini,
	Mmbink,
	Tbc,
	Eqk,
	Eqi,
	Lti,
	Lei,
	Gti,
	Gei,
	Return0,
	Return1,
	Varargprep,
	Getvarg,
	Errnnil,
}

@(rodata)
luac_mnemonic_names := [Luac_Mnemonic]string {
	.Invalid    = "invalid",
	.Move       = "move",
	.Loadk      = "loadk",
	.Loadbool   = "loadbool",
	.Loadnil    = "loadnil",
	.Getupval   = "getupval",
	.Getglobal  = "getglobal",
	.Gettable   = "gettable",
	.Setglobal  = "setglobal",
	.Setupval   = "setupval",
	.Settable   = "settable",
	.Newtable   = "newtable",
	.Self       = "self",
	.Add        = "add",
	.Sub        = "sub",
	.Mul        = "mul",
	.Div        = "div",
	.Pow        = "pow",
	.Unm        = "unm",
	.Not        = "not",
	.Concat     = "concat",
	.Jmp        = "jmp",
	.Eq         = "eq",
	.Lt         = "lt",
	.Le         = "le",
	.Test       = "test",
	.Call       = "call",
	.Tailcall   = "tailcall",
	.Return     = "return",
	.Forloop    = "forloop",
	.Tforloop   = "tforloop",
	.Tforprep   = "tforprep",
	.Setlist    = "setlist",
	.Setlisto   = "setlisto",
	.Close      = "close",
	.Closure    = "closure",
	.Mod        = "mod",
	.Len        = "len",
	.Testset    = "testset",
	.Forprep    = "forprep",
	.Vararg     = "vararg",
	.Loadkx     = "loadkx",
	.Gettabup   = "gettabup",
	.Settabup   = "settabup",
	.Tforcall   = "tforcall",
	.Extraarg   = "extraarg",
	.Idiv       = "idiv",
	.Band       = "band",
	.Bor        = "bor",
	.Bxor       = "bxor",
	.Shl        = "shl",
	.Shr        = "shr",
	.Bnot       = "bnot",
	.Loadi      = "loadi",
	.Loadf      = "loadf",
	.Loadfalse  = "loadfalse",
	.Lfalseskip = "lfalseskip",
	.Loadtrue   = "loadtrue",
	.Geti       = "geti",
	.Getfield   = "getfield",
	.Seti       = "seti",
	.Setfield   = "setfield",
	.Addi       = "addi",
	.Addk       = "addk",
	.Subk       = "subk",
	.Mulk       = "mulk",
	.Modk       = "modk",
	.Powk       = "powk",
	.Divk       = "divk",
	.Idivk      = "idivk",
	.Bandk      = "bandk",
	.Bork       = "bork",
	.Bxork      = "bxork",
	.Shri       = "shri",
	.Shli       = "shli",
	.Mmbin      = "mmbin",
	.Mmbini     = "mmbini",
	.Mmbink     = "mmbink",
	.Tbc        = "tbc",
	.Eqk        = "eqk",
	.Eqi        = "eqi",
	.Lti        = "lti",
	.Lei        = "lei",
	.Gti        = "gti",
	.Gei        = "gei",
	.Return0    = "return0",
	.Return1    = "return1",
	.Varargprep = "varargprep",
	.Getvarg    = "getvarg",
	.Errnnil    = "errnnil",
}

// An operand of the text, and the field of the instruction where it is.
Luac_Operand :: enum u8 {
	None,
	A,
	A_Reg,
	B,
	B_Reg,
	// Register or index of a constant. The constants have the numbers -1, -2, ...
	RK_B,
	// The same without the prefix of a register.
	B_Index,
	// The same with the prefix for both.
	B_Index_Reg,
	C,
	C_Reg,
	RK_C,
	C_Index,
	C_Index_Reg,
	Bx,
	Bx_Index,
	S_Bx,
	Ax,
	Ax_Index,
	// Since 5.4:
	S_J,
	S_B,
	S_C,
	// Register, or number of a constant with the suffix k if the flag k is set.
	K_C,
	// The flag as a number, the assembler does not require it.
	K,
	// The letter k at the end if the flag is set.
	K_Suffix,
}

Luac_Opcode :: struct {
	mnemonic: Luac_Mnemonic,
	operands: [4]Luac_Operand,
}

@(rodata, private = "file")
opcodes_50 := [?]Luac_Opcode {
	{.Move, {.A_Reg, .B_Reg, .None, .None}},
	{.Loadk, {.A_Reg, .Bx, .None, .None}},
	{.Loadbool, {.A_Reg, .B, .C, .None}},
	{.Loadnil, {.A_Reg, .B_Reg, .None, .None}},
	{.Getupval, {.A_Reg, .B, .None, .None}},
	{.Getglobal, {.A_Reg, .Bx, .None, .None}},
	{.Gettable, {.A_Reg, .B_Reg, .RK_C, .None}},
	{.Setglobal, {.A_Reg, .Bx, .None, .None}},
	{.Setupval, {.A_Reg, .B, .None, .None}},
	{.Settable, {.A, .B_Index, .C_Index, .None}},
	{.Newtable, {.A_Reg, .B, .C, .None}},
	{.Self, {.A_Reg, .B_Reg, .C, .None}},
	{.Add, {.A, .B_Index, .C_Index, .None}},
	{.Sub, {.A, .B_Index, .C_Index, .None}},
	{.Mul, {.A, .B_Index, .C_Index, .None}},
	{.Div, {.A, .B_Index, .C_Index, .None}},
	{.Pow, {.A, .B_Index, .C_Index, .None}},
	{.Unm, {.A_Reg, .B_Reg, .None, .None}},
	{.Not, {.A_Reg, .B_Reg, .None, .None}},
	{.Concat, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Jmp, {.S_Bx, .None, .None, .None}},
	{.Eq, {.A, .B_Index, .C_Index, .None}},
	{.Lt, {.A, .B_Index, .C_Index, .None}},
	{.Le, {.A, .B_Index, .C_Index, .None}},
	{.Test, {.A_Reg, .B_Reg, .C, .None}},
	{.Call, {.A_Reg, .B, .C, .None}},
	{.Tailcall, {.A_Reg, .B, .C, .None}},
	{.Return, {.A_Reg, .B, .None, .None}},
	{.Forloop, {.A, .S_Bx, .None, .None}},
	{.Tforloop, {.A, .C, .None, .None}},
	{.Tforprep, {.A, .S_Bx, .None, .None}},
	{.Setlist, {.A_Reg, .Bx, .None, .None}},
	{.Setlisto, {.A_Reg, .Bx, .None, .None}},
	{.Close, {.A_Reg, .None, .None, .None}},
	{.Closure, {.A_Reg, .Bx, .None, .None}},
}

@(rodata, private = "file")
opcodes_51 := [?]Luac_Opcode {
	{.Move, {.A_Reg, .B_Reg, .None, .None}},
	{.Loadk, {.A_Reg, .Bx_Index, .None, .None}},
	{.Loadbool, {.A_Reg, .B, .C, .None}},
	{.Loadnil, {.A_Reg, .B, .None, .None}},
	{.Getupval, {.A_Reg, .B, .None, .None}},
	{.Getglobal, {.A_Reg, .Bx_Index, .None, .None}},
	{.Gettable, {.A_Reg, .B_Reg, .RK_C, .None}},
	{.Setglobal, {.A_Reg, .Bx_Index, .None, .None}},
	{.Setupval, {.A_Reg, .B, .None, .None}},
	{.Settable, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Newtable, {.A_Reg, .B, .C, .None}},
	{.Self, {.A_Reg, .B_Reg, .RK_C, .None}},
	{.Add, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Sub, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Mul, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Div, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Mod, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Pow, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Unm, {.A_Reg, .B_Reg, .None, .None}},
	{.Not, {.A_Reg, .B_Reg, .None, .None}},
	{.Len, {.A_Reg, .B_Reg, .None, .None}},
	{.Concat, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Jmp, {.A, .S_Bx, .None, .None}},
	{.Eq, {.A, .RK_B, .RK_C, .None}},
	{.Lt, {.A, .RK_B, .RK_C, .None}},
	{.Le, {.A, .RK_B, .RK_C, .None}},
	{.Test, {.A_Reg, .C, .None, .None}},
	{.Testset, {.A_Reg, .B_Reg, .RK_C, .None}},
	{.Call, {.A_Reg, .B, .C, .None}},
	{.Tailcall, {.A_Reg, .B, .C, .None}},
	{.Return, {.A_Reg, .B, .None, .None}},
	{.Forloop, {.A_Reg, .S_Bx, .None, .None}},
	{.Forprep, {.A_Reg, .S_Bx, .None, .None}},
	{.Tforloop, {.A_Reg, .C, .None, .None}},
	{.Setlist, {.A_Reg, .B, .C, .None}},
	{.Close, {.A_Reg, .None, .None, .None}},
	{.Closure, {.A_Reg, .Bx, .None, .None}},
	{.Vararg, {.A_Reg, .B, .None, .None}},
}

@(rodata, private = "file")
opcodes_52 := [?]Luac_Opcode {
	{.Move, {.A_Reg, .B_Reg, .None, .None}},
	{.Loadk, {.A, .Bx_Index, .None, .None}},
	{.Loadkx, {.A, .None, .None, .None}},
	{.Loadbool, {.A, .B_Index, .C_Index, .None}},
	{.Loadnil, {.A, .B, .None, .None}},
	{.Getupval, {.A, .B, .None, .None}},
	{.Gettabup, {.A, .B_Index, .C_Index, .None}},
	{.Gettable, {.A, .B_Index, .C_Index, .None}},
	{.Settabup, {.A, .B_Index, .C_Index, .None}},
	{.Setupval, {.A_Reg, .B_Reg, .None, .None}},
	{.Settable, {.A, .B_Index, .C_Index, .None}},
	{.Newtable, {.A, .B_Index, .C_Index, .None}},
	{.Self, {.A, .B_Index, .C_Index, .None}},
	{.Add, {.A, .B_Index, .C_Index, .None}},
	{.Sub, {.A, .B_Index, .C_Index, .None}},
	{.Mul, {.A, .B_Index, .C_Index, .None}},
	{.Div, {.A, .B_Index, .C_Index, .None}},
	{.Mod, {.A, .B_Index, .C_Index, .None}},
	{.Pow, {.A, .B_Index, .C_Index, .None}},
	{.Unm, {.A_Reg, .B_Reg, .None, .None}},
	{.Not, {.A_Reg, .B_Reg, .None, .None}},
	{.Len, {.A_Reg, .B_Reg, .None, .None}},
	{.Concat, {.A, .B_Index, .C_Index, .None}},
	{.Jmp, {.A, .S_Bx, .None, .None}},
	{.Eq, {.A, .B_Index, .C_Index, .None}},
	{.Lt, {.A, .B_Index, .C_Index, .None}},
	{.Le, {.A, .B_Index, .C_Index, .None}},
	{.Test, {.A, .C, .None, .None}},
	{.Testset, {.A, .B_Index, .C_Index, .None}},
	{.Call, {.A, .B_Index, .C_Index, .None}},
	{.Tailcall, {.A, .B_Index, .C_Index, .None}},
	{.Return, {.A, .B, .None, .None}},
	{.Forloop, {.A, .S_Bx, .None, .None}},
	{.Forprep, {.A, .S_Bx, .None, .None}},
	{.Tforcall, {.A, .C, .None, .None}},
	{.Tforloop, {.A, .S_Bx, .None, .None}},
	{.Setlist, {.A, .B_Index, .C_Index, .None}},
	{.Closure, {.A, .Bx, .None, .None}},
	{.Vararg, {.A, .B, .None, .None}},
	{.Extraarg, {.Ax_Index, .None, .None, .None}},
}

@(rodata, private = "file")
opcodes_53 := [?]Luac_Opcode {
	{.Move, {.A_Reg, .B_Index_Reg, .None, .None}},
	{.Loadk, {.A_Reg, .Bx_Index, .None, .None}},
	{.Loadkx, {.A_Reg, .None, .None, .None}},
	{.Loadbool, {.A_Reg, .B_Index, .C_Index, .None}},
	{.Loadnil, {.A_Reg, .B_Index, .None, .None}},
	{.Getupval, {.A_Reg, .B_Index, .None, .None}},
	{.Gettabup, {.A_Reg, .B_Index, .RK_C, .None}},
	{.Gettable, {.A_Reg, .B_Index_Reg, .RK_C, .None}},
	{.Settabup, {.A, .RK_B, .RK_C, .None}},
	{.Setupval, {.A_Reg, .B_Index, .None, .None}},
	{.Settable, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Newtable, {.A_Reg, .B_Index, .C_Index, .None}},
	{.Self, {.A_Reg, .B_Index_Reg, .RK_C, .None}},
	{.Add, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Sub, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Mul, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Mod, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Pow, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Div, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Idiv, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Band, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Bor, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Bxor, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Shl, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Shr, {.A_Reg, .RK_B, .RK_C, .None}},
	{.Unm, {.A_Reg, .B_Index_Reg, .None, .None}},
	{.Bnot, {.A_Reg, .B_Index_Reg, .None, .None}},
	{.Not, {.A_Reg, .B_Index_Reg, .None, .None}},
	{.Len, {.A_Reg, .B_Index_Reg, .None, .None}},
	{.Concat, {.A_Reg, .B_Index_Reg, .C_Index_Reg, .None}},
	{.Jmp, {.A, .S_Bx, .None, .None}},
	{.Eq, {.A, .RK_B, .RK_C, .None}},
	{.Lt, {.A, .RK_B, .RK_C, .None}},
	{.Le, {.A, .RK_B, .RK_C, .None}},
	{.Test, {.A_Reg, .C_Index, .None, .None}},
	{.Testset, {.A_Reg, .B_Index_Reg, .RK_C, .None}},
	{.Call, {.A_Reg, .B_Index, .C_Index, .None}},
	{.Tailcall, {.A_Reg, .B_Index, .C_Index, .None}},
	{.Return, {.A_Reg, .B_Index, .None, .None}},
	{.Forloop, {.A_Reg, .S_Bx, .None, .None}},
	{.Forprep, {.A_Reg, .S_Bx, .None, .None}},
	{.Tforcall, {.A, .C_Index, .None, .None}},
	{.Tforloop, {.A_Reg, .S_Bx, .None, .None}},
	{.Setlist, {.A_Reg, .B_Index, .C_Index, .None}},
	{.Closure, {.A_Reg, .Bx, .None, .None}},
	{.Vararg, {.A_Reg, .B_Index, .None, .None}},
	{.Extraarg, {.Ax_Index, .None, .None, .None}},
}

@(rodata, private = "file")
opcodes_54 := [?]Luac_Opcode {
	{.Move, {.A_Reg, .B_Reg, .None, .None}},
	{.Loadi, {.A_Reg, .S_Bx, .None, .None}},
	{.Loadf, {.A, .S_Bx, .None, .None}},
	{.Loadk, {.A_Reg, .Bx, .None, .None}},
	{.Loadkx, {.A_Reg, .None, .None, .None}},
	{.Loadfalse, {.A_Reg, .None, .None, .None}},
	{.Lfalseskip, {.A_Reg, .None, .None, .None}},
	{.Loadtrue, {.A_Reg, .None, .None, .None}},
	{.Loadnil, {.A_Reg, .B_Reg, .None, .None}},
	{.Getupval, {.A_Reg, .B, .None, .None}},
	{.Setupval, {.A_Reg, .B, .None, .None}},
	{.Gettabup, {.A_Reg, .B, .C, .None}},
	{.Gettable, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Geti, {.A_Reg, .B, .C, .None}},
	{.Getfield, {.A_Reg, .B_Reg, .C, .None}},
	{.Settabup, {.A, .B, .K_C, .None}},
	{.Settable, {.A_Reg, .B_Reg, .K_C, .None}},
	{.Seti, {.A_Reg, .B, .K_C, .None}},
	{.Setfield, {.A_Reg, .B, .K_C, .None}},
	{.Newtable, {.A_Reg, .B, .C, .K_Suffix}},
	{.Self, {.A_Reg, .B_Reg, .K_C, .None}},
	{.Addi, {.A_Reg, .B_Reg, .S_C, .None}},
	{.Addk, {.A_Reg, .B_Reg, .C, .None}},
	{.Subk, {.A_Reg, .B_Reg, .C, .None}},
	{.Mulk, {.A_Reg, .B_Reg, .C, .None}},
	{.Modk, {.A_Reg, .B_Reg, .C, .None}},
	{.Powk, {.A_Reg, .B_Reg, .C, .None}},
	{.Divk, {.A_Reg, .B_Reg, .C, .None}},
	{.Idivk, {.A_Reg, .B_Reg, .C, .None}},
	{.Bandk, {.A_Reg, .B_Reg, .C, .None}},
	{.Bork, {.A_Reg, .B_Reg, .C, .None}},
	{.Bxork, {.A_Reg, .B_Reg, .C, .None}},
	{.Shri, {.A_Reg, .B_Reg, .S_C, .None}},
	{.Shli, {.A_Reg, .B_Reg, .S_C, .None}},
	{.Add, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Sub, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Mul, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Mod, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Pow, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Div, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Idiv, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Band, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Bor, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Bxor, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Shl, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Shr, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Mmbin, {.A_Reg, .B_Reg, .C, .None}},
	{.Mmbini, {.A_Reg, .S_B, .C, .K_Suffix}},
	{.Mmbink, {.A_Reg, .B, .C, .K_Suffix}},
	{.Unm, {.A_Reg, .B_Reg, .None, .None}},
	{.Bnot, {.A_Reg, .B_Reg, .None, .None}},
	{.Not, {.A_Reg, .B_Reg, .None, .None}},
	{.Len, {.A_Reg, .B_Reg, .None, .None}},
	{.Concat, {.A_Reg, .B_Reg, .None, .None}},
	{.Close, {.A_Reg, .None, .None, .None}},
	{.Tbc, {.A, .None, .None, .None}},
	{.Jmp, {.S_J, .None, .None, .None}},
	{.Eq, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Lt, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Le, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Eqk, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Eqi, {.A_Reg, .S_B, .K, .None}},
	{.Lti, {.A_Reg, .S_B, .K, .None}},
	{.Lei, {.A_Reg, .S_B, .K, .None}},
	{.Gti, {.A_Reg, .S_B, .K, .None}},
	{.Gei, {.A_Reg, .S_B, .K, .None}},
	{.Test, {.A_Reg, .K_Suffix, .None, .None}},
	{.Testset, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Call, {.A_Reg, .B, .C, .None}},
	{.Tailcall, {.A, .B, .C, .K_Suffix}},
	{.Return, {.A_Reg, .B, .C, .K_Suffix}},
	{.Return0, {.None, .None, .None, .None}},
	{.Return1, {.A_Reg, .None, .None, .None}},
	{.Forloop, {.A, .Bx, .None, .None}},
	{.Forprep, {.A, .Bx, .None, .None}},
	{.Tforprep, {.A, .Bx, .None, .None}},
	{.Tforcall, {.A_Reg, .C, .None, .None}},
	{.Tforloop, {.A, .Bx, .None, .None}},
	{.Setlist, {.A_Reg, .B, .C, .K_Suffix}},
	{.Closure, {.A_Reg, .Bx, .None, .None}},
	{.Vararg, {.A_Reg, .C, .None, .None}},
	{.Varargprep, {.A, .None, .None, .None}},
	{.Extraarg, {.Ax, .None, .None, .None}},
}

@(rodata, private = "file")
opcodes_55 := [?]Luac_Opcode {
	{.Move, {.A_Reg, .B_Reg, .None, .None}},
	{.Loadi, {.A_Reg, .S_Bx, .None, .None}},
	{.Loadf, {.A, .S_Bx, .None, .None}},
	{.Loadk, {.A_Reg, .Bx, .None, .None}},
	{.Loadkx, {.A_Reg, .None, .None, .None}},
	{.Loadfalse, {.A_Reg, .None, .None, .None}},
	{.Lfalseskip, {.A_Reg, .None, .None, .None}},
	{.Loadtrue, {.A_Reg, .None, .None, .None}},
	{.Loadnil, {.A_Reg, .B_Reg, .None, .None}},
	{.Getupval, {.A_Reg, .B, .None, .None}},
	{.Setupval, {.A_Reg, .B, .None, .None}},
	{.Gettabup, {.A_Reg, .B, .C, .None}},
	{.Gettable, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Geti, {.A_Reg, .B, .C, .None}},
	{.Getfield, {.A_Reg, .B_Reg, .C, .None}},
	{.Settabup, {.A, .B, .K_C, .None}},
	{.Settable, {.A_Reg, .B_Reg, .K_C, .None}},
	{.Seti, {.A_Reg, .B, .K_C, .None}},
	{.Setfield, {.A_Reg, .B, .K_C, .None}},
	{.Newtable, {.A_Reg, .B, .C, .K_Suffix}},
	{.Self, {.A_Reg, .B_Reg, .K_C, .None}},
	{.Addi, {.A_Reg, .B_Reg, .S_C, .None}},
	{.Addk, {.A_Reg, .B_Reg, .C, .None}},
	{.Subk, {.A_Reg, .B_Reg, .C, .None}},
	{.Mulk, {.A_Reg, .B_Reg, .C, .None}},
	{.Modk, {.A_Reg, .B_Reg, .C, .None}},
	{.Powk, {.A_Reg, .B_Reg, .C, .None}},
	{.Divk, {.A_Reg, .B_Reg, .C, .None}},
	{.Idivk, {.A_Reg, .B_Reg, .C, .None}},
	{.Bandk, {.A_Reg, .B_Reg, .C, .None}},
	{.Bork, {.A_Reg, .B_Reg, .C, .None}},
	{.Bxork, {.A_Reg, .B_Reg, .C, .None}},
	{.Shli, {.A_Reg, .B_Reg, .S_C, .None}},
	{.Shri, {.A_Reg, .B_Reg, .S_C, .None}},
	{.Add, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Sub, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Mul, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Mod, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Pow, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Div, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Idiv, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Band, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Bor, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Bxor, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Shl, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Shr, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Mmbin, {.A_Reg, .B_Reg, .C, .None}},
	{.Mmbini, {.A_Reg, .S_B, .C, .K_Suffix}},
	{.Mmbink, {.A_Reg, .B, .C, .K_Suffix}},
	{.Unm, {.A_Reg, .B_Reg, .None, .None}},
	{.Bnot, {.A_Reg, .B_Reg, .None, .None}},
	{.Not, {.A_Reg, .B_Reg, .None, .None}},
	{.Len, {.A_Reg, .B_Reg, .None, .None}},
	{.Concat, {.A_Reg, .B_Reg, .None, .None}},
	{.Close, {.A_Reg, .None, .None, .None}},
	{.Tbc, {.A_Reg, .None, .None, .None}},
	{.Jmp, {.S_J, .None, .None, .None}},
	{.Eq, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Lt, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Le, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Eqk, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Eqi, {.A_Reg, .S_B, .K, .None}},
	{.Lti, {.A_Reg, .S_B, .K, .None}},
	{.Lei, {.A_Reg, .S_B, .K, .None}},
	{.Gti, {.A_Reg, .S_B, .K, .None}},
	{.Gei, {.A_Reg, .S_B, .K, .None}},
	{.Test, {.A_Reg, .K_Suffix, .None, .None}},
	{.Testset, {.A_Reg, .B_Reg, .K_Suffix, .None}},
	{.Call, {.A_Reg, .B, .C, .None}},
	{.Tailcall, {.A, .B, .C, .K_Suffix}},
	{.Return, {.A_Reg, .B, .C, .K_Suffix}},
	{.Return0, {.None, .None, .None, .None}},
	{.Return1, {.A_Reg, .None, .None, .None}},
	{.Forloop, {.A, .Bx, .None, .None}},
	{.Forprep, {.A, .Bx, .None, .None}},
	{.Tforprep, {.A, .Bx, .None, .None}},
	{.Tforcall, {.A_Reg, .C, .None, .None}},
	{.Tforloop, {.A, .Bx, .None, .None}},
	{.Setlist, {.A_Reg, .B, .C, .K_Suffix}},
	{.Closure, {.A_Reg, .Bx, .None, .None}},
	{.Vararg, {.A_Reg, .C, .None, .None}},
	{.Getvarg, {.A_Reg, .B_Reg, .C_Reg, .None}},
	{.Errnnil, {.A_Reg, .Bx, .None, .None}},
	{.Varargprep, {.A_Reg, .None, .None, .None}},
	{.Extraarg, {.Ax, .None, .None, .None}},
}

// The numbers of 5.1 in the order of TP-Link. The LuCI environment of the Archer
// routers uses this order.
@(rodata, private = "file")
tplink_order := [len(opcodes_51)]u8 {
	6, 5, 7, 8, 9, 10, 11, 3, 1, 2,
	4, 24, 25, 23, 15, 14, 13, 12, 16, 17,
	18, 19, 20, 21, 22, 26, 27, 0, 31, 32,
	33, 34, 35, 36, 28, 30, 29, 37,
}

Luac_Version :: enum u8 {
	V50,
	V51,
	V51_TPLink,
	V52,
	V53,
	V54,
	V55,
}

luac_version_of_cpu :: proc "contextless" (cpu: cstring) -> (version: Luac_Version, ok: bool) {
	switch string(cpu) {
	case "5.0":
		return .V50, true
	case "5.1", "openwrt-5.1":
		return .V51, true
	case "tp-link-5.1":
		return .V51_TPLink, true
	case "5.2":
		return .V52, true
	case "5.3":
		return .V53, true
	case "5.4":
		return .V54, true
	case "5.5":
		return .V55, true
	}
	return
}

@(private = "file")
opcodes_of_version :: proc "contextless" (version: Luac_Version) -> []Luac_Opcode {
	switch version {
	case .V50:
		return opcodes_50[:]
	case .V51, .V51_TPLink:
		return opcodes_51[:]
	case .V52:
		return opcodes_52[:]
	case .V53:
		return opcodes_53[:]
	case .V54:
		return opcodes_54[:]
	case .V55:
		return opcodes_55[:]
	}
	return nil
}

// Returns nil for a number without an instruction.
luac_opcode :: proc "contextless" (version: Luac_Version, number: u32) -> ^Luac_Opcode {
	opcodes := opcodes_of_version(version)
	if int(number) >= len(opcodes) {
		return nil
	}
	return &opcodes[tplink_order[number] if version == .V51_TPLink else u8(number)]
}

// The case of the name does not matter.
luac_opcode_by_name :: proc "contextless" (version: Luac_Version, name: string) -> (number: u32, ok: bool) {
	for candidate in 0 ..< u32(len(opcodes_of_version(version))) {
		mnemonic := luac_mnemonic_names[luac_opcode(version, candidate).mnemonic]
		if equal_without_case(mnemonic, name) {
			return candidate, true
		}
	}
	return
}

@(private = "file")
equal_without_case :: proc "contextless" (lower, text: string) -> bool {
	if len(lower) != len(text) {
		return false
	}
	for i in 0 ..< len(lower) {
		letter := text[i]
		if 'A' <= letter && letter <= 'Z' {
			letter += 'a' - 'A'
		}
		if letter != lower[i] {
			return false
		}
	}
	return true
}
