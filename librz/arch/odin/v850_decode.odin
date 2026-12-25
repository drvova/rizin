// SPDX-FileCopyrightText: 2014-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoder of the V850. An instruction has one to four little-endian
// halfwords. The bits are counted from the lowest one of the first halfword.
package rz_arch

import "core:c"

V850_Opcode :: enum u8 {
	Mov,
	Not,
	Divh,
	Jmp,
	Satsubr,
	Satsub,
	Satadd,
	Mulh,
	Or,
	Xor,
	And,
	Tst,
	Subr,
	Sub,
	Add,
	Cmp,
	Sld_B,
	Sst_B,
	Sld_H,
	Sst_H,
	Sld_W,
	Sst_W,
	Branch,
	Addi,
	Movea,
	Movhi,
	Satsubi,
	Ori,
	Xori,
	Andi,
	Mulhi,
	Ld_B,
	Ld_H,
	Ld_W,
	Ld_Bu,
	Ld_Hu,
	Ld_Dw,
	Sld_Bu,
	Sld_Hu,
	St_B,
	St_H,
	St_W,
	St_Dw,
	Mulu,
	Mac,
	Macu,
	Adf,
	Sbf,
	Bins,
	Bsh,
	Bsw,
	Cmov,
	Hsh,
	Hsw,
	Rotl,
	Sar,
	Sasf,
	Setf,
	Shl,
	Shr,
	Sxb,
	Sxh,
	Zxb,
	Zxh,
	Sch0l,
	Sch0r,
	Sch1l,
	Sch1r,
	Divhu,
	Divu,
	Divq,
	Divqu,
	Loop,
	Set1,
	Not1,
	Clr1,
	Tst1,
	Jarl,
	Jr,
	Div,
	Mul,
	Callt,
	Caxi,
	Cll,
	Ctret,
	Di,
	Dispose,
	Ei,
	Eiret,
	Feret,
	Fetrap,
	Halt,
	Ldsr,
	Ldl_W,
	Nop,
	Popsp,
	Prepare,
	Pushsp,
	Rie,
	Snooze,
	Stsr,
	Stc_W,
	Switch,
	Synce,
	Synci,
	Syncm,
	Syncp,
	Syscall,
	Trap,
	Cache,
	Pref,
	Absf_D,
	Absf_S,
	Addf_D,
	Addf_S,
	Ceilf_Dl,
	Ceilf_Dul,
	Ceilf_Duw,
	Ceilf_Dw,
	Ceilf_Sl,
	Ceilf_Sul,
	Ceilf_Suw,
	Ceilf_Sw,
	Cmovf_D,
	Cmovf_S,
	Cmpf_D,
	Cmpf_S,
	Cvtf_Dl,
	Cvtf_Ds,
	Cvtf_Dul,
	Cvtf_Duw,
	Cvtf_Dw,
	Cvtf_Ld,
	Cvtf_Ls,
	Cvtf_Sd,
	Cvtf_Sl,
	Cvtf_Sul,
	Cvtf_Suw,
	Cvtf_Sw,
	Cvtf_Uld,
	Cvtf_Uls,
	Cvtf_Uwd,
	Cvtf_Uws,
	Cvtf_Wd,
	Cvtf_Ws,
	Divf_D,
	Divf_S,
	Floorf_Dl,
	Floorf_Dul,
	Floorf_Duw,
	Floorf_Dw,
	Floorf_Sl,
	Floorf_Sul,
	Floorf_Suw,
	Floorf_Sw,
	Maddf_S,
	Maxf_D,
	Maxf_S,
	Minf_D,
	Minf_S,
	Msubf_S,
	Mulf_D,
	Mulf_S,
	Negf_D,
	Negf_S,
	Nmaddf_S,
	Nmsubf_S,
	Recipf_D,
	Recipf_S,
	Rsqrtf_D,
	Rsqrtf_S,
	Sqrtf_D,
	Sqrtf_S,
	Subf_D,
	Subf_S,
	Trfsr,
	Trncf_Dl,
	Trncf_Dul,
	Trncf_Duw,
	Trncf_Dw,
	Trncf_Sl,
	Trncf_Sul,
	Trncf_Suw,
	Trncf_Sw,
}

V850_Condition :: enum u8 {
	Overflow,
	Lower,
	Equal,
	Not_Higher,
	Negative,
	Always,
	Less,
	Less_Equal,
	No_Overflow,
	Not_Lower,
	Not_Equal,
	Higher,
	Positive,
	Saturated,
	Greater_Equal,
	Greater,
}

// What the operands are, in the order in which they are written. A number after
// the name is the register: Registers_23 are reg2 and reg3.
V850_Operands :: enum u8 {
	None,
	Register_1,
	Registers_12,
	Registers_23,
	Registers_123,
	Registers_1234,
	Number_2,
	Number_12,
	Number_23,
	Hex_Number_1,
	Hex_Number_12,
	Indirect_1,
	Indirect_1_Register_3,
	Indirect_1_Registers_23,
	Register_3_Indirect_1,
	Displacement_1,
	Load,
	Store,
	// The bit is the number in the lower 3 bits of reg2
	Bit_Memory,
	// The bit is in the register reg2
	Bit_Register,
	Target,
	Target_1,
	Target_2,
	Loop,
	Condition_2,
	Condition_123,
	Condition_Number_23,
	Bit_Field,
	Read_System_Register,
	Load_System_Register,
	Register_Range,
	Priorities,
	Decimal,
	Hex,
	Hex_Byte,
	Hex_Byte_Indirect_1,
	Dispose,
	Prepare,
	Prepare_Stack_Pointer,
	Prepare_Number,
	Flag,
	Flag_Registers_123,
	Float_Comparison,
}

V850_Register_Set :: bit_set[0 ..< 32;u32]

V850_Instruction :: struct {
	opcode:         V850_Opcode,
	operands:       V850_Operands,
	condition:      V850_Condition,
	// The registers which the instruction names. The base of the short loads and
	// stores is reg1, and what loads write and stores read is always reg2.
	reg1:           u8,
	reg2:           u8,
	reg3:           u8,
	reg4:           u8,
	// The number of bits of a bit field, which starts at the number
	width:          u8,
	// The size of the local variables in words, which is for prepare and dispose
	// only, as are the registers which they save or restore
	frame:          u8,
	saved:          V850_Register_Set,
	// The immediate value, or the displacement of an address
	number:         i32,
	// The address space has 32 bits
	address:        u32,
	size:           c.int,
}

// Where the number of an instruction is.
@(private = "file")
Number :: enum u8 {
	None,
	Signed_5,
	Unsigned_5,
	Signed_9,
	Unsigned_9,
	Signed_Half,
	Unsigned_Half,
	Word,
	// The lowest bit of the halfword belongs to the opcode
	Even_Signed_Half,
	Even_Unsigned_Half,
	// and the one of the displacement is in the first halfword
	Split_Signed_Half,
	Signed_23,
	Table_Offset,
	Byte_Offset_4,
	Half_Offset_4,
	Byte_Offset_7,
	Half_Offset_7,
	Word_Offset_7,
	Distance_9,
	Distance_17,
	Distance_22,
	// After the two halfwords of the instruction
	Third_Signed_Half,
	Third_High_Half,
	Third_Word,
	Vector_4,
	Vector_8,
	Cache_Operation,
	Prefetch_Operation,
	Flag,
}

@(private = "file")
Pattern :: struct {
	mask:     u32,
	match:    u32,
	opcode:   V850_Opcode,
	operands: V850_Operands,
	number:   Number,
	// In bytes. 0 is a reserved encoding.
	size:     u8,
}

// The first pattern which matches is the right one.
@(rodata, private = "file")
SHORT_PATTERNS := [?]Pattern {
	{0xffff, 0x0000, .Nop, .None, .None, 2},
	{0xffff, 0x001c, .Synci, .None, .None, 2},
	{0xffff, 0x001d, .Synce, .None, .None, 2},
	{0xffff, 0x001e, .Syncm, .None, .None, 2},
	{0xffff, 0x001f, .Syncp, .None, .None, 2},
	{0xffe0, 0x0000, .Nop, .None, .None, 0},
	{0x07e0, 0x0000, .Mov, .Registers_12, .None, 2},
	{0x07e0, 0x0020, .Not, .Registers_12, .None, 2},
	{0xffff, 0x0040, .Rie, .None, .None, 2},
	{0x87ff, 0x0040, .Fetrap, .Hex, .Vector_4, 2},
	{0x07ff, 0x0040, .Nop, .None, .None, 0},
	{0xffe0, 0x0040, .Switch, .Register_1, .None, 2},
	{0x07e0, 0x0040, .Divh, .Registers_12, .None, 2},
	{0xffe0, 0x0060, .Jmp, .Indirect_1, .None, 2},
	{0x07f0, 0x0060, .Sld_Bu, .Load, .Byte_Offset_4, 2},
	{0x07f0, 0x0070, .Sld_Hu, .Load, .Half_Offset_4, 2},
	{0xffe0, 0x0080, .Zxb, .Register_1, .None, 2},
	{0x07e0, 0x0080, .Satsubr, .Registers_12, .None, 2},
	{0xffe0, 0x00a0, .Sxb, .Register_1, .None, 2},
	{0x07e0, 0x00a0, .Satsub, .Registers_12, .None, 2},
	{0xffe0, 0x00c0, .Zxh, .Register_1, .None, 2},
	{0x07e0, 0x00c0, .Satadd, .Registers_12, .None, 2},
	{0xffe0, 0x00e0, .Sxh, .Register_1, .None, 2},
	{0x07e0, 0x00e0, .Mulh, .Registers_12, .None, 2},
	{0x07e0, 0x0100, .Or, .Registers_12, .None, 2},
	{0x07e0, 0x0120, .Xor, .Registers_12, .None, 2},
	{0x07e0, 0x0140, .And, .Registers_12, .None, 2},
	{0x07e0, 0x0160, .Tst, .Registers_12, .None, 2},
	{0x07e0, 0x0180, .Subr, .Registers_12, .None, 2},
	{0x07e0, 0x01a0, .Sub, .Registers_12, .None, 2},
	{0x07e0, 0x01c0, .Add, .Registers_12, .None, 2},
	{0x07e0, 0x01e0, .Cmp, .Registers_12, .None, 2},
	{0xffc0, 0x0200, .Callt, .Decimal, .Table_Offset, 2},
	{0x07e0, 0x0200, .Mov, .Number_2, .Signed_5, 2},
	{0x07e0, 0x0220, .Satadd, .Number_2, .Signed_5, 2},
	{0x07e0, 0x0240, .Add, .Number_2, .Signed_5, 2},
	{0x07e0, 0x0260, .Cmp, .Number_2, .Signed_5, 2},
	{0x07e0, 0x0280, .Shr, .Number_2, .Unsigned_5, 2},
	{0x07e0, 0x02a0, .Sar, .Number_2, .Unsigned_5, 2},
	{0x07e0, 0x02c0, .Shl, .Number_2, .Unsigned_5, 2},
	{0x0780, 0x0300, .Sld_B, .Load, .Byte_Offset_7, 2},
	{0x0780, 0x0380, .Sst_B, .Store, .Byte_Offset_7, 2},
	{0x0780, 0x0400, .Sld_H, .Load, .Half_Offset_7, 2},
	{0x0780, 0x0480, .Sst_H, .Store, .Half_Offset_7, 2},
	{0x0781, 0x0500, .Sld_W, .Load, .Word_Offset_7, 2},
	{0x0781, 0x0501, .Sst_W, .Store, .Word_Offset_7, 2},
	{0x0780, 0x0580, .Branch, .Target, .Distance_9, 2},
}

// The first pattern which matches both halfwords is the right one.
@(rodata, private = "file")
LONG_PATTERNS := [?]Pattern {
	{0x0001ffff, 0x000002e0, .Jr, .Target, .Word, 6},
	{0x0001ffe0, 0x000002e0, .Jarl, .Target_1, .Word, 6},
	{0x0000ffe0, 0x000002e0, .Nop, .None, .None, 0},
	{0x000007e0, 0x000002e0, .Mulh, .Number_2, .Signed_5, 2},
	{0x000007e0, 0x00000600, .Addi, .Number_12, .Signed_Half, 4},
	{0x0000ffe0, 0x00000620, .Mov, .Hex_Number_1, .Word, 6},
	{0x000007e0, 0x00000620, .Movea, .Hex_Number_12, .Signed_Half, 4},
	{0x0000ffc0, 0x00000640, .Dispose, .Dispose, .None, 4},
	{0x000007e0, 0x00000640, .Movhi, .Number_12, .Unsigned_Half, 4},
	{0x000007e0, 0x00000660, .Satsubi, .Number_12, .Signed_Half, 4},
	{0x000007e0, 0x00000680, .Ori, .Number_12, .Unsigned_Half, 4},
	{0x000007e0, 0x000006a0, .Xori, .Number_12, .Unsigned_Half, 4},
	{0x000007e0, 0x000006c0, .Andi, .Number_12, .Unsigned_Half, 4},
	{0x0001ffe0, 0x000006e0, .Jmp, .Displacement_1, .Word, 6},
	{0x0000ffff, 0x000006e0, .Nop, .None, .None, 0},
	{0x0000ffe0, 0x000006e0, .Loop, .Loop, .Even_Unsigned_Half, 4},
	{0x000007e0, 0x000006e0, .Mulhi, .Number_12, .Signed_Half, 4},
	{0x000007e0, 0x00000700, .Ld_B, .Load, .Signed_Half, 4},
	{0x000107e0, 0x00000720, .Ld_H, .Load, .Even_Signed_Half, 4},
	{0x000107e0, 0x00010720, .Ld_W, .Load, .Even_Signed_Half, 4},
	{0x000007e0, 0x00000740, .St_B, .Store, .Signed_Half, 4},
	{0x000107e0, 0x00000760, .St_H, .Store, .Even_Signed_Half, 4},
	{0x000107e0, 0x00010760, .St_W, .Store, .Even_Signed_Half, 4},
	{0x0001ffc0, 0x00000780, .Jr, .Target, .Distance_22, 4},
	{0x000107c0, 0x00000780, .Jarl, .Target_2, .Distance_22, 4},
	{0x001fffc0, 0x00010780, .Prepare, .Prepare, .None, 4},
	{0x001fffc0, 0x00030780, .Prepare, .Prepare_Stack_Pointer, .None, 4},
	{0x001fffc0, 0x000b0780, .Prepare, .Prepare_Number, .Third_Signed_Half, 6},
	{0x001fffc0, 0x00130780, .Prepare, .Prepare_Number, .Third_High_Half, 6},
	{0x001fffc0, 0x001b0780, .Prepare, .Prepare_Number, .Third_Word, 8},
	{0x000fffe0, 0x00050780, .Ld_B, .Load, .Signed_23, 6},
	{0x000fffe0, 0x000d0780, .St_B, .Store, .Signed_23, 6},
	{0x001fffe0, 0x00070780, .Ld_H, .Load, .Signed_23, 6},
	{0x001fffe0, 0x00090780, .Ld_W, .Load, .Signed_23, 6},
	{0x001fffe0, 0x000f0780, .St_W, .Store, .Signed_23, 6},
	{0x000fffe0, 0x000507a0, .Ld_Bu, .Load, .Signed_23, 6},
	{0x001fffe0, 0x000707a0, .Ld_Hu, .Load, .Signed_23, 6},
	{0x001fffe0, 0x000907a0, .Ld_Dw, .Load, .Signed_23, 6},
	{0x001fffe0, 0x000d07a0, .St_H, .Store, .Signed_23, 6},
	{0x001fffe0, 0x000f07a0, .St_Dw, .Store, .Signed_23, 6},
	{0x0000ffc0, 0x00000780, .Nop, .None, .None, 0},
	{0x000107c0, 0x00010780, .Ld_Bu, .Load, .Split_Signed_Half, 4},
	{0x0000c7e0, 0x000007c0, .Set1, .Bit_Memory, .Signed_Half, 4},
	{0x0000c7e0, 0x000047c0, .Not1, .Bit_Memory, .Signed_Half, 4},
	{0x0000c7e0, 0x000087c0, .Clr1, .Bit_Memory, .Signed_Half, 4},
	{0x0000c7e0, 0x0000c7c0, .Tst1, .Bit_Memory, .Signed_Half, 4},
}

// The instructions whose bits 5 to 10 are set. The first pattern which matches
// is the right one.
@(rodata, private = "file")
EXTENDED_PATTERNS := [?]Pattern {
	{0x0001ffe0, 0x000107e0, .Branch, .Target, .Distance_17, 4},
	{0x000107e0, 0x000107e0, .Ld_Hu, .Load, .Even_Signed_Half, 4},
	{0x07ffffe0, 0x037807e0, .Ldl_W, .Indirect_1_Register_3, .None, 4},
	{0x07ffffe0, 0x037a07e0, .Stc_W, .Register_3_Indirect_1, .None, 4},
	{0x07ff07e0, 0x00c407e0, .Rotl, .Number_23, .Unsigned_5, 4},
	{0x07ff07e0, 0x00c607e0, .Rotl, .Registers_123, .None, 4},
	{0xffff07f0, 0x000007e0, .Setf, .Condition_2, .None, 4},
	{0xffff07f0, 0x000007f0, .Rie, .Priorities, .None, 4},
	{0xffff07f0, 0x020007e0, .Sasf, .Condition_2, .None, 4},
	{0xffff07e0, 0x00e007e0, .Set1, .Bit_Register, .None, 4},
	{0xffff07e0, 0x00e207e0, .Not1, .Bit_Register, .None, 4},
	{0xffff07e0, 0x00e407e0, .Clr1, .Bit_Register, .None, 4},
	{0xffff07e0, 0x00e607e0, .Tst1, .Bit_Register, .None, 4},
	{0xffff07e0, 0x008007e0, .Shr, .Registers_12, .None, 4},
	{0xffff07e0, 0x00a007e0, .Sar, .Registers_12, .None, 4},
	{0xffff07e0, 0x00c007e0, .Shl, .Registers_12, .None, 4},
	{0x07ff07e0, 0x002007e0, .Ldsr, .Load_System_Register, .None, 4},
	{0x07ff07e0, 0x004007e0, .Stsr, .Read_System_Register, .None, 4},
	{0x07ff07ff, 0x036007e0, .Sch0r, .Registers_23, .None, 4},
	{0x07ff07ff, 0x036207e0, .Sch1r, .Registers_23, .None, 4},
	{0x07ff07ff, 0x036407e0, .Sch0l, .Registers_23, .None, 4},
	{0x07ff07ff, 0x036607e0, .Sch1l, .Registers_23, .None, 4},
	{0x07f107e0, 0x009007e0, .Bins, .Bit_Field, .None, 4},
	{0x07f107e0, 0x00b007e0, .Bins, .Bit_Field, .None, 4},
	{0x07f107e0, 0x00d007e0, .Bins, .Bit_Field, .None, 4},
	{0xffffffff, 0xf160ffff, .Cll, .None, .None, 4},
	{0xffffffff, 0x012007e0, .Halt, .None, .None, 4},
	{0xffffffff, 0x01200fe0, .Snooze, .None, .None, 4},
	{0xffffffff, 0x014407e0, .Ctret, .None, .None, 4},
	{0xffffffff, 0x014807e0, .Eiret, .None, .None, 4},
	{0xffffffff, 0x014a07e0, .Feret, .None, .None, 4},
	{0xffffffff, 0x016007e0, .Di, .None, .None, 4},
	{0xffffffff, 0x016087e0, .Ei, .None, .None, 4},
	{0xffffffe0, 0x010007e0, .Trap, .Decimal, .Unsigned_5, 4},
	{0xc7ffffe0, 0x0160d7e0, .Syscall, .Hex_Byte, .Vector_8, 4},
	{0x07ffe7e0, 0x0160e7e0, .Cache, .Hex_Byte_Indirect_1, .Cache_Operation, 4},
	{0x07ffffe0, 0x0160dfe0, .Pref, .Hex_Byte_Indirect_1, .Prefetch_Operation, 4},
	{0xffffffe0, 0x0160c7e0, .Nop, .None, .None, 0},
	{0x07ffffe0, 0x0160c7e0, .Jarl, .Indirect_1_Register_3, .None, 4},
	{0x07ffffe0, 0x016067e0, .Popsp, .Register_Range, .None, 4},
	{0x07ffffe0, 0x016047e0, .Pushsp, .Register_Range, .None, 4},
	{0x07ff07e0, 0x00ee07e0, .Caxi, .Indirect_1_Registers_23, .None, 4},
	{0x07ff07e0, 0x008207e0, .Shr, .Registers_123, .None, 4},
	{0x07ff07e0, 0x00a207e0, .Sar, .Registers_123, .None, 4},
	{0x07ff07e0, 0x00c207e0, .Shl, .Registers_123, .None, 4},
	{0x07ff07e0, 0x022007e0, .Mul, .Registers_123, .None, 4},
	{0x07ff07e0, 0x022207e0, .Mulu, .Registers_123, .None, 4},
	{0x07c307e0, 0x024007e0, .Mul, .Number_23, .Signed_9, 4},
	{0x07c307e0, 0x024207e0, .Mulu, .Number_23, .Unsigned_9, 4},
	{0x07ff07e0, 0x028007e0, .Divh, .Registers_123, .None, 4},
	{0x07ff07e0, 0x028207e0, .Divhu, .Registers_123, .None, 4},
	{0x07ff07e0, 0x02c007e0, .Div, .Registers_123, .None, 4},
	{0x07ff07e0, 0x02c207e0, .Divu, .Registers_123, .None, 4},
	{0x07ff07e0, 0x02fc07e0, .Divq, .Registers_123, .None, 4},
	{0x07ff07e0, 0x02fe07e0, .Divqu, .Registers_123, .None, 4},
	{0x07e107e0, 0x030007e0, .Cmov, .Condition_Number_23, .Signed_5, 4},
	{0x07e107e0, 0x032007e0, .Cmov, .Condition_123, .None, 4},
	{0x07ff07ff, 0x034007e0, .Bsw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x034207e0, .Bsh, .Registers_23, .None, 4},
	{0x07ff07ff, 0x034407e0, .Hsw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x034607e0, .Hsh, .Registers_23, .None, 4},
	{0x07ff07e0, 0x039a07e0, .Satsub, .Registers_123, .None, 4},
	{0x07e107e0, 0x038007e0, .Sbf, .Condition_123, .None, 4},
	{0x07ff07e0, 0x03ba07e0, .Satadd, .Registers_123, .None, 4},
	{0x07e107e0, 0x03a007e0, .Adf, .Condition_123, .None, 4},
	{0x0fe107e0, 0x03c007e0, .Mac, .Registers_1234, .None, 4},
	{0x0fe107e0, 0x03e007e0, .Macu, .Registers_1234, .None, 4},
	{0xfff1ffff, 0x040007e0, .Trfsr, .Flag, .Flag, 4},
	{0xffe107e0, 0x040007e0, .Nop, .None, .None, 0},
	{0x07ff07ff, 0x045807e0, .Absf_D, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044807e0, .Absf_S, .Registers_23, .None, 4},
	{0x07ff07e0, 0x047007e0, .Addf_D, .Registers_123, .None, 4},
	{0x07ff07e0, 0x046007e0, .Addf_S, .Registers_123, .None, 4},
	{0x07ff07ff, 0x045407e2, .Ceilf_Dl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045407f2, .Ceilf_Dul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007f2, .Ceilf_Duw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007e2, .Ceilf_Dw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407e2, .Ceilf_Sl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407f2, .Ceilf_Sul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007f2, .Ceilf_Suw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007e2, .Ceilf_Sw, .Registers_23, .None, 4},
	{0x07f107e0, 0x041007e0, .Cmovf_D, .Flag_Registers_123, .Flag, 4},
	{0x07f107e0, 0x040007e0, .Cmovf_S, .Flag_Registers_123, .Flag, 4},
	{0x87f107e0, 0x043007e0, .Cmpf_D, .Float_Comparison, .Flag, 4},
	{0x87f107e0, 0x042007e0, .Cmpf_S, .Float_Comparison, .Flag, 4},
	{0x07ff07ff, 0x045407e4, .Cvtf_Dl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045207e3, .Cvtf_Ds, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045407f4, .Cvtf_Dul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007f4, .Cvtf_Duw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007e4, .Cvtf_Dw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045207e1, .Cvtf_Ld, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044207e1, .Cvtf_Ls, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045207e2, .Cvtf_Sd, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407e4, .Cvtf_Sl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407f4, .Cvtf_Sul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007f4, .Cvtf_Suw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007e4, .Cvtf_Sw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045207f1, .Cvtf_Uld, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044207f1, .Cvtf_Uls, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045207f0, .Cvtf_Uwd, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044207f0, .Cvtf_Uws, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045207e0, .Cvtf_Wd, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044207e0, .Cvtf_Ws, .Registers_23, .None, 4},
	{0x07ff07e0, 0x047e07e0, .Divf_D, .Registers_123, .None, 4},
	{0x07ff07e0, 0x046e07e0, .Divf_S, .Registers_123, .None, 4},
	{0x07ff07ff, 0x045407e3, .Floorf_Dl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045407f3, .Floorf_Dul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007f3, .Floorf_Duw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007e3, .Floorf_Dw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407e3, .Floorf_Sl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407f3, .Floorf_Sul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007f3, .Floorf_Suw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007e3, .Floorf_Sw, .Registers_23, .None, 4},
	{0x076107e0, 0x050007e0, .Maddf_S, .Registers_1234, .None, 4},
	{0x07ff07e0, 0x047807e0, .Maxf_D, .Registers_123, .None, 4},
	{0x07ff07e0, 0x046807e0, .Maxf_S, .Registers_123, .None, 4},
	{0x07ff07e0, 0x047a07e0, .Minf_D, .Registers_123, .None, 4},
	{0x07ff07e0, 0x046a07e0, .Minf_S, .Registers_123, .None, 4},
	{0x076107e0, 0x052007e0, .Msubf_S, .Registers_1234, .None, 4},
	{0x07ff07e0, 0x047407e0, .Mulf_D, .Registers_123, .None, 4},
	{0x07ff07e0, 0x046407e0, .Mulf_S, .Registers_123, .None, 4},
	{0x07ff07ff, 0x045807e1, .Negf_D, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044807e1, .Negf_S, .Registers_23, .None, 4},
	{0x076107e0, 0x054007e0, .Nmaddf_S, .Registers_1234, .None, 4},
	{0x076107e0, 0x056007e0, .Nmsubf_S, .Registers_1234, .None, 4},
	{0x07ff07ff, 0x045e07e1, .Recipf_D, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044e07e1, .Recipf_S, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045e07e2, .Rsqrtf_D, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044e07e2, .Rsqrtf_S, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045e07e0, .Sqrtf_D, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044e07e0, .Sqrtf_S, .Registers_23, .None, 4},
	{0x07ff07e0, 0x047207e0, .Subf_D, .Registers_123, .None, 4},
	{0x07ff07e0, 0x046207e0, .Subf_S, .Registers_123, .None, 4},
	{0x07ff07ff, 0x045407e1, .Trncf_Dl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045407f1, .Trncf_Dul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007f1, .Trncf_Duw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x045007e1, .Trncf_Dw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407e1, .Trncf_Sl, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044407f1, .Trncf_Sul, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007f1, .Trncf_Suw, .Registers_23, .None, 4},
	{0x07ff07ff, 0x044007e1, .Trncf_Sw, .Registers_23, .None, 4},
}

@(private = "file")
sign_extend :: #force_inline proc "contextless" (value: u64, bits: u32) -> i32 {
	return i32(u32(value) << (32 - bits)) >> (32 - bits)
}

@(private = "file")
number_of :: proc "contextless" (code: u64, kind: Number) -> i32 {
	second, third := code >> 16 & 0xffff, code >> 32 & 0xffff
	switch kind {
	case .None:
	case .Signed_5:
		return sign_extend(code, 5)
	case .Unsigned_5:
		return i32(code & 0x1f)
	case .Signed_9:
		return sign_extend(code >> 18 & 0xf << 5 | code & 0x1f, 9)
	case .Unsigned_9:
		return i32(code >> 18 & 0xf << 5 | code & 0x1f)
	case .Signed_Half:
		return sign_extend(second, 16)
	case .Unsigned_Half:
		return i32(second)
	case .Word:
		return i32(u32(code >> 16))
	case .Even_Signed_Half:
		return sign_extend(second &~ 1, 16)
	case .Even_Unsigned_Half:
		return i32(second &~ 1)
	case .Split_Signed_Half:
		return sign_extend(second &~ 1 | code >> 5 & 1, 16)
	case .Signed_23:
		return sign_extend(third << 7 | second >> 4 & 0x7f, 23)
	case .Table_Offset:
		return i32(code & 0x3f << 1)
	case .Byte_Offset_4:
		return i32(code & 0xf)
	case .Half_Offset_4:
		return i32(code & 0xf << 1)
	case .Byte_Offset_7:
		return i32(code & 0x7f)
	case .Half_Offset_7:
		return i32(code & 0x7f << 1)
	case .Word_Offset_7:
		return i32(code & 0x7e << 1)
	case .Distance_9:
		return sign_extend(code >> 11 & 0x1f << 4 | code >> 4 & 7 << 1, 9)
	case .Distance_17:
		return sign_extend(code >> 4 & 1 << 16 | second &~ 1, 17)
	case .Distance_22:
		return sign_extend(code & 0x3f << 16 | second &~ 1, 22)
	case .Third_Signed_Half:
		return sign_extend(third, 16)
	case .Third_High_Half:
		return i32(u32(third << 16))
	case .Third_Word:
		return i32(u32(code >> 32))
	case .Vector_4:
		return i32(code >> 11 & 0xf)
	case .Vector_8:
		return i32(code >> 27 & 7 << 5 | code & 0x1f)
	case .Cache_Operation:
		return i32(code >> 11 & 3 << 5 | code >> 27 & 0x1f)
	case .Prefetch_Operation:
		return i32(code >> 27 & 0x1f)
	case .Flag:
		return i32(code >> 17 & 7)
	}
	return 0
}

// The registers which the bit 0 and the bits 21 to 31 of the instruction are for.
@(rodata, private = "file")
SAVED_REGISTERS := [12]u8{30, 31, 29, 28, 23, 22, 21, 20, 27, 26, 25, 24}

@(private = "file")
saved_registers :: proc "contextless" (code: u32) -> (saved: V850_Register_Set) {
	bits := code >> 20 & 0xffe | code & 1
	for register, index in SAVED_REGISTERS {
		if bits >> u32(index) & 1 != 0 {
			saved += {int(register)}
		}
	}
	return
}

@(private = "file")
find :: proc "contextless" (patterns: []Pattern, code: u32) -> ^Pattern {
	for &pattern in patterns {
		if code & pattern.mask == pattern.match {
			return &pattern
		}
	}
	return nil
}

@(private = "file")
find_pattern :: proc "contextless" (code: u32) -> ^Pattern {
	major := code >> 5 & 0x3f
	if major == 0x3f {
		return find(EXTENDED_PATTERNS[:], code)
	}
	if major < 0x30 && major != 0x17 {
		return find(SHORT_PATTERNS[:], code)
	}
	return find(LONG_PATTERNS[:], code)
}

// Not ok if the encoding is reserved, or the instruction is longer than the data.
v850_decode :: proc "contextless" (data: []u8, address: u32) -> (instruction: V850_Instruction, ok: bool) {
	code: u64
	for value, index in data[:min(len(data), 8)] {
		code |= u64(value) << (uint(index) * 8)
	}
	low := u32(code)
	pattern := find_pattern(low)
	if pattern == nil || pattern.size == 0 || int(pattern.size) > len(data) {
		return
	}
	instruction = {
		opcode    = pattern.opcode,
		operands  = pattern.operands,
		condition = V850_Condition(low & 0xf),
		reg1      = u8(low & 0x1f),
		reg2      = u8(low >> 11 & 0x1f),
		reg3      = u8(low >> 27),
		number    = number_of(code, pattern.number),
		address   = address,
		size      = c.int(pattern.size),
	}
	#partial switch pattern.operands {
	case .Load, .Store:
		if pattern.size == 2 {
			instruction.reg1 = V850_ELEMENT_POINTER
		} else if pattern.size == 6 {
			instruction.reg2 = instruction.reg3
		}
	case .Condition_123, .Condition_Number_23:
		instruction.condition = V850_Condition(low >> 17 & 0xf)
	case .Registers_1234:
		instruction.reg4 = u8(low >> 17 & 0xf << 1)
		if instruction.opcode == .Mac || instruction.opcode == .Macu {
			// The numbers of the pairs are even
			instruction.reg3 &~= 1
		} else {
			instruction.reg4 |= u8(low >> 23 & 1)
		}
	case .Bit_Field:
		// Two bits tell which of the positions are in the higher halfword
		first := low >> 17 & 7 | low >> 24 & 8
		last := low >> 28
		half := low >> 20 & 0x7f
		first += 16 if half == 0x09 else 0
		last += 16 if half != 0x0d else 0
		if last < first {
			return
		}
		instruction.number = i32(first)
		instruction.width = u8(last - first + 1)
	case .Dispose, .Prepare, .Prepare_Stack_Pointer, .Prepare_Number:
		// dispose jumps to the address in this register, unless it is r0
		instruction.reg1 = u8(low >> 16 & 0x1f)
		instruction.frame = u8(low >> 1 & 0x1f)
		instruction.saved = saved_registers(low)
	}
	return instruction, true
}

// Where a jump relative to the instruction goes to.
v850_target :: #force_inline proc "contextless" (instruction: ^V850_Instruction) -> u32 {
	return instruction.address + u32(instruction.number)
}

// The register which an operation writes, except for loads, moves to reg1 and
// instructions with two results.
v850_destination :: proc "contextless" (instruction: ^V850_Instruction) -> u8 {
	#partial switch instruction.operands {
	case .Registers_23, .Registers_123, .Number_23, .Condition_123, .Condition_Number_23, .Indirect_1_Registers_23, .Indirect_1_Register_3:
		return instruction.reg3
	}
	return instruction.reg2
}
