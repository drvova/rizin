// SPDX-FileCopyrightText: 2026 godcodehunter
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of MIL-STD-1750A, a 16-bit instruction set for airborne
// computers. It has 16 registers and a memory of 16-bit words, and its
// instructions are one or two big-endian words long.
//
// References:
// - MIL-STD-1750A Military Standard Sixteen-Bit Computer Instruction Set Architecture
// - UT1750AR RadHard RISC Microprocessor data sheet
// - https://github.com/okellogg/milstd1750tools/blob/master/as1750/as1750.c#L947
// - https://github.com/EtchedPixels/sim1750a
// - https://github.com/WarlockD/Mil-std-1750A-Emulator-C20/tree/master/instructions
// - https://github.com/okellogg/binutilstd1750
package rz_arch

import "core:c"
import util "rz:util/odin"

Milstd1750_Format :: enum u8 {
	None,
	// ra, rb
	Registers,
	// ra
	Register,
	// number, rb
	Immediate_Register,
	// rb, number from 1 to 16
	Register_Immediate,
	// ra, number from 1 to 16
	Short_Immediate,
	// base, rx
	Base_Indexed,
	// base, displacement
	Base,
	// displacement from the instruction in words, signed
	Relative,
	// BEX with a number of 4 bits, or BIF with 8 bits
	Special,
	// ra, rx, command
	Io,
	// ra, address, rx
	Memory,
	// ra, value of 16 bits
	Immediate,
	// number, address, rx
	Memory_Immediate,
	// The same, but the number is one less than the meant one
	Memory_Count,
	// address, rx
	Address,
	// condition, address, rx
	Jump,
}

// What an instruction operates on.
Milstd1750_Operand :: enum u8 {
	Word,
	Byte,
	Double,
	Float,
	Extended,
}

Milstd1750_Description :: struct {
	// The first word, with zeros in place of the operands
	opcode:   u16,
	format:   Milstd1750_Format,
	operand:  Milstd1750_Operand,
	signed:   bool,
	// The OP_TYPE_* of the usual case
	type:     u32,
	mnemonic: cstring,
}

// Only the fields which belong to the format are set.
Milstd1750_Instruction :: struct {
	using description: ^Milstd1750_Description,
	size:              c.int,
	ra:                u8,
	rb:                u8,
	// The index register, 0 means none
	rx:                u8,
	base:              u8,
	condition:         u8,
	number:            u8,
	// The second word: an address in words, a value or an I/O command
	word:              u16,
}

@(private = "file")
Io_Command :: struct {
	command: u16,
	name:    cstring,
}

// The first entry which matches is the instruction. The formats do not overlap.
@(rodata, private = "file")
DESCRIPTIONS := [?]Milstd1750_Description{
	{opcode = 0x0000, mnemonic = "LB", format = .Base, type = OP_TYPE_LOAD},
	{opcode = 0x0400, mnemonic = "DLB", format = .Base, type = OP_TYPE_LOAD, operand = .Double},
	{opcode = 0x0800, mnemonic = "STB", format = .Base, type = OP_TYPE_STORE},
	{opcode = 0x0c00, mnemonic = "DSTB", format = .Base, type = OP_TYPE_STORE, operand = .Double},
	{opcode = 0x1000, mnemonic = "AB", format = .Base, type = OP_TYPE_ADD, signed = true},
	{opcode = 0x1400, mnemonic = "SBB", format = .Base, type = OP_TYPE_SUB, signed = true},
	{opcode = 0x1800, mnemonic = "MB", format = .Base, type = OP_TYPE_MUL, signed = true},
	{opcode = 0x1c00, mnemonic = "DB", format = .Base, type = OP_TYPE_DIV, signed = true},
	{opcode = 0x2000, mnemonic = "FAB", format = .Base, type = OP_TYPE_ADD, operand = .Float},
	{opcode = 0x2400, mnemonic = "FSB", format = .Base, type = OP_TYPE_SUB, operand = .Float},
	{opcode = 0x2800, mnemonic = "FMB", format = .Base, type = OP_TYPE_MUL, operand = .Float},
	{opcode = 0x2c00, mnemonic = "FDB", format = .Base, type = OP_TYPE_DIV, operand = .Float},
	{opcode = 0x3000, mnemonic = "ORB", format = .Base, type = OP_TYPE_OR},
	{opcode = 0x3400, mnemonic = "ANDB", format = .Base, type = OP_TYPE_AND},
	{opcode = 0x3800, mnemonic = "CB", format = .Base, type = OP_TYPE_CMP, signed = true},
	{opcode = 0x3c00, mnemonic = "FCB", format = .Base, type = OP_TYPE_CMP, operand = .Float},
	{opcode = 0x4000, mnemonic = "LBX", format = .Base_Indexed, type = OP_TYPE_LOAD},
	{opcode = 0x4010, mnemonic = "DLBX", format = .Base_Indexed, type = OP_TYPE_LOAD, operand = .Double},
	{opcode = 0x4020, mnemonic = "STBX", format = .Base_Indexed, type = OP_TYPE_STORE},
	{opcode = 0x4030, mnemonic = "DSTX", format = .Base_Indexed, type = OP_TYPE_STORE, operand = .Double},
	{opcode = 0x4040, mnemonic = "ABX", format = .Base_Indexed, type = OP_TYPE_ADD, signed = true},
	{opcode = 0x4050, mnemonic = "SBBX", format = .Base_Indexed, type = OP_TYPE_SUB, signed = true},
	{opcode = 0x4060, mnemonic = "MBX", format = .Base_Indexed, type = OP_TYPE_MUL, signed = true},
	{opcode = 0x4070, mnemonic = "DBX", format = .Base_Indexed, type = OP_TYPE_DIV, signed = true},
	{opcode = 0x4080, mnemonic = "FABX", format = .Base_Indexed, type = OP_TYPE_ADD, operand = .Float},
	{opcode = 0x4090, mnemonic = "FSBX", format = .Base_Indexed, type = OP_TYPE_SUB, operand = .Float},
	{opcode = 0x40a0, mnemonic = "FMBX", format = .Base_Indexed, type = OP_TYPE_MUL, operand = .Float},
	{opcode = 0x40b0, mnemonic = "FDBX", format = .Base_Indexed, type = OP_TYPE_DIV, operand = .Float},
	{opcode = 0x40c0, mnemonic = "CBX", format = .Base_Indexed, type = OP_TYPE_CMP, signed = true},
	{opcode = 0x40d0, mnemonic = "FCBX", format = .Base_Indexed, type = OP_TYPE_CMP, operand = .Float},
	{opcode = 0x40e0, mnemonic = "ANDX", format = .Base_Indexed, type = OP_TYPE_AND},
	{opcode = 0x40f0, mnemonic = "ORBX", format = .Base_Indexed, type = OP_TYPE_OR},
	{opcode = 0x4800, mnemonic = "XIO", format = .Io, type = OP_TYPE_IO},
	{opcode = 0x4900, mnemonic = "VIO", format = .Memory, type = OP_TYPE_IO},
	{opcode = 0x4a01, mnemonic = "AIM", format = .Immediate, type = OP_TYPE_ADD, signed = true},
	{opcode = 0x4a02, mnemonic = "SIM", format = .Immediate, type = OP_TYPE_SUB, signed = true},
	{opcode = 0x4a03, mnemonic = "MIM", format = .Immediate, type = OP_TYPE_MUL, signed = true},
	{opcode = 0x4a04, mnemonic = "MSIM", format = .Immediate, type = OP_TYPE_MUL, signed = true},
	{opcode = 0x4a05, mnemonic = "DIM", format = .Immediate, type = OP_TYPE_DIV, signed = true},
	{opcode = 0x4a06, mnemonic = "DVIM", format = .Immediate, type = OP_TYPE_DIV, signed = true},
	{opcode = 0x4a07, mnemonic = "ANDM", format = .Immediate, type = OP_TYPE_AND},
	{opcode = 0x4a08, mnemonic = "ORIM", format = .Immediate, type = OP_TYPE_OR},
	{opcode = 0x4a09, mnemonic = "XORM", format = .Immediate, type = OP_TYPE_XOR},
	{opcode = 0x4a0a, mnemonic = "CIM", format = .Immediate, type = OP_TYPE_CMP, signed = true},
	{opcode = 0x4a0b, mnemonic = "NIM", format = .Immediate, type = OP_TYPE_NOT},
	{opcode = 0x4f00, mnemonic = "BIF", format = .Special, type = OP_TYPE_CJMP},
	{opcode = 0x5000, mnemonic = "SB", format = .Memory_Immediate, type = OP_TYPE_OR},
	{opcode = 0x5100, mnemonic = "SBR", format = .Immediate_Register, type = OP_TYPE_OR},
	{opcode = 0x5200, mnemonic = "SBI", format = .Memory_Immediate, type = OP_TYPE_OR},
	{opcode = 0x5300, mnemonic = "RB", format = .Memory_Immediate, type = OP_TYPE_AND},
	{opcode = 0x5400, mnemonic = "RBR", format = .Immediate_Register, type = OP_TYPE_AND},
	{opcode = 0x5500, mnemonic = "RBI", format = .Memory_Immediate, type = OP_TYPE_AND},
	{opcode = 0x5600, mnemonic = "TB", format = .Memory_Immediate, type = OP_TYPE_CMP},
	{opcode = 0x5700, mnemonic = "TBR", format = .Immediate_Register, type = OP_TYPE_CMP},
	{opcode = 0x5800, mnemonic = "TBI", format = .Memory_Immediate, type = OP_TYPE_CMP},
	{opcode = 0x5900, mnemonic = "TSB", format = .Memory_Immediate, type = OP_TYPE_OR},
	{opcode = 0x5a00, mnemonic = "SVBR", format = .Registers, type = OP_TYPE_OR},
	{opcode = 0x5c00, mnemonic = "RVBR", format = .Registers, type = OP_TYPE_AND},
	{opcode = 0x5e00, mnemonic = "TVBR", format = .Registers, type = OP_TYPE_CMP},
	{opcode = 0x6000, mnemonic = "SLL", format = .Register_Immediate, type = OP_TYPE_SHL},
	{opcode = 0x6100, mnemonic = "SRL", format = .Register_Immediate, type = OP_TYPE_SHR},
	{opcode = 0x6200, mnemonic = "SRA", format = .Register_Immediate, type = OP_TYPE_SHR, signed = true},
	{opcode = 0x6300, mnemonic = "SLC", format = .Register_Immediate, type = OP_TYPE_SHL},
	{opcode = 0x6500, mnemonic = "DSLL", format = .Register_Immediate, type = OP_TYPE_SHL},
	{opcode = 0x6600, mnemonic = "DSRL", format = .Register_Immediate, type = OP_TYPE_SHR},
	{opcode = 0x6700, mnemonic = "DSRA", format = .Register_Immediate, type = OP_TYPE_SHR, signed = true},
	{opcode = 0x6800, mnemonic = "DSLC", format = .Register_Immediate, type = OP_TYPE_SHL},
	{opcode = 0x6a00, mnemonic = "SLR", format = .Registers, type = OP_TYPE_SHL},
	{opcode = 0x6b00, mnemonic = "SAR", format = .Registers, type = OP_TYPE_SHR, signed = true},
	{opcode = 0x6c00, mnemonic = "SCR", format = .Registers, type = OP_TYPE_SHR},
	{opcode = 0x6d00, mnemonic = "DSLR", format = .Registers, type = OP_TYPE_SHL},
	{opcode = 0x6e00, mnemonic = "DSAR", format = .Registers, type = OP_TYPE_SHR, signed = true},
	{opcode = 0x6f00, mnemonic = "DSCR", format = .Registers, type = OP_TYPE_SHR},
	{opcode = 0x7000, mnemonic = "JC", format = .Jump, type = OP_TYPE_CJMP},
	{opcode = 0x7100, mnemonic = "JCI", format = .Jump, type = OP_TYPE_MCJMP},
	{opcode = 0x7200, mnemonic = "JS", format = .Memory, type = OP_TYPE_CALL},
	{opcode = 0x7300, mnemonic = "SOJ", format = .Memory, type = OP_TYPE_CJMP},
	{opcode = 0x7400, mnemonic = "BR", format = .Relative, type = OP_TYPE_JMP},
	{opcode = 0x7500, mnemonic = "BEZ", format = .Relative, type = OP_TYPE_CJMP},
	{opcode = 0x7600, mnemonic = "BLT", format = .Relative, type = OP_TYPE_CJMP},
	{opcode = 0x7700, mnemonic = "BEX", format = .Special, type = OP_TYPE_UCALL},
	{opcode = 0x7800, mnemonic = "BLE", format = .Relative, type = OP_TYPE_CJMP},
	{opcode = 0x7900, mnemonic = "BGT", format = .Relative, type = OP_TYPE_CJMP},
	{opcode = 0x7a00, mnemonic = "BNZ", format = .Relative, type = OP_TYPE_CJMP},
	{opcode = 0x7b00, mnemonic = "BGE", format = .Relative, type = OP_TYPE_CJMP},
	{opcode = 0x7c00, mnemonic = "LSTI", format = .Address, type = OP_TYPE_MJMP},
	{opcode = 0x7d00, mnemonic = "LST", format = .Address, type = OP_TYPE_MJMP},
	{opcode = 0x7e00, mnemonic = "SJS", format = .Memory, type = OP_TYPE_CALL},
	{opcode = 0x7f00, mnemonic = "URS", format = .Register, type = OP_TYPE_RET},
	{opcode = 0x8000, mnemonic = "L", format = .Memory, type = OP_TYPE_LOAD},
	{opcode = 0x8100, mnemonic = "LR", format = .Registers, type = OP_TYPE_LOAD},
	{opcode = 0x8200, mnemonic = "LISP", format = .Short_Immediate, type = OP_TYPE_LOAD},
	{opcode = 0x8300, mnemonic = "LISN", format = .Short_Immediate, type = OP_TYPE_LOAD},
	{opcode = 0x8400, mnemonic = "LI", format = .Memory, type = OP_TYPE_LOAD},
	{opcode = 0x8500, mnemonic = "LIM", format = .Memory, type = OP_TYPE_LOAD},
	{opcode = 0x8600, mnemonic = "DL", format = .Memory, type = OP_TYPE_LOAD, operand = .Double},
	{opcode = 0x8700, mnemonic = "DLR", format = .Registers, type = OP_TYPE_LOAD},
	{opcode = 0x8800, mnemonic = "DLI", format = .Memory, type = OP_TYPE_LOAD, operand = .Double},
	{opcode = 0x8900, mnemonic = "LM", format = .Memory_Immediate, type = OP_TYPE_LOAD},
	{opcode = 0x8a00, mnemonic = "EFL", format = .Memory, type = OP_TYPE_LOAD, operand = .Extended},
	{opcode = 0x8b00, mnemonic = "LUB", format = .Memory, type = OP_TYPE_LOAD, operand = .Byte},
	{opcode = 0x8c00, mnemonic = "LLB", format = .Memory, type = OP_TYPE_LOAD, operand = .Byte},
	{opcode = 0x8d00, mnemonic = "LUBI", format = .Memory, type = OP_TYPE_LOAD, operand = .Byte},
	{opcode = 0x8e00, mnemonic = "LLBI", format = .Memory, type = OP_TYPE_LOAD, operand = .Byte},
	{opcode = 0x8f00, mnemonic = "POPM", format = .Registers, type = OP_TYPE_POP},
	{opcode = 0x9000, mnemonic = "ST", format = .Memory, type = OP_TYPE_STORE},
	{opcode = 0x9100, mnemonic = "STC", format = .Memory_Immediate, type = OP_TYPE_STORE},
	{opcode = 0x9200, mnemonic = "STCI", format = .Memory_Immediate, type = OP_TYPE_STORE},
	{opcode = 0x9300, mnemonic = "MOV", format = .Registers, type = OP_TYPE_MOV},
	{opcode = 0x9400, mnemonic = "STI", format = .Memory, type = OP_TYPE_STORE},
	{opcode = 0x9500, mnemonic = "SFBS", format = .Registers, type = OP_TYPE_STORE},
	{opcode = 0x9600, mnemonic = "DST", format = .Memory, type = OP_TYPE_STORE, operand = .Double},
	{opcode = 0x9700, mnemonic = "SRM", format = .Memory, type = OP_TYPE_STORE},
	{opcode = 0x9800, mnemonic = "DSTI", format = .Memory, type = OP_TYPE_STORE, operand = .Double},
	{opcode = 0x9900, mnemonic = "STM", format = .Memory_Immediate, type = OP_TYPE_STORE},
	{opcode = 0x9a00, mnemonic = "EFST", format = .Memory, type = OP_TYPE_STORE, operand = .Extended},
	{opcode = 0x9b00, mnemonic = "STUB", format = .Memory, type = OP_TYPE_STORE, operand = .Byte},
	{opcode = 0x9c00, mnemonic = "STLB", format = .Memory, type = OP_TYPE_STORE, operand = .Byte},
	{opcode = 0x9d00, mnemonic = "SUBI", format = .Memory, type = OP_TYPE_STORE, operand = .Byte},
	{opcode = 0x9e00, mnemonic = "SLBI", format = .Memory, type = OP_TYPE_STORE, operand = .Byte},
	{opcode = 0x9f00, mnemonic = "PSHM", format = .Registers, type = OP_TYPE_PUSH},
	{opcode = 0xa000, mnemonic = "A", format = .Memory, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa100, mnemonic = "AR", format = .Registers, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa200, mnemonic = "AISP", format = .Short_Immediate, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa300, mnemonic = "INCM", format = .Memory_Count, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa400, mnemonic = "ABS", format = .Registers, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa500, mnemonic = "DABS", format = .Registers, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa600, mnemonic = "DA", format = .Memory, type = OP_TYPE_ADD, signed = true, operand = .Double},
	{opcode = 0xa700, mnemonic = "DAR", format = .Registers, type = OP_TYPE_ADD, signed = true},
	{opcode = 0xa800, mnemonic = "FA", format = .Memory, type = OP_TYPE_ADD, operand = .Float},
	{opcode = 0xa900, mnemonic = "FAR", format = .Registers, type = OP_TYPE_ADD, operand = .Float},
	{opcode = 0xaa00, mnemonic = "EFA", format = .Memory, type = OP_TYPE_ADD, operand = .Extended},
	{opcode = 0xab00, mnemonic = "EFAR", format = .Registers, type = OP_TYPE_ADD, operand = .Extended},
	{opcode = 0xac00, mnemonic = "FABS", format = .Registers, type = OP_TYPE_ADD, operand = .Float},
	{opcode = 0xad00, mnemonic = "UAR", format = .Registers, type = OP_TYPE_ADD},
	{opcode = 0xae00, mnemonic = "UA", format = .Memory, type = OP_TYPE_ADD},
	{opcode = 0xb000, mnemonic = "S", format = .Memory, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb100, mnemonic = "SR", format = .Registers, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb200, mnemonic = "SISP", format = .Short_Immediate, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb300, mnemonic = "DECM", format = .Memory_Count, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb400, mnemonic = "NEG", format = .Registers, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb500, mnemonic = "DNEG", format = .Registers, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb600, mnemonic = "DS", format = .Memory, type = OP_TYPE_SUB, signed = true, operand = .Double},
	{opcode = 0xb700, mnemonic = "DSR", format = .Registers, type = OP_TYPE_SUB, signed = true},
	{opcode = 0xb800, mnemonic = "FS", format = .Memory, type = OP_TYPE_SUB, operand = .Float},
	{opcode = 0xb900, mnemonic = "FSR", format = .Registers, type = OP_TYPE_SUB, operand = .Float},
	{opcode = 0xba00, mnemonic = "EFS", format = .Memory, type = OP_TYPE_SUB, operand = .Extended},
	{opcode = 0xbb00, mnemonic = "EFSR", format = .Registers, type = OP_TYPE_SUB, operand = .Extended},
	{opcode = 0xbc00, mnemonic = "FNEG", format = .Registers, type = OP_TYPE_SUB, operand = .Float},
	{opcode = 0xbd00, mnemonic = "USR", format = .Registers, type = OP_TYPE_SUB},
	{opcode = 0xbe00, mnemonic = "US", format = .Memory, type = OP_TYPE_SUB},
	{opcode = 0xc000, mnemonic = "MS", format = .Memory, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc100, mnemonic = "MSR", format = .Registers, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc200, mnemonic = "MISP", format = .Short_Immediate, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc300, mnemonic = "MISN", format = .Short_Immediate, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc400, mnemonic = "M", format = .Memory, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc500, mnemonic = "MR", format = .Registers, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc600, mnemonic = "DM", format = .Memory, type = OP_TYPE_MUL, signed = true, operand = .Double},
	{opcode = 0xc700, mnemonic = "DMR", format = .Registers, type = OP_TYPE_MUL, signed = true},
	{opcode = 0xc800, mnemonic = "FM", format = .Memory, type = OP_TYPE_MUL, operand = .Float},
	{opcode = 0xc900, mnemonic = "FMR", format = .Registers, type = OP_TYPE_MUL, operand = .Float},
	{opcode = 0xca00, mnemonic = "EFM", format = .Memory, type = OP_TYPE_MUL, operand = .Extended},
	{opcode = 0xcb00, mnemonic = "EFMR", format = .Registers, type = OP_TYPE_MUL, operand = .Extended},
	{opcode = 0xd000, mnemonic = "DV", format = .Memory, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd100, mnemonic = "DVR", format = .Registers, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd200, mnemonic = "DISP", format = .Short_Immediate, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd300, mnemonic = "DISN", format = .Short_Immediate, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd400, mnemonic = "D", format = .Memory, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd500, mnemonic = "DR", format = .Registers, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd600, mnemonic = "DD", format = .Memory, type = OP_TYPE_DIV, signed = true, operand = .Double},
	{opcode = 0xd700, mnemonic = "DDR", format = .Registers, type = OP_TYPE_DIV, signed = true},
	{opcode = 0xd800, mnemonic = "FD", format = .Memory, type = OP_TYPE_DIV, operand = .Float},
	{opcode = 0xd900, mnemonic = "FDR", format = .Registers, type = OP_TYPE_DIV, operand = .Float},
	{opcode = 0xda00, mnemonic = "EFD", format = .Memory, type = OP_TYPE_DIV, operand = .Extended},
	{opcode = 0xdb00, mnemonic = "EFDR", format = .Registers, type = OP_TYPE_DIV, operand = .Extended},
	{opcode = 0xdc00, mnemonic = "STE", format = .Memory, type = OP_TYPE_STORE},
	{opcode = 0xdd00, mnemonic = "DSTE", format = .Memory, type = OP_TYPE_STORE, operand = .Double},
	{opcode = 0xde00, mnemonic = "LE", format = .Memory, type = OP_TYPE_LOAD},
	{opcode = 0xdf00, mnemonic = "DLE", format = .Memory, type = OP_TYPE_LOAD, operand = .Double},
	{opcode = 0xe000, mnemonic = "OR", format = .Memory, type = OP_TYPE_OR},
	{opcode = 0xe100, mnemonic = "ORR", format = .Registers, type = OP_TYPE_OR},
	{opcode = 0xe200, mnemonic = "AND", format = .Memory, type = OP_TYPE_AND},
	{opcode = 0xe300, mnemonic = "ANDR", format = .Registers, type = OP_TYPE_AND},
	{opcode = 0xe400, mnemonic = "XOR", format = .Memory, type = OP_TYPE_XOR},
	{opcode = 0xe500, mnemonic = "XORR", format = .Registers, type = OP_TYPE_XOR},
	{opcode = 0xe600, mnemonic = "N", format = .Memory, type = OP_TYPE_NOT},
	{opcode = 0xe700, mnemonic = "NR", format = .Registers, type = OP_TYPE_NOT},
	{opcode = 0xe800, mnemonic = "FIX", format = .Registers, type = OP_TYPE_CAST, operand = .Float},
	{opcode = 0xe900, mnemonic = "FLT", format = .Registers, type = OP_TYPE_CAST, operand = .Float},
	{opcode = 0xea00, mnemonic = "EFIX", format = .Registers, type = OP_TYPE_CAST, operand = .Extended},
	{opcode = 0xeb00, mnemonic = "EFLT", format = .Registers, type = OP_TYPE_CAST, operand = .Extended},
	{opcode = 0xec00, mnemonic = "XBR", format = .Registers, type = OP_TYPE_MOV},
	{opcode = 0xed00, mnemonic = "XWR", format = .Registers, type = OP_TYPE_MOV},
	{opcode = 0xf000, mnemonic = "C", format = .Memory, type = OP_TYPE_CMP, signed = true},
	{opcode = 0xf100, mnemonic = "CR", format = .Registers, type = OP_TYPE_CMP, signed = true},
	{opcode = 0xf200, mnemonic = "CISP", format = .Short_Immediate, type = OP_TYPE_CMP, signed = true},
	{opcode = 0xf300, mnemonic = "CISN", format = .Short_Immediate, type = OP_TYPE_CMP, signed = true},
	{opcode = 0xf400, mnemonic = "CBL", format = .Memory, type = OP_TYPE_CMP, signed = true},
	{opcode = 0xf500, mnemonic = "UCIM", format = .Immediate, type = OP_TYPE_CMP},
	{opcode = 0xf600, mnemonic = "DC", format = .Memory, type = OP_TYPE_CMP, signed = true, operand = .Double},
	{opcode = 0xf700, mnemonic = "DCR", format = .Registers, type = OP_TYPE_CMP, signed = true},
	{opcode = 0xf800, mnemonic = "FC", format = .Memory, type = OP_TYPE_CMP, operand = .Float},
	{opcode = 0xf900, mnemonic = "FCR", format = .Registers, type = OP_TYPE_CMP, operand = .Float},
	{opcode = 0xfa00, mnemonic = "EFC", format = .Memory, type = OP_TYPE_CMP, operand = .Extended},
	{opcode = 0xfb00, mnemonic = "EFCR", format = .Registers, type = OP_TYPE_CMP, operand = .Extended},
	{opcode = 0xfc00, mnemonic = "UCR", format = .Registers, type = OP_TYPE_CMP},
	{opcode = 0xfd00, mnemonic = "UC", format = .Memory, type = OP_TYPE_CMP},
	{opcode = 0xff00, mnemonic = "NOP", format = .None, type = OP_TYPE_NOP},
	{opcode = 0xffff, mnemonic = "BPT", format = .None, type = OP_TYPE_TRAP},
}

@(rodata, private = "file")
IO_COMMANDS := [?]Io_Command{
	{0x2000, "SMK"},
	{0x2001, "CLIR"},
	{0x2002, "ENBL"},
	{0x2003, "DSBL"},
	{0x2004, "RPI"},
	{0x2005, "SPI"},
	{0x2008, "OD"},
	{0x200a, "RNS"},
	{0x200e, "WSW"},
	{0x4000, "CO"},
	{0x4001, "CLC"},
	{0x4003, "MPEN"},
	{0x4004, "ESUR"},
	{0x4005, "DSUR"},
	{0x4006, "DMAE"},
	{0x4007, "DMAD"},
	{0x4008, "TAS"},
	{0x4009, "TAH"},
	{0x400a, "OTA"},
	{0x400b, "GO"},
	{0x400c, "TBS"},
	{0x400d, "TBH"},
	{0x400e, "OTB"},
	{0xa000, "RMK"},
	{0xa001, "RIC1"},
	{0xa002, "RIC2"},
	{0xa004, "RPIR"},
	{0xa008, "RDOR"},
	{0xa009, "RDI"},
	{0xa00b, "TPIO"},
	{0xa00d, "RMFS"},
	{0xa00e, "RSW"},
	{0xa00f, "RCFR"},
	{0xc000, "CI"},
	{0xc001, "RCS"},
	{0xc00a, "ITA"},
	{0xc00e, "ITB"},
}

@(private = "file")
opcode_mask :: proc "contextless" (format: Milstd1750_Format) -> u16 {
	#partial switch format {
	case .None:
		return 0xffff
	case .Base_Indexed:
		return 0xfcf0
	case .Base:
		return 0xfc00
	case .Immediate:
		return 0xff0f
	}
	return 0xff00
}

@(private = "file")
describe :: proc "contextless" (word: u16) -> ^Milstd1750_Description {
	for &description in DESCRIPTIONS {
		if word & opcode_mask(description.format) == description.opcode {
			return &description
		}
	}
	return nil
}

milstd1750_decode :: proc "contextless" (data: []u8) -> (instruction: Milstd1750_Instruction, ok: bool) {
	if len(data) < 2 {
		return
	}
	first := u16(data[0]) << 8 | u16(data[1])
	instruction.description = describe(first)
	if instruction.description == nil {
		return
	}
	upper, lower := u8(first >> 4) & 0xf, u8(first) & 0xf
	instruction.size = 2
	switch instruction.format {
	case .None:
	case .Registers:
		instruction.ra = upper
		instruction.rb = lower
	case .Register:
		instruction.ra = upper
	case .Immediate_Register:
		instruction.number = upper
		instruction.rb = lower
	case .Register_Immediate:
		instruction.number = upper + 1
		instruction.rb = lower
	case .Short_Immediate:
		instruction.ra = upper
		instruction.number = lower + 1
	case .Base_Indexed:
		instruction.base = u8(first >> 8) & 3 + 12
		instruction.rx = lower
	case .Base:
		instruction.base = u8(first >> 8) & 3 + 12
		instruction.number = u8(first)
	case .Relative, .Special:
		instruction.number = u8(first)
	case .Io, .Memory:
		instruction.size = 4
		instruction.ra = upper
		instruction.rx = lower
	case .Immediate:
		instruction.size = 4
		instruction.ra = upper
	case .Memory_Immediate, .Memory_Count:
		instruction.size = 4
		instruction.number = upper
		instruction.rx = lower
	case .Address:
		instruction.size = 4
		instruction.rx = lower
	case .Jump:
		instruction.size = 4
		instruction.condition = upper
		instruction.rx = lower
	}
	if instruction.size == 4 {
		if len(data) < 4 {
			return
		}
		instruction.word = u16(data[2]) << 8 | u16(data[3])
	}
	return instruction, true
}

@(private = "file")
append_io_command :: proc "contextless" (buffer: ^util.String_Buffer, command: u16) {
	low := c.int(command & 0xff)
	switch command >> 12 {
	case 0x0:
		util.rz_strbuf_appendf(buffer, "PO { %d, %d }", c.int(command >> 8), low)
		return
	case 0x8:
		util.rz_strbuf_appendf(buffer, "PI { %d, %d }", c.int(command >> 8 & 0xf), low)
		return
	}
	switch command >> 8 {
	case 0x50:
		util.rz_strbuf_appendf(buffer, "LMP { %d }", low)
		return
	case 0x51:
		util.rz_strbuf_appendf(buffer, "WIPR { %d, %d }", low >> 4, low & 0xf)
		return
	case 0x52:
		util.rz_strbuf_appendf(buffer, "WOPR { %d, %d }", low >> 4, low & 0xf)
		return
	case 0xd0:
		util.rz_strbuf_appendf(buffer, "RMP { %d }", low)
		return
	case 0xd1:
		util.rz_strbuf_appendf(buffer, "RIPR { %d, %d }", low >> 4, low & 0xf)
		return
	case 0xd2:
		util.rz_strbuf_appendf(buffer, "ROPR { %d, %d }", low >> 4, low & 0xf)
		return
	}
	for &known in IO_COMMANDS {
		if known.command == command {
			util.rz_strbuf_append(buffer, known.name)
			return
		}
	}
	util.rz_strbuf_appendf(buffer, "0x%04x", c.int(command))
}

// Set the text of the buffer to "MNEMONIC(operands)".
milstd1750_print :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^Milstd1750_Instruction) {
	ra, rb, rx := c.int(instruction.ra), c.int(instruction.rb), c.int(instruction.rx)
	base, number, word := c.int(instruction.base), c.int(instruction.number), c.int(instruction.word)
	util.rz_strbuf_setf(buffer, "%s(", instruction.mnemonic)
	switch instruction.format {
	case .None:
	case .Registers:
		util.rz_strbuf_appendf(buffer, "r%d, r%d", ra, rb)
	case .Register:
		util.rz_strbuf_appendf(buffer, "r%d", ra)
	case .Immediate_Register:
		util.rz_strbuf_appendf(buffer, "%d, r%d", number, rb)
	case .Register_Immediate:
		util.rz_strbuf_appendf(buffer, "r%d, %d", rb, number)
	case .Short_Immediate:
		util.rz_strbuf_appendf(buffer, "r%d, %d", ra, number)
	case .Base_Indexed:
		util.rz_strbuf_appendf(buffer, "r%d, r%d", base, rx)
	case .Base:
		util.rz_strbuf_appendf(buffer, "r%d, %d", base, number)
	case .Relative:
		util.rz_strbuf_appendf(buffer, "0x%04x", number)
	case .Special:
		if instruction.opcode == MILSTD1750_BEX {
			util.rz_strbuf_appendf(buffer, "%d", number & 0xf)
		} else {
			util.rz_strbuf_appendf(buffer, "0x%02x", number)
		}
	case .Io:
		util.rz_strbuf_appendf(buffer, "r%d, ", ra)
		if rx != 0 {
			util.rz_strbuf_appendf(buffer, "r%d, ", rx)
		}
		append_io_command(buffer, instruction.word)
	case .Memory:
		util.rz_strbuf_appendf(buffer, "r%d, 0x%04x", ra, word)
		if rx != 0 {
			util.rz_strbuf_appendf(buffer, ", r%d", rx)
		}
	case .Immediate:
		util.rz_strbuf_appendf(buffer, "r%d, 0x%04x", ra, word)
	case .Memory_Immediate, .Memory_Count:
		util.rz_strbuf_appendf(buffer, "%d, 0x%04x, r%d", number, word, rx)
	case .Address:
		util.rz_strbuf_appendf(buffer, "0x%04x, r%d", word, rx)
	case .Jump:
		util.rz_strbuf_appendf(buffer, "0x%x, 0x%04x, r%d", c.int(instruction.condition), word, rx)
	}
	util.rz_strbuf_append(buffer, ")")
}
