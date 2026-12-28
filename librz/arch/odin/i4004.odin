// SPDX-FileCopyrightText: 2014-2020 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 eagleoflqj <liumeo@pku.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Intel 4004.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Operands :: enum u8 {
	None,
	// The low four bits
	Low,
	// The low four bits without the lowest one, which is a part of the opcode
	Pair,
	// Both nibbles before the second byte
	Low_Byte,
	Pair_Byte,
	// The 12 bits after the high nibble
	Address,
}

@(private = "file")
Instruction :: struct {
	// Text of the instruction, which formats the operands
	format:   cstring,
	operands: Operands,
	// OP_TYPE_NULL if the analysis has none
	type:     u32,
}

@(rodata, private = "file")
MEMORY_INSTRUCTIONS := [16]cstring {
	"wrm", "wmp", "wrr", "wpm", "wr0", "wr1", "wr2", "wr3",
	"sbm", "rdm", "rdr", "adm", "rd0", "rd1", "rd2", "rd3",
}

@(rodata, private = "file")
ACCUMULATOR_INSTRUCTIONS := [16]Instruction {
	{"clb", .None, OP_TYPE_NULL},
	{"clc", .None, OP_TYPE_NULL},
	{"iac", .None, OP_TYPE_NULL},
	{"cmc", .None, OP_TYPE_NULL},
	{"cma", .None, OP_TYPE_NULL},
	{"ral", .None, OP_TYPE_SHL},
	{"rar", .None, OP_TYPE_SHR},
	{"tcc", .None, OP_TYPE_NULL},
	{"dac", .None, OP_TYPE_SUB},
	{"tcs", .None, OP_TYPE_NULL},
	{"stc", .None, OP_TYPE_NULL},
	{"daa", .None, OP_TYPE_NULL},
	{"kbp", .None, OP_TYPE_NULL},
	{"dcl", .None, OP_TYPE_NULL},
	{"invalid", .None, OP_TYPE_ILL},
	{"invalid", .None, OP_TYPE_ILL},
}

@(private = "file")
decode :: proc "contextless" (byte: u8) -> Instruction {
	low := byte & 0xf
	is_odd := byte & 1 != 0
	switch byte >> 4 {
	case 0x0:
		return low == 0 ? {"nop", .None, OP_TYPE_NOP} : {"invalid", .None, OP_TYPE_ILL}
	case 0x1:
		return {"jcn %d 0x%02x", .Low_Byte, OP_TYPE_CJMP}
	case 0x2:
		return is_odd ? {"src r%d", .Pair, OP_TYPE_NULL} : {"fim r%d, 0x%02x", .Pair_Byte, OP_TYPE_MOV}
	case 0x3:
		return is_odd ? {"jin r%d", .Pair, OP_TYPE_RJMP} : {"fin r%d", .Pair, OP_TYPE_MOV}
	case 0x4:
		return {"jun 0x%03x", .Address, OP_TYPE_JMP}
	case 0x5:
		return {"jms 0x%03x", .Address, OP_TYPE_CALL}
	case 0x6:
		return {"inc r%d", .Low, OP_TYPE_ADD}
	case 0x7:
		return {"isz r%d, 0x%02x", .Low_Byte, OP_TYPE_CJMP}
	case 0x8:
		return {"add r%d", .Low, OP_TYPE_ADD}
	case 0x9:
		return {"sub r%d", .Low, OP_TYPE_SUB}
	case 0xa:
		return {"ld r%d", .Low, OP_TYPE_MOV}
	case 0xb:
		return {"xch r%d", .Low, OP_TYPE_XCHG}
	case 0xc:
		return {"bbl %d", .Low, OP_TYPE_RET}
	case 0xd:
		return {"ldm %d", .Low, OP_TYPE_LOAD}
	case 0xe:
		return {MEMORY_INSTRUCTIONS[low], .None, OP_TYPE_NULL}
	}
	return ACCUMULATOR_INSTRUCTIONS[low]
}

@(private = "file")
instruction_size :: proc "contextless" (instruction: Instruction) -> c.int {
	switch instruction.operands {
	case .Low_Byte, .Pair_Byte, .Address:
		return 2
	case .None, .Low, .Pair:
	}
	return 1
}

@(private = "file")
address_operand :: proc "contextless" (data: [^]u8) -> u16 {
	return u16(data[0] & 0xf) << 8 | u16(data[1])
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	instruction := decode(data[0])
	size := instruction_size(instruction)
	if size > length {
		return 0
	}
	low, pair := c.int(data[0] & 0xf), c.int(data[0] & 0xe)
	switch instruction.operands {
	case .None:
		rz_asm_op_set_asm(op, instruction.format)
	case .Low:
		rz_asm_op_setf_asm(op, instruction.format, low)
	case .Pair:
		rz_asm_op_setf_asm(op, instruction.format, pair)
	case .Low_Byte:
		rz_asm_op_setf_asm(op, instruction.format, low, c.int(data[1]))
	case .Pair_Byte:
		rz_asm_op_setf_asm(op, instruction.format, pair, c.int(data[1]))
	case .Address:
		rz_asm_op_setf_asm(op, instruction.format, c.int(address_operand(data)))
	}
	op.size = size
	return size
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	instruction := decode(data[0])
	size := instruction_size(instruction)
	if size > length {
		return 0
	}
	if instruction.type != OP_TYPE_NULL {
		op.type = instruction.type
	}
	next := address + u64(size)
	// jcn and isz have the lowest 8 bits of their target. The others are the ones of the
	// next instruction, so a jump at the end of a page goes to the next page.
	page := next & ~u64(0xff)
	switch data[0] >> 4 {
	case 0x1:
		op.jump = page + u64(data[1])
		op.fail = next
	case 0x2:
		if instruction.operands == .Pair_Byte {
			op.val = u64(data[1])
		}
	case 0x4:
		op.jump = u64(address_operand(data))
	case 0x5:
		op.jump = u64(address_operand(data))
		op.fail = next
	case 0x7:
		// It jumps unless the incremented register is zero.
		op.jump = page + u64(data[1])
		op.fail = next
	}
	op.size = size
	return size
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	PC\n" +
		"=A0	r0\n" +
		"=A1	r1\n" +
		"=A2	r2\n" +
		"=A3	r3\n" +
		"=R0	r0\n" +
		"gpr	r0	.4	0	0\n" +
		"gpr	r1	.4	1	0\n" +
		"gpr	r2	.4	2	0\n" +
		"gpr	r3	.4	3	0\n" +
		"gpr	r4	.4	4	0\n" +
		"gpr	r5	.4	5	0\n" +
		"gpr	r6	.4	6	0\n" +
		"gpr	r7	.4	7	0\n" +
		"gpr	r8	.4	8	0\n" +
		"gpr	r9	.4	9	0\n" +
		"gpr	r10	.4	10	0\n" +
		"gpr	r11	.4	11	0\n" +
		"gpr	r12	.4	12	0\n" +
		"gpr	r13	.4	13	0\n" +
		"gpr	r14	.4	14	0\n" +
		"gpr	r15	.4	15	0\n" +
		"gpr	PC	.64	32	0\n" +
		// The stack
		"gpr	PC1	.64	40	0\n" +
		"gpr	PC2	.64	48	0\n" +
		"gpr	PC3	.64	56	0\n",
	)
}

@(export)
rz_asm_plugin_i4004: Asm_Plugin = {
	name        = "i4004",
	desc        = "Intel 4004 disassembler",
	arch        = "i4004",
	license     = "LGPL3",
	bits        = 4,
	endian      = SYSTEM_ENDIAN_NONE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_i4004: Analysis_Plugin = {
	name            = "i4004",
	desc            = "i4004 code analysis plugin",
	license         = "LGPL3",
	arch            = "i4004",
	bits            = 8,
	op              = analyze,
	get_reg_profile = reg_profile,
}
