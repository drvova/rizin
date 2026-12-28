// SPDX-FileCopyrightText: 2019 v3l0c1r4pt0r <v3l0c1r4pt0r@gmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the OpenRISC 1000.
package rz_arch

import "core:c"
import "core:encoding/endian"
import types "rz:type/odin"
import util "rz:util/odin"

// The operands in the order of the text. D, A and B are registers.
@(private = "file")
Format :: enum u8 {
	None,
	// 26 bit offset to the instruction, in words
	N,
	// 16 bit immediate
	K,
	B,
	D,
	D_K,
	// 26 bit immediate, which is shifted
	D_N,
	A_I,
	A_B,
	D_A,
	D_A_I,
	// 6 bit immediate
	D_A_L,
	D_A_B,
	// 16 bit immediate, whose upper 5 bits are in the place of D
	A_B_Split,
}

@(private = "file")
Instruction :: struct {
	name:   cstring,
	format: Format,
	type:   u32,
}

// An instruction which is not known by the 6 bits of the opcode alone.
@(private = "file")
Extended :: struct {
	mask:              u32,
	value:             u32,
	using instruction: Instruction,
}

@(private = "file")
OPCODE_J :: 0x00
@(private = "file")
OPCODE_JAL :: 0x01
@(private = "file")
OPCODE_BNF :: 0x03
@(private = "file")
OPCODE_BF :: 0x04
@(private = "file")
OPCODE_MOVHI :: 0x06
@(private = "file")
OPCODE_JR :: 0x11
@(private = "file")
OPCODE_JALR :: 0x12
@(private = "file")
OPCODE_ADDI :: 0x27
@(private = "file")
OPCODE_ORI :: 0x2a

@(rodata, private = "file")
instructions := #partial [64]Instruction {
	0x00 = {name = "l.j", format = .N, type = OP_TYPE_JMP},
	0x01 = {name = "l.jal", format = .N, type = OP_TYPE_CALL},
	0x02 = {name = "l.adrp", format = .D_N},
	0x03 = {name = "l.bnf", format = .N, type = OP_TYPE_CJMP},
	0x04 = {name = "l.bf", format = .N, type = OP_TYPE_CJMP},
	0x09 = {name = "l.rfe", format = .None},
	0x0a = {name = "lv.ext0a", format = .None},
	0x11 = {name = "l.jr", format = .B, type = OP_TYPE_JMP},
	0x12 = {name = "l.jalr", format = .B, type = OP_TYPE_CALL},
	0x13 = {name = "l.maci", format = .A_I},
	0x1a = {name = "l.lf", format = .D_A_I},
	0x1b = {name = "l.lwa", format = .D_A_I},
	0x1c = {name = "l.cust1", format = .None},
	0x1d = {name = "l.cust2", format = .None},
	0x1e = {name = "l.cust3", format = .None},
	0x1f = {name = "l.cust4", format = .None},
	0x20 = {name = "l.ld", format = .D_A_I},
	0x21 = {name = "l.lwz", format = .D_A_I},
	0x22 = {name = "l.lws", format = .D_A_I},
	0x23 = {name = "l.lbz", format = .D_A_I},
	0x24 = {name = "l.lbs", format = .D_A_I},
	0x25 = {name = "l.lhz", format = .D_A_I},
	0x26 = {name = "l.lhs", format = .D_A_I},
	0x27 = {name = "l.addi", format = .D_A_I, type = OP_TYPE_LOAD},
	0x28 = {name = "l.addic", format = .D_A_I},
	0x29 = {name = "l.andi", format = .D_A_I},
	0x2a = {name = "l.ori", format = .D_A_I, type = OP_TYPE_LOAD},
	0x2b = {name = "l.xori", format = .D_A_I},
	0x2c = {name = "l.muli", format = .D_A_I},
	0x2d = {name = "l.mfspr", format = .D_A_I},
	0x30 = {name = "l.mtspr", format = .A_B_Split},
	0x33 = {name = "l.swa", format = .A_B_Split},
	0x34 = {name = "l.sd", format = .A_B_Split},
	0x35 = {name = "l.sw", format = .A_B_Split},
	0x36 = {name = "l.sb", format = .A_B_Split},
	0x37 = {name = "l.sh", format = .A_B_Split},
	0x3c = {name = "l.cust5", format = .None},
	0x3d = {name = "l.cust6", format = .None},
	0x3e = {name = "l.cust7", format = .None},
	0x3f = {name = "l.cust8", format = .None},
}

@(rodata, private = "file")
nop_instructions := [?]Extended {
	{mask = 0x3000000, value = 0x1000000, name = "l.nop", format = .K, type = OP_TYPE_NOP},
}

@(rodata, private = "file")
high_instructions := [?]Extended {
	{mask = 0x0010000, value = 0x0000000, name = "l.movhi", format = .D_K},
	{mask = 0x0010000, value = 0x0010000, name = "l.macrc", format = .D},
}

@(rodata, private = "file")
system_instructions := [?]Extended {
	{mask = 0x3ff0000, value = 0x0000000, name = "l.sys", format = .K},
	{mask = 0x3ff0000, value = 0x1000000, name = "l.trap", format = .K},
	{mask = 0x3ffffff, value = 0x2000000, name = "l.msync", format = .None},
	{mask = 0x3ffffff, value = 0x2800000, name = "l.psync", format = .None},
	{mask = 0x3ffffff, value = 0x3000000, name = "l.csync", format = .None},
}

@(rodata, private = "file")
shift_instructions := [?]Extended {
	{mask = 0x00000c0, value = 0x0000000, name = "l.slli", format = .D_A_L},
	{mask = 0x00000c0, value = 0x0000040, name = "l.srli", format = .D_A_L},
	{mask = 0x00000c0, value = 0x0000080, name = "l.srai", format = .D_A_L},
	{mask = 0x00000c0, value = 0x00000c0, name = "l.rori", format = .D_A_L},
}

@(rodata, private = "file")
compare_immediate_instructions := [?]Extended {
	{mask = 0x3e00000, value = 0x0000000, name = "l.sfeqi", format = .A_I},
	{mask = 0x3e00000, value = 0x0200000, name = "l.sfnei", format = .A_I},
	{mask = 0x3e00000, value = 0x0400000, name = "l.sfgtui", format = .A_I},
	{mask = 0x3e00000, value = 0x0600000, name = "l.sfgeui", format = .A_I},
	{mask = 0x3e00000, value = 0x0800000, name = "l.sfltui", format = .A_I},
	{mask = 0x3e00000, value = 0x0a00000, name = "l.sfleui", format = .A_I},
	{mask = 0x3e00000, value = 0x1400000, name = "l.sfgtsi", format = .A_I},
	{mask = 0x3e00000, value = 0x1600000, name = "l.sfgesi", format = .A_I},
	{mask = 0x3e00000, value = 0x1800000, name = "l.sfltsi", format = .A_I},
	{mask = 0x3e00000, value = 0x1a00000, name = "l.sflesi", format = .A_I},
}

@(rodata, private = "file")
multiply_instructions := [?]Extended {
	{mask = 0x000000f, value = 0x0000001, name = "l.mac", format = .A_B},
	{mask = 0x000000f, value = 0x0000003, name = "l.macu", format = .A_B},
	{mask = 0x000000f, value = 0x0000002, name = "l.msb", format = .A_B},
	{mask = 0x000000f, value = 0x0000004, name = "l.msbu", format = .A_B},
}

@(rodata, private = "file")
float_instructions := [?]Extended {
	{mask = 0x00000ff, value = 0x0000008, name = "lf.sfeq.s", format = .A_B},
	{mask = 0x00000ff, value = 0x0000009, name = "lf.sfne.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000000a, name = "lf.sfgt.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000000b, name = "lf.sfge.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000000c, name = "lf.sflt.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000000d, name = "lf.sfle.s", format = .A_B},
	{mask = 0x00000ff, value = 0x0000018, name = "lf.sfeq.d", format = .A_B},
	{mask = 0x00000ff, value = 0x0000019, name = "lf.sfne.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000001a, name = "lf.sfgt.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000001b, name = "lf.sfge.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000001c, name = "lf.sflt.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000001d, name = "lf.sfle.d", format = .A_B},
	{mask = 0x00000ff, value = 0x0000028, name = "lf.sfueq.s", format = .A_B},
	{mask = 0x00000ff, value = 0x0000029, name = "lf.sfune.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000002a, name = "lf.sfugt.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000002b, name = "lf.sfuge.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000002c, name = "lf.sfult.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000002d, name = "lf.sfule.s", format = .A_B},
	{mask = 0x00000ff, value = 0x000002e, name = "lf.sfun.s", format = .A_B},
	{mask = 0x00000ff, value = 0x0000034, name = "lf.stod.d", format = .A_B},
	{mask = 0x00000ff, value = 0x0000035, name = "lf.dtos.d", format = .A_B},
	{mask = 0x00000ff, value = 0x0000038, name = "lf.sfueq.d", format = .A_B},
	{mask = 0x00000ff, value = 0x0000039, name = "lf.sfune.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000003a, name = "lf.sfugt.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000003b, name = "lf.sfuge.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000003c, name = "lf.sfult.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000003d, name = "lf.sfule.d", format = .A_B},
	{mask = 0x00000ff, value = 0x000003e, name = "lf.sfun.d", format = .A_B},
	{mask = 0x00000f0, value = 0x00000d0, name = "lf.cust1.s", format = .A_B},
	{mask = 0x00000f0, value = 0x00000e0, name = "lf.cust1.d", format = .A_B},
	{mask = 0x00000ff, value = 0x0000004, name = "lf.itof.s", format = .D_A},
	{mask = 0x00000ff, value = 0x0000005, name = "lf.ftoi.s", format = .D_A},
	{mask = 0x00000ff, value = 0x0000014, name = "lf.itof.d", format = .D_A},
	{mask = 0x00000ff, value = 0x0000015, name = "lf.ftoi.d", format = .D_A},
	{mask = 0x00000ff, value = 0x0000000, name = "lf.add.s", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000001, name = "lf.sub.s", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000002, name = "lf.mul.s", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000003, name = "lf.div.s", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000007, name = "lf.madd.s", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000010, name = "lf.add.d", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000011, name = "lf.sub.d", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000012, name = "lf.mul.d", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000013, name = "lf.div.d", format = .D_A_B},
	{mask = 0x00000ff, value = 0x0000017, name = "lf.madd.d", format = .D_A_B},
}

@(rodata, private = "file")
arithmetic_instructions := [?]Extended {
	{mask = 0x00003cf, value = 0x000000c, name = "l.exths", format = .D_A},
	{mask = 0x00003cf, value = 0x000000d, name = "l.extws", format = .D_A},
	{mask = 0x00003cf, value = 0x000004c, name = "l.extbs", format = .D_A},
	{mask = 0x00003cf, value = 0x000004d, name = "l.extwz", format = .D_A},
	{mask = 0x00003cf, value = 0x000008c, name = "l.exthz", format = .D_A},
	{mask = 0x00003cf, value = 0x00000cc, name = "l.extbz", format = .D_A},
	{mask = 0x000030f, value = 0x0000000, name = "l.add", format = .D_A_B},
	{mask = 0x000030f, value = 0x0000001, name = "l.addc", format = .D_A_B},
	{mask = 0x000030f, value = 0x0000002, name = "l.sub", format = .D_A_B},
	{mask = 0x000030f, value = 0x0000003, name = "l.and", format = .D_A_B},
	{mask = 0x000030f, value = 0x0000004, name = "l.or", format = .D_A_B},
	{mask = 0x000030f, value = 0x0000005, name = "l.xor", format = .D_A_B},
	{mask = 0x000030f, value = 0x000000e, name = "l.cmov", format = .D_A_B},
	{mask = 0x000030f, value = 0x000000f, name = "l.ff1", format = .D_A},
	{mask = 0x00003cf, value = 0x0000008, name = "l.sll", format = .D_A_B},
	{mask = 0x00003cf, value = 0x0000048, name = "l.srl", format = .D_A_B},
	{mask = 0x00003cf, value = 0x0000088, name = "l.sra", format = .D_A_B},
	{mask = 0x00003cf, value = 0x00000c8, name = "l.ror", format = .D_A_B},
	{mask = 0x000030f, value = 0x000010f, name = "l.fl1", format = .D_A},
	{mask = 0x000030f, value = 0x0000306, name = "l.mul", format = .D_A_B},
	{mask = 0x000030f, value = 0x0000307, name = "l.muld", format = .A_B},
	{mask = 0x000030f, value = 0x0000309, name = "l.div", format = .D_A_B},
	{mask = 0x000030f, value = 0x000030a, name = "l.divu", format = .D_A_B},
	{mask = 0x000030f, value = 0x000030b, name = "l.mulu", format = .D_A_B},
	{mask = 0x000030f, value = 0x000030c, name = "l.muldu", format = .A_B},
}

@(rodata, private = "file")
compare_instructions := [?]Extended {
	{mask = 0x3e00000, value = 0x0000000, name = "l.sfeq", format = .A_B},
	{mask = 0x3e00000, value = 0x0200000, name = "l.sfne", format = .A_B},
	{mask = 0x3e00000, value = 0x0400000, name = "l.sfgtu", format = .A_B},
	{mask = 0x3e00000, value = 0x0600000, name = "l.sfgeu", format = .A_B},
	{mask = 0x3e00000, value = 0x0800000, name = "l.sfltu", format = .A_B},
	{mask = 0x3e00000, value = 0x0a00000, name = "l.sfleu", format = .A_B},
	{mask = 0x3e00000, value = 0x1400000, name = "l.sfgts", format = .A_B},
	{mask = 0x3e00000, value = 0x1600000, name = "l.sfges", format = .A_B},
	{mask = 0x3e00000, value = 0x1800000, name = "l.sflts", format = .A_B},
	{mask = 0x3e00000, value = 0x1a00000, name = "l.sfles", format = .A_B},
}

@(private = "file")
extended_instructions :: proc "contextless" (opcode: u32) -> []Extended {
	switch opcode {
	case 0x05:
		return nop_instructions[:]
	case 0x06:
		return high_instructions[:]
	case 0x08:
		return system_instructions[:]
	case 0x2e:
		return shift_instructions[:]
	case 0x2f:
		return compare_immediate_instructions[:]
	case 0x31:
		return multiply_instructions[:]
	case 0x32:
		return float_instructions[:]
	case 0x38:
		return arithmetic_instructions[:]
	case 0x39:
		return compare_instructions[:]
	}
	return nil
}

// Returns nil for an invalid instruction.
@(private = "file")
decode :: proc "contextless" (word: u32) -> ^Instruction {
	opcode := word >> 26
	if instructions[opcode].name != nil {
		return &instructions[opcode]
	}
	for &extended in extended_instructions(opcode) {
		if word & extended.mask == extended.value {
			return &extended.instruction
		}
	}
	return nil
}

@(private = "file")
register_d :: proc "contextless" (word: u32) -> u32 {
	return word >> 21 & 0x1f
}

@(private = "file")
register_a :: proc "contextless" (word: u32) -> u32 {
	return word >> 16 & 0x1f
}

@(private = "file")
register_b :: proc "contextless" (word: u32) -> u32 {
	return word >> 11 & 0x1f
}

// The distance to the target of a jump, in bytes.
@(private = "file")
jump_offset :: proc "contextless" (word: u32) -> i32 {
	return i32(word << 6) >> 4
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	text := &op.buf_asm
	if length < 4 {
		util.rz_strbuf_set(text, "invalid")
		op.size = -1
		return -1
	}
	op.size = 4
	word := endian.unchecked_get_u32be(data[:4])
	instruction := decode(word)
	if instruction == nil {
		util.rz_strbuf_set(text, "invalid")
		return 4
	}
	name := instruction.name
	rd, ra, rb := register_d(word), register_a(word), register_b(word)
	immediate := word & 0xffff
	switch instruction.format {
	case .None:
		util.rz_strbuf_set(text, name)
	case .N:
		util.rz_strbuf_setf(text, "%s 0x%x", name, u32(a.pc) + u32(jump_offset(word)))
	case .K:
		util.rz_strbuf_setf(text, "%s 0x%x", name, immediate)
	case .B:
		util.rz_strbuf_setf(text, "%s r%d", name, rb)
	case .D:
		util.rz_strbuf_setf(text, "%s r%d", name, rd)
	case .D_K:
		util.rz_strbuf_setf(text, "%s r%d, 0x%x", name, rd, immediate)
	case .D_N:
		util.rz_strbuf_setf(text, "%s r%d, 0x%x", name, rd, word & 0x3ffffff << 13)
	case .A_I:
		util.rz_strbuf_setf(text, "%s r%d, 0x%x", name, ra, immediate)
	case .A_B:
		util.rz_strbuf_setf(text, "%s r%d, r%d", name, ra, rb)
	case .D_A:
		util.rz_strbuf_setf(text, "%s r%d, r%d", name, rd, ra)
	case .D_A_I:
		util.rz_strbuf_setf(text, "%s r%d, r%d, 0x%x", name, rd, ra, immediate)
	case .D_A_L:
		util.rz_strbuf_setf(text, "%s r%d, r%d, 0x%x", name, rd, ra, word & 0x3f)
	case .D_A_B:
		util.rz_strbuf_setf(text, "%s r%d, r%d, r%d", name, rd, ra, rb)
	case .A_B_Split:
		util.rz_strbuf_setf(text, "%s r%d, r%d, 0x%x", name, ra, rb, rd << 11 | word & 0x7ff)
	}
	return 4
}

// The registers with a known value, to find the target of indirect jumps.
@(private = "file")
Registers :: struct {
	values:       [32]u32,
	known:        bit_set[0 ..< 32;u32],
	// Address of the instruction analysed before
	last_address: u64,
}

@(private = "file")
set_register :: proc "contextless" (registers: ^Registers, index, value: u32) {
	registers.values[index] = value
	registers.known += {int(index)}
}

// Marks the target of an addition or a disjunction as a reference.
@(private = "file")
set_reference :: proc "contextless" (op: ^Analysis_Op, value: u32) {
	// Reference to data
	REFERENCE :: 8
	op.ptr = i64(value)
	op.direction = REFERENCE
}

@(private = "file")
analyze_registers :: proc "contextless" (registers: ^Registers, op: ^Analysis_Op, address: u64, word: u32) {
	rd, ra, rb := register_d(word), register_a(word), register_b(word)
	immediate := word & 0xffff
	switch word >> 26 {
	case OPCODE_J, OPCODE_JAL, OPCODE_BNF, OPCODE_BF:
	case OPCODE_JR, OPCODE_JALR:
		if int(rb) in registers.known {
			op.jump = u64(registers.values[rb])
		}
	case OPCODE_MOVHI:
		// The other instruction with this opcode is l.macrc
		if word & (1 << 16) == 0 {
			set_register(registers, rd, immediate << 16)
		}
	case OPCODE_ADDI:
		if int(ra) not_in registers.known {
			registers.known -= {int(rd)}
			break
		}
		// The same instruction can be analysed several times in a row
		if rd != ra || address != registers.last_address {
			set_register(registers, rd, registers.values[ra] + u32(i32(i16(immediate))))
		}
		set_reference(op, registers.values[rd])
	case OPCODE_ORI:
		if int(ra) not_in registers.known {
			registers.known -= {int(rd)}
			break
		}
		set_register(registers, rd, registers.values[ra] | immediate)
		set_reference(op, registers.values[rd])
	case:
		registers.known = {}
	}
	// The delay slot after a branch is not handled
	switch op.type {
	case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_CALL:
		registers.known = {}
	}
	registers.last_address = address
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if length < 4 {
		return -1
	}
	op.size = 4
	word := endian.unchecked_get_u32be(data[:4])
	instruction := decode(word)
	if instruction == nil {
		return 4
	}
	op.type = instruction.type
	switch word >> 26 {
	case OPCODE_J, OPCODE_JAL:
		op.jump = address + u64(jump_offset(word))
		op.eob = true
		op.delay = 1
	case OPCODE_BNF, OPCODE_BF:
		op.cond = types.Condition.Ne if word >> 26 == OPCODE_BNF else types.Condition.Eq
		op.jump = address + u64(jump_offset(word))
		op.fail = address + 8
		op.delay = 1
	case OPCODE_JR, OPCODE_JALR:
		op.eob = true
		op.delay = 1
	}
	analyze_registers((^Registers)(analysis.plugin_data), op, address, word)
	return 4
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	registers := (^Registers)(util.calloc(1, size_of(Registers)))
	if registers == nil {
		return false
	}
	registers.last_address = max(u64)
	user^ = registers
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	util.free(user)
	return true
}

@(export)
rz_asm_plugin_or1k: Asm_Plugin = {
	name        = "or1k",
	desc        = "OpenRISC 1000 disassembler",
	arch        = "or1k",
	license     = "LGPL3",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_or1k: Analysis_Plugin = {
	name    = "or1k",
	desc    = "OpenRISC 1000",
	arch    = "or1k",
	license = "LGPL3",
	bits    = 32,
	init    = init,
	fini    = fini,
	op      = analyze,
}
