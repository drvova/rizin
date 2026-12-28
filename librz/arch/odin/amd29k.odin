// SPDX-FileCopyrightText: 2019 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the AMD 29000 and 29050.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Where an operand is in the instruction, whose bytes are numbered from 0, and
// what it is.
@(private = "file")
Operand :: enum u8 {
	None,
	Register_1,
	Register_2,
	Register_3,
	Immediate_1,
	// Byte 3, an immediate if the lowest bit of the opcode is set, otherwise a register
	Register_Or_Immediate_3,
	// Byte 1 and 3
	Immediate_16,
	// Byte 1 and 3 in words, an absolute address if the lowest bit of the
	// opcode is set, otherwise relative to the instruction
	Target,
	// Bit fields, named after the byte and the bits
	Bit_1_7,
	Bits_1_0_6,
	Bits_1_2_5,
	Bits_1_0_1,
	Bit_3_7,
	Bits_3_4_6,
	Bits_3_2_3,
	Bits_3_0_1,
}

@(private = "file")
Format :: enum u8 {
	None,
	Ra_Rb_Rci,
	Imm_Rb_Rci,
	Ra_Rb_Rc,
	Ra_Imm16,
	Ra_Target,
	Target,
	Load_Store,
	Ra_Rb_Low,
	Rc_Ra_Fs,
	Rc_Rbi,
	Convert,
	Rc_Ra,
	Accumulate,
	Rc_Rb,
	Rb,
	Rc_Fs_Acc,
	Ra_Fs_Acc,
}

@(private = "file")
MAX_OPERANDS :: 6

@(rodata, private = "file")
formats := [Format][MAX_OPERANDS]Operand {
	.None       = {},
	.Ra_Rb_Rci  = {0 = .Register_1, 1 = .Register_2, 2 = .Register_Or_Immediate_3},
	.Imm_Rb_Rci = {0 = .Immediate_1, 1 = .Register_2, 2 = .Register_Or_Immediate_3},
	.Ra_Rb_Rc   = {0 = .Register_1, 1 = .Register_2, 2 = .Register_3},
	.Ra_Imm16   = {0 = .Register_2, 1 = .Immediate_16},
	.Ra_Target  = {0 = .Register_2, 1 = .Target},
	.Target     = {0 = .Target},
	.Load_Store = {0 = .Bit_1_7, 1 = .Bits_1_0_6, 2 = .Register_2, 3 = .Register_Or_Immediate_3},
	.Ra_Rb_Low  = {0 = .Register_2, 1 = .Register_3},
	.Rc_Ra_Fs   = {0 = .Register_1, 1 = .Register_2, 2 = .Bits_3_0_1},
	.Rc_Rbi     = {0 = .Register_1, 1 = .Register_Or_Immediate_3},
	.Convert    = {.Register_1, .Register_2, .Bit_3_7, .Bits_3_4_6, .Bits_3_2_3, .Bits_3_0_1},
	.Rc_Ra      = {0 = .Register_1, 1 = .Register_2},
	.Accumulate = {0 = .Bits_1_2_5, 1 = .Bits_1_0_1, 2 = .Register_2, 3 = .Register_3},
	.Rc_Rb      = {0 = .Register_1, 1 = .Register_3},
	.Rb         = {0 = .Register_3},
	.Rc_Fs_Acc  = {0 = .Register_1, 1 = .Bits_3_2_3, 2 = .Bits_3_0_1},
	.Ra_Fs_Acc  = {0 = .Register_2, 1 = .Bits_3_2_3, 2 = .Bits_3_0_1},
}

@(private = "file")
Instruction :: struct {
	mnemonic: cstring,
	type:     u32,
	format:   Format,
}

// The first local register, which contains the return address.
@(private = "file")
REGISTER_LR0 :: 128

// The nop of the assembler, an aseq that is never true.
@(rodata, private = "file")
nop_bytes := [4]u8{0x70, 0x40, 0x01, 0x01}

@(rodata, private = "file")
nop := Instruction{"nop", OP_TYPE_NOP, .None}

@(rodata, private = "file")
instructions := #partial [256]Instruction {
	0x00 = {"illegal", OP_TYPE_NULL, .None},
	0x01 = {"constn", OP_TYPE_MOV, .Ra_Imm16},
	0x02 = {"consth", OP_TYPE_MOV, .Ra_Imm16},
	0x03 = {"const", OP_TYPE_MOV, .Ra_Imm16},
	0x04 = {"mtsrim", OP_TYPE_NULL, .Ra_Imm16},
	0x05 = {"consthz", OP_TYPE_MOV, .Ra_Imm16},
	0x06 ..= 0x07 = {"loadl", OP_TYPE_LOAD, .Load_Store},
	0x08 ..= 0x09 = {"clz", OP_TYPE_NULL, .Rc_Rbi},
	0x0a ..= 0x0b = {"exbyte", OP_TYPE_NULL, .Ra_Rb_Rci},
	0x0c ..= 0x0d = {"inbyte", OP_TYPE_NULL, .Ra_Rb_Rci},
	0x0e ..= 0x0f = {"storel", OP_TYPE_STORE, .Load_Store},
	0x10 ..= 0x11 = {"adds", OP_TYPE_ADD, .Ra_Rb_Rci},
	0x12 ..= 0x13 = {"addu", OP_TYPE_ADD, .Ra_Rb_Rci},
	0x14 ..= 0x15 = {"add", OP_TYPE_ADD, .Ra_Rb_Rci},
	0x16 ..= 0x17 = {"load", OP_TYPE_LOAD, .Load_Store},
	0x18 ..= 0x19 = {"addcs", OP_TYPE_ADD, .Ra_Rb_Rci},
	0x1a ..= 0x1b = {"addcu", OP_TYPE_ADD, .Ra_Rb_Rci},
	0x1c ..= 0x1d = {"addc", OP_TYPE_ADD, .Ra_Rb_Rci},
	0x1e ..= 0x1f = {"store", OP_TYPE_STORE, .Load_Store},
	0x20 ..= 0x21 = {"subs", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x22 ..= 0x23 = {"subu", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x24 ..= 0x25 = {"sub", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x26 ..= 0x27 = {"loadset", OP_TYPE_LOAD, .Load_Store},
	0x28 ..= 0x29 = {"subcs", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x2a ..= 0x2b = {"subcu", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x2c ..= 0x2d = {"subc", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x2e ..= 0x2f = {"cpbyte", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x30 ..= 0x31 = {"subrs", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x32 ..= 0x33 = {"subru", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x34 ..= 0x35 = {"subr", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x36 ..= 0x37 = {"loadm", OP_TYPE_LOAD, .Load_Store},
	0x38 ..= 0x39 = {"subrcs", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x3a ..= 0x3b = {"subrcu", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x3c ..= 0x3d = {"subrc", OP_TYPE_SUB, .Ra_Rb_Rci},
	0x3e ..= 0x3f = {"storem", OP_TYPE_STORE, .Load_Store},
	0x40 ..= 0x41 = {"cplt", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x42 ..= 0x43 = {"cpltu", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x44 ..= 0x45 = {"cple", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x46 ..= 0x47 = {"cpleu", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x48 ..= 0x49 = {"cpgt", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x4a ..= 0x4b = {"cpgtu", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x4c ..= 0x4d = {"cpge", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x4e ..= 0x4f = {"cpgeu", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x50 ..= 0x51 = {"aslt", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x52 ..= 0x53 = {"asltu", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x54 ..= 0x55 = {"asle", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x56 ..= 0x57 = {"asleu", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x58 ..= 0x59 = {"asgt", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x5a ..= 0x5b = {"asgtu", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x5c ..= 0x5d = {"asge", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x5e ..= 0x5f = {"asgeu", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x60 ..= 0x61 = {"cpeq", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x62 ..= 0x63 = {"cpneq", OP_TYPE_CMP, .Ra_Rb_Rci},
	0x64 ..= 0x65 = {"mul", OP_TYPE_MUL, .Ra_Rb_Rci},
	0x66 ..= 0x67 = {"mull", OP_TYPE_MUL, .Ra_Rb_Rci},
	0x68 ..= 0x69 = {"div0", OP_TYPE_DIV, .Ra_Rb_Rci},
	0x6a ..= 0x6b = {"div", OP_TYPE_DIV, .Ra_Rb_Rci},
	0x6c ..= 0x6d = {"divl", OP_TYPE_DIV, .Ra_Rb_Rci},
	0x6e ..= 0x6f = {"divrem", OP_TYPE_DIV, .Ra_Rb_Rci},
	0x70 ..= 0x71 = {"aseq", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x72 ..= 0x73 = {"asneq", OP_TYPE_CMP, .Imm_Rb_Rci},
	0x74 ..= 0x75 = {"mulu", OP_TYPE_MUL, .Ra_Rb_Rci},
	0x78 ..= 0x79 = {"inhw", OP_TYPE_NULL, .Ra_Rb_Rci},
	0x7a ..= 0x7b = {"extract", OP_TYPE_NULL, .Ra_Rb_Rci},
	0x7c ..= 0x7d = {"exhw", OP_TYPE_NULL, .Ra_Rb_Rci},
	0x7e = {"exhws", OP_TYPE_NULL, .Rc_Ra},
	0x80 ..= 0x81 = {"sll", OP_TYPE_SHL, .Ra_Rb_Rci},
	0x82 ..= 0x83 = {"srl", OP_TYPE_SHR, .Ra_Rb_Rci},
	0x86 ..= 0x87 = {"sra", OP_TYPE_SAR, .Ra_Rb_Rci},
	0x88 = {"iret", OP_TYPE_RET, .None},
	0x89 = {"halt", OP_TYPE_RET, .None},
	0x8c = {"iretinv", OP_TYPE_RET, .None},
	0x90 ..= 0x91 = {"and", OP_TYPE_AND, .Ra_Rb_Rci},
	0x92 ..= 0x93 = {"or", OP_TYPE_OR, .Ra_Rb_Rci},
	0x94 ..= 0x95 = {"xor", OP_TYPE_XOR, .Ra_Rb_Rci},
	0x96 ..= 0x97 = {"xnor", OP_TYPE_XOR, .Ra_Rb_Rci},
	0x98 ..= 0x99 = {"nor", OP_TYPE_NOR, .Ra_Rb_Rci},
	0x9a ..= 0x9b = {"nand", OP_TYPE_AND, .Ra_Rb_Rci},
	0x9c ..= 0x9d = {"andn", OP_TYPE_AND, .Ra_Rb_Rci},
	0x9e = {"setip", OP_TYPE_NULL, .Ra_Rb_Rc},
	0x9f = {"inv", OP_TYPE_NULL, .None},
	0xa0 ..= 0xa1 = {"jmp", OP_TYPE_JMP, .Target},
	0xa4 ..= 0xa5 = {"jmpf", OP_TYPE_CJMP, .Ra_Target},
	0xa8 ..= 0xa9 = {"call", OP_TYPE_CALL, .Ra_Target},
	0xac ..= 0xad = {"jmpt", OP_TYPE_CJMP, .Ra_Target},
	0xb4 ..= 0xb5 = {"jmpfdec", OP_TYPE_CJMP, .Ra_Target},
	0xb6 = {"mftlb", OP_TYPE_NULL, .Rc_Ra},
	0xbe = {"mttlb", OP_TYPE_NULL, .Rc_Rb},
	0xc0 = {"jmpi", OP_TYPE_RJMP, .Rb},
	0xc4 = {"jmpfi", OP_TYPE_RCJMP, .Rc_Rb},
	0xc6 = {"mfsr", OP_TYPE_NULL, .Rc_Ra},
	0xc8 = {"calli", OP_TYPE_ICALL, .Ra_Rb_Low},
	0xcc = {"jmpti", OP_TYPE_RCJMP, .Rc_Rb},
	0xce = {"mtsr", OP_TYPE_NULL, .Ra_Rb_Low},
	0xe0 = {"multiply", OP_TYPE_MUL, .Ra_Rb_Rc},
	0xe1 = {"divide", OP_TYPE_DIV, .Ra_Rb_Rc},
	0xe4 = {"cvintf", OP_TYPE_NULL, .Rc_Ra},
	0xe5 = {"cvintd", OP_TYPE_NULL, .Rc_Ra},
	0xe6 = {"cvfint", OP_TYPE_NULL, .Rc_Ra},
	0xe7 = {"cvdint", OP_TYPE_NULL, .Rc_Ra},
	0xe8 = {"cvfd", OP_TYPE_NULL, .Rc_Ra},
	0xe9 = {"cvdf", OP_TYPE_NULL, .Rc_Ra},
	0xea = {"feq", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xeb = {"deq", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xec = {"fgt", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xed = {"dgt", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xee = {"flt", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xef = {"dlt", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xf0 = {"fadd", OP_TYPE_ADD, .Ra_Rb_Rc},
	0xf1 = {"dadd", OP_TYPE_NULL, .Ra_Rb_Rc},
	0xf2 = {"fsub", OP_TYPE_SUB, .Ra_Rb_Rc},
	0xf3 = {"dsub", OP_TYPE_SUB, .Ra_Rb_Rc},
	0xf4 = {"fmul", OP_TYPE_MUL, .Ra_Rb_Rc},
	0xf5 = {"dmul", OP_TYPE_MUL, .Ra_Rb_Rc},
	0xf6 = {"fdiv", OP_TYPE_DIV, .Ra_Rb_Rc},
	0xf7 = {"ddiv", OP_TYPE_DIV, .Ra_Rb_Rc},
	0xf8 = {"emulate", OP_TYPE_NULL, .Ra_Rb_Rci},
}

// The instructions which only the 29050 has. They replace the ones of the 29000.
@(rodata, private = "file")
instructions_29050 := #partial [256]Instruction {
	0xaa ..= 0xab = {"orn", OP_TYPE_OR, .Ra_Rb_Rci},
	0xd8 = {"fmac", OP_TYPE_NULL, .Accumulate},
	0xd9 = {"dmac", OP_TYPE_NULL, .Accumulate},
	0xda = {"fmsm", OP_TYPE_NULL, .Ra_Rb_Rc},
	0xdb = {"dmsm", OP_TYPE_NULL, .Ra_Rb_Rc},
	0xde = {"multm", OP_TYPE_MUL, .Ra_Rb_Rc},
	0xdf = {"multmu", OP_TYPE_MUL, .Ra_Rb_Rc},
	0xe2 = {"multiplu", OP_TYPE_MUL, .Ra_Rb_Rc},
	0xe3 = {"dividu", OP_TYPE_DIV, .Ra_Rb_Rc},
	0xe4 = {"convert", OP_TYPE_NULL, .Convert},
	0xe5 = {"sqrt", OP_TYPE_NULL, .Rc_Ra_Fs},
	0xe6 = {"class", OP_TYPE_NULL, .Rc_Ra_Fs},
	0xe8 = {"mtacc", OP_TYPE_NULL, .Ra_Fs_Acc},
	0xe9 = {"mfacc", OP_TYPE_NULL, .Rc_Fs_Acc},
	0xee = {"fge", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xef = {"dge", OP_TYPE_CMP, .Ra_Rb_Rc},
	0xf9 = {"fdmul", OP_TYPE_MUL, .Ra_Rb_Rc},
}

@(rodata, private = "file")
register_names := [256]cstring {
	"gr0", "rsp", "gr2", "gr3", "gr4", "gr5", "gr6", "gr7",
	"gr8", "gr9", "gr10", "gr11", "gr12", "gr13", "gr14", "gr15",
	"gr16", "gr17", "gr18", "gr19", "gr20", "gr21", "gr22", "gr23",
	"gr24", "gr25", "gr26", "gr27", "gr28", "gr29", "gr30", "gr31",
	"gr32", "gr33", "gr34", "gr35", "gr36", "gr37", "gr38", "gr39",
	"gr40", "gr41", "gr42", "gr43", "gr44", "gr45", "gr46", "gr47",
	"gr48", "gr49", "gr50", "gr51", "gr52", "gr53", "gr54", "gr55",
	"gr56", "gr57", "gr58", "gr59", "gr60", "gr61", "gr62", "gr63",
	"it0", "it1", "it2", "it3", "kt0", "kt1", "kt2", "kt3",
	"kt4", "kt5", "kt6", "kt7", "kt8", "kt9", "kt10", "kt11",
	"ks0", "ks1", "ks2", "ks3", "ks4", "ks5", "ks6", "ks7",
	"ks8", "ks9", "ks10", "ks11", "ks12", "ks13", "ks14", "ks15",
	"v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
	"v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
	"r1", "r2", "r3", "r4", "x0", "x1", "x2", "x3",
	"x4", "tav", "tpc", "lrp", "slp", "msp", "rab", "rfb",
	"lr0", "lr1", "p0", "p1", "p2", "p3", "p4", "p5",
	"p6", "p7", "p8", "p9", "p10", "p11", "p12", "p13",
	"p14", "p15", "lr18", "lr19", "lr20", "lr21", "lr22", "lr23",
	"lr24", "lr25", "lr26", "lr27", "lr28", "lr29", "lr30", "lr31",
	"lr32", "lr33", "lr34", "lr35", "lr36", "lr37", "lr38", "lr39",
	"lr40", "lr41", "lr42", "lr43", "lr44", "lr45", "lr46", "lr47",
	"lr48", "lr49", "lr50", "lr51", "lr52", "lr53", "lr54", "lr55",
	"lr56", "lr57", "lr58", "lr59", "lr60", "lr61", "lr62", "lr63",
	"lr64", "lr65", "lr66", "lr67", "lr68", "lr69", "lr70", "lr71",
	"lr72", "lr73", "lr74", "lr75", "lr76", "lr77", "lr78", "lr79",
	"lr80", "lr81", "lr82", "lr83", "lr84", "lr85", "lr86", "lr87",
	"lr88", "lr89", "lr90", "lr91", "lr92", "lr93", "lr94", "lr95",
	"lr96", "lr97", "lr98", "lr99", "lr100", "lr101", "lr102", "lr103",
	"lr104", "lr105", "lr106", "lr107", "lr108", "lr109", "lr110", "lr111",
	"lr112", "lr113", "lr114", "lr115", "lr116", "lr117", "lr118", "lr119",
	"lr120", "lr121", "lr122", "lr123", "lr124", "lr125", "lr126", "lr127",
}

// Returns nil for an invalid instruction.
@(private = "file")
decode :: proc "contextless" (data: [^]u8, length: c.int, cpu: cstring) -> ^Instruction {
	if data == nil || length < 4 {
		return nil
	}
	if ([^][4]u8)(data)[0] == nop_bytes {
		return &nop
	}
	opcode := data[0]
	if instructions_29050[opcode].mnemonic != nil && cpu == "29050" {
		return &instructions_29050[opcode]
	}
	return &instructions[opcode] if instructions[opcode].mnemonic != nil else nil
}

@(private = "file")
Value_Kind :: enum {
	None,
	Register,
	Immediate,
	Address,
}

@(private = "file")
operand_value :: proc "contextless" (operand: Operand, data: [^]u8, address: u64) -> (kind: Value_Kind, value: u64) {
	low_bit := data[0] & 1 != 0
	switch operand {
	case .None:
		return .None, 0
	case .Register_1:
		return .Register, u64(data[1])
	case .Register_2:
		return .Register, u64(data[2])
	case .Register_3:
		return .Register, u64(data[3])
	case .Immediate_1:
		return .Immediate, u64(data[1])
	case .Register_Or_Immediate_3:
		return .Immediate if low_bit else .Register, u64(data[3])
	case .Immediate_16:
		return .Immediate, u64(data[1]) << 8 | u64(data[3])
	case .Target:
		target := u16(data[1]) << 8 | u16(data[3])
		return .Address, u64(target) << 2 if low_bit else address + u64(i16(target)) << 2
	case .Bit_1_7:
		value = u64(data[1] >> 7)
	case .Bits_1_0_6:
		value = u64(data[1] & 0x7f)
	case .Bits_1_2_5:
		value = u64(data[1] >> 2 & 0xf)
	case .Bits_1_0_1:
		value = u64(data[1] & 3)
	case .Bit_3_7:
		value = u64(data[3] >> 7)
	case .Bits_3_4_6:
		value = u64(data[3] >> 4 & 7)
	case .Bits_3_2_3:
		value = u64(data[3] >> 2 & 3)
	case .Bits_3_0_1:
		value = u64(data[3] & 3)
	}
	return .Immediate, value
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if a == nil || op == nil || data == nil || length < 4 {
		return -1
	}
	op.size = 4
	text := &op.buf_asm
	instruction := decode(data, length, a.cpu)
	if instruction == nil {
		util.rz_strbuf_set(text, "invalid")
		return -1
	}
	util.rz_strbuf_set(text, instruction.mnemonic)
	for operand in formats[instruction.format] {
		kind, value := operand_value(operand, data, a.pc)
		switch kind {
		case .None:
			return 4
		case .Register:
			util.rz_strbuf_append(text, " ")
			util.rz_strbuf_append(text, register_names[value])
		case .Immediate, .Address:
			util.rz_strbuf_appendf(text, " 0x%llx", value)
		}
	}
	return 4
}

// Returns {"opex": {"operands": [{"type": ..., "value": ...}]}}.
@(private = "file")
describe_operands :: proc "contextless" (instruction: ^Instruction, data: [^]u8, address: u64) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	if opex == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	if instruction == nil {
		return root
	}
	for operand in formats[instruction.format] {
		kind, value := operand_value(operand, data, address)
		if kind == .None {
			break
		}
		entry := util.rz_structured_data_array_add_map(operands)
		util.rz_structured_data_map_add_string(entry, "type", "reg" if kind == .Register else "imm")
		#partial switch kind {
		case .Register:
			util.rz_structured_data_map_add_string(entry, "value", register_names[value])
		case .Immediate:
			util.rz_structured_data_map_add_signed(entry, "value", i64(value))
		case .Address:
			util.rz_structured_data_map_add_unsigned(entry, "value", value, false)
		}
	}
	return root
}

@(private = "file")
jump_target :: proc "contextless" (instruction: ^Instruction, data: [^]u8, address: u64) -> u64 {
	for operand in formats[instruction.format] {
		if kind, value := operand_value(operand, data, address); kind == .Address {
			return value
		}
	}
	return max(u64)
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = 4
	op.eob = false
	instruction := decode(data, length, analysis.cpu)
	if instruction != nil {
		op.type = instruction.type
		op.delay = 0
		switch op.type {
		case OP_TYPE_JMP:
			op.jump = jump_target(instruction, data, address)
			op.delay = 1
		case OP_TYPE_CJMP:
			op.jump = jump_target(instruction, data, address)
			op.fail = address + 4
			op.delay = 1
		case OP_TYPE_CALL:
			// The return address is after the delay slot.
			op.jump = jump_target(instruction, data, address)
			op.fail = address + 8
			op.delay = 1
		case OP_TYPE_RJMP:
			if data[3] == REGISTER_LR0 {
				op.type = OP_TYPE_RET
				op.eob = true
				op.delay = 1
			}
		case OP_TYPE_ICALL:
			if data[2] == REGISTER_LR0 {
				op.type = OP_TYPE_RET
				op.eob = true
			}
			op.delay = 1
		case OP_TYPE_RET:
			op.eob = true
			op.delay = 1
		}
	}
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = util.rz_str_dup(instruction.mnemonic) if instruction != nil else nil
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = describe_operands(instruction, data, address)
	}
	return op.size
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	profile: util.String_Buffer
	util.rz_strbuf_init(&profile)
	util.rz_strbuf_set(
		&profile,
		"=PC\tpc\n" +
		"=SP\trsp\n" +
		"=BP\trab\n" +
		"=SR\tgr3\n" +
		"=SN\tgr4\n" +
		"=A0\tlr1\n" +
		"=A1\tp0\n" +
		"=A2\tp1\n" +
		"=A3\tp2\n" +
		"=A4\tp3\n" +
		"=A5\tp4\n" +
		"=A6\tp5\n",
	)
	for name, i in register_names {
		util.rz_strbuf_appendf(&profile, "gpr\t%-7s .32 %d 0\n", name, c.int(i) * 8)
	}
	util.rz_strbuf_append(&profile, "gpr\tpc      .32 2048 0\n")
	return cstring(util.rz_strbuf_drain_nofree(&profile))
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align, .Data_Align:
		return 4
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_amd29k: Asm_Plugin = {
	name        = "amd29k",
	desc        = "AMD 29k RISC disassembler",
	arch        = "amd29k",
	author      = "deroad",
	license     = "LGPL3",
	cpus        = "29000,29050",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_amd29k: Analysis_Plugin = {
	name            = "amd29k",
	desc            = "AMD 29k analysis",
	arch            = "amd29k",
	license         = "BSD",
	bits            = 32,
	op              = analyze,
	archinfo        = arch_info,
	get_reg_profile = reg_profile,
}
