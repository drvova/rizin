// SPDX-FileCopyrightText: 2012-2013 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Parallax Propeller.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
INSTRUCTION_SIZE :: 4

@(private = "file")
Bits :: bit_field u32 {
	source:      u32  | 9,
	destination: u32  | 9,
	condition:   u8   | 4,
	immediate:   bool | 1,
	// Whether the instruction writes its result
	result:      bool | 1,
	carry:       bool | 1,
	zero:        bool | 1,
	opcode:      u8   | 6,
}

// These opcodes have a text or an analysis which differs from the others.
@(private = "file")
OPCODE_HUB_OPERATION :: 0x03
@(private = "file")
OPCODE_JUMP :: 0x17
@(private = "file")
OPCODE_MOVE :: 0x28
@(private = "file")
OPCODE_DECREMENT_JUMP :: 0x39

// An instruction with this condition is never executed.
@(private = "file")
CONDITION_NEVER :: 0

@(private = "file")
Instruction :: struct {
	// nil if the opcode is unknown
	name:           cstring,
	type:           u32,
	// The name if the result is not written, nil if it is the same
	without_result: cstring,
}

@(rodata, private = "file")
INSTRUCTIONS := [64]Instruction {
	0x00 = {"rdbyte", OP_TYPE_MOV, "wrbyte"},
	0x01 = {"rdword", OP_TYPE_MOV, "wrword"},
	0x02 = {"rdlong", OP_TYPE_MOV, "wrlong"},
	0x03 = {"hubop", OP_TYPE_UNK, nil},
	0x08 = {"ror", OP_TYPE_ROR, nil},
	0x09 = {"rol", OP_TYPE_ROL, nil},
	0x0a = {"shr", OP_TYPE_ROR, nil},
	0x0b = {"shl", OP_TYPE_ROL, nil},
	0x0c = {"rcr", OP_TYPE_ROR, nil},
	0x0d = {"rcl", OP_TYPE_ROL, nil},
	0x0e = {"sar", OP_TYPE_UNK, nil},
	0x0f = {"rev", OP_TYPE_UNK, nil},
	0x10 = {"mins", OP_TYPE_MOV, nil},
	0x11 = {"maxs", OP_TYPE_MOV, nil},
	0x12 = {"min", OP_TYPE_MOV, nil},
	0x13 = {"max", OP_TYPE_MOV, nil},
	0x14 = {"movs", OP_TYPE_MOV, nil},
	0x15 = {"movd", OP_TYPE_MOV, nil},
	0x16 = {"movi", OP_TYPE_MOV, nil},
	0x17 = {"jmpret", OP_TYPE_CJMP, "jmp"},
	0x18 = {"and", OP_TYPE_CMP, nil},
	0x19 = {"andn", OP_TYPE_CMP, nil},
	0x1a = {"or", OP_TYPE_OR, nil},
	0x1b = {"xor", OP_TYPE_XOR, nil},
	0x1c = {"muxc", OP_TYPE_MOV, nil},
	0x1d = {"muxnc", OP_TYPE_UNK, nil},
	0x1e = {"muxz", OP_TYPE_UNK, nil},
	0x1f = {"muxnz", OP_TYPE_UNK, nil},
	0x20 = {"add", OP_TYPE_ADD, nil},
	0x21 = {"sub", OP_TYPE_SUB, "cmp"},
	0x22 = {"addabs", OP_TYPE_ADD, nil},
	0x23 = {"subabs", OP_TYPE_UNK, nil},
	0x24 = {"sumc", OP_TYPE_UNK, nil},
	0x25 = {"sumnc", OP_TYPE_UNK, nil},
	0x26 = {"sumz", OP_TYPE_UNK, nil},
	0x27 = {"sumnz", OP_TYPE_UNK, nil},
	0x28 = {"mov", OP_TYPE_MOV, nil},
	0x29 = {"neg", OP_TYPE_AND, nil},
	0x2a = {"abs", OP_TYPE_MOV, nil},
	0x2b = {"absneg", OP_TYPE_UNK, nil},
	0x2c = {"negc", OP_TYPE_UNK, nil},
	0x2d = {"negnc", OP_TYPE_UNK, nil},
	0x2e = {"negz", OP_TYPE_UNK, nil},
	0x2f = {"negnz", OP_TYPE_UNK, nil},
	0x30 = {"cmps", OP_TYPE_CMP, nil},
	0x31 = {"cmpsx", OP_TYPE_UNK, nil},
	0x32 = {"addx", OP_TYPE_ADD, nil},
	0x33 = {"subx", OP_TYPE_UNK, "cmpx"},
	0x34 = {"adds", OP_TYPE_UNK, nil},
	0x35 = {"subs", OP_TYPE_UNK, nil},
	0x36 = {"addsx", OP_TYPE_UNK, nil},
	0x37 = {"subsx", OP_TYPE_UNK, nil},
	0x38 = {"cmpsub", OP_TYPE_CMP, nil},
	0x39 = {"djnz", OP_TYPE_CJMP, nil},
	0x3a = {"tjnz", OP_TYPE_CMP, nil},
	0x3b = {"tjz", OP_TYPE_CMP, nil},
	0x3c = {"waitpeq", OP_TYPE_UNK, nil},
	0x3d = {"waitpne", OP_TYPE_UNK, nil},
	0x3e = {"waitcnt", OP_TYPE_UNK, nil},
	0x3f = {"waitvid", OP_TYPE_MOV, nil},
}

// Selected by the low three bits of the source
@(rodata, private = "file")
HUB_OPERATIONS := [8]cstring{"clkset", "cogid", "coginit", "cogstop", "locknew", "lockret", "lockset", "lockclr"}

// With the space in front of the instruction
@(rodata, private = "file")
CONDITIONS := [16]cstring {
	"", "if_a ", "if_nc_and_z ", "if_ae ", "if_c_and_nz ", "if_ne ", "if_c_ne_z ", "if_nc_or_nz ",
	"if_c_and_z ", "if_c_eq_z ", "if_e ", "if_z_or_nc ", "if_b ", "if_nz_or_c ", "if_be ", "",
}

@(private = "file")
read_bits :: proc "contextless" (data: [^]u8) -> Bits {
	return Bits(u32(data[0]) << 24 | u32(data[1]) << 16 | u32(data[2]) << 8 | u32(data[3]))
}

// The text has the addresses of bytes, but the registers have four of them. An
// immediate is not scaled, except for the target of a jump.
@(private = "file")
source_operand :: proc "contextless" (bits: Bits) -> u32 {
	is_scaled := !bits.immediate || bits.opcode == OPCODE_JUMP
	return bits.source << 2 if is_scaled else bits.source
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if !util.precondition(a != nil && op != nil && data != nil) {
		return -1
	}
	op.size = INSTRUCTION_SIZE
	if length < INSTRUCTION_SIZE {
		rz_asm_op_set_asm(op, "invalid")
		return -1
	}
	bits := read_bits(data)
	if bits.condition == CONDITION_NEVER {
		rz_asm_op_set_asm(op, "nop")
		return op.size
	}
	instruction := &INSTRUCTIONS[bits.opcode]
	if instruction.name == nil {
		rz_asm_op_set_asm(op, "invalid")
		return -1
	}
	name := instruction.name
	if !bits.result && instruction.without_result != nil {
		name = instruction.without_result
	}
	condition := CONDITIONS[bits.condition]
	source := source_operand(bits)
	destination := bits.destination << 2
	switch bits.opcode {
	case OPCODE_HUB_OPERATION:
		if bits.immediate {
			rz_asm_op_setf_asm(op, "%s%s %u", condition, HUB_OPERATIONS[bits.source & 7], destination)
		} else {
			// The operation is in a register.
			rz_asm_op_setf_asm(op, "%s%s 0x%x, 0x%x", condition, name, destination, bits.source)
		}
	case OPCODE_JUMP:
		prefix: cstring = "#" if bits.immediate else ""
		if bits.result {
			rz_asm_op_setf_asm(op, "%s%s 0x%x, %s0x%x", condition, name, destination, prefix, source)
		} else {
			rz_asm_op_setf_asm(op, "%s%s %s0x%x", condition, name, prefix, source)
		}
	case:
		format: cstring = "%s%s 0x%x, #%u" if bits.immediate else "%s%s 0x%x, 0x%x"
		rz_asm_op_setf_asm(op, format, condition, name, destination, source)
	}
	return op.size
}

// The return from a subroutine of the Spin compiler is a move with these operands.
@(private = "file")
RETURN_DESTINATION :: 0x44
@(private = "file")
RETURN_SOURCE :: 0x3c

// The address of the code in the memory of a processor
@(private = "file")
CODE_ADDRESS :: 0x20

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if !util.precondition(analysis != nil && op != nil && data != nil) {
		return -1
	}
	if length < INSTRUCTION_SIZE {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Couldn't disassemble instruction at 0x%x. Less than 4 bytes were provided.\n",
			c.uint(address),
		)
		return -1
	}
	bits := read_bits(data)
	instruction := &INSTRUCTIONS[bits.opcode]
	is_never_executed := bits.condition == CONDITION_NEVER
	if instruction.name == nil && !is_never_executed {
		op.size = -1
		return -1
	}
	op.size = INSTRUCTION_SIZE
	op.addr = address
	if is_never_executed {
		op.type = OP_TYPE_NOP
		return op.size
	}
	op.type = instruction.type
	source := source_operand(bits)
	switch bits.opcode {
	case OPCODE_MOVE:
		if bits.destination << 2 == RETURN_DESTINATION && source == RETURN_SOURCE {
			op.type = OP_TYPE_RET
		}
	case OPCODE_JUMP, OPCODE_DECREMENT_JUMP:
		op.fail = address + INSTRUCTION_SIZE
		if bits.opcode == OPCODE_JUMP && bits.immediate && !bits.result {
			op.type = OP_TYPE_UJMP
		} else {
			op.jump = CODE_ADDRESS + u64(source)
		}
	}
	return op.size
}

@(export)
rz_asm_plugin_propeller: Asm_Plugin = {
	name        = "propeller",
	license     = "LGPL3",
	desc        = "Parallax Propeller disassembler",
	arch        = "propeller",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_propeller: Analysis_Plugin = {
	name    = "propeller",
	desc    = "Parallax propeller code analysis plugin",
	license = "LGPL3",
	arch    = "propeller",
	bits    = 32,
	op      = analyze,
}
