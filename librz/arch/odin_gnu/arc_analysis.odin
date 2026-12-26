// SPDX-FileCopyrightText: 2012-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis plugin for the ARC: ARCompact with 16 bits, ARCtangent-A4 with 32.
package rz_arch_gnu

import "core:c"
import "core:encoding/endian"
import arch "rz:arch/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC\tpcl\n" +
	"=SP\tsp\n" +
	"=LR\tblink\n" +
	"=A0\tr0\n" +
	"=A1\tr1\n" +
	"=A2\tr2\n" +
	"=A3\tr3\n" +
	"gpr\tr0\t.32\t0\t0\n" +
	"gpr\tr1\t.32\t4\t0\n" +
	"gpr\tr2\t.32\t8\t0\n" +
	"gpr\tr3\t.32\t12\t0\n" +
	"gpr\tr4\t.32\t16\t0\n" +
	"gpr\tr5\t.32\t20\t0\n" +
	"gpr\tr6\t.32\t24\t0\n" +
	"gpr\tr7\t.32\t28\t0\n" +
	"gpr\tr8\t.32\t32\t0\n" +
	"gpr\tr9\t.32\t36\t0\n" +
	"gpr\tr10\t.32\t40\t0\n" +
	"gpr\tr11\t.32\t44\t0\n" +
	"gpr\tr12\t.32\t48\t0\n" +
	"gpr\tr13\t.32\t52\t0\n" +
	"gpr\tr14\t.32\t56\t0\n" +
	"gpr\tr15\t.32\t60\t0\n" +
	"gpr\tr16\t.32\t64\t0\n" +
	"gpr\tr17\t.32\t68\t0\n" +
	"gpr\tr18\t.32\t72\t0\n" +
	"gpr\tr19\t.32\t76\t0\n" +
	"gpr\tr20\t.32\t80\t0\n" +
	"gpr\tr21\t.32\t84\t0\n" +
	"gpr\tr22\t.32\t88\t0\n" +
	"gpr\tr23\t.32\t92\t0\n" +
	"gpr\tr24\t.32\t96\t0\n" +
	"gpr\tr25\t.32\t100\t0\n" +
	"gpr\tgp\t.32\t104\t0\n" +
	"gpr\tfp\t.32\t108\t0\n" +
	"gpr\tsp\t.32\t112\t0\n" +
	"gpr\tilink1\t.32\t116\t0\n" +
	"gpr\tilink2\t.32\t120\t0\n" +
	"gpr\tblink\t.32\t124\t0\n" +
	"gpr\tlp_count\t.32\t128\t0\n" +
	"gpr\tpcl\t.32\t132\t0\n"

@(private = "file")
REGISTER_ILINK1 :: 29
@(private = "file")
REGISTER_BLINK :: 31
@(private = "file")
REGISTER_PCL :: 63

@(private = "file")
UNKNOWN_CONDITION :: types.Condition(0xffffffff)

// The conditions 5, 6 and 15 are the carry flag, and positive but not zero.
@(private = "file", rodata)
conditions := [16]types.Condition {
	.Al, .Eq, .Ne, .Pl, .Mi, UNKNOWN_CONDITION, UNKNOWN_CONDITION, .Vs,
	.Vc, .Gt, .Ge, .Lt, .Le, .Hi, .Ls, UNKNOWN_CONDITION,
}

// The minor opcodes of the major opcode 4. Those of moves, jumps, loops and
// loads have more details.
@(private = "file", rodata)
base_types := [0x40]u32 {
	0x00 ..= 0x01 = arch.OP_TYPE_ADD,
	0x02 ..= 0x03 = arch.OP_TYPE_SUB,
	0x04 = arch.OP_TYPE_AND,
	0x05 = arch.OP_TYPE_OR,
	0x06 = arch.OP_TYPE_AND,
	0x07 = arch.OP_TYPE_XOR,
	0x08 ..= 0x09 = arch.OP_TYPE_CMOV,
	0x0a = arch.OP_TYPE_MOV,
	0x0b ..= 0x0d = arch.OP_TYPE_CMP,
	0x0e = arch.OP_TYPE_SUB,
	0x0f = arch.OP_TYPE_OR,
	0x10 = arch.OP_TYPE_AND,
	0x11 = arch.OP_TYPE_CMP,
	0x12 = arch.OP_TYPE_XOR,
	0x13 = arch.OP_TYPE_AND,
	0x14 ..= 0x16 = arch.OP_TYPE_ADD,
	0x17 ..= 0x19 = arch.OP_TYPE_SUB,
	0x1a ..= 0x1d = arch.OP_TYPE_MUL,
	0x1e ..= 0x28 = arch.OP_TYPE_ILL,
	0x29 = arch.OP_TYPE_MOV,
	0x2a ..= 0x2b = arch.OP_TYPE_IO,
	0x2c ..= 0x2f = arch.OP_TYPE_ILL,
	0x30 ..= 0x37 = arch.OP_TYPE_LOAD,
	0x38 ..= 0x3f = arch.OP_TYPE_ILL,
}

// The instructions with one source, and the minor opcode 0x2f.
@(private = "file", rodata)
single_types := [0x0d]u32 {
	0x00 = arch.OP_TYPE_SAL,
	0x01 = arch.OP_TYPE_SAR,
	0x02 = arch.OP_TYPE_SHR,
	0x03 ..= 0x04 = arch.OP_TYPE_ROR,
	0x05 ..= 0x08 = arch.OP_TYPE_MOV,
	0x09 = arch.OP_TYPE_ABS,
	0x0a = arch.OP_TYPE_NOT,
	0x0b = arch.OP_TYPE_ROL,
	0x0c = arch.OP_TYPE_XCHG,
}

// The instructions without operands: unused, sleep, swi, sync, rtie and brk.
@(private = "file", rodata)
special_types := [6]u32 {
	arch.OP_TYPE_ILL, arch.OP_TYPE_NULL, arch.OP_TYPE_SWI, arch.OP_TYPE_NULL, arch.OP_TYPE_RET, arch.OP_TYPE_TRAP,
}

// The minor opcodes of the major opcode 0x0f, except 0.
@(private = "file", rodata)
general_types := [0x20]u32 {
	0x00 ..= 0x01 = arch.OP_TYPE_ILL,
	0x02 = arch.OP_TYPE_SUB,
	0x03 = arch.OP_TYPE_ILL,
	0x04 = arch.OP_TYPE_AND,
	0x05 = arch.OP_TYPE_OR,
	0x06 = arch.OP_TYPE_AND,
	0x07 = arch.OP_TYPE_XOR,
	0x08 ..= 0x0a = arch.OP_TYPE_ILL,
	0x0b = arch.OP_TYPE_AND,
	0x0c = arch.OP_TYPE_MUL,
	0x0d ..= 0x10 = arch.OP_TYPE_CPL,
	0x11 = arch.OP_TYPE_ABS,
	0x12 = arch.OP_TYPE_NOT,
	0x13 = arch.OP_TYPE_CPL,
	0x14 ..= 0x16 = arch.OP_TYPE_ADD,
	0x17 = arch.OP_TYPE_ILL,
	0x18 = arch.OP_TYPE_SAL,
	0x19 = arch.OP_TYPE_SHR,
	0x1a = arch.OP_TYPE_SAR,
	0x1b = arch.OP_TYPE_SAL,
	0x1c = arch.OP_TYPE_SAR,
	0x1d = arch.OP_TYPE_SHR,
	0x1e ..= 0x1f = arch.OP_TYPE_TRAP,
}

@(private = "file", rodata)
indexed_types := [4]u32{arch.OP_TYPE_LOAD, arch.OP_TYPE_LOAD, arch.OP_TYPE_LOAD, arch.OP_TYPE_ADD}

@(private = "file", rodata)
immediate_3_types := [4]u32{arch.OP_TYPE_ADD, arch.OP_TYPE_SUB, arch.OP_TYPE_SHL, arch.OP_TYPE_SHR}

@(private = "file", rodata)
high_register_types := [4]u32{arch.OP_TYPE_ADD, arch.OP_TYPE_MOV, arch.OP_TYPE_CMP, arch.OP_TYPE_MOV}

@(private = "file", rodata)
immediate_5_types := [8]u32 {
	arch.OP_TYPE_SAL, arch.OP_TYPE_SHR, arch.OP_TYPE_SAR, arch.OP_TYPE_SUB,
	arch.OP_TYPE_OR, arch.OP_TYPE_AND, arch.OP_TYPE_AND, arch.OP_TYPE_AND,
}

@(private = "file", rodata)
stack_types := [5]u32 {
	arch.OP_TYPE_LOAD, arch.OP_TYPE_LOAD, arch.OP_TYPE_STORE, arch.OP_TYPE_STORE, arch.OP_TYPE_ADD,
}

// The sizes of loads and stores in bytes, 0 is invalid.
@(private = "file", rodata)
data_sizes := [4]c.int{4, 1, 2, 0}

@(private = "file")
Instruction :: struct {
	word:    u32,
	long:    u32, // the long immediate
	address: u64,
}

@(private = "file")
sign_extend :: proc "contextless" (value: u32, bits: uint) -> u64 {
	return u64(i64(i32(arc_sign_extend(value, bits))))
}

@(private = "file")
field_b :: proc "contextless" (word: u32) -> u32 {
	return word >> 24 & 7 | word >> 9 & 0x38
}

@(private = "file")
field_c :: proc "contextless" (word: u32) -> u32 {
	return word >> 6 & 0x3f
}

@(private = "file")
signed_12 :: proc "contextless" (word: u32) -> u32 {
	return word & 0x3f << 6 | field_c(word)
}

@(private = "file")
condition_of :: proc "contextless" (word: u32) -> types.Condition {
	number := word & 0x1f
	return conditions[number] if number < len(conditions) else UNKNOWN_CONDITION
}

@(private = "file")
set_jump :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction, target: u64) {
	op.jump = target
	op.fail = instruction.address + u64(op.size)
}

// The offset is relative to the address as a multiple of 4.
@(private = "file")
set_branch :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction, offset: u64) {
	set_jump(op, instruction, instruction.address &~ 3 + offset)
}

@(private = "file")
set_data_size :: proc "contextless" (op: ^arch.Analysis_Op, size: u32) {
	op.refptr = data_sizes[size]
	if op.refptr == 0 {
		op.type = arch.OP_TYPE_ILL
	}
}

@(private = "file")
analyse_far_branch :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	is_linked := word >> 27 == 1
	is_far := word & (0x20000 if is_linked else 0x10000) != 0
	low := word >> 18 & 0x1ff << 2 if is_linked else word >> 17 & 0x3ff << 1
	offset := low | word >> 6 & 0x3ff << 11
	if is_far {
		offset |= word & 0xf << 21
		op.type = arch.OP_TYPE_CALL if is_linked else arch.OP_TYPE_JMP
	} else {
		op.cond = condition_of(word)
		op.type = arch.OP_TYPE_CCALL if is_linked else arch.OP_TYPE_CJMP
	}
	set_branch(op, instruction, sign_extend(offset, 25 if is_far else 21))
	op.delay = c.int(word >> 5 & 1)
}

@(private = "file")
analyse_compare_branch :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	op.type = arch.OP_TYPE_CJMP
	set_branch(op, instruction, sign_extend(word >> 16 & 0xfe | word >> 7 & 0x100, 9))
	op.delay = c.int(word >> 5 & 1)
}

// A load or store with the offset, whose size and mode have two bits each.
@(private = "file")
analyse_transfer :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction, size, mode: u32) {
	word := instruction.word
	set_data_size(op, size)
	offset := u64(i64(i32(arc_compact_offset(word))))
	switch field_b(word) {
	case ARC_LONG_IMMEDIATE:
		op.ptr = i64(u64(instruction.long) + offset)
	case REGISTER_PCL:
		if mode == 3 && data_sizes[size] != 0 {
			offset *= u64(data_sizes[size])
		}
		op.ptr = i64(instruction.address &~ 3 + offset)
	}
}

@(private = "file")
analyse_load :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	op.type = arch.OP_TYPE_LOAD
	switch word & 0x3f {
	case 0x20 ..= 0x2b, 61, REGISTER_PCL:
		// These registers can not be loaded.
		op.type = arch.OP_TYPE_ILL
	}
	analyse_transfer(op, instruction, word >> 7 & 3, word >> 9 & 3)
}

@(private = "file")
analyse_store :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	op.type = arch.OP_TYPE_STORE
	analyse_transfer(op, instruction, word >> 1 & 3, word >> 3 & 3)
	if field_b(word) != ARC_LONG_IMMEDIATE && field_c(word) == ARC_LONG_IMMEDIATE {
		op.val = u64(instruction.long)
	}
}

@(private = "file")
analyse_jump :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	register := field_c(word)
	is_linked := word & 0x20000 != 0
	is_conditional := false
	target: u64
	has_target := true
	switch word >> 22 & 3 {
	case 0:
		target = u64(instruction.long)
		has_target = register == ARC_LONG_IMMEDIATE
	case 1:
		target = u64(register)
	case 2:
		target = sign_extend(signed_12(word), 12)
	case 3:
		is_conditional = true
		if word & 0x20 != 0 {
			target = u64(register)
		} else {
			target = u64(instruction.long)
			has_target = register == ARC_LONG_IMMEDIATE
		}
	}
	op.delay = c.int(word >> 16 & 1)
	switch {
	case has_target:
		op.type = arch.OP_TYPE_CALL if is_linked else arch.OP_TYPE_JMP
		set_jump(op, instruction, target)
	case register >= REGISTER_ILINK1 && register <= REGISTER_BLINK:
		op.type = arch.OP_TYPE_RET
	case:
		op.type = arch.OP_TYPE_UCALL if is_linked else arch.OP_TYPE_UJMP
	}
	if is_conditional {
		op.type |= arch.OP_TYPE_COND
		op.cond = condition_of(word)
	}
}

@(private = "file")
analyse_loop :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	switch word >> 22 & 3 {
	case 2:
		op.type = arch.OP_TYPE_CJMP
		set_branch(op, instruction, sign_extend(signed_12(word) << 1, 13))
	case 3:
		op.type = arch.OP_TYPE_CJMP
		op.cond = condition_of(word)
		set_branch(op, instruction, u64(field_c(word) << 1))
	}
}

@(private = "file")
analyse_move :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	switch word >> 22 & 3 {
	case 2:
		op.val = sign_extend(signed_12(word), 12)
	case 3:
		op.type = arch.OP_TYPE_CMOV
		op.cond = condition_of(word)
		if word & 0x20 != 0 {
			op.val = u64(field_c(word))
		} else if field_c(word) == ARC_LONG_IMMEDIATE {
			op.val = u64(instruction.long)
		}
	}
}

@(private = "file")
analyse_base :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word
	minor := word >> 16 & 0x3f
	op.type = base_types[minor]
	switch minor {
	case 0x00:
		// The address of data, whose size is not known.
		format := word >> 22 & 3
		if field_b(word) == REGISTER_PCL && (format == 1 || format == 2) {
			offset := u64(field_c(word)) if format == 1 else sign_extend(signed_12(word), 12)
			op.ptr = i64(instruction.address &~ 3 + offset)
			op.refptr = 1
		}
	case 0x0a:
		analyse_move(op, instruction)
	case 0x20 ..= 0x23:
		analyse_jump(op, instruction)
	case 0x28:
		analyse_loop(op, instruction)
	case 0x2f:
		single := word & 0x3f
		if single < len(single_types) {
			op.type = single_types[single]
		} else if single == 0x3f && field_b(word) < len(special_types) {
			op.type = special_types[field_b(word)]
		}
	case 0x30 ..= 0x37:
		set_data_size(op, minor >> 1 & 3)
	}
}

@(private = "file")
analyse_general_16 :: proc "contextless" (op: ^arch.Analysis_Op, word: u32) {
	op.type = general_types[word & 0x1f]
	if word & 0x1f != 0 {
		return
	}
	minor := word >> 5 & 7
	switch minor {
	case 0 ..= 3:
		op.type = arch.OP_TYPE_UJMP if minor < 2 else arch.OP_TYPE_UCALL
		op.delay = c.int(minor & 1)
	case 6:
		op.type = arch.OP_TYPE_SUB
		op.cond = .Ne
	case 7:
		switch word >> 8 & 7 {
		case 0:
			op.type = arch.OP_TYPE_NOP
		case 4:
			op.type = arch.OP_TYPE_CRET
			op.cond = .Eq
		case 5:
			op.type = arch.OP_TYPE_CRET
			op.cond = .Ne
		case 6:
			op.type = arch.OP_TYPE_RET
		case 7:
			op.type = arch.OP_TYPE_RET
			op.delay = 1
		}
	}
}

@(private = "file")
stack_type :: proc "contextless" (word: u32) -> u32 {
	minor := word >> 5 & 7
	if minor < len(stack_types) {
		return stack_types[minor]
	}
	if minor == 5 {
		switch word >> 8 & 7 {
		case 0:
			return arch.OP_TYPE_ADD
		case 1:
			return arch.OP_TYPE_SUB
		}
		return arch.OP_TYPE_ILL
	}
	switch word & 0x1f {
	case 0x01, 0x11:
		return arch.OP_TYPE_POP if minor == 6 else arch.OP_TYPE_PUSH
	}
	return arch.OP_TYPE_ILL
}

@(private = "file")
analyse_branch_16 :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction, word: u32) {
	op.type = arch.OP_TYPE_CJMP
	minor := word >> 9 & 3
	switch minor {
	case 0:
		op.type = arch.OP_TYPE_JMP
	case 1:
		op.cond = .Eq
	case 2:
		op.cond = .Ne
	}
	offset := sign_extend(word & 0x3f << 1, 7) if minor == 3 else sign_extend(word & 0x1ff << 1, 10)
	set_branch(op, instruction, offset)
}

// The word has the 16 bits of the instruction, which are the upper ones of instruction.word.
@(private = "file")
analyse_16 :: proc "contextless" (op: ^arch.Analysis_Op, instruction: Instruction) {
	word := instruction.word >> 16
	switch word >> 11 {
	case 0x0c:
		op.type = indexed_types[word >> 3 & 3]
	case 0x0d:
		op.type = immediate_3_types[word >> 3 & 3]
	case 0x0e:
		op.type = high_register_types[word >> 3 & 3]
		if op.size == 6 {
			op.val = u64(instruction.long)
		}
	case 0x0f:
		analyse_general_16(op, word)
	case 0x10 ..= 0x13:
		op.type = arch.OP_TYPE_LOAD
	case 0x14 ..= 0x16:
		op.type = arch.OP_TYPE_STORE
	case 0x17:
		op.type = immediate_5_types[word >> 5 & 7]
	case 0x18:
		op.type = stack_type(word)
	case 0x19:
		op.type = indexed_types[word >> 9 & 3]
	case 0x1a:
		op.type = arch.OP_TYPE_LOAD
		op.ptr = i64(instruction.address &~ 3 + u64(word & 0xff << 2))
		op.refptr = 4
	case 0x1b:
		op.type = arch.OP_TYPE_MOV
		op.val = u64(word & 0xff)
	case 0x1c:
		op.type = arch.OP_TYPE_ADD if word & 0x80 == 0 else arch.OP_TYPE_CMP
	case 0x1d:
		op.type = arch.OP_TYPE_CJMP
		set_branch(op, instruction, sign_extend(word & 0x7f << 1, 8))
	case 0x1e:
		analyse_branch_16(op, instruction, word)
	case 0x1f:
		op.type = arch.OP_TYPE_CALL
		set_branch(op, instruction, sign_extend(word & 0x7ff << 2, 13))
	}
}

@(private = "file")
analyse_compact :: proc "contextless" (op: ^arch.Analysis_Op, address: u64, code: []u8, big_endian: bool) -> c.int {
	if address % 2 != 0 {
		op.type = arch.OP_TYPE_ILL
		return 0
	}
	if len(code) < 8 {
		return 0
	}
	op.type = arch.OP_TYPE_UNK
	op.ptr = -1
	op.val = max(u64)
	op.jump = max(u64)
	op.fail = max(u64)
	op.refptr = 0
	op.delay = 0

	word, _ := arc_compact_read(code, big_endian)
	instruction := Instruction{word = word, address = address}
	major := word >> 27
	if major >= 0x0c {
		op.size = 2
		op.nopcode = 2
		if arc_compact16_has_long(u16(word >> 16)) {
			instruction.long, _ = arc_compact_read(code[2:], big_endian)
			op.size = 6
		}
		analyse_16(op, instruction)
		return op.size
	}
	op.size = 4
	op.nopcode = 4
	if arc_compact_has_long(word) {
		instruction.long, _ = arc_compact_read(code[4:], big_endian)
		op.size = 8
	}
	switch major {
	case 0:
		analyse_far_branch(op, instruction)
	case 1:
		if word & 0x10000 != 0 {
			analyse_compare_branch(op, instruction)
		} else {
			analyse_far_branch(op, instruction)
		}
	case 2:
		analyse_load(op, instruction)
	case 3:
		analyse_store(op, instruction)
	case 4:
		analyse_base(op, instruction)
	case 5 ..= 8:
		op.type = arch.OP_TYPE_SHR
	}
	return op.size
}

@(private = "file")
analyse_tangent :: proc "contextless" (op: ^arch.Analysis_Op, address: u64, code: []u8, big_endian: bool) -> c.int {
	order: endian.Byte_Order = .Big if big_endian else .Little
	// Fewer bytes are a load, whose type is not known.
	word, _ := endian.get_u32(code, order)
	long: u32
	size: c.int = 4
	if arc_tangent_has_long(word) {
		ok: bool
		long, ok = endian.get_u32(code[4:], order)
		if !ok {
			return 0
		}
		size = 8
	}
	op.size = size
	op.fail = address + u64(size)
	switch word >> 27 {
	case 0x04 ..= 0x06:
		op.type = arch.OP_TYPE_CJMP
		op.jump = address + 4 + sign_extend(word >> 7 << 2, 22)
	case 0x07:
		op.type = arch.OP_TYPE_CJMP
		if target, ok := arc_tangent_jump_target(word, long); ok {
			op.jump = u64(target)
		}
	case 0x08 ..= 0x09:
		op.type = arch.OP_TYPE_ADD
	case 0x0a ..= 0x0b:
		op.type = arch.OP_TYPE_SUB
	case 0x0c:
		op.type = arch.OP_TYPE_AND
	case 0x0d:
		op.type = arch.OP_TYPE_OR
	case 0x0f:
		op.type = arch.OP_TYPE_NOP if word == 0x7fffffff else arch.OP_TYPE_XOR
	case 0x13:
		op.type = arch.OP_TYPE_ROR
	}
	return size
}

@(private = "file")
analyse :: proc "c" (
	analysis: ^arch.Analysis,
	op: ^arch.Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	code := data[:length]
	big_endian := analysis.big_endian != 0
	if analysis.bits == 16 {
		return analyse_compact(op, address, code, big_endian)
	}
	return analyse_tangent(op, address, code, big_endian)
}

@(private = "file")
architecture_info :: proc "c" (analysis: ^arch.Analysis, query: arch.Analysis_Info_Type) -> c.int {
	if analysis.bits != 16 {
		return -1
	}
	#partial switch query {
	case .Text_Align, .Min_Op_Size:
		return 2
	case .Max_Op_Size:
		return 8
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
register_profile :: proc "c" (analysis: ^arch.Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE) if analysis.bits == 16 else nil
}

@(export)
rz_analysis_plugin_arc_gnu: arch.Analysis_Plugin = {
	name            = "arc",
	arch            = "arc",
	license         = "LGPL3",
	bits            = 16 | 32,
	desc            = "ARC code analysis plugin",
	op              = analyse,
	archinfo        = architecture_info,
	get_reg_profile = register_profile,
}
