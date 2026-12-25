// SPDX-FileCopyrightText: 2016-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
IS_ZERO :: "==,$z"
@(private = "file")
IS_NOT_ZERO :: "==,$z,!"
// Converts an operand to a number with 64 bits. The comparisons are signed, so
// that of two such numbers is the unsigned one of the registers.
@(private = "file")
WIDEN :: ",0,+"

@(private = "file")
append_immediate :: proc "contextless" (esil: ^util.String_Buffer, value: i32) {
	if value >= 0 {
		util.rz_strbuf_appendf(esil, "0x%x,", value)
	} else {
		util.rz_strbuf_appendf(esil, "0x%x,0x0,-,", -value)
	}
}

// Ends the conditional block of a branch. The displacement is relative to the
// instruction, but pc is already the address of the next one.
@(private = "file")
append_branch :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, target: u8) {
	append_immediate(esil, xtensa_immediate(x, target) - i32(x.size))
	util.rz_strbuf_append(esil, "pc,+=,}")
}

@(private = "file")
append_load :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, bytes: c.int, is_signed := false) {
	base, displacement := xtensa_memory(x, 1)
	util.rz_strbuf_appendf(esil, "0x%x,%s,+,[%d],", displacement, base, bytes)
	if is_signed {
		sign := u32(1) << uint(bytes * 8 - 1)
		util.rz_strbuf_appendf(esil, "DUP,0x%x,&,0,==,$z,!,?{,0x%x,|,},", sign, -sign)
	}
	util.rz_strbuf_appendf(esil, "%s,=", xtensa_register_name(x, 0))
}

@(private = "file")
append_store :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, bytes: c.int) {
	base, displacement := xtensa_memory(x, 1)
	util.rz_strbuf_appendf(esil, "%s,%s,0x%x,+,=[%d]", xtensa_register_name(x, 0), base, displacement, bytes)
}

// Stores only if the memory contains scompare1. The register gets the old value
// in any case.
@(private = "file")
append_compare_and_swap :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) {
	register := xtensa_register_name(x, 0)
	base, displacement := xtensa_memory(x, 1)
	util.rz_strbuf_appendf(
		esil,
		"0x%x,%s,+,[4],DUP,scompare1,==,$z,?{,%s,0x%x,%s,+,=[4],},%s,=",
		displacement,
		base,
		register,
		displacement,
		base,
		register,
	)
}

@(private = "file")
append_conditional_move :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, comparison: cstring) {
	util.rz_strbuf_appendf(
		esil,
		"0,%s,%s,?{,%s,%s,=,}",
		xtensa_register_name(x, 2),
		comparison,
		xtensa_register_name(x, 1),
		xtensa_register_name(x, 0),
	)
}

// The first operand is shifted to the left.
@(private = "file")
append_sum :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, operation: cstring, shift: c.int) {
	util.rz_strbuf_appendf(
		esil,
		"%s,%d,%s,<<,%s,%s,=",
		xtensa_register_name(x, 2),
		shift,
		xtensa_register_name(x, 1),
		operation,
		xtensa_register_name(x, 0),
	)
}

@(private = "file")
append_bitwise :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, operation: cstring) {
	util.rz_strbuf_appendf(
		esil,
		"%s,%s,%s,%s,=",
		xtensa_register_name(x, 1),
		xtensa_register_name(x, 2),
		operation,
		xtensa_register_name(x, 0),
	)
}

// Branches with an immediate operand
@(private = "file")
append_compare_immediate :: proc "contextless" (
	esil: ^util.String_Buffer,
	x: ^Xtensa_Instruction,
	comparison: cstring,
	widen: cstring = "",
) {
	util.rz_strbuf_appendf(
		esil,
		"0x%x,%s%s,%s,?{,",
		xtensa_immediate(x, 1),
		xtensa_register_name(x, 0),
		widen,
		comparison,
	)
	append_branch(esil, x, 2)
}

@(private = "file")
append_compare :: proc "contextless" (
	esil: ^util.String_Buffer,
	x: ^Xtensa_Instruction,
	comparison: cstring,
	widen: cstring = "",
) {
	util.rz_strbuf_appendf(
		esil,
		"%s%s,%s%s,%s,?{,",
		xtensa_register_name(x, 1),
		widen,
		xtensa_register_name(x, 0),
		widen,
		comparison,
	)
	append_branch(esil, x, 2)
}

@(private = "file")
append_compare_zero :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, comparison: cstring) {
	util.rz_strbuf_appendf(esil, "0,%s,%s,?{,", xtensa_register_name(x, 0), comparison)
	append_branch(esil, x, 1)
}

// Compares the common bits of two registers with a register or number.
@(private = "file")
append_test_mask :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, value, comparison: cstring) {
	util.rz_strbuf_appendf(
		esil,
		"%s,%s,&,%s,%s,?{,",
		xtensa_register_name(x, 0),
		xtensa_register_name(x, 1),
		value,
		comparison,
	)
	append_branch(esil, x, 2)
}

@(private = "file")
append_test_bit_immediate :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, comparison: cstring) {
	bit := u32(1) << uint(xtensa_immediate(x, 1))
	util.rz_strbuf_appendf(esil, "%s,0x%x,&,0,%s,?{,", xtensa_register_name(x, 0), bit, comparison)
	append_branch(esil, x, 2)
}

// The lower 5 bits of the second register are the number of the bit.
@(private = "file")
append_test_bit :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, comparison: cstring) {
	util.rz_strbuf_appendf(
		esil,
		"31,%s,&,1,<<,%s,&,0,%s,?{,",
		xtensa_register_name(x, 1),
		xtensa_register_name(x, 0),
		comparison,
	)
	append_branch(esil, x, 2)
}

@(private = "file")
append_absolute :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) {
	source := xtensa_register_name(x, 1)
	util.rz_strbuf_appendf(
		esil,
		"0,%s,<,?{,%s,0,-,}{,%s,},%s,=",
		source,
		source,
		source,
		xtensa_register_name(x, 0),
	)
}

@(private = "file")
append_shift_immediate :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction, operation: cstring) {
	util.rz_strbuf_appendf(
		esil,
		"0x%x,%s,%s,%s,=",
		xtensa_immediate(x, 2),
		xtensa_register_name(x, 1),
		operation,
		xtensa_register_name(x, 0),
	)
}

@(private = "file")
append_extract :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) {
	mask := u32(1) << uint(xtensa_immediate(x, 3)) - 1
	util.rz_strbuf_appendf(
		esil,
		"0x%x,%s,>>,0x%x,&,%s,=",
		xtensa_immediate(x, 2),
		xtensa_register_name(x, 1),
		mask,
		xtensa_register_name(x, 0),
	)
}

// Returns whether the instruction is a branch.
@(private = "file")
append_conditional_branch :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) -> bool {
	switch x.id {
	case cs.XTENSA_INS_BEQI:
		append_compare_immediate(esil, x, IS_ZERO)
	case cs.XTENSA_INS_BNEI:
		append_compare_immediate(esil, x, IS_NOT_ZERO)
	case cs.XTENSA_INS_BGEI:
		append_compare_immediate(esil, x, ">=")
	case cs.XTENSA_INS_BLTI:
		append_compare_immediate(esil, x, "<")
	case cs.XTENSA_INS_BGEUI:
		append_compare_immediate(esil, x, ">=", WIDEN)
	case cs.XTENSA_INS_BLTUI:
		append_compare_immediate(esil, x, "<", WIDEN)
	case cs.XTENSA_INS_BEQ:
		append_compare(esil, x, IS_ZERO)
	case cs.XTENSA_INS_BNE:
		append_compare(esil, x, IS_NOT_ZERO)
	case cs.XTENSA_INS_BGE:
		append_compare(esil, x, ">=")
	case cs.XTENSA_INS_BLT:
		append_compare(esil, x, "<")
	case cs.XTENSA_INS_BGEU:
		append_compare(esil, x, ">=", WIDEN)
	case cs.XTENSA_INS_BLTU:
		append_compare(esil, x, "<", WIDEN)
	case cs.XTENSA_INS_BEQZ:
		append_compare_zero(esil, x, IS_ZERO)
	case cs.XTENSA_INS_BNEZ:
		append_compare_zero(esil, x, IS_NOT_ZERO)
	case cs.XTENSA_INS_BGEZ:
		append_compare_zero(esil, x, ">=")
	case cs.XTENSA_INS_BLTZ:
		append_compare_zero(esil, x, "<")
	case cs.XTENSA_INS_BANY:
		append_test_mask(esil, x, "0", IS_NOT_ZERO)
	case cs.XTENSA_INS_BNONE:
		append_test_mask(esil, x, "0", IS_ZERO)
	case cs.XTENSA_INS_BALL:
		append_test_mask(esil, x, xtensa_register_name(x, 1), IS_ZERO)
	case cs.XTENSA_INS_BNALL:
		append_test_mask(esil, x, xtensa_register_name(x, 1), IS_NOT_ZERO)
	case cs.XTENSA_INS_BBCI:
		append_test_bit_immediate(esil, x, IS_ZERO)
	case cs.XTENSA_INS_BBSI:
		append_test_bit_immediate(esil, x, IS_NOT_ZERO)
	case cs.XTENSA_INS_BBC:
		append_test_bit(esil, x, IS_ZERO)
	case cs.XTENSA_INS_BBS:
		append_test_bit(esil, x, IS_NOT_ZERO)
	case:
		return false
	}
	return true
}

// Returns whether the instruction accesses the memory.
@(private = "file")
append_memory_access :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) -> bool {
	switch x.id {
	case cs.XTENSA_INS_L8UI:
		append_load(esil, x, 1)
	case cs.XTENSA_INS_L16UI:
		append_load(esil, x, 2)
	case cs.XTENSA_INS_L16SI:
		append_load(esil, x, 2, is_signed = true)
	case cs.XTENSA_INS_L32I, cs.XTENSA_INS_L32I_N:
		append_load(esil, x, 4)
	case cs.XTENSA_INS_L32R:
		util.rz_strbuf_appendf(esil, "0x%x,[4],%s,=", xtensa_immediate(x, 1), xtensa_register_name(x, 0))
	case cs.XTENSA_INS_S8I:
		append_store(esil, x, 1)
	case cs.XTENSA_INS_S16I:
		append_store(esil, x, 2)
	case cs.XTENSA_INS_S32I, cs.XTENSA_INS_S32I_N:
		append_store(esil, x, 4)
	case cs.XTENSA_INS_S32C1I:
		append_compare_and_swap(esil, x)
	case:
		return false
	}
	return true
}

// Returns whether the instruction is a jump or a call. The windowed calls have
// no ESIL.
@(private = "file")
append_jump :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) -> bool {
	switch x.id {
	case cs.XTENSA_INS_RET, cs.XTENSA_INS_RET_N:
		util.rz_strbuf_append(esil, "a0,pc,=")
	case cs.XTENSA_INS_J:
		append_immediate(esil, xtensa_immediate(x, 0) - i32(x.size))
		util.rz_strbuf_append(esil, "pc,+=")
	case cs.XTENSA_INS_CALL0:
		target := (u32(x.address) + u32(xtensa_immediate(x, 0))) &~ XTENSA_CALL_ALIGNMENT_MASK
		util.rz_strbuf_appendf(esil, "pc,a0,=,0x%x,pc,=", target)
	case cs.XTENSA_INS_JX:
		util.rz_strbuf_appendf(esil, "%s,0,+,pc,=", xtensa_register_name(x, 0))
	case cs.XTENSA_INS_CALLX0:
		util.rz_strbuf_appendf(esil, "%s,0,+,pc,a0,=,pc,=", xtensa_register_name(x, 0))
	case:
		return false
	}
	return true
}

@(private = "file")
append_arithmetic :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) {
	switch x.id {
	case cs.XTENSA_INS_ADD, cs.XTENSA_INS_ADD_N:
		append_sum(esil, x, "+", 0)
	case cs.XTENSA_INS_ADDX2:
		append_sum(esil, x, "+", 1)
	case cs.XTENSA_INS_ADDX4:
		append_sum(esil, x, "+", 2)
	case cs.XTENSA_INS_ADDX8:
		append_sum(esil, x, "+", 3)
	case cs.XTENSA_INS_SUB:
		append_sum(esil, x, "-", 0)
	case cs.XTENSA_INS_SUBX2:
		append_sum(esil, x, "-", 1)
	case cs.XTENSA_INS_SUBX4:
		append_sum(esil, x, "-", 2)
	case cs.XTENSA_INS_SUBX8:
		append_sum(esil, x, "-", 3)
	case cs.XTENSA_INS_ADDI, cs.XTENSA_INS_ADDI_N:
		util.rz_strbuf_appendf(esil, "%s,", xtensa_register_name(x, 1))
		append_immediate(esil, xtensa_immediate(x, 2))
		util.rz_strbuf_appendf(esil, "+,%s,=", xtensa_register_name(x, 0))
	case cs.XTENSA_INS_MOV_N:
		util.rz_strbuf_appendf(esil, "%s,%s,=", xtensa_register_name(x, 1), xtensa_register_name(x, 0))
	case cs.XTENSA_INS_MOVI, cs.XTENSA_INS_MOVI_N:
		append_immediate(esil, xtensa_immediate(x, 1))
		util.rz_strbuf_appendf(esil, "%s,=", xtensa_register_name(x, 0))
	case cs.XTENSA_INS_MOVEQZ:
		append_conditional_move(esil, x, IS_ZERO)
	case cs.XTENSA_INS_MOVNEZ:
		append_conditional_move(esil, x, IS_NOT_ZERO)
	case cs.XTENSA_INS_MOVLTZ:
		append_conditional_move(esil, x, "<")
	case cs.XTENSA_INS_MOVGEZ:
		append_conditional_move(esil, x, ">=")
	case cs.XTENSA_INS_AND:
		append_bitwise(esil, x, "&")
	case cs.XTENSA_INS_OR:
		append_bitwise(esil, x, "|")
	case cs.XTENSA_INS_XOR:
		append_bitwise(esil, x, "^")
	case cs.XTENSA_INS_NEG:
		util.rz_strbuf_appendf(esil, "%s,0,-,%s,=", xtensa_register_name(x, 1), xtensa_register_name(x, 0))
	case cs.XTENSA_INS_ABS:
		append_absolute(esil, x)
	case cs.XTENSA_INS_EXTUI:
		append_extract(esil, x)
	}
}

// sar is the number of bits by which a right shift moves the 64 bits of a pair of
// registers. So a left shift by n is one to the right by 32 - n, and sll uses its
// operand as the upper half of the pair.
@(private = "file")
append_shift :: proc "contextless" (esil: ^util.String_Buffer, x: ^Xtensa_Instruction) -> bool {
	switch x.id {
	case cs.XTENSA_INS_SSR:
		util.rz_strbuf_appendf(esil, "31,%s,&,sar,=", xtensa_register_name(x, 0))
	case cs.XTENSA_INS_SSL:
		util.rz_strbuf_appendf(esil, "31,%s,&,32,-,sar,=", xtensa_register_name(x, 0))
	case cs.XTENSA_INS_SSAI:
		util.rz_strbuf_appendf(esil, "0x%x,sar,=", xtensa_immediate(x, 0))
	case cs.XTENSA_INS_SLL:
		util.rz_strbuf_appendf(esil, "sar,32,%s,<<,>>,%s,=", xtensa_register_name(x, 1), xtensa_register_name(x, 0))
	case cs.XTENSA_INS_SRL:
		util.rz_strbuf_appendf(esil, "sar,%s,>>,%s,=", xtensa_register_name(x, 1), xtensa_register_name(x, 0))
	case cs.XTENSA_INS_SLLI:
		append_shift_immediate(esil, x, "<<")
	case cs.XTENSA_INS_SRLI:
		append_shift_immediate(esil, x, ">>")
	case:
		return false
	}
	return true
}

xtensa_append_esil :: proc "contextless" (esil: ^util.String_Buffer, instruction: ^Xtensa_Instruction) {
	if append_memory_access(esil, instruction) ||
	   append_conditional_branch(esil, instruction) ||
	   append_jump(esil, instruction) ||
	   append_shift(esil, instruction) {
		return
	}
	append_arithmetic(esil, instruction)
}
