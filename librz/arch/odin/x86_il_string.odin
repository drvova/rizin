// SPDX-FileCopyrightText: 2023 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024-2025 tushar3q34 <tushar3q34@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The string instructions in the RzIL of x86.
package rz_arch

import il "rz:il/odin"
import zydis "rz:arch/odin/zydis"

// SSE2 has instructions with the mnemonics of MOVSD and CMPSD.
@(private = "file")
is_string_instruction :: proc "contextless" (lift: ^X86_Il_Lift) -> bool {
	return lift.structure.meta.category == zydis.ZYDIS_CATEGORY_STRINGOP
}

// Advance the address registers, and repeat the instruction if it has a REP
// prefix. Like the CPU, a repeated instruction handles one element and jumps to
// itself.
//
// `once` is the effect for one element. With `compares`, REPE and REPNE depend
// on ZF.
@(private = "file")
finish :: proc "contextless" (lift: ^X86_Il_Lift, once: ^il.Effect, compares: bool) -> ^il.Effect {
	width := u32(lift.structure.address_width)
	is_clearing := width == 32 && lift.bits == 64
	is_storing := !compares && lift.operands[0].type == zydis.ZYDIS_OPERAND_TYPE_MEMORY
	step := u64(lift.operands[0].size)

	clear := il_nop()
	increment, decrement: ^il.Effect
	for i in 0 ..< 2 {
		// The source is the first operand of a comparison and the second one of MOVS.
		operand := &lift.operands[i if compares else 1 - i]
		if operand.type != zydis.ZYDIS_OPERAND_TYPE_MEMORY {
			continue
		}
		register := operand.mem.base
		up := x86_il_set_register(lift, register, il_add(x86_il_get_register(lift, register), il_un(width, step)))
		down := x86_il_set_register(lift, register, il_sub(x86_il_get_register(lift, register), il_un(width, step)))
		increment = il_seq(increment, up) if increment != nil else up
		decrement = il_seq(decrement, down) if decrement != nil else down
		if is_clearing && is_storing {
			clear = il_seq(clear, x86_il_set_register(lift, register, x86_il_get_register(lift, register)))
		}
	}
	effect := il_seq(once, il_branch(il_varg("df"), decrement, increment))

	REPEATS :: zydis.ZYDIS_ATTRIB_HAS_REP | zydis.ZYDIS_ATTRIB_HAS_REPE | zydis.ZYDIS_ATTRIB_HAS_REPNE
	if lift.structure.attributes & REPEATS == 0 {
		il.rz_il_op_effect_free(clear)
		return effect
	}
	count := x86_il_count_register(lift)
	if is_clearing {
		// If the count is 0, the upper halves of RCX and of the addresses of MOVS and
		// STOS are cleared.
		clear = il_seq(clear, x86_il_set_register(lift, count, x86_il_get_register(lift, count)))
	}
	again := il_non_zero(x86_il_get_register(lift, count))
	if compares {
		is_until_equal := lift.structure.attributes & zydis.ZYDIS_ATTRIB_HAS_REPNE != 0
		again = il_and(again, il_inv(il_varg("zf")) if is_until_equal else il_varg("zf"))
	}
	return il_branch(
		il_is_zero(x86_il_get_register(lift, count)),
		clear,
		il_seq(
			effect,
			x86_il_set_register(lift, count, il_sub(x86_il_get_register(lift, count), il_un(width, 1))),
			il_branch(again, il_jmp(il_un(lift.bits, lift.pc - u64(lift.size))), il_nop()),
		),
	)
}

// The counter of REP and LOOP, which has the address size.
x86_il_count_register :: proc "contextless" (lift: ^X86_Il_Lift) -> zydis.ZydisRegister {
	switch lift.structure.address_width {
	case 16:
		return zydis.ZYDIS_REGISTER_CX
	case 32:
		return zydis.ZYDIS_REGISTER_ECX
	}
	return zydis.ZYDIS_REGISTER_RCX
}

// LODS, MOVS, STOS
x86_il_move_string :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	if !is_string_instruction(lift) {
		return x86_il_unimplemented(lift)
	}
	return finish(lift, x86_il_set_operand(lift, 0, x86_il_get_operand(lift, 1)), compares = false)
}

@(private = "file")
compare :: proc "contextless" (lift: ^X86_Il_Lift, first, second: cstring) -> ^il.Effect {
	once := il_seq(
		il_setl(first, x86_il_get_operand(lift, 0)),
		il_setl(second, x86_il_get_operand(lift, 1)),
		il_setl("_temp", il_sub(il_varl(first), il_varl(second))),
		x86_il_set_arithmetic_flags(.Subtract, il_varl("_temp"), il_varl(first), il_varl(second)),
		x86_il_set_result_flags(il_varl("_temp")),
	)
	return finish(lift, once, compares = true)
}

// CMPS
x86_il_compare_strings :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return compare(lift, "_src1", "_src2") if is_string_instruction(lift) else x86_il_unimplemented(lift)
}

// SCAS
x86_il_scan_string :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return compare(lift, "_reg", "_src")
}
