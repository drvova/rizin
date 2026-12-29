// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The scalar instructions of SSE and SSE2 in the RzIL of x86.
//
// They use the low element of an XMM register, a single (*ss) or a double (*sd).
// The upper bits of the destination stay the same, unlike with the VEX encoding.
//
// The rounding is the default of MXCSR, to the nearest and with ties to even,
// because the IL does not have this register.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"
import zydis "rz:arch/odin/zydis"

@(private = "file")
get_scalar :: proc "contextless" (lift: ^X86_Il_Lift, index: int, format: util.Float_Format) -> ^il.Pure {
	width := util.rz_float_get_format_info(format, .Total_Length)
	operand := &lift.operands[index]
	if operand.type == zydis.ZYDIS_OPERAND_TYPE_REGISTER {
		return il_bv2f(format, il_unsigned(width, x86_il_get_operand(lift, index)))
	}
	return il_bv2f(format, il_loadw(width, x86_il_get_address(lift, &operand.mem)))
}

@(private = "file")
set_scalar :: proc "contextless" (lift: ^X86_Il_Lift, value: ^il.Pure, format: util.Float_Format) -> ^il.Effect {
	width := u64(util.rz_float_get_format_info(format, .Total_Length))
	upper := il_shiftl0(il_shiftr0(x86_il_get_operand(lift, 0), il_u8(width)), il_u8(width))
	return x86_il_set_operand(lift, 0, il_logor(upper, il_unsigned(128, il_f2bv(value))))
}

// MOVAPS, MOVUPS, MOVAPD, MOVUPD, MOVDQA, MOVDQU. The exception of the aligned ones for
// other addresses is not implemented.
x86_il_move_vector :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	return x86_il_set_operand(lift, 0, x86_il_get_operand(lift, 1))
}

// MOVSS, MOVSD: a load clears the upper bits of the register, a move between registers does
// not change them.
x86_il_move_scalar :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width: u32 = 32 if lift.mnemonic == zydis.ZYDIS_MNEMONIC_MOVSS else 64
	if lift.operands[0].type == zydis.ZYDIS_OPERAND_TYPE_MEMORY {
		return x86_il_set_operand(lift, 0, il_unsigned(width, x86_il_get_operand(lift, 1)))
	}
	if lift.operands[1].type == zydis.ZYDIS_OPERAND_TYPE_MEMORY {
		return x86_il_set_operand(lift, 0, il_unsigned(128, x86_il_get_operand(lift, 1)))
	}
	upper := il_shiftl0(il_shiftr0(x86_il_get_operand(lift, 0), il_u8(u64(width))), il_u8(u64(width)))
	value := il_unsigned(128, il_unsigned(width, x86_il_get_operand(lift, 1)))
	return x86_il_set_operand(lift, 0, il_logor(upper, value))
}

// MOVD, MOVQ: the upper bits of a vector register are cleared.
x86_il_move_integer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	width: u32 = 32 if lift.mnemonic == zydis.ZYDIS_MNEMONIC_MOVD else 64
	value := il_unsigned(width, x86_il_get_operand(lift, 1))
	destination := &lift.operands[0]
	if destination.type == zydis.ZYDIS_OPERAND_TYPE_REGISTER &&
	   zydis.ZydisRegisterGetClass(destination.reg.value) == zydis.ZYDIS_REGCLASS_XMM {
		value = il_unsigned(128, value)
	}
	return x86_il_set_operand(lift, 0, value)
}

// ADDSD, ADDSS, SUBSD, SUBSS, MULSD, MULSS, DIVSD, DIVSS
x86_il_scalar_arithmetic :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	format: util.Float_Format
	operation := il_fadd
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_ADDSD:
		format = .Binary64
	case zydis.ZYDIS_MNEMONIC_ADDSS:
		format = .Binary32
	case zydis.ZYDIS_MNEMONIC_SUBSD:
		format, operation = .Binary64, il_fsub
	case zydis.ZYDIS_MNEMONIC_SUBSS:
		format, operation = .Binary32, il_fsub
	case zydis.ZYDIS_MNEMONIC_MULSD:
		format, operation = .Binary64, il_fmul
	case zydis.ZYDIS_MNEMONIC_MULSS:
		format, operation = .Binary32, il_fmul
	case zydis.ZYDIS_MNEMONIC_DIVSD:
		format, operation = .Binary64, il_fdiv
	case zydis.ZYDIS_MNEMONIC_DIVSS:
		format, operation = .Binary32, il_fdiv
	}
	result := operation(.Nearest_Even, get_scalar(lift, 0, format), get_scalar(lift, 1, format))
	return set_scalar(lift, result, format)
}

// CVTSI2SD, CVTSI2SS
x86_il_scalar_from_integer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	format: util.Float_Format = .Binary64 if lift.mnemonic == zydis.ZYDIS_MNEMONIC_CVTSI2SD else .Binary32
	return set_scalar(lift, il_sint2f(format, .Nearest_Even, x86_il_get_operand(lift, 1)), format)
}

// CVTSD2SI, CVTSS2SI, CVTTSD2SI, CVTTSS2SI
x86_il_scalar_to_integer :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	format: util.Float_Format = .Binary64
	mode: util.Float_Rounding_Mode = .Nearest_Even
	switch lift.mnemonic {
	case zydis.ZYDIS_MNEMONIC_CVTSS2SI:
		format = .Binary32
	case zydis.ZYDIS_MNEMONIC_CVTTSD2SI:
		mode = .To_Zero
	case zydis.ZYDIS_MNEMONIC_CVTTSS2SI:
		format, mode = .Binary32, .To_Zero
	}
	value, setup := x86_il_integer_from_float_with_mode(
		get_scalar(lift, 1, format),
		format,
		x86_il_get_width(lift, 0),
		mode,
	)
	return il_seq(setup, x86_il_set_operand(lift, 0, value))
}

// CVTSD2SS, CVTSS2SD
x86_il_scalar_convert :: proc "contextless" (lift: ^X86_Il_Lift) -> ^il.Effect {
	from, to: util.Float_Format = .Binary64, .Binary32
	if lift.mnemonic == zydis.ZYDIS_MNEMONIC_CVTSS2SD {
		from, to = to, from
	}
	return set_scalar(lift, il_fconvert(to, .Nearest_Even, get_scalar(lift, 1, from)), to)
}
