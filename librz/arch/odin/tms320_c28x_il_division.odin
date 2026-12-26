// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the TMU and of the fast integer division FINTDIV of the TMS320C28x
// (SPRUHS1C chapters 6 and 7).
package rz_arch

import il "rz:il/odin"

// The TMU takes its operands like the FPU. Its results are never denormal, NaN or
// minus zero, and it ignores RND32. SPRUHS1C calls its rounding inherent in the
// implementation. Here the results are rounded to the nearest number, so the last bit
// of the hardware can differ.

@(private = "file")
SMALLEST_NORMAL32 :: 0h3810000000000000 // 2^-126

// The bits of the infinity with the sign.
@(private = "file")
infinity32 :: proc "contextless" (is_negative: ^il.Pure) -> ^il.Pure {
	return il_ite(is_negative, il_un(32, 0xff800000), il_un(32, 0x7f800000))
}

// DIVF32. The table of SPRUHS1C has the limits: 0/0 is 0 with LVF, x/inf is 0 with LUF,
// inf/inf is inf with LUF, and inf/y and x/0 are inf with LVF. For other operands the
// exponent of the exact quotient decides: from 2^128 on it is inf with LVF, and below
// 2^-126 it is +0 with LUF. A quotient in binary64 has that exponent.
//
// The locals are "za" and "ia" for a dividend which is zero or infinite, "zb" and "ib"
// for such a divisor, and "na" for a dividend which is neither.
c28x_lift_divf32 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, dividend, divisor := &instruction.ops[0], &instruction.ops[1], &instruction.ops[2]
	if instruction.nops != 3 ||
	   !c28x_holds_float(C28X_BINARY32, target) ||
	   !c28x_holds_float(C28X_BINARY32, dividend) ||
	   !c28x_holds_float(C28X_BINARY32, divisor) {
		return nil
	}
	operands := c28x_set_float_operands(
		C28X_FLOAT_LOCALS,
		C28X_BINARY32,
		c28x_read_float(C28X_BINARY32, dividend),
		c28x_read_float(C28X_BINARY32, divisor),
	)
	classes := il_seq(
		il_setl("za", il_is_fzero(il_varl("fa"))),
		il_setl("zb", il_is_fzero(il_varl("fb"))),
		il_setl("ia", il_is_finf(il_varl("fa"))),
		il_setl("ib", il_is_finf(il_varl("fb"))),
		il_setl("na", il_and(il_inv(il_varl("za")), il_inv(il_varl("ia")))),
	)
	is_usual := il_and(il_varl("na"), il_and(il_inv(il_varl("zb")), il_inv(il_varl("ib"))))
	quotient := il_fdiv(.Nearest_Even, c28x_widen_float("fa"), c28x_widen_float("fb"))
	is_big := il_inv(il_forder(il_fabs(il_varl("dq")), il_f64(C28X_LIMIT32)))
	is_small := il_forder(il_fabs(il_varl("dq")), il_f64(SMALLEST_NORMAL32))
	limits := il_seq(
		il_seq(il_setl("fin", is_usual), il_setl("dq", quotient)),
		il_setl("dov", il_and(il_varl("fin"), is_big)),
		il_setl("dun", il_and(il_varl("fin"), is_small)),
	)
	is_negative := il_xor(il_is_fneg(il_varl("fa")), il_is_fneg(il_varl("fb")))
	rounded := il_f2bv(il_fdiv(.Nearest_Even, il_varl("fa"), il_varl("fb")))
	value := il_ite(il_varl("dov"), infinity32(is_negative), rounded)
	value = il_ite(il_varl("dun"), il_un(32, 0), value)
	value = il_ite(il_varl("ib"), il_un(32, 0), value)
	value = il_ite(il_or(il_varl("ia"), il_varl("zb")), infinity32(il_dup(is_negative)), value)
	value = il_ite(il_varl("za"), il_un(32, 0), value)
	of_zeros := il_and(il_varl("za"), il_varl("zb"))
	of_infinity := il_and(il_varl("ia"), il_inv(il_varl("ib")))
	by_zero := il_and(il_varl("na"), il_varl("zb"))
	overflow := il_or(il_or(of_zeros, of_infinity), il_or(by_zero, il_varl("dov")))
	return il_seq(
		operands,
		classes,
		limits,
		il_setl("dv", value),
		c28x_write_float(C28X_BINARY32, target, il_varl("dv")),
		c28x_latch("lvf", overflow),
		c28x_latch("luf", il_or(il_varl("ib"), il_varl("dun"))),
	)
}

// SQRTF32: a negative number gives +0 and infinity gives infinity, both with LVF.
c28x_lift_sqrtf32 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !c28x_holds_float(C28X_BINARY32, target) || !c28x_holds_float(C28X_BINARY32, source) {
		return nil
	}
	root := il_f2bv(il_fsqrt(.Nearest_Even, il_varl("fa")))
	value := il_ite(il_varl("dinf"), il_un(32, 0x7f800000), root)
	return il_seq(
		c28x_set_float_operand(C28X_BINARY32, c28x_read_float(C28X_BINARY32, source)),
		il_seq(
			il_setl("dneg", il_is_fneg(il_varl("fa"))),
			il_setl("dinf", il_and(il_is_finf(il_varl("fa")), il_inv(il_varl("dneg")))),
		),
		il_setl("dv", il_ite(il_varl("dneg"), il_un(32, 0), value)),
		c28x_write_float(C28X_BINARY32, target, il_varl("dv")),
		c28x_latch("lvf", il_or(il_varl("dneg"), il_varl("dinf"))),
	)
}

// MPY2PIF32 can only overflow, to infinity with LVF, and DIV2PIF32 can only underflow, to
// +0 with LUF. SPRUHS1C does not tell the precision of the constants, which are binary64
// here.
c28x_lift_scale_2pi :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	TWO_PI :: 0h401921fb54442d18
	INVERSE_TWO_PI :: 0h3fc45f306dc9c883
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !c28x_holds_float(C28X_BINARY32, target) || !c28x_holds_float(C28X_BINARY32, source) {
		return nil
	}
	is_multiplied := instruction.id == .Mpy2pif32
	product := il_fmul(
		.Nearest_Even,
		c28x_widen_float("fa"),
		il_f64(f64(TWO_PI) if is_multiplied else f64(INVERSE_TWO_PI)),
	)
	rounded := il_f2bv(il_fconvert(.Binary32, .Nearest_Even, il_varl("dp")))
	is_outside, value: ^il.Pure
	flag: cstring
	if is_multiplied {
		is_outside = il_inv(il_forder(il_fabs(il_varl("dp")), il_f64(C28X_ROUNDED_LIMIT32)))
		value = il_ite(il_varl("dx"), infinity32(il_is_fneg(il_varl("dp"))), rounded)
		flag = "lvf"
	} else {
		is_small := il_forder(il_fabs(il_varl("dp")), il_f64(SMALLEST_NORMAL32))
		is_outside = il_and(il_inv(il_is_fzero(il_varl("dp"))), is_small)
		value = il_ite(il_varl("dx"), il_un(32, 0), rounded)
		flag = "luf"
	}
	return il_seq(
		c28x_set_float_operand(C28X_BINARY32, c28x_read_float(C28X_BINARY32, source)),
		il_setl("dp", product),
		il_setl("dx", is_outside),
		il_setl("dv", value),
		c28x_write_float(C28X_BINARY32, target, il_varl("dv")),
		c28x_latch(flag, il_varl("dx")),
	)
}

// The steps of FINTDIV. ABSI keeps the signs of the operands in NI and TF and makes them
// unsigned. SUBC does some bits of the division. The other ones give the quotient and
// the remainder their signs, for a quotient which is truncated (NEGI), for a remainder
// which is not negative (ENEGI), or for a quotient which is rounded down (MNEGI).
@(private = "file")
Step :: enum u8 {
	Absolute,
	Subtract,
	Negate,
	Negate_Euclidean,
	Negate_Floored,
}

@(private = "file")
Division :: struct {
	step:                  Step,
	// The quotient is as wide as the numerator and the remainder as the denominator.
	numerator_bits:        u32,
	denominator_bits:      u32,
	// The denominator has a sign, for ABSI.
	is_denominator_signed: bool,
}

@(private = "file")
find_division :: proc "contextless" (id: C28x_Instruction_Id) -> (division: Division, ok: bool) {
	#partial switch id {
	case .Absi32div32:
		return {.Absolute, 32, 32, true}, true
	case .Absi32div32u:
		return {.Absolute, 32, 32, false}, true
	case .Absi64div32:
		return {.Absolute, 64, 32, true}, true
	case .Absi64div32u:
		return {.Absolute, 64, 32, false}, true
	case .Absi64div64:
		return {.Absolute, 64, 64, true}, true
	case .Absi64div64u:
		return {.Absolute, 64, 64, false}, true
	case .Subc4ui32:
		return {.Subtract, 32, 32, false}, true
	case .Subc2ui64:
		return {.Subtract, 64, 64, false}, true
	case .Negi32div32:
		return {.Negate, 32, 32, false}, true
	case .Negi64div32:
		return {.Negate, 64, 32, false}, true
	case .Negi64div64:
		return {.Negate, 64, 64, false}, true
	case .Enegi32div32:
		return {.Negate_Euclidean, 32, 32, false}, true
	case .Enegi64div32:
		return {.Negate_Euclidean, 64, 32, false}, true
	case .Enegi64div64:
		return {.Negate_Euclidean, 64, 64, false}, true
	case .Mnegi32div32:
		return {.Negate_Floored, 32, 32, false}, true
	case .Mnegi64div32:
		return {.Negate_Floored, 64, 32, false}, true
	case .Mnegi64div64:
		return {.Negate_Floored, 64, 64, false}, true
	}
	return
}

// The registers of a value. One of 32 bits only has the first.
@(private = "file")
Register_Pair :: struct {
	high, low: C28x_Register,
}

@(private = "file")
NUMERATOR :: Register_Pair{.R1h, .R0h}

@(private = "file")
REMAINDER :: Register_Pair{.R2h, .R4h}

@(private = "file")
DENOMINATOR :: Register_Pair{.R3h, .R5h}

@(private = "file")
read_pair :: proc "contextless" (bits: u32, pair: Register_Pair) -> ^il.Pure {
	high, low := C28x_Operand{kind = .Reg, reg = pair.high}, C28x_Operand{kind = .Reg, reg = pair.low}
	value := c28x_read_float(C28X_BINARY32, &high)
	return value if bits == 32 else il_append(value, c28x_read_float(C28X_BINARY32, &low))
}

@(private = "file")
write_pair :: proc "contextless" (bits: u32, pair: Register_Pair, local: cstring) -> ^il.Effect {
	high, low := C28x_Operand{kind = .Reg, reg = pair.high}, C28x_Operand{kind = .Reg, reg = pair.low}
	if bits == 32 {
		return c28x_write_float(C28X_BINARY32, &high, il_varl(local))
	}
	upper := il_unsigned(32, il_shiftr0(il_varl(local), il_un(8, 32)))
	return il_seq(
		c28x_write_float(C28X_BINARY32, &high, upper),
		c28x_write_float(C28X_BINARY32, &low, il_unsigned(32, il_varl(local))),
	)
}

@(private = "file")
negate_if :: proc "contextless" (condition: ^il.Pure, local: cstring) -> ^il.Effect {
	return il_setl(local, il_ite(condition, il_neg(il_varl(local)), il_varl(local)))
}

// One bit of the division: the remainder "dr" shifts in the highest bit of the numerator
// "dn", and the bit of the quotient, which grows in "dn", tells whether the denominator
// "dd" fits. The difference has one bit more for its sign.
@(private = "file")
divide_bit :: proc "contextless" (division: Division) -> ^il.Effect {
	bits := division.denominator_bits
	next := il_ite(il_msb(il_varl("dn")), il_un(bits + 1, 1), il_un(bits + 1, 0))
	doubled := il_shiftl0(il_unsigned(bits + 1, il_varl("dr")), il_un(8, 1))
	difference := il_sub(il_add(doubled, next), il_unsigned(bits + 1, il_varl("dd")))
	bit := il_ite(il_msb(il_varl("dn")), il_un(bits, 1), il_un(bits, 0))
	shifted := il_logor(il_shiftl0(il_varl("dr"), il_un(8, 1)), bit)
	quotient := il_shiftl0(il_varl("dn"), il_un(8, 1))
	with_bit := il_logor(il_dup(quotient), il_un(division.numerator_bits, 1))
	return il_seq(
		il_setl("dt", difference),
		il_setl("dq", il_ite(il_msb(il_varl("dt")), shifted, il_unsigned(bits, il_varl("dt")))),
		il_setl("dn", il_ite(il_msb(il_varl("dt")), quotient, with_bit)),
		il_setl("dr", il_varl("dq")),
	)
}

// Whether the local has the only value whose absolute value does not fit.
@(private = "file")
is_lowest :: proc "contextless" (bits: u32, local: cstring) -> ^il.Pure {
	return il_eq(il_varl(local), il_un(bits, 1 << (bits - 1)))
}

@(private = "file")
take_absolute :: proc "contextless" (division: Division) -> ^il.Effect {
	is_negative := il_msb(il_varl("dn"))
	overflow := is_lowest(division.numerator_bits, "dn")
	if division.is_denominator_signed {
		is_negative = il_xor(is_negative, il_msb(il_varl("dd")))
		overflow = il_or(overflow, is_lowest(division.denominator_bits, "dd"))
	}
	effect := il_seq(
		il_seq(il_setg("ni", il_msb(il_varl("dn"))), il_setg("tf", is_negative), c28x_latch("lvf", overflow)),
		il_setl("dr", il_un(division.denominator_bits, 0)),
		negate_if(il_msb(il_varl("dn")), "dn"),
	)
	if !division.is_denominator_signed {
		return effect
	}
	return il_seq(
		effect,
		negate_if(il_msb(il_varl("dd")), "dd"),
		write_pair(division.denominator_bits, DENOMINATOR, "dd"),
	)
}

@(private = "file")
divide_bits :: proc "contextless" (division: Division) -> ^il.Effect {
	effect := il_seq(il_setg("zi", il_false()), c28x_latch("lvf", il_is_zero(il_varl("dd"))))
	for _ in 0 ..< (4 if division.denominator_bits == 32 else 2) {
		effect = il_seq(effect, divide_bit(division))
	}
	return il_seq(effect, il_setg("zi", il_is_zero(il_varl("dr"))))
}

// If there is a remainder, a quotient which is not truncated moves away from zero by one.
@(private = "file")
adjust_and_negate :: proc "contextless" (division: Division) -> ^il.Effect {
	is_floored := division.step == .Negate_Floored
	is_moved := il_and(il_varg("tf" if is_floored else "ni"), il_inv(il_varg("zi")))
	quotient := il_add(il_varl("dn"), il_un(division.numerator_bits, 1))
	remainder := il_sub(il_varl("dd"), il_varl("dr"))
	effect := il_seq(
		il_seq(
			il_setl("da", is_moved),
			il_setl("dn", il_ite(il_varl("da"), quotient, il_varl("dn"))),
			il_setl("dr", il_ite(il_varl("da"), remainder, il_varl("dr"))),
		),
		negate_if(il_varg("tf"), "dn"),
	)
	if !is_floored {
		return effect
	}
	return il_seq(effect, negate_if(il_xor(il_varg("ni"), il_varg("tf")), "dr"))
}

c28x_lift_integer_division :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	division, ok := find_division(instruction.id)
	if !ok {
		return nil
	}
	body: ^il.Effect
	switch division.step {
	case .Absolute:
		body = take_absolute(division)
	case .Subtract:
		body = divide_bits(division)
	case .Negate:
		body = il_seq(negate_if(il_varg("tf"), "dn"), negate_if(il_varg("ni"), "dr"))
	case .Negate_Euclidean, .Negate_Floored:
		body = adjust_and_negate(division)
	}
	return il_seq(
		il_seq(
			il_setl("dn", read_pair(division.numerator_bits, NUMERATOR)),
			il_setl("dd", read_pair(division.denominator_bits, DENOMINATOR)),
			il_setl("dr", read_pair(division.denominator_bits, REMAINDER)),
		),
		body,
		write_pair(division.numerator_bits, NUMERATOR, "dn"),
		write_pair(division.denominator_bits, REMAINDER, "dr"),
	)
}
