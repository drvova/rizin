// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the floating point instructions of TriCore.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// The FPU uses the upper bits of the PSW for its own flags. The first one is set if
// there is one of the others.
@(private = "file")
PSW_SOME_EXCEPTION :: u32(0x80000000)

@(private = "file")
Flag :: enum {
	Invalid,
	Overflow,
	Division_By_Zero,
	Underflow,
	Inexact,
}

@(rodata, private = "file")
FLAG_BITS := [Flag]u32 {
	.Invalid          = 0x40000000,
	.Overflow         = 0x20000000,
	.Division_By_Zero = 0x10000000,
	.Underflow        = 0x08000000,
	.Inexact          = 0x04000000,
}

// The global variables with the flags of the last instruction.
@(rodata, private = "file")
FLAG_NAMES := [Flag]cstring {
	.Invalid          = "set_FI",
	.Overflow         = "set_FV",
	.Division_By_Zero = "set_FZ",
	.Underflow        = "set_FU",
	.Inexact          = "set_FX",
}

// The new flags of an instruction. It does not change those which are nil.
@(private = "file")
Flags :: [Flag]^il.Pure

// The parts of binary32 numbers.
@(private = "file")
SIGN :: 0x80000000

@(private = "file")
MAGNITUDE :: 0x7fffffff

// Also the bits of the exponent
@(private = "file")
INFINITY :: 0x7f800000

@(private = "file")
FRACTION :: 0x007fffff

// Set in the quiet NaNs
@(private = "file")
QUIET :: 0x00400000

// The parts of binary16 numbers.
@(private = "file")
HALF_SIGN :: 0x8000

@(private = "file")
HALF_MAGNITUDE :: 0x7fff

@(private = "file")
HALF_INFINITY :: 0x7c00

@(private = "file")
HALF_QUIET :: 0x0200

// The smallest normal number of binary16 as binary32
@(private = "file")
SMALLEST_NORMAL_HALF :: 0x38800000

// Bits 8 and 9 and the lowest byte of the fraction of a binary16 NaN
@(private = "file")
NAN_UPPER_PAYLOAD :: 0x300

@(private = "file")
NAN_LOWER_PAYLOAD :: 0xff

@(private = "file")
DOUBLE_BIAS :: 1023

@(private = "file")
DOUBLE_FRACTION_BITS :: 52

// Results which are not a number, each for another reason.
@(private = "file")
QUIET_NAN :: 0x7fc00000

@(private = "file")
ADDITION_NAN :: 0x7fc00001

@(private = "file")
MULTIPLICATION_NAN :: 0x7fc00002

@(private = "file")
SQUARE_ROOT_NAN :: 0x7fc00004

@(private = "file")
DIVISION_NAN :: 0x7fc00008

@(private = "file")
masked :: proc "contextless" (x: ^il.Pure, mask: u32) -> ^il.Pure {
	return il_logand(x, il_u32(u64(mask)))
}

@(private = "file")
mode_value :: proc "contextless" (mode: util.Float_Rounding_Mode) -> ^il.Pure {
	return il_u32(u64(mode))
}

// Returns the rounding mode of the PSW as a value of util.Float_Rounding_Mode.
@(private = "file")
rounding_mode :: proc "contextless" () -> ^il.Pure {
	is_mode :: proc "contextless" (mode: u64) -> ^il.Pure {
		return il_eq(il_varlp("rm"), il_u32(mode << 24))
	}
	mode := il_ite(is_mode(2), mode_value(.Down), mode_value(.To_Zero))
	mode = il_ite(is_mode(1), mode_value(.Up), mode)
	mode = il_ite(il_is_zero(il_varlp("rm")), mode_value(.Nearest_Even), mode)
	return il_let("rm", masked(il_varg("PSW"), TRICORE_PSW_ROUNDING), mode)
}

@(private = "file")
is_nan :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_ugt(masked(x, MAGNITUDE), il_u32(INFINITY))
}

@(private = "file")
is_signaling_nan :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_and(is_nan(x), il_is_zero(masked(il_dup(x), QUIET)))
}

@(private = "file")
is_infinite :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_eq(masked(x, MAGNITUDE), il_u32(INFINITY))
}

@(private = "file")
is_zero :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_is_zero(masked(x, MAGNITUDE))
}

@(private = "file")
is_denormal :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_and(il_is_zero(masked(x, INFINITY)), il_non_zero(masked(il_dup(x), FRACTION)))
}

// The FPU treats denormal numbers as zeros with the same sign.
@(private = "file")
without_denormal :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	return il_ite(il_is_zero(masked(x, INFINITY)), masked(il_dup(x), SIGN), il_dup(x))
}

// Whether the calculation of a number had an exception.
@(private = "file")
had_exception :: proc "contextless" (exception: util.Float_Exception, name: cstring) -> ^il.Pure {
	// The operation takes the bit of the exception and not its index.
	return il_fexcept(transmute(util.Float_Exception)util.Float_Exceptions{exception}, il_varl(name))
}

// Sets the exception flags. Those in the PSW are only ever set, except the one for
// some exception.
@(private = "file")
set_flags :: proc "contextless" (flags: Flags) -> ^il.Effect {
	effect: ^il.Effect
	bits: ^il.Pure
	for value, flag in flags {
		if value == nil {
			continue
		}
		effect = tricore_then(effect, il_setg(FLAG_NAMES[flag], value))
		x := il_ite(il_varg(FLAG_NAMES[flag]), il_u32(u64(PSW_SOME_EXCEPTION | FLAG_BITS[flag])), il_u32(0))
		bits = il_logor(bits, x) if bits != nil else x
	}
	return tricore_then(effect, tricore_set_bits("PSW", PSW_SOME_EXCEPTION, bits))
}

// Whether the rounded result with the local variables "result" and "bits" is too small.
@(private = "file")
is_underflow :: proc "contextless" () -> ^il.Pure {
	lost := il_or(il_non_zero(masked(il_varl("bits"), FRACTION)), had_exception(.Inexact, "result"))
	return il_and(il_is_zero(masked(il_varl("bits"), INFINITY)), lost)
}

// Sets the flags and the destination from the rounded result in the local variable
// "result", which was calculated from the given number of sources without denormal
// numbers. Denormal results are zeros. invalid_result is for operands with which the
// operation is not possible.
@(private = "file")
finish :: proc "contextless" (
	l: ^Tricore_Lifter,
	sources: int,
	invalid_result: ^il.Pure,
	is_division := false,
) -> ^il.Effect {
	has_nan := is_nan(tricore_value(l, 1))
	is_signaling := is_signaling_nan(tricore_value(l, 1))
	for i in 2 ..= sources {
		has_nan = il_or(has_nan, is_nan(tricore_value(l, i)))
		is_signaling = il_or(is_signaling, is_signaling_nan(tricore_value(l, i)))
	}
	flags := Flags {
		.Invalid          = il_or(il_varl("invalid"), is_signaling),
		.Overflow         = had_exception(.Overflow, "result"),
		.Division_By_Zero = had_exception(.Division_By_Zero, "result") if is_division else nil,
		.Underflow        = il_varl("underflow"),
		.Inexact          = il_or(il_varl("underflow"), had_exception(.Inexact, "result")),
	}
	result := il_ite(il_varl("underflow"), masked(il_varl("bits"), SIGN), il_varl("bits"))
	result = il_ite(il_varl("invalid"), invalid_result, result)
	result = il_ite(il_varl("nan"), il_u32(QUIET_NAN), result)
	return il_seq(
		il_setl("bits", il_f2bv(il_varl("result"))),
		il_setl("nan", has_nan),
		il_setl("invalid", il_and(il_inv(il_varl("nan")), is_nan(il_varl("bits")))),
		il_setl("underflow", is_underflow()),
		set_flags(flags),
		tricore_write(l, 0, result),
	)
}

@(private = "file")
number :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> ^il.Pure {
	return il_floatv32(without_denormal(tricore_value(l, index)))
}

@(private = "file")
lift_addition :: proc "contextless" (l: ^Tricore_Lifter, subtract: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	a, b := number(l, 1), number(l, 2)
	mode := rounding_mode()
	result := il_fsub_dyn_rmode(mode, a, b) if subtract else il_fadd_dyn_rmode(mode, a, b)
	return il_seq(il_setl("result", result), finish(l, 2, il_u32(ADDITION_NAN)))
}

@(private = "file")
lift_multiplication :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	result := il_fmul_dyn_rmode(rounding_mode(), number(l, 1), number(l, 2))
	return il_seq(il_setl("result", result), finish(l, 2, il_u32(MULTIPLICATION_NAN)))
}

@(private = "file")
lift_division :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	result := il_fdiv_dyn_rmode(rounding_mode(), number(l, 1), number(l, 2))
	return il_seq(il_setl("result", result), finish(l, 2, il_u32(DIVISION_NAN), true))
}

// `madd.f` and `msub.f`: D[d] + D[a] * D[b] or D[d] - D[a] * D[b], which is rounded once.
@(private = "file")
lift_multiply_add :: proc "contextless" (l: ^Tricore_Lifter, subtract: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rrrr") {
		return nil
	}
	a := number(l, 2)
	if subtract {
		a = il_fneg(a)
	}
	is_impossible := il_or(
		il_and(is_infinite(tricore_value(l, 2)), is_zero(without_denormal(tricore_value(l, 3)))),
		il_and(is_zero(without_denormal(tricore_value(l, 2))), is_infinite(tricore_value(l, 3))),
	)
	invalid_result := il_ite(il_varl("impossible"), il_u32(MULTIPLICATION_NAN), il_u32(ADDITION_NAN))
	return il_seq(
		il_setl("result", il_fmad_dyn_rmode(rounding_mode(), a, number(l, 3), number(l, 1))),
		il_setl("impossible", is_impossible),
		finish(l, 3, invalid_result),
	)
}

// `cmp.f`: a bit for each of: less, equal, greater, unordered and for both operands denormal.
@(private = "file")
lift_comparison :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	ordered :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
		return il_and(il_inv(il_varl("nan")), x)
	}
	conditions := [?]^il.Pure {
		ordered(il_flt(il_varl("a"), il_varl("b"))),
		ordered(il_feq(il_varl("a"), il_varl("b"))),
		ordered(il_fgt(il_varl("a"), il_varl("b"))),
		il_varl("nan"),
		is_denormal(tricore_value(l, 1)),
		is_denormal(tricore_value(l, 2)),
	}
	bits := il_u32(0)
	for condition, i in conditions {
		bits = il_logor(bits, il_ite(condition, il_u32(1 << u32(i)), il_u32(0)))
	}
	is_invalid := il_or(is_signaling_nan(tricore_value(l, 1)), is_signaling_nan(tricore_value(l, 2)))
	return il_seq(
		il_setl("a", il_floatv32(tricore_value(l, 1))),
		il_setl("b", il_floatv32(tricore_value(l, 2))),
		il_setl("nan", il_or(is_nan(tricore_value(l, 1)), is_nan(tricore_value(l, 2)))),
		set_flags(#partial{.Invalid = is_invalid}),
		tricore_write(l, 0, bits),
	)
}

// `qseed.f`: an approximation of the inverse square root.
@(private = "file")
lift_inverse_square_root :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	root := il_fsqrt(.Nearest_Even, il_floatv32(il_varl("a")))
	result := il_f2bv(il_fdiv(.Nearest_Even, il_f32(1), root))
	result = il_ite(il_msb(il_varl("a")), il_u32(SQUARE_ROOT_NAN), result)
	result = il_ite(is_zero(il_varl("a")), il_logor(il_varl("a"), il_u32(INFINITY)), result)
	result = il_ite(is_nan(tricore_value(l, 1)), il_u32(QUIET_NAN), result)
	is_invalid := il_or(
		is_signaling_nan(tricore_value(l, 1)),
		il_eq(il_varl("result"), il_u32(SQUARE_ROOT_NAN)),
	)
	return il_seq(
		il_setl("a", without_denormal(tricore_value(l, 1))),
		il_setl("result", result),
		set_flags(#partial{.Invalid = is_invalid}),
		tricore_write(l, 0, il_varl("result")),
	)
}

// Returns 2^(exponent + count) or 2^(exponent - count) as binary64. The count is a
// signed number with 9 bits.
@(private = "file")
power_of_two :: proc "contextless" (exponent: i32, is_negative: bool, count: ^il.Pure) -> ^il.Pure {
	offset := il_signed(TRICORE_DOUBLE_WORD_BITS, il_unsigned(9, count))
	biased := il_u64(u64(DOUBLE_BIAS + exponent))
	sum := il_sub(biased, offset) if is_negative else il_add(biased, offset)
	return il_floatv64(il_shiftl0(sum, il_u8(DOUBLE_FRACTION_BITS)))
}

@(private = "file")
Conversion :: struct {
	is_signed:   bool,
	// The result is a fraction with 31 bits, whose exponent is decreased by operand 2
	is_fraction: bool,
	// Always round towards zero
	to_zero:     bool,
}

// `ftoi`, `ftou`, `ftoq31` and the variants which always round towards zero.
@(private = "file")
lift_to_integer :: proc "contextless" (l: ^Tricore_Lifter, conversion: Conversion) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr" if conversion.is_fraction else "rr") {
		return nil
	}
	x := il_fconvert(.Binary64, .Nearest_Even, number(l, 1))
	if conversion.is_fraction {
		x = il_fmul(.Nearest_Even, x, power_of_two(31, true, tricore_value(l, 2)))
	}
	mode := mode_value(.To_Zero) if conversion.to_zero else rounding_mode()
	lowest, highest: i64
	rounded, back: ^il.Pure
	if conversion.is_signed {
		lowest, highest = i64(min(i32)), i64(max(i32))
		rounded = il_f2sint_dyn_rmode(TRICORE_WORD_BITS, mode, il_varl("x"))
		back = il_sint2f(.Binary64, .Nearest_Even, il_varl("result"))
	} else {
		lowest, highest = 0, i64(max(u32))
		rounded = il_f2int_dyn_rmode(TRICORE_WORD_BITS, mode, il_varl("x"))
		back = il_int2f(.Binary64, .Nearest_Even, il_varl("result"))
	}
	result := il_ite(il_varl("below"), il_u32(u64(u32(lowest))), rounded)
	result = il_ite(il_varl("above"), il_u32(u64(u32(highest))), result)
	result = il_ite(il_varl("nan"), il_u32(0), result)
	is_above := il_fgt(il_varl("x"), il_f64(f64(highest)))
	is_below := il_flt(il_varl("x"), il_f64(f64(lowest)))
	flags := Flags {
		.Invalid          = il_or(il_varl("nan"), il_or(il_varl("above"), il_varl("below"))),
		.Overflow         = nil,
		.Division_By_Zero = nil,
		.Underflow        = nil,
		.Inexact          = il_and(il_inv(il_varg("set_FI")), il_fne(il_varl("x"), back)),
	}
	return il_seq(
		il_setl("nan", is_nan(tricore_value(l, 1))),
		il_setl("x", x),
		il_setl("above", il_and(il_inv(il_varl("nan")), is_above)),
		il_setl("below", il_and(il_inv(il_varl("nan")), is_below)),
		il_setl("result", result),
		set_flags(flags),
		tricore_write(l, 0, il_varl("result")),
	)
}

// `itof` and `utof`.
@(private = "file")
lift_from_integer :: proc "contextless" (l: ^Tricore_Lifter, is_signed: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	x := tricore_value(l, 1)
	mode := rounding_mode()
	result := il_sint2f_dyn_rmode(.Binary32, mode, x) if is_signed else il_int2f_dyn_rmode(.Binary32, mode, x)
	return il_seq(
		il_setl("result", result),
		set_flags(#partial{.Inexact = had_exception(.Inexact, "result")}),
		tricore_write(l, 0, il_f2bv(il_varl("result"))),
	)
}

// `q31tof`: a fraction with 31 bits, whose exponent is increased by operand 2.
@(private = "file")
lift_from_fraction :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	x := il_fmul(
		.Nearest_Even,
		il_sint2f(.Binary64, .Nearest_Even, tricore_value(l, 1)),
		power_of_two(-31, false, tricore_value(l, 2)),
	)
	flags := #partial Flags {
		.Underflow = il_varl("underflow"),
		.Inexact   = il_or(il_varl("underflow"), had_exception(.Inexact, "result")),
	}
	return il_seq(
		il_setl("result", il_fconvert_dyn_rmode(.Binary32, rounding_mode(), x)),
		il_setl("bits", il_f2bv(il_varl("result"))),
		il_setl("underflow", is_underflow()),
		set_flags(flags),
		tricore_write(l, 0, without_denormal(il_varl("bits"))),
	)
}

// `ftohp`: binary32 to binary16. A NaN keeps its sign, the two upper bits and the
// lowest byte of the fraction.
@(private = "file")
lift_to_half :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	is_number :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
		return il_and(il_inv(il_varl("nan")), x)
	}
	sign := masked(il_shiftr0(tricore_value(l, 1), il_u8(16)), HALF_SIGN)
	payload := il_logor(
		masked(il_shiftr0(tricore_value(l, 1), il_u8(13)), NAN_UPPER_PAYLOAD),
		masked(tricore_value(l, 1), NAN_LOWER_PAYLOAD),
	)
	nan_bits := il_logor(
		il_logor(sign, il_u32(HALF_INFINITY)),
		il_ite(il_is_zero(il_varl("payload")), il_u32(0x100), il_varl("payload")),
	)
	is_small := il_ult(masked(tricore_value(l, 1), MAGNITUDE), il_u32(SMALLEST_NORMAL_HALF))
	flags := #partial Flags {
		.Invalid   = is_signaling_nan(tricore_value(l, 1)),
		.Overflow  = is_number(had_exception(.Overflow, "result")),
		.Underflow = is_number(il_and(had_exception(.Inexact, "result"), is_small)),
		.Inexact   = is_number(had_exception(.Inexact, "result")),
	}
	bits := il_unsigned(TRICORE_WORD_BITS, il_f2bv(il_varl("result")))
	return il_seq(
		il_setl("nan", is_nan(tricore_value(l, 1))),
		il_setl("payload", payload),
		il_setl("result", il_fconvert_dyn_rmode(.Binary16, rounding_mode(), number(l, 1))),
		set_flags(flags),
		tricore_write(l, 0, il_ite(il_varl("nan"), nan_bits, bits)),
	)
}

// `hptof`: binary16 to binary32, which is always exact. The bits of a NaN are moved
// like by `ftohp`.
@(private = "file")
lift_from_half :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	half :: proc "contextless" (mask: u32) -> ^il.Pure {
		return masked(il_varl("half"), mask)
	}
	nan_bits := il_logor(
		il_logor(il_shiftl0(half(HALF_SIGN), il_u8(16)), il_u32(INFINITY)),
		il_logor(il_shiftl0(half(NAN_UPPER_PAYLOAD), il_u8(13)), half(NAN_LOWER_PAYLOAD)),
	)
	is_invalid := il_and(il_varl("nan"), il_is_zero(half(HALF_QUIET)))
	number := il_fconvert(.Binary32, .Nearest_Even, il_floatv16(il_unsigned(16, il_varl("half"))))
	return il_seq(
		il_setl("half", masked(tricore_value(l, 1), 0xffff)),
		il_setl("nan", il_ugt(half(HALF_MAGNITUDE), il_u32(HALF_INFINITY))),
		set_flags(#partial{.Invalid = is_invalid}),
		tricore_write(l, 0, il_ite(il_varl("nan"), nan_bits, il_f2bv(number))),
	)
}

// The biased exponents of binary32 numbers: that of infinities and NaNs, and that of 1.
@(private = "file")
EXPONENT_MAX :: 255

@(private = "file")
EXPONENT_BIAS :: 127

// `unpack`: the exponent without bias and the fraction with the leading one at bit 30.
@(private = "file")
lift_unpack :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "pr") {
		return nil
	}
	exponent := il_ite(il_is_zero(il_varl("fraction")), il_s32(-EXPONENT_BIAS), il_s32(1 - EXPONENT_BIAS))
	exponent = il_ite(
		il_non_zero(il_varl("exponent")),
		il_sub(il_varl("exponent"), il_u32(EXPONENT_BIAS)),
		exponent,
	)
	exponent = il_ite(il_eq(il_varl("exponent"), il_u32(EXPONENT_MAX)), il_u32(EXPONENT_MAX), exponent)
	is_normal := il_and(il_non_zero(il_varl("exponent")), il_ne(il_varl("exponent"), il_u32(EXPONENT_MAX)))
	fraction := il_ite(is_normal, il_logor(il_varl("fraction"), il_u32(1 << 30)), il_varl("fraction"))
	return il_seq(
		il_setl("exponent", masked(il_shiftr0(tricore_value(l, 1), il_u8(23)), EXPONENT_MAX)),
		il_setl("fraction", il_shiftl0(masked(tricore_value(l, 1), FRACTION), il_u8(7))),
		il_setg(tricore_low_name(l, 0), fraction),
		il_setg(tricore_high_name(l, 0), exponent),
	)
}

// `pack`: a number from an exponent without bias, a fraction with the leading one at
// bit 31 and the sign of the third operand.
@(private = "file")
lift_pack :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rpr") {
		return nil
	}
	fraction := tricore_low_name(l, 1)
	exponent := tricore_high_name(l, 1)
	shifted_fraction :: proc "contextless" (name: cstring) -> ^il.Pure {
		return masked(il_shiftr0(il_varg(name), il_u8(8)), FRACTION)
	}
	// Rounds to the nearest even number. The carry is set if bits were lost before.
	is_rounded := il_and(
		il_non_zero(masked(il_varg(fraction), 0x80)),
		il_or(il_non_zero(masked(il_varg(fraction), 0x17f)), tricore_any_bit("PSW", TRICORE_PSW_CARRY)),
	)
	biased := masked(il_add(il_varg(exponent), il_u32(EXPONENT_BIAS + 1)), EXPONENT_MAX)
	packed := il_logor(
		il_ite(il_varl("normal"), il_shiftl0(biased, il_u8(23)), il_u32(0)),
		shifted_fraction(fraction),
	)
	is_small := il_and(il_varl("normal"), il_sle(il_varg(exponent), il_s32(-EXPONENT_BIAS - 1)))
	bits := il_ite(
		il_or(is_small, il_is_zero(il_varg(fraction))),
		il_u32(0),
		masked(il_add(packed, tricore_bool_word(is_rounded)), MAGNITUDE),
	)
	is_large := il_and(il_varl("normal"), il_sge(il_varg(exponent), il_s32(EXPONENT_BIAS)))
	bits = il_ite(is_large, il_u32(INFINITY), bits)
	is_special := il_and(il_inv(il_varl("normal")), il_eq(il_varg(exponent), il_u32(EXPONENT_MAX)))
	bits = il_ite(is_special, il_logor(il_u32(INFINITY), shifted_fraction(fraction)), bits)
	return il_seq(
		il_setl("normal", il_msb(il_varg(fraction))),
		tricore_write(l, 0, il_logor(masked(tricore_value(l, 2), SIGN), bits)),
	)
}

// `updfl`: changes those of the upper bits of the PSW which are set in the second
// byte to the ones in the first byte.
@(private = "file")
lift_update_flags :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "r") {
		return nil
	}
	others := il_logand(il_varg("PSW"), il_lognot(il_varl("mask")))
	new_bits := il_logand(il_shiftl0(tricore_value(l, 0), il_u8(24)), il_varl("mask"))
	return il_seq(
		il_setl("mask", masked(il_shiftl0(tricore_value(l, 0), il_u8(16)), 0xff000000)),
		il_setg("PSW", il_logor(others, new_bits)),
	)
}

tricore_lift_float :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	switch l.instruction.id {
	case cs.TRICORE_INS_ADD_F:
		return lift_addition(l, false)
	case cs.TRICORE_INS_SUB_F:
		return lift_addition(l, true)
	case cs.TRICORE_INS_MUL_F:
		return lift_multiplication(l)
	case cs.TRICORE_INS_DIV_F:
		return lift_division(l)
	case cs.TRICORE_INS_MADD_F:
		return lift_multiply_add(l, false)
	case cs.TRICORE_INS_MSUB_F:
		return lift_multiply_add(l, true)
	case cs.TRICORE_INS_CMP_F:
		return lift_comparison(l)
	case cs.TRICORE_INS_QSEED_F:
		return lift_inverse_square_root(l)
	case cs.TRICORE_INS_FTOI:
		return lift_to_integer(l, {true, false, false})
	case cs.TRICORE_INS_FTOIZ:
		return lift_to_integer(l, {true, false, true})
	case cs.TRICORE_INS_FTOU:
		return lift_to_integer(l, {false, false, false})
	case cs.TRICORE_INS_FTOUZ:
		return lift_to_integer(l, {false, false, true})
	case cs.TRICORE_INS_FTOQ31:
		return lift_to_integer(l, {true, true, false})
	case cs.TRICORE_INS_FTOQ31Z:
		return lift_to_integer(l, {true, true, true})
	case cs.TRICORE_INS_ITOF:
		return lift_from_integer(l, true)
	case cs.TRICORE_INS_UTOF:
		return lift_from_integer(l, false)
	case cs.TRICORE_INS_Q31TOF:
		return lift_from_fraction(l)
	case cs.TRICORE_INS_FTOHP:
		return lift_to_half(l)
	case cs.TRICORE_INS_HPTOF:
		return lift_from_half(l)
	case cs.TRICORE_INS_PACK:
		return lift_pack(l)
	case cs.TRICORE_INS_UNPACK:
		return lift_unpack(l)
	case cs.TRICORE_INS_UPDFL:
		return lift_update_flags(l)
	}
	return nil
}
