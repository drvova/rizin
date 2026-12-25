// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the single-precision floating-point instructions of Xtensa. The registers
// have 64 bits, and the instructions use the lower 32 of them.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
SIGN_BIT :: 1 << 31
@(private = "file")
QUIET_BIT :: 1 << 22
@(private = "file")
FRACTION_BITS :: 23
@(private = "file")
EXPONENT_BITS :: 8
@(private = "file")
EXPONENT_BIAS :: 127

@(private = "file")
Compare :: proc "c" (x, y: ^il.Pure) -> ^il.Pure
@(private = "file")
Rounded_Binary :: proc "c" (mode, x, y: ^il.Pure) -> ^il.Pure

// The numbers of the bits of the status flags in FSR
@(private = "file")
Status_Flag :: enum u32 {
	Inexact   = 7,
	Underflow = 8,
	Overflow  = 9,
	Invalid   = 11,
}
@(private = "file")
Status_Flags :: bit_set[Status_Flag]

@(private = "file")
Flag_Exception :: struct {
	flag:      Status_Flag,
	exception: util.Float_Exceptions,
}

@(rodata, private = "file")
FLAG_EXCEPTIONS := [?]Flag_Exception {
	{.Invalid, {.Invalid_Operation}},
	{.Overflow, {.Overflow}},
	{.Underflow, {.Underflow}},
	{.Inexact, {.Inexact}},
}

@(rodata, private = "file")
CONSTANTS := [16]f32 {
	1 = 1,
	2 = 2,
	3 = 0.5,
}

@(private = "file")
flag_value :: proc "contextless" (flag: Status_Flag) -> ^il.Pure {
	return il_u32(1 << u32(flag))
}

@(private = "file")
read_float :: proc "contextless" (x: ^Xtensa_Instruction, index: u8) -> ^il.Pure {
	return il_floatv32(il_unsigned(32, xtensa_read(x, index)))
}

@(private = "file")
write_float :: proc "contextless" (x: ^Xtensa_Instruction, index: u8, value: ^il.Pure) -> ^il.Effect {
	return xtensa_write(x, index, il_unsigned(64, il_f2bv(value)))
}

// The rounding mode which FCR.RM selects
@(private = "file")
dynamic_mode :: proc "contextless" () -> ^il.Pure {
	mode_number :: proc "contextless" (mode: util.Float_Rounding_Mode) -> ^il.Pure {
		return il_u32(u64(mode))
	}
	RM_MASK :: 3
	mode := il_ite(il_eq(il_varlp("rm"), il_u32(2)), mode_number(.Up), mode_number(.Down))
	mode = il_ite(il_eq(il_varlp("rm"), il_u32(1)), mode_number(.To_Zero), mode)
	mode = il_ite(il_eq(il_varlp("rm"), il_u32(0)), mode_number(.Nearest_Even), mode)
	return il_let("rm", il_logand(il_varg("fcr"), il_u32(RM_MASK)), mode)
}

// Adds the exceptions of the local variable "fres" to the sticky status flags. An
// instruction can set only some of them.
@(private = "file")
update_flags :: proc "contextless" (flags: Status_Flags) -> ^il.Effect {
	status := il_varg("fsr")
	for entry in FLAG_EXCEPTIONS {
		if entry.flag in flags {
			// The operation has the bit of the exception instead of its position.
			is_raised := il_fexcept(transmute(util.Float_Exception)entry.exception, il_varl("fres"))
			status = il_logor(status, il_ite(is_raised, flag_value(entry.flag), il_u32(0)))
		}
	}
	return il_setg("fsr", status)
}

@(private = "file")
write_result :: proc "contextless" (x: ^Xtensa_Instruction, value: ^il.Pure, flags: Status_Flags) -> ^il.Effect {
	return il_seq(il_setl("fres", value), write_float(x, 0, il_varl("fres")), update_flags(flags))
}

@(private = "file")
rounded_binary :: proc "contextless" (
	x: ^Xtensa_Instruction,
	operation: Rounded_Binary,
	flags: Status_Flags,
) -> ^il.Effect {
	return write_result(x, operation(dynamic_mode(), read_float(x, 1), read_float(x, 2)), flags)
}

// FR[r] + FR[s] * FR[t] without an intermediate rounding
@(private = "file")
fused_multiply_add :: proc "contextless" (x: ^Xtensa_Instruction, mode: ^il.Pure, negate := false) -> ^il.Pure {
	factor := read_float(x, 1)
	return il_fmad_dyn_rmode(mode, il_fneg(factor) if negate else factor, read_float(x, 2), read_float(x, 0))
}

// Applies the operation to the exponents, and an exclusive or to the signs. The
// sign and exponent of the second operand begin at other bits for addexpm.s.
@(private = "file")
add_exponents :: proc "contextless" (x: ^Xtensa_Instruction, second_sign, second_exponent: u64) -> ^il.Effect {
	field :: proc "contextless" (x: ^Xtensa_Instruction, index: u8, start, length: u64) -> ^il.Pure {
		return il_extract64(xtensa_read(x, index), il_u64(start), il_u32(length))
	}
	SIGN :: FRACTION_BITS + EXPONENT_BITS
	sign := il_logxor(field(x, 0, SIGN, 1), field(x, 1, second_sign, 1))
	exponent := il_sub(
		il_add(field(x, 0, FRACTION_BITS, EXPONENT_BITS), field(x, 1, second_exponent, EXPONENT_BITS)),
		il_u64(EXPONENT_BIAS),
	)
	return il_seq(
		il_setl("FRr", il_deposit64(xtensa_read(x, 0), il_u64(SIGN), il_u32(1), sign)),
		il_setl("FRr", il_deposit64(il_varl("FRr"), il_u64(FRACTION_BITS), il_u32(EXPONENT_BITS), exponent)),
		xtensa_write(x, 0, il_varl("FRr")),
	)
}

// Converts the register FR[s] * 2^t to an integer with the saturation of the
// instructions. The range is that of u32 for the positive values of an unsigned
// conversion, but still that of i32 for the negative ones.
@(private = "file")
to_integer :: proc "contextless" (
	x: ^Xtensa_Instruction,
	mode: util.Float_Rounding_Mode,
	is_unsigned := false,
) -> ^il.Effect {
	limit: f32 = 1 << 32 if is_unsigned else 1 << 31
	maximum := u64(max(u32)) if is_unsigned else u64(max(i32))
	scale := f32(i32(1) << uint(xtensa_immediate(x, 2)))
	is_high := il_or(il_is_fnan(il_varl("fs")), il_fge(il_varl("fres"), il_f32(limit)))
	is_low := il_and(il_inv(il_varl("high")), il_flt(il_varl("fres"), il_f32(f32(min(i32)))))
	value := il_ite(il_varl("low"), il_u32(SIGN_BIT), il_f2sint(32, mode, il_varl("fs")))
	is_exact := il_feq(il_varl("fs"), il_varl("fres"))
	flag := il_ite(
		il_or(il_varl("high"), il_varl("low")),
		flag_value(.Invalid),
		il_ite(is_exact, il_u32(0), flag_value(.Inexact)),
	)
	return il_seq(
		il_setl("fs", il_fmul(.Nearest_Even, read_float(x, 1), il_f32(scale))),
		il_setl("fres", il_fround(mode, il_varl("fs"))),
		il_setl("high", is_high),
		il_setl("low", is_low),
		xtensa_write(x, 0, il_ite(il_varl("high"), il_u32(maximum), value)),
		il_setg("fsr", il_logor(il_varg("fsr"), flag)),
	)
}

// Converts an integer to a float and divides it by 2^t, which is exact.
@(private = "file")
from_integer :: proc "contextless" (x: ^Xtensa_Instruction, value: ^il.Pure) -> ^il.Effect {
	scale := 1 / f32(i32(1) << uint(xtensa_immediate(x, 2)))
	return il_seq(
		il_setl("fres", value),
		write_float(x, 0, il_fmul(.Nearest_Even, il_varl("fres"), il_f32(scale))),
		update_flags({.Inexact}),
	)
}

// Sets the local variables of the instructions that begin a sequence for a division
// or square root.
//
// "fs" gets the bits of the register, normalized if it is denormal. The scale 2^24
// is a power of 4, so it does not change the result of narrowing the exponent range
// to 1.0 <= |x| < 4.0. "odd" gets the lowest bit of the biased exponent: 1 if the
// narrowed value is below 2.0.
@(private = "file")
narrow_exponent :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	exponent := il_extract32(il_varl("fs"), il_u32(FRACTION_BITS), il_u32(EXPONENT_BITS))
	normalized := il_fmul(.Nearest_Even, il_floatv32(il_varl("fs")), il_f32(1 << 24))
	return il_seq(
		il_setl("fs", il_unsigned(32, xtensa_read(x, 1))),
		il_branch(il_is_zero(exponent), il_setl("fs", il_f2bv(normalized)), il_nop()),
		il_setl("odd", il_extract32(il_varl("fs"), il_u32(FRACTION_BITS), il_u32(1))),
	)
}

@(private = "file")
write_parts :: proc "contextless" (x: ^Xtensa_Instruction, sign, exponent, fraction: ^il.Pure) -> ^il.Effect {
	magnitude := il_logor(il_shiftl0(exponent, il_u32(FRACTION_BITS)), fraction)
	return xtensa_write(x, 0, il_unsigned(64, il_logor(sign, magnitude)))
}

// The approximation of the reciprocal is a table lookup with the upper 7 bits of the
// fraction, see the section about divide and square root sequences in the ISA
// summary:
// https://www.cadence.com/content/dam/cadence-www/global/en_US/documents/tools/silicon-solutions/compute-ip/isa-summary.pdf
//
// The entry i is 2^16 / (2 * i + 257), rounded to the nearest, except for the last
// one, which is 129. It has 8 bits with the hidden one.
@(private = "file")
approximate_reciprocal :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	INDEX_BITS :: 7
	LAST :: 1 << INDEX_BITS - 1
	POSITION :: FRACTION_BITS - INDEX_BITS
	dividend := il_add(il_varl("i"), il_u32(1 << 16 + 128))
	divisor := il_add(il_shiftl0(il_varl("i"), il_u32(1)), il_u32(257))
	return il_seq(
		narrow_exponent(x),
		il_setl("i", il_extract32(il_varl("fs"), il_u32(POSITION), il_u32(INDEX_BITS))),
		il_setl("q", il_div(dividend, divisor)),
		il_setl("q", il_ite(il_eq(il_varl("i"), il_u32(LAST)), il_u32(129), il_varl("q"))),
		write_parts(
			x,
			il_logand(il_varl("fs"), il_u32(SIGN_BIT)),
			il_add(il_varl("odd"), il_u32(EXPONENT_BIAS - 2)),
			il_shiftl0(il_logand(il_varl("q"), il_u32(LAST)), il_u32(POSITION)),
		),
	)
}

// The negated value with the narrowed exponent
@(private = "file")
negate_narrowed :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	sign := il_logxor(il_logand(il_varl("fs"), il_u32(SIGN_BIT)), il_u32(SIGN_BIT))
	return il_seq(
		narrow_exponent(x),
		il_setl("rs31", sign),
		write_parts(
			x,
			il_varl("rs31"),
			il_sub(il_u32(EXPONENT_BIAS + 1), il_varl("odd")),
			il_extract32(il_varl("fs"), il_u32(0), il_u32(FRACTION_BITS)),
		),
	)
}

@(private = "file")
is_signaling_nan :: proc "contextless" (name: cstring) -> ^il.Pure {
	quiet_bit := il_logand(il_f2bv(il_varl(name)), il_u32(QUIET_BIT))
	return il_and(il_is_fnan(il_varl(name)), il_is_zero(quiet_bit))
}

// The result is `is_unordered` if one of the operands is a NaN, and without a
// comparison it is false for the others. Only signaling NaNs are invalid for a
// quiet instruction.
@(private = "file")
compare_floats :: proc "contextless" (
	x: ^Xtensa_Instruction,
	compare: Compare,
	is_unordered, is_quiet: bool,
) -> ^il.Effect {
	ordered := compare(il_varl("fs"), il_varl("ft")) if compare != nil else il_false()
	unordered := il_true() if is_unordered else il_false()
	is_invalid := il_or(is_signaling_nan("fs"), is_signaling_nan("ft")) if is_quiet else il_varl("un")
	return il_seq(
		il_setl("fs", read_float(x, 1)),
		il_setl("ft", read_float(x, 2)),
		il_setl("un", il_or(il_is_fnan(il_varl("fs")), il_is_fnan(il_varl("ft")))),
		xtensa_write(x, 0, il_ite(il_varl("un"), unordered, ordered)),
		il_setg("fsr", il_logor(il_varg("fsr"), il_ite(is_invalid, flag_value(.Invalid), il_u32(0)))),
	)
}

@(private = "file")
lift_comparison :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_OEQ_S:
		return compare_floats(x, il_feq, false, true)
	case cs.XTENSA_INS_OLE_S:
		return compare_floats(x, il_fle, false, false)
	case cs.XTENSA_INS_OLT_S:
		return compare_floats(x, il_flt, false, false)
	case cs.XTENSA_INS_UEQ_S:
		return compare_floats(x, il_feq, true, true)
	case cs.XTENSA_INS_ULE_S:
		return compare_floats(x, il_fle, true, true)
	case cs.XTENSA_INS_ULT_S:
		return compare_floats(x, il_flt, true, true)
	case cs.XTENSA_INS_UN_S:
		return compare_floats(x, nil, true, true)
	}
	return nil
}

@(private = "file")
lift_arithmetic :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_ABS_S:
		return write_float(x, 0, il_fabs(read_float(x, 1)))
	case cs.XTENSA_INS_NEG_S:
		return write_float(x, 0, il_fneg(read_float(x, 1)))
	case cs.XTENSA_INS_ADD_S:
		return rounded_binary(x, il_fadd_dyn_rmode, {.Invalid, .Overflow, .Inexact})
	case cs.XTENSA_INS_SUB_S:
		return rounded_binary(x, il_fsub_dyn_rmode, {.Invalid, .Overflow, .Inexact})
	case cs.XTENSA_INS_MUL_S:
		return rounded_binary(x, il_fmul_dyn_rmode, {.Invalid, .Overflow, .Underflow, .Inexact})
	case cs.XTENSA_INS_MADD_S:
		sum := fused_multiply_add(x, dynamic_mode())
		return write_result(x, sum, {.Invalid, .Overflow, .Underflow, .Inexact})
	case cs.XTENSA_INS_MSUB_S:
		difference := fused_multiply_add(x, dynamic_mode(), negate = true)
		return write_result(x, difference, {.Invalid, .Overflow, .Underflow, .Inexact})
	case cs.XTENSA_INS_MADDN_S:
		// Always rounds to the nearest and sets no flags.
		nearest := il_u32(u64(util.Float_Rounding_Mode.Nearest_Even))
		return write_float(x, 0, fused_multiply_add(x, nearest))
	case cs.XTENSA_INS_DIVN_S:
		return write_result(x, fused_multiply_add(x, dynamic_mode()), {.Overflow, .Underflow, .Inexact})
	case cs.XTENSA_INS_DIV0_S:
		return approximate_reciprocal(x)
	case cs.XTENSA_INS_NEXP01_S:
		return negate_narrowed(x)
	case cs.XTENSA_INS_ADDEXP_S:
		return add_exponents(x, 31, 23)
	case cs.XTENSA_INS_ADDEXPM_S:
		return add_exponents(x, 22, 14)
	}
	return nil
}

@(private = "file")
lift_conversion :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_CEIL_S:
		return to_integer(x, .Up)
	case cs.XTENSA_INS_FLOOR_S:
		return to_integer(x, .Down)
	case cs.XTENSA_INS_ROUND_S:
		return to_integer(x, .Nearest_Even)
	case cs.XTENSA_INS_TRUNC_S:
		return to_integer(x, .To_Zero)
	case cs.XTENSA_INS_UTRUNC_S:
		return to_integer(x, .To_Zero, is_unsigned = true)
	case cs.XTENSA_INS_FLOAT_S:
		return from_integer(x, il_sint2f_dyn_rmode(.Binary32, dynamic_mode(), xtensa_read(x, 1)))
	case cs.XTENSA_INS_UFLOAT_S:
		return from_integer(x, il_int2f_dyn_rmode(.Binary32, dynamic_mode(), xtensa_read(x, 1)))
	}
	return nil
}

// The pointer is advanced after the access if there is an offset.
@(private = "file")
load :: proc "contextless" (x: ^Xtensa_Instruction, address: ^il.Pure, offset: ^il.Pure = nil) -> ^il.Effect {
	begin := il_setl("vAddr", address)
	read := il_setl("memVal", il_loadw(32, il_varl("vAddr")))
	write := xtensa_write(x, 0, il_unsigned(64, il_varl("memVal")))
	if offset == nil {
		return il_seq(begin, read, write)
	}
	return il_seq(begin, read, write, xtensa_write(x, 1, il_add(il_varl("vAddr"), offset)))
}

@(private = "file")
store :: proc "contextless" (x: ^Xtensa_Instruction, address: ^il.Pure, offset: ^il.Pure = nil) -> ^il.Effect {
	begin := il_setl("vAddr", address)
	write := il_storew(il_varl("vAddr"), il_unsigned(32, xtensa_read(x, 0)))
	if offset == nil {
		return il_seq(begin, write)
	}
	return il_seq(begin, write, xtensa_write(x, 1, il_add(il_varl("vAddr"), offset)))
}

// The instructions which move values without a conversion
@(private = "file")
lift_transfer :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_CONST_S:
		return write_float(x, 0, il_f32(CONSTANTS[xtensa_immediate(x, 1) & 15]))
	case cs.XTENSA_INS_RFR:
		return xtensa_write(x, 0, il_unsigned(32, xtensa_read(x, 1)))
	case cs.XTENSA_INS_WFR:
		return xtensa_write(x, 0, il_unsigned(64, xtensa_read(x, 1)))
	case cs.XTENSA_INS_LSI:
		return load(x, xtensa_memory_address(x, 1))
	case cs.XTENSA_INS_LSX:
		return load(x, il_add(xtensa_read(x, 1), xtensa_read(x, 2)))
	case cs.XTENSA_INS_LSIP:
		return load(x, xtensa_read(x, 1), xtensa_constant(x, 2))
	case cs.XTENSA_INS_LSXP:
		return load(x, xtensa_read(x, 1), xtensa_read(x, 2))
	case cs.XTENSA_INS_SSI:
		return store(x, xtensa_memory_address(x, 1))
	case cs.XTENSA_INS_SSX:
		return store(x, il_add(xtensa_read(x, 1), xtensa_read(x, 2)))
	case cs.XTENSA_INS_SSIP:
		return store(x, xtensa_read(x, 1), xtensa_constant(x, 2))
	case cs.XTENSA_INS_SSXP:
		return store(x, xtensa_read(x, 1), xtensa_read(x, 2))
	}
	return nil
}

xtensa_lift_float :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	lifters := [?]proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
		lift_transfer,
		lift_arithmetic,
		lift_comparison,
		lift_conversion,
	}
	for lift in lifters {
		if effect := lift(x); effect != nil {
			return effect
		}
	}
	return nil
}
