// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", rodata)
ROUNDING_MODES := [5]Softfloat_Rounding_Mode{.Nearest_Even, .Nearest_Away, .Up, .Down, .To_Zero}

@(private = "file")
set_rounding_mode :: #force_inline proc "contextless" (mode: Float_Rounding_Mode) -> bool {
	if u32(mode) >= len(ROUNDING_MODES) {
		return false
	}
	softfloat_roundingMode = ROUNDING_MODES[u32(mode)]
	return true
}

// Get and clear the exceptions of the last SoftFloat operations.
@(private = "file")
take_exceptions :: #force_inline proc "contextless" () -> (exceptions: Float_Exceptions) {
	flags := softfloat_exceptionFlags
	softfloat_exceptionFlags = {}
	if .Inexact in flags {
		exceptions += {.Inexact}
	}
	if .Underflow in flags {
		exceptions += {.Underflow}
	}
	if .Overflow in flags {
		exceptions += {.Overflow}
	}
	if .Infinite in flags {
		exceptions += {.Division_By_Zero}
	}
	if .Invalid in flags {
		exceptions += {.Invalid_Operation}
	}
	return
}

@(private = "file")
report_operation :: #force_no_inline proc "contextless" (name: cstring, format: Float_Format) {
	rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"float: %s operation unimplemented for format %d\n",
		name,
		c.int(format),
	)
}

@(private = "file")
Unary16 :: proc "c" (a: Softfloat16) -> Softfloat16
@(private = "file")
Unary32 :: proc "c" (a: Softfloat32) -> Softfloat32
@(private = "file")
Unary64 :: proc "c" (a: Softfloat64) -> Softfloat64
@(private = "file")
Unary80 :: proc "c" (a: Softfloat80) -> Softfloat80
@(private = "file")
Unary128 :: proc "c" (a: Softfloat128) -> Softfloat128

@(private = "file")
Binary16 :: proc "c" (a, b: Softfloat16) -> Softfloat16
@(private = "file")
Binary32 :: proc "c" (a, b: Softfloat32) -> Softfloat32
@(private = "file")
Binary64 :: proc "c" (a, b: Softfloat64) -> Softfloat64
@(private = "file")
Binary80 :: proc "c" (a, b: Softfloat80) -> Softfloat80
@(private = "file")
Binary128 :: proc "c" (a, b: Softfloat128) -> Softfloat128

// Both floats must have the same format.
@(private = "file")
binary_operation :: #force_inline proc "contextless" (
	left, right: ^Float,
	mode: Float_Rounding_Mode,
	name: cstring,
	operation16: Binary16,
	operation32: Binary32,
	operation64: Binary64,
	operation80: Binary80,
	operation128: Binary128,
) -> ^Float {
	if !set_rounding_mode(mode) {
		return nil
	}
	a, b := float_load(left.bits), float_load(right.bits)
	result: u128
	#partial switch left.format {
	case .Binary16:
		result = u128(operation16({u16(a)}, {u16(b)}).v)
	case .Binary32:
		result = u128(operation32({u32(a)}, {u32(b)}).v)
	case .Binary64:
		result = u128(operation64({u64(a)}, {u64(b)}).v)
	case .Binary80:
		result = softfloat80_bits(operation80(softfloat80(a), softfloat80(b)))
	case .Binary128:
		result = softfloat128_bits(operation128(softfloat128(a), softfloat128(b)))
	case:
		report_operation(name, left.format)
		return nil
	}
	return float_new(left.format, result, take_exceptions())
}

@(export)
rz_float_add_ieee_bin :: proc "c" (left, right: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(left != nil && right != nil && left.format == right.format) {
		return nil
	}
	return binary_operation(left, right, mode, "ADD", f16_add, f32_add, f64_add, extF80_add, f128_add)
}

@(export)
rz_float_sub_ieee_bin :: proc "c" (left, right: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(left != nil && right != nil && left.format == right.format) {
		return nil
	}
	return binary_operation(left, right, mode, "SUB", f16_sub, f32_sub, f64_sub, extF80_sub, f128_sub)
}

@(export)
rz_float_mul_ieee_bin :: proc "c" (left, right: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(left != nil && right != nil && left.format == right.format) {
		return nil
	}
	return binary_operation(left, right, mode, "MUL", f16_mul, f32_mul, f64_mul, extF80_mul, f128_mul)
}

@(export)
rz_float_div_ieee_bin :: proc "c" (left, right: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(left != nil && right != nil && left.format == right.format) {
		return nil
	}
	return binary_operation(left, right, mode, "DIV", f16_div, f32_div, f64_div, extF80_div, f128_div)
}

// Returns left - right * n, where n is the integer nearest to left / right, or
// the even one if there are two. The result is exact, mode only must be valid.
@(export)
rz_float_rem_ieee_bin :: proc "c" (left, right: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(left != nil && right != nil && left.format == right.format) {
		return nil
	}
	return binary_operation(left, right, mode, "REM", f16_rem, f32_rem, f64_rem, extF80_rem, f128_rem)
}

// Returns the remainder with the sign of left, whose magnitude is less than the
// one of right. The result is exact.
@(export)
rz_float_mod_ieee_bin :: proc "c" (left, right: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(left != nil && right != nil && left.format == right.format) {
		return nil
	}
	remainder := rz_float_rem_ieee_bin(left, right, mode)
	if remainder == nil {
		return nil
	}
	negative := rz_float_is_negative(left)
	if rz_float_is_negative(remainder) == negative || rz_float_is_nan(remainder) {
		return remainder
	}
	if rz_float_is_zero(remainder) {
		rz_float_set_sign(remainder, negative)
		return remainder
	}
	// The quotient was rounded away from zero, so go back by one step.
	step := rz_float_abs(right)
	if step == nil {
		rz_float_free(remainder)
		return nil
	}
	rz_float_set_sign(step, negative)
	// The exact result is representable in binary80, but not always with a
	// reduced rounding precision.
	precision := extF80_roundingPrecision
	extF80_roundingPrecision = u8(Float_Precision.Binary80)
	result := rz_float_add_ieee_bin(remainder, step, mode)
	extF80_roundingPrecision = precision
	rz_float_free(step)
	rz_float_free(remainder)
	return result
}

// SoftFloat has no operation for binary80. The product of two 64-bit significands
// needs up to 128 bits while binary128 carries only 113, so f128_mulAdd() and a
// conversion would round twice. The intermediate result is therefore rounded to
// odd, which keeps enough information for the last rounding to be correct.
@(private = "file")
f80_fused_multiply_add :: proc "contextless" (a, b, c: Softfloat80) -> Softfloat80 {
	x, y, z := extF80_to_f128(a), extF80_to_f128(b), extF80_to_f128(c)
	mode := softfloat_roundingMode
	accumulated := softfloat_exceptionFlags
	softfloat_exceptionFlags = {}
	softfloat_roundingMode = .To_Zero
	defer softfloat_roundingMode = mode

	EXPONENT :: 0x7fff << 48
	SIGN :: 1 << 63
	wide := f128_mulAdd(x, y, z)
	flags := softfloat_exceptionFlags
	if .Inexact not_in flags && wide.v[0] == 0 && wide.v[1] &~ SIGN == 0 {
		// The sign of an exact zero depends on the rounding mode.
		softfloat_exceptionFlags = {}
		softfloat_roundingMode = mode
		wide = f128_mulAdd(x, y, z)
		flags += softfloat_exceptionFlags
		softfloat_roundingMode = .To_Zero
	}
	if .Inexact in flags && wide.v[1] & EXPONENT != EXPONENT {
		wide.v[0] |= 1
	}
	// Only the last rounding decides about underflow.
	accumulated += flags - {.Underflow}

	softfloat_exceptionFlags = {}
	if extF80_roundingPrecision != u8(Float_Precision.Binary32) &&
	   extF80_roundingPrecision != u8(Float_Precision.Binary64) {
		softfloat_roundingMode = mode
		result := f128_to_extF80(wide)
		softfloat_exceptionFlags += accumulated
		return result
	}

	// f128_to_extF80() always rounds to full precision. Round to odd again, so
	// that extF80_add() can round to the reduced precision.
	result := f128_to_extF80(wide)
	flags = softfloat_exceptionFlags
	special := result.sign_exponent & 0x7fff == 0x7fff
	if .Inexact in flags && !special {
		result.significand |= 1
	}
	accumulated += flags - {.Underflow}
	softfloat_exceptionFlags = {}
	softfloat_roundingMode = mode
	if !special && (result.sign_exponent & 0x7fff != 0 || result.significand != 0) {
		result = extF80_add(result, {sign_exponent = result.sign_exponent & 0x8000})
	}
	softfloat_exceptionFlags += accumulated
	return result
}

// Returns a * b + c, which is rounded once.
@(export)
rz_float_fma_ieee_bin :: proc "c" (a, b, c: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(
		a != nil && b != nil && c != nil && a.format == b.format && b.format == c.format,
	) {
		return nil
	}
	if !set_rounding_mode(mode) {
		return nil
	}
	x, y, z := float_load(a.bits), float_load(b.bits), float_load(c.bits)
	result: u128
	#partial switch a.format {
	case .Binary16:
		result = u128(f16_mulAdd({u16(x)}, {u16(y)}, {u16(z)}).v)
	case .Binary32:
		result = u128(f32_mulAdd({u32(x)}, {u32(y)}, {u32(z)}).v)
	case .Binary64:
		result = u128(f64_mulAdd({u64(x)}, {u64(y)}, {u64(z)}).v)
	case .Binary80:
		result = softfloat80_bits(
			f80_fused_multiply_add(softfloat80(x), softfloat80(y), softfloat80(z)),
		)
	case .Binary128:
		result = softfloat128_bits(f128_mulAdd(softfloat128(x), softfloat128(y), softfloat128(z)))
	case:
		report_operation("FMA", a.format)
		return nil
	}
	return float_new(a.format, result, take_exceptions())
}

@(export)
rz_float_sqrt_ieee_bin :: proc "c" (f: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	if !set_rounding_mode(mode) {
		return nil
	}
	bits := float_load(f.bits)
	result: u128
	#partial switch f.format {
	case .Binary16:
		result = u128(f16_sqrt({u16(bits)}).v)
	case .Binary32:
		result = u128(f32_sqrt({u32(bits)}).v)
	case .Binary64:
		result = u128(f64_sqrt({u64(bits)}).v)
	case .Binary80:
		result = softfloat80_bits(extF80_sqrt(softfloat80(bits)))
	case .Binary128:
		result = softfloat128_bits(f128_sqrt(softfloat128(bits)))
	case:
		report_operation("SQRT", f.format)
		return nil
	}
	return float_new(f.format, result, take_exceptions())
}

@(export)
rz_float_add :: proc "c" (x, y: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_add_ieee_bin(x, y, mode)
}

@(export)
rz_float_sub :: proc "c" (x, y: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_sub_ieee_bin(x, y, mode)
}

@(export)
rz_float_mul :: proc "c" (x, y: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_mul_ieee_bin(x, y, mode)
}

@(export)
rz_float_div :: proc "c" (x, y: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_div_ieee_bin(x, y, mode)
}

@(export)
rz_float_rem :: proc "c" (x, y: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_rem_ieee_bin(x, y, mode)
}

@(export)
rz_float_mod :: proc "c" (x, y: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_mod_ieee_bin(x, y, mode)
}

@(export)
rz_float_fma :: proc "c" (a, b, c: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_fma_ieee_bin(a, b, c, mode)
}

@(export)
rz_float_sqrt :: proc "c" (f: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	return rz_float_sqrt_ieee_bin(f, mode)
}

// Round to an integral value of the same format. Does not report inexact results.
@(export)
rz_float_round_to_integral :: proc "c" (f: ^Float, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	if !set_rounding_mode(mode) {
		return nil
	}
	bits := float_load(f.bits)
	rounding := softfloat_roundingMode
	result: u128
	#partial switch f.format {
	case .Binary16:
		result = u128(f16_roundToInt({u16(bits)}, rounding, false).v)
	case .Binary32:
		result = u128(f32_roundToInt({u32(bits)}, rounding, false).v)
	case .Binary64:
		result = u128(f64_roundToInt({u64(bits)}, rounding, false).v)
	case .Binary80:
		result = softfloat80_bits(extF80_roundToInt(softfloat80(bits), rounding, false))
	case .Binary128:
		result = softfloat128_bits(f128_roundToInt(softfloat128(bits), rounding, false))
	case:
		report_operation("ROUND", f.format)
		return nil
	}
	return float_new(f.format, result, take_exceptions())
}

// Convert between two different formats. Every pair has its own function, because
// a second one would round twice or lose unusual encodings of binary80.
@(private = "file")
convert_bits :: proc "contextless" (bits: u128, from, to: Float_Format) -> (result: u128, ok: bool) {
	#partial switch from {
	case .Binary16:
		value := Softfloat16{u16(bits)}
		#partial switch to {
		case .Binary32:
			return u128(f16_to_f32(value).v), true
		case .Binary64:
			return u128(f16_to_f64(value).v), true
		case .Binary80:
			return softfloat80_bits(f16_to_extF80(value)), true
		case .Binary128:
			return softfloat128_bits(f16_to_f128(value)), true
		}
	case .Binary32:
		value := Softfloat32{u32(bits)}
		#partial switch to {
		case .Binary16:
			return u128(f32_to_f16(value).v), true
		case .Binary64:
			return u128(f32_to_f64(value).v), true
		case .Binary80:
			return softfloat80_bits(f32_to_extF80(value)), true
		case .Binary128:
			return softfloat128_bits(f32_to_f128(value)), true
		}
	case .Binary64:
		value := Softfloat64{u64(bits)}
		#partial switch to {
		case .Binary16:
			return u128(f64_to_f16(value).v), true
		case .Binary32:
			return u128(f64_to_f32(value).v), true
		case .Binary80:
			return softfloat80_bits(f64_to_extF80(value)), true
		case .Binary128:
			return softfloat128_bits(f64_to_f128(value)), true
		}
	case .Binary80:
		value := softfloat80(bits)
		#partial switch to {
		case .Binary16:
			return u128(extF80_to_f16(value).v), true
		case .Binary32:
			return u128(extF80_to_f32(value).v), true
		case .Binary64:
			return u128(extF80_to_f64(value).v), true
		case .Binary128:
			return softfloat128_bits(extF80_to_f128(value)), true
		}
	case .Binary128:
		value := softfloat128(bits)
		#partial switch to {
		case .Binary16:
			return u128(f128_to_f16(value).v), true
		case .Binary32:
			return u128(f128_to_f32(value).v), true
		case .Binary64:
			return u128(f128_to_f64(value).v), true
		case .Binary80:
			return softfloat80_bits(f128_to_extF80(value)), true
		}
	}
	return 0, false
}

// Convert a NaN. The sign and the most significant bits of the payload are kept,
// a signaling NaN becomes quiet and is reported as an invalid operation.
@(private = "file")
convert_nan :: proc "contextless" (
	f: ^Float,
	bits: u128,
	format: Float_Format,
	signaling: bool,
) -> ^Float {
	target := float_layout(format)
	if target.total == 0 {
		return nil
	}
	exceptions := f.exception
	if signaling {
		exceptions += {.Invalid_Operation}
	}
	quiet_bit := F80_QUIET_BIT if format == .Binary80 else u128(1) << (target.mantissa - 1)
	if f.format == .Binary80 && bits & F80_INTEGER_BIT == 0 {
		// This encoding is not valid and becomes the default NaN.
		integer_bit := F80_INTEGER_BIT if format == .Binary80 else 0
		default_nan := (float_mask(target.exponent + 1) << target.mantissa) | quiet_bit | integer_bit
		return float_new(format, default_nan, f.exception + {.Invalid_Operation})
	}
	if f.format == format {
		return float_new(format, bits | quiet_bit, exceptions)
	}
	converted, _ := convert_bits(bits, f.format, format)
	softfloat_exceptionFlags = {}
	return float_new(format, converted, exceptions)
}

// The exceptions of f are added to the ones of the conversion.
@(export)
rz_float_convert :: proc "c" (f: ^Float, format: Float_Format, mode: Float_Rounding_Mode) -> ^Float {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	bits := float_load(f.bits)
	special := float_classify(bits, f.format, float_layout(f.format))
	switch special {
	case .Quiet_NaN, .Signaling_NaN:
		return convert_nan(f, bits, format, special == .Signaling_NaN)
	case .Positive_Infinity, .Negative_Infinity, .Zero:
		result :=
			rz_float_new_zero(format, rz_float_is_negative(f)) if special == .Zero else rz_float_new_inf(format, special == .Negative_Infinity)
		if result != nil {
			result.exception += f.exception
		}
		return result
	case .None:
	}
	if f.format == format {
		return rz_float_dup(f)
	}
	if !set_rounding_mode(mode) {
		return nil
	}
	softfloat_exceptionFlags = {}
	converted, ok := convert_bits(bits, f.format, format)
	if !ok {
		return nil
	}
	return float_new(format, converted, take_exceptions() + f.exception)
}

@(export)
rz_float_ext80_get_rounding_precision :: proc "c" () -> Float_Precision {
	switch precision := Float_Precision(extF80_roundingPrecision); precision {
	case .Binary32, .Binary64, .Binary80:
		return precision
	case .Unknown:
	}
	return .Unknown
}

// The precision only belongs to the current thread.
@(export)
rz_float_ext80_set_rounding_precision :: proc "c" (precision: Float_Precision) -> c.bool {
	switch precision {
	case .Binary32, .Binary64, .Binary80:
		extF80_roundingPrecision = u8(precision)
		return true
	case .Unknown:
	}
	return false
}
