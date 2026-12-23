// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Returns true if the magnitude must be incremented after the bits below its
// least significant one were dropped. guard is the most significant dropped bit,
// rest is true if another one is set.
@(private = "file")
rounds_away :: #force_inline proc "contextless" (
	mode: Float_Rounding_Mode,
	negative, odd, guard, rest: bool,
) -> bool {
	#partial switch mode {
	case .Nearest_Even:
		return guard && (rest || odd)
	case .Nearest_Away:
		return guard
	case .Up:
		return !negative && (guard || rest)
	case .Down:
		return negative && (guard || rest)
	}
	return false
}

// Get the least significant dropped bits for rounds_away(), if the lowest count
// bits, at least 1, are dropped.
@(private = "file")
dropped_bits :: #force_inline proc "contextless" (bv: ^Bit_Vector, count: u32) -> (guard, rest: bool) {
	return bool(rz_bv_get(bv, count - 1)), rz_bv_ctz(bv) < count - 1
}

// Get at most 128 bits at a position. All of them must be inside of the vector.
@(private = "file")
extract_bits :: proc "contextless" (bv: ^Bit_Vector, position, count: u32) -> u128 {
	if bv.len <= BV_SMALL_BITS {
		return u128(bv.small >> (position & 63) & bv_mask(count))
	}
	bytes := bv_bytes(bv)
	bits := u128(bv_extract(bytes, u64(position), min(count, 64), false))
	if count > 64 {
		bits |= u128(bv_extract(bytes, u64(position) + 64, count - 64, false)) << 64
	}
	return bits
}

// Keep the most significant bit of an integer and precision bits after it. The
// result has precision + 4 bits. should_increment is set if it must be increased
// by 1, which the caller does.
@(export)
rz_float_round_significant :: proc "c" (
	negative: c.bool,
	significand: ^Bit_Vector,
	precision: u32,
	mode: Float_Rounding_Mode,
	should_increment: ^c.bool,
) -> ^Bit_Vector {
	if !precondition(significand != nil && should_increment != nil) {
		return nil
	}
	if precision > max(u32) - 4 {
		return nil
	}
	should_increment^ = false
	result := rz_bv_new(precision + 4)
	width := significand.len - rz_bv_clz(significand)
	if result == nil || width == 0 {
		return result
	}
	if width <= precision + 1 {
		bv_copy_range(result, precision + 1 - width, significand, 0, width)
		return result
	}
	dropped := width - precision - 1
	bv_copy_range(result, 0, significand, dropped, precision + 1)
	guard, rest := dropped_bits(significand, dropped)
	should_increment^ = c.bool(
		rounds_away(mode, bool(negative), bool(rz_bv_get(result, 0)), guard, rest),
	)
	return result
}

// The result for a value which is too large. It is infinity or the greatest
// finite number.
@(private = "file")
overflow_result :: proc "contextless" (
	format: Float_Format,
	layout: Float_Layout,
	negative: bool,
	mode: Float_Rounding_Mode,
) -> ^Float {
	result: ^Float
	if rounds_away(mode, negative, false, true, true) {
		result = rz_float_new_inf(format, c.bool(negative))
	} else {
		// The bits of infinity minus the last place.
		finite := float_mask(layout.exponent + layout.mantissa) &~ (u128(1) << layout.mantissa)
		result = float_new(format, finite | float_sign_bit(layout, negative))
	}
	if result != nil {
		result.exception = {.Overflow, .Inexact}
	}
	return result
}

// Create a float from the leading bits of an integer, whose most significant bit
// is the one before the radix point. exponent is the biased one. If it is 0 then
// this bit only stands for the hidden bit and is dropped.
@(export)
rz_float_round_bv_and_pack :: proc "c" (
	negative: c.bool,
	exponent: i32,
	significand: ^Bit_Vector,
	format: Float_Format,
	mode: Float_Rounding_Mode,
) -> ^Float {
	if !precondition(significand != nil) {
		return nil
	}
	layout := float_layout(format)
	if layout.total == 0 {
		return nil
	}
	greatest := i32(2 * layout.bias)
	if exponent > greatest {
		return overflow_result(format, layout, bool(negative), mode)
	}
	if exponent < 0 {
		result := rz_float_new_qnan(format)
		if result != nil {
			result.exception = {.Underflow}
		}
		return result
	}

	exponent := exponent
	precision := float_fraction_length(format, layout)
	width := significand.len - rz_bv_clz(significand)
	value: u128
	exceptions: Float_Exceptions
	if width <= precision + 1 {
		if width != 0 {
			value = extract_bits(significand, 0, width) << (precision + 1 - width)
		}
	} else {
		dropped := width - precision - 1
		value = extract_bits(significand, dropped, precision + 1)
		guard, rest := dropped_bits(significand, dropped)
		if guard || rest {
			exceptions = {.Inexact}
		}
		if rounds_away(mode, bool(negative), value & 1 != 0, guard, rest) {
			value += 1
			if value >> (precision + 1) != 0 {
				value >>= 1
				exponent += 1
				if exponent > greatest {
					return overflow_result(format, layout, bool(negative), mode)
				}
			}
		}
	}

	bits := value & float_mask(precision) | u128(exponent) << layout.mantissa
	if format == .Binary80 && exponent != 0 {
		bits |= F80_INTEGER_BIT
	}
	return float_new(format, bits | float_sign_bit(layout, bool(negative)), exceptions)
}

@(private = "file")
cast_magnitude :: proc "contextless" (
	magnitude: ^Bit_Vector,
	format: Float_Format,
	mode: Float_Rounding_Mode,
	negative: bool,
) -> ^Float {
	layout := float_layout(format)
	if layout.total == 0 {
		return nil
	}
	width := magnitude.len - rz_bv_clz(magnitude)
	if width == 0 {
		return rz_float_new_zero(format, c.bool(negative))
	}
	exponent := width - 1
	if exponent > layout.bias {
		return overflow_result(format, layout, negative, mode)
	}
	return rz_float_round_bv_and_pack(
		c.bool(negative),
		i32(exponent + layout.bias),
		magnitude,
		format,
		mode,
	)
}

// Convert an unsigned integer.
@(export)
rz_float_cast_float :: proc "c" (
	bv: ^Bit_Vector,
	format: Float_Format,
	mode: Float_Rounding_Mode,
) -> ^Float {
	if !precondition(bv != nil) {
		return nil
	}
	return cast_magnitude(bv, format, mode, false)
}

// Convert a signed integer in two's complement.
@(export)
rz_float_cast_sfloat :: proc "c" (
	bv: ^Bit_Vector,
	format: Float_Format,
	mode: Float_Rounding_Mode,
) -> ^Float {
	if !precondition(bv != nil) {
		return nil
	}
	if !rz_bv_msb(bv) {
		return cast_magnitude(bv, format, mode, false)
	}
	magnitude := rz_bv_complement_2(bv)
	if magnitude == nil {
		return nil
	}
	result := cast_magnitude(magnitude, format, mode, true)
	rz_bv_free(magnitude)
	return result
}

// Set the bits of a zero vector at a position. Bits past its end are dropped.
@(private = "file")
place_bits :: proc "contextless" (bv: ^Bit_Vector, position: u32, bits: u128) {
	bits := bits
	for position := position; bits != 0 && position < bv.len; position += 64 {
		count := min(bv.len - position, 64)
		value := u64(bits) & bv_mask(count)
		if bv.len <= BV_SMALL_BITS {
			bv.small |= value << (position & 63)
		} else {
			bv_deposit(bv_bytes(bv), u64(position), count, value)
		}
		bits >>= 64
	}
}

// Convert to the least significant length bits of an integer in two's complement.
// Infinity and NaN are treated as numbers with their exponent.
@(export)
rz_float_cast_sint :: proc "c" (f: ^Float, length: u32, mode: Float_Rounding_Mode) -> ^Bit_Vector {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	result := rz_bv_new(length)
	if result == nil {
		return nil
	}
	layout := float_layout(f.format)
	if layout.total == 0 {
		return result
	}
	bits := float_load(f.bits)
	negative := bits >> (layout.total - 1) != 0
	biased := float_exponent(bits, layout)
	fraction := float_fraction_length(f.format, layout)
	magnitude := bits & float_mask(layout.mantissa)
	if f.format != .Binary80 && biased != 0 {
		magnitude |= u128(1) << fraction
	}
	if magnitude == 0 {
		return result
	}
	exponent := i32(max(biased, 1)) - i32(layout.bias)
	if exponent >= 0 {
		// Unsupported encodings of binary80 are normalized without a change of
		// the exponent.
		magnitude <<= u32(intrinsics.count_leading_zeros(magnitude)) - (127 - fraction)
	}

	// The value is magnitude * 2^-dropped.
	dropped := i32(fraction) - exponent
	if dropped <= 0 {
		place_bits(result, u32(-dropped), magnitude)
	} else {
		guard := dropped <= 128 && magnitude >> u32(dropped - 1) & 1 != 0
		rest := dropped > 128 || magnitude & float_mask(u32(dropped - 1)) != 0
		magnitude = magnitude >> u32(dropped) if dropped < 128 else 0
		if rounds_away(mode, negative, magnitude & 1 != 0, guard, rest) {
			magnitude += 1
		}
		place_bits(result, 0, magnitude)
	}
	if negative {
		rz_bv_complement_2_inplace(result)
	}
	return result
}

// Same as rz_float_cast_sint(). The sign is not ignored.
@(export)
rz_float_cast_int :: proc "c" (f: ^Float, length: u32, mode: Float_Rounding_Mode) -> ^Bit_Vector {
	if !precondition(f != nil) {
		return nil
	}
	return rz_float_cast_sint(f, length, mode)
}

// Round to zero. The sign is kept, also if the result is 0.
@(export)
rz_float_trunc :: proc "c" (f: ^Float) -> ^Float {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	layout := float_layout(f.format)
	exponent := float_exponent(float_load(f.bits), layout)
	if exponent < layout.bias {
		return rz_float_new_zero(f.format, rz_float_is_negative(f))
	}
	result := rz_float_dup(f)
	integral := exponent - layout.bias
	if fraction := float_fraction_length(f.format, layout); result != nil && integral < fraction {
		rz_bv_set_range(result.bits, 0, fraction - integral - 1, false)
	}
	return result
}

// Get the next float in a direction. NaN and the infinity in this direction are
// returned unchanged. Binary80 follows the order of the encoding, which has
// unsupported values with a clear integer bit between two exponents.
@(private = "file")
next_float :: proc "contextless" (f: ^Float, up: bool) -> ^Float {
	result := rz_float_new_from_bv(f.bits)
	if result == nil {
		return nil
	}
	bits := float_load(result.bits)
	layout := float_layout(result.format)
	#partial switch float_classify(bits, result.format, layout) {
	case .Quiet_NaN, .Signaling_NaN:
		if result.format != .Binary80 || bits & F80_INTEGER_BIT != 0 {
			return result
		}
	case .Positive_Infinity:
		if up {
			return result
		}
	case .Negative_Infinity:
		if !up {
			return result
		}
	case .Zero:
		float_store(result.bits, float_sign_bit(layout, !up) | 1)
		return result
	}
	negative := bits >> (layout.total - 1) != 0
	float_store(result.bits, bits + 1 if up != negative else bits - 1)
	return result
}

@(export)
rz_float_succ :: proc "c" (f: ^Float) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	return next_float(f, true)
}

@(export)
rz_float_pred :: proc "c" (f: ^Float) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	return next_float(f, false)
}
