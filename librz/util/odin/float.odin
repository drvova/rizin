// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors RzFloatFormat in rz_float.h. The decimal formats are not implemented.
Float_Format :: enum c.int {
	Binary32,
	Binary64,
	Binary80,
	Binary128,
	Binary16,
	Decimal64,
	Decimal128,
	Unknown,
}

// Mirrors RzFloatInfo in rz_float.h.
Float_Info :: enum c.int {
	Base,
	Exponent_Length,
	Mantissa_Length,
	Total_Length,
	Bias,
}

// Mirrors RzFloatRMode in rz_float.h.
Float_Rounding_Mode :: enum c.int {
	Nearest_Even,
	Nearest_Away,
	Up,
	Down,
	To_Zero,
	Unknown,
}

// Mirrors RzFloatRPrecision in rz_float.h.
Float_Precision :: enum c.int {
	Unknown  = 0,
	Binary32 = 32,
	Binary64 = 64,
	Binary80 = 80,
}

// Mirrors RzFloatException in rz_float.h.
Float_Exception :: enum c.int {
	Invalid_Operation = 0,
	Division_By_Zero  = 1,
	Overflow          = 2,
	Underflow         = 3,
	Inexact           = 4,
}

Float_Exceptions :: bit_set[Float_Exception;c.int]

// Mirrors RzFloatSpec in rz_float.h.
Float_Special :: enum c.int {
	None,
	Zero,
	Positive_Infinity,
	Negative_Infinity,
	Quiet_NaN,
	Signaling_NaN,
}

// Mirrors RzFloat in rz_float.h. The length of bits must be the one of format.
Float :: struct {
	format:    Float_Format,
	bits:      ^Bit_Vector,
	exception: Float_Exceptions,
}

// rz_float_layout_test checks the C side of the same layout.
#assert(offset_of(Float, format) == 0)
#assert(offset_of(Float, bits) == size_of(rawptr))
#assert(offset_of(Float, exception) == 2 * size_of(rawptr))
#assert(size_of(Float) == 3 * size_of(rawptr))

// The lengths of the fields in bits. A float has the mantissa in the least
// significant bits, then the exponent and the sign. The mantissa of binary80
// starts with an explicit integer bit.
Float_Layout :: struct {
	exponent: u32,
	mantissa: u32,
	total:    u32,
	bias:     u32,
}

// The bits of binary80 which other formats do not have or have elsewhere.
F80_INTEGER_BIT :: u128(1) << 63
F80_QUIET_BIT :: u128(1) << 62

@(private = "file", rodata)
LAYOUTS := [Float_Format]Float_Layout {
	.Binary16   = {5, 10, 16, 15},
	.Binary32   = {8, 23, 32, 127},
	.Binary64   = {11, 52, 64, 1023},
	.Binary80   = {15, 64, 80, 16383},
	.Binary128  = {15, 112, 128, 16383},
	.Decimal64  = {},
	.Decimal128 = {},
	.Unknown    = {},
}

when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 {
	@(private = "file")
	FE_ALL_EXCEPT :: 0x3d
} else {
	@(private = "file")
	FE_ALL_EXCEPT :: 0x1f
}

@(private = "file", default_calling_convention = "c")
foreign {
	feclearexcept :: proc(exceptions: c.int) -> c.int ---
	// Provided by float_long_double.c.
	rz_float_long_double_as_string :: proc(f: ^Float) -> cstring ---
}

// The layout of a format. Reports a format which is not supported and returns
// zeros for it.
float_layout :: #force_inline proc "contextless" (format: Float_Format) -> Float_Layout {
	if u32(format) < u32(len(LAYOUTS)) {
		if layout := LAYOUTS[format]; intrinsics.expect(layout.total != 0, true) {
			return layout
		}
	}
	report_format(format)
	return {}
}

@(private = "file")
report_format :: #force_no_inline proc "contextless" (format: Float_Format) {
	rz_log(
		"rz_float_get_format_info",
		#file,
		#line,
		.Error,
		nil,
		"float: info: Unsupported format %u\n",
		c.uint(format),
	)
}

// The number of bits after the radix point.
float_fraction_length :: #force_inline proc "contextless" (format: Float_Format, layout: Float_Layout) -> u32 {
	return layout.mantissa - 1 if format == .Binary80 else layout.mantissa
}

float_mask :: #force_inline proc "contextless" (count: u32) -> u128 {
	return (u128(1) << count) - 1
}

// The least significant 128 bits of a vector, which are all of a float.
float_load :: #force_inline proc "contextless" (bv: ^Bit_Vector) -> u128 {
	if !precondition(bv != nil) {
		return 0
	}
	if bv.len <= BV_SMALL_BITS {
		return u128(bv.small)
	}
	bytes := bv_bytes(bv)
	high: u64
	// Most floats end here. Do not overlap the last access, which is slow.
	switch bv.len {
	case 80:
		high = u64(intrinsics.unaligned_load((^u16le)(raw_data(bytes[8:][:2]))))
	case 128:
		high = bv_load(bytes, 8, false)
	case:
		high = bv_extract(bytes, 64, min(bv.len - 64, 64), false)
	}
	return u128(high) << 64 | u128(bv_load(bytes, 0, false))
}

// Set the least significant 128 bits of a vector with more than BV_SMALL_BITS.
@(private = "file")
store_large :: #force_inline proc "contextless" (bv: ^Bit_Vector, bits: u128) {
	bytes := bv_bytes(bv)
	bv_store(bytes, 0, u64(bits))
	high := u64(bits >> 64)
	switch bv.len {
	case 80:
		intrinsics.unaligned_store((^u16le)(raw_data(bytes[8:][:2])), u16le(high))
	case 128:
		bv_store(bytes, 8, high)
	case:
		count := min(bv.len - 64, 64)
		bv_deposit(bytes, 64, count, high & bv_mask(count))
	}
}

// Replace the content of a vector. Bits past its end are dropped.
float_store :: #force_inline proc "contextless" (bv: ^Bit_Vector, bits: u128) {
	if bv != nil && (bv.len == 80 || bv.len == 128) {
		store_large(bv, bits)
		return
	}
	rz_bv_set_from_ut64(bv, u64(bits))
	if bv != nil && bv.len > BV_SMALL_BITS {
		store_large(bv, bits)
	}
}

// Create a vector. The bits past the length must be zero.
@(private = "file")
new_vector :: #force_inline proc "contextless" (length: u32, bits: u128) -> ^Bit_Vector {
	if length - 1 < BV_SMALL_BITS {
		return bv_new_small(length, u64(bits))
	}
	bv := rz_bv_new(length)
	if bv != nil {
		store_large(bv, bits)
	}
	return bv
}

// Create a float with the content of bits, whose bits past the end must be zero.
// Returns nil if the format is not supported.
float_new :: proc "contextless" (
	format: Float_Format,
	bits: u128,
	exception: Float_Exceptions = {},
) -> ^Float {
	bv := new_vector(float_layout(format).total, bits)
	if bv == nil {
		return nil
	}
	f := (^Float)(malloc(size_of(Float)))
	if f == nil {
		rz_bv_free(bv)
		return nil
	}
	f^ = {
		format    = format,
		bits      = bv,
		exception = exception,
	}
	return f
}

float_sign_bit :: #force_inline proc "contextless" (layout: Float_Layout, negative: bool) -> u128 {
	return u128(negative) << (layout.total - 1)
}

@(private = "file")
exponent_ones :: #force_inline proc "contextless" (layout: Float_Layout) -> u128 {
	return float_mask(layout.exponent) << layout.mantissa
}

@(private = "file")
infinity_bits :: #force_inline proc "contextless" (
	format: Float_Format,
	layout: Float_Layout,
	negative: bool,
) -> u128 {
	bits := exponent_ones(layout) | float_sign_bit(layout, negative)
	return bits | F80_INTEGER_BIT if format == .Binary80 else bits
}

// The least significant bit is set in both kinds of NaN.
@(private = "file")
nan_bits :: #force_inline proc "contextless" (format: Float_Format, layout: Float_Layout, quiet: bool) -> u128 {
	bits := exponent_ones(layout) | 1
	if format == .Binary80 {
		return bits | F80_INTEGER_BIT | (F80_QUIET_BIT if quiet else 0)
	}
	return bits | u128(quiet) << (layout.mantissa - 1)
}

// Get the biased exponent.
float_exponent :: #force_inline proc "contextless" (bits: u128, layout: Float_Layout) -> u32 {
	return u32(bits >> layout.mantissa) & u32(bv_mask(layout.exponent))
}

float_classify :: proc "contextless" (bits: u128, format: Float_Format, layout: Float_Layout) -> Float_Special {
	mantissa := bits & float_mask(layout.mantissa)
	switch float_exponent(bits, layout) {
	case 0:
		return .Zero if mantissa == 0 && layout.total != 0 else .None
	case u32(bv_mask(layout.exponent)):
		infinite, quiet: bool
		if format == .Binary80 {
			// Encodings with a clear integer bit are not valid.
			infinite = mantissa == F80_INTEGER_BIT
			quiet = mantissa & F80_INTEGER_BIT == 0 || mantissa & F80_QUIET_BIT != 0
		} else {
			infinite = mantissa == 0
			quiet = mantissa >> (layout.mantissa - 1) != 0
		}
		if infinite {
			return .Negative_Infinity if bits >> (layout.total - 1) & 1 != 0 else .Positive_Infinity
		}
		return .Quiet_NaN if quiet else .Signaling_NaN
	}
	return .None
}

@(export)
rz_types_gen_f32_nan :: proc "c" () -> f32 {
	zero: f32
	result := intrinsics.volatile_load(&zero) / intrinsics.volatile_load(&zero)
	feclearexcept(FE_ALL_EXCEPT)
	return result
}

@(export)
rz_types_gen_f64_nan :: proc "c" () -> f64 {
	zero: f64
	result := intrinsics.volatile_load(&zero) / intrinsics.volatile_load(&zero)
	feclearexcept(FE_ALL_EXCEPT)
	return result
}

@(export)
rz_types_gen_f32_inf :: proc "c" () -> f32 {
	zero: f32
	result := 1 / intrinsics.volatile_load(&zero)
	feclearexcept(FE_ALL_EXCEPT)
	return result
}

@(export)
rz_types_gen_f64_inf :: proc "c" () -> f64 {
	zero: f64
	result := 1 / intrinsics.volatile_load(&zero)
	feclearexcept(FE_ALL_EXCEPT)
	return result
}

@(export)
rz_float_get_format_info :: proc "c" (format: Float_Format, info: Float_Info) -> u32 {
	layout := float_layout(format)
	if layout.total == 0 {
		return 0
	}
	switch info {
	case .Base:
		return 2
	case .Exponent_Length:
		return layout.exponent
	case .Mantissa_Length:
		return layout.mantissa
	case .Total_Length:
		return layout.total
	case .Bias:
		return layout.bias
	}
	warn_if_reached()
	return 0
}

@(export)
rz_float_fini :: proc "c" (f: ^Float) {
	if !precondition(f != nil) {
		return
	}
	rz_bv_free(f.bits)
	f^ = {}
}

@(export)
rz_float_free :: proc "c" (f: ^Float) {
	if f == nil {
		return
	}
	rz_bv_free(f.bits)
	free(f)
}

// Set the format and the value 0. f must be zeroed or initialized before.
@(export)
rz_float_init :: proc "c" (f: ^Float, format: Float_Format) -> c.bool {
	if !precondition(f != nil) {
		return false
	}
	rz_float_fini(f)
	f.bits = rz_bv_new(float_layout(format).total)
	if f.bits == nil {
		return false
	}
	f.format = format
	return true
}

@(export)
rz_float_new :: proc "c" (format: Float_Format) -> ^Float {
	return float_new(format, 0)
}

@(export)
rz_float_dup :: proc "c" (f: ^Float) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	copy := (^Float)(malloc(size_of(Float)))
	if copy == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "float: dup: Cannot allocate RzFloat\n")
		return nil
	}
	copy^ = {
		format    = f.format,
		bits      = rz_bv_dup(f.bits),
		exception = f.exception,
	}
	return copy
}

@(export)
rz_float_new_inf :: proc "c" (format: Float_Format, negative: c.bool) -> ^Float {
	return float_new(format, infinity_bits(format, float_layout(format), bool(negative)))
}

@(export)
rz_float_new_zero :: proc "c" (format: Float_Format, negative: c.bool) -> ^Float {
	return float_new(format, float_sign_bit(float_layout(format), bool(negative)))
}

@(export)
rz_float_new_qnan :: proc "c" (format: Float_Format) -> ^Float {
	return float_new(format, nan_bits(format, float_layout(format), true))
}

@(export)
rz_float_new_snan :: proc "c" (format: Float_Format) -> ^Float {
	return float_new(format, nan_bits(format, float_layout(format), false))
}

@(export)
rz_float_set_from_inf :: proc "c" (f: ^Float, negative: c.bool) -> c.bool {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return false
	}
	layout := float_layout(f.format)
	if layout.total == 0 {
		return false
	}
	float_store(f.bits, infinity_bits(f.format, layout, bool(negative)))
	return true
}

@(export)
rz_float_set_from_zero :: proc "c" (f: ^Float) -> c.bool {
	if !precondition(f != nil && f.bits != nil) {
		return false
	}
	rz_bv_set_all(f.bits, false)
	return true
}

@(export)
rz_float_set_from_qnan :: proc "c" (f: ^Float) -> c.bool {
	if !precondition(f != nil) {
		return false
	}
	float_store(f.bits, nan_bits(f.format, float_layout(f.format), true))
	return true
}

@(export)
rz_float_set_from_snan :: proc "c" (f: ^Float) -> c.bool {
	if !precondition(f != nil) {
		return false
	}
	float_store(f.bits, nan_bits(f.format, float_layout(f.format), false))
	return true
}

// NaN gets a fixed sign and payload.
@(export)
rz_float_new_from_f32 :: proc "c" (value: f32) -> ^Float {
	f := rz_float_new_qnan(.Binary32) if value != value else float_new(.Binary32, u128(transmute(u32)value))
	if f == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "float: failed to allocate float32\n")
	}
	return f
}

// NaN gets a fixed sign and payload.
@(export)
rz_float_new_from_f64 :: proc "c" (value: f64) -> ^Float {
	f := rz_float_new_qnan(.Binary64) if value != value else float_new(.Binary64, u128(transmute(u64)value))
	if f == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "float: failed to allocate float64\n")
	}
	return f
}

// Move the content of source, which is freed, to f.
@(private = "file")
take_bits :: proc "contextless" (f, source: ^Float) -> bool {
	if source == nil {
		return false
	}
	rz_bv_free(f.bits)
	f.bits = source.bits
	free(source)
	return true
}

@(export)
rz_float_set_from_f32 :: proc "c" (f: ^Float, value: f32) -> c.bool {
	if !precondition(f != nil) {
		return false
	}
	if layout := float_layout(f.format); layout.exponent != 8 || layout.mantissa != 23 {
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"float: failed to cast float32 to other float conversion\n",
		)
		return false
	}
	return c.bool(take_bits(f, rz_float_new_from_f32(value)))
}

@(export)
rz_float_set_from_f64 :: proc "c" (f: ^Float, value: f64) -> c.bool {
	if !precondition(f != nil) {
		return false
	}
	if layout := float_layout(f.format); layout.exponent != 11 || layout.mantissa != 52 {
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"float: failed to cast float64 to other float conversion\n",
		)
		return false
	}
	return c.bool(take_bits(f, rz_float_new_from_f64(value)))
}

@(export)
rz_float_new_from_ut64_as_f64 :: proc "c" (value: u64) -> ^Float {
	return float_new(.Binary64, u128(value))
}

@(export)
rz_float_new_from_ut32_as_f32 :: proc "c" (value: u32) -> ^Float {
	return float_new(.Binary32, u128(value))
}

// The length of the vector selects the format.
@(export)
rz_float_new_from_bv :: proc "c" (bv: ^Bit_Vector) -> ^Float {
	if !precondition(bv != nil) {
		return nil
	}
	format: Float_Format
	switch bv.len {
	case 16:
		format = .Binary16
	case 32:
		format = .Binary32
	case 64:
		format = .Binary64
	case 80:
		format = .Binary80
	case 128:
		format = .Binary128
	case:
		rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"float: Error in casting bitvector with size %u to float\n",
			bv.len,
		)
		return nil
	}
	return float_new(format, float_load(bv))
}

// Same as new_vector(), but reports a failure.
@(private = "file")
new_field :: #force_inline proc "contextless" (length: u32, bits: u128) -> ^Bit_Vector {
	bv := new_vector(length, bits)
	if bv == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "rz_float : failed to create bitvector")
	}
	return bv
}

// Returns the biased exponent in a vector of its length.
@(export)
rz_float_get_exponent_squashed :: proc "c" (f: ^Float) -> ^Bit_Vector {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	layout := float_layout(f.format)
	return new_field(layout.exponent, u128(float_exponent(float_load(f.bits), layout)))
}

// Returns the mantissa in a vector of its length.
@(export)
rz_float_get_mantissa_squashed :: proc "c" (f: ^Float) -> ^Bit_Vector {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	layout := float_layout(f.format)
	return new_field(layout.mantissa, float_load(f.bits) & float_mask(layout.mantissa))
}

// Returns the mantissa in a vector with twice the length of the float.
@(export)
rz_float_get_mantissa_stretched :: proc "c" (f: ^Float) -> ^Bit_Vector {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	layout := float_layout(f.format)
	return new_field(layout.total * 2, float_load(f.bits) & float_mask(layout.mantissa))
}

// Returns the biased exponent in a vector with the length of the float.
@(export)
rz_float_get_exponent :: proc "c" (f: ^Float) -> ^Bit_Vector {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	layout := float_layout(f.format)
	return new_field(
		layout.exponent + layout.mantissa + 1,
		u128(float_exponent(float_load(f.bits), layout)),
	)
}

// Returns the mantissa in a vector with the length of the float.
@(export)
rz_float_get_mantissa :: proc "c" (f: ^Float) -> ^Bit_Vector {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return nil
	}
	layout := float_layout(f.format)
	return new_field(
		layout.exponent + layout.mantissa + 1,
		float_load(f.bits) & float_mask(layout.mantissa),
	)
}

@(export)
rz_float_is_negative :: proc "c" (f: ^Float) -> c.bool {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return false
	}
	return rz_bv_get(f.bits, f.bits.len - 1)
}

@(export)
rz_float_get_sign :: proc "c" (f: ^Float) -> c.bool {
	return rz_float_is_negative(f)
}

@(export)
rz_float_set_sign :: proc "c" (f: ^Float, negative: c.bool) -> c.bool {
	if !precondition(f != nil) {
		return false
	}
	rz_bv_set(f.bits, rz_bv_len(f.bits) - 1, negative)
	return true
}

// Returns the biased exponent.
@(export)
rz_float_get_exponent_val :: proc "c" (f: ^Float) -> u32 {
	if !precondition(f != nil) {
		return 0
	}
	return float_exponent(float_load(f.bits), float_layout(f.format))
}

@(export)
rz_float_get_exponent_val_no_bias :: proc "c" (f: ^Float) -> i32 {
	if !precondition(f != nil) {
		return 0
	}
	layout := float_layout(f.format)
	// Subnormal numbers have the exponent of the least normal one.
	return i32(max(float_exponent(float_load(f.bits), layout), 1)) - i32(layout.bias)
}

@(export)
rz_float_detect_spec :: proc "c" (f: ^Float) -> Float_Special {
	if !precondition(f != nil) || !precondition(f.bits != nil) {
		return .None
	}
	return float_classify(float_load(f.bits), f.format, float_layout(f.format))
}

@(export)
rz_float_is_inf :: proc "c" (f: ^Float) -> c.bool {
	special := rz_float_detect_spec(f)
	return special == .Positive_Infinity || special == .Negative_Infinity
}

@(export)
rz_float_is_nan :: proc "c" (f: ^Float) -> c.bool {
	special := rz_float_detect_spec(f)
	return special == .Quiet_NaN || special == .Signaling_NaN
}

@(export)
rz_float_is_zero :: proc "c" (f: ^Float) -> c.bool {
	return rz_float_detect_spec(f) == .Zero
}

// Compare the bits, but ignore the least significant one and the sign of zero.
@(export)
rz_float_is_equal :: proc "c" (x, y: ^Float) -> c.bool {
	if !precondition(x != nil && y != nil) {
		return false
	}
	if x.bits.len != y.bits.len {
		warn_if_reached()
		return false
	}
	if rz_float_is_zero(x) && rz_float_is_zero(y) {
		return true
	}
	if (float_load(x.bits) ~ float_load(y.bits)) >> 1 != 0 {
		return false
	}
	// Only floats of unsupported formats can have more bits.
	for i in 128 ..< x.bits.len {
		if rz_bv_get(x.bits, i) != rz_bv_get(y.bits, i) {
			return false
		}
	}
	return true
}

// Returns -1, 0 or 1, or -2 if a float is missing. NaN is ordered by its bits.
@(export)
rz_float_cmp :: proc "c" (x, y: ^Float) -> i32 {
	if !precondition(x != nil && y != nil) {
		return -2
	}
	if (rz_float_is_zero(x) && rz_float_is_zero(y)) || rz_bv_eq(x.bits, y.bits) {
		return 0
	}
	x_negative := rz_bv_msb(x.bits)
	less := rz_bv_ule(x.bits, y.bits)
	// The bits have the opposite order if the signs differ or both are set.
	if x_negative || rz_bv_msb(y.bits) {
		less = !less
	}
	return -1 if less else 1
}

@(export)
rz_float_abs :: proc "c" (f: ^Float) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	result := rz_float_dup(f)
	if result != nil && rz_float_is_negative(f) {
		rz_float_set_sign(result, false)
	}
	return result
}

@(export)
rz_float_neg :: proc "c" (f: ^Float) -> ^Float {
	if !precondition(f != nil) {
		return nil
	}
	result := rz_float_dup(f)
	if result != nil {
		rz_bv_toggle(result.bits, rz_bv_len(result.bits) - 1)
	}
	return result
}

@(export)
rz_float_as_bit_string :: proc "c" (f: ^Float) -> cstring {
	return rz_bv_as_string(f.bits) if f != nil && f.bits != nil else nil
}

@(export)
rz_float_as_hex_string :: proc "c" (f: ^Float, pad: c.bool) -> cstring {
	return rz_bv_as_hex_string(f.bits, pad) if f != nil && f.bits != nil else nil
}

// Returns the bits in the form <sign><exponent>|<mantissa>, where sign is + or -.
@(export)
rz_float_as_string :: proc "c" (f: ^Float) -> cstring {
	if f == nil || f.bits == nil {
		return nil
	}
	layout := float_layout(f.format)
	text := ([^]u8)(malloc(c.size_t(layout.total) + 2))
	if text == nil {
		return nil
	}
	text[0] = '-' if rz_float_is_negative(f) else '+'
	bits := float_load(f.bits)
	position: u32 = 1
	for i in 0 ..< layout.exponent + layout.mantissa {
		if i == layout.exponent {
			text[position] = '|'
			position += 1
		}
		text[position] = '0' + u8(bits >> (layout.exponent + layout.mantissa - 1 - i)) & 1
		position += 1
	}
	text[position] = 0
	return cstring(text)
}

@(export)
rz_float_as_dec_string :: proc "c" (f: ^Float) -> cstring {
	if f == nil || f.bits == nil {
		return nil
	}
	switch rz_float_detect_spec(f) {
	case .Zero:
		return rz_str_dup("0.0")
	case .Positive_Infinity:
		return rz_str_dup("+inf")
	case .Negative_Infinity:
		return rz_str_dup("-inf")
	case .Quiet_NaN, .Signaling_NaN:
		return rz_str_dup("nan")
	case .None:
	}
	#partial switch f.format {
	case .Binary32:
		return rz_str_newf("%g", f64(transmute(f32)u32(float_load(f.bits))))
	case .Binary64:
		return rz_str_newf("%g", transmute(f64)u64(float_load(f.bits)))
	case .Binary80, .Binary128:
		return rz_float_long_double_as_string(f)
	}
	rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"float: string: unsupported format %u\n",
		c.uint(f.format),
	)
	return nil
}

// Returns the total length as Unicode subscript digits, with a small d in front
// of it for the decimal formats.
@(export)
rz_float_format_subscript :: proc "c" (format: Float_Format) -> [^]u8 {
	total: u32
	decimal := true
	#partial switch format {
	case .Decimal64:
		total = 64
	case .Decimal128:
		total = 128
	case:
		total = float_layout(format).total
		decimal = false
	}
	if total == 0 {
		return nil
	}
	buffer: String_Buffer
	// The buffer does not outlive this procedure.
	pointer := (^String_Buffer)(rawptr(&buffer))
	rz_strbuf_init(pointer)
	if (decimal && !rz_strbuf_append(pointer, "\u1d48")) || !rz_str_append_num_subscript(pointer, total) {
		rz_strbuf_fini(pointer)
		return nil
	}
	return rz_strbuf_drain_nofree(pointer)
}
