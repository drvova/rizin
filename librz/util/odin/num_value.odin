// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_big_new :: proc() -> Num_Big_Pointer ---
	rz_big_free :: proc(big: Num_Big_Pointer) ---
	rz_big_from_int :: proc(big: Num_Big_Pointer, value: i64) ---
	rz_big_to_int :: proc(big: Num_Big_Pointer) -> i64 ---
	rz_big_from_hexstr :: proc(big: Num_Big_Pointer, text: cstring) ---
	rz_big_to_hexstr :: proc(big: Num_Big_Pointer) -> [^]u8 ---
	rz_big_to_decstr :: proc(big: Num_Big_Pointer) -> [^]u8 ---
	rz_big_assign :: proc(destination, source: Num_Big_Pointer) ---
	rz_big_is_zero :: proc(big: Num_Big_Pointer) -> c.int ---
	rz_big_cmp :: proc(a, b: Num_Big_Pointer) -> c.int ---
	rz_big_decimal_new_from_str :: proc(text: cstring) -> Num_Decimal_Pointer ---
	rz_big_decimal_new_from_int :: proc(value: i64) -> Num_Decimal_Pointer ---
	rz_big_decimal_dup :: proc(decimal: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_free :: proc(decimal: Num_Decimal_Pointer) ---
	rz_big_decimal_is_zero :: proc(decimal: Num_Decimal_Pointer) -> c.bool ---
	rz_big_decimal_cmp :: proc(a, b: Num_Decimal_Pointer) -> c.int ---
	rz_big_decimal_to_double :: proc(decimal: Num_Decimal_Pointer) -> f64 ---
}

Num_Big_Pointer :: type_of(Num_Value{}.val.big)
Num_Decimal_Pointer :: type_of(Num_Value{}.val.big_decimal)

// The size of RzNumBig. Results of its functions wrap silently above it.
NUM_BIG_BITS :: 4096

num_from_u64 :: #force_inline proc "contextless" (number: u64) -> Num_Value {
	return {kind = .Ut64, val = {n = number}}
}

num_from_i64 :: #force_inline proc "contextless" (number: i64) -> Num_Value {
	return {kind = .Ut64, negative = number < 0, val = {n = u64(number)}}
}

num_from_bool :: #force_inline proc "contextless" (condition: bool) -> Num_Value {
	return num_from_u64(1 if condition else 0)
}

num_from_f64 :: #force_inline proc "contextless" (number: f64) -> Num_Value {
	return {kind = .Float, val = {d = number}}
}

// The result owns the object in the following procedures.

num_from_big :: #force_inline proc "contextless" (big: Num_Big_Pointer) -> Num_Value {
	return {kind = .Big, val = {big = big}}
}

num_from_bits :: #force_inline proc "contextless" (bits: ^Bit_Vector) -> Num_Value {
	return {kind = .Bit_Vector, val = {bit_vector = bits}}
}

num_from_decimal :: #force_inline proc "contextless" (decimal: Num_Decimal_Pointer) -> Num_Value {
	return {kind = .Big_Decimal, val = {big_decimal = decimal}}
}

// Returns the value and leaves value empty, so that it does not own it anymore.
num_value_take :: #force_inline proc "contextless" (value: ^Num_Value) -> Num_Value {
	taken := value^
	value^ = {}
	return taken
}

// Returns ok = false without memory.
num_value_clone :: proc "contextless" (value: ^Num_Value) -> (copied: Num_Value, ok: bool) {
	copied = value^
	#partial switch value.kind {
	case .Big:
		copied.val.big = big_clone(value.val.big)
	case .Bit_Vector:
		if value.val.bit_vector != nil {
			copied.val.bit_vector = rz_bv_dup(value.val.bit_vector)
		}
	case .Big_Decimal:
		if value.val.big_decimal != nil {
			copied.val.big_decimal = rz_big_decimal_dup(value.val.big_decimal)
		}
	case:
		return copied, true
	}
	if rawptr(copied.val.big) == nil && rawptr(value.val.big) != nil {
		return {}, false
	}
	return copied, true
}

// The exact value of an integer, which is signed only if it is marked as negative.
num_integer_value :: #force_inline proc "contextless" (value: ^Num_Value) -> i128 {
	return i128(i64(value.val.n)) if value.negative else i128(value.val.n)
}

// Returns an integer in [-2^63, 2^64) with its sign. Others wrap to a number that
// is not negative and has the same low bits, which is what addresses need.
num_from_integer :: #force_inline proc "contextless" (exact: i128) -> Num_Value {
	return {kind = .Ut64, negative = -1 << 63 <= exact && exact < 0, val = {n = u64(exact)}}
}

num_integer_multiply :: proc "contextless" (a, b: ^Num_Value) -> Num_Value {
	if a.negative != b.negative {
		magnitude, overflow := intrinsics.overflow_mul(num_magnitude(a), num_magnitude(b))
		if !overflow {
			return num_from_integer(-i128(magnitude))
		}
	}
	return num_from_u64(a.val.n * b.val.n)
}

// Round towards zero. The divisor must not be 0.
num_integer_divide :: proc "contextless" (a, b: ^Num_Value) -> Num_Value {
	quotient := i128(num_magnitude(a) / num_magnitude(b))
	return num_from_integer(-quotient if a.negative != b.negative else quotient)
}

// The result has the sign of the dividend. The divisor must not be 0.
num_integer_modulo :: proc "contextless" (a, b: ^Num_Value) -> Num_Value {
	remainder := i128(num_magnitude(a) % num_magnitude(b))
	return num_from_integer(-remainder if a.negative else remainder)
}

@(private = "file")
num_magnitude :: #force_inline proc "contextless" (value: ^Num_Value) -> u64 {
	return -value.val.n if value.negative else value.val.n
}

num_value_is_float :: #force_inline proc "contextless" (value: ^Num_Value) -> bool {
	return value.kind == .Float || value.kind == .Big_Decimal
}

// Returns whether the value is not 0, whatever its kind is.
num_value_is_true :: proc "contextless" (value: ^Num_Value) -> bool {
	switch value.kind {
	case .Ut64:
		return value.val.n != 0
	case .Float:
		return value.val.d != 0
	case .Big:
		return value.val.big != nil && rz_big_is_zero(value.val.big) == 0
	case .Bit_Vector:
		return value.val.bit_vector != nil && !rz_bv_is_zero_vector(value.val.bit_vector)
	case .Big_Decimal:
		return value.val.big_decimal != nil && !rz_big_decimal_is_zero(value.val.big_decimal)
	case .None:
	}
	return false
}

// Same as num_value_to_u64(), but a host may also give operands without a value.
num_operand_u64 :: #force_inline proc "contextless" (value: ^Num_Value) -> u64 {
	return 0 if value.kind == .None else num_value_to_u64(value)
}

// Returns the f64 which is closest to the exact value.
num_operand_f64 :: proc "contextless" (value: ^Num_Value) -> f64 {
	switch value.kind {
	case .Ut64:
		return f64(i64(value.val.n)) if value.negative else f64(value.val.n)
	case .Float:
		return value.val.d
	case .Big:
		text := rz_big_to_decstr(value.val.big)
		if text == nil {
			return 0
		}
		defer free(text)
		return libc.strtod(cstring(text), nil)
	case .Bit_Vector:
		return bits_to_f64(value.val.bit_vector) if value.val.bit_vector != nil else 0
	case .Big_Decimal:
		return rz_big_decimal_to_double(value.val.big_decimal) if value.val.big_decimal != nil else 0
	case .None:
	}
	return 0
}

bits_to_f64 :: proc "contextless" (bits: ^Bit_Vector) -> f64 {
	width := rz_bv_len(bits)
	if width > 64 {
		width -= rz_bv_clz(bits)
	}
	if width <= 64 {
		return f64(rz_bv_to_ut64(bits))
	}
	top: u64
	for i := width; i > width - 64; i -= 1 {
		top = top << 1 | u64(rz_bv_get(bits, i - 1))
	}
	// The lowest bit of top stands for all bits below it, which is enough to round.
	if rz_bv_ctz(bits) < width - 64 {
		top |= 1
	}
	return libc.ldexp(f64(top), c.int(width - 64))
}

// The following procedures return nil without memory.

big_clone :: proc "contextless" (big: Num_Big_Pointer) -> Num_Big_Pointer {
	copied := rz_big_new()
	if copied != nil {
		rz_big_assign(copied, big)
	}
	return copied
}

big_from_u64 :: proc "contextless" (number: u64) -> Num_Big_Pointer {
	big := rz_big_new()
	if big == nil {
		return nil
	}
	if number <= u64(max(i64)) {
		rz_big_from_int(big, i64(number))
	} else {
		text: [17]u8 = ---
		snprintf(raw_data(&text), size_of(text), "%llx", c.ulonglong(number))
		rz_big_from_hexstr(big, cstring(raw_data(&text)))
	}
	return big
}

big_from_i64 :: proc "contextless" (number: i64) -> Num_Big_Pointer {
	big := rz_big_new()
	if big != nil {
		rz_big_from_int(big, number)
	}
	return big
}

// Numbers of more than NUM_BIG_BITS wrap, like in the arithmetic.
@(private = "file")
big_from_bits :: proc "contextless" (bits: ^Bit_Vector) -> Num_Big_Pointer {
	text := rz_bv_as_hex_string(bits, false)
	big := rz_big_new()
	if text == nil || big == nil {
		free(rawptr(text))
		rz_big_free(big)
		return nil
	}
	digits := string(text)[len("0x"):]
	digits = digits[max(len(digits) - NUM_BIG_BITS / 4, 0):]
	rz_big_from_hexstr(big, cstring(raw_data(digits)))
	free(rawptr(text))
	return big
}

// Convert an operand. The bits of an integer are read as unsigned, unless
// is_signed and it is marked as negative. Floats are truncated to 64 bits.
num_operand_big :: proc "contextless" (value: ^Num_Value, is_signed: bool) -> Num_Big_Pointer {
	switch value.kind {
	case .Big:
		return big_clone(value.val.big)
	case .Bit_Vector:
		return big_from_bits(value.val.bit_vector) if value.val.bit_vector != nil else rz_big_new()
	case .Ut64:
		if is_signed && value.negative {
			return big_from_i64(i64(value.val.n))
		}
		return big_from_u64(value.val.n)
	case .Float, .Big_Decimal:
		return big_from_u64(num_operand_u64(value))
	case .None:
	}
	return rz_big_new()
}

big_is_negative :: proc "contextless" (big: Num_Big_Pointer) -> bool {
	if big == nil || rz_big_is_zero(big) != 0 {
		return false
	}
	// -0x...
	text := rz_big_to_hexstr(big)
	defer free(text)
	return text != nil && text[0] == '-'
}

num_value_is_negative_big :: #force_inline proc "contextless" (value: ^Num_Value) -> bool {
	return value.kind == .Big && big_is_negative(value.val.big)
}

// Same as num_from_big(), but a number that fits becomes an integer.
num_from_big_reduced :: proc "contextless" (big: Num_Big_Pointer) -> Num_Value {
	low := rz_big_to_int(big)
	is_negative := big_is_negative(big)
	same := big_from_i64(low) if is_negative else big_from_u64(u64(low))
	defer rz_big_free(same)
	if same == nil || rz_big_cmp(big, same) != 0 {
		return num_from_big(big)
	}
	rz_big_free(big)
	return {kind = .Ut64, negative = c.bool(is_negative), val = {n = u64(low)}}
}

@(private = "file")
decimal_from_u64 :: proc "contextless" (number: u64) -> Num_Decimal_Pointer {
	if number <= u64(max(i64)) {
		return rz_big_decimal_new_from_int(i64(number))
	}
	text: [21]u8 = ---
	snprintf(raw_data(&text), size_of(text), "%llu", c.ulonglong(number))
	return rz_big_decimal_new_from_str(cstring(raw_data(&text)))
}

@(private = "file")
decimal_from_big :: proc "contextless" (big: Num_Big_Pointer) -> Num_Decimal_Pointer {
	text := rz_big_to_decstr(big) if big != nil else nil
	if text == nil {
		return nil
	}
	defer free(text)
	return rz_big_decimal_new_from_str(cstring(text))
}

num_operand_decimal :: proc "contextless" (value: ^Num_Value) -> Num_Decimal_Pointer {
	switch value.kind {
	case .Big_Decimal:
		return rz_big_decimal_dup(value.val.big_decimal) if value.val.big_decimal != nil else nil
	case .Ut64:
		if value.negative {
			return rz_big_decimal_new_from_int(i64(value.val.n))
		}
		return decimal_from_u64(value.val.n)
	case .Big:
		return decimal_from_big(value.val.big)
	case .Bit_Vector:
		bits := value.val.bit_vector
		if bits == nil || rz_bv_len(bits) <= 64 {
			return decimal_from_u64(num_operand_u64(value))
		}
		big := big_from_bits(bits)
		defer rz_big_free(big)
		return decimal_from_big(big)
	case .Float:
		text: [32]u8 = ---
		snprintf(raw_data(&text), size_of(text), "%.17g", value.val.d)
		return rz_big_decimal_new_from_str(cstring(raw_data(&text)))
	case .None:
	}
	return rz_big_decimal_new_from_int(0)
}

// Convert an operand to width bits. Negative integers are extended with their sign,
// others with zeros.
num_operand_bits :: proc "contextless" (value: ^Num_Value, width: u32) -> ^Bit_Vector {
	if value.kind == .Bit_Vector && value.val.bit_vector != nil {
		return rz_bv_cast(value.val.bit_vector, width, false)
	}
	if value.kind == .Ut64 && value.negative {
		return rz_bv_new_from_st64(width, i64(value.val.n))
	}
	return rz_bv_new_from_ut64(width, num_operand_u64(value))
}

// The lowest width bits of the magnitude of big.
bits_from_big :: proc "contextless" (big: Num_Big_Pointer, width: u32) -> ^Bit_Vector {
	text := rz_big_to_hexstr(big)
	if text == nil {
		return nil
	}
	defer free(text)
	bits := rz_bv_new(width)
	if bits == nil {
		return nil
	}
	digits := num_hex_digits(string(cstring(text)))
	position: u32
	#reverse for digit in transmute([]u8)digits {
		nibble: u8
		rz_hex_to_byte(&nibble, digit)
		for bit in u32(0) ..< 4 {
			if position == width {
				return bits
			}
			rz_bv_set(bits, position, nibble >> bit & 1 != 0)
			position += 1
		}
	}
	return bits
}

// Returns the digits of the result of rz_big_to_hexstr() without leading zeros.
num_hex_digits :: proc "contextless" (text: string) -> string {
	start := 1 if len(text) != 0 && text[0] == '-' else 0
	start += len("0x")
	for start < len(text) && text[start] == '0' {
		start += 1
	}
	return text[min(start, len(text)):]
}

// How two values compare. Only floats can be unordered.
Num_Ordering :: enum {
	Less,
	Equal,
	Greater,
	Unordered,
}

@(private = "file")
ordering_from_difference :: #force_inline proc "contextless" (difference: c.int) -> Num_Ordering {
	switch {
	case difference < 0:
		return .Less
	case difference > 0:
		return .Greater
	}
	return .Equal
}

// Which kind of arithmetic two operands need. The later one wins.
Num_Mode :: enum {
	Integer,
	Bit_Vector,
	Big,
	Decimal,
	Float,
}

num_mode :: proc "contextless" (a, b: ^Num_Value) -> Num_Mode {
	mode_of :: #force_inline proc "contextless" (value: ^Num_Value) -> Num_Mode {
		#partial switch value.kind {
		case .Float:
			return .Float
		case .Big_Decimal:
			return .Decimal
		case .Big:
			return .Big
		case .Bit_Vector:
			return .Bit_Vector
		}
		return .Integer
	}
	return max(mode_of(a), mode_of(b))
}

// The width of the wider bit vector.
num_common_width :: proc "contextless" (a, b: ^Num_Value) -> (width: u32) {
	for value in ([2]^Num_Value{a, b}) {
		if value.kind == .Bit_Vector && value.val.bit_vector != nil {
			width = max(width, rz_bv_len(value.val.bit_vector))
		}
	}
	return width if width != 0 else 64
}

// Compare in the arithmetic of num_mode(), where bit vectors are unsigned. Reports an
// error and returns ok = false without memory.
num_compare :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	a, b: ^Num_Value,
) -> (
	ordering: Num_Ordering,
	ok: bool,
) {
	switch num_mode(a, b) {
	case .Integer:
		x, y := num_integer_value(a), num_integer_value(b)
		return .Less if x < y else .Greater if x > y else .Equal, true
	case .Float:
		x, y := num_operand_f64(a), num_operand_f64(b)
		return .Less if x < y else .Greater if x > y else .Equal if x == y else .Unordered, true
	case .Decimal:
		x, y := num_operand_decimal(a), num_operand_decimal(b)
		if x != nil && y != nil {
			ordering, ok = ordering_from_difference(rz_big_decimal_cmp(x, y)), true
		} else {
			num_fail_memory(evaluator, "out of memory in decimal comparison")
		}
		rz_big_decimal_free(x)
		rz_big_decimal_free(y)
	case .Big:
		x, y := num_operand_big(a, true), num_operand_big(b, true)
		if x != nil && y != nil {
			ordering, ok = ordering_from_difference(rz_big_cmp(x, y)), true
		} else {
			num_fail_memory(evaluator)
		}
		rz_big_free(x)
		rz_big_free(y)
	case .Bit_Vector:
		width := num_common_width(a, b)
		x, y := num_operand_bits(a, width), num_operand_bits(b, width)
		if x != nil && y != nil {
			ordering, ok = .Less if rz_bv_ult(x, y) else .Equal if rz_bv_eq(x, y) else .Greater, true
		} else {
			num_fail_memory(evaluator, "out of memory in bitvector comparison")
		}
		rz_bv_free(x)
		rz_bv_free(y)
	}
	return
}

@(private = "file")
release_stored_value :: proc "c" (stored: rawptr) {
	if stored != nil {
		num_value_fini((^Num_Value)(stored))
		free(stored)
	}
}

// Create a store for the variables of an evaluation, which maps names to Num_Value.
// RzNumMathOptions.vars uses it to keep variables for later evaluations.
@(export)
rz_num_value_store_new :: proc "c" () -> ^HtSP {
	return ht_sp_new(.Duplicate, nil, release_stored_value)
}

@(export)
rz_num_value_store_free :: proc "c" (store: ^HtSP) {
	ht_sp_free(store)
}

// Replaces an older value of the name. Returns false without memory.
num_store_value :: proc "contextless" (store: ^HtSP, name: cstring, value: ^Num_Value) -> bool {
	stored := (^Num_Value)(malloc(size_of(Num_Value)))
	if stored == nil {
		return false
	}
	is_cloned: bool
	stored^, is_cloned = num_value_clone(value)
	if !is_cloned || !ht_sp_update(store, name, stored) {
		release_stored_value(stored)
		return false
	}
	return true
}
