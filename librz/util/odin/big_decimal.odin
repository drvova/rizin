// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	strtod :: proc(text: cstring, end: ^cstring) -> f64 ---
}

// Mirrors RzBigDecimal in rz_big.h: mantissa * 10^(-scale).
Big_Decimal :: struct {
	mantissa: ^Num_Big,
	scale:    u32,
}

// test_rz_big_layout checks the C side of the same layout.
#assert(offset_of(Big_Decimal, mantissa) == 0)
#assert(offset_of(Big_Decimal, scale) == size_of(rawptr))
#assert(size_of(Big_Decimal) == 2 * size_of(rawptr))

// Mirrors RZ_BIG_DECIMAL_DEFAULT_PREC.
@(private = "file")
DEFAULT_PRECISION :: 34

// Larger scales are rejected.
@(private = "file")
MAX_SCALE :: i64(max(i32))

// Returns nil if the scale is out of range or the allocation fails.
@(private = "file")
decimal_new :: proc "contextless" (mantissa: ^Num_Big, scale: i64) -> ^Big_Decimal {
	if scale > MAX_SCALE {
		return nil
	}
	decimal := (^Big_Decimal)(malloc(size_of(Big_Decimal)))
	if decimal == nil {
		return nil
	}
	copied := (^Num_Big)(malloc(size_of(Num_Big)))
	if copied == nil {
		free(decimal)
		return nil
	}
	copied^ = mantissa^
	decimal^ = {copied, u32(scale)}
	return decimal
}

// Multiply by 10^exponent, which wraps like every other operation.
@(private = "file")
scale_up :: proc "contextless" (big: ^Num_Big, exponent: i64) {
	// 10^exponent is a multiple of 2^exponent.
	if exponent >= BIG_BITS {
		big^ = {sign = 1}
		return
	}
	if exponent == 0 {
		return
	}
	power := power_of_ten(exponent)
	big_multiply(big, big, &power)
}

// The exponent must be less than the width in bits.
@(private = "file")
power_of_ten :: proc "contextless" (exponent: i64) -> Num_Big {
	power := big_from_magnitude(1)
	count := 1
	rest := exponent
	for rest >= BIG_CHUNK_DIGITS {
		count = big_multiply_word(&power, count, BIG_CHUNK, 0)
		rest -= BIG_CHUNK_DIGITS
	}
	factor: u32 = 1
	for _ in 0 ..< rest {
		factor *= 10
	}
	big_multiply_word(&power, count, factor, 0)
	return power
}

// Round to the nearest multiple of 10^count and divide by it, away from zero if
// both are equally near.
@(private = "file")
round_and_drop :: proc "contextless" (big: ^Num_Big, count: i64) {
	sign := big.sign
	big.sign = 1
	divisor := power_of_ten(count)
	half := power_of_ten(count - 1)
	big_multiply_word(&half, BIG_WORDS, 5, 0)
	quotient, remainder := big_divide(big, &divisor)
	// The sum of the magnitude and a half may not fit.
	if big_compare_magnitudes(&remainder, &half) >= 0 {
		one := big_from_magnitude(1)
		big_add(&quotient, &quotient, &one)
	}
	big^ = quotient
	if !big_is_zero(big) {
		big.sign = sign
	}
}

// Read the mantissa and the scale of "[+-]ddd[.ddd][eE[+-]ddd]", which may be
// surrounded by spaces and tabs.
@(private = "file")
parse_decimal :: proc "contextless" (text: string) -> (mantissa: Num_Big, scale: i64, ok: bool) {
	skip_blanks :: proc "contextless" (text: string) -> string {
		text := text
		for len(text) > 0 && (text[0] == ' ' || text[0] == '\t') {
			text = text[1:]
		}
		return text
	}
	skip_sign :: proc "contextless" (text: string) -> (rest: string, is_negative: bool) {
		if len(text) > 0 && (text[0] == '+' || text[0] == '-') {
			return text[1:], text[0] == '-'
		}
		return text, false
	}
	is_digit :: #force_inline proc "contextless" (text: string) -> bool {
		return len(text) > 0 && text[0] >= '0' && text[0] <= '9'
	}

	rest, is_negative := skip_sign(skip_blanks(text))
	words := 0
	// Digits which are not in the mantissa yet
	chunk: u32
	factor: u32 = 1
	has_digits := false
	for is_fraction in ([2]bool{false, true}) {
		if is_fraction {
			if len(rest) == 0 || rest[0] != '.' {
				break
			}
			rest = rest[1:]
		}
		for is_digit(rest) {
			chunk = chunk * 10 + u32(rest[0] - '0')
			factor *= 10
			if factor == BIG_CHUNK {
				words = big_multiply_word(&mantissa, words, factor, chunk)
				chunk, factor = 0, 1
			}
			has_digits = true
			scale += i64(is_fraction)
			rest = rest[1:]
		}
	}
	if !has_digits {
		return
	}
	big_multiply_word(&mantissa, words, factor, chunk)
	mantissa.sign = -1 if is_negative && !big_is_zero(&mantissa) else 1

	if len(rest) > 0 && (rest[0] == 'e' || rest[0] == 'E') {
		is_exponent_negative: bool
		rest, is_exponent_negative = skip_sign(rest[1:])
		if !is_digit(rest) {
			return
		}
		exponent: i64
		for is_digit(rest) {
			if exponent > (MAX_SCALE - 9) / 10 {
				return
			}
			exponent = exponent * 10 + i64(rest[0] - '0')
			rest = rest[1:]
		}
		scale -= -exponent if is_exponent_negative else exponent
	}
	ok = len(skip_blanks(rest)) == 0
	return
}

// Compare the magnitudes of two decimals which are not zero. It works on the
// digits, because a common scale may need more than a mantissa can hold.
@(private = "file")
compare_magnitudes :: proc "contextless" (a, b: ^Big_Decimal) -> c.int {
	a_buffer, b_buffer: Big_Digits = ---, ---
	a_digits := big_decimal_digits(a.mantissa, &a_buffer)
	b_digits := big_decimal_digits(b.mantissa, &b_buffer)
	a_integral := i64(len(a_digits)) - i64(a.scale)
	b_integral := i64(len(b_digits)) - i64(b.scale)
	if a_integral != b_integral {
		return 1 if a_integral > b_integral else -1
	}
	for i in 0 ..< max(len(a_digits), len(b_digits)) {
		a_digit := a_digits[i] if i < len(a_digits) else '0'
		b_digit := b_digits[i] if i < len(b_digits) else '0'
		if a_digit != b_digit {
			return 1 if a_digit > b_digit else -1
		}
	}
	return 0
}

@(private = "file")
sign_of :: proc "contextless" (big: ^Num_Big) -> c.int {
	return 0 if big_is_zero(big) else big.sign
}

when HAVE_OPENSSL {
	@(default_calling_convention = "c")
	foreign {
		rz_big_decimal_free :: proc(decimal: ^Big_Decimal) ---
		rz_big_decimal_dup :: proc(decimal: ^Big_Decimal) -> ^Big_Decimal ---
		rz_big_decimal_new_from_int :: proc(value: i64) -> ^Big_Decimal ---
		rz_big_decimal_new_from_str :: proc(source: cstring) -> ^Big_Decimal ---
		rz_big_decimal_add :: proc(a, b: ^Big_Decimal) -> ^Big_Decimal ---
		rz_big_decimal_sub :: proc(a, b: ^Big_Decimal) -> ^Big_Decimal ---
		rz_big_decimal_mul :: proc(a, b: ^Big_Decimal) -> ^Big_Decimal ---
		rz_big_decimal_div :: proc(a, b: ^Big_Decimal, precision: u32) -> ^Big_Decimal ---
		rz_big_decimal_neg :: proc(a: ^Big_Decimal) -> ^Big_Decimal ---
		rz_big_decimal_cmp :: proc(a, b: ^Big_Decimal) -> c.int ---
		rz_big_decimal_is_zero :: proc(decimal: ^Big_Decimal) -> c.bool ---
		rz_big_decimal_to_str :: proc(decimal: ^Big_Decimal) -> [^]u8 ---
		rz_big_decimal_to_ut64 :: proc(decimal: ^Big_Decimal) -> u64 ---
		rz_big_decimal_to_double :: proc(decimal: ^Big_Decimal) -> f64 ---
	}
} else {

// The body is not indented, like the one of an include guard.

@(export)
rz_big_decimal_free :: proc "c" (decimal: ^Big_Decimal) {
	if decimal != nil {
		free(decimal.mantissa)
		free(decimal)
	}
}

@(export)
rz_big_decimal_dup :: proc "c" (decimal: ^Big_Decimal) -> ^Big_Decimal {
	if !precondition(decimal != nil) {
		return nil
	}
	return decimal_new(decimal.mantissa, i64(decimal.scale))
}

@(export)
rz_big_decimal_new_from_int :: proc "c" (value: i64) -> ^Big_Decimal {
	mantissa: Num_Big = ---
	// The number does not escape.
	rz_big_from_int((^Num_Big)(rawptr(&mantissa)), value)
	return decimal_new(&mantissa, 0)
}

// Returns nil for malformed input. A negative scale is folded into the mantissa,
// which wraps if it has more digits than fit.
@(export)
rz_big_decimal_new_from_str :: proc "c" (source: cstring) -> ^Big_Decimal {
	if !precondition(source != nil) {
		return nil
	}
	mantissa, scale, ok := parse_decimal(string(source))
	if !ok || scale < -MAX_SCALE {
		return nil
	}
	if scale < 0 {
		scale_up(&mantissa, -scale)
		scale = 0
	}
	return decimal_new(&mantissa, scale)
}

@(export)
rz_big_decimal_add :: proc "c" (a, b: ^Big_Decimal) -> ^Big_Decimal {
	if !precondition(a != nil && b != nil) {
		return nil
	}
	scale := max(a.scale, b.scale)
	sum := a.mantissa^
	scale_up(&sum, i64(scale - a.scale))
	other := b.mantissa^
	scale_up(&other, i64(scale - b.scale))
	big_add(&sum, &sum, &other)
	return decimal_new(&sum, i64(scale))
}

@(export)
rz_big_decimal_sub :: proc "c" (a, b: ^Big_Decimal) -> ^Big_Decimal {
	if !precondition(a != nil && b != nil) {
		return nil
	}
	scale := max(a.scale, b.scale)
	difference := a.mantissa^
	scale_up(&difference, i64(scale - a.scale))
	other := b.mantissa^
	scale_up(&other, i64(scale - b.scale))
	big_subtract(&difference, &difference, &other)
	return decimal_new(&difference, i64(scale))
}

@(export)
rz_big_decimal_mul :: proc "c" (a, b: ^Big_Decimal) -> ^Big_Decimal {
	if !precondition(a != nil && b != nil) {
		return nil
	}
	product: Num_Big = ---
	big_multiply(&product, a.mantissa, b.mantissa)
	return decimal_new(&product, i64(a.scale) + i64(b.scale))
}

@(export)
rz_big_decimal_neg :: proc "c" (a: ^Big_Decimal) -> ^Big_Decimal {
	if !precondition(a != nil) {
		return nil
	}
	negated := a.mantissa^
	negated.sign = -sign_of(&negated)
	if negated.sign == 0 {
		negated.sign = 1
	}
	return decimal_new(&negated, i64(a.scale))
}

// Keeps precision significant digits, or fewer if the scaled dividend would not
// fit. A precision of zero selects the default one. Returns nil if b is zero.
@(export)
rz_big_decimal_div :: proc "c" (a, b: ^Big_Decimal, precision: u32) -> ^Big_Decimal {
	if !precondition(a != nil && b != nil) || big_is_zero(b.mantissa) {
		return nil
	}
	if big_is_zero(a.mantissa) {
		return rz_big_decimal_new_from_int(0)
	}
	precision := i64(precision) if precision != 0 else DEFAULT_PRECISION
	buffer: Big_Digits = ---
	a_digits := i64(len(big_decimal_digits(a.mantissa, &buffer)))
	b_digits := i64(len(big_decimal_digits(b.mantissa, &buffer)))
	// The integer quotient gets at least one digit more than needed if possible.
	shift := max(min(precision + 1 - a_digits + b_digits, BIG_DECIMAL_DIGITS - a_digits), 0)
	dividend := a.mantissa^
	scale_up(&dividend, shift)
	quotient, _ := big_divide(&dividend, b.mantissa)

	scale := shift + i64(a.scale) - i64(b.scale)
	excess := i64(len(big_decimal_digits(&quotient, &buffer))) - precision
	if excess > 0 {
		round_and_drop(&quotient, excess)
		scale -= excess
	}
	if scale < 0 {
		scale_up(&quotient, -scale)
		scale = 0
	}
	return decimal_new(&quotient, scale)
}

@(export)
rz_big_decimal_cmp :: proc "c" (a, b: ^Big_Decimal) -> c.int {
	if !precondition(a != nil && b != nil) {
		return 0
	}
	a_sign, b_sign := sign_of(a.mantissa), sign_of(b.mantissa)
	switch {
	case a_sign != b_sign:
		return 1 if a_sign > b_sign else -1
	case a_sign == 0:
		return 0
	case a.scale == b.scale:
		return big_compare_magnitudes(a.mantissa, b.mantissa) * a_sign
	}
	return compare_magnitudes(a, b) * a_sign
}

@(export)
rz_big_decimal_is_zero :: proc "c" (decimal: ^Big_Decimal) -> c.bool {
	if !precondition(decimal != nil) {
		return true
	}
	return big_is_zero(decimal.mantissa)
}

// Writes all digits without an exponent and without trailing zeros after the
// point.
@(export)
rz_big_decimal_to_str :: proc "c" (decimal: ^Big_Decimal) -> [^]u8 {
	if !precondition(decimal != nil) {
		return nil
	}
	buffer: Big_Digits = ---
	digits := big_decimal_digits(decimal.mantissa, &buffer)
	is_zero := digits[0] == '0'
	scale := i64(decimal.scale)
	integral := digits[:max(i64(len(digits)) - scale, 0)]
	fraction := digits[len(integral):]
	leading_zeros := scale - i64(len(fraction))
	for len(fraction) > 0 && fraction[len(fraction) - 1] == '0' {
		fraction = fraction[:len(fraction) - 1]
	}
	if len(fraction) == 0 {
		leading_zeros = 0
	}

	// Room for a sign, a zero in front of the point, the point and the NUL
	size := i64(len(digits)) + leading_zeros + 4
	if size > i64(max(int)) {
		return nil
	}
	text := ([^]u8)(malloc(c.size_t(size)))
	if text == nil {
		return nil
	}
	length := 0
	if decimal.mantissa.sign < 0 && !is_zero {
		text[0] = '-'
		length = 1
	}
	if len(integral) == 0 {
		text[length] = '0'
		length += 1
	}
	length += copy(text[length:][:len(integral)], integral)
	if len(fraction) > 0 {
		text[length] = '.'
		length += 1
		memset(text[length:], '0', c.size_t(leading_zeros))
		length += int(leading_zeros)
		length += copy(text[length:][:len(fraction)], fraction)
	}
	text[length] = 0
	return text
}

// Returns the low 64 bits of the integral part.
@(export)
rz_big_decimal_to_ut64 :: proc "c" (decimal: ^Big_Decimal) -> u64 {
	if !precondition(decimal != nil) {
		return 0
	}
	if decimal.scale == 0 {
		return u64(big_to_i64(decimal.mantissa))
	}
	// Every mantissa is less than 10^scale then, which may not fit.
	if decimal.scale > BIG_DECIMAL_DIGITS {
		return 0
	}
	divisor := power_of_ten(i64(decimal.scale))
	quotient, _ := big_divide(decimal.mantissa, &divisor)
	return u64(big_to_i64(&quotient))
}

@(export)
rz_big_decimal_to_double :: proc "c" (decimal: ^Big_Decimal) -> f64 {
	if !precondition(decimal != nil) {
		return 0
	}
	text := rz_big_decimal_to_str(decimal)
	if text == nil {
		return 0
	}
	defer free(text)
	return strtod(cstring(text), nil)
}

}
