// SPDX-FileCopyrightText: 2020 FXTi <zjxiang1998@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Mirrors HAVE_LIB_SSL: a big number is a BIGNUM then, which only big-ssl.c may
// access, and nothing is exported from here and from big_decimal.odin.
HAVE_OPENSSL :: #config(HAVE_OPENSSL, false)

BIG_WORDS :: 128
BIG_WORD_BITS :: 32
BIG_BITS :: BIG_WORDS * BIG_WORD_BITS

// The number of decimal digits which always fit: BIG_BITS * log10(2). The
// largest value has one more.
BIG_DECIMAL_DIGITS :: BIG_BITS * 30103 / 100000

// Mirrors RzNumBig in rz_big.h: the magnitude, least significant word first, and
// its sign, which is 1 or -1. Zero is not negative. Results wrap to the width.
Num_Big :: struct {
	words: [BIG_WORDS]u32,
	sign:  c.int,
}

// test_rz_big_layout checks the C side of the same layout.
#assert(offset_of(Num_Big, words) == 0)
#assert(offset_of(Num_Big, sign) == 512)
#assert(size_of(Num_Big) == 516)

// The largest power of ten which fits into a word, and its number of zeros.
BIG_CHUNK :: 1_000_000_000
BIG_CHUNK_DIGITS :: 9

big_from_magnitude :: proc "contextless" (magnitude: u64) -> (result: Num_Big) {
	result.words[0] = u32(magnitude)
	result.words[1] = u32(magnitude >> BIG_WORD_BITS)
	result.sign = 1
	return
}

// Count the words up to the most significant one which is not zero.
@(private = "file")
significant_words :: #force_inline proc "contextless" (big: ^Num_Big) -> int {
	count := BIG_WORDS
	for count > 0 && big.words[count - 1] == 0 {
		count -= 1
	}
	return count
}

// The position of the most significant bit which is set, plus one.
@(private = "file")
bit_length :: proc "contextless" (big: ^Num_Big) -> uint {
	count := significant_words(big)
	if count == 0 {
		return 0
	}
	return uint(count * BIG_WORD_BITS) - uint(intrinsics.count_leading_zeros(big.words[count - 1]))
}

@(private = "file")
has_bit :: #force_inline proc "contextless" (big: ^Num_Big, position: uint) -> bool {
	return big.words[position / BIG_WORD_BITS] >> (position % BIG_WORD_BITS) & 1 != 0
}

big_is_zero :: #force_inline proc "contextless" (big: ^Num_Big) -> bool {
	for word in big.words {
		if word != 0 {
			return false
		}
	}
	return true
}

big_compare_magnitudes :: proc "contextless" (a, b: ^Num_Big) -> c.int {
	#reverse for word, i in a.words {
		if word != b.words[i] {
			return 1 if word > b.words[i] else -1
		}
	}
	return 0
}

@(private = "file")
add_magnitudes :: proc "contextless" (result, a, b: ^Num_Big, sign: c.int) {
	carry: u64
	any: u32
	for &word, i in result.words {
		sum := u64(a.words[i]) + u64(b.words[i]) + carry
		word = u32(sum)
		any |= word
		carry = sum >> BIG_WORD_BITS
	}
	result.sign = sign if any != 0 else 1
}

@(private = "file")
subtract_magnitudes :: proc "contextless" (result, a, b: ^Num_Big) {
	sign: c.int = 1
	a, b := a, b
	if big_compare_magnitudes(a, b) < 0 {
		sign = -1
		a, b = b, a
	}
	borrow: u64
	for &word, i in result.words {
		difference := u64(a.words[i]) - u64(b.words[i]) - borrow
		word = u32(difference)
		borrow = difference >> 63
	}
	result.sign = sign
}

big_add :: proc "contextless" (result, a, b: ^Num_Big) {
	switch {
	case (a.sign < 0) == (b.sign < 0):
		add_magnitudes(result, a, b, -1 if a.sign < 0 else 1)
	case a.sign < 0:
		subtract_magnitudes(result, b, a)
	case:
		subtract_magnitudes(result, a, b)
	}
}

big_subtract :: proc "contextless" (result, a, b: ^Num_Big) {
	switch {
	case (a.sign < 0) != (b.sign < 0):
		add_magnitudes(result, a, b, -1 if a.sign < 0 else 1)
	case a.sign < 0:
		subtract_magnitudes(result, b, a)
	case:
		subtract_magnitudes(result, a, b)
	}
}

// The result may be an operand. The cost follows the size of the operands, not
// the width.
big_multiply :: proc "contextless" (result, a, b: ^Num_Big) {
	product: [BIG_WORDS]u32
	a_words := a.words[:significant_words(a)]
	b_words := b.words[:significant_words(b)]
	any: u32
	for factor, i in a_words {
		if factor == 0 {
			continue
		}
		row := product[i:]
		count := min(len(b_words), len(row))
		carry: u64
		#no_bounds_check for j in 0 ..< count {
			// Cannot overflow: (B - 1)^2 + 2 * (B - 1) == B^2 - 1 for the word base B.
			sum := u64(factor) * u64(b_words[j]) + u64(row[j]) + carry
			row[j] = u32(sum)
			carry = sum >> BIG_WORD_BITS
		}
		// The rows before end below this word, so it is still zero.
		if count < len(row) {
			row[count] = u32(carry)
		}
	}
	sign := a.sign * b.sign
	for word in product {
		any |= word
	}
	result.words = product
	result.sign = sign if any != 0 else 1
}

// Compute big * factor + addend for a value of count words and return the new
// number of words.
big_multiply_word :: proc "contextless" (big: ^Num_Big, count: int, factor, addend: u32) -> int {
	carry := u64(addend)
	for &word in big.words[:count] {
		carry += u64(word) * u64(factor)
		word = u32(carry)
		carry >>= BIG_WORD_BITS
	}
	if carry == 0 || count == BIG_WORDS {
		return count
	}
	big.words[count] = u32(carry)
	return count + 1
}

// Divide the magnitude in words by a word and return the remainder.
@(private = "file")
divide_by_word :: proc "contextless" (words: []u32, divisor: u32) -> u32 {
	remainder: u64
	#reverse for &word in words {
		dividend := remainder << BIG_WORD_BITS | u64(word)
		word = u32(dividend / u64(divisor))
		remainder = dividend % u64(divisor)
	}
	return u32(remainder)
}

// Divide the magnitudes, b must not be zero. Algorithm D of Knuth, The Art of
// Computer Programming, volume 2, section 4.3.1.
@(private = "file")
divide_magnitudes :: proc "contextless" (a, b: ^Num_Big) -> (quotient, remainder: Num_Big) {
	quotient.sign = 1
	remainder.sign = 1
	a_count := significant_words(a)
	b_count := significant_words(b)
	if a_count < b_count {
		remainder.words = a.words
		return
	}
	if b_count == 1 {
		quotient.words = a.words
		remainder.words[0] = divide_by_word(quotient.words[:a_count], b.words[0])
		return
	}

	// Normalize, so that the top bit of the divisor is set. A shift by the width
	// of a word is zero.
	shift := intrinsics.count_leading_zeros(b.words[b_count - 1])
	divisor: [BIG_WORDS]u32 = ---
	dividend: [BIG_WORDS + 1]u32 = ---
	for i := b_count - 1; i > 0; i -= 1 {
		divisor[i] = b.words[i] << shift | b.words[i - 1] >> (BIG_WORD_BITS - shift)
	}
	divisor[0] = b.words[0] << shift
	dividend[a_count] = a.words[a_count - 1] >> (BIG_WORD_BITS - shift)
	for i := a_count - 1; i > 0; i -= 1 {
		dividend[i] = a.words[i] << shift | a.words[i - 1] >> (BIG_WORD_BITS - shift)
	}
	dividend[0] = a.words[0] << shift

	top := u64(divisor[b_count - 1])
	second := u64(divisor[b_count - 2])
	for j := a_count - b_count; j >= 0; j -= 1 {
		window := dividend[j:][:b_count + 1]
		// Estimate a word of the quotient, which is at most one too large then.
		high := u64(window[b_count]) << BIG_WORD_BITS | u64(window[b_count - 1])
		estimate := high / top
		rest := high % top
		for estimate > u64(max(u32)) || estimate * second > (rest << BIG_WORD_BITS | u64(window[b_count - 2])) {
			estimate -= 1
			rest += top
			if rest > u64(max(u32)) {
				break
			}
		}
		borrow: u64
		#no_bounds_check for i in 0 ..< b_count {
			product := estimate * u64(divisor[i]) + borrow
			borrow = product >> BIG_WORD_BITS + u64(window[i] < u32(product))
			window[i] -= u32(product)
		}
		is_too_large := u64(window[b_count]) < borrow
		window[b_count] -= u32(borrow)
		if is_too_large {
			estimate -= 1
			carry: u64
			#no_bounds_check for i in 0 ..< b_count {
				carry += u64(window[i]) + u64(divisor[i])
				window[i] = u32(carry)
				carry >>= BIG_WORD_BITS
			}
			window[b_count] += u32(carry)
		}
		quotient.words[j] = u32(estimate)
	}
	for i in 0 ..< b_count {
		remainder.words[i] = dividend[i] >> shift | dividend[i + 1] << (BIG_WORD_BITS - shift)
	}
	return
}

// Divide and round towards zero, so that the remainder has the sign of a. The
// divisor must not be zero.
big_divide :: proc "contextless" (a, b: ^Num_Big) -> (quotient, remainder: Num_Big) {
	quotient, remainder = divide_magnitudes(a, b)
	if !big_is_zero(&quotient) {
		quotient.sign = a.sign * b.sign
	}
	if a.sign < 0 && !big_is_zero(&remainder) {
		remainder.sign = -1
	}
	return
}

// Replace the value by its remainder. It stays as it is if the modulus is zero.
@(private = "file")
reduce :: proc "contextless" (value, modulus: ^Num_Big) {
	if precondition(!big_is_zero(modulus)) {
		_, value^ = big_divide(value, modulus)
	}
}

// Shift by less than the width.
@(private = "file")
shift_left :: proc "contextless" (big: ^Num_Big, count: uint) {
	words := int(count / BIG_WORD_BITS)
	bits := count % BIG_WORD_BITS
	if words != 0 {
		copy(big.words[words:], big.words[:BIG_WORDS - words])
		for &word in big.words[:words] {
			word = 0
		}
	}
	if bits != 0 {
		for i := BIG_WORDS - 1; i > 0; i -= 1 {
			big.words[i] = big.words[i] << bits | big.words[i - 1] >> (BIG_WORD_BITS - bits)
		}
		big.words[0] <<= bits
	}
}

// Shift by less than the width.
@(private = "file")
shift_right :: proc "contextless" (big: ^Num_Big, count: uint) {
	words := int(count / BIG_WORD_BITS)
	bits := count % BIG_WORD_BITS
	if words != 0 {
		copy(big.words[:], big.words[words:])
		for &word in big.words[BIG_WORDS - words:] {
			word = 0
		}
	}
	if bits != 0 {
		for i in 0 ..< BIG_WORDS - 1 {
			big.words[i] = big.words[i] >> bits | big.words[i + 1] << (BIG_WORD_BITS - bits)
		}
		big.words[BIG_WORDS - 1] >>= bits
	}
}

// The low 64 bits of the value in two's complement.
big_to_i64 :: proc "contextless" (big: ^Num_Big) -> i64 {
	magnitude := u64(big.words[1]) << BIG_WORD_BITS | u64(big.words[0])
	return i64(-magnitude if big.sign < 0 else magnitude)
}

Big_Digits :: [BIG_DECIMAL_DIGITS + 1 + BIG_CHUNK_DIGITS]u8

// Write the decimal digits of the magnitude to the end of buffer.
big_decimal_digits :: proc "contextless" (big: ^Num_Big, buffer: ^Big_Digits) -> []u8 {
	magnitude := big.words
	count := significant_words(big)
	start := len(buffer)
	for count > 0 {
		chunk := divide_by_word(magnitude[:count], BIG_CHUNK)
		for count > 0 && magnitude[count - 1] == 0 {
			count -= 1
		}
		// Only the most significant chunk has no leading zeros.
		for digits := 0; digits < BIG_CHUNK_DIGITS && (count > 0 || chunk != 0); digits += 1 {
			start -= 1
			buffer[start] = '0' + u8(chunk % 10)
			chunk /= 10
		}
	}
	if start == len(buffer) {
		start -= 1
		buffer[start] = '0'
	}
	return buffer[start:]
}

// Read up to eight hexadecimal digits like sscanf() with "%8x": there may be
// spaces, a sign and a "0x" in front, of which the spaces do not count. It is
// zero if there are no digits.
@(private = "file")
scan_word :: proc "contextless" (text: []u8) -> u32 {
	text := text
	for len(text) > 0 && (text[0] == ' ' || (text[0] >= '\t' && text[0] <= '\r')) {
		text = text[1:]
	}
	text = text[:min(len(text), 8)]
	is_negative := false
	if len(text) > 0 && (text[0] == '-' || text[0] == '+') {
		is_negative = text[0] == '-'
		text = text[1:]
	}
	if len(text) > 1 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X') {
		text = text[2:]
	}
	value: u32
	digits: for character in text {
		digit: u8
		switch character {
		case '0' ..= '9':
			digit = character - '0'
		case 'a' ..= 'f':
			digit = character - 'a' + 10
		case 'A' ..= 'F':
			digit = character - 'A' + 10
		case:
			break digits
		}
		value = value << 4 | u32(digit)
	}
	return -value if is_negative else value
}

when HAVE_OPENSSL {
	@(default_calling_convention = "c")
	foreign {
		rz_big_new :: proc() -> ^Num_Big ---
		rz_big_free :: proc(big: ^Num_Big) ---
		rz_big_init :: proc(big: ^Num_Big) ---
		rz_big_fini :: proc(big: ^Num_Big) ---
		rz_big_from_int :: proc(big: ^Num_Big, value: i64) ---
		rz_big_to_int :: proc(big: ^Num_Big) -> i64 ---
		rz_big_from_hexstr :: proc(big: ^Num_Big, source: cstring) ---
		rz_big_to_hexstr :: proc(big: ^Num_Big) -> [^]u8 ---
		rz_big_to_decstr :: proc(big: ^Num_Big) -> [^]u8 ---
		rz_big_assign :: proc(destination, source: ^Num_Big) ---
		rz_big_add :: proc(result, a, b: ^Num_Big) ---
		rz_big_sub :: proc(result, a, b: ^Num_Big) ---
		rz_big_mul :: proc(result, a, b: ^Num_Big) ---
		rz_big_div :: proc(result, a, b: ^Num_Big) ---
		rz_big_mod :: proc(result, a, b: ^Num_Big) ---
		rz_big_divmod :: proc(quotient, remainder, a, b: ^Num_Big) ---
		rz_big_and :: proc(result, a, b: ^Num_Big) ---
		rz_big_or :: proc(result, a, b: ^Num_Big) ---
		rz_big_xor :: proc(result, a, b: ^Num_Big) ---
		rz_big_lshift :: proc(result, a: ^Num_Big, count: c.size_t) ---
		rz_big_rshift :: proc(result, a: ^Num_Big, count: c.size_t) ---
		rz_big_cmp :: proc(a, b: ^Num_Big) -> c.int ---
		rz_big_is_zero :: proc(big: ^Num_Big) -> c.int ---
		rz_big_inc :: proc(big: ^Num_Big) ---
		rz_big_dec :: proc(big: ^Num_Big) ---
		rz_big_powm :: proc(result, a, b, modulus: ^Num_Big) ---
		rz_big_pow :: proc(result, a, b: ^Num_Big) ---
		rz_big_isqrt :: proc(result, a: ^Num_Big) ---
	}
} else {

// The body is not indented, like the one of an include guard.

@(export)
rz_big_new :: proc "c" () -> ^Num_Big {
	big := (^Num_Big)(malloc(size_of(Num_Big)))
	if big != nil {
		big.words = {}
		big.sign = 1
	}
	return big
}

@(export)
rz_big_free :: proc "c" (big: ^Num_Big) {
	free(big)
}

@(export)
rz_big_init :: proc "c" (big: ^Num_Big) {
	if precondition(big != nil) {
		big^ = {sign = 1}
	}
}

@(export)
rz_big_fini :: proc "c" (big: ^Num_Big) {
	if precondition(big != nil) {
		big^ = {sign = 1}
	}
}

@(export)
rz_big_from_int :: proc "c" (big: ^Num_Big, value: i64) {
	if !precondition(big != nil) {
		return
	}
	// The negation of the unsigned value also works for the smallest integer.
	big^ = big_from_magnitude(-u64(value) if value < 0 else u64(value))
	if value < 0 {
		big.sign = -1
	}
}

@(export)
rz_big_to_int :: proc "c" (big: ^Num_Big) -> i64 {
	if !precondition(big != nil) {
		return 0
	}
	return big_to_i64(big)
}

// Reads words of eight characters from the end of the text. A word with other
// characters has the value of the digits in front of them.
@(export)
rz_big_from_hexstr :: proc "c" (big: ^Num_Big, source: cstring) {
	if !precondition(big != nil && source != nil) {
		return
	}
	text := ([^]u8)(source)[:strlen(source)]
	big^ = {sign = 1}
	is_negative := len(text) > 0 && text[0] == '-'
	if is_negative {
		text = text[1:]
	}
	if len(text) >= 2 && text[0] == '0' && text[1] == 'x' {
		text = text[2:]
	}
	if !precondition(len(text) > 0) {
		return
	}
	end := len(text)
	for &word in big.words {
		if end <= 0 {
			break
		}
		// Only spaces make a word read beyond its end, except for the first one.
		word = scan_word(text[end - 8:] if end >= 8 else text[:end])
		end -= 8
	}
	if is_negative && !big_is_zero(big) {
		big.sign = -1
	}
}

@(export)
rz_big_to_hexstr :: proc "c" (big: ^Num_Big) -> [^]u8 {
	if !precondition(big != nil) {
		return nil
	}
	count := significant_words(big)
	digits := 1
	if count > 0 {
		digits = count * 8 - int(intrinsics.count_leading_zeros(big.words[count - 1])) / 4
	}
	start := 3 if count > 0 && big.sign < 0 else 2
	text := ([^]u8)(malloc(c.size_t(start + digits + 1)))
	if text == nil {
		return nil
	}
	text[0] = '-'
	text[start - 2] = '0'
	text[start - 1] = 'x'
	text[start + digits] = 0
	hex_digits := "0123456789abcdef"
	for &character, i in text[start:][:digits] {
		position := uint(digits - 1 - i)
		character = hex_digits[big.words[position / 8] >> (position % 8 * 4) & 0xf]
	}
	return text
}

@(export)
rz_big_to_decstr :: proc "c" (big: ^Num_Big) -> [^]u8 {
	if !precondition(big != nil) {
		return nil
	}
	buffer: Big_Digits = ---
	digits := big_decimal_digits(big, &buffer)
	start := 1 if big.sign < 0 && digits[0] != '0' else 0
	text := ([^]u8)(malloc(c.size_t(start + len(digits) + 1)))
	if text == nil {
		return nil
	}
	text[0] = '-'
	copy(text[start:][:len(digits)], digits)
	text[start + len(digits)] = 0
	return text
}

@(export)
rz_big_assign :: proc "c" (destination, source: ^Num_Big) {
	if precondition(destination != nil && source != nil) {
		destination^ = source^
	}
}

@(export)
rz_big_add :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) {
		big_add(result, a, b)
	}
}

@(export)
rz_big_sub :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) {
		big_subtract(result, a, b)
	}
}

@(export)
rz_big_mul :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) {
		big_multiply(result, a, b)
	}
}

@(export)
rz_big_div :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) && precondition(!big_is_zero(b)) {
		result^, _ = big_divide(a, b)
	}
}

@(export)
rz_big_mod :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) && precondition(!big_is_zero(b)) {
		_, result^ = big_divide(a, b)
	}
}

@(export)
rz_big_divmod :: proc "c" (quotient, remainder, a, b: ^Num_Big) {
	if !precondition(quotient != nil && a != nil && b != nil) || !precondition(!big_is_zero(b)) {
		return
	}
	rest: Num_Big = ---
	quotient^, rest = big_divide(a, b)
	// The quotient is stored without a remainder, too.
	if precondition(remainder != nil) {
		remainder^ = rest
	}
}

@(export)
rz_big_and :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) && precondition(a.sign > 0 && b.sign > 0) {
		for &word, i in result.words {
			word = a.words[i] & b.words[i]
		}
		result.sign = 1
	}
}

@(export)
rz_big_or :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) && precondition(a.sign > 0 && b.sign > 0) {
		for &word, i in result.words {
			word = a.words[i] | b.words[i]
		}
		result.sign = 1
	}
}

@(export)
rz_big_xor :: proc "c" (result, a, b: ^Num_Big) {
	if precondition(result != nil && a != nil && b != nil) && precondition(a.sign > 0 && b.sign > 0) {
		for &word, i in result.words {
			word = a.words[i] ~ b.words[i]
		}
		result.sign = 1
	}
}

// The previous value of the result must not be negative.
@(export)
rz_big_lshift :: proc "c" (result, a: ^Num_Big, count: c.size_t) {
	if !precondition(result != nil && a != nil) || !precondition(a.sign > 0 && result.sign > 0) {
		return
	}
	result^ = a^
	if count >= BIG_BITS {
		result.words = {}
	} else {
		shift_left(result, uint(count))
	}
}

// The previous value of the result must not be negative.
@(export)
rz_big_rshift :: proc "c" (result, a: ^Num_Big, count: c.size_t) {
	if !precondition(result != nil && a != nil) || !precondition(a.sign > 0 && result.sign > 0) {
		return
	}
	result^ = a^
	if count >= BIG_BITS {
		result.words = {}
	} else {
		shift_right(result, uint(count))
	}
}

@(export)
rz_big_cmp :: proc "c" (a, b: ^Num_Big) -> c.int {
	if !precondition(a != nil && b != nil) {
		return 0
	}
	if a.sign != b.sign {
		return 1 if a.sign > 0 else -1
	}
	return big_compare_magnitudes(a, b) * a.sign
}

@(export)
rz_big_is_zero :: proc "c" (big: ^Num_Big) -> c.int {
	if !precondition(big != nil) {
		return -1
	}
	return c.int(big_is_zero(big))
}

@(export)
rz_big_inc :: proc "c" (big: ^Num_Big) {
	if precondition(big != nil) {
		one := big_from_magnitude(1)
		big_add(big, big, &one)
	}
}

@(export)
rz_big_dec :: proc "c" (big: ^Num_Big) {
	if precondition(big != nil) {
		one := big_from_magnitude(1)
		big_subtract(big, big, &one)
	}
}

@(export)
rz_big_powm :: proc "c" (result, a, b, modulus: ^Num_Big) {
	if !precondition(result != nil && a != nil && b != nil && modulus != nil) {
		return
	}
	power := big_from_magnitude(1)
	reduce(&power, modulus)
	square := a^
	reduce(&square, modulus)
	length := bit_length(b)
	for position in 0 ..< length {
		if has_bit(b, position) {
			big_multiply(&power, &power, &square)
			reduce(&power, modulus)
		}
		if position + 1 < length {
			big_multiply(&square, &square, &square)
			reduce(&square, modulus)
		}
	}
	result^ = power
}

// The power is zero if the exponent is negative.
@(export)
rz_big_pow :: proc "c" (result, a, b: ^Num_Big) {
	if !precondition(a != nil && b != nil && result != nil) {
		return
	}
	if b.sign < 0 {
		result^ = {sign = 1}
		return
	}
	power := big_from_magnitude(1)
	square := a^
	length := bit_length(b)
	for position in 0 ..< length {
		if has_bit(b, position) {
			big_multiply(&power, &power, &square)
		}
		if position + 1 < length {
			big_multiply(&square, &square, &square)
		}
	}
	result^ = power
}

// The root of a negative number is zero.
@(export)
rz_big_isqrt :: proc "c" (result, a: ^Num_Big) {
	if !precondition(result != nil && a != nil) {
		return
	}
	length := bit_length(a)
	if a.sign < 0 || length == 0 {
		result^ = {sign = 1}
		return
	}
	// Newton's method, which falls from a power of two not less than the root
	// until it reaches the root.
	root := big_from_magnitude(1)
	shift_left(&root, (length + 1) / 2)
	for {
		next, _ := divide_magnitudes(a, &root)
		add_magnitudes(&next, &next, &root, 1)
		shift_right(&next, 1)
		if big_compare_magnitudes(&next, &root) >= 0 {
			break
		}
		root = next
	}
	result^ = root
}

}
