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
	rz_big_from_hexstr :: proc(big: Num_Big_Pointer, text: cstring) ---
	rz_big_mul :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_decimal_new_from_str :: proc(text: cstring) -> Num_Decimal_Pointer ---
	rz_big_decimal_new_from_int :: proc(value: i64) -> Num_Decimal_Pointer ---
	rz_big_decimal_mul :: proc(a, b: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_free :: proc(decimal: Num_Decimal_Pointer) ---
}

// The widest bit vector which a suffix can create, so that a typo does not
// allocate a lot of memory.
@(private = "file")
MAX_SUFFIX_WIDTH :: 65536

@(private = "file")
Digits_Result :: enum {
	Ok,
	Too_Large,
	Invalid,
}

@(private = "file")
parse_digits :: proc "contextless" (digits: string, base: u32) -> (value: u64, result: Digits_Result) {
	if len(digits) == 0 {
		return 0, .Invalid
	}
	is_too_large := false
	for digit in transmute([]u8)digits {
		number: u8
		if rz_hex_to_byte(&number, digit) || u32(number) >= base {
			return 0, .Invalid
		}
		product, product_overflow := intrinsics.overflow_mul(value, u64(base))
		sum, sum_overflow := intrinsics.overflow_add(product, u64(number))
		value = sum
		is_too_large ||= product_overflow || sum_overflow
	}
	return value, .Too_Large if is_too_large else .Ok
}

@(private = "file")
split_base :: proc "contextless" (literal: string) -> (digits: string, base: u32) {
	// The character behind the literal is not a part of a prefix, e.g. in "0b".
	start: [3]u8
	copy(start[:2], literal)
	prefix_length: c.size_t
	rz_num_base_prefix(cstring(raw_data(&start)), &base, &prefix_length)
	return literal[prefix_length:], base
}

@(private = "file")
contains_any :: proc "contextless" (text, characters: string) -> bool {
	for character in transmute([]u8)text {
		for candidate in transmute([]u8)characters {
			if character == candidate {
				return true
			}
		}
	}
	return false
}

// Returns whether a literal without a suffix is a float. 'e' is a digit in
// hexadecimal ones.
num_literal_is_float :: proc "contextless" (literal: string) -> bool {
	digits, base := split_base(literal)
	return contains_any(digits, ".pP" if base == 16 else ".eEpP")
}

// Convert valid digits which do not fit in 64 bits.
@(private = "file")
big_from_digits :: proc "contextless" (evaluator: ^Num_Evaluator, digits: string, base: u32) -> Num_Value {
	text: [NUM_BIG_BITS / 4 + 1]u8 = ---
	if !write_hexadecimal(&text, digits, base) {
		num_fail(evaluator, .Overflow, rz_str_newf("integer literal has more than %u bits", c.uint(NUM_BIG_BITS)))
		return num_from_u64(0)
	}
	big := rz_big_new()
	if big == nil {
		num_fail_memory(evaluator)
		return num_from_u64(0)
	}
	rz_big_from_hexstr(big, cstring(raw_data(&text)))
	return num_from_big(big)
}

// Returns false if the number does not fit in text.
@(private = "file")
write_hexadecimal :: proc "contextless" (text: ^[NUM_BIG_BITS / 4 + 1]u8, digits: string, base: u32) -> bool {
	rest := digits
	for len(rest) != 0 && rest[0] == '0' {
		rest = rest[1:]
	}
	if base == 16 {
		if len(rest) >= len(text) {
			return false
		}
		copy(text[:], rest)
		text[len(rest)] = 0
		return true
	}
	// Little endian.
	words: [NUM_BIG_BITS / 32]u32
	used := 0
	for len(rest) != 0 {
		// As many digits as fit in 32 bits, together with their factor.
		chunk, factor: u64 = 0, 1
		length := 0
		for length < len(rest) && factor * u64(base) <= u64(max(u32)) {
			number: u8
			rz_hex_to_byte(&number, rest[length])
			chunk = chunk * u64(base) + u64(number)
			factor *= u64(base)
			length += 1
		}
		rest = rest[length:]
		for &word in words[:used] {
			chunk += u64(word) * factor
			word = u32(chunk)
			chunk >>= 32
		}
		if chunk != 0 {
			if used == len(words) {
				return false
			}
			words[used] = u32(chunk)
			used += 1
		}
	}
	#reverse for word, i in words[:used] {
		snprintf(raw_data(text[(used - 1 - i) * 8:]), 9, "%08x", c.uint(word))
	}
	return true
}

@(private = "file")
eval_float :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	literal: string,
) -> (
	value: f64,
	decimal: Num_Decimal_Pointer,
	ok: bool,
) {
	text := rz_str_ndup(raw_data(literal), len(literal))
	if text == nil {
		num_fail_memory(evaluator)
		return
	}
	defer free(rawptr(text))
	end: [^]u8
	libc.errno()^ = 0
	value = rz_num_str_to_double(text, &end)
	if libc.errno()^ == libc.ERANGE {
		num_fail(evaluator, .Overflow, rz_str_newf("float literal out of range: %s", text))
		return
	}
	if rawptr(end) != rawptr(text) && end[0] | 0x20 == 'f' {
		// The suffix of C, as in "rz-ax 3.33f".
		end = end[1:]
	}
	// The grammar allows more than this accepts, e.g. 0b1.1, 1p5 or 1e5a.
	if rawptr(end) == rawptr(text) || end[0] != 0 {
		num_fail(evaluator, .Parse, rz_str_newf("not a float: %s", text))
		return
	}
	return value, rz_big_decimal_new_from_str(text), true
}

// Report why digits are not an integer.
@(private = "file")
fail_integer :: proc "contextless" (evaluator: ^Num_Evaluator, literal, digits: string, base: u32) {
	reason := cstring("invalid integer literal: %.*s")
	first: u8
	if len(digits) == 0 {
		reason = "empty integer literal: %.*s"
	} else if rz_hex_to_byte(&first, digits[0]) || u32(first) >= base {
		reason = "not an integer: %.*s"
	}
	// Digits like the 8 in 08 are valid in the grammar.
	num_fail(evaluator, .Parse, rz_str_newf(reason, c.int(len(literal)), raw_data(literal)))
}

@(private = "file")
Legacy_Suffix :: struct {
	base:   u32,
	prefix: u8,
	// The factor is 2^shift if base is 0.
	shift:  uint,
}

@(private = "file")
legacy_suffix :: proc "contextless" (letter: u8) -> Legacy_Suffix {
	switch letter {
	case 'o':
		return {base = 8, prefix = 'o'}
	case 'b':
		return {base = 2, prefix = 'b'}
	case 't':
		return {base = 3, prefix = 't'}
	case 'h', 'H':
		return {base = 16, prefix = 'x'}
	case 'k', 'K':
		return {shift = 10}
	case 'm', 'M':
		return {shift = 20}
	case 'g', 'G':
		return {shift = 30}
	}
	return {}
}

// Evaluate a number with a letter behind it that selects the base (o, b, t, h) or
// multiplies with a power of 1024 (k, m, g).
@(private = "file")
eval_legacy_number :: proc "contextless" (evaluator: ^Num_Evaluator, literal: string, letter: u8) -> Num_Value {
	digits := literal
	suffix := legacy_suffix(letter)
	if suffix.base != 0 {
		// A prefix for the same base is redundant.
		if rest, base := split_base(literal); base == suffix.base && (base == 16 || base == 2) {
			digits = rest
		}
		value, result := parse_digits(digits, suffix.base)
		if result == .Invalid {
			num_fail(
				evaluator,
				.Parse,
				rz_str_newf(
					"invalid base-%d literal: %.*s%c",
					c.int(suffix.base),
					c.int(len(digits)),
					raw_data(digits),
					c.int(letter),
				),
			)
			return num_from_u64(0)
		}
		rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"'%.*s%c' uses a deprecated trailing base suffix; use the 0%c prefix (0%c%.*s) instead\n",
			c.int(len(digits)),
			raw_data(digits),
			c.int(letter),
			c.int(suffix.prefix),
			c.int(suffix.prefix),
			c.int(len(digits)),
			raw_data(digits),
		)
		return big_from_digits(evaluator, digits, suffix.base) if result == .Too_Large else num_from_u64(value)
	}

	if contains_any(digits, ".") {
		value, decimal, ok := eval_float(evaluator, digits)
		if !ok {
			return num_from_u64(0)
		}
		rz_big_decimal_free(decimal)
		return num_from_u64(num_f64_to_u64(value * f64(u64(1) << suffix.shift)))
	}
	value, result := parse_digits(digits, 10)
	if result != .Ok || suffix.shift == 0 {
		num_fail(
			evaluator,
			.Parse,
			rz_str_newf("invalid scaled literal: %.*s%c", c.int(len(digits)), raw_data(digits), c.int(letter)),
		)
		return num_from_u64(0)
	}
	return num_from_u64(value << suffix.shift)
}

// Returns the factor of a unit like "KiB" or "MB".
@(private = "file")
unit_factor :: proc "contextless" (unit: string) -> u64 {
	base: u64 = 1024 if len(unit) == len("KiB") else 1000
	factor: u64 = 1
	prefixes := "KMGTPE"
	for prefix in transmute([]u8)prefixes {
		factor *= base
		if unit[0] == prefix {
			break
		}
	}
	return factor
}

@(private = "file")
apply_unit :: proc "contextless" (evaluator: ^Num_Evaluator, value: ^Num_Value, factor: u64) {
	#partial switch value.kind {
	case .Float:
		value.val.d *= f64(factor)
	case .Big_Decimal:
		multiplier := rz_big_decimal_new_from_int(i64(factor))
		if multiplier != nil {
			product := rz_big_decimal_mul(value.val.big_decimal, multiplier)
			rz_big_decimal_free(multiplier)
			if product != nil {
				rz_big_decimal_free(value.val.big_decimal)
				value.val.big_decimal = product
			}
		}
	case .Big:
		multiplier := big_from_u64(factor)
		product := rz_big_new()
		if multiplier != nil && product != nil {
			rz_big_mul(product, value.val.big, multiplier)
			value.val.big, product = product, value.val.big
		} else {
			num_fail_memory(evaluator)
		}
		rz_big_free(multiplier)
		rz_big_free(product)
	case:
		value.val.n *= factor
	}
}

// Convert to the bit vector which a suffix like "u8" asks for. Suffixes without a
// width, like "ul", have no effect.
@(private = "file")
apply_width :: proc "contextless" (evaluator: ^Num_Evaluator, value: ^Num_Value, suffix: string) {
	start := 0
	for start < len(suffix) && !('0' <= suffix[start] && suffix[start] <= '9') {
		start += 1
	}
	if start == len(suffix) {
		return
	}
	width, result := parse_digits(suffix[start:], 10)
	if result != .Ok || width < 1 || width > MAX_SUFFIX_WIDTH {
		num_value_fini(value)
		value^ = num_from_u64(0)
		num_fail(
			evaluator,
			.Parse,
			rz_str_newf(
				"bit-vector width must be 1..%u, got %.*s",
				c.uint(MAX_SUFFIX_WIDTH),
				c.int(len(suffix) - start),
				raw_data(suffix[start:]),
			),
		)
		return
	}
	bits: ^Bit_Vector
	if value.kind == .Big {
		bits = bits_from_big(value.val.big, u32(width))
	} else {
		bits = rz_bv_new_from_ut64(u32(width), num_operand_u64(value))
	}
	num_value_fini(value)
	value^ = num_checked_bits(evaluator, bits)
}

@(private)
num_eval_number :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> (value: Num_Value) {
	literal_node := ts_node_named_child(node, 0)
	literal := num_node_text(literal_node, evaluator.source)
	if string(ts_node_type(literal_node)) == "number_legacy_hex" {
		last := len(literal) - 1
		return eval_legacy_number(evaluator, literal[:last], literal[last])
	}
	tail_type, tail: string
	if ts_node_named_child_count(node) > 1 {
		tail_node := ts_node_named_child(node, 1)
		tail_type = string(ts_node_type(tail_node))
		tail = num_node_text(tail_node, evaluator.source)
	}
	if tail_type == "number_legacy_suffix" {
		return eval_legacy_number(evaluator, literal, tail[0])
	}

	if num_literal_is_float(literal) {
		number, decimal, ok := eval_float(evaluator, literal)
		if !ok {
			return num_from_u64(0)
		}
		// Hexadecimal floats have no exact decimal here.
		value = num_from_decimal(decimal) if decimal != nil else num_from_f64(number)
	} else {
		digits, base := split_base(literal)
		number, result := parse_digits(digits, base)
		switch result {
		case .Ok:
			value = num_from_u64(number)
		case .Too_Large:
			value = big_from_digits(evaluator, digits, base)
		case .Invalid:
			fail_integer(evaluator, literal, digits, base)
		}
		if num_failed(evaluator) {
			return num_from_u64(0)
		}
	}
	switch tail_type {
	case "number_unit":
		apply_unit(evaluator, &value, unit_factor(tail))
	case "number_suffix":
		apply_width(evaluator, &value, tail)
	}
	return value
}

@(private = "file")
f64_from_f16_bits :: proc "contextless" (bits: u16) -> f64 {
	exponent := bits >> 10 & 0x1f
	mantissa := bits & 0x3ff
	magnitude: f64
	switch exponent {
	case 0:
		magnitude = f64(mantissa) / (1 << 24)
	case 0x1f:
		magnitude = transmute(f64)u64(0x7ff8000000000000 if mantissa != 0 else 0x7ff0000000000000)
	case:
		magnitude = libc.ldexp(f64(mantissa | 0x400), c.int(exponent) - 25)
	}
	return -magnitude if bits >> 15 != 0 else magnitude
}

// Evaluate "address:type", which gives the address without a callback for reads.
@(private)
num_eval_typed_read :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> Num_Value {
	literal := num_node_text(ts_node_named_child(node, 0), evaluator.source)
	type := num_node_text(ts_node_named_child(node, 1), evaluator.source)
	digits, base := split_base(literal)
	address, result := parse_digits(digits, base)
	switch result {
	case .Ok:
	case .Too_Large:
		num_fail(
			evaluator,
			.Overflow,
			rz_str_newf("integer literal out of range: %.*s", c.int(len(literal)), raw_data(literal)),
		)
		return num_from_u64(0)
	case .Invalid:
		fail_integer(evaluator, literal, digits, base)
		return num_from_u64(0)
	}

	is_big_endian := false
	if len(type) >= 2 && type[1] == 'e' {
		is_big_endian = type[0] == 'b'
		type = type[2:]
	}
	is_signed, is_float: bool
	if len(type) != 0 {
		is_signed, is_float = type[0] == 's', type[0] == 'f'
		type = type[1 if is_signed || is_float else 0:]
	}
	width, _ := parse_digits(type, 10)
	is_known := false
	switch width {
	case 16, 32, 64, 128:
		is_known = true
	case 8:
		is_known = !is_float
	}
	if !is_known {
		message := cstring("unsupported float read width: %d") if is_float else cstring("unsupported address width: %d")
		num_fail(evaluator, .Not_Implemented, rz_str_newf(message, c.int(width)))
		return num_from_u64(0)
	}
	if evaluator.options.io_read == nil {
		return num_from_u64(address)
	}

	buffer: [16]u8
	size := c.size_t(width / 8)
	if evaluator.options.io_read(evaluator.options.io_read_user, address, raw_data(&buffer), size) < u64(size) {
		num_fail(
			evaluator,
			.Uncomputable,
			rz_str_newf("failed to read %d bytes at 0x%llx", c.int(size), c.ulonglong(address)),
		)
		return num_from_u64(0)
	}
	if width == 128 {
		// A f128 also stays a bit vector, because f64 cannot keep all of its bits.
		if is_big_endian {
			return num_checked_bits(evaluator, rz_bv_new_from_bytes_be(raw_data(&buffer), 0, 128))
		}
		return num_checked_bits(evaluator, rz_bv_new_from_bytes_le(raw_data(&buffer), 0, 128))
	}
	bits: u64
	for i in 0 ..< int(size) {
		bits = bits << 8 | u64(buffer[i if is_big_endian else int(size) - 1 - i])
	}
	switch {
	case is_float && width == 16:
		return num_from_f64(f64_from_f16_bits(u16(bits)))
	case is_float && width == 32:
		return num_from_f64(f64(transmute(f32)u32(bits)))
	case is_float:
		return num_from_f64(transmute(f64)bits)
	case is_signed:
		unused := uint(64 - width)
		return num_from_i64(i64(bits << unused) >> unused)
	}
	return num_from_u64(bits)
}

// Evaluate a string, whose first byte is the lowest one of a bit vector.
@(private)
num_eval_string :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> Num_Value {
	text := num_node_text(node, evaluator.source)
	if len(text) < 2 || text[0] != '"' || text[len(text) - 1] != '"' {
		num_fail(evaluator, .Parse, rz_str_newf("malformed string literal: %.*s", c.int(len(text)), raw_data(text)))
		return num_from_u64(0)
	}
	text = text[1:len(text) - 1]
	if len(text) == 0 {
		return num_from_u64(0)
	}
	bytes := ([^]u8)(malloc(c.size_t(len(text))))
	if bytes == nil {
		num_fail_memory(evaluator)
		return num_from_u64(0)
	}
	defer free(bytes)
	count := 0
	for i := 0; i < len(text); i += 1 {
		value := text[i]
		if value == '\\' && i + 1 < len(text) {
			i += 1
			value = text[i]
			switch value {
			case 'n':
				value = '\n'
			case 't':
				value = '\t'
			case 'r':
				value = '\r'
			case '0':
				value = 0
			case 'x':
				value = 0
				if i + 2 >= len(text) ||
				   rz_hex_to_byte(&value, text[i + 1]) ||
				   rz_hex_to_byte(&value, text[i + 2]) {
					num_fail(evaluator, .Parse, rz_str_dup("malformed \\x escape in string literal"))
					return num_from_u64(0)
				}
				i += 2
			}
		}
		bytes[count] = value
		count += 1
	}
	return num_checked_bits(evaluator, rz_bv_new_from_bytes_le(bytes, 0, u32(count * 8)))
}
