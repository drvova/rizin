// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

// arc4random() needs no seed. Without it, the generator of the C library is
// used, which is seeded with the time.
@(private = "file")
HAS_ARC4RANDOM :: #config(HAVE_ARC4RANDOM_UNIFORM, false)

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

// The expression evaluator in num/ and the types of its results.
@(private = "file", default_calling_convention = "c")
foreign _ {
	arc4random :: proc() -> u32 ---
	arc4random_uniform :: proc(upper_bound: u32) -> u32 ---
	rz_time_now :: proc() -> u64 ---
	rz_num_math_value :: proc(num: ^Num, expression: cstring, value: ^Num_Value, error: ^cstring) -> c.bool ---
	rz_num_value_store_free :: proc(store: rawptr) ---
	rz_big_to_int :: proc(big: rawptr) -> i64 ---
	rz_big_free :: proc(big: rawptr) ---
	rz_big_decimal_to_ut64 :: proc(decimal: rawptr) -> u64 ---
	rz_big_decimal_to_double :: proc(decimal: rawptr) -> f64 ---
	rz_big_decimal_free :: proc(decimal: rawptr) ---
	rz_bv_len :: proc(vector: rawptr) -> u32 ---
	rz_bv_clz :: proc(vector: rawptr) -> u32 ---
	rz_bv_to_ut64 :: proc(vector: rawptr) -> u64 ---
	rz_bv_free :: proc(vector: rawptr) ---
}

// Mirrors RzNumKind in rz_num.h.
Num_Kind :: enum c.int {
	None        = 0,
	Ut64        = 1,
	Big         = 2,
	Bit_Vector  = 3,
	Float       = 4,
	Big_Decimal = 5,
}

// Mirrors RzNumError.
Num_Error :: enum c.int {
	Ok              = 0,
	Parse           = 1,
	Empty           = 2,
	Reserved_Word   = 3,
	Undefined_Var   = 4,
	Div_Zero        = 5,
	Overflow        = 6,
	Type_Mismatch   = 7,
	Timeout         = 8,
	Uncomputable    = 9,
	Not_Implemented = 10,
	Out_Of_Memory   = 11,
	Depth           = 12,
}

// Mirrors RzNumValue. The kind selects the member of val. The C functions which
// work on it are inline and therefore implemented again below.
Num_Value :: struct {
	kind:     Num_Kind,
	err:      Num_Error,
	negative: c.bool,
	val:      struct #raw_union {
		n:           u64,
		d:           f64,
		big:         rawptr,
		bit_vector:  rawptr,
		big_decimal: rawptr,
	},
}

Num_Calc_Value :: struct {
	d: f64,
	n: u64,
}

// Mirrors RzNumCalc.
Num_Calc :: struct {
	curr_tok:     c.int,
	number_value: Num_Calc_Value,
	string_value: [1024]u8,
	// Not 0 if the last evaluation failed.
	errors:       c.int,
	oc:           i8,
	calc_err:     cstring,
	calc_i:       c.int,
	// The last evaluated expression, which belongs to the caller.
	calc_buf:     cstring,
	calc_len:     c.int,
	under_calc:   c.bool,
}

// The first parameter is Num.userptr. ok receives whether name is known.
Num_Callback :: proc "c" (user: rawptr, name: cstring, ok: ^c.int) -> u64
Num_Name_Callback :: proc "c" (user: rawptr, value: u64, ok: ^c.int) -> cstring

// Mirrors RzNum.
Num :: struct {
	callback:      Num_Callback,
	cb_from_value: Num_Name_Callback,
	value:         u64,
	fvalue:        f64,
	userptr:       rawptr,
	dbz:           c.int,
	nc:            Num_Calc,
	// HtSP of the variables which the evaluator keeps.
	expr_vars:     rawptr,
}

// test_rz_num_layout checks the C side of the same layouts on 64-bit hosts.
when size_of(rawptr) == 8 {
	#assert(offset_of(Num_Value, kind) == 0)
	#assert(offset_of(Num_Value, err) == 4)
	#assert(offset_of(Num_Value, negative) == 8)
	#assert(offset_of(Num_Value, val) == 16)
	#assert(size_of(Num_Value) == 24)
	#assert(offset_of(Num_Calc, curr_tok) == 0)
	#assert(offset_of(Num_Calc, number_value) == 8)
	#assert(offset_of(Num_Calc, string_value) == 24)
	#assert(offset_of(Num_Calc, errors) == 1048)
	#assert(offset_of(Num_Calc, oc) == 1052)
	#assert(offset_of(Num_Calc, calc_err) == 1056)
	#assert(offset_of(Num_Calc, calc_i) == 1064)
	#assert(offset_of(Num_Calc, calc_buf) == 1072)
	#assert(offset_of(Num_Calc, calc_len) == 1080)
	#assert(offset_of(Num_Calc, under_calc) == 1084)
	#assert(size_of(Num_Calc) == 1088)
	#assert(offset_of(Num, callback) == 0)
	#assert(offset_of(Num, cb_from_value) == 8)
	#assert(offset_of(Num, value) == 16)
	#assert(offset_of(Num, fvalue) == 24)
	#assert(offset_of(Num, userptr) == 32)
	#assert(offset_of(Num, dbz) == 40)
	#assert(offset_of(Num, nc) == 48)
	#assert(offset_of(Num, expr_vars) == 1136)
	#assert(size_of(Num) == 1144)
}

// Mirrors RzNumBasePrefix.
Num_Base_Prefix :: enum c.int {
	None    = 0,
	Hex     = 1,
	Binary  = 2,
	Octal   = 3,
	Ternary = 4,
	// C style leading zero, which is itself a digit.
	Octal_C = 5,
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return '0' <= character && character <= '9'
}

@(private = "file")
is_letter :: #force_inline proc "contextless" (character: u8) -> bool {
	return 'a' <= character | 0x20 && character | 0x20 <= 'z'
}

// Returns 16 or more if character is not a hexadecimal digit.
@(private = "file")
digit_value :: #force_inline proc "contextless" (character: u8) -> u64 {
	if is_digit(character) {
		return u64(character - '0')
	}
	// Characters below 'a' wrap around.
	return u64(character | 0x20 - 'a') + 10
}

@(private = "file")
index_of :: proc "contextless" (text: string, character: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == character {
			return i
		}
	}
	return -1
}

@(private = "file")
warn_if_reached :: proc "contextless" (location := #caller_location) {
	rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: code should not be reached\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
	)
}

// Truncates towards zero. Negative numbers become two's complement, NaN 0, and
// numbers out of range saturate.
@(private = "file")
float_to_u64 :: proc "contextless" (value: f64) -> u64 {
	TWO_POW_64 :: 18446744073709551616.0
	switch {
	case value != value:
		return 0
	case value >= TWO_POW_64:
		return max(u64)
	case value >= 0:
		return u64(value)
	case value >= -TWO_POW_64 / 2:
		return u64(i64(value))
	}
	return 1 << 63
}

// Counterpart of rz_num_value_to_ut64().
@(private = "file")
value_to_u64 :: proc "contextless" (value: ^Num_Value) -> u64 {
	switch value.kind {
	case .Ut64:
		return value.val.n
	case .Float:
		return float_to_u64(value.val.d)
	case .Big:
		return u64(rz_big_to_int(value.val.big))
	case .Bit_Vector:
		return rz_bv_to_ut64(value.val.bit_vector) if value.val.bit_vector != nil else 0
	case .Big_Decimal:
		return rz_big_decimal_to_ut64(value.val.big_decimal) if value.val.big_decimal != nil else 0
	case .None:
	}
	warn_if_reached()
	return 0
}

// Counterpart of rz_num_value_to_double(), which reads integers as signed.
@(private = "file")
value_to_f64 :: proc "contextless" (value: ^Num_Value) -> f64 {
	switch value.kind {
	case .Ut64:
		return f64(i64(value.val.n))
	case .Float:
		return value.val.d
	case .Big:
		return f64(rz_big_to_int(value.val.big)) if value.val.big != nil else 0
	case .Bit_Vector:
		return f64(rz_bv_to_ut64(value.val.bit_vector)) if value.val.bit_vector != nil else 0
	case .Big_Decimal:
		return rz_big_decimal_to_double(value.val.big_decimal) if value.val.big_decimal != nil else 0
	case .None:
	}
	warn_if_reached()
	return 0
}

@(private = "file")
value_fini :: proc "contextless" (value: ^Num_Value) {
	#partial switch value.kind {
	case .Big:
		rz_big_free(value.val.big)
	case .Bit_Vector:
		rz_bv_free(value.val.bit_vector)
	case .Big_Decimal:
		rz_big_decimal_free(value.val.big_decimal)
	}
	value^ = {}
}

@(private = "file")
value_fits_u64 :: proc "contextless" (value: ^Num_Value) -> bool {
	if value.kind == .Bit_Vector {
		length := rz_bv_len(value.val.bit_vector)
		return length <= 64 || length - rz_bv_clz(value.val.bit_vector) <= 64
	}
	return value.kind == .Ut64
}

@(export)
rz_num_new :: proc "c" (callback: Num_Callback, cb_from_value: Num_Name_Callback, user: rawptr) -> ^Num {
	num := (^Num)(calloc(1, size_of(Num)))
	if num != nil {
		num.callback = callback
		num.cb_from_value = cb_from_value
		num.userptr = user
	}
	return num
}

@(export)
rz_num_free :: proc "c" (num: ^Num) {
	if num != nil {
		rz_num_value_store_free(num.expr_vars)
		free(num)
	}
}

// Returns whether text starts with "0x".
@(export)
rz_num_is_hex_prefix :: proc "c" (text: cstring) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	characters := ([^]u8)(text)
	return characters[0] == '0' && characters[1] == 'x'
}

// Classify the prefix of a literal without a sign. base and prefix_length may be
// nil. The digits, which follow after prefix_length characters, are not checked.
@(export)
rz_num_base_prefix :: proc "c" (text: cstring, base: ^u32, prefix_length: ^c.size_t) -> Num_Base_Prefix {
	if !precondition(text != nil) {
		return .None
	}
	kind := Num_Base_Prefix.None
	selected_base: u32 = 10
	length: c.size_t = 2
	characters := ([^]u8)(text)
	if characters[0] == '0' {
		switch characters[1] {
		case 'x', 'X':
			kind, selected_base = .Hex, 16
		case 'b', 'B':
			kind, selected_base = .Binary, 2
		case 'o', 'O':
			kind, selected_base = .Octal, 8
		case 't', 'T':
			kind, selected_base = .Ternary, 3
		case '0' ..= '9':
			kind, selected_base = .Octal_C, 8
		}
	}
	if kind == .None || kind == .Octal_C {
		length = 0
	}
	if base != nil {
		base^ = selected_base
	}
	if prefix_length != nil {
		prefix_length^ = length
	}
	return kind
}

@(private = "file")
random_u64 :: proc "contextless" () -> (bits: u64) {
	// RAND_MAX can be as low as 0x7fff.
	for _ in 0 ..< 5 {
		bits = bits << 15 ~ u64(libc.rand())
	}
	return
}

// Seed the generator, if it needs that.
@(export)
rz_num_irand :: proc "c" () {
	when !HAS_ARC4RANDOM {
		libc.srand(c.uint(rz_time_now()))
	}
}

// Returns a random number below limit, or 0 if that is 0.
@(export)
rz_num_rand32 :: proc "c" (limit: u32) -> u32 {
	return u32(rz_num_rand64(u64(limit)))
}

// Same as rz_num_rand32() for 64 bits.
@(export)
rz_num_rand64 :: proc "c" (limit: u64) -> u64 {
	@(static) is_seeded: bool
	if !is_seeded {
		rz_num_irand()
		is_seeded = true
	}
	if limit == 0 {
		return 0
	}
	when HAS_ARC4RANDOM {
		if limit <= u64(max(u32)) {
			return u64(arc4random_uniform(u32(limit)))
		}
		// The upper half of a result can be equal to the one of limit.
		high_limit := u32(limit >> 32)
		for {
			high := arc4random() if high_limit == max(u32) else arc4random_uniform(high_limit + 1)
			if value := u64(high) << 32 | u64(arc4random()); value < limit {
				return value
			}
		}
	} else {
		return random_u64() % limit
	}
}

// Swap the values if the first one is greater.
@(export)
rz_num_minmax_swap :: proc "c" (a, b: ^u64) {
	if a^ > b^ {
		a^, b^ = b^, a^
	}
}

@(export)
rz_num_minmax_swap_i :: proc "c" (a, b: ^c.int) {
	if a^ > b^ {
		a^, b^ = b^, a^
	}
}

@(export)
rz_num_get :: proc "c" (num: ^Num, expression: cstring) -> u64 {
	return rz_num_math_ut64(num, expression)
}

// Let nc.calc_buf refer to source again. An evaluation, also a nested one in a
// callback, leaves it pointing to its expression, which can be a temporary copy.
@(private = "file")
set_source :: proc "contextless" (num: ^Num, source: cstring) {
	if num != nil {
		num.nc.calc_buf = source
	}
}

// Evaluate only the literal at the start of text, which can have a sign and a
// prefix. rest, if not nil, receives the position behind it. Without a literal,
// that is text and the result is 0.
@(export)
rz_num_get_leading :: proc "c" (num: ^Num, text: cstring, rest: ^cstring) -> u64 {
	if !precondition(text != nil) {
		return 0
	}
	characters := ([^]u8)(text)
	first := 0
	if characters[0] == '+' || characters[0] == '-' {
		first = 1
	}
	limit: u64 = 10
	if characters[first] == '0' {
		switch characters[first + 1] {
		case 'x', 'X', 'o', 'O', 'b', 'B', 't', 'T':
			first += 2
			limit = 16
		}
	}
	end := first
	for digit_value(characters[end]) < limit {
		end += 1
	}
	if end == first {
		if rest != nil {
			rest^ = text
		}
		return 0
	}
	if rest != nil {
		rest^ = cstring(characters[end:])
	}
	short: [128]u8 = ---
	literal := raw_data(&short)
	if end >= len(short) {
		literal = ([^]u8)(malloc(c.size_t(end) + 1))
		if literal == nil {
			return 0
		}
	}
	copy(literal[:end], characters[:end])
	literal[end] = 0
	value := rz_num_math_ut64(num, cstring(literal))
	if end >= len(short) {
		free(literal)
	}
	set_source(num, text)
	return value
}

// Set the position in the last expression, unless position is nil, and return
// it. A caller can save and restore it around a nested evaluation.
@(export)
rz_num_calc_index :: proc "c" (num: ^Num, position: cstring) -> cstring {
	if num == nil {
		return nil
	}
	if position != nil {
		num.nc.calc_buf = position
		num.nc.calc_len = c.int(strlen(position))
		num.nc.calc_i = 0
	}
	return cstring(rawptr(uintptr(rawptr(num.nc.calc_buf)) + uintptr(num.nc.calc_i)))
}

// Returns the length up to the ']' which matches the '[' at the start, or 0.
@(private = "file")
bracket_length :: proc "contextless" (text: string) -> int {
	depth := 0
	for i in 0 ..< len(text) {
		switch text[i] {
		case '[':
			depth += 1
		case ']':
			depth -= 1
			if depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}

// The grammar of the evaluator has no rule for [address], so replace each of
// them with the value that the callback reads. The caller releases the result.
// Returns nil if there is nothing to replace, or if that is impossible, so that
// the evaluator reports the error.
@(private = "file")
replace_dereferences :: proc "contextless" (num: ^Num, expression: cstring) -> cstring {
	rest := string(expression)
	start := index_of(rest, '[')
	if start < 0 {
		return nil
	}
	buffer: String_Buffer
	rz_strbuf_init(&buffer)
	for ; start >= 0; start = index_of(rest, '[') {
		rz_strbuf_append_n(&buffer, raw_data(rest), c.size_t(start))
		rest = rest[start:]
		length := bracket_length(rest)
		if length == 0 {
			rz_strbuf_fini(&buffer)
			return nil
		}
		ok: c.int
		value: u64
		if dereference := rz_str_ndup(raw_data(rest), length); dereference != nil {
			value = num.callback(num.userptr, dereference, &ok)
			free(rawptr(dereference))
		}
		if ok == 0 {
			rz_strbuf_fini(&buffer)
			return nil
		}
		rz_strbuf_appendf(&buffer, "0x%llx", c.ulonglong(value))
		rest = rest[length:]
	}
	if len(rest) > 0 {
		rz_strbuf_append_n(&buffer, raw_data(rest), c.size_t(len(rest)))
	}
	return cstring(rz_strbuf_drain_nofree(&buffer))
}

// Read only the number at the start of text and ignore what follows. Callers
// which pass an operand with trailing syntax rely on that. The number must be
// valid as a whole, so "383o" is not read as 383.
@(private = "file")
leading_value :: proc "contextless" (text: cstring) -> (number: u64, ok: bool) {
	characters := ([^]u8)(text)
	for characters[0] == ' ' || characters[0] == '\t' {
		characters = characters[1:]
	}
	first := 1 if characters[0] == '+' || characters[0] == '-' else 0
	end := first
	for is_digit(characters[end]) || is_letter(characters[end]) || characters[end] == '.' {
		end += 1
	}
	if end == first {
		return 0, false
	}
	token := rz_str_ndup(characters, end)
	if token == nil {
		return 0, false
	}
	defer free(rawptr(token))
	value: Num_Value
	error: cstring
	ok = bool(rz_num_math_value(nil, token, &value, &error))
	free(rawptr(error))
	if ok {
		number = value_to_u64(&value)
	}
	value_fini(&value)
	return
}

// Parse text, which has no sign, as a hexadecimal number. The prefix is optional.
// Numbers which do not fit saturate.
@(private = "file")
parse_hex :: proc "contextless" (text: string) -> (number: u64, overflow, ok: bool) {
	MAX_LENGTH :: 23
	if len(text) == 0 || len(text) > MAX_LENGTH {
		return
	}
	digits := text
	if len(text) > 2 && text[0] == '0' && text[1] | 0x20 == 'x' {
		digits = text[2:]
	}
	for i in 0 ..< len(digits) {
		digit := digit_value(digits[i])
		if digit >= 16 {
			return
		}
		overflow ||= number >> 60 != 0
		number = number << 4 | digit
	}
	return max(u64) if overflow else number, overflow, true
}

// Parse a real-mode address like "0000:000d", where both parts are hexadecimal.
// The evaluator reads "address:width" with a decimal width differently, so this
// is only for expressions which it rejects. Overflow wraps, unless checked is
// set, which rejects it.
@(private = "file")
segment_address :: proc "contextless" (text: string, checked: bool) -> (address: u64, ok: bool) {
	colon := index_of(text, ':')
	if colon <= 0 {
		return 0, false
	}
	// A second colon is not a hexadecimal digit.
	segment, segment_overflow := parse_hex(text[:colon]) or_return
	offset, offset_overflow := parse_hex(text[colon + 1:]) or_return
	address = segment << 4 + offset
	if checked && (segment_overflow || offset_overflow || segment >> 60 != 0 || address < offset) {
		return 0, false
	}
	return address, true
}

// Read the valid part of an octal number with an invalid digit, like 0234567 in
// "02345678". The caller reports the error in nc.errors nevertheless.
@(private = "file")
partial_octal :: proc "contextless" (text: cstring) -> (number: u64, ok: bool) {
	characters := ([^]u8)(text)
	is_negative := characters[0] == '-'
	if is_negative || characters[0] == '+' {
		characters = characters[1:]
	}
	if characters[0] != '0' || !is_digit(characters[1]) {
		return 0, false
	}
	overflow := false
	for ; '0' <= characters[0] && characters[0] <= '7'; characters = characters[1:] {
		overflow ||= number >> 61 != 0
		number = number << 3 | u64(characters[0] - '0')
	}
	if characters[0] == 0 {
		return 0, false
	}
	if overflow {
		number = max(u64)
	}
	return -number if is_negative else number, true
}

// Returns whether text is a single name with a colon, like "sym.Test::call".
// The evaluator reads a colon as the start of a width.
@(private = "file")
is_name_with_colon :: proc "contextless" (text: string) -> bool {
	has_colon := false
	for i in 0 ..< len(text) {
		switch text[i] {
		case ':':
			has_colon = true
		case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z', '_', '.', '$':
		case:
			return false
		}
	}
	return has_colon
}

// Returns whether text is only an optional prefix and digits of its base, and
// the number fits. If it does not fit, overflow, unless nil, is set to true. It
// is not changed otherwise. errno is ERANGE or 0 for valid digits.
@(export)
rz_num_is_int_literal :: proc "c" (text: cstring, value: ^u64, overflow: ^c.bool) -> c.bool {
	if !precondition(text != nil) {
		return false
	}
	base: u32
	prefix_length: c.size_t
	rz_num_base_prefix(text, &base, &prefix_length)
	digits := ([^]u8)(text)[prefix_length:]
	if digits[0] == 0 {
		return false
	}
	number: u64
	is_too_large := false
	for i := 0; digits[i] != 0; i += 1 {
		digit := digit_value(digits[i])
		if digit >= u64(base) {
			return false
		}
		product, product_overflow := intrinsics.overflow_mul(number, u64(base))
		sum, sum_overflow := intrinsics.overflow_add(product, digit)
		number = sum
		is_too_large ||= product_overflow || sum_overflow
	}
	if is_too_large {
		libc.errno()^ = libc.ERANGE
		if overflow != nil {
			overflow^ = true
		}
		return false
	}
	libc.errno()^ = 0
	if value != nil {
		value^ = number
	}
	return true
}

// Evaluate an expression. A number with unknown syntax behind it gives this
// number. Other errors give 0 and set nc.errors, because the result does not
// tell an error from 0. rz_num_math_value() returns the kind of the error.
@(export)
rz_num_math_ut64 :: proc "c" (num: ^Num, expression: cstring) -> u64 {
	number := evaluate(num, expression, false)
	if expression != nil && ([^]u8)(expression)[0] != 0 {
		set_source(num, expression)
	}
	return number
}

// Same as rz_num_math_ut64(), but the expression has to be valid as a whole and
// the result has to be an integer that fits. Returns false otherwise, and does
// not change result and the last values of num.
@(export)
rz_num_math_ut64_checked :: proc "c" (num: ^Num, expression: cstring, result: ^u64) -> c.bool {
	if !precondition(num != nil && expression != nil && result != nil) {
		return false
	}
	if ([^]u8)(expression)[0] == 0 {
		return false
	}
	// A callback can evaluate a part before the whole expression fails.
	value, fvalue := num.value, num.fvalue
	number := evaluate(num, expression, true)
	set_source(num, expression)
	if num.nc.errors != 0 {
		num.value, num.fvalue = value, fvalue
		return false
	}
	result^ = number
	return true
}

// Remember the last result, whose floating point value can differ.
@(private = "file")
finish :: #force_inline proc "contextless" (num: ^Num, value: u64, fvalue: f64) -> u64 {
	if num != nil {
		num.value = value
		num.fvalue = fvalue
	}
	return value
}

// num must not be nil if checked is set.
@(private = "file")
evaluate :: proc "contextless" (num: ^Num, expression: cstring, checked: bool) -> u64 {
	characters := ([^]u8)(expression)
	if expression == nil || characters[0] == 0 {
		return 0
	}
	if num != nil {
		num.dbz = 0
		num.nc.errors = 0
		num.nc.calc_buf = expression
	}

	// Most expressions are literals, which need no parser.
	number: u64
	overflow: c.bool
	if rz_num_is_int_literal(expression, &number, &overflow) {
		if num != nil {
			num.value = number
		}
		return number
	}
	if checked && overflow {
		num.nc.errors = 1
		return 0
	}

	if num != nil && num.callback != nil {
		if replaced := replace_dereferences(num, expression); replaced != nil {
			number = evaluate(num, replaced, checked)
			free(rawptr(replaced))
			return number
		}
		// The grammar has no rule for variables with an argument like $r{reg}, and
		// none for the last value $?.
		if characters[0] == '$' {
			text := string(expression)
			has_argument := text[len(text) - 1] == '}' && index_of(text, '{') >= 0
			if has_argument || text == "$?" {
				ok: c.int
				number = num.callback(num.userptr, expression, &ok)
				if ok != 0 {
					return finish(num, number, f64(number))
				}
			}
		}
	}

	value: Num_Value
	error: cstring
	ok := rz_num_math_value(num, expression, &value, nil if checked else &error)
	defer {
		free(rawptr(error))
		value_fini(&value)
	}
	// Names with a colon and segment addresses are errors at this point, too.
	if checked && value.err != .Parse && (!ok || !value_fits_u64(&value)) {
		num.nc.errors = 1
		return 0
	}
	if ok {
		number = value_to_u64(&value)
		return finish(num, number, value_to_f64(&value) if num != nil else 0)
	}

	#partial switch value.err {
	case .Parse:
		text := string(expression)
		if num != nil && num.callback != nil && is_name_with_colon(text) {
			ok: c.int
			number = num.callback(num.userptr, expression, &ok)
			if ok != 0 {
				return finish(num, number, f64(number))
			}
		}
		if address, is_address := segment_address(text, checked); is_address {
			return finish(num, address, f64(address))
		}
		if !checked {
			if leading, is_leading := leading_value(expression); is_leading {
				return finish(num, leading, f64(leading))
			}
			if partial, is_partial := partial_octal(expression); is_partial {
				if num != nil {
					num.nc.errors = 1
				}
				return finish(num, partial, f64(partial))
			}
		}
		if num != nil {
			num.nc.errors = 1
		}
		when BUILD_DEBUG {
			rz_log(
				#procedure,
				#file,
				#line,
				Log_Level(0),
				nil,
				"rz_num_math_ut64: could not evaluate \"%s\" (%s)\n",
				expression,
				error if error != nil else cstring("parse error"),
			)
		}
	case .Empty, .Reserved_Word:
		// Callers evaluate words of arbitrary text, so do not complain.
	case:
		libc.fprintf(
			libc.stderr,
			"rz_num_math error: (%s) in (%s)\n",
			error if error != nil else cstring("unknown"),
			expression,
		)
		if num != nil {
			num.nc.errors = 1
		}
	}
	if num != nil {
		num.value = 0
	}
	return 0
}

// Evaluate one condition of rz_num_conditional(), which is modified.
@(private = "file")
condition_holds :: proc "contextless" (num: ^Num, condition: [^]u8) -> bool {
	text := string(cstring(condition))
	operator := index_of(text, '<')
	if operator < 0 {
		operator = index_of(text, '>')
	}
	if operator >= 0 {
		is_less := condition[operator] == '<'
		or_equal := condition[operator + 1] == '='
		condition[operator] = 0
		a := rz_num_math_ut64(num, cstring(condition))
		b := rz_num_math_ut64(num, cstring(condition[operator + (2 if or_equal else 1):]))
		return or_equal if a == b else is_less == (a < b)
	}
	operator = index_of(text, '=')
	if operator < 0 {
		return rz_num_math_ut64(num, cstring(condition)) == 0
	}
	is_negated := operator > 0 && condition[operator - 1] == '!'
	condition[operator - 1 if is_negated else operator] = 0
	a := rz_num_math_ut64(num, cstring(condition))
	b := rz_num_math_ut64(num, cstring(condition[operator + (2 if condition[operator + 1] == '=' else 1):]))
	return is_negated == (a != b)
}

// Returns 1 if all comma-separated conditions hold. A condition is two
// expressions with <, <=, >, >=, =, == or != between them, or one expression,
// which must be 0. Values are compared as unsigned integers.
@(export)
rz_num_conditional :: proc "c" (num: ^Num, text: cstring) -> c.int {
	if text == nil {
		return 0
	}
	conditions := ([^]u8)(rz_str_dup(text))
	if conditions == nil {
		return 0
	}
	holds := true
	for rest := conditions; holds && rest != nil; {
		condition := rest
		comma := index_of(string(cstring(condition)), ',')
		rest = nil
		if comma >= 0 {
			condition[comma] = 0
			rest = condition[comma + 1:]
		}
		holds = condition_holds(num, condition)
	}
	free(conditions)
	set_source(num, text)
	return c.int(holds)
}

@(export)
rz_num_is_valid_input :: proc "c" (num: ^Num, input: cstring) -> c.int {
	if input == nil || rz_num_math_ut64(num, input) != 0 {
		return 1
	}
	first := ([^]u8)(input)[0]
	return c.int(first == '0' || first == '@')
}

@(export)
rz_num_get_input_value :: proc "c" (num: ^Num, input: cstring) -> u64 {
	return rz_num_math_ut64(num, input)
}

@(export)
rz_is_valid_input_num_value :: proc "c" (num: ^Num, input: cstring) -> c.bool {
	return input != nil && (rz_num_math_ut64(num, input) != 0 || ([^]u8)(input)[0] == '0')
}

@(export)
rz_get_input_num_value :: proc "c" (num: ^Num, input: cstring) -> u64 {
	return rz_num_math_ut64(num, input)
}

// Returns the last digits of offset, starting with the first one which differs
// from address, or max(u64) if all differ. num is not used.
@(export)
rz_num_tail_base :: proc "c" (num: ^Num, address, offset: u64) -> u64 {
	different := address ~ offset
	if different >> 60 != 0 {
		return max(u64)
	}
	mask: u64
	for different > mask {
		mask = mask << 4 | 0xf
	}
	return offset & mask
}

// Replace the last digits of address with the ones of tail, in which spaces and
// dots at the start are ignored.
@(export)
rz_num_tail :: proc "c" (num: ^Num, address: u64, tail: cstring) -> u64 {
	digits := string(tail)
	for len(digits) > 0 && (digits[0] == ' ' || digits[0] == '.') {
		digits = digits[1:]
	}
	if len(digits) == 0 || digit_value(digits[0]) >= 16 {
		libc.fprintf(libc.stderr, "Invalid argument\n")
		return address
	}
	number: u64
	expression := ([^]u8)(malloc(c.size_t(len(digits)) + 3))
	if expression != nil {
		copy(expression[:2], "0x")
		copy(expression[2:][:len(digits)], digits)
		expression[2 + len(digits)] = 0
		number = rz_num_math_ut64(num, cstring(expression))
		free(expression)
		set_source(num, cstring(raw_data(digits)))
	}
	// Shifts by 64 or more give 0.
	return address & (max(u64) << uint(len(digits) * 4)) | number
}

// Returns whether the second of the three expressions in text is between the
// others, or -1 if there are less than three.
@(export)
rz_num_between :: proc "c" (num: ^Num, text: cstring) -> c.int {
	if text == nil {
		return -1
	}
	copied := ([^]u8)(rz_str_dup(text))
	if copied == nil {
		return -1
	}
	expressions := rz_num_str_split_list(copied)
	defer {
		free(copied)
		rz_list_free(expressions)
	}
	if expressions == nil || expressions.length < 3 {
		return -1
	}
	values: [3]u64
	for &value in values {
		value = rz_num_math_ut64(num, cstring(rz_list_pop_head(expressions)))
	}
	set_source(num, text)
	is_between := values[0] <= values[1] && values[1] <= values[2]
	num.value = u64(is_between)
	return c.int(is_between)
}

@(private = "file")
is_operator :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '/', '+', '-', '*', '%', '&', '^', '|':
		return true
	}
	return false
}

// Returns the length of the valid expression at the start of text. It ends where
// a space is not next to an operator.
@(export)
rz_num_str_len :: proc "c" (text: cstring) -> c.int {
	characters := ([^]u8)(text)
	i := 1 if characters[0] == '(' else 0
	length := 0
	for characters[i] != 0 {
		for characters[i] != 0 && characters[i] != ' ' && !is_operator(characters[i]) {
			i += 1
			if characters[i] == '(' {
				i += int(rz_num_str_len(cstring(characters[i:])))
			}
		}
		length = i
		for characters[i] == ' ' {
			i += 1
		}
		if !is_operator(characters[i]) {
			return c.int(length)
		}
		i += 1
		for characters[i] == ' ' {
			i += 1
		}
	}
	return c.int(length)
}

// Put a NUL behind each expression in text and return their number.
@(export)
rz_num_str_split :: proc "c" (text: [^]u8) -> (count: c.int) {
	length := int(strlen(cstring(text)))
	for i := 0; i < length; i += 1 {
		i += int(rz_num_str_len(cstring(text[i:])))
		text[i] = 0
		count += 1
	}
	return
}

// Same as rz_num_str_split(), but returns a list of the expressions, which are
// parts of text. The caller releases it with rz_list_free().
@(export)
rz_num_str_split_list :: proc "c" (text: [^]u8) -> ^List {
	count := rz_num_str_split(text)
	list := rz_list_new()
	expression := text
	for _ in 0 ..< count {
		rz_list_append(list, expression)
		expression = expression[strlen(cstring(expression)) + 1:]
	}
	return list
}

// The caller releases the result with free().
@(export)
rz_num_dup :: proc "c" (number: u64) -> rawptr {
	copied := (^u64)(malloc(size_of(u64)))
	if copied != nil {
		copied^ = number
	}
	return copied
}

// Returns the base for a suffix, a pseudo base for strings (1), unsigned decimal
// (11) and IPv4 addresses (80), or the value of any other expression.
@(export)
rz_num_base_of_string :: proc "c" (num: ^Num, suffix: cstring) -> c.size_t {
	if !precondition(num != nil && suffix != nil) {
		return 10
	}
	characters := ([^]u8)(suffix)
	switch characters[0] {
	case 's':
		return 1
	case 'b':
		return 2
	case 'p':
		return 3
	case 'o':
		return 8
	case 'd':
		return 11 if characters[1] == 'u' else 10
	case 'h':
		return 16
	case 'i':
		return 32
	case 'q':
		return 64
	case 'S':
		return 80
	case '1':
		if characters[1] == '0' && characters[2] == 'u' {
			return 11
		}
	}
	return c.size_t(rz_num_math_ut64(num, suffix))
}
