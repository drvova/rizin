// SPDX-FileCopyrightText: 2018-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_escape_utf8_for_json :: proc(text: cstring, length: c.int) -> [^]u8 ---
	rz_num_double_to_str :: proc(output: [^]u8, size: c.size_t, value: f64) -> [^]u8 ---
	rz_num_float_to_str :: proc(output: [^]u8, size: c.size_t, value: f32) -> [^]u8 ---
}

// Mirrors RZ_PRINT_JSON_DEPTH_LIMIT in rz_pj.h.
PJ_DEPTH_LIMIT :: 128

// Mirrors RZ_NUM_FLOAT_STR_SIZE in rz_num.h.
@(private = "file")
FLOAT_TEXT_SIZE :: 32

// Mirrors PJ in rz_pj.h, a writer for JSON text.
Pj :: struct {
	buffer:   String_Buffer,
	// No separator is needed before the next value.
	is_first: c.bool,
	is_key:   c.bool,
	// The characters which close the open containers.
	braces:   [PJ_DEPTH_LIMIT]u8,
	// Number of open containers, or negative after exceeding the limit. Nothing
	// is written then.
	level:    i64,
}

// test_pj_layout checks the C side of the same layout.
#assert(offset_of(Pj, is_first) == size_of(String_Buffer))
#assert(offset_of(Pj, is_key) == size_of(String_Buffer) + 1)
#assert(offset_of(Pj, braces) == size_of(String_Buffer) + 2)
#assert(size_of(rawptr) != 8 || offset_of(Pj, level) == size_of(String_Buffer) + 136)
#assert(size_of(Pj) == offset_of(Pj, level) + size_of(i64))

@(private = "file")
write :: #force_inline proc "contextless" (j: ^Pj, text: string) {
	if j.level >= 0 && len(text) > 0 {
		rz_strbuf_append_n(&j.buffer, raw_data(text), len(text))
	}
}

// Write the comma in front of a value which is neither the first one nor
// follows its key.
@(private = "file")
separate :: proc "contextless" (j: ^Pj) {
	if j.level < 0 {
		return
	}
	if !j.is_key && !j.is_first {
		write(j, ",")
	}
	j.is_first = false
	j.is_key = false
}

@(private = "file")
write_key :: proc "contextless" (j: ^Pj, key: cstring) {
	j.is_key = false
	write_string(j, key)
	write(j, ":")
	j.is_first = false
	j.is_key = true
}

@(private = "file")
is_plain :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= ' ' && character <= '~' && character != '"' && character != '\\'
}

// Same result as rz_str_escape_utf8_for_json(), which allocates and is only used
// for the text from the first character outside of ASCII.
@(private = "file")
write_escaped :: proc "contextless" (j: ^Pj, text: cstring) {
	if j.level < 0 {
		return
	}
	rest := string(text)
	for rest != "" {
		size := 0
		for size < len(rest) && is_plain(rest[size]) {
			size += 1
		}
		if size > 0 {
			write(j, rest[:size])
			rest = rest[size:]
			continue
		}
		character := rest[0]
		if character >= 0x80 {
			write_escaped_unicode(j, cstring(raw_data(rest)))
			return
		}
		rest = rest[1:]
		short := [2]u8{'\\', 0}
		switch character {
		case '"', '\\':
			short[1] = character
		case '\n':
			short[1] = 'n'
		case '\r':
			short[1] = 'r'
		case '\t':
			short[1] = 't'
		case '\f':
			short[1] = 'f'
		case '\b':
			short[1] = 'b'
		case:
			digits := "0123456789abcdef"
			long := [6]u8{'\\', 'u', '0', '0', digits[character >> 4], digits[character & 0xf]}
			write(j, string(long[:]))
			continue
		}
		write(j, string(short[:]))
	}
}

@(private = "file")
write_escaped_unicode :: proc "contextless" (j: ^Pj, text: cstring) {
	escaped := rz_str_escape_utf8_for_json(text, -1)
	if escaped == nil {
		libc.fprintf(libc.stderr, "cannot escape string\n")
		return
	}
	defer free(escaped)
	write(j, string(cstring(escaped)))
}

@(private = "file")
write_string :: proc "contextless" (j: ^Pj, text: cstring) {
	separate(j)
	write(j, "\"")
	write_escaped(j, text)
	write(j, "\"")
}

@(private = "file")
write_integer :: proc "contextless" (j: ^Pj, magnitude: u64, negative: bool) {
	separate(j)
	digits: [20]u8 = ---
	first := len(digits)
	rest := magnitude
	for {
		first -= 1
		digits[first] = '0' + u8(rest % 10)
		rest /= 10
		if rest == 0 {
			break
		}
	}
	if negative {
		first -= 1
		digits[first] = '-'
	}
	write(j, string(digits[first:]))
}

@(private = "file")
write_signed :: proc "contextless" (j: ^Pj, value: i64) {
	write_integer(j, u64(abs(value)), value < 0)
}

// JSON has no numeric representation of non-finite values. Returns an empty
// string for finite ones.
@(private = "file")
non_finite_text :: proc "contextless" (value: f64) -> string {
	switch {
	case value != value:
		return "\"NaN\""
	case value == INFINITY:
		return "\"Infinity\""
	case value == -INFINITY:
		return "\"-Infinity\""
	}
	return ""
}

@(private = "file")
INFINITY :: 0h7ff00000_00000000

@(private = "file")
pj_begin :: proc "contextless" (j: ^Pj, opening, closing: u8) -> ^Pj {
	separate(j)
	if j.level < 0 || j.level >= PJ_DEPTH_LIMIT {
		j.level = -1
		rz_log(#procedure, #file, #line, .Error, nil, "pj: JSON maximum depth of %d exceeded\n", c.int(PJ_DEPTH_LIMIT))
		return nil
	}
	character := [1]u8{opening}
	write(j, string(character[:]))
	j.braces[j.level] = closing
	j.level += 1
	j.is_first = true
	return j
}

@(export)
pj_new :: proc "c" () -> ^Pj {
	j := (^Pj)(calloc(1, size_of(Pj)))
	if j != nil {
		j.is_first = true
	}
	return j
}

@(export)
pj_free :: proc "c" (j: ^Pj) {
	if j != nil {
		rz_strbuf_fini(&j.buffer)
		free(j)
	}
}

@(export)
pj_reset :: proc "c" (j: ^Pj) {
	if !precondition(j != nil) {
		return
	}
	rz_strbuf_set(&j.buffer, "")
	j.level = 0
	j.is_first = true
	j.is_key = false
}

// Free j and return its text, which the caller releases with free(), or nil if
// a container is still open or the depth limit was exceeded.
@(export)
pj_drain :: proc "c" (j: ^Pj) -> [^]u8 {
	if j == nil {
		return nil
	}
	defer pj_free(j)
	return rz_strbuf_drain_nofree(&j.buffer) if j.level == 0 else nil
}

@(export)
pj_string :: proc "c" (j: ^Pj) -> [^]u8 {
	return rz_strbuf_get(&j.buffer) if j != nil && j.level >= 0 else nil
}

// Write text as it is, without a separator.
@(export)
pj_raw :: proc "c" (j: ^Pj, text: cstring) {
	if precondition(j != nil && text != nil) && j.level >= 0 {
		rz_strbuf_append(&j.buffer, text)
	}
}

// Begin an object. Returns nil if the depth limit is exceeded.
@(export)
pj_o :: proc "c" (j: ^Pj) -> ^Pj {
	if !precondition(j != nil) {
		return j
	}
	return pj_begin(j, '{', '}')
}

// Begin an array. Returns nil if the depth limit is exceeded.
@(export)
pj_a :: proc "c" (j: ^Pj) -> ^Pj {
	if !precondition(j != nil) {
		return j
	}
	return pj_begin(j, '[', ']')
}

// End the innermost container.
@(export)
pj_end :: proc "c" (j: ^Pj) -> ^Pj {
	if !precondition(j != nil) || j.level < 1 {
		return j
	}
	j.level -= 1
	write(j, string(j.braces[j.level:][:1]))
	if j.level > 0 {
		j.is_first = false
	}
	return j
}

@(export)
pj_k :: proc "c" (j: ^Pj, key: cstring) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
	}
	return j
}

@(export)
pj_knull :: proc "c" (j: ^Pj, key: cstring) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		pj_null(j)
	}
	return j
}

@(export)
pj_kn :: proc "c" (j: ^Pj, key: cstring, value: u64) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		write_integer(j, value, false)
	}
	return j
}

@(export)
pj_kN :: proc "c" (j: ^Pj, key: cstring, value: i64) -> ^Pj {
	if j != nil && key != nil {
		write_key(j, key)
		write_signed(j, value)
	}
	return j
}

@(export)
pj_kd :: proc "c" (j: ^Pj, key: cstring, value: f64) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		pj_d(j, value)
	}
	return j
}

@(export)
pj_kf :: proc "c" (j: ^Pj, key: cstring, value: f32) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		pj_f(j, value)
	}
	return j
}

@(export)
pj_ki :: proc "c" (j: ^Pj, key: cstring, value: c.int) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		write_signed(j, i64(value))
	}
	return j
}

@(export)
pj_ko :: proc "c" (j: ^Pj, key: cstring) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		pj_begin(j, '{', '}')
	}
	return j
}

@(export)
pj_ka :: proc "c" (j: ^Pj, key: cstring) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		pj_begin(j, '[', ']')
	}
	return j
}

// Write a member whose value is empty if value is nil.
@(export)
pj_ks :: proc "c" (j: ^Pj, key, value: cstring) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		write_string(j, value if value != nil else "")
	}
	return j
}

@(export)
pj_kb :: proc "c" (j: ^Pj, key: cstring, value: c.bool) -> ^Pj {
	if precondition(j != nil && key != nil) {
		write_key(j, key)
		pj_b(j, value)
	}
	return j
}

@(export)
pj_null :: proc "c" (j: ^Pj) -> ^Pj {
	if precondition(j != nil) {
		separate(j)
		write(j, "null")
	}
	return j
}

@(export)
pj_b :: proc "c" (j: ^Pj, value: c.bool) -> ^Pj {
	if precondition(j != nil) {
		separate(j)
		write(j, "true" if value else "false")
	}
	return j
}

@(export)
pj_s :: proc "c" (j: ^Pj, text: cstring) -> ^Pj {
	if precondition(j != nil && text != nil) {
		write_string(j, text)
	}
	return j
}

// Same as pj_s(), but without quotes.
@(export)
pj_S :: proc "c" (j: ^Pj, text: cstring) -> ^Pj {
	if precondition(j != nil && text != nil) {
		separate(j)
		write_escaped(j, text)
	}
	return j
}

// Write an array of byte values.
@(export)
pj_r :: proc "c" (j: ^Pj, data: [^]u8, length: c.size_t) -> ^Pj {
	if precondition(j != nil && data != nil) {
		pj_begin(j, '[', ']')
		for value in data[:length] {
			write_integer(j, u64(value), false)
		}
		pj_end(j)
	}
	return j
}

@(export)
pj_kr :: proc "c" (j: ^Pj, key: cstring, data: [^]u8, length: c.size_t) -> ^Pj {
	if precondition(j != nil && key != nil && data != nil) {
		write_key(j, key)
		pj_r(j, data, length)
	}
	return j
}

// Write a value which is already JSON text. Does nothing if it is empty.
@(export)
pj_j :: proc "c" (j: ^Pj, text: cstring) -> ^Pj {
	if precondition(j != nil && text != nil) && ([^]u8)(text)[0] != 0 {
		separate(j)
		pj_raw(j, text)
	}
	return j
}

@(export)
pj_n :: proc "c" (j: ^Pj, value: u64) -> ^Pj {
	if precondition(j != nil) {
		write_integer(j, value, false)
	}
	return j
}

@(export)
pj_N :: proc "c" (j: ^Pj, value: i64) -> ^Pj {
	if precondition(j != nil) {
		write_signed(j, value)
	}
	return j
}

// Write a float with the precision of rz_num_float_to_str(), or a string if it
// is not finite.
@(export)
pj_f :: proc "c" (j: ^Pj, value: f32) -> ^Pj {
	if precondition(j != nil) {
		separate(j)
		if text := non_finite_text(f64(value)); text != "" {
			write(j, text)
		} else {
			output: [FLOAT_TEXT_SIZE]u8 = ---
			write(j, string(cstring(rz_num_float_to_str(raw_data(&output), size_of(output), value))))
		}
	}
	return j
}

// Write a double with the precision of rz_num_double_to_str(), or a string if
// it is not finite.
@(export)
pj_d :: proc "c" (j: ^Pj, value: f64) -> ^Pj {
	if precondition(j != nil) {
		separate(j)
		if text := non_finite_text(value); text != "" {
			write(j, text)
		} else {
			output: [FLOAT_TEXT_SIZE]u8 = ---
			write(j, string(cstring(rz_num_double_to_str(raw_data(&output), size_of(output), value))))
		}
	}
	return j
}

@(export)
pj_i :: proc "c" (j: ^Pj, value: c.int) -> ^Pj {
	if j != nil {
		write_signed(j, i64(value))
	}
	return j
}
