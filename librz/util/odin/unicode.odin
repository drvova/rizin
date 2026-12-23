// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file")
LAST_ASCII :: 0x7f

// The number of hexadecimal digits in "\U00hhhhhh" after "\U00".
@(private = "file")
ESCAPED_DIGITS :: 6

@(private = "file")
BITS_PER_WORD :: 64

// Mirrors struct rz_unicode_range_entry_t in rz_unicode.h.
@(private = "file")
Unicode_Range :: struct {
	from, to: Code_Point,
}

#assert(size_of(Unicode_Range) == 8)

// Mirrors RzUnicodeCaseMapping in rz_unicode.h. Unused values are 0.
Unicode_Case_Mapping :: struct {
	key:    Code_Point,
	values: [3]Code_Point,
}

// Mirrors RzStrEscOptions in rz_str.h.
Unicode_Escape_Options :: struct {
	show_asciidot:     c.bool,
	esc_bslash:        c.bool,
	esc_double_quotes: c.bool,
	dot_nl:            c.bool,
	keep_printable:    c.bool,
}

// test_rz_unicode_layout checks the C side of the same layouts.
#assert(offset_of(Unicode_Case_Mapping, values) == 4)
#assert(size_of(Unicode_Case_Mapping) == 16)
#assert(offset_of(Unicode_Escape_Options, esc_bslash) == 1)
#assert(offset_of(Unicode_Escape_Options, esc_double_quotes) == 2)
#assert(offset_of(Unicode_Escape_Options, dot_nl) == 3)
#assert(offset_of(Unicode_Escape_Options, keep_printable) == 4)
#assert(size_of(Unicode_Escape_Options) == 5)

// Mirrors UnicodeTables in unicode_tables.h. A slice has the layout of its
// members, which are a pointer and a size_t.
@(private = "file")
Unicode_Tables :: struct {
	surrogates:       []Unicode_Range,
	controls:         []Unicode_Range,
	private_use:      []Unicode_Range,
	formats:          []Unicode_Range,
	undefined_bitmap: []u64,
	undefined:        []Unicode_Range,
	lowercase:        []Unicode_Case_Mapping,
	uppercase:        []Unicode_Case_Mapping,
}

#assert(size_of([]u64) == size_of(rawptr) + size_of(c.size_t))
#assert(size_of(Unicode_Tables) == 8 * size_of([]u64))

@(private = "file")
foreign _ {
	rz_unicode_tables: Unicode_Tables
}

// The values of RzStrEnc in rz_str.h which have a byte order mark.
@(private = "file")
Bom_Encoding :: enum c.int {
	Utf8     = '8',
	Utf16_LE = 'u',
	Utf32_LE = 'U',
	Utf16_BE = 'n',
	Utf32_BE = 'N',
	Guess    = 'g',
}

@(private = "file")
in_ranges :: proc "contextless" (ranges: []Unicode_Range, code_point: Code_Point) -> bool {
	low, high := 0, len(ranges)
	for low < high {
		middle := (low + high) / 2
		switch {
		case code_point < ranges[middle].from:
			high = middle
		case code_point > ranges[middle].to:
			low = middle + 1
		case:
			return true
		}
	}
	return false
}

@(private = "file")
find_case_mapping :: proc "contextless" (
	mappings: []Unicode_Case_Mapping,
	code_point: Code_Point,
) -> Unicode_Case_Mapping {
	low, high := 0, len(mappings)
	for low < high {
		middle := (low + high) / 2
		if mappings[middle].key < code_point {
			low = middle + 1
		} else {
			high = middle
		}
	}
	if low < len(mappings) && mappings[low].key == code_point {
		return mappings[low]
	}
	return {key = code_point}
}

@(private = "file")
is_printable_ascii :: proc "contextless" (code_point: Code_Point) -> bool {
	return ' ' <= code_point && code_point <= '~'
}

@(export)
rz_unicode_code_point_is_defined :: proc "c" (code_point: Code_Point) -> c.bool {
	if code_point > LAST_CODE_POINT {
		return false
	}
	word := int(code_point / BITS_PER_WORD)
	if word < len(rz_unicode_tables.undefined_bitmap) {
		return rz_unicode_tables.undefined_bitmap[word] >> (code_point % BITS_PER_WORD) & 1 == 0
	}
	return !in_ranges(rz_unicode_tables.undefined, code_point)
}

// Returns whether code_point is defined and not a surrogate.
@(export)
rz_unicode_code_point_is_legal_decode :: proc "c" (code_point: Code_Point) -> c.bool {
	return rz_unicode_code_point_is_defined(code_point) && !rz_unicode_code_point_is_surrogate(code_point)
}

@(export)
rz_unicode_code_point_is_control :: proc "c" (code_point: Code_Point) -> c.bool {
	return in_ranges(rz_unicode_tables.controls, code_point)
}

@(export)
rz_unicode_code_point_is_surrogate :: proc "c" (code_point: Code_Point) -> c.bool {
	return in_ranges(rz_unicode_tables.surrogates, code_point)
}

@(export)
rz_unicode_code_point_is_private :: proc "c" (code_point: Code_Point) -> c.bool {
	return in_ranges(rz_unicode_tables.private_use, code_point)
}

@(export)
rz_unicode_code_point_is_format :: proc "c" (code_point: Code_Point) -> c.bool {
	return in_ranges(rz_unicode_tables.formats, code_point)
}

// Returns whether code_point is defined and neither a control or format
// character, which includes "\n" and "\t", nor a surrogate or for private use.
@(export)
rz_unicode_code_point_is_printable :: proc "c" (code_point: Code_Point) -> c.bool {
	if code_point <= LAST_ASCII {
		return is_printable_ascii(code_point)
	}
	return(
		!rz_unicode_code_point_is_control(code_point) &&
		rz_unicode_code_point_is_defined(code_point) &&
		!rz_unicode_code_point_is_surrogate(code_point) &&
		!rz_unicode_code_point_is_format(code_point) &&
		!rz_unicode_code_point_is_private(code_point) \
	)
}

// Returns the mapping of a code point without another case.
@(export)
rz_unicode_case_mapping_default :: proc "c" (code_point: Code_Point) -> Unicode_Case_Mapping {
	return {key = code_point}
}

@(export)
rz_unicode_case_mapping_is_empty :: proc "c" (mapping: ^Unicode_Case_Mapping) -> c.bool {
	return mapping == nil || mapping.values[0] == 0
}

@(export)
rz_unicode_code_point_find_lower :: proc "c" (code_point: Code_Point) -> Unicode_Case_Mapping {
	return find_case_mapping(rz_unicode_tables.lowercase, code_point)
}

@(export)
rz_unicode_code_point_find_upper :: proc "c" (code_point: Code_Point) -> Unicode_Case_Mapping {
	return find_case_mapping(rz_unicode_tables.uppercase, code_point)
}

// Returns the encoding which the byte order mark at the start of data stands
// for, or Guess if there is none.
@(export)
rz_unicode_bom_encoding :: proc "c" (data: [^]u8, length: c.size_t) -> Bom_Encoding {
	if !precondition(data != nil) {
		return .Guess
	}
	first: [4]u8
	size := copy(first[:], data[:min(length, len(first))])
	switch {
	// Before UTF-16, whose mark is the start of this one.
	case size >= 4 && first == {0xff, 0xfe, 0, 0}:
		return .Utf32_LE
	case size >= 4 && first == {0, 0, 0xfe, 0xff}:
		return .Utf32_BE
	case size >= 3 && first.xyz == {0xef, 0xbb, 0xbf}:
		return .Utf8
	case size >= 2 && first.xy == {0xff, 0xfe}:
		return .Utf16_LE
	case size >= 2 && first.xy == {0xfe, 0xff}:
		return .Utf16_BE
	}
	return .Guess
}

// Write the short form of characters which have one, such as "\n", and advance
// output. Quotes and backslashes are always written, escaped if requested.
@(private = "file")
write_short_escape :: proc "contextless" (
	code_point: Code_Point,
	output: ^[^]u8,
	options: ^Unicode_Escape_Options,
) -> bool {
	symbol: u8
	is_escaped := true
	switch code_point {
	case '\n':
		symbol = 'l' if options.dot_nl else 'n'
	case '\r':
		symbol = 'r'
	case '\\':
		symbol = '\\'
		is_escaped = bool(options.esc_bslash)
	case '\t':
		symbol = 't'
	case '"':
		symbol = '"'
		is_escaped = bool(options.esc_double_quotes)
	case '\f':
		symbol = 'f'
	case '\b':
		symbol = 'b'
	case '\v':
		symbol = 'v'
	case '\a':
		symbol = 'a'
	case '\e':
		symbol = 'e'
	case:
		return false
	}
	if is_escaped {
		write_byte(output, '\\')
	}
	write_byte(output, symbol)
	return true
}

@(private = "file")
write_byte :: #force_inline proc "contextless" (output: ^[^]u8, value: u8) {
	output^[0] = value
	output^ = output^[1:]
}

@(private = "file")
hex_symbol :: #force_inline proc "contextless" (value: u8) -> u8 {
	digit := value & 0xf
	return '0' + digit if digit < 10 else 'a' + digit - 10
}

// Write the short form of code_point or "\U00hhhhhh" and advance output by the
// length of it. The long form is followed by a NUL, so that 11 bytes are needed.
// Only the first 6 digits of a longer number are written. keep_printable is
// ignored.
@(export)
rz_unicode_code_point_escape :: proc "c" (
	code_point: Code_Point,
	output: ^[^]u8,
	options: ^Unicode_Escape_Options,
) {
	if !precondition(output != nil && options != nil) {
		return
	}
	if options.show_asciidot && !is_printable_ascii(code_point) {
		write_byte(output, '.')
		return
	}
	if write_short_escape(code_point, output, options) {
		return
	}
	digits := code_point
	for digits >> (4 * ESCAPED_DIGITS) != 0 {
		digits >>= 4
	}
	for symbol in transmute([]u8)string("\\U00") {
		write_byte(output, symbol)
	}
	for i in 1 ..= ESCAPED_DIGITS {
		write_byte(output, hex_symbol(u8(digits >> uint(4 * (ESCAPED_DIGITS - i)))))
	}
	output^[0] = 0
}

// Write the short form of character or "\xhh" and advance output by the length
// of it, which is 1 to 4. keep_printable is ignored. The parameter is signed
// because C callers sign-extend a char.
@(export)
rz_unicode_byte_escape :: proc "c" (character: i8, output: ^[^]u8, options: ^Unicode_Escape_Options) {
	if !precondition(output != nil && options != nil) {
		return
	}
	value := u8(character)
	if options.show_asciidot && !is_printable_ascii(Code_Point(value)) {
		write_byte(output, '.')
		return
	}
	if write_short_escape(Code_Point(value), output, options) {
		return
	}
	write_byte(output, '\\')
	write_byte(output, 'x')
	write_byte(output, hex_symbol(value >> 4))
	write_byte(output, hex_symbol(value))
}
