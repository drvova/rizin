// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:c/libc"

// Mirrors RzStrEnc in rz_str.h.
String_Encoding :: enum c.int {
	Ascii     = 'b',
	Utf8      = '8',
	Mutf8     = 'm',
	Utf16_LE  = 'u',
	Utf32_LE  = 'U',
	Utf16_BE  = 'n',
	Utf32_BE  = 'N',
	Ibm037    = 'c',
	Ibm290    = 'd',
	Ebcdic_UK = 'k',
	Ebcdic_US = 's',
	Ebcdic_ES = 't',
	Guess     = 'g',
	Settings  = 'S',
}

// Mirrors RzStrStringifyOpt in rz_str.h.
Stringify_Options :: struct {
	buffer:              [^]u8,
	length:              u32,
	encoding:            String_Encoding,
	// The length of the lines, or 0.
	wrap_at:             u32,
	escape_nl:           c.bool,
	json:                c.bool,
	stop_at_nil:         c.bool,
	stop_at_unprintable: c.bool,
	urlencode:           c.bool,
	// Code points to escape, or nil.
	user_unprintable:    ^Vector,
}

// test_rz_str_layout checks the C side of the same layout.
#assert(offset_of(Stringify_Options, buffer) == 0)
#assert(offset_of(Stringify_Options, length) == size_of(rawptr))
#assert(offset_of(Stringify_Options, encoding) == size_of(rawptr) + 4)
#assert(offset_of(Stringify_Options, wrap_at) == size_of(rawptr) + 8)
#assert(offset_of(Stringify_Options, escape_nl) == size_of(rawptr) + 12)
#assert(offset_of(Stringify_Options, json) == size_of(rawptr) + 13)
#assert(offset_of(Stringify_Options, stop_at_nil) == size_of(rawptr) + 14)
#assert(offset_of(Stringify_Options, stop_at_unprintable) == size_of(rawptr) + 15)
#assert(offset_of(Stringify_Options, urlencode) == size_of(rawptr) + 16)
#assert(offset_of(Stringify_Options, user_unprintable) == size_of(rawptr) + 16 + size_of(rawptr))
#assert(size_of(Stringify_Options) == 16 + 3 * size_of(rawptr))

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_unicode_bom_encoding :: proc(data: [^]u8, length: c.size_t) -> String_Encoding ---
	rz_str_ibm037_to_unicode :: proc(value: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ibm290_to_unicode :: proc(value: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ebcdic_es_to_unicode :: proc(value: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ebcdic_uk_to_unicode :: proc(value: u8, code_point: ^Code_Point) -> c.int ---
	rz_str_ebcdic_us_to_unicode :: proc(value: u8, code_point: ^Code_Point) -> c.int ---
}

@(private = "file")
Encoding_Name :: struct {
	name:     cstring,
	encoding: String_Encoding,
}

@(private = "file", rodata)
encoding_names := [?]Encoding_Name {
	{"ascii", .Ascii},
	{"utf8", .Utf8},
	{"mutf8", .Mutf8},
	{"utf16le", .Utf16_LE},
	{"utf32le", .Utf32_LE},
	{"utf16be", .Utf16_BE},
	{"utf32be", .Utf32_BE},
	{"ibm037", .Ibm037},
	{"ibm290", .Ibm290},
	{"ebcdices", .Ebcdic_ES},
	{"ebcdicuk", .Ebcdic_UK},
	{"ebcdicus", .Ebcdic_US},
}

// Counterpart of rz_warn_if_reached().
@(private = "file")
report_unknown_encoding :: proc "contextless" (location := #caller_location) {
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

@(export)
rz_str_enc_as_string :: proc "c" (encoding: String_Encoding) -> cstring {
	#partial switch encoding {
	case .Guess:
		return "guessed"
	case .Settings:
		return "str.encoding"
	}
	for &entry in encoding_names {
		if entry.encoding == encoding {
			return entry.name
		}
	}
	report_unknown_encoding()
	return "unknown"
}

// Returns the encoding with this name, which is Guess for nil, for all names
// starting with "guess" and, after a message, for unknown ones.
@(export)
rz_str_enc_string_as_type :: proc "c" (name: cstring) -> String_Encoding {
	if name == nil || libc.strncmp(name, "guess", 5) == 0 {
		return .Guess
	}
	for &entry in encoding_names {
		if strcmp(name, entry.name) == 0 {
			return entry.encoding
		}
	}
	if strcmp(name, "8bit") == 0 {
		return .Ascii
	}
	if strcmp(name, "settings") == 0 {
		return .Settings
	}
	rz_log(#procedure, #file, #line, .Error, nil, "rz_str: encoding '%s' not supported\n", name)
	return .Guess
}

// Check for ASCII, UTF-8, or UTF-16 and UTF-32 in the byte order of the host.
@(export)
rz_string_enc_is_utf_native_endian :: proc "c" (encoding: String_Encoding) -> c.bool {
	#partial switch encoding {
	case .Ascii, .Utf8:
		return true
	case .Utf16_LE, .Utf32_LE:
		return ODIN_ENDIAN == .Little
	case .Utf16_BE, .Utf32_BE:
		return ODIN_ENDIAN == .Big
	}
	return false
}

@(export)
rz_string_enc_is_utf :: proc "c" (encoding: String_Encoding) -> c.bool {
	#partial switch encoding {
	case .Ascii, .Utf8, .Utf16_LE, .Utf32_LE, .Utf16_BE, .Utf32_BE:
		return true
	}
	return false
}

// Returns the size of a code unit in bytes, or 0 if encoding is not a real one.
@(export)
rz_string_enc_code_point_width :: proc "c" (encoding: String_Encoding) -> c.size_t {
	#partial switch encoding {
	case .Ascii, .Utf8, .Mutf8, .Ibm037, .Ibm290, .Ebcdic_UK, .Ebcdic_US, .Ebcdic_ES:
		return 1
	case .Utf16_LE, .Utf16_BE:
		return 2
	case .Utf32_LE, .Utf32_BE:
		return 4
	}
	report_unknown_encoding()
	return 0
}

// Check if strings of this encoding can only be found by decoding the searched
// data, which is slow, instead of matching it with a regular expression.
@(export)
rz_string_enc_requires_scanning :: proc "c" (encoding: String_Encoding) -> c.bool {
	switch encoding {
	case .Guess, .Settings, .Mutf8, .Ibm037, .Ibm290, .Ebcdic_UK, .Ebcdic_US, .Ebcdic_ES:
		return true
	case .Ascii, .Utf8, .Utf16_LE, .Utf16_BE, .Utf32_LE, .Utf32_BE:
		return false
	}
	report_unknown_encoding()
	return true
}

// Guess the encoding from a byte order mark or from the zeros between printable
// characters. Returns Utf8 if nothing else fits.
@(export)
rz_str_guess_encoding_from_buffer :: proc "c" (buffer: [^]u8, length: u32) -> String_Encoding {
	if !precondition(buffer != nil) {
		return .Utf8
	}
	if encoding := rz_unicode_bom_encoding(buffer, c.size_t(length)); encoding != .Guess {
		return encoding
	}
	utf32_le, utf32_be, utf16_le, utf16_be, ascii: u32
	for value, index in buffer[:length] {
		i := u32(index)
		left := length - i
		next := buffer[i + 1] if left > 2 else 0xff
		has_other := i > ascii + 1
		// UTF-32 is only checked at the beginning of the buffer.
		if rz_utf32_valid_code_point(buffer, c.size_t(left), false, 1) {
			utf32_le += 1
			if utf32_le > 2 && (has_other || utf32_le == i / 4 + 1) {
				return .Utf32_LE
			}
		} else if rz_utf32_valid_code_point(buffer, c.size_t(left), true, 1) {
			utf32_be += 1
			if utf32_be > 2 && (has_other || utf32_be == i / 4 + 1) {
				return .Utf32_BE
			}
		}
		if str_is_printable(value) && next == 0 {
			utf16_le += 1
			if utf16_le > 2 && has_other {
				return .Utf16_LE
			}
		} else if value == 0 && str_is_printable(next) {
			utf16_be += 1
			if utf16_be > 2 && has_other {
				return .Utf16_BE
			}
		}
		if str_is_printable(value) || value == 0 {
			ascii += 1
			if ascii == length {
				return .Ascii
			}
		}
	}
	return .Utf8
}

// Decode the character at the beginning of data. Returns its size, or 0 if it is
// malformed.
@(private = "file")
decode_character :: #force_inline proc "contextless" (
	data: []u8,
	encoding: String_Encoding,
	code_point: ^Code_Point,
) -> int {
	input, length := raw_data(data), c.size_t(len(data))
	#partial switch encoding {
	case .Utf16_LE:
		return int(rz_utf16_decode(input, length, code_point, true, false))
	case .Utf16_BE:
		return int(rz_utf16_decode(input, length, code_point, true, true))
	case .Utf32_LE:
		return int(rz_utf32_decode(input, length, code_point, true, false))
	case .Utf32_BE:
		return int(rz_utf32_decode(input, length, code_point, true, true))
	case .Ibm037:
		return int(rz_str_ibm037_to_unicode(input[0], code_point))
	case .Ibm290:
		return int(rz_str_ibm290_to_unicode(input[0], code_point))
	case .Ebcdic_ES:
		return int(rz_str_ebcdic_es_to_unicode(input[0], code_point))
	case .Ebcdic_UK:
		return int(rz_str_ebcdic_uk_to_unicode(input[0], code_point))
	case .Ebcdic_US:
		return int(rz_str_ebcdic_us_to_unicode(input[0], code_point))
	case .Ascii:
		code_point^ = Code_Point(input[0])
		return 1 if input[0] < 0x7f else 0
	}
	return int(rz_utf8_decode(input, length, code_point, true))
}

// Returns the size of a code unit for the encodings which rz_str_stringify_raw_buffer()
// tells apart.
@(private = "file")
unit_size :: #force_inline proc "contextless" (encoding: String_Encoding) -> int {
	#partial switch encoding {
	case .Utf16_LE, .Utf16_BE:
		return 2
	case .Utf32_LE, .Utf32_BE:
		return 4
	}
	return 1
}

@(private = "file")
is_cut_off :: proc "contextless" (data: []u8, encoding: String_Encoding) -> bool {
	if encoding == .Utf8 {
		return int(rz_utf8_size(raw_data(data))) > len(data)
	}
	return len(data) < unit_size(encoding)
}

@(private = "file")
Escape_Style :: enum {
	Hex,
	Json,
	Url,
}

@(private = "file")
append_escaped :: proc "contextless" (output: ^String_Buffer, data: []u8, style: Escape_Style) {
	for value in data {
		escaped := [6]u8{'\\', 'u', '0', '0', 0, 0}
		escaped[4], escaped[5] = str_hex_digits(value)
		start := 0
		switch style {
		case .Hex:
			start = 2
			escaped[2], escaped[3] = '\\', 'x'
		case .Url:
			start = 3
			escaped[3] = '%'
		case .Json:
		}
		rz_strbuf_append_n(output, raw_data(escaped[start:]), c.size_t(len(escaped) - start))
	}
}

// Append a character and its size bytes in the encoding of the input. Returns
// the number of characters which the output is counted as, or 0 to stop.
@(private = "file")
append_character :: #force_inline proc "contextless" (
	output: ^String_Buffer,
	options: ^Stringify_Options,
	code_point: Code_Point,
	encoded: []u8,
) -> int {
	utf8: [4]u8 = ---
	switch {
	case bool(options.urlencode):
		size := int(rz_utf8_encode(raw_data(&utf8), code_point))
		switch code_point {
		case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '-', '_', '.', '~':
			rz_strbuf_append_n(output, raw_data(&utf8), 1)
		case:
			append_escaped(output, utf8[:size], .Url)
		}
	case bool(options.json):
		short: cstring
		switch code_point {
		case '\n':
			short = "\\n"
		case '\r':
			short = "\\r"
		case '\\':
			short = "\\\\"
		case '\t':
			short = "\\t"
		case '\f':
			short = "\\f"
		case '\b':
			short = "\\b"
		case '"':
			short = "\\\""
		case ' ' ..= '~':
			utf8[0] = u8(code_point)
			rz_strbuf_append_n(output, raw_data(&utf8), 1)
			return 1
		case:
			append_escaped(output, encoded, .Json)
			return len(encoded)
		}
		rz_strbuf_append(output, short)
	case code_point == '\\':
		rz_strbuf_append(output, "\\\\")
	case:
		is_text := (code_point == '\n' && !options.escape_nl) || rz_unicode_code_point_is_printable(code_point)
		if is_text && options.user_unprintable != nil {
			excluded := options.user_unprintable
			for i in 0 ..< excluded.len {
				if ([^]Code_Point)(excluded.a)[i] == code_point {
					is_text = false
					break
				}
			}
		}
		if !is_text && options.stop_at_unprintable {
			return 0
		}
		size := rz_utf8_encode(raw_data(&utf8), code_point)
		if is_text {
			rz_strbuf_append_n(output, raw_data(&utf8), size)
		} else {
			append_escaped(output, utf8[:size], .Hex)
		}
	}
	return 1
}

// Convert a buffer to a printable string. count receives the number of decoded
// characters, where a malformed one counts as many as it has bytes, and may be
// nil. The string ends with a newline unless it is JSON or empty.
@(export)
rz_str_stringify_raw_buffer :: proc "c" (options: ^Stringify_Options, count: ^u32) -> [^]u8 {
	if !precondition(options != nil && options.buffer != nil && options.encoding != .Guess) {
		return nil
	}
	if options.length < 1 {
		return nil
	}
	output: String_Buffer
	rest := options.buffer[:options.length]
	characters, column: u32
	for len(rest) > 0 {
		code_point: Code_Point
		size := decode_character(rest, options.encoding, &code_point)
		if size == 0 {
			if options.stop_at_unprintable || is_cut_off(rest, options.encoding) {
				break
			}
			size = min(unit_size(options.encoding), len(rest))
			style: Escape_Style = .Url if options.urlencode else .Json if options.json else .Hex
			append_escaped(&output, rest[:size], style)
			characters += u32(size)
		} else {
			if code_point == 0 && options.stop_at_nil {
				break
			}
			if code_point == '\n' {
				column = 0
			}
			column += 1
			appended := append_character(&output, options, code_point, rest[:size])
			characters += u32(max(appended, 1))
			if appended == 0 {
				break
			}
		}
		if options.wrap_at != 0 && column + 1 >= options.wrap_at {
			rz_strbuf_append(&output, "\n")
			column = 0
		}
		rest = rest[size:]
	}
	if !options.json && characters > 0 {
		rz_strbuf_append(&output, "\n")
	}
	if count != nil {
		count^ = characters
	}
	return rz_strbuf_drain_nofree(&output)
}
