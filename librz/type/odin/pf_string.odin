// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Strings of the pf engine: the specifiers `z` and `s` with an encoding and a
// length prefix, and the conversion of the data to UTF-8.
package rz_type

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(export)
rz_pf_enc_null_unit_size :: proc "c" (encoding: util.String_Encoding) -> c.int {
	#partial switch encoding {
	case .Utf32_LE, .Utf32_BE:
		return 4
	case .Utf16_LE, .Utf16_BE:
		return 2
	}
	return 1
}

// The data in front of the first terminator, which begins at a multiple of its
// size.
@(private = "file")
find_terminator :: proc "contextless" (data: []u8, encoding: util.String_Encoding) -> (length: int, found: bool) {
	unit := int(rz_pf_enc_null_unit_size(encoding))
	if unit == 1 {
		terminator := libc.memchr(raw_data(data), 0, c.size_t(len(data)))
		if terminator == nil {
			return len(data), false
		}
		return int(uintptr(terminator) - uintptr(raw_data(data))), true
	}
	search: for start := 0; start + unit <= len(data); start += unit {
		for byte in data[start:][:unit] {
			if byte != 0 {
				continue search
			}
		}
		return start, true
	}
	return len(data), false
}

// The length of the printable ASCII characters at the begin.
@(private = "file")
printable_length :: proc "contextless" (data: []u8) -> int {
	for byte, index in data {
		if byte < 0x20 || byte > 0x7e {
			return index
		}
	}
	return len(data)
}

// Decodes one character. length is 0 at the end or if it is invalid.
@(private = "file")
decode_character :: proc "contextless" (
	data: []u8,
	encoding: util.String_Encoding,
) -> (
	code_point: util.Code_Point,
	length: int,
) {
	if len(data) == 0 {
		return
	}
	source := raw_data(data)
	#partial switch encoding {
	case .Utf16_LE:
		length = int(util.rz_utf16le_decode(source, c.size_t(len(data)), &code_point, true))
	case .Utf16_BE:
		length = int(util.rz_utf16be_decode(source, c.size_t(len(data)), &code_point, true))
	case .Utf32_LE:
		length = int(util.rz_utf32le_decode(source, c.int(len(data)), &code_point, true))
	case .Utf32_BE:
		length = int(util.rz_utf32be_decode(source, c.int(len(data)), &code_point, true))
	case .Ibm037:
		util.rz_str_ibm037_to_unicode(source[0], &code_point)
		length = 1
	case .Ibm290:
		util.rz_str_ibm290_to_unicode(source[0], &code_point)
		length = 1
	case .Ebcdic_ES:
		util.rz_str_ebcdic_es_to_unicode(source[0], &code_point)
		length = 1
	case .Ebcdic_UK:
		util.rz_str_ebcdic_uk_to_unicode(source[0], &code_point)
		length = 1
	case .Ebcdic_US:
		util.rz_str_ebcdic_us_to_unicode(source[0], &code_point)
		length = 1
	}
	return
}

// Converts the data to UTF-8, until the first invalid character. The result is
// owned by the caller.
@(private = "file")
decode_string :: proc "contextless" (data: []u8, encoding: util.String_Encoding) -> cstring {
	if len(data) == 0 {
		return util.rz_str_dup("")
	}
	encoding := encoding
	if encoding == .Guess {
		encoding = util.rz_str_guess_encoding_from_buffer(raw_data(data), u32(len(data)))
	}
	#partial switch encoding {
	case .Utf16_LE, .Utf16_BE, .Utf32_LE, .Utf32_BE:
	case .Ibm037, .Ibm290, .Ebcdic_ES, .Ebcdic_UK, .Ebcdic_US:
	case:
		return util.rz_str_ndup(raw_data(data), len(data))
	}

	buffer := util.rz_strbuf_new("")
	if buffer == nil {
		return util.rz_str_dup("")
	}
	rest := data
	for {
		code_point, length := decode_character(rest, encoding)
		if length <= 0 {
			break
		}
		encoded: [8]u8
		encoded_length := util.rz_utf8_encode(raw_data(&encoded), code_point)
		util.rz_strbuf_append_n(buffer, raw_data(&encoded), encoded_length)
		rest = rest[min(length, len(rest)):]
	}
	return cstring(util.rz_strbuf_drain(buffer))
}

// A string which ends with a NUL. Without one, only the printable characters are
// used, because reading unmapped memory gives 0xff bytes. size includes the NUL.
pf_read_inline_string :: proc "contextless" (
	data: []u8,
	encoding: util.String_Encoding,
) -> (
	text: cstring,
	size: int,
	overflow: bool,
) {
	length, found := find_terminator(data, encoding)
	if !found {
		length = printable_length(data)
	}
	text = decode_string(data[:length], encoding)
	return text, min(length + int(rz_pf_enc_null_unit_size(encoding)), len(data)), !found
}

// A string of at most size bytes, which can end with a NUL before. If there is
// none, bytes behind printable characters which are not printable are the sign of
// a string that was cut off. A field that begins with them is a binary header.
pf_read_fixed_string :: proc "contextless" (
	data: []u8,
	size: int,
) -> (
	text: cstring,
	consumed: int,
	overflow: bool,
) {
	slot := data[:min(size, len(data))]
	length, found := find_terminator(slot, .Utf8)
	if !found {
		printable := printable_length(slot)
		if printable > 0 && printable < len(slot) {
			length = printable
			overflow = true
		}
	}
	return util.rz_str_ndup(raw_data(slot), length), len(slot), overflow
}

// A string with its length in front of it. A length behind the end of the data
// is cut off.
pf_read_prefixed_string :: proc "contextless" (
	data: []u8,
	field: ^Pf_Field,
	is_big: bool,
) -> (
	text: cstring,
	size: int,
) {
	prefix := int(field.str_len_prefix)
	if len(data) < prefix {
		return util.rz_str_dup(""), 0
	}
	count := pf_load(data[:prefix], is_big)
	payload := data[prefix:]
	unit := 1 if field.str_len_in_bytes else int(rz_pf_enc_null_unit_size(field.encoding))
	if count <= u64(len(payload) / unit) {
		payload = payload[:int(count) * unit]
	}
	return decode_string(payload, field.encoding), prefix + len(payload)
}

// The string at the address, limited to 1024 bytes. An empty string if it cannot
// be read.
pf_dereference_string :: proc "contextless" (
	ctx: ^Pf_Context,
	address: u64,
	encoding: util.String_Encoding,
) -> cstring {
	if ctx.read_at == nil || address == 0 || address == max(u64) {
		return util.rz_str_dup("")
	}
	data: [1024]u8
	size := ctx.read_at(ctx.read_at_user, address, raw_data(&data), len(data))
	if size <= 0 {
		return util.rz_str_dup("")
	}
	length, _ := find_terminator(data[:min(int(size), len(data))], encoding)
	return decode_string(data[:length], encoding)
}

// `z` or `s` with an optional `(encoding)`, followed by an optional length prefix
// of 1, 2, 4 or 8 bytes: `[N]` for characters, `[Nb]` for bytes. Other brackets
// belong to the next field, all of them do if the string has a fixed size.
pf_parse_string :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	field.type = .Z_String if pf_peek(parser, start) == 'z' else .Str_Ptr
	position := start + 1
	if encoding, length := pf_parse_annotation(parser, position); length > 0 {
		name := pf_clone(encoding)
		field.encoding = util.rz_str_enc_string_as_type(name)
		util.free(rawptr(name))
		is_guess := len(encoding) >= 5 && encoding[:5] == "guess"
		if field.encoding == .Guess && !is_guess {
			message := util.rz_str_newf(
				"pf: unknown string encoding '%.*s', defaulting to guess\n",
				c.int(len(encoding)),
				raw_data(encoding),
			)
			pf_diagnose(parser, .Warning, .Semantic, start, message)
		}
		position += length
	}
	if pf_peek(parser, position) != '[' || field.str_fixed_len != 0 {
		return position - start
	}
	rest := parser.source[position + 1:]
	close, found := pf_index_byte(rest, ']')
	if !found || position + 1 + close >= parser.spec_end || close < 1 || close > 3 {
		return position - start
	}
	inner := rest[:close]
	in_bytes := inner[close - 1] == 'b'
	if in_bytes {
		inner = inner[:close - 1]
	}
	switch size, _ := pf_parse_decimal(inner); size {
	case 1, 2, 4, 8:
		field.str_len_prefix = c.int(size)
		field.str_len_in_bytes = c.bool(in_bytes)
		position += close + 2
	}
	return position - start
}
