// SPDX-FileCopyrightText: 2022 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file")
BYTES_PER_LINE :: 16

// Mirrors RzLangByteArrayType in rz_lang_byte_array.h.
Byte_Array_Type :: enum c.int {
	Rizin,
	Asm,
	Bash,
	C_Bytes,
	C_Halfwords_BE,
	C_Halfwords_LE,
	C_Words_BE,
	C_Words_LE,
	C_Doublewords_BE,
	C_Doublewords_LE,
	Golang,
	Java,
	Json,
	Kotlin,
	Nodejs,
	Objective_C,
	Python,
	Rust,
	Swift,
	Yara,
}

@(private = "file")
Notation :: struct {
	// Format of a byte, which is passed as an int.
	item:       cstring,
	// Between the bytes of a line.
	separator:  cstring,
	// Between the bytes of different lines, in place of the separator.
	line_break: cstring,
	is_signed:  bool,
}

// Returns the number of items, which is smaller than that of the bytes after an interrupt. It
// always writes the first one.
@(private = "file")
append_items :: proc "contextless" (buffer: ^String_Buffer, data: []u8, notation: Notation) -> int {
	for value, i in data {
		if i > 0 {
			if rz_print_is_interrupted() {
				return i
			}
			rz_strbuf_append(buffer, notation.separator if i % BYTES_PER_LINE != 0 else notation.line_break)
		}
		rz_strbuf_appendf(buffer, notation.item, c.int(i8(value)) if notation.is_signed else c.int(value))
	}
	return len(data)
}

@(private = "file")
append_between :: proc "contextless" (
	buffer: ^String_Buffer,
	data: []u8,
	start: cstring,
	notation: Notation,
	end: cstring,
) -> int {
	rz_strbuf_append(buffer, start)
	count := append_items(buffer, data, notation)
	rz_strbuf_append(buffer, end)
	return count
}

@(private = "file")
append_bash :: proc "contextless" (buffer: ^String_Buffer, data: []u8) {
	redirection: cstring = ">"
	for rest := data; len(rest) > 0; {
		line := rest[:min(len(rest), BYTES_PER_LINE)]
		rest = rest[len(line):]
		rz_strbuf_append(buffer, "printf \"")
		append_items(buffer, line, {item = "\\%03o", separator = ""})
		is_last := len(rest) == 0 || bool(rz_print_is_interrupted())
		rz_strbuf_appendf(buffer, "\" %s data.bin%s", redirection, cstring("") if is_last else cstring("\n"))
		if is_last {
			break
		}
		redirection = ">>"
	}
}

// Bytes at the end which are not enough for a value are left out.
@(private = "file")
append_c_array :: proc "contextless" (buffer: ^String_Buffer, data: []u8, value_size: int, is_big_endian: bool) {
	count := len(data) / value_size
	if count == 0 {
		rz_strbuf_appendf(
			buffer,
			"// Warning: the number of available bytes is less than %zd",
			c.size_t(value_size),
		)
		return
	}
	item: cstring
	switch value_size {
	case 2:
		item = " 0x%04llx"
	case 4:
		item = " 0x%08llxu"
	case 8:
		item = " 0x%016llxull"
	case:
		item = " 0x%02llx"
	}
	rz_strbuf_appendf(
		buffer,
		"#define ARRAY_SIZE %zd\nconst uint%zd_t array[ARRAY_SIZE] = {\n ",
		c.size_t(count),
		c.size_t(value_size * 8),
	)
	for i in 0 ..< count {
		if i > 0 {
			if rz_print_is_interrupted() {
				break
			}
			rz_strbuf_append(buffer, "," if i % (BYTES_PER_LINE / value_size) != 0 else ",\n ")
		}
		bytes := data[i * value_size:][:value_size]
		value: u64
		for j in 0 ..< value_size {
			value = value << 8 | u64(bytes[j if is_big_endian else value_size - 1 - j])
		}
		rz_strbuf_appendf(buffer, item, c.ulonglong(value))
	}
	rz_strbuf_append(buffer, "\n};")
}

@(private = "file")
append_nodejs :: proc "contextless" (buffer: ^String_Buffer, data: []u8) {
	encoded := rz_base64_encode_dyn(raw_data(data), c.size_t(len(data)))
	if encoded == nil {
		return
	}
	defer free(encoded)
	rz_strbuf_append(buffer, "var byteArray = new Buffer('")
	rz_strbuf_append(buffer, cstring(encoded))
	rz_strbuf_append(buffer, "', 'base64');")
}

@(private = "file")
json_array :: proc "contextless" (data: []u8) -> [^]u8 {
	json := pj_new()
	if json == nil {
		return nil
	}
	pj_a(json)
	for value, i in data {
		if i > 0 && rz_print_is_interrupted() {
			break
		}
		pj_i(json, c.int(value))
	}
	pj_end(json)
	return pj_drain(json)
}

// Returns a new string with source code which defines an array of the size bytes
// at data, in the language selected by type. The caller releases it with free().
// It is empty if size is 0. Returns nil if type is invalid.
//
// The array ends early if rz_print_is_interrupted(), and is closed then. A size which is
// written in front of the elements is still that of all bytes.
@(export)
rz_lang_byte_array :: proc "c" (data: [^]u8, size: c.size_t, type: Byte_Array_Type) -> [^]u8 {
	if !precondition(data != nil) {
		return nil
	}
	buffer: String_Buffer
	if size == 0 {
		rz_log(#procedure, #file, #line, .Error, nil, "Length must be greater than 0\n")
		return rz_strbuf_drain_nofree(&buffer)
	}

	bytes := data[:size]
	switch type {
	case .Rizin:
		count := append_between(&buffer, bytes, "wx ", {item = "%02x", separator = "", line_break = " ; sd +16\nwx "}, "")
		if count > BYTES_PER_LINE {
			rz_strbuf_appendf(&buffer, " ; sd -%zd", c.size_t(count))
		}
	case .Asm:
		notation := Notation {
			item       = "0x%02x",
			separator  = ", ",
			line_break = "\n.byte ",
		}
		count := append_between(&buffer, bytes, "byte_array:\n.byte ", notation, "")
		rz_strbuf_appendf(&buffer, "\n.equ byte_array_len, %zd", c.size_t(count))
	case .Bash:
		append_bash(&buffer, bytes)
	case .C_Bytes:
		append_c_array(&buffer, bytes, 1, false)
	case .C_Halfwords_BE:
		append_c_array(&buffer, bytes, 2, true)
	case .C_Halfwords_LE:
		append_c_array(&buffer, bytes, 2, false)
	case .C_Words_BE:
		append_c_array(&buffer, bytes, 4, true)
	case .C_Words_LE:
		append_c_array(&buffer, bytes, 4, false)
	case .C_Doublewords_BE:
		append_c_array(&buffer, bytes, 8, true)
	case .C_Doublewords_LE:
		append_c_array(&buffer, bytes, 8, false)
	case .Golang:
		append_between(&buffer, bytes, "byteArray := []byte{\n ", HEX_LIST, ",\n}")
	case .Java:
		append_between(&buffer, bytes, "byte[] byteArray = new byte[] {\n ", SIGNED_LIST, ",\n};")
	case .Json:
		return json_array(bytes)
	case .Kotlin:
		append_between(&buffer, bytes, "val byteArray = byteArrayOf(\n ", SIGNED_LIST, ",\n);")
	case .Nodejs:
		append_nodejs(&buffer, bytes)
	case .Objective_C:
		append_between(&buffer, bytes, "NSData *byteArray = [[NSData alloc] initWithBytes:{\n ", HEX_LIST, "\n}];")
	case .Python:
		notation := Notation {
			item       = "\\x%02x",
			separator  = "",
			line_break = "'\nbyteArray += b'",
		}
		append_between(&buffer, bytes, "byteArray = b'", notation, "'")
	case .Rust:
		rz_strbuf_appendf(&buffer, "let _: [u8; %zd] = [\n ", size)
		append_between(&buffer, bytes, "", HEX_LIST, "\n];")
	case .Swift:
		append_between(&buffer, bytes, "let byteArray : [UInt8] = [\n ", HEX_LIST, "\n];")
	case .Yara:
		append_between(&buffer, bytes, "$byteArray = {\n ", {item = " %02x", separator = "", line_break = "\n "}, "\n};")
	case:
		location := #location()
		rz_assert_log(
			.Warn,
			"(%.*s:%d):%.*s: code should not be reached\n",
			c.int(len(location.file_path)),
			raw_data(location.file_path),
			c.int(location.line),
			c.int(len(location.procedure)),
			raw_data(location.procedure),
		)
		return nil
	}
	return rz_strbuf_drain_nofree(&buffer)
}

@(private = "file")
HEX_LIST :: Notation {
	item       = " 0x%02x",
	separator  = ",",
	line_break = ",\n ",
}

@(private = "file")
SIGNED_LIST :: Notation {
	item       = " %4d",
	separator  = ",",
	line_break = ",\n ",
	is_signed  = true,
}
