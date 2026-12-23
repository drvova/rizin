// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 Skia <skia@libskia.so>
// SPDX-License-Identifier: LGPL-3.0-only

// Conversion of a `pf` format to a C declaration, so that the format can become a
// type of the database.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_pf_field_ctype :: proc(type: Pf_Field_Type) -> cstring ---
	rz_pf_format_errors_to_string :: proc(format: ^Pf_Format) -> cstring ---
	rz_pf_format_free :: proc(format: ^Pf_Format) ---
	rz_pf_parse :: proc(text: cstring) -> ^Pf_Format ---
}

// Returns the smallest unsigned type which has enough bits. Without one, it is
// the largest type.
@(private = "file")
unsigned_type :: proc "contextless" (bits: i64) -> cstring {
	switch {
	case bits <= 8:
		return "uint8_t"
	case bits <= 16:
		return "uint16_t"
	case bits <= 32:
		return "uint32_t"
	}
	return "uint64_t"
}

// Returns the type of the raw value of a timestamp.
@(private = "file")
timestamp_type :: proc "contextless" (format: Pf_Time_Format) -> cstring {
	#partial switch format {
	case .Unix32, .Dos, .Hfs:
		return "uint32_t"
	case .Oletime, .Cocoa:
		return "double"
	}
	return "uint64_t"
}

// Appends a member with the type, which is an array if count > 1. The tag is
// "struct " or "enum " for a reference to such a type.
@(private = "file")
append_member :: proc "contextless" (
	declaration: ^util.String_Buffer,
	type, name: cstring,
	count: c.int,
	tag: cstring = "",
) {
	if count > 1 {
		util.rz_strbuf_appendf(declaration, "\t%s%s %s[%d];\n", tag, type, name, count)
	} else {
		util.rz_strbuf_appendf(declaration, "\t%s%s %s;\n", tag, type, name)
	}
}

@(private = "file")
append_field :: proc "contextless" (declaration: ^util.String_Buffer, field: ^Pf_Field, index: c.int) {
	automatic_name: [32]u8 = ---
	name := field.name
	if is_empty(name) {
		util.snprintf(raw_data(&automatic_name), size_of(automatic_name), "field_%d", index)
		name = cstring(raw_data(&automatic_name))
	}
	count := field.array_count
	#partial switch field.type {
	case .Align, .Tlv:
		// No storage, and no static size.
	case .Bits:
		width := max(field.bit_width, 1)
		util.rz_strbuf_appendf(declaration, "\t%s %s : %d;\n", unsigned_type(i64(width)), name, width)
	case .Skip, .Hexdump:
		append_member(declaration, "uint8_t", name, count)
	case .Guid, .Uint128:
		append_member(declaration, "uint8_t", name, 16)
	case .Bitvec:
		append_member(declaration, "uint8_t", name, (field.bit_width + 7) / 8 if field.bit_width > 0 else 1)
	case .Z_String:
		// Without a fixed size, the closest type is a pointer.
		if field.str_fixed_len > 0 {
			util.rz_strbuf_appendf(declaration, "\tchar %s[%d];\n", name, field.str_fixed_len)
		} else {
			util.rz_strbuf_appendf(declaration, "\tchar *%s;\n", name)
		}
	case .Str_Ptr:
		util.rz_strbuf_appendf(declaration, "\tchar *%s;\n", name)
	case .Pointer:
		if count > 1 {
			util.rz_strbuf_appendf(declaration, "\tvoid *%s[%d];\n", name, count)
		} else {
			util.rz_strbuf_appendf(declaration, "\tvoid *%s;\n", name)
		}
	case .Struct:
		if is_empty(field.type_name) {
			append_member(declaration, "uint8_t", name, count)
		} else {
			append_member(declaration, field.type_name, name, count, "struct ")
		}
	case .Enum:
		if is_empty(field.type_name) {
			bytes := field.bit_width if field.bit_width > 0 else 4
			append_member(declaration, unsigned_type(i64(bytes) * 8), name, count)
		} else {
			append_member(declaration, field.type_name, name, count, "enum ")
		}
	case .Bitfield:
		bytes := field.bitfield_size if field.bitfield_size > 0 else 4
		append_member(declaration, unsigned_type(i64(bytes) * 8), name, count)
	case .Timestamp:
		append_member(declaration, timestamp_type(field.timefmt), name, count)
	case .Char:
		append_member(declaration, "char", name, count)
	case .Uleb128:
		// The type of the largest value.
		append_member(declaration, "uint64_t", name, count)
	case .Sleb128:
		append_member(declaration, "int64_t", name, count)
	case .Float16:
		// C has no such type.
		append_member(declaration, "uint16_t", name, count)
	case:
		append_member(declaration, rz_pf_field_ctype(field.type), name, count)
	}
}

// Returns a declaration of a struct, or of a union if the format is one, which
// can be parsed by rz_type_parse_string_stateless(). Specifiers without an exact
// counterpart in C become a similar type. Returns nil on failure and sets error,
// which can be nil, to a message which the caller has to free.
@(export)
rz_type_format_to_c_declaration :: proc "c" (name, text: cstring, error: ^cstring) -> cstring {
	if !util.precondition(name != nil && text != nil) {
		return nil
	}
	if is_empty(name) || is_empty(text) {
		if error != nil {
			error^ = util.rz_str_dup("empty type name or format string")
		}
		return nil
	}
	format := rz_pf_parse(text)
	defer rz_pf_format_free(format)
	if format == nil || format.nfields <= 0 {
		if error != nil {
			message := rz_pf_format_errors_to_string(format) if format != nil else nil
			error^ = message if message != nil else util.rz_str_dup("pf format defined no fields")
		}
		return nil
	}
	declaration: util.String_Buffer = ---
	util.rz_strbuf_init(&declaration)
	util.rz_strbuf_appendf(&declaration, "%s %s {\n", cstring("union" if format.is_union else "struct"), name)
	for &field, i in format.fields[:format.nfields] {
		append_field(&declaration, &field, c.int(i))
	}
	util.rz_strbuf_append(&declaration, "};")
	return cstring(util.rz_strbuf_drain_nofree(&declaration))
}
