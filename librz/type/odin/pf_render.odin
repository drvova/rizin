// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Rendering of the values which the pf engine read, and the parts that several
// output modes share.
package rz_type

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_type_db_get_base_type :: proc(typedb: ^Type_DB, name: cstring) -> ^Base_Type ---
	rz_type_db_enum_member_by_val :: proc(typedb: ^Type_DB, name: cstring, value: u64) -> cstring ---
}

// Representation of the integer types with a fixed size.
Pf_Representation :: enum {
	Hex,
	Signed,
	Unsigned,
	Octal,
	Binary,
}

// pf_integer_format() relies on groups of 4 types with 1, 2, 4 and 8 bytes.
#assert(uint(Pf_Field_Type.Hex8) == 4 * uint(Pf_Representation.Hex))
#assert(uint(Pf_Field_Type.Dec_S8) == 4 * uint(Pf_Representation.Signed))
#assert(uint(Pf_Field_Type.Dec_U8) == 4 * uint(Pf_Representation.Unsigned))
#assert(uint(Pf_Field_Type.Oct8) == 4 * uint(Pf_Representation.Octal))
#assert(uint(Pf_Field_Type.Bin8) == 4 * uint(Pf_Representation.Binary))
#assert(uint(Pf_Field_Type.Bin64) == 19)

// The size is in bytes. ok is false for types which are not a plain integer.
pf_integer_format :: #force_inline proc "contextless" (
	type: Pf_Field_Type,
) -> (
	representation: Pf_Representation,
	size: int,
	ok: bool,
) {
	if type > .Bin64 {
		return {}, 0, false
	}
	return Pf_Representation(uint(type) / 4), 1 << (uint(type) % 4), true
}

pf_unsigned_scalar :: #force_inline proc "contextless" (scalar: Pf_Scalar, size: int) -> u64 {
	switch size {
	case 1:
		return u64(scalar.v_u8)
	case 2:
		return u64(scalar.v_u16)
	case 4:
		return u64(scalar.v_u32)
	}
	return scalar.v_u64
}

pf_signed_scalar :: #force_inline proc "contextless" (scalar: Pf_Scalar, size: int) -> i64 {
	switch size {
	case 1:
		return i64(scalar.v_s8)
	case 2:
		return i64(scalar.v_s16)
	case 4:
		return i64(scalar.v_s32)
	}
	return scalar.v_s64
}

// The character of a Char field, a dot if it is not printable.
pf_printable :: #force_inline proc "contextless" (character: u8) -> u8 {
	return character if character >= 0x20 && character < 0x7f else '.'
}

// Empty if the value has no scalars.
pf_scalars_of :: #force_inline proc "contextless" (value: ^Pf_Value) -> []Pf_Scalar {
	return value.scalars[:max(value.count, 0)] if value.scalars != nil else nil
}

pf_children_of :: #force_inline proc "contextless" (value: ^Pf_Value) -> []Pf_Value {
	return value.children[:max(value.nchildren, 0)]
}

// The payload of a raw type. ok is false for other types or if it was not read.
pf_raw_bytes_of :: #force_inline proc "contextless" (value: ^Pf_Value) -> (bytes: []u8, ok: bool) {
	if !is_raw_type(value.type) || value.scalars == nil || value.scalars[0].v_raw == nil {
		return nil, false
	}
	return value.scalars[0].v_raw[:max(value.raw_len, 0)], true
}

// Whether the value is a single bitfield with an inline list of flags.
pf_has_inline_bitflags :: proc "contextless" (value: ^Pf_Value) -> bool {
	return(
		value.type == .Bitfield &&
		value.bitflags != nil &&
		value.bitflag_count > 0 &&
		value.count == 1 &&
		value.scalars != nil \
	)
}

pf_has_flag :: #force_inline proc "contextless" (value, flag: u32) -> bool {
	return flag != 0 && value & flag == flag
}

// Whether the value has something to print and matches the filter, which is a
// name. A nil or empty filter matches all values.
pf_is_visible :: proc "contextless" (value: ^Pf_Value, filter: cstring) -> bool {
	if value.type == .Skip || value.type == .Align {
		return false
	}
	return is_empty(filter) || value.name != nil && util.strcmp(value.name, filter) == 0
}

pf_append_byte :: #force_inline proc "contextless" (buffer: ^util.String_Buffer, byte: u8) {
	byte := byte
	util.rz_strbuf_append_n(buffer, &byte, 1)
}

pf_append_bytes :: proc "contextless" (buffer: ^util.String_Buffer, bytes: []u8) {
	if len(bytes) > 0 {
		util.rz_strbuf_append_n(buffer, raw_data(bytes), c.size_t(len(bytes)))
	}
}

// Append two digits for each byte, separated by spaces.
pf_append_hex_bytes :: proc "contextless" (buffer: ^util.String_Buffer, bytes: []u8) {
	DIGITS := "0123456789abcdef"
	chunk: [3 * 64]u8 = ---
	length := 0
	for byte, i in bytes {
		if length + 3 > len(chunk) {
			util.rz_strbuf_append_n(buffer, &chunk[0], c.size_t(length))
			length = 0
		}
		if i != 0 {
			chunk[length] = ' '
			length += 1
		}
		chunk[length] = DIGITS[byte >> 4]
		chunk[length + 1] = DIGITS[byte & 0xf]
		length += 2
	}
	util.rz_strbuf_append_n(buffer, &chunk[0], c.size_t(length))
}

// At least 8 digits in groups of 4.
@(private = "file")
append_binary :: proc "contextless" (buffer: ^util.String_Buffer, value: u64, bits: int) {
	text: [2 + 64 + 15]u8 = ---
	text[0], text[1] = '0', 'b'
	length := 2
	is_started := false
	for i := bits - 1; i >= 0; i -= 1 {
		bit := u8(value >> uint(i)) & 1
		is_started |= bit != 0
		if !is_started && i >= 8 {
			continue
		}
		text[length] = '0' + bit
		length += 1
		if i > 0 && i % 4 == 0 {
			text[length] = '_'
			length += 1
		}
	}
	util.rz_strbuf_append_n(buffer, &text[0], c.size_t(length))
}

@(private = "file")
append_integer :: proc "contextless" (
	buffer: ^util.String_Buffer,
	scalar: Pf_Scalar,
	representation: Pf_Representation,
	size: int,
) {
	value := pf_unsigned_scalar(scalar, size)
	switch representation {
	case .Hex:
		util.rz_strbuf_appendf(buffer, "0x%0*llx", c.int(2 * size), value)
	case .Signed:
		util.rz_strbuf_appendf(buffer, "%lld", pf_signed_scalar(scalar, size))
	case .Unsigned:
		util.rz_strbuf_appendf(buffer, "%llu", value)
	case .Octal:
		util.rz_strbuf_appendf(buffer, "0o%0*llo", c.int((8 * size + 2) / 3), value)
	case .Binary:
		append_binary(buffer, value, 8 * size)
	}
}

// Append the text in quotes. Everything but printable ASCII is escaped.
@(private = "file")
append_quoted :: proc "contextless" (buffer: ^util.String_Buffer, text: cstring) {
	pf_append_byte(buffer, '"')
	if text != nil {
		bytes := ([^]u8)(text)[:util.strlen(text)]
		// Start of the characters which are not appended yet.
		start := 0
		for byte, i in bytes {
			if byte >= 0x20 && byte < 0x7f && byte != '"' && byte != '\\' {
				continue
			}
			pf_append_bytes(buffer, bytes[start:i])
			start = i + 1
			switch byte {
			case '"':
				util.rz_strbuf_append(buffer, `\"`)
			case '\\':
				util.rz_strbuf_append(buffer, `\\`)
			case '\n':
				util.rz_strbuf_append(buffer, `\n`)
			case '\r':
				util.rz_strbuf_append(buffer, `\r`)
			case '\t':
				util.rz_strbuf_append(buffer, `\t`)
			case:
				util.rz_strbuf_appendf(buffer, `\x%02x`, c.uint(byte))
			}
		}
		pf_append_bytes(buffer, bytes[start:])
	}
	pf_append_byte(buffer, '"')
}

// The names of the flags in value, separated by " | ".
@(private = "file")
Flag_List :: struct {
	buffer:   ^util.String_Buffer,
	value:    u32,
	// The bits which no flag had so far.
	residual: u32,
	is_first: bool,
}

@(private = "file")
begin_flags :: proc "contextless" (buffer: ^util.String_Buffer, value: u32) -> Flag_List {
	util.rz_strbuf_append(buffer, " : ")
	return {buffer = buffer, value = value, residual = value, is_first = true}
}

@(private = "file")
separate_flags :: proc "contextless" (list: ^Flag_List) {
	if !list.is_first {
		util.rz_strbuf_append(list.buffer, " | ")
	}
	list.is_first = false
}

@(private = "file")
append_flag :: proc "contextless" (list: ^Flag_List, flag: u32, name: cstring) {
	if pf_has_flag(list.value, flag) {
		separate_flags(list)
		util.rz_strbuf_append(list.buffer, name)
		list.residual &~= flag
	}
}

@(private = "file")
end_flags :: proc "contextless" (list: ^Flag_List) {
	if list.residual != 0 {
		separate_flags(list)
		util.rz_strbuf_appendf(list.buffer, "0x%x", list.residual)
	} else if list.is_first {
		util.rz_strbuf_append(list.buffer, "0")
	}
}

// The flags come from the inline list of the field, or from the enum with the
// name of its type.
@(private = "file")
append_bitfield :: proc "contextless" (
	buffer: ^util.String_Buffer,
	value: ^Pf_Value,
	bits: u32,
	typedb: ^Type_DB,
) {
	util.rz_strbuf_appendf(buffer, "0x%08x", bits)
	if value.bitflags != nil && value.bitflag_count > 0 {
		list := begin_flags(buffer, bits)
		for flag in value.bitflags[:value.bitflag_count] {
			append_flag(&list, u32(flag.value), flag.name)
		}
		end_flags(&list)
	} else if typedb != nil && value.type_name != nil {
		type := rz_type_db_get_base_type(typedb, value.type_name)
		if type == nil || type.kind != .Enum {
			return
		}
		list := begin_flags(buffer, bits)
		for entry in cases_of(type) {
			append_flag(&list, u32(entry.val), entry.name)
		}
		end_flags(&list)
	}
}

// Append the scalar at index as text. The names of enum members and flags are
// looked up in typedb, which may be nil.
pf_append_scalar :: proc "contextless" (
	buffer: ^util.String_Buffer,
	value: ^Pf_Value,
	index: int,
	typedb: ^Type_DB,
) {
	scalar := value.scalars[index]
	if representation, size, ok := pf_integer_format(value.type); ok {
		append_integer(buffer, scalar, representation, size)
		return
	}
	#partial switch value.type {
	case .Float16:
		util.rz_strbuf_appendf(buffer, "%.4g", f64(scalar.v_f32))
	case .Float32:
		util.rz_strbuf_appendf(buffer, "%.9g", f64(scalar.v_f32))
	case .Float64:
		util.rz_strbuf_appendf(buffer, "%.17g", scalar.v_f64)
	case .Char:
		text := [3]u8{'\'', pf_printable(scalar.v_u8), '\''}
		util.rz_strbuf_append_n(buffer, &text[0], len(text))
	case .Z_String, .Str_Ptr:
		append_quoted(buffer, scalar.v_str)
	case .Pointer:
		util.rz_strbuf_appendf(buffer, "0x%llx", scalar.v_u64)
	case .Uleb128:
		util.rz_strbuf_appendf(buffer, "%llu", scalar.v_u64)
	case .Sleb128:
		util.rz_strbuf_appendf(buffer, "%lld", scalar.v_s64)
	case .Enum:
		util.rz_strbuf_appendf(buffer, "0x%08x", scalar.v_u32)
		if typedb != nil && value.type_name != nil {
			name := rz_type_db_enum_member_by_val(typedb, value.type_name, u64(scalar.v_u32))
			if !is_empty(name) {
				util.rz_strbuf_append(buffer, " ; ")
				util.rz_strbuf_append(buffer, name)
			}
		}
	case .Bitfield:
		append_bitfield(buffer, value, scalar.v_u32, typedb)
	case .Bits:
		util.rz_strbuf_appendf(buffer, "%llu (%d-bit)", scalar.v_u64, value.bit_width)
	case .Bitvec:
		pf_append_byte(buffer, '0' + scalar.v_u8 & 1)
	case:
		pf_append_byte(buffer, '?')
	}
}

// Append the 16 bytes of a GUID in the canonical form.
pf_append_guid :: proc "contextless" (
	buffer: ^util.String_Buffer,
	bytes: [^]u8,
	layout: Pf_Guid_Layout,
) {
	first := u32(intrinsics.unaligned_load((^u32le)(bytes)))
	second := u16(intrinsics.unaligned_load((^u16le)(bytes[4:])))
	third := u16(intrinsics.unaligned_load((^u16le)(bytes[6:])))
	if layout == .Big {
		first = intrinsics.byte_swap(first)
		second = intrinsics.byte_swap(second)
		third = intrinsics.byte_swap(third)
	}
	util.rz_strbuf_appendf(
		buffer,
		"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		first,
		c.uint(second),
		c.uint(third),
		c.uint(bytes[8]),
		c.uint(bytes[9]),
		c.uint(bytes[10]),
		c.uint(bytes[11]),
		c.uint(bytes[12]),
		c.uint(bytes[13]),
		c.uint(bytes[14]),
		c.uint(bytes[15]),
	)
}

// Render the values of rz_pf_read(). The caller frees the text. Text is also
// used for unknown modes. The result is nil if the values are nested deeper than
// a JSON document can be.
@(export)
rz_pf_render :: proc "c" (
	values: [^]Pf_Value,
	count: c.int,
	mode: Pf_Mode,
	options: ^Pf_Render_Options,
) -> cstring {
	if !util.precondition(values != nil && count > 0) {
		return nil
	}
	settings := options^ if options != nil else Pf_Render_Options{}
	list := values[:count]
	#partial switch mode {
	case .Json:
		return cstring(util.pj_drain(rz_pf_render_json(values, count, options)))
	case .C_Struct:
		return pf_render_c_struct(list, settings)
	case .Quiet:
		return pf_render_quiet(list, settings)
	case .Dot:
		return pf_render_dot(list, settings)
	}
	return pf_render_text(list, settings)
}
