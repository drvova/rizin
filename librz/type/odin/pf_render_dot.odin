// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The DOT mode: a graph with a single record node, which has a column for the
// offset, type, name and value of the top-level fields.
package rz_type

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_pf_timestamp_format_str :: proc(buffer: ^util.String_Buffer, format: Pf_Time_Format, raw: ^Pf_Scalar) ---
}

@(rodata, private = "file")
type_glyphs: [Pf_Field_Type]u8 = {
	.Hex8      = 'x',
	.Hex16     = 'w',
	.Hex32     = 'x',
	.Hex64     = 'q',
	.Dec_S8    = 'i',
	.Dec_S16   = 'i',
	.Dec_S32   = 'i',
	.Dec_S64   = 'i',
	.Dec_U8    = 'd',
	.Dec_U16   = 'd',
	.Dec_U32   = 'd',
	.Dec_U64   = 'd',
	.Oct8      = 'o',
	.Oct16     = 'o',
	.Oct32     = 'o',
	.Oct64     = 'o',
	.Bin8      = 'b',
	.Bin16     = 'b',
	.Bin32     = 'b',
	.Bin64     = 'b',
	.Float16   = 'f',
	.Float32   = 'f',
	.Float64   = 'F',
	.Char      = 'c',
	.Uint128   = 'Q',
	.Timestamp = 't',
	.Z_String  = 'z',
	.Str_Ptr   = 's',
	.Pointer   = 'p',
	.Hexdump   = 'r',
	.Uleb128   = 'U',
	.Sleb128   = 'L',
	.Enum      = 'E',
	.Bitfield  = 'B',
	.Struct    = '?',
	.Skip      = '.',
	.Align     = '@',
	.Bits      = ':',
	.Bitvec    = 'v',
	.Guid      = 'G',
	.Tlv       = 'V',
}

// Append text of a record label. Nothing is appended if it is nil.
@(private = "file")
append_escaped :: proc "contextless" (buffer: ^util.String_Buffer, text: cstring) {
	if text == nil {
		return
	}
	bytes := ([^]u8)(text)[:util.strlen(text)]
	// Start of the characters which are not appended yet.
	start := 0
	for byte, i in bytes {
		switch byte {
		case '"', '\\', '|', '{', '}', '<', '>':
			pf_append_bytes(buffer, bytes[start:i])
			pf_append_byte(buffer, '\\')
			start = i
		}
	}
	pf_append_bytes(buffer, bytes[start:])
}

@(private = "file")
append_flag_names :: proc "contextless" (buffer: ^util.String_Buffer, value: ^Pf_Value) {
	bits := value.scalars[0].v_u32
	is_first := true
	for flag in value.bitflags[:value.bitflag_count] {
		if !pf_has_flag(bits, u32(flag.value)) {
			continue
		}
		if !is_first {
			util.rz_strbuf_append(buffer, ", ")
		}
		is_first = false
		if !is_empty(value.type_name) {
			append_escaped(buffer, value.type_name)
			util.rz_strbuf_append(buffer, ".")
		}
		append_escaped(buffer, flag.name)
	}
	if is_first {
		util.rz_strbuf_appendf(buffer, "0x%x", bits)
	}
}

@(private = "file")
append_value_cell :: proc "contextless" (
	buffer: ^util.String_Buffer,
	value: ^Pf_Value,
	typedb: ^Type_DB,
) {
	scalars := pf_scalars_of(value)
	bytes, has_bytes := pf_raw_bytes_of(value)
	switch {
	case bool(value.is_pointer):
		util.rz_strbuf_appendf(buffer, "*0x%llx", value.ptr_addr)
	case value.type == .Struct && value.nchildren > 0:
		append_escaped(buffer, value.type_name if value.type_name != nil else "struct")
	case pf_has_inline_bitflags(value):
		append_flag_names(buffer, value)
	case value.type == .Z_String && value.scalars != nil && value.scalars[0].v_str != nil:
		util.rz_strbuf_append(buffer, `\"`)
		append_escaped(buffer, value.scalars[0].v_str)
		util.rz_strbuf_append(buffer, `\"`)
	case value.type == .Guid && has_bytes:
		pf_append_guid(buffer, raw_data(bytes), value.guid_layout)
	case value.type == .Tlv:
		util.rz_strbuf_appendf(buffer, "tag=0x%llx len=%llu", value.tlv_tag, value.tlv_length)
	case len(scalars) > 0:
		plain: util.String_Buffer
		// The callees do not keep the address.
		pointer := (^util.String_Buffer)(rawptr(&plain))
		if value.type == .Timestamp {
			rz_pf_timestamp_format_str(pointer, value.timefmt, &scalars[0])
		} else {
			pf_append_scalar(pointer, value, 0, typedb)
		}
		append_escaped(buffer, cstring(util.rz_strbuf_get(pointer)))
		util.rz_strbuf_fini(pointer)
	}
}

@(private = "file")
Column :: enum {
	Offset,
	Type,
	Name,
	Value,
}

@(rodata, private = "file")
column_headers: [Column]cstring = {
	.Offset = "|{offset",
	.Type   = "|{type",
	.Name   = "|{name",
	.Value  = "|{value",
}

@(private = "file")
append_cell :: proc "contextless" (
	buffer: ^util.String_Buffer,
	value: ^Pf_Value,
	column: Column,
	typedb: ^Type_DB,
) {
	pf_append_byte(buffer, '|')
	switch column {
	case .Offset:
		util.rz_strbuf_appendf(buffer, "0x%llx", value.offset)
	case .Type:
		is_known := uint(value.type) < len(type_glyphs)
		pf_append_byte(buffer, type_glyphs[value.type] if is_known else '?')
	case .Name:
		// The name is also the port of the cell.
		if value.name != nil {
			pf_append_byte(buffer, '<')
			append_escaped(buffer, value.name)
			pf_append_byte(buffer, '>')
			append_escaped(buffer, value.name)
		}
	case .Value:
		append_value_cell(buffer, value, typedb)
	}
}

pf_render_dot :: proc "contextless" (values: []Pf_Value, options: Pf_Render_Options) -> cstring {
	buffer := util.rz_strbuf_new(
		"digraph g { graph [ rank=same; rankdir=LR; ];\nroot [ rank=1; shape=record\nlabel=\"",
	)
	append_escaped(buffer, options.graph_label if !is_empty(options.graph_label) else "root")
	has_visible := false
	for &value in values {
		if pf_is_visible(&value, options.field_filter) {
			has_visible = true
			break
		}
	}
	if has_visible {
		for column in Column {
			util.rz_strbuf_append(buffer, column_headers[column])
			for &value in values {
				if pf_is_visible(&value, options.field_filter) {
					append_cell(buffer, &value, column, options.typedb)
				}
			}
			pf_append_byte(buffer, '}')
		}
	}
	util.rz_strbuf_append(buffer, "\"];\n}\n")
	return cstring(util.rz_strbuf_drain(buffer))
}
