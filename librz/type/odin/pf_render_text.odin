// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The text mode, which prints one line per field with offset, name and value,
// and the quiet mode, which prints only the values.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_pf_timefmt_as_string :: proc(format: Pf_Time_Format) -> cstring ---
	rz_pf_timestamp_format_str :: proc(buffer: ^util.String_Buffer, format: Pf_Time_Format, raw: ^Pf_Scalar) ---
}

@(private = "file")
Text_Context :: struct {
	buffer:        ^util.String_Buffer,
	// All colors are nil if the output is not colored.
	colors:        Pf_Palette,
	typedb:        ^Type_DB,
	// Print offsets relative to base_offset.
	short_offsets: bool,
	base_offset:   u64,
}

// Names are aligned to the right in this many columns.
@(private = "file")
name_width_of :: proc "contextless" (values: []Pf_Value) -> int {
	width := 0
	for &value in values {
		if value.type != .Skip && value.type != .Align && value.name != nil {
			width = max(width, int(util.strlen(value.name)))
		}
	}
	return width
}

@(private = "file")
begin_color :: #force_inline proc "contextless" (ctx: ^Text_Context, color: cstring) {
	if color != nil {
		util.rz_strbuf_append(ctx.buffer, color)
	}
}

@(private = "file")
end_color :: #force_inline proc "contextless" (ctx: ^Text_Context, color: cstring) {
	if color != nil && ctx.colors.reset != nil {
		util.rz_strbuf_append(ctx.buffer, ctx.colors.reset)
	}
}

@(private = "file")
append_colored :: proc "contextless" (ctx: ^Text_Context, color, text: cstring) {
	begin_color(ctx, color)
	util.rz_strbuf_append(ctx.buffer, text)
	end_color(ctx, color)
}

@(private = "file")
append_address :: proc "contextless" (ctx: ^Text_Context, address: u64) {
	begin_color(ctx, ctx.colors.hex_literal)
	util.rz_strbuf_appendf(ctx.buffer, "0x%llx", address)
	end_color(ctx, ctx.colors.hex_literal)
}

@(private = "file")
append_spaces :: proc "contextless" (ctx: ^Text_Context, count: int) {
	if count > 0 {
		util.rz_strbuf_appendf(ctx.buffer, "%*s", c.int(count), cstring(""))
	}
}

@(private = "file")
append_offset :: proc "contextless" (ctx: ^Text_Context, offset: u64) {
	begin_color(ctx, ctx.colors.offset)
	switch {
	case !ctx.short_offsets:
		util.rz_strbuf_appendf(ctx.buffer, "0x%08llx", offset)
	case offset <= ctx.base_offset:
		util.rz_strbuf_append(ctx.buffer, "   0")
	case:
		delta := offset - ctx.base_offset
		append_spaces(ctx, 2 if delta < 10 else 1 if delta < 100 else 0)
		util.rz_strbuf_appendf(ctx.buffer, "+%llu", delta)
	}
	end_color(ctx, ctx.colors.offset)
}

@(private = "file")
endian_tag :: proc "contextless" (endian: Pf_Endian) -> cstring {
	#partial switch endian {
	case .Little:
		return " [LE]"
	case .Big:
		return " [BE]"
	}
	return ""
}

@(private = "file")
append_struct :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value, indent: int) {
	util.rz_strbuf_append(ctx.buffer, "struct<")
	append_colored(ctx, ctx.colors.label, value.type_name if value.type_name != nil else "anon")
	util.rz_strbuf_append(ctx.buffer, "> {\n")
	children := pf_children_of(value)
	name_width := name_width_of(children)
	for &child in children {
		append_value(ctx, &child, indent + 1, name_width)
	}
	append_spaces(ctx, 3 * indent)
	util.rz_strbuf_append(ctx.buffer, "}\n")
}

// Append the address, and the text, fields or number behind it if it was read.
@(private = "file")
append_pointer :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value, indent: int) {
	buffer := ctx.buffer
	util.rz_strbuf_append(buffer, " = (*")
	append_address(ctx, value.ptr_addr)
	util.rz_strbuf_append(buffer, ")")
	switch {
	case value.type == .Z_String && value.scalars != nil && value.scalars[0].v_str != nil:
		util.rz_strbuf_append(buffer, " \"")
		util.rz_strbuf_append(buffer, value.scalars[0].v_str)
		util.rz_strbuf_append(buffer, "\"")
	case value.type == .Struct && value.nchildren > 0:
		util.rz_strbuf_append(buffer, " ")
		append_struct(ctx, value, indent)
		return
	case len(pf_scalars_of(value)) > 0:
		util.rz_strbuf_append(buffer, " ")
		pf_append_scalar(buffer, value, 0, ctx.typedb)
	}
	util.rz_strbuf_append(buffer, "\n")
}

// The address is only shown if there is a text.
@(private = "file")
append_string_pointer :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value) {
	buffer := ctx.buffer
	text := value.scalars[0].v_str
	util.rz_strbuf_append(buffer, " = ")
	if !is_empty(text) {
		util.rz_strbuf_append(buffer, "(*")
		append_address(ctx, value.ptr_addr)
		util.rz_strbuf_append(buffer, ") ")
	}
	util.rz_strbuf_append(buffer, "\"")
	util.rz_strbuf_append(buffer, text_or_empty(text))
	util.rz_strbuf_append(buffer, "\"\n")
}

@(private = "file")
append_tlv :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value, indent: int) {
	buffer := ctx.buffer
	util.rz_strbuf_append(buffer, "tag=")
	append_address(ctx, value.tlv_tag)
	util.rz_strbuf_appendf(buffer, " len=%llu\n", value.tlv_length)
	if value.nchildren > 0 {
		for &child in pf_children_of(value) {
			append_value(ctx, &child, indent + 1, 0)
		}
	} else if bytes, ok := pf_raw_bytes_of(value); ok && len(bytes) > 0 {
		append_spaces(ctx, 2 * (indent + 1))
		pf_append_hex_bytes(buffer, bytes)
		util.rz_strbuf_append(buffer, "\n")
	}
}

@(private = "file")
append_bit_vector :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value) {
	util.rz_strbuf_append(ctx.buffer, "[ ")
	for scalar, i in pf_scalars_of(value) {
		if i != 0 && i % 8 == 0 {
			util.rz_strbuf_append(ctx.buffer, "| ")
		}
		util.rz_strbuf_appendf(ctx.buffer, "%d ", c.int(scalar.v_u8))
	}
	util.rz_strbuf_appendf(ctx.buffer, "] (%d-bit)\n", value.bit_width)
}

@(private = "file")
append_timestamps :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value) {
	buffer := ctx.buffer
	util.rz_strbuf_appendf(buffer, "[%s]", rz_pf_timefmt_as_string(value.timefmt))
	append_colored(ctx, ctx.colors.endian, endian_tag(value.endian))
	scalars := pf_scalars_of(value)
	if len(scalars) > 0 {
		util.rz_strbuf_append(buffer, " ")
	}
	if len(scalars) > 1 {
		util.rz_strbuf_append(buffer, "[ ")
	}
	for &scalar, i in scalars {
		if i != 0 {
			util.rz_strbuf_append(buffer, ", ")
		}
		rz_pf_timestamp_format_str(buffer, value.timefmt, &scalar)
	}
	if len(scalars) > 1 {
		util.rz_strbuf_append(buffer, " ]")
	}
	util.rz_strbuf_append(buffer, "\n")
}

@(private = "file")
append_scalars :: proc "contextless" (buffer: ^util.String_Buffer, value: ^Pf_Value, typedb: ^Type_DB) {
	count := len(pf_scalars_of(value))
	if count > 1 {
		util.rz_strbuf_append(buffer, "[ ")
	}
	for i in 0 ..< count {
		if i != 0 {
			util.rz_strbuf_append(buffer, ", ")
		}
		pf_append_scalar(buffer, value, i, typedb)
	}
	if count > 1 {
		util.rz_strbuf_append(buffer, " ]")
	}
}

@(private = "file")
is_hex_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		return true
	}
	return false
}

// Append text with every "0x..." colored, also inside of strings.
@(private = "file")
append_highlighted :: proc "contextless" (ctx: ^Text_Context, text: []u8) {
	// Start of the characters which are not appended yet.
	start := 0
	for i := 0; i + 2 < len(text); {
		if text[i] != '0' || text[i + 1] != 'x' || !is_hex_digit(text[i + 2]) {
			i += 1
			continue
		}
		end := i + 3
		for end < len(text) && is_hex_digit(text[end]) {
			end += 1
		}
		pf_append_bytes(ctx.buffer, text[start:i])
		begin_color(ctx, ctx.colors.hex_literal)
		pf_append_bytes(ctx.buffer, text[i:end])
		end_color(ctx, ctx.colors.hex_literal)
		start = end
		i = end
	}
	pf_append_bytes(ctx.buffer, text[start:])
}

// The value of all types without a form of their own, and the byte order if the
// field has one.
@(private = "file")
append_plain :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value) {
	buffer := ctx.buffer
	if ctx.colors.hex_literal == nil {
		append_scalars(buffer, value, ctx.typedb)
	} else {
		plain: util.String_Buffer
		// rz_strbuf_append() does not keep the address.
		pointer := (^util.String_Buffer)(rawptr(&plain))
		append_scalars(pointer, value, ctx.typedb)
		append_highlighted(ctx, util.rz_strbuf_get(pointer)[:plain.length])
		util.rz_strbuf_fini(pointer)
	}
	if value.endian == .Little || value.endian == .Big {
		append_colored(ctx, ctx.colors.endian, endian_tag(value.endian))
	}
	// A field without a value ends with the space of " = ".
	length := buffer.length
	if length > 0 && util.rz_strbuf_get(buffer)[length - 1] == ' ' {
		util.rz_strbuf_slice(buffer, 0, length - 1)
	}
	util.rz_strbuf_append(buffer, "\n")
}

@(private = "file")
append_value :: proc "contextless" (ctx: ^Text_Context, value: ^Pf_Value, indent, name_width: int) {
	if value.type == .Skip || value.type == .Align {
		return
	}
	buffer := ctx.buffer
	append_spaces(ctx, 3 * indent)
	append_offset(ctx, value.offset)
	if value.name != nil {
		util.rz_strbuf_append(buffer, " : ")
		append_spaces(ctx, name_width - int(util.strlen(value.name)))
		append_colored(ctx, ctx.colors.name, value.name)
	}
	if value.is_pointer {
		append_pointer(ctx, value, indent)
		return
	}
	if value.type == .Str_Ptr && value.scalars != nil {
		append_string_pointer(ctx, value)
		return
	}
	util.rz_strbuf_append(buffer, " = ")
	if value.type == .Struct && value.nchildren > 0 {
		append_struct(ctx, value, indent)
		return
	}
	if value.overflow && is_string_type(value.type) {
		util.rz_strbuf_append(buffer, "ovf ")
	}
	#partial switch value.type {
	case .Tlv:
		append_tlv(ctx, value, indent)
	case .Bitvec:
		append_bit_vector(ctx, value)
	case .Timestamp:
		append_timestamps(ctx, value)
	case .Guid, .Hexdump, .Uint128:
		bytes, ok := pf_raw_bytes_of(value)
		if !ok {
			append_plain(ctx, value)
			return
		}
		if value.type == .Guid {
			begin_color(ctx, ctx.colors.hex_literal)
			pf_append_guid(buffer, raw_data(bytes), value.guid_layout)
			end_color(ctx, ctx.colors.hex_literal)
		} else {
			pf_append_hex_bytes(buffer, bytes)
		}
		util.rz_strbuf_append(buffer, "\n")
	case:
		append_plain(ctx, value)
	}
}

pf_render_text :: proc "contextless" (values: []Pf_Value, options: Pf_Render_Options) -> cstring {
	ctx: Text_Context
	ctx.buffer = util.rz_strbuf_new("")
	ctx.typedb = options.typedb
	ctx.short_offsets = options.short_offsets
	ctx.base_offset = values[0].offset
	if options.palette != nil {
		ctx.colors = options.palette^
	}
	name_width := name_width_of(values)
	for &value in values {
		if pf_is_visible(&value, options.field_filter) {
			append_value(&ctx, &value, 0, name_width)
		}
	}
	return cstring(util.rz_strbuf_drain(ctx.buffer))
}

@(private = "file")
append_quiet_value :: proc "contextless" (
	buffer: ^util.String_Buffer,
	value: ^Pf_Value,
	typedb: ^Type_DB,
) {
	count := len(pf_scalars_of(value))
	#partial switch value.type {
	case .Timestamp:
		if count > 0 {
			rz_pf_timestamp_format_str(buffer, value.timefmt, &value.scalars[0])
		}
		return
	case .Tlv:
		util.rz_strbuf_appendf(buffer, "0x%llx:%llu", value.tlv_tag, value.tlv_length)
		return
	case .Guid:
		if bytes, ok := pf_raw_bytes_of(value); ok {
			pf_append_guid(buffer, raw_data(bytes), value.guid_layout)
			return
		}
	case .Hexdump, .Uint128:
		if bytes, ok := pf_raw_bytes_of(value); ok {
			pf_append_hex_bytes(buffer, bytes)
			return
		}
	}
	for i in 0 ..< count {
		if i != 0 {
			util.rz_strbuf_append(buffer, " ")
		}
		pf_append_scalar(buffer, value, i, typedb)
	}
}

pf_render_quiet :: proc "contextless" (values: []Pf_Value, options: Pf_Render_Options) -> cstring {
	buffer := util.rz_strbuf_new("")
	for &value in values {
		if pf_is_visible(&value, options.field_filter) {
			append_quiet_value(buffer, &value, options.typedb)
			util.rz_strbuf_append(buffer, "\n")
		}
	}
	return cstring(util.rz_strbuf_drain(buffer))
}
