// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The C mode: a declaration of a struct with the values in comments.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_pf_field_ctype :: proc(type: Pf_Field_Type) -> cstring ---
	rz_pf_timefmt_ctype :: proc(format: Pf_Time_Format) -> cstring ---
	rz_pf_timestamp_format_str :: proc(buffer: ^util.String_Buffer, format: Pf_Time_Format, raw: ^Pf_Scalar) ---
}

// The rest of an array is not printed.
@(private = "file")
MAX_ELEMENTS :: 6

@(private = "file")
append_c_indent :: proc "contextless" (buffer: ^util.String_Buffer, indent: int) {
	util.rz_strbuf_appendf(buffer, "%*s", c.int(4 * indent), cstring(""))
}

@(private = "file")
append_member :: proc "contextless" (
	buffer: ^util.String_Buffer,
	value: ^Pf_Value,
	indent: int,
	typedb: ^Type_DB,
) {
	if value.type == .Skip || value.type == .Align {
		return
	}
	append_c_indent(buffer, indent)
	name := value.name if value.name != nil else "field"
	if value.type == .Struct && value.nchildren > 0 {
		util.rz_strbuf_appendf(buffer, "struct %s {\n", text_or_empty(value.type_name))
		for &child in pf_children_of(value) {
			append_member(buffer, &child, indent + 1, typedb)
		}
		append_c_indent(buffer, indent)
		util.rz_strbuf_appendf(buffer, "} %s;\n", name)
		return
	}
	type := rz_pf_timefmt_ctype(value.timefmt) if value.type == .Timestamp else rz_pf_field_ctype(value.type)
	if value.count > 1 {
		util.rz_strbuf_appendf(buffer, "%s %s[%d];", type, name, value.count)
	} else {
		util.rz_strbuf_appendf(buffer, "%s %s;", type, name)
	}
	util.rz_strbuf_append(buffer, " /* ")
	if value.endian == .Little || value.endian == .Big {
		util.rz_strbuf_appendf(buffer, "%s, ", endian_name(value.endian))
	}
	count := len(pf_scalars_of(value))
	switch {
	case bool(value.is_pointer):
		util.rz_strbuf_appendf(buffer, "*0x%llx", value.ptr_addr)
	case value.type == .Timestamp && count > 0:
		rz_pf_timestamp_format_str(buffer, value.timefmt, &value.scalars[0])
	case !is_raw_type(value.type):
		for i in 0 ..< min(count, MAX_ELEMENTS) {
			if i != 0 {
				util.rz_strbuf_append(buffer, ", ")
			}
			pf_append_scalar(buffer, value, i, typedb)
		}
		if count > MAX_ELEMENTS {
			util.rz_strbuf_append(buffer, ", ...")
		}
	}
	util.rz_strbuf_append(buffer, " */\n")
}

pf_render_c_struct :: proc "contextless" (values: []Pf_Value, options: Pf_Render_Options) -> cstring {
	buffer := util.rz_strbuf_new("")
	if is_empty(options.graph_label) {
		util.rz_strbuf_append(buffer, "struct {\n")
	} else {
		util.rz_strbuf_appendf(buffer, "struct %s {\n", options.graph_label)
	}
	for &value in values {
		if pf_is_visible(&value, options.field_filter) {
			append_member(buffer, &value, 1, options.typedb)
		}
	}
	util.rz_strbuf_append(buffer, "};\n")
	return cstring(util.rz_strbuf_drain(buffer))
}
