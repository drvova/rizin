// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Records of a tag, a length and a value of the pf engine: `V(t=u1,l=u2,...)`.
//
// A table has the format of the value for each tag. Its entries are in the
// formats of the type database with the name `tlv.<table>.<tag in hex>`.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_type_db_format_get :: proc(typedb: ^Type_DB, name: cstring) -> cstring ---
	rz_type_db_format_set :: proc(typedb: ^Type_DB, name, format: cstring) ---
}

@(private = "file")
table_key :: proc "contextless" (table: cstring, tag: u64) -> cstring {
	return util.rz_str_newf("tlv.%s.%llx", table, tag)
}

@(export)
rz_pf_tlv_register :: proc "c" (
	typedb: ^Type_DB,
	table: cstring,
	tag: u64,
	child_format_name: cstring,
) {
	if !util.precondition(typedb != nil && table != nil && child_format_name != nil) {
		return
	}
	key := table_key(table, tag)
	if key == nil {
		return
	}
	rz_type_db_format_set(typedb, key, child_format_name)
	util.free(rawptr(key))
}

@(export)
rz_pf_tlv_lookup :: proc "c" (typedb: ^Type_DB, table: cstring, tag: u64) -> cstring {
	if typedb == nil || table == nil {
		return nil
	}
	key := table_key(table, tag)
	if key == nil {
		return nil
	}
	name := rz_type_db_format_get(typedb, key)
	util.free(rawptr(key))
	return name
}

// `u1` to `u8`, big-endian in upper case. Returns the size, or 0.
@(private = "file")
parse_integer_type :: proc "contextless" (text: string) -> (size: c.int, endian: Pf_Endian) {
	if len(text) < 2 || text[0] | 0x20 != 'u' {
		return
	}
	switch text[1] {
	case '1', '2', '4', '8':
		size = c.int(text[1] - '0')
	}
	return size, .Big if text[0] == 'U' else .Little
}

// Sets one option of the specifier. Returns the message if it is not valid, whose
// only argument is the subject.
@(private = "file")
set_option :: proc "contextless" (
	spec: ^Pf_Tlv_Spec,
	key, value: string,
	is_big: ^bool,
) -> (
	complaint: cstring,
	subject: string,
	severity: Pf_Severity,
	category: Pf_Error_Category,
) {
	subject = value
	switch key {
	case "t":
		size, endian := parse_integer_type(value)
		if size == 0 {
			return "pf: V: bad tag type '%.*s' (expected u1/u2/u4/u8)\n", value, .Error, .Range
		}
		spec.tag_size = size
		spec.tag_endian = endian
	case "l":
		size, endian := parse_integer_type(value)
		if size == 0 {
			return "pf: V: bad length type '%.*s' (expected u1/u2/u4/u8)\n", value, .Error, .Range
		}
		spec.len_size = size
		spec.len_endian = endian
	case "e":
		is_known := pf_equal_fold(value, "be") || pf_equal_fold(value, "le")
		if !is_known {
			return "pf: V: unknown endian '%.*s' (expected le or be)\n", value, .Warning, .Semantic
		}
		is_big^ = value[0] | 0x20 == 'b'
	case "h":
		switch value[0] if len(value) > 0 else 0 {
		case 'a', 'l':
			spec.len_includes_header = true
		case 'v':
		case:
			return "pf: V: unknown header inclusion '%.*s' (expected v, l, or a)\n",
				value,
				.Warning,
				.Semantic
		}
	case "d":
		util.free(rawptr(spec.dispatch_name))
		spec.dispatch_name = pf_clone(value)
	case:
		return "pf: V: unknown key '%.*s' (expected t, l, e, h, or d)\n", key, .Warning, .Semantic
	}
	return
}

// Parses the options `key=value`, which are separated by commas. start is the
// position of the list.
@(private = "file")
parse_options :: proc "contextless" (parser: ^Pf_Parser, start: int, list: string, spec: ^Pf_Tlv_Spec) {
	is_big: bool
	position := 0
	for {
		for position < len(list) && (list[position] == ',' || pf_is_space(list[position])) {
			position += 1
		}
		if position == len(list) {
			break
		}
		rest := list[position:]
		separator, has_value := pf_index_byte(rest, '=')
		if !has_value {
			message := util.rz_str_newf(
				"pf: V: expected 'key=value', got bare token '%.*s'\n",
				c.int(len(rest)),
				raw_data(rest),
			)
			pf_diagnose(parser, .Error, .Syntax, start + position, message)
			break
		}
		value := rest[separator + 1:]
		length, _ := pf_index_byte(value, ',')
		value = value[:length]
		complaint, subject, severity, category := set_option(
			spec,
			pf_trim_right(rest[:separator]),
			pf_trim_right(value),
			&is_big,
		)
		if complaint != nil {
			message := util.rz_str_newf(complaint, c.int(len(subject)), raw_data(subject))
			pf_diagnose(parser, severity, category, start + position, message)
		}
		position += separator + 1 + length
	}
	// Types in upper case are big-endian anyway.
	if is_big {
		spec.tag_endian = .Big
		spec.len_endian = .Big
	}
}

// `V` with optional `(key=value,...)`.
pf_parse_tlv :: proc "contextless" (parser: ^Pf_Parser, start: int, field: ^Pf_Field) -> int {
	field.type = .Tlv
	spec := (^Pf_Tlv_Spec)(util.calloc(1, size_of(Pf_Tlv_Spec)))
	if spec == nil {
		return 1
	}
	spec^ = {
		tag_size   = 1,
		len_size   = 2,
		tag_endian = .Little,
		len_endian = .Little,
	}
	field.tlv_spec = spec

	if pf_peek(parser, start + 1) != '(' {
		message := util.rz_str_dup(
			"pf: V: bare 'V' uses defaults t=u1,l=u2 (no dispatch); add '(t=...,l=...,d=table)' to configure\n",
		)
		pf_diagnose(parser, .Warning, .Syntax, start, message)
		return 1
	}
	list, length := pf_parse_annotation(parser, start + 1)
	if length == 0 {
		message := util.rz_str_dup("pf: V: missing closing ')' for TLV spec\n")
		pf_diagnose(parser, .Error, .Syntax, start + 1, message)
		return 1
	}
	if len(list) == 0 {
		message := util.rz_str_dup("pf: V(): empty body, defaults t=u1,l=u2 will be used\n")
		pf_diagnose(parser, .Warning, .Syntax, start + 1, message)
		return 1 + length
	}
	parse_options(parser, start + 2, list, spec)
	return 1 + length
}

// Reads the record at the offset. The value has the fields of the format in the
// table as children, or is stored as raw bytes. Returns the size of the record.
pf_read_tlv :: proc "contextless" (
	reader: ^Pf_Reader,
	field: ^Pf_Field,
	offset: int,
	value: ^Pf_Value,
) -> int {
	spec := field.tlv_spec
	if !util.precondition(spec != nil) {
		return 0
	}
	data := reader.data[offset:]
	tag_size := int(spec.tag_size)
	header := tag_size + int(spec.len_size)
	if len(data) < header {
		return len(data)
	}
	tag := pf_load(data[:tag_size], spec.tag_endian == .Big)
	length := pf_load(data[tag_size:header], spec.len_endian == .Big)
	if spec.len_includes_header {
		length -= min(length, u64(header))
	}
	length = min(length, u64(len(data) - header))
	value.tlv_tag = tag
	value.tlv_length = length
	payload := data[header:][:length]
	size := header + len(payload)

	typedb := reader.ctx.typedb
	name := rz_pf_tlv_lookup(typedb, spec.dispatch_name, tag)
	if name != nil && reader.depth + 1 < int(reader.ctx.max_depth) {
		text := rz_pf_resolve_name(typedb, name)
		if !is_empty(text) && pf_take_struct(reader, name) {
			if format := rz_pf_parse(text); format != nil {
				nested := reader^
				nested.data = payload
				nested.base = reader.base + u64(offset + header)
				nested.depth += 1
				value.children, value.nchildren = pf_read_values(&nested, format)
				rz_pf_format_free(format)
				if value.nchildren > 0 {
					return size
				}
				util.free(value.children)
				value.children = nil
			}
		}
	}

	value.raw_len = c.int(len(payload))
	value.scalars = pf_new_array(Pf_Scalar, 1)
	if value.scalars != nil {
		value.count = 1
		value.scalars[0].v_raw = pf_clone_bytes(payload)
	}
	return size
}
