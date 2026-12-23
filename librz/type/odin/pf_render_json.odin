// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The JSON mode: an array with an object for each field, which has its type,
// size and offset. Structs have their fields in "fields".
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_pf_field_size :: proc(type: Pf_Field_Type) -> c.int ---
	rz_pf_field_ctype :: proc(type: Pf_Field_Type) -> cstring ---
	rz_pf_timefmt_as_string :: proc(format: Pf_Time_Format) -> cstring ---
	rz_pf_timefmt_size :: proc(format: Pf_Time_Format) -> c.int ---
	rz_pf_timefmt_is_float :: proc(format: Pf_Time_Format) -> c.bool ---
	rz_pf_timestamp_format_str :: proc(buffer: ^util.String_Buffer, format: Pf_Time_Format, raw: ^Pf_Scalar) ---
}

@(private = "file")
type_name_of :: proc "contextless" (type: Pf_Field_Type) -> cstring {
	if representation, _, ok := pf_integer_format(type); ok {
		switch representation {
		case .Hex:
			return "hex"
		case .Signed:
			return "signed"
		case .Unsigned:
			return "unsigned"
		case .Octal:
			return "octal"
		case .Binary:
			return "binary"
		}
	}
	#partial switch type {
	case .Float16:
		return "float16"
	case .Float32:
		return "float32"
	case .Float64:
		return "float64"
	case .Timestamp:
		return "timestamp"
	case .Hexdump:
		return "raw"
	case .Guid:
		return "guid"
	case .Bits:
		return "bits"
	case .Bitvec:
		return "bitvec"
	case .Tlv:
		return "tlv"
	}
	return rz_pf_field_ctype(type)
}

@(private = "file")
add_scalar :: proc "contextless" (json: ^util.Pj, type: Pf_Field_Type, scalar: Pf_Scalar) {
	if representation, size, ok := pf_integer_format(type); ok {
		if representation == .Signed {
			util.pj_N(json, pf_signed_scalar(scalar, size))
		} else {
			util.pj_n(json, pf_unsigned_scalar(scalar, size))
		}
		return
	}
	#partial switch type {
	case .Enum, .Bitfield:
		util.pj_n(json, u64(scalar.v_u32))
	case .Pointer, .Uleb128, .Bits:
		util.pj_n(json, scalar.v_u64)
	case .Sleb128:
		util.pj_N(json, scalar.v_s64)
	case .Float16, .Float32:
		// As f64, 0.1 would be 0.10000000149011612. A float16 is exact in f32.
		util.pj_f(json, scalar.v_f32)
	case .Float64:
		util.pj_d(json, scalar.v_f64)
	case .Char:
		text := [2]u8{pf_printable(scalar.v_u8), 0}
		util.pj_s(json, cstring(&text[0]))
	case .Z_String, .Str_Ptr:
		util.pj_s(json, text_or_empty(scalar.v_str))
	case:
		util.pj_null(json)
	}
}

@(private = "file")
add_raw_timestamp :: proc "contextless" (json: ^util.Pj, format: Pf_Time_Format, scalar: ^Pf_Scalar) {
	switch {
	case bool(rz_pf_timefmt_is_float(format)):
		util.pj_d(json, scalar.v_f64)
	case rz_pf_timefmt_size(format) == 4:
		util.pj_n(json, u64(scalar.v_u32))
	case:
		util.pj_n(json, scalar.v_u64)
	}
}

@(private = "file")
add_timestamp_text :: proc "contextless" (json: ^util.Pj, format: Pf_Time_Format, scalar: ^Pf_Scalar) {
	buffer: util.String_Buffer
	// rz_pf_timestamp_format_str() does not keep the address.
	pointer := (^util.String_Buffer)(rawptr(&buffer))
	rz_pf_timestamp_format_str(pointer, format, scalar)
	util.pj_s(json, cstring(util.rz_strbuf_get(pointer)))
	util.rz_strbuf_fini(pointer)
}

// Null without a scalar, an array if there are several.
@(private = "file")
add_timestamps :: proc "contextless" (
	json: ^util.Pj,
	key: cstring,
	value: ^Pf_Value,
	add: proc "contextless" (json: ^util.Pj, format: Pf_Time_Format, scalar: ^Pf_Scalar),
) {
	util.pj_k(json, key)
	scalars := pf_scalars_of(value)
	switch len(scalars) {
	case 0:
		util.pj_null(json)
	case 1:
		add(json, value.timefmt, &scalars[0])
	case:
		util.pj_a(json)
		for &scalar in scalars {
			add(json, value.timefmt, &scalar)
		}
		util.pj_end(json)
	}
}

@(private = "file")
add_bytes :: proc "contextless" (json: ^util.Pj, bytes: []u8) {
	util.pj_ka(json, "value")
	for byte in bytes {
		util.pj_n(json, u64(byte))
	}
	util.pj_end(json)
}

@(private = "file")
add_fields :: proc "contextless" (json: ^util.Pj, value: ^Pf_Value) {
	util.pj_ka(json, "fields")
	for &child in pf_children_of(value) {
		add_value(json, &child)
	}
	util.pj_end(json)
}

@(private = "file")
add_guid :: proc "contextless" (json: ^util.Pj, bytes: []u8, layout: Pf_Guid_Layout) {
	buffer: util.String_Buffer
	// pf_append_guid() does not keep the address.
	pointer := (^util.String_Buffer)(rawptr(&buffer))
	pf_append_guid(pointer, raw_data(bytes), layout)
	util.pj_ks(json, "value", cstring(util.rz_strbuf_get(pointer)))
	util.rz_strbuf_fini(pointer)
}

// The bits are a string of 0 and 1.
@(private = "file")
add_bit_vector :: proc "contextless" (json: ^util.Pj, value: ^Pf_Value) {
	util.pj_kn(json, "bit_width", u64(value.bit_width))
	scalars := pf_scalars_of(value)
	text := ([^]u8)(util.malloc(c.size_t(len(scalars)) + 1))
	if text == nil {
		return
	}
	for scalar, i in scalars {
		text[i] = '0' + scalar.v_u8 & 1
	}
	text[len(scalars)] = 0
	util.pj_ks(json, "value", cstring(text))
	util.free(text)
}

@(private = "file")
add_flags :: proc "contextless" (json: ^util.Pj, value: ^Pf_Value) {
	bits := value.scalars[0].v_u32
	util.pj_kn(json, "value", u64(bits))
	util.pj_ka(json, "flags")
	for flag in value.bitflags[:value.bitflag_count] {
		if pf_has_flag(bits, u32(flag.value)) {
			util.pj_s(json, flag.name)
		}
	}
	util.pj_end(json)
}

@(private = "file")
add_plain :: proc "contextless" (json: ^util.Pj, value: ^Pf_Value) {
	util.pj_k(json, "value")
	scalars := pf_scalars_of(value)
	switch len(scalars) {
	case 0:
		util.pj_null(json)
	case 1:
		add_scalar(json, value.type, scalars[0])
	case:
		util.pj_a(json)
		for scalar in scalars {
			add_scalar(json, value.type, scalar)
		}
		util.pj_end(json)
	}
}

@(private = "file")
add_content :: proc "contextless" (json: ^util.Pj, value: ^Pf_Value) {
	if value.is_pointer {
		util.pj_kn(json, "pointer", value.ptr_addr)
		return
	}
	bytes, has_bytes := pf_raw_bytes_of(value)
	switch {
	case value.type == .Timestamp:
		util.pj_ks(json, "timefmt", rz_pf_timefmt_as_string(value.timefmt))
		add_timestamps(json, "raw", value, add_raw_timestamp)
		add_timestamps(json, "value", value, add_timestamp_text)
	case value.type == .Struct && value.nchildren > 0:
		if value.type_name != nil {
			util.pj_ks(json, "struct_type", value.type_name)
		}
		add_fields(json, value)
	case value.type == .Bitvec:
		add_bit_vector(json, value)
	case value.type == .Tlv:
		util.pj_kn(json, "tag", value.tlv_tag)
		util.pj_kn(json, "length", value.tlv_length)
		if value.nchildren > 0 {
			add_fields(json, value)
		} else if has_bytes {
			add_bytes(json, bytes)
		}
	case value.type == .Guid && has_bytes:
		add_guid(json, bytes, value.guid_layout)
	case has_bytes:
		add_bytes(json, bytes)
	case pf_has_inline_bitflags(value):
		add_flags(json, value)
	case:
		add_plain(json, value)
	}
}

@(private = "file")
add_value :: proc "contextless" (json: ^util.Pj, value: ^Pf_Value) {
	if value.type == .Skip || value.type == .Align {
		return
	}
	util.pj_o(json)
	if value.name != nil {
		util.pj_ks(json, "name", value.name)
	}
	util.pj_ks(json, "type", type_name_of(value.type))
	if value.type == .Timestamp {
		util.pj_ki(json, "size", rz_pf_timefmt_size(value.timefmt))
	} else if size := rz_pf_field_size(value.type); size > 0 {
		util.pj_ki(json, "size", size)
	}
	util.pj_kn(json, "offset", value.offset)
	if value.endian == .Little || value.endian == .Big {
		util.pj_ks(json, "endian", endian_name(value.endian))
	}
	if is_string_type(value.type) {
		util.pj_ks(json, "encoding", util.rz_str_enc_as_string(value.encoding))
	}
	add_content(json, value)
	util.pj_end(json)
}

// Render the values of rz_pf_read(). Of the options, only the filter is used.
// The caller frees the result with pj_free().
@(export)
rz_pf_render_json :: proc "c" (
	values: [^]Pf_Value,
	count: c.int,
	options: ^Pf_Render_Options,
) -> ^util.Pj {
	if !util.precondition(values != nil) {
		return nil
	}
	json := util.pj_new()
	if json == nil {
		return nil
	}
	util.pj_a(json)
	for &value in values[:max(count, 0)] {
		if pf_is_visible(&value, options.field_filter if options != nil else nil) {
			add_value(json, &value)
		}
	}
	util.pj_end(json)
	return json
}
