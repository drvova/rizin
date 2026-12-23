// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Conversion of the values to RzStructuredData, which has the form of the data
// but not the metadata of the JSON mode:
//
//   scalar          number or string
//   array, bits     array
//   struct, TLV     map, the name of the type is in "_type"
//   struct array    array of maps
//   raw bytes       string of hexadecimal bytes
//   timestamp       formatted string, the number is in "<name>_raw"
//   pointer         address, the number behind it is in "<name>_deref"
//
// The key is the name of the field, or field_<index> without one.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_pf_timefmt_size :: proc(format: Pf_Time_Format) -> c.int ---
	rz_pf_timefmt_is_float :: proc(format: Pf_Time_Format) -> c.bool ---
	rz_pf_timestamp_format_str :: proc(buffer: ^util.String_Buffer, format: Pf_Time_Format, raw: ^Pf_Scalar) ---
}

@(private = "file")
Unsigned :: struct {
	number: u64,
	is_hex: bool,
}

// A text of one character.
@(private = "file")
Character :: distinct [2]u8

@(private = "file")
Scalar :: union #no_nil {
	Unsigned,
	i64,
	f64,
	f32,
	cstring,
	Character,
}

@(private = "file")
scalar_of :: proc "contextless" (type: Pf_Field_Type, scalar: Pf_Scalar) -> Scalar {
	if representation, size, ok := pf_integer_format(type); ok {
		if representation == .Signed {
			return pf_signed_scalar(scalar, size)
		}
		return Unsigned{pf_unsigned_scalar(scalar, size), representation == .Hex}
	}
	#partial switch type {
	case .Enum, .Bitfield:
		return Unsigned{u64(scalar.v_u32), true}
	case .Uleb128, .Bits:
		return Unsigned{scalar.v_u64, false}
	case .Bitvec:
		return Unsigned{u64(scalar.v_u8 & 1), false}
	case .Sleb128:
		return scalar.v_s64
	case .Float16, .Float32:
		return scalar.v_f32
	case .Float64:
		return scalar.v_f64
	case .Char:
		return Character{pf_printable(scalar.v_u8), 0}
	case .Z_String, .Str_Ptr:
		return text_or_empty(scalar.v_str)
	}
	return Unsigned{scalar.v_u64, true}
}

@(private = "file")
add_to_array :: proc "contextless" (array: ^util.Structured_Data, scalar: Scalar) {
	scalar := scalar
	switch &item in scalar {
	case Unsigned:
		util.rz_structured_data_array_add_unsigned(array, item.number, item.is_hex)
	case i64:
		util.rz_structured_data_array_add_signed(array, item)
	case f64:
		util.rz_structured_data_array_add_double(array, item)
	case f32:
		util.rz_structured_data_array_add_float(array, item)
	case cstring:
		util.rz_structured_data_array_add_string(array, item)
	case Character:
		util.rz_structured_data_array_add_string(array, cstring(&item[0]))
	}
}

@(private = "file")
add_to_map :: proc "contextless" (parent: ^util.Structured_Data, key: cstring, scalar: Scalar) {
	scalar := scalar
	switch &item in scalar {
	case Unsigned:
		util.rz_structured_data_map_add_unsigned(parent, key, item.number, item.is_hex)
	case i64:
		util.rz_structured_data_map_add_signed(parent, key, item)
	case f64:
		util.rz_structured_data_map_add_double(parent, key, item)
	case f32:
		util.rz_structured_data_map_add_float(parent, key, item)
	case cstring:
		util.rz_structured_data_map_add_string(parent, key, item)
	case Character:
		util.rz_structured_data_map_add_string(parent, key, cstring(&item[0]))
	}
}

@(private = "file")
add_timestamp :: proc "contextless" (parent: ^util.Structured_Data, key: cstring, value: ^Pf_Value) {
	scalar := &value.scalars[0]
	text: util.String_Buffer
	// rz_pf_timestamp_format_str() does not keep the address.
	pointer := (^util.String_Buffer)(rawptr(&text))
	rz_pf_timestamp_format_str(pointer, value.timefmt, scalar)
	util.rz_structured_data_map_add_string(parent, key, cstring(util.rz_strbuf_get(pointer)))
	util.rz_strbuf_fini(pointer)

	raw_key := util.rz_str_newf("%s_raw", key)
	if raw_key == nil {
		return
	}
	switch {
	case bool(rz_pf_timefmt_is_float(value.timefmt)):
		util.rz_structured_data_map_add_double(parent, raw_key, scalar.v_f64)
	case rz_pf_timefmt_size(value.timefmt) == 4:
		util.rz_structured_data_map_add_unsigned(parent, raw_key, u64(scalar.v_u32), false)
	case:
		util.rz_structured_data_map_add_unsigned(parent, raw_key, scalar.v_u64, false)
	}
	util.free(rawptr(raw_key))
}

@(private = "file")
fill_struct :: proc "contextless" (
	parent: ^util.Structured_Data,
	type_name: cstring,
	fields: []Pf_Value,
) {
	if type_name != nil {
		util.rz_structured_data_map_add_string(parent, "_type", type_name)
	}
	fill_map(parent, fields, nil)
}

// The children are the fields of all elements in one list.
@(private = "file")
add_struct_array :: proc "contextless" (
	parent: ^util.Structured_Data,
	key: cstring,
	value: ^Pf_Value,
) {
	array := util.rz_structured_data_map_add_array(parent, key)
	if array == nil {
		return
	}
	children := pf_children_of(value)
	stride := len(children) / int(value.count)
	for first := 0; first < len(children); first += stride {
		if element := util.rz_structured_data_array_add_map(array); element != nil {
			fill_struct(element, value.type_name, children[first:][:stride])
		}
	}
}

@(private = "file")
add_pointer :: proc "contextless" (parent: ^util.Structured_Data, key: cstring, value: ^Pf_Value) {
	util.rz_structured_data_map_add_unsigned(parent, key, value.ptr_addr, true)
	if len(pf_scalars_of(value)) == 0 {
		return
	}
	if target_key := util.rz_str_newf("%s_deref", key); target_key != nil {
		add_to_map(parent, target_key, scalar_of(value.type, value.scalars[0]))
		util.free(rawptr(target_key))
	}
}

@(private = "file")
add_structured_value :: proc "contextless" (
	parent: ^util.Structured_Data,
	key: cstring,
	value: ^Pf_Value,
) {
	scalars := pf_scalars_of(value)
	if value.type == .Timestamp && len(scalars) > 0 {
		add_timestamp(parent, key, value)
		return
	}
	if bytes, ok := pf_raw_bytes_of(value); ok {
		format: util.Structured_Data_Format = .Colon if value.type == .Guid else .Default
		util.rz_structured_data_map_add_bytes(
			parent,
			key,
			raw_data(bytes),
			c.size_t(len(bytes)),
			format,
		)
		return
	}
	switch {
	case value.type == .Struct && value.nchildren > 0 && value.count > 1 && value.nchildren % value.count == 0:
		add_struct_array(parent, key, value)
	case (value.type == .Struct || value.type == .Tlv) && value.nchildren > 0:
		if child := util.rz_structured_data_map_add_map(parent, key); child != nil {
			fill_struct(child, value.type_name, pf_children_of(value))
		}
	case bool(value.is_pointer):
		add_pointer(parent, key, value)
	case value.type == .Bitvec || len(scalars) > 1 && !is_raw_type(value.type):
		if array := util.rz_structured_data_map_add_array(parent, key); array != nil {
			for scalar in scalars {
				add_to_array(array, scalar_of(value.type, scalar))
			}
		}
	case len(scalars) > 0:
		add_to_map(parent, key, scalar_of(value.type, scalars[0]))
	case:
		// The key is present even if there is no value.
		util.rz_structured_data_map_add_string(parent, key, "")
	}
}

@(private = "file")
fill_map :: proc "contextless" (
	parent: ^util.Structured_Data,
	values: []Pf_Value,
	filter: cstring,
) {
	for &value, i in values {
		if !pf_is_visible(&value, filter) {
			continue
		}
		generated: [32]u8 = ---
		key := value.name
		if key == nil {
			util.snprintf(&generated[0], len(generated), "field_%d", c.int(i))
			key = cstring(&generated[0])
		}
		add_structured_value(parent, key, &value)
	}
}

// Render the values of rz_pf_read(). Of the options, only the filter is used.
// The caller frees the result with rz_structured_data_free().
@(export)
rz_pf_render_sd :: proc "c" (
	values: [^]Pf_Value,
	count: c.int,
	options: ^Pf_Render_Options,
) -> ^util.Structured_Data {
	if !util.precondition(values != nil && count > 0) {
		return nil
	}
	result := util.rz_structured_data_new_map()
	if result != nil {
		fill_map(result, values[:count], options.field_filter if options != nil else nil)
	}
	return result
}
