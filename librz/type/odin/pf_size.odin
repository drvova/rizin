// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Properties of the field types of the pf engine, and the size of formats without
// any data.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_type_db_format_get :: proc(typedb: ^Type_DB, name: cstring) -> cstring ---
	rz_type_db_format_set :: proc(typedb: ^Type_DB, name, format: cstring) ---
	rz_type_format :: proc(typedb: ^Type_DB, type: cstring) -> cstring ---
}

// Limit of the nesting, like the default one for reading.
@(private = "file")
MAX_DEPTH :: 32

@(export)
rz_pf_field_size :: proc "c" (type: Pf_Field_Type) -> c.int {
	#partial switch type {
	case .Hex8, .Dec_S8, .Dec_U8, .Oct8, .Bin8, .Char, .Skip:
		return 1
	case .Hex16, .Dec_S16, .Dec_U16, .Oct16, .Bin16, .Float16:
		return 2
	case .Hex32, .Dec_S32, .Dec_U32, .Oct32, .Bin32, .Float32, .Enum, .Bitfield:
		return 4
	case .Hex64, .Dec_S64, .Dec_U64, .Oct64, .Bin64, .Float64:
		return 8
	case .Uint128, .Guid:
		return 16
	}
	return -1
}

// Like rz_pf_field_size(), with the size of an enum or bitfield in the specifier.
pf_element_size :: proc "contextless" (field: ^Pf_Field) -> int {
	if field.type == .Enum || field.type == .Bitfield {
		if field.bit_width >= 1 && field.bit_width <= 8 {
			return int(field.bit_width)
		}
		if field.type == .Bitfield && field.bitfield_size > 0 {
			return int(field.bitfield_size)
		}
	}
	return int(rz_pf_field_size(field.type))
}

// The size of a pointer. Only `p` can have its own one.
pf_pointer_size :: proc "contextless" (field: ^Pf_Field, bits: c.int) -> int {
	if field.type == .Pointer {
		switch field.bit_width {
		case 2, 4, 8:
			return int(field.bit_width)
		}
	}
	switch bits {
	case 16:
		return 2
	case 32:
		return 4
	}
	return 8
}

@(export)
rz_pf_field_ctype :: proc "c" (type: Pf_Field_Type) -> cstring {
	#partial switch type {
	case .Hex8, .Dec_U8, .Oct8, .Bin8:
		return "uint8_t"
	case .Dec_S8, .Char:
		return "int8_t"
	case .Hex16, .Dec_U16, .Oct16, .Bin16:
		return "uint16_t"
	case .Dec_S16:
		return "int16_t"
	case .Hex32, .Dec_U32, .Oct32, .Bin32:
		return "uint32_t"
	case .Dec_S32:
		return "int32_t"
	case .Hex64, .Dec_U64, .Oct64, .Bin64:
		return "uint64_t"
	case .Dec_S64:
		return "int64_t"
	case .Uint128:
		return "uint128_t"
	case .Float16:
		return "_Float16"
	case .Float32:
		return "float"
	case .Float64:
		return "double"
	case .Z_String, .Str_Ptr:
		return "char*"
	case .Pointer:
		return "void*"
	case .Hexdump:
		return "uint8_t[]"
	case .Uleb128, .Sleb128:
		return "leb128_t"
	case .Enum:
		return "enum"
	case .Bitfield:
		return "bitfield"
	case .Guid:
		return "uuid_t"
	case .Bits:
		return "uint64_t /* bits */"
	case .Bitvec:
		return "uint8_t[] /* bitvector */"
	case .Tlv:
		return "tlv_t"
	case .Align:
		return "/* padding */"
	}
	return "unknown"
}

// The format with this name. The one of a type which has none yet is generated and
// stored, so that the database owns the result.
@(export)
rz_pf_resolve_name :: proc "c" (typedb: ^Type_DB, name: cstring) -> cstring {
	if typedb == nil || is_empty(name) {
		return nil
	}
	if format := rz_type_db_format_get(typedb, name); format != nil {
		return format
	}
	generated := rz_type_format(typedb, name)
	defer util.free(rawptr(generated))
	if is_empty(generated) {
		return nil
	}
	rz_type_db_format_set(typedb, name, generated)
	return rz_type_db_format_get(typedb, name)
}

// The smallest size of the field, which is 0 if it depends on the data.
@(private = "file")
field_size :: proc "contextless" (
	typedb: ^Type_DB,
	field: ^Pf_Field,
	depth: int,
	formats_left: ^int,
) -> i64 {
	if field.is_pointer || field.type == .Pointer {
		return i64(pf_pointer_size(field, 64))
	}
	#partial switch field.type {
	case .Timestamp:
		return i64(rz_pf_timefmt_size(field.timefmt))
	case .Struct:
		if typedb == nil || field.type_name == nil {
			return 0
		}
		return format_size(typedb, field.type_name, depth + 1, formats_left)
	case .Z_String, .Str_Ptr:
		return i64(field.str_fixed_len)
	}
	return i64(max(0, pf_element_size(field)))
}

// The size of a format, which is given by its name or text and limited to the
// range of an int. A format with two fields of its own type doubles the work on
// each level, so the total number of formats is limited as well.
@(private = "file")
format_size :: proc "contextless" (
	typedb: ^Type_DB,
	name_or_text: cstring,
	depth: int,
	formats_left: ^int,
) -> i64 {
	if is_empty(name_or_text) {
		return 0
	}
	if depth >= MAX_DEPTH {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"pf: struct-size recursion limit at '%s'\n",
			name_or_text,
		)
		return 0
	}
	if formats_left^ < 1 {
		return 0
	}
	formats_left^ -= 1
	if formats_left^ == 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"pf: too many nested formats, stopping at '%s'\n",
			name_or_text,
		)
		return 0
	}
	text := rz_pf_resolve_name(typedb, name_or_text)
	format := rz_pf_parse(text if text != nil else name_or_text)
	if format == nil {
		return 0
	}
	defer rz_pf_format_free(format)

	total: i64
	for &field in format.fields[:format.nfields] {
		size := field_size(typedb, &field, depth, formats_left) * i64(max(1, field.array_count))
		total = min(max(total, size) if format.is_union else total + size, i64(max(c.int)))
	}
	if !format.is_union {
		total = min(total * i64(format.repeat), i64(max(c.int)))
	}
	return total
}

@(export)
rz_type_format_struct_size :: proc "c" (typedb: ^Type_DB, format: cstring, _mode, _n: c.int) -> c.int {
	formats_left := PF_MAX_STRUCTS
	return c.int(format_size(typedb, format, 0, &formats_left))
}
