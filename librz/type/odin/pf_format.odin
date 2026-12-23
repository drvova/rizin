// SPDX-FileCopyrightText: 2026 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints data with a format in one step, optionally only the field at a path like
// `header.sections[2].name`.
package rz_type

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_pf_render :: proc(values: [^]Pf_Value, count: c.int, mode: Pf_Mode, options: ^Pf_Render_Options) -> cstring ---
}

// Splits `name`, `name[N]` and the dot off a path. index is -1 without brackets.
@(private = "file")
next_component :: proc "contextless" (
	path: string,
) -> (
	name: string,
	index: int,
	rest: string,
	ok: bool,
) {
	end := 0
	for end < len(path) && path[end] != '.' && path[end] != '[' {
		end += 1
	}
	if end == 0 {
		return
	}
	name = path[:end]
	index = -1
	rest = path[end:]
	if len(rest) > 0 && rest[0] == '[' {
		close := pf_index_byte(rest, ']') or_return
		value, length := pf_parse_decimal(rest[1:close])
		if length == 0 || length != close - 1 || value < 0 || value >= i64(max(c.int)) {
			return
		}
		index = int(value)
		rest = rest[close + 1:]
	}
	if len(rest) > 0 && rest[0] == '.' {
		rest = rest[1:]
	}
	return name, index, rest, true
}

@(private = "file")
find_value :: proc "contextless" (values: []Pf_Value, name: string) -> ^Pf_Value {
	for &value in values {
		if value.name != nil && string(value.name) == name {
			return &value
		}
	}
	return nil
}

// The offset of an element behind the first one. Elements with a variable size
// count as one byte.
@(private = "file")
element_offset :: proc "contextless" (array: ^Pf_Value, index: int) -> int {
	size: c.int
	#partial switch array.type {
	case .Bitvec:
		return index / 8
	case .Timestamp:
		size = rz_pf_timefmt_size(array.timefmt)
	case .Enum, .Bitfield:
		size = array.bit_width / 8
	case:
		size = rz_pf_field_size(array.type)
	}
	return index * int(max(size, 1))
}

// The elements of an array share one value. This is a view of one of them, which
// owns nothing.
@(private = "file")
element_of :: proc "contextless" (array: ^Pf_Value, index: int) -> Pf_Value {
	element := array^
	element.offset += u64(element_offset(array, index))
	element.scalars = array.scalars[index:]
	element.count = 1
	return element
}

// Finds the values at the path. The fields of an element are the result if it
// ends with the index of an array of structs. element is the storage for the
// element of another array.
@(private = "file")
find_path :: proc "contextless" (
	values: []Pf_Value,
	path: string,
	element: ^Pf_Value,
) -> (
	found: []Pf_Value,
	ok: bool,
) {
	current := values
	rest := path
	for {
		name: string
		index: int
		name, index, rest = next_component(rest) or_return
		match := find_value(current, name)
		if match == nil {
			return
		}
		children := match.children[:max(match.nchildren, 0)]
		switch {
		case index < 0:
			if len(rest) == 0 {
				return ([^]Pf_Value)(match)[:1], true
			}
			if len(children) == 0 {
				return
			}
			current = children
		case len(children) > 0:
			// All repetitions follow each other.
			repetitions := max(1, int(match.count))
			stride := len(children) / repetitions
			if index >= repetitions || stride == 0 {
				return
			}
			current = children[index * stride:][:stride]
			if len(rest) == 0 {
				return current, true
			}
		case:
			if match.count < 2 || match.scalars == nil || len(rest) > 0 || index >= int(match.count) {
				return
			}
			element^ = element_of(match, index)
			return ([^]Pf_Value)(element)[:1], true
		}
	}
}

@(export)
rz_pf_format :: proc "c" (
	text: cstring,
	buffer: [^]u8,
	length: c.int,
	base: u64,
	ctx: ^Pf_Context,
	mode: Pf_Mode,
	options: ^Pf_Render_Options,
) -> cstring {
	if !util.precondition(text != nil && buffer != nil && length > 0) {
		return nil
	}
	format := rz_pf_parse(text)
	if format == nil {
		return nil
	}
	defer rz_pf_format_free(format)
	count: c.int
	values := rz_pf_read(format, buffer, length, base, ctx, &count)
	defer rz_pf_values_free(values, count)
	if values == nil || count < 1 {
		return nil
	}

	filter := string(options.field_filter) if options != nil else ""
	_, has_index := pf_index_byte(filter, '[')
	_, has_dot := pf_index_byte(filter, '.')
	if !has_index && !has_dot {
		// The renderer looks for plain names.
		return rz_pf_render(values, count, mode, options)
	}
	element: Pf_Value
	found, ok := find_path(values[:count], filter, &element)
	if !ok {
		return util.rz_str_dup("")
	}
	without_filter := options^
	without_filter.field_filter = nil
	return rz_pf_render(raw_data(found), c.int(len(found)), mode, &without_filter)
}
