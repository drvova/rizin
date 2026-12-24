// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

// The type information of OMF166. Types with indices below 0x80 are predefined, each
// TYPNEW record defines the next one from 0x80. Types refer to others by index.

@(private = "file")
FIRST_INDEX :: 0x80
@(private = "file")
LAST_INDEX :: 0xff
// There are not more types than this which refer to each other without a cycle.
@(private = "file")
MAX_CHAIN :: LAST_INDEX - FIRST_INDEX + 1

@(private = "file")
Final_Type :: struct {
	index:   u16,
	is_data: bool,
	size:    u16,
	label:   cstring,
}

@(private = "file", rodata)
final_types := [?]Final_Type {
	{0x40, true, 0, "untyped"},
	{0x41, true, 1, "bit"},
	{0x42, true, 8, "char"},
	{0x43, true, 8, "unsigned char"},
	{0x44, true, 32, "int"},
	{0x45, true, 32, "unsigned int"},
	{0x46, true, 32, "long"},
	{0x47, true, 32, "unsigned long"},
	{0x48, true, 32, "float"},
	{0x49, true, 64, "double"},
	{0x4a, false, 0, "void"},
	{0x4b, false, 0, "label"},
	{0x4c, true, 4, "<a166 BITWORD>"},
	{0x4d, false, 0, "<a166 NEAR>"},
	{0x4e, false, 0, "<a166 FAR>"},
	{0x4f, true, 3, "<a166 DATA3>"},
	{0x50, true, 4, "<a166 DATA4>"},
	{0x51, true, 8, "<a166 DATA8>"},
	{0x52, true, 16, "<a166 DATA16>"},
	{0x53, false, 0, "<a166 INTNO>"},
	{0x54, false, 0, "<a166 REGBANK>"},
}

@(private = "file")
free_type :: proc "c" (value: rawptr) {
	type := (^Omf_Type)(value)
	if type == nil {
		return
	}
	#partial switch type.descr_type {
	case .Final:
		util.free(rawptr(type.descriptor.final.label))
	case .Function:
		if type.rz_type != nil {
			types.rz_type_callable_free((^types.Callable)(type.rz_type))
		}
	case .Component_List:
		util.free(type.descriptor.components.comp)
	}
	util.free(rawptr(type.label))
	util.free(type)
}

@(private = "file")
find_type :: #force_inline proc "contextless" (object: ^Omf166_Object, index: u16) -> ^Omf_Type {
	return (^Omf_Type)(util.ht_up_find(object.types, u64(index), nil))
}

// Create the table with the predefined types.
omf166_init_types :: proc "contextless" (object: ^Omf166_Object) -> bool {
	object.types = util.ht_up_new(nil, free_type)
	if object.types == nil {
		return false
	}
	for &source in final_types {
		type := new_zeroed(Omf_Type)
		if type == nil {
			return false
		}
		type.index = source.index
		type.descr_type = .Final
		type.is_data = source.is_data
		type.label = util.rz_str_dup(source.label)
		type.descriptor.final = {
			index   = source.index,
			is_data = source.is_data,
			size    = source.size,
			label   = util.rz_str_dup(source.label),
		}
		if !util.ht_up_insert(object.types, u64(source.index), type) {
			free_type(type)
		}
	}
	return true
}

@(private = "file")
name_of_type :: proc "contextless" (type: ^Omf_Type) -> cstring {
	#partial switch type.descr_type {
	case .Final:
		return type.label
	case .Component_List:
		return type.label if type.label != nil else "COMPONENT_LIST"
	case .Array:
		return type.label if type.label != nil else "ARRAY"
	case .Function:
		return "Near-Function" if type.descriptor.function.attributes != 0 else "Far-Function"
	case .Struct:
		return omf_text(&type.descriptor.aggregate.tag)
	case .Bitfield:
		return "BITFIELD"
	}
	return "unknown"
}

// Describe an array by the type of its elements. Only types which are already
// defined are known.
@(private = "file")
array_label :: proc "contextless" (object: ^Omf166_Object, array: Omf_Array) -> cstring {
	name: cstring = "unknown"
	index := array.type_index
	pointers := 0
	for pointers < MAX_CHAIN {
		if index == 0 {
			name = "void"
			break
		}
		type := find_type(object, index)
		if type == nil {
			break
		}
		if type.descr_type != .Pointer {
			name = name_of_type(type)
			break
		}
		index = type.descriptor.pointer.type_index
		pointers += 1
	}
	label: util.String_Buffer
	util.rz_strbuf_init(&label)
	util.rz_strbuf_append(&label, name)
	for _ in 0 ..< pointers {
		util.rz_strbuf_append(&label, " *")
	}
	if array.length == max(u32) {
		util.rz_strbuf_append(&label, " array[]")
	} else {
		util.rz_strbuf_appendf(&label, " array[%d]", c.int(array.length))
	}
	return cstring(util.rz_strbuf_drain_nofree(&label))
}

@(private = "file")
load_components :: proc "contextless" (type: ^Omf_Type, cursor: ^Omf_Cursor) -> bool {
	MIN_COMPONENT_SIZE :: 9
	count := omf_read_u16(cursor)
	if count == 0 || cursor.at + int(count) * MIN_COMPONENT_SIZE + 1 > len(cursor.record) {
		log_error("Invalid component list (bad size)\n", "load_omf_typnew")
		return false
	}
	components := new_zeroed_array(Omf_Component, u64(count))
	if components == nil {
		return false
	}
	type.descriptor.components = {type.index, count, components}
	for &component in components[:count] {
		component.index = type.index
		component.type_index = omf_read_u16(cursor)
		component.offset = u32(omf_read_u16(cursor))
		cursor.at += 2
		component.rep8 = omf_read_u8(cursor)
		component.pos8 = omf_read_u8(cursor)
		component.n = omf166_read_name(cursor, &component.name)
	}
	return true
}

// Load a TYPNEW record.
omf166_load_type :: proc "contextless" (object: ^Omf166_Object, cursor: ^Omf_Cursor) -> bool {
	object.type_index |= FIRST_INDEX
	type := new_zeroed(Omf_Type)
	if type == nil {
		return false
	}
	type.index = u16(object.type_index)
	type.descr_type = Omf_Descriptor_Type(omf_read_u8(cursor))
	switch type.descr_type {
	case .Component_List:
		type.is_data = true
		if !load_components(type, cursor) {
			free_type(type)
			return false
		}
		type.label = util.rz_str_dup("COMPONENT_LIST_DESCRIPTOR")
	case .Pointer:
		pointer := &type.descriptor.pointer
		pointer.size = omf_read_u8(cursor)
		pointer.attributes = omf_read_u8(cursor)
		cursor.at += 2
		pointer.type_index = u16(omf_read_u8(cursor))
		type.label = util.rz_str_dup("POINTER_DESCRIPTOR")
	case .Array:
		array := &type.descriptor.array
		type.is_data = true
		array.dimensions = omf_read_u8(cursor)
		array.attributes = omf_read_u8(cursor)
		array.type_index = omf_read_u16(cursor)
		array.length = omf_read_u32(cursor)
		type.label = array_label(object, array^)
	case .Function:
		function := &type.descriptor.function
		function.attributes = omf_read_u8(cursor)
		function.return_type = omf_read_u16(cursor)
		function.parameter_types = omf_read_u16(cursor)
		type.label = util.rz_str_dup(name_of_type(type))
	case .Struct:
		aggregate := &type.descriptor.aggregate
		aggregate.is_struct = omf_read_u8(cursor) == 1
		aggregate.size = omf_read_u32(cursor)
		aggregate.member_types = omf_read_u16(cursor)
		aggregate.n = omf166_read_name(cursor, &aggregate.tag)
		type.label = util.rz_str_dup(omf_text(&aggregate.tag))
	case .Bitfield:
		type.label = util.rz_str_dup("BITFIELD_DESCRIPTOR")
	case .Final:
		fallthrough
	case:
		util.warn_if_reached()
	}
	if !util.ht_up_insert(object.types, u64(object.type_index), type) {
		free_type(type)
	}
	object.type_index += 1
	return true
}

@(private = "file")
referred_type :: proc "contextless" (type: ^Omf_Type) -> ^u16 {
	#partial switch type.descr_type {
	case .Pointer:
		return &type.descriptor.pointer.type_index
	case .Array:
		return &type.descriptor.array.type_index
	}
	return nil
}

// Pointers and arrays which refer to themselves become pointers to void, because the
// conversion of the types follows the references recursively.
omf166_break_type_cycles :: proc "contextless" (object: ^Omf166_Object) {
	for index in u16(FIRST_INDEX) ..= LAST_INDEX {
		type := find_type(object, index)
		for _ in 0 ..< MAX_CHAIN {
			if type == nil {
				break
			}
			next := referred_type(type)
			if next == nil {
				break
			}
			if next^ == index {
				util.rz_log(
					"break_type_cycles",
					#file,
					#line,
					.Warn,
					nil,
					"The type 0x%02x refers to itself.\n",
					c.int(index),
				)
				next^ = 0
				break
			}
			type = find_type(object, next^)
		}
	}
}
