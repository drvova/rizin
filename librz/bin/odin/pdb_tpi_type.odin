// SPDX-FileCopyrightText: 2014 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// Access to the parsed types, and the simple types which have no record.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
type_of_node :: #force_inline proc "contextless" (node: ^util.RB_Node) -> ^Pdb_Type {
	return container_of(node, Pdb_Type, "node")
}

@(private = "file")
compare_index :: proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, _: rawptr) -> c.int {
	index, other := (^u32)(incoming)^, type_of_node(in_tree).index
	return c.int(index > other) - c.int(index < other)
}

pdb_insert_type :: proc "contextless" (stream: ^Pdb_Tpi_Stream, type: ^Pdb_Type) {
	util.rz_rbtree_insert(&stream.types, &type.index, &type.node, compare_index, nil)
}

// The data can be incomplete if a record is malformed.
pdb_free_type_data :: proc "contextless" (kind: Pdb_Type_Kind, data: rawptr) {
	if data == nil {
		return
	}
	#partial switch kind {
	case .Enumerate:
		util.free((^Pdb_Enumerate_Type)(data).name)
	case .Nested_Type:
		util.free((^Pdb_Nested_Type)(data).name)
	case .Method:
		util.free((^Pdb_Method_Type)(data).name)
	case .Member:
		util.free((^Pdb_Member_Type)(data).name)
	case .Static_Member:
		util.free((^Pdb_Static_Member_Type)(data).name)
	case .One_Method:
		util.free((^Pdb_One_Method_Type)(data).name)
	case .Field_List:
		util.rz_pvector_free((^Pdb_Field_List_Type)(data).members)
	case .Class:
		class := (^Pdb_Class_Type)(data)
		util.free(class.name)
		util.free(class.mangled_name)
	case .Union:
		union_type := (^Pdb_Union_Type)(data)
		util.free(union_type.name)
		util.free(union_type.mangled_name)
	case .Enum:
		enumeration := (^Pdb_Enum_Type)(data)
		util.free(enumeration.name)
		util.free(enumeration.mangled_name)
	case .Array:
		util.rz_vector_fini(&(^Pdb_Array_Type)(data).dimensions)
	case .Arglist:
		util.free((^Pdb_Arglist_Type)(data).types)
	case .Vtable_Shape:
		util.rz_vector_fini(&(^Pdb_Vtable_Shape_Type)(data).descriptors)
	case .Method_List:
		util.rz_pvector_fini(&(^Pdb_Method_List_Type)(data).members)
	case .Vftable:
		util.rz_pvector_fini(&(^Pdb_Vftable_Type)(data).method_names)
	case .Simple_Type:
		util.free(rawptr((^Pdb_Simple_Type)(data).name))
	}
	util.free(data)
}

pdb_free_type :: proc "c" (data: rawptr) {
	type := (^Pdb_Type)(data)
	if type != nil {
		pdb_free_type_data(type.kind, type.data)
		util.free(type)
	}
}

@(private = "file")
free_node :: proc "c" (node: ^util.RB_Node, _: rawptr) {
	if node != nil {
		pdb_free_type(type_of_node(node))
	}
}

pdb_free_tpi_stream :: proc "contextless" (stream: ^Pdb_Tpi_Stream) {
	if stream != nil {
		util.rz_rbtree_free(stream.types, free_node, nil)
		util.rz_list_free(stream.print_type)
		util.free(stream)
	}
}

@(private = "file")
Simple_Kind :: struct {
	name: cstring,
	size: u32,
}

// The basic types by the lowest byte of their index. Mirrors TpiSimpleTypeKind.
@(rodata, private = "file")
simple_kinds := [256]Simple_Kind {
	0x00 = {"notype_t", 0},
	0x03 = {"void", 0},
	0x10 = {"char", 1},
	0x11 = {"int16_t", 2},
	0x12 = {"int32_t", 4},
	0x13 = {"int64_t", 8},
	0x14 = {"int128_t", 16},
	0x20 = {"unsigned char", 1},
	0x21 = {"uint16_t", 2},
	0x22 = {"uint32_t", 4},
	0x23 = {"uint64_t", 8},
	0x24 = {"uint128_t", 16},
	0x30 = {"bool", 1},
	0x31 = {"bool", 2},
	0x32 = {"bool", 4},
	0x33 = {"bool", 8},
	0x34 = {"bool", 16},
	0x40 = {"float", 4},
	0x41 = {"double", 8},
	0x42 = {"long double", 10},
	0x43 = {"long double", 16},
	0x44 = {"float", 6},
	0x45 = {"float", 4},
	0x46 = {"float", 2},
	0x50 = {"float _Complex", 4},
	0x51 = {"double _Complex", 8},
	0x52 = {"long double _Complex", 10},
	0x53 = {"long double _Complex", 16},
	0x54 = {"float _Complex", 6},
	0x55 = {"float _Complex", 4},
	0x56 = {"float _Complex", 2},
	0x68 = {"int8_t", 1},
	0x69 = {"uint8_t", 1},
	0x70 = {"char", 1},
	0x71 = {"wchar_t", 4},
	0x72 = {"int16_t", 2},
	0x73 = {"uint16_t", 2},
	0x74 = {"int32_t", 4},
	0x75 = {"uint32_t", 4},
	0x76 = {"int64_t", 8},
	0x77 = {"uint64_t", 8},
	0x78 = {"int128_t", 16},
	0x79 = {"uint128_t", 16},
	0x7a = {"char16_t", 2},
	0x7b = {"char32_t", 4},
}

// The sizes of pointers by TpiSimpleTypeMode. Mode 0 is no pointer, and the
// modes which do not exist keep the size of the basic type.
@(rodata, private = "file")
pointer_sizes := [16]u32 {
	1 = 2,
	2 = 4,
	3 = 4,
	4 = 4,
	5 = 4,
	6 = 8,
	7 = 16,
}

// Create the simple type and add it to the stream. The lowest byte of its index
// is the basic type and the next four bits are the mode.
@(private = "file")
add_simple_type :: proc "contextless" (stream: ^Pdb_Tpi_Stream, index: u32) -> ^Pdb_Type {
	kind := simple_kinds[index & 0xff]
	if kind.name == nil {
		kind.name = "unknown_t"
	}
	mode := index >> 8 & 0xf
	size := pointer_sizes[mode]

	type := (^Pdb_Type)(util.calloc(1, size_of(Pdb_Type)))
	simple := (^Pdb_Simple_Type)(util.calloc(1, size_of(Pdb_Simple_Type)))
	name := util.rz_str_dup(kind.name) if mode == 0 else util.rz_str_newf("%s *", kind.name)
	if type == nil || simple == nil || name == nil {
		log_error("Error allocating memory.\n", #procedure)
		util.free(type)
		util.free(simple)
		util.free(rawptr(name))
		return nil
	}
	simple^ = {size if size != 0 else kind.size, name}
	type.leaf = .Simple_Type
	type.kind = .Simple_Type
	type.index = index
	type.data = simple
	pdb_insert_type(stream, type)
	return type
}

// Returns nil if there is no such type. Simple types are created when they are
// used for the first time.
@(export)
rz_bin_pdb_get_type_by_index :: proc "c" (stream: ^Pdb_Tpi_Stream, index: u32) -> ^Pdb_Type {
	if !util.precondition(stream != nil) || index == 0 {
		return nil
	}
	wanted := index
	node := util.rz_rbtree_find(stream.types, &wanted, compare_index, nil)
	if node != nil {
		return type_of_node(node)
	}
	return add_simple_type(stream, index) if index < stream.header.type_index_begin else nil
}

// Returns a constant string, or nil if the convention has no name.
@(export)
rz_bin_pdb_calling_convention_as_string :: proc "c" (convention: Pdb_Calling_Convention) -> cstring {
	#partial switch convention {
	case .Near_C, .Far_C:
		return "__cdecl"
	case .Near_Pascal, .Far_Pascal:
		return "__pascal"
	case .Near_Fast, .Far_Fast:
		return "__fastcall"
	case .Near_Std, .Far_Std:
		return "__stdcall"
	case .Near_Sys, .Far_Sys:
		return "__syscall"
	case .This_Call:
		return "__thiscall"
	case .Near_Vec:
		return "__vectorcall"
	}
	return nil
}

// Whether type is only declared. It must be a class, a union or an enum.
@(export)
rz_bin_pdb_type_is_fwdref :: proc "c" (type: ^Pdb_Type) -> c.bool {
	if !util.precondition(type != nil) || type.data == nil {
		return false
	}
	#partial switch type.kind {
	case .Union:
		return c.bool((^Pdb_Union_Type)(type.data).property.fwdref)
	case .Class:
		return c.bool((^Pdb_Class_Type)(type.data).property.fwdref)
	case .Enum:
		return c.bool((^Pdb_Enum_Type)(type.data).property.fwdref)
	}
	util.warn_if_reached()
	return false
}

// Returns the vector of ^Pdb_Type which belongs to type, or nil.
@(export)
rz_bin_pdb_get_type_members :: proc "c" (stream: ^Pdb_Tpi_Stream, type: ^Pdb_Type) -> ^util.Pointer_Vector {
	if !util.precondition(type != nil) || type.data == nil {
		return nil
	}
	list: ^Pdb_Type
	#partial switch type.kind {
	case .Field_List:
		list = type
	case .Union:
		list = rz_bin_pdb_get_type_by_index(stream, (^Pdb_Union_Type)(type.data).field_list)
	case .Class:
		list = rz_bin_pdb_get_type_by_index(stream, (^Pdb_Class_Type)(type.data).field_list)
	case .Enum:
		list = rz_bin_pdb_get_type_by_index(stream, (^Pdb_Enum_Type)(type.data).field_list)
	}
	if list == nil || list.kind != .Field_List || list.data == nil {
		return nil
	}
	return (^Pdb_Field_List_Type)(list.data).members
}

// Returns the name which belongs to type, or nil.
@(export)
rz_bin_pdb_get_type_name :: proc "c" (type: ^Pdb_Type) -> [^]u8 {
	if !util.precondition(type != nil) || type.data == nil {
		return nil
	}
	#partial switch type.kind {
	case .Member:
		return (^Pdb_Member_Type)(type.data).name
	case .Static_Member:
		return (^Pdb_Static_Member_Type)(type.data).name
	case .One_Method:
		return (^Pdb_One_Method_Type)(type.data).name
	case .Method:
		return (^Pdb_Method_Type)(type.data).name
	case .Nested_Type:
		return (^Pdb_Nested_Type)(type.data).name
	case .Enum:
		return (^Pdb_Enum_Type)(type.data).name
	case .Enumerate:
		return (^Pdb_Enumerate_Type)(type.data).name
	case .Class:
		return (^Pdb_Class_Type)(type.data).name
	case .Union:
		return (^Pdb_Union_Type)(type.data).name
	case .Simple_Type:
		return ([^]u8)((^Pdb_Simple_Type)(type.data).name)
	}
	return nil
}

@(private = "file")
variant_value :: proc "contextless" (value: ^Pdb_Variant) -> u64 {
	switch value.tag {
	case .U64:
		return value.u64
	case .U32:
		return u64(value.u32)
	case .U16:
		return u64(value.u16)
	case .U8:
		return u64(value.u8)
	case .I64:
		return u64(value.i64)
	case .I32:
		return u64(value.i32)
	case .I16:
		return u64(value.i16)
	case .I8:
		return u64(value.i8)
	}
	return max(u64)
}

// Returns the number of type: the value of an enumerator, the offset of a
// member, the size of a class or union, the count of elements of an array, the
// offset of a method in the table, or the index of the continued field list.
@(export)
rz_bin_pdb_get_type_val :: proc "c" (type: ^Pdb_Type) -> u64 {
	if !util.precondition(type != nil) {
		return max(u64)
	}
	if type.data == nil {
		return 0
	}
	#partial switch type.kind {
	case .One_Method:
		return u64((^Pdb_One_Method_Type)(type.data).offset_in_vtable)
	case .Member:
		return (^Pdb_Member_Type)(type.data).offset
	case .Enumerate:
		return variant_value(&(^Pdb_Enumerate_Type)(type.data).value)
	case .Class:
		return (^Pdb_Class_Type)(type.data).size
	case .Union:
		return (^Pdb_Union_Type)(type.data).size
	case .Index:
		return u64((^Pdb_Index_Type)(type.data).index)
	case .Array:
		dimensions := &(^Pdb_Array_Type)(type.data).dimensions
		count: u64
		for dimension in ([^]u32)(dimensions.a)[:dimensions.len] {
			count = u64(dimension) if count == 0 else count * u64(dimension)
		}
		return count
	}
	util.warn_if_reached()
	return 0
}
