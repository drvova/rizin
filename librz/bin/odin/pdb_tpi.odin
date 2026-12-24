// SPDX-FileCopyrightText: 2014 inisider <inisider@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// The parser of the records in the TPI stream, which describe the types.
package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

@(private = "file")
TPI_STREAM :: 2

// Bytes from here on are padding, whose lower bits are the distance to the next
// element of a field list.
@(private = "file")
PADDING :: 0xf0

// Mirrors the numeric leaves in tpi.h. Smaller numbers are stored directly.
@(private = "file")
Numeric :: enum u16 {
	I8  = 0x8000,
	I16 = 0x8001,
	U16 = 0x8002,
	I32 = 0x8003,
	U32 = 0x8004,
	I64 = 0x8009,
	U64 = 0x800a,
}
@(private = "file")
FIRST_NUMERIC :: 0x8000

@(private = "file")
warn_unless :: proc "contextless" (ok: bool, expression := #caller_expression(ok), location := #caller_location) {
	if ok {
		return
	}
	util.rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: runtime check failed: (%.*s)\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
		c.int(len(expression)),
		raw_data(expression),
	)
}

@(private = "file")
skip_padding :: proc "contextless" (r: ^Pdb_Reader) {
	for !pdb_at_end(r) && r.data[r.offset] > PADDING {
		r.offset += int(r.data[r.offset] & 0x0f)
	}
}

@(private = "file")
read_name :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, name: ^[^]u8) -> bool {
	return pdb_read_pascal_string(r, name) if leaf < .St_Max else pdb_read_string(r, name)
}

// Read a number which is stored with the type T.
@(private = "file")
read_as :: proc "contextless" (r: ^Pdb_Reader, $T: typeid, value: ^$V) -> bool {
	stored: T
	pdb_read(r, &stored) or_return
	value^ = V(stored)
	return true
}

// Only accepts unsigned numbers, but the leaf for 8 bits is the signed one.
@(private = "file")
read_unsigned :: proc "contextless" (r: ^Pdb_Reader, value: ^u64) -> bool {
	leaf: u16
	pdb_read(r, &leaf) or_return
	if leaf < FIRST_NUMERIC {
		value^ = u64(leaf)
		return true
	}
	#partial switch Numeric(leaf) {
	case .I8:
		return read_as(r, u8, value)
	case .U16:
		return read_as(r, u16, value)
	case .U32:
		return read_as(r, u32, value)
	case .U64:
		return pdb_read(r, value)
	}
	return false
}

@(private = "file")
read_variant :: proc "contextless" (r: ^Pdb_Reader, value: ^Pdb_Variant) -> bool {
	leaf: u16
	pdb_read(r, &leaf) or_return
	if leaf < FIRST_NUMERIC {
		value.tag = .U16
		value.u16 = leaf
		return true
	}
	switch Numeric(leaf) {
	case .I8:
		value.tag = .I8
		return pdb_read(r, &value.i8)
	case .I16:
		value.tag = .I16
		return pdb_read(r, &value.i16)
	case .U16:
		value.tag = .U16
		return pdb_read(r, &value.u16)
	case .I32:
		value.tag = .I32
		return pdb_read(r, &value.i32)
	case .U32:
		value.tag = .U32
		return pdb_read(r, &value.u32)
	case .I64:
		value.tag = .I64
		return pdb_read(r, &value.i64)
	case .U64:
		value.tag = .U64
		return pdb_read(r, &value.u64)
	}
	return false
}

@(private = "file")
read_field_attributes :: proc "contextless" (r: ^Pdb_Reader, attributes: ^Pdb_Field_Attributes) -> bool {
	pdb_read(r, attributes) or_return
	attributes.unused = 0
	return true
}

@(private = "file")
introduces_virtual :: proc "contextless" (attributes: Pdb_Field_Attributes) -> bool {
	return attributes.property == .Intro_Virtual || attributes.property == .Pure_Intro_Virtual
}

@(private = "file")
read_function_attributes :: proc "contextless" (r: ^Pdb_Reader, attributes: ^Pdb_Function_Attributes) -> bool {
	convention: u8
	if !pdb_read(r, &convention) || !pdb_read(r, &attributes.flags) {
		return false
	}
	attributes.calling_convention = Pdb_Calling_Convention(convention)
	attributes.flags.unused = 0
	return true
}

// The unique name, which follows the regular one, is optional.
@(private = "file")
read_names :: proc "contextless" (
	r: ^Pdb_Reader,
	leaf: Pdb_Leaf,
	property: Pdb_Property,
	name, mangled_name: ^[^]u8,
) -> bool {
	return read_name(r, leaf, name) && (!property.has_unique_name || read_name(r, leaf, mangled_name))
}

@(private = "file")
parse_enumerate :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, enumerate: ^Pdb_Enumerate_Type) -> bool {
	return(
		read_field_attributes(r, &enumerate.attributes) &&
		read_variant(r, &enumerate.value) &&
		read_name(r, leaf, &enumerate.name) \
	)
}

@(private = "file")
parse_index :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, index: ^Pdb_Index_Type) -> bool {
	if !pdb_read(r, &index.pad) || !pdb_read(r, &index.index) {
		return false
	}
	warn_unless(index.pad == 0)
	index.leaf = leaf
	return true
}

@(private = "file")
parse_nested_type :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, nested: ^Pdb_Nested_Type) -> bool {
	#partial switch leaf {
	case .Nested_Type_Ex, .Nested_Type_Ex_St:
		read_field_attributes(r, &nested.attributes) or_return
	case:
		padding: u16
		pdb_read(r, &padding) or_return
	}
	return pdb_read(r, &nested.index) && read_name(r, leaf, &nested.name)
}

@(private = "file")
parse_vfunc_table :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, table: ^Pdb_Vfunc_Table_Type) -> bool {
	if !pdb_read(r, &table.pad) || !pdb_read(r, &table.index) {
		return false
	}
	warn_unless(table.pad == 0)
	return true
}

@(private = "file")
parse_method :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, method: ^Pdb_Method_Type) -> bool {
	return pdb_read(r, &method.count) && pdb_read(r, &method.method_list) && read_name(r, leaf, &method.name)
}

@(private = "file")
parse_member :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, member: ^Pdb_Member_Type) -> bool {
	return(
		read_field_attributes(r, &member.attributes) &&
		pdb_read(r, &member.field_type) &&
		read_unsigned(r, &member.offset) &&
		read_name(r, leaf, &member.name) \
	)
}

@(private = "file")
parse_static_member :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, member: ^Pdb_Static_Member_Type) -> bool {
	return(
		read_field_attributes(r, &member.attributes) &&
		pdb_read(r, &member.field_type) &&
		read_name(r, leaf, &member.name) \
	)
}

@(private = "file")
parse_one_method :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, method: ^Pdb_One_Method_Type) -> bool {
	return(
		read_field_attributes(r, &method.attributes) &&
		pdb_read(r, &method.index) &&
		(!introduces_virtual(method.attributes) || pdb_read(r, &method.offset_in_vtable)) &&
		read_name(r, leaf, &method.name) \
	)
}

@(private = "file")
parse_base_class :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, class: ^Pdb_Base_Class_Type) -> bool {
	class.kind = .Interface if leaf == .Base_Interface else .Class
	return(
		read_field_attributes(r, &class.attributes) &&
		pdb_read(r, &class.index) &&
		read_unsigned(r, &class.offset) \
	)
}

@(private = "file")
parse_virtual_base_class :: proc "contextless" (
	r: ^Pdb_Reader,
	_: Pdb_Leaf,
	class: ^Pdb_Virtual_Base_Class_Type,
) -> bool {
	return(
		read_field_attributes(r, &class.attributes) &&
		pdb_read(r, &class.direct_base) &&
		pdb_read(r, &class.base_pointer) &&
		read_unsigned(r, &class.base_pointer_offset) &&
		read_unsigned(r, &class.base_offset_from_vbtable) \
	)
}

@(private = "file")
parse_field_list :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, list: ^Pdb_Field_List_Type) -> bool {
	list.members = util.rz_pvector_new(pdb_free_type)
	if list.members == nil {
		return false
	}
	for !pdb_at_end(r) {
		leaf: Pdb_Leaf
		// A list has no list as a member, which would be parsed recursively.
		if !pdb_read(r, &leaf) || leaf == .Field_List {
			return false
		}
		member := parse_type(r, leaf, 0, 0)
		if member == nil {
			return false
		}
		skip_padding(r)
		if util.rz_vector_push(&list.members.v, &member) == nil {
			pdb_free_type(member)
			return false
		}
	}
	return true
}

@(private = "file")
parse_enum :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, enumeration: ^Pdb_Enum_Type) -> bool {
	return(
		pdb_read(r, &enumeration.count) &&
		pdb_read(r, &enumeration.property) &&
		pdb_read(r, &enumeration.utype) &&
		pdb_read(r, &enumeration.field_list) &&
		read_names(r, leaf, enumeration.property, &enumeration.name, &enumeration.mangled_name) \
	)
}

@(private = "file")
parse_class :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, class: ^Pdb_Class_Type) -> bool {
	#partial switch leaf {
	case .Structure, .Structure_St, .Structure_19:
		class.kind = .Struct
	case .Interface, .Interface_19:
		class.kind = .Interface
	}
	#partial switch leaf {
	case .Class_19, .Structure_19, .Interface_19:
		property: u32
		pdb_read(r, &property) or_return
		class.property = transmute(Pdb_Property)u16(property)
		pdb_read(r, &class.field_list) or_return
		pdb_read(r, &class.derived) or_return
		pdb_read(r, &class.vshape) or_return
		pdb_read(r, &class.count) or_return
	case:
		pdb_read(r, &class.count) or_return
		pdb_read(r, &class.property) or_return
		pdb_read(r, &class.field_list) or_return
		pdb_read(r, &class.derived) or_return
		pdb_read(r, &class.vshape) or_return
	}
	return(
		read_unsigned(r, &class.size) &&
		read_names(r, leaf, class.property, &class.name, &class.mangled_name) \
	)
}

@(private = "file")
parse_union :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, union_type: ^Pdb_Union_Type) -> bool {
	if leaf == .Union_19 {
		property: u32
		pdb_read(r, &property) or_return
		union_type.property = transmute(Pdb_Property)u16(property)
		pdb_read(r, &union_type.field_list) or_return
		pdb_read(r, &union_type.count) or_return
	} else {
		pdb_read(r, &union_type.count) or_return
		pdb_read(r, &union_type.property) or_return
		pdb_read(r, &union_type.field_list) or_return
	}
	return(
		read_unsigned(r, &union_type.size) &&
		read_names(r, leaf, union_type.property, &union_type.name, &union_type.mangled_name) \
	)
}

@(private = "file")
parse_pointer :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, pointer: ^Pdb_Pointer_Type) -> bool {
	if !pdb_read(r, &pointer.utype) || !pdb_read(r, &pointer.attributes) {
		return false
	}
	#partial switch pointer.attributes.mode {
	case .Member, .Member_Function:
		return pdb_read(r, &pointer.containing_class)
	}
	return true
}

@(private = "file")
parse_array :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, array: ^Pdb_Array_Type) -> bool {
	if !pdb_read(r, &array.element_type) || !pdb_read(r, &array.index_type) {
		return false
	}
	if leaf == .Strided_Array {
		pdb_read(r, &array.stride) or_return
	}
	util.rz_vector_init(&array.dimensions, size_of(u32), nil, nil)
	for {
		dimension: u64
		read_unsigned(r, &dimension) or_return
		warn_unless(dimension <= u64(max(u32)))
		value := u32(dimension)
		util.rz_vector_push(&array.dimensions, &value)
		warn_unless(!pdb_at_end(r))
		// The empty name ends the dimensions.
		if pdb_at_end(r) || r.data[r.offset] == 0 {
			r.offset += 1
			break
		}
	}
	skip_padding(r)
	warn_unless(pdb_at_end(r))
	return true
}

@(private = "file")
parse_modifier :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, modifier: ^Pdb_Modifier_Type) -> bool {
	if !pdb_read(r, &modifier.modified_type) || !pdb_read(r, &modifier.modifier) {
		return false
	}
	modifier.modifier.unused = 0
	return true
}

@(private = "file")
parse_arglist :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, arglist: ^Pdb_Arglist_Type) -> bool {
	pdb_read(r, &arglist.count) or_return
	if arglist.count == 0 {
		return true
	}
	if int(arglist.count) > (len(r.data) - r.offset) / size_of(u32) {
		return false
	}
	arglist.types = ([^]u32)(util.malloc(c.size_t(arglist.count) * size_of(u32)))
	if arglist.types == nil {
		return false
	}
	for &type in arglist.types[:arglist.count] {
		pdb_read(r, &type) or_return
	}
	return true
}

@(private = "file")
parse_member_function :: proc "contextless" (
	r: ^Pdb_Reader,
	_: Pdb_Leaf,
	function: ^Pdb_Member_Function_Type,
) -> bool {
	return(
		pdb_read(r, &function.return_type) &&
		pdb_read(r, &function.class_type) &&
		pdb_read(r, &function.this_type) &&
		read_function_attributes(r, &function.attributes) &&
		pdb_read(r, &function.parameter_count) &&
		pdb_read(r, &function.arglist) &&
		pdb_read(r, &function.this_adjust) \
	)
}

@(private = "file")
parse_procedure :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, procedure: ^Pdb_Procedure_Type) -> bool {
	return(
		pdb_read(r, &procedure.return_type) &&
		read_function_attributes(r, &procedure.attributes) &&
		pdb_read(r, &procedure.parameter_count) &&
		pdb_read(r, &procedure.arglist) \
	)
}

@(private = "file")
parse_method_list :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, list: ^Pdb_Method_List_Type) -> bool {
	util.rz_pvector_init(&list.members, util.free)
	for !pdb_at_end(r) {
		parsed: Pdb_Method_List_Member
		read_field_attributes(r, &parsed.attributes) or_return
		pdb_read(r, &parsed.pad) or_return
		pdb_read(r, &parsed.type) or_return
		if introduces_virtual(parsed.attributes) {
			pdb_read(r, &parsed.optional_offset) or_return
		}
		member := (^Pdb_Method_List_Member)(util.malloc(size_of(Pdb_Method_List_Member)))
		if member == nil {
			return false
		}
		member^ = parsed
		if util.rz_vector_push(&list.members.v, &member) == nil {
			util.free(member)
			return false
		}
	}
	return true
}

@(private = "file")
parse_bitfield :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, bitfield: ^Pdb_Bitfield_Type) -> bool {
	return pdb_read(r, &bitfield.base_type) && pdb_read(r, &bitfield.length) && pdb_read(r, &bitfield.position)
}

@(private = "file")
parse_vtable_shape :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, shape: ^Pdb_Vtable_Shape_Type) -> bool {
	pdb_read(r, &shape.count) or_return
	util.rz_vector_init(&shape.descriptors, size_of(u8), nil, nil)
	// Two descriptors per byte, the lower half first.
	pair: u8
	for i in 0 ..< shape.count {
		if i % 2 == 0 {
			pdb_read(r, &pair) or_return
		}
		descriptor := pair & 0x0f if i % 2 == 0 else pair >> 4
		if util.rz_vector_push(&shape.descriptors, &descriptor) == nil {
			return false
		}
	}
	return true
}

@(private = "file")
parse_vftable :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, table: ^Pdb_Vftable_Type) -> bool {
	names_length: u64
	if !pdb_read(r, &table.complete_class) ||
	   !pdb_read(r, &table.override_vftable) ||
	   !pdb_read(r, &table.vfptr_offset) ||
	   !read_unsigned(r, &names_length) {
		return false
	}
	util.rz_pvector_init(&table.method_names, util.free)
	for !pdb_at_end(r) && r.data[r.offset] < PADDING {
		name: [^]u8
		read_name(r, leaf, &name) or_return
		if util.rz_vector_push(&table.method_names.v, &name) == nil {
			util.free(name)
			return false
		}
	}
	return true
}

@(private = "file")
parse_label :: proc "contextless" (r: ^Pdb_Reader, _: Pdb_Leaf, label: ^Pdb_Label_Type) -> bool {
	return pdb_read(r, &label.mode)
}

// Returns .Invalid and nil if parse fails.
@(private = "file")
parse_record :: proc "contextless" (
	r: ^Pdb_Reader,
	leaf: Pdb_Leaf,
	kind: Pdb_Type_Kind,
	parse: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, record: ^$T) -> bool,
) -> (
	Pdb_Type_Kind,
	rawptr,
) {
	record := (^T)(util.calloc(1, size_of(T)))
	if record == nil {
		return .Invalid, nil
	}
	if !parse(r, leaf, record) {
		util.warn_if_reached()
		pdb_free_type_data(kind, record)
		return .Invalid, nil
	}
	return kind, record
}

@(private = "file")
parse_data :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, index: u32) -> (Pdb_Type_Kind, rawptr) {
	#partial switch leaf {
	case .Field_List:
		return parse_record(r, leaf, .Field_List, parse_field_list)
	case .Enum, .Enum_St:
		return parse_record(r, leaf, .Enum, parse_enum)
	case .Enumerate, .Enumerate_St:
		return parse_record(r, leaf, .Enumerate, parse_enumerate)
	case .Class, .Class_St, .Class_19, .Structure, .Structure_St, .Structure_19, .Interface, .Interface_19:
		return parse_record(r, leaf, .Class, parse_class)
	case .Pointer:
		return parse_record(r, leaf, .Pointer, parse_pointer)
	case .Array, .Array_St, .Strided_Array:
		return parse_record(r, leaf, .Array, parse_array)
	case .Modifier:
		return parse_record(r, leaf, .Modifier, parse_modifier)
	case .Arglist:
		return parse_record(r, leaf, .Arglist, parse_arglist)
	case .Member_Function:
		return parse_record(r, leaf, .Member_Function, parse_member_function)
	case .Method_List:
		return parse_record(r, leaf, .Method_List, parse_method_list)
	case .Procedure:
		return parse_record(r, leaf, .Procedure, parse_procedure)
	case .Union, .Union_St, .Union_19:
		return parse_record(r, leaf, .Union, parse_union)
	case .Bitfield:
		return parse_record(r, leaf, .Bitfield, parse_bitfield)
	case .Vtable_Shape:
		return parse_record(r, leaf, .Vtable_Shape, parse_vtable_shape)
	case .Vftable:
		return parse_record(r, leaf, .Vftable, parse_vftable)
	case .Label:
		return parse_record(r, leaf, .Label, parse_label)
	case .Nested_Type, .Nested_Type_St, .Nested_Type_Ex, .Nested_Type_Ex_St:
		return parse_record(r, leaf, .Nested_Type, parse_nested_type)
	case .Member, .Member_St:
		return parse_record(r, leaf, .Member, parse_member)
	case .Method, .Method_St:
		return parse_record(r, leaf, .Method, parse_method)
	case .One_Method, .One_Method_St:
		return parse_record(r, leaf, .One_Method, parse_one_method)
	case .Base_Class, .Base_Interface:
		return parse_record(r, leaf, .Base_Class, parse_base_class)
	case .Vfunc_Table:
		return parse_record(r, leaf, .Vfunc_Table, parse_vfunc_table)
	case .Static_Member, .Static_Member_St:
		return parse_record(r, leaf, .Static_Member, parse_static_member)
	case .Virtual_Base_Class, .Indirect_Base_Class:
		return parse_record(r, leaf, .Virtual_Base_Class, parse_virtual_base_class)
	case .Index:
		return parse_record(r, leaf, .Index, parse_index)
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"%s: 0x%x: unsupported leaf type: 0x%x\n",
			cstring("RzPdbTpiType_from_buf"),
			index,
			c.uint(leaf),
		)
	}
	return .Invalid, nil
}

// Parse a record whose leaf was read already. The length is 0 for the members of
// field lists, for which the result is nil if they are malformed or unknown.
// Other records have the kind .Invalid then, so that all indices are in use.
@(private = "file")
parse_type :: proc "contextless" (r: ^Pdb_Reader, leaf: Pdb_Leaf, index: u32, length: u16) -> ^Pdb_Type {
	kind, data := parse_data(r, leaf, index)
	if data == nil && length == 0 {
		util.warn_if_reached()
		return nil
	}
	type := (^Pdb_Type)(util.calloc(1, size_of(Pdb_Type)))
	if type == nil {
		util.warn_if_reached()
		pdb_free_type_data(kind, data)
		return nil
	}
	type.index = index
	type.length = length
	type.leaf = leaf
	type.kind = kind
	type.data = data
	return type
}

@(private = "file")
parse_header :: proc "contextless" (r: ^Pdb_Reader, header: ^Pdb_Tpi_Header) -> bool {
	return(
		pdb_read(r, &header.version) &&
		pdb_read(r, &header.header_size) &&
		pdb_read(r, &header.type_index_begin) &&
		pdb_read(r, &header.type_index_end) &&
		pdb_read(r, &header.type_record_bytes) &&
		pdb_read(r, &header.hash_stream_index) &&
		pdb_read(r, &header.hash_aux_stream_index) &&
		pdb_read(r, &header.hash_key_size) &&
		pdb_read(r, &header.hash_bucket_count) &&
		pdb_read(r, &header.hash_value_buffer_offset) &&
		pdb_read(r, &header.hash_value_buffer_length) &&
		pdb_read(r, &header.index_offset_buffer_offset) &&
		pdb_read(r, &header.index_offset_buffer_length) &&
		pdb_read(r, &header.hash_adj_buffer_offset) &&
		pdb_read(r, &header.hash_adj_buffer_length) \
	)
}

pdb_parse_tpi_stream :: proc "contextless" (pdb: ^Pdb, stream: ^Pdb_Stream) -> bool {
	if stream.index != TPI_STREAM {
		log_error("Error TPI stream index.\n", #procedure)
		return false
	}
	tpi := (^Pdb_Tpi_Stream)(util.calloc(1, size_of(Pdb_Tpi_Stream)))
	if tpi == nil {
		log_error("Error allocating memory.\n", #procedure)
		return false
	}
	pdb.tpi = tpi
	r := pdb_open_stream(stream)
	parse_header(&r, &tpi.header) or_return
	if tpi.header.header_size != size_of(Pdb_Tpi_Header) {
		log_error("Corrupted TPI stream.\n", #procedure)
		return false
	}
	for index in tpi.header.type_index_begin ..< tpi.header.type_index_end {
		length: u16
		pdb_read(&r, &length) or_return
		if length == 0 {
			return false
		}
		record := pdb_take(&r, int(length))
		leaf: Pdb_Leaf
		type := parse_type(&record, leaf, index, length) if pdb_read(&record, &leaf) else nil
		if type == nil {
			util.warn_if_reached()
			return false
		}
		pdb_insert_type(tpi, type)
	}
	pdb_close_stream(stream, r)
	return true
}
