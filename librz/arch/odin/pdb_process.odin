// SPDX-FileCopyrightText: 2020 HoundThe <cgkajm@gmail.com>
// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// Converts the types of a PDB to base types and callables in the type database.
package rz_arch

import binary "rz:bin/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Deepest nesting of types which is followed, damaged files can have any depth.
@(private = "file")
PDB_MAX_DEPTH :: 256

// A type which is being parsed.
@(private = "file")
Pdb_Frame :: struct {
	type:  ^binary.Pdb_Type,
	// The type which refers to it.
	outer: ^Pdb_Frame,
	depth: int,
}

@(private = "file")
Pdb_Import :: struct {
	typedb: ^types.Type_DB,
	stream: ^binary.Pdb_Tpi_Stream,
	// The innermost type which is being parsed.
	frame:  ^Pdb_Frame,
}

@(private = "file")
pdb_name :: #force_inline proc "contextless" (type: ^binary.Pdb_Type) -> cstring {
	return cstring(binary.rz_bin_pdb_get_type_name(type))
}

// Returns an owned string.
@(private = "file")
pdb_name_of_index :: proc "contextless" (index: u32) -> cstring {
	return util.rz_str_newf("type_0x%x", index)
}

// Returns the owned name of a type in the database.
@(private = "file")
pdb_database_name :: proc "contextless" (type: ^binary.Pdb_Type) -> cstring {
	name := pdb_name(type)
	switch string(name) {
	case "<unnamed-tag>", "<anonymous-tag>":
		return pdb_name_of_index(type.index)
	}
	return util.rz_str_dup(name) if name != nil else pdb_name_of_index(type.index)
}

// The parsers of types return an owned type, or nil if it is malformed. The name is the
// one of the member with the type, or nil. Functions get it.
@(private = "file")
pdb_parse_index :: #force_inline proc "contextless" (
	im: ^Pdb_Import,
	index: u32,
	name: cstring = nil,
) -> ^types.Type {
	type := binary.rz_bin_pdb_get_type_by_index(im.stream, index)
	return pdb_parse_type(im, type, name) if type != nil else nil
}

@(private = "file")
pdb_parse_simple_type :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> ^types.Type {
	name := (^binary.Pdb_Simple_Type)(type.data).name
	message: cstring
	result := types.rz_type_parse_string_single(im.typedb.parser, name, &message)
	if message != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"pdb_simple_type_parse : Error parsing complex type member \"%s\" type:\n%s\n",
			name,
			message,
		)
		util.free(rawptr(message))
	}
	return result
}

@(private = "file")
pdb_parse_array :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> ^types.Type {
	element := pdb_parse_index(im, (^binary.Pdb_Array_Type)(type.data).element_type)
	if element == nil {
		return nil
	}
	result := (^types.Type)(util.calloc(1, size_of(types.Type)))
	if result == nil {
		types.rz_type_free(element)
		return nil
	}
	result.kind = .Array
	result.array.type = element
	result.array.count = binary.rz_bin_pdb_get_type_val(type)
	return result
}

@(private = "file")
pdb_parse_modifier :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> ^types.Type {
	modifier := (^binary.Pdb_Modifier_Type)(type.data)
	result := pdb_parse_index(im, modifier.modified_type)
	if result != nil && modifier.modifier.is_const {
		#partial switch result.kind {
		case .Identifier:
			result.identifier.is_const = true
		case .Pointer:
			result.pointer.is_const = true
		}
	}
	return result
}

@(private = "file")
pdb_parse_pointer :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type, name: cstring) -> ^types.Type {
	target := pdb_parse_index(im, (^binary.Pdb_Pointer_Type)(type.data).utype, name)
	if target == nil {
		return nil
	}
	result := types.rz_type_pointer_of_type(im.typedb, target, false)
	if result == nil {
		types.rz_type_free(target)
	}
	return result
}

@(private = "file")
pdb_add_arguments :: proc "contextless" (im: ^Pdb_Import, index: u32, callable: ^types.Callable) {
	list := binary.rz_bin_pdb_get_type_by_index(im.stream, index)
	if list == nil || list.kind != .Arglist {
		return
	}
	arglist := (^binary.Pdb_Arglist_Type)(list.data)
	for argument, position in arglist.types[:arglist.count] {
		type := pdb_parse_index(im, argument)
		if type == nil {
			continue
		}
		name := util.rz_str_newf("arg%d", i32(position))
		types.rz_type_callable_arg_add(callable, types.rz_type_callable_arg_new(im.typedb, name, type))
		util.free(rawptr(name))
	}
}

@(private = "file")
pdb_callable_type :: proc "contextless" (im: ^Pdb_Import, name: cstring) -> ^types.Type {
	callable := types.rz_type_func_get(im.typedb, name)
	return types.rz_type_callable(callable) if callable != nil else nil
}

// Parses a function type and saves its callable. The first callable with a name stays in
// the database, so an already parsed type does not need its arguments again: they can
// be functions with arguments themselves. Without a name there is no result, but the
// types which the function uses are saved.
@(private = "file")
pdb_parse_callable :: proc "contextless" (
	im: ^Pdb_Import,
	type: ^binary.Pdb_Type,
	name, callable_name: cstring,
	return_type, arglist: u32,
	convention: binary.Pdb_Calling_Convention,
) -> ^types.Type {
	if type.parsed {
		known := pdb_callable_type(im, callable_name) if callable_name != nil else nil
		if known != nil || callable_name == nil {
			return known
		}
	}
	callable := types.rz_type_callable_new(callable_name)
	if callable == nil {
		return nil
	}
	callable.cc = binary.rz_bin_pdb_calling_convention_as_string(convention)
	if binary.rz_bin_pdb_get_type_by_index(im.stream, return_type) != nil {
		callable.ret = pdb_parse_index(im, return_type, name)
		if callable.ret == nil {
			callable.flags += {.Noret}
		}
	}
	pdb_add_arguments(im, arglist, callable)
	type.parsed = true
	if callable_name != nil && types.rz_type_func_save(im.typedb, callable) {
		return types.rz_type_callable(callable)
	}
	types.rz_type_callable_free(callable)
	return pdb_callable_type(im, callable_name) if callable_name != nil else nil
}

@(private = "file")
pdb_parse_procedure :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type, name: cstring) -> ^types.Type {
	procedure := (^binary.Pdb_Procedure_Type)(type.data)
	own_name: cstring
	if name == nil {
		own_name = pdb_name_of_index(type.index)
	}
	result := pdb_parse_callable(
		im,
		type,
		name,
		name if name != nil else own_name,
		procedure.return_type,
		procedure.arglist,
		procedure.attributes.calling_convention,
	)
	util.free(rawptr(own_name))
	return result
}

@(private = "file")
pdb_parse_member_function :: proc "contextless" (
	im: ^Pdb_Import,
	type: ^binary.Pdb_Type,
	name: cstring,
) -> ^types.Type {
	function := (^binary.Pdb_Member_Function_Type)(type.data)
	return pdb_parse_callable(
		im,
		type,
		name,
		name,
		function.return_type,
		function.arglist,
		function.attributes.calling_convention,
	)
}

@(private = "file")
pdb_identifier :: proc "contextless" (kind: types.Identifier_Kind, name: cstring) -> ^types.Type {
	type := (^types.Type)(util.calloc(1, size_of(types.Type)))
	if type == nil {
		util.free(rawptr(name))
		return nil
	}
	type.kind = .Identifier
	type.identifier.kind = kind
	type.identifier.name = name
	return type
}

@(private = "file")
pdb_parse_nested_type :: proc "contextless" (im: ^Pdb_Import, nested: ^binary.Pdb_Nested_Type) -> ^types.Type {
	type := binary.rz_bin_pdb_get_type_by_index(im.stream, nested.index)
	if type == nil {
		return nil
	}
	if name := pdb_name(type); name != nil {
		if known := types.rz_type_db_get_base_type(im.typedb, name); known != nil {
			if util.str_is_empty(known.name) {
				return nil
			}
			return pdb_identifier(debug_identifier_kind(known.kind), util.rz_str_dup(known.name))
		}
	}
	return pdb_parse_type(im, type, nil)
}

// Returns a member of a class or union, which the caller owns. What has no
// representation is left out: base classes, tables and overloaded methods.
@(private = "file")
pdb_parse_member :: proc "contextless" (
	im: ^Pdb_Import,
	field: ^binary.Pdb_Type,
	of_union: bool,
) -> (
	member: types.Member,
	ok: bool,
) {
	is_expected: bool
	#partial switch field.kind {
	case .One_Method, .Member, .Nested_Type:
		is_expected = true
	case .Static_Member, .Virtual_Base_Class, .Base_Class, .Method, .Vfunc_Table:
		is_expected = !of_union
	}
	if !is_expected {
		util.warn_if_reached()
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"%s : unsupported leaf type 0x%x\n",
			cstring("union_member_parse") if of_union else cstring("class_member_parse"),
			u32(field.leaf),
		)
		return {}, false
	}

	name := pdb_name(field)
	#partial switch field.kind {
	case .One_Method:
		method := binary.rz_bin_pdb_get_type_by_index(im.stream, (^binary.Pdb_One_Method_Type)(field.data).index)
		if method != nil && method.kind == .Member_Function {
			member.type = pdb_parse_member_function(im, method, name)
		}
	case .Member:
		member.offset = uint(binary.rz_bin_pdb_get_type_val(field))
		index := (^binary.Pdb_Member_Type)(field.data).field_type
		if type := binary.rz_bin_pdb_get_type_by_index(im.stream, index); type != nil && type.kind == .Bitfield {
			bitfield := (^binary.Pdb_Bitfield_Type)(type.data)
			member.size = uint(bitfield.length)
			index = bitfield.base_type
		}
		member.type = pdb_parse_index(im, index, name)
	case .Static_Member:
		member.type = pdb_parse_index(im, (^binary.Pdb_Static_Member_Type)(field.data).field_type, name)
	case .Nested_Type:
		member.type = pdb_parse_nested_type(im, (^binary.Pdb_Nested_Type)(field.data))
	case:
		return {}, false
	}
	if member.type == nil {
		message: cstring = "class_member_parse : couldn't parse structure member type!\n"
		if of_union {
			message = "union_member_parse : couldn't parse union member type!\n"
		}
		util.rz_log_str(#procedure, #file, #line, .Info, nil, message)
		return {}, false
	}
	member.name = util.rz_str_dup(name)
	return member, true
}

@(private = "file")
pdb_find_base_type :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> ^types.Base_Type {
	name := pdb_database_name(type)
	defer util.free(rawptr(name))
	return types.rz_type_db_get_base_type(im.typedb, name)
}

// Removes a type of another kind with the same name.
@(private = "file")
pdb_remove_base_type :: proc "contextless" (
	im: ^Pdb_Import,
	base: ^types.Base_Type,
	type: ^binary.Pdb_Type,
	kind: types.Base_Type_Kind,
) {
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"PDB: Type of %s (%s) conflicts with already defined type (%s), redefining it.\n",
		pdb_name(type),
		types.rz_type_base_type_kind_as_string(kind),
		types.rz_type_base_type_kind_as_string(base.kind),
	)
	if im.stream.print_type != nil {
		util.rz_list_delete_val(im.stream.print_type, base)
	}
	types.rz_type_db_delete_base_type(im.typedb, base)
}

@(private = "file")
pdb_log_redefinition :: proc "contextless" (procedure: cstring, type: ^binary.Pdb_Type) {
	util.rz_log(#procedure, #file, #line, .Info, nil, "%s : Redefining type %s.\n", procedure, pdb_name(type))
}

// Returns the class or union which a type defines, created if it is missing.
@(private = "file")
pdb_define_aggregate :: proc "contextless" (
	im: ^Pdb_Import,
	type: ^binary.Pdb_Type,
	kind: types.Base_Type_Kind,
) -> ^types.Base_Type {
	if known := pdb_find_base_type(im, type); known != nil {
		if known.kind == kind {
			return known
		}
		pdb_remove_base_type(im, known, type, kind)
	}
	base := types.rz_type_base_type_new(kind)
	if base == nil {
		return nil
	}
	base.type = pdb_identifier(debug_identifier_kind(kind), pdb_database_name(type))
	if base.type == nil {
		types.rz_type_base_type_free(base)
		return nil
	}
	base.name = util.rz_str_dup(base.type.identifier.name)
	base.attrs = u64(types.Typeclass.Invalid)
	return base if types.rz_type_db_save_base_type(im.typedb, base) else nil
}

// Called when a base type has all of its members.
@(private = "file")
pdb_finish_base_type :: proc "contextless" (
	im: ^Pdb_Import,
	type: ^binary.Pdb_Type,
	base: ^types.Base_Type,
) -> ^types.Type {
	if base.attrs == u64(types.Typeclass.Invalid) {
		base.attrs = u64(types.Typeclass.None)
		if im.stream.print_type == nil {
			im.stream.print_type = util.rz_list_new()
		}
		util.rz_list_append(im.stream.print_type, base)
	}
	type.parsed = true
	return types.rz_type_clone_shallow(base.type) if base.type != nil else nil
}

// Collects the members of a type from all of its field lists: the last member of a list
// can refer to another one which continues it. The elements are borrowed ^Pdb_Type.
@(private = "file")
pdb_fields :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> (fields: util.Pointer_Vector) {
	util.rz_vector_init(&fields.v, size_of(rawptr), nil, nil)
	// Lists can continue each other.
	visited: ^util.Integer_Set
	list := binary.rz_bin_pdb_get_type_members(im.stream, type)
	for list != nil {
		next: ^util.Pointer_Vector
		for &pointer in util.pointers(list) {
			field := (^binary.Pdb_Type)(pointer)
			if field.kind != .Index {
				util.rz_vector_push(&fields.v, &pointer)
				continue
			}
			index := u32(binary.rz_bin_pdb_get_type_val(field))
			continuation := binary.rz_bin_pdb_get_type_by_index(im.stream, index)
			if continuation != nil {
				next = binary.rz_bin_pdb_get_type_members(im.stream, continuation)
			}
			if next != nil {
				break
			}
		}
		if next != nil {
			if visited == nil {
				visited = util.rz_set_u_new()
			}
			util.rz_set_u_add(visited, u64(uintptr(list)))
			if util.rz_set_u_contains(visited, u64(uintptr(next))) {
				break
			}
		}
		list = next
	}
	util.rz_set_u_free(visited)
	return fields
}

// Parses a class or union and saves it.
@(private = "file")
pdb_parse_aggregate :: proc "contextless" (
	im: ^Pdb_Import,
	type: ^binary.Pdb_Type,
	kind: types.Base_Type_Kind,
) -> ^types.Type {
	is_reference := bool(binary.rz_bin_pdb_type_is_fwdref(type))
	if known := pdb_find_base_type(im, type); known != nil && known.kind == kind {
		if type.parsed || is_reference {
			if known.type == nil {
				return pdb_identifier(debug_identifier_kind(kind), pdb_database_name(type))
			}
			return types.rz_type_clone(known.type)
		} else if known.attrs != u64(types.Typeclass.Invalid) {
			pdb_log_redefinition("union_parse" if kind == .Union else "class_parse", type)
		}
	}

	// The members can refer to the type.
	base := pdb_define_aggregate(im, type, kind)
	if base == nil {
		return nil
	}
	if is_reference {
		return types.rz_type_clone(base.type)
	}

	members: util.Vector
	util.rz_vector_init(&members, size_of(types.Member), types.rz_type_base_struct_member_free, nil)
	fields := pdb_fields(im, type)
	for pointer in util.pointers(&fields) {
		member := pdb_parse_member(im, (^binary.Pdb_Type)(pointer), kind == .Union) or_continue
		if util.rz_vector_push(&members, &member) == nil {
			types.rz_type_base_struct_member_free(&member, nil)
		}
	}
	util.rz_pvector_fini(&fields)

	// The type of a member can have the same name and may have replaced the base type.
	base = pdb_define_aggregate(im, type, kind)
	if base == nil {
		util.rz_vector_fini(&members)
		return nil
	}
	util.rz_vector_fini(&base.members)
	base.members = members
	base.size = binary.rz_bin_pdb_get_type_val(type)
	return pdb_finish_base_type(im, type, base)
}

// Creates an enum without cases.
@(private = "file")
pdb_define_enum :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> ^types.Base_Type {
	base := types.rz_type_base_type_new(.Enum)
	if base == nil {
		return nil
	}
	base.type = pdb_parse_index(im, (^binary.Pdb_Enum_Type)(type.data).utype)
	if base.type == nil {
		types.rz_type_base_type_free(base)
		return nil
	}
	base.name = pdb_database_name(type)
	base.size = types.rz_type_db_get_bitsize(im.typedb, base.type)
	base.attrs = u64(types.Typeclass.Invalid)
	return base if types.rz_type_db_save_base_type(im.typedb, base) else nil
}

// Parses an enum and saves it.
@(private = "file")
pdb_parse_enum :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type) -> ^types.Type {
	is_reference := bool(binary.rz_bin_pdb_type_is_fwdref(type))
	base := pdb_find_base_type(im, type)
	if base != nil {
		if base.kind != .Enum {
			pdb_remove_base_type(im, base, type, .Enum)
			base = nil
		} else if type.parsed || is_reference {
			return types.rz_type_clone_shallow(base.type) if base.type != nil else nil
		} else if base.attrs != u64(types.Typeclass.Invalid) {
			pdb_log_redefinition("enum_parse", type)
		}
	}
	if base == nil {
		base = pdb_define_enum(im, type)
		if base == nil {
			return nil
		}
		if is_reference {
			return types.rz_type_clone_shallow(base.type)
		}
	}

	util.rz_vector_clear(&base.cases)
	fields := pdb_fields(im, type)
	for pointer in util.pointers(&fields) {
		field := (^binary.Pdb_Type)(pointer)
		if !util.precondition(field.kind == .Enumerate) {
			continue
		}
		enum_case := types.Enum_Case {
			name = util.rz_str_dup(pdb_name(field)),
			val  = i64(binary.rz_bin_pdb_get_type_val(field)),
		}
		if util.rz_vector_push(&base.cases, &enum_case) == nil {
			types.rz_type_base_enum_case_free(&enum_case, nil)
		}
	}
	util.rz_pvector_fini(&fields)
	return pdb_finish_base_type(im, type, base)
}

@(private = "file")
pdb_parse_kind :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type, name: cstring) -> ^types.Type {
	switch type.kind {
	case .Simple_Type:
		return pdb_parse_simple_type(im, type)
	case .Class:
		return pdb_parse_aggregate(im, type, .Struct)
	case .Union:
		return pdb_parse_aggregate(im, type, .Union)
	case .Enum:
		return pdb_parse_enum(im, type)
	case .Modifier:
		return pdb_parse_modifier(im, type)
	case .Array:
		return pdb_parse_array(im, type)
	case .Pointer:
		return pdb_parse_pointer(im, type, name)
	case .Procedure:
		return pdb_parse_procedure(im, type, name)
	case .Member_Function:
		return pdb_parse_member_function(im, type, name)
	case .Bitfield,
	     .Base_Class,
	     .Field_List,
	     .Enumerate,
	     .Arglist,
	     .Method_List,
	     .Vtable_Shape,
	     .Vftable,
	     .Label,
	     .Nested_Type,
	     .Member,
	     .Method,
	     .One_Method,
	     .Vfunc_Table,
	     .Static_Member,
	     .Virtual_Base_Class,
	     .Index:
		return nil
	case .Invalid:
	}
	util.warn_if_reached()
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"Unknown type record: #0x%x: leaf=0x%x\n",
			type.index,
			u32(type.leaf),
		)
	}
	return nil
}

@(private = "file")
pdb_parse_type :: proc "contextless" (im: ^Pdb_Import, type: ^binary.Pdb_Type, name: cstring) -> ^types.Type {
	depth := im.frame.depth + 1 if im.frame != nil else 0
	active := im.frame
	for active != nil && active.type != type {
		active = active.outer
	}
	if active != nil || depth >= PDB_MAX_DEPTH {
		// It refers to itself or is nested too deeply. Only types with a name can be
		// used without a definition.
		#partial switch type.kind {
		case .Class:
			return pdb_identifier(.Struct, pdb_database_name(type))
		case .Union:
			return pdb_identifier(.Union, pdb_database_name(type))
		}
		return nil
	}
	frame := Pdb_Frame{type, im.frame, depth}
	im.frame = &frame
	result := pdb_parse_kind(im, type, name)
	im.frame = frame.outer
	return result
}

@(export)
rz_type_db_pdb_parse :: proc "c" (
	typedb: ^types.Type_DB,
	stream: ^binary.Pdb_Tpi_Stream,
	type: ^binary.Pdb_Type,
) -> ^types.Type {
	if !util.precondition(typedb != nil && stream != nil && type != nil) {
		return nil
	}
	im := Pdb_Import {
		typedb = typedb,
		stream = stream,
	}
	return pdb_parse_type(&im, type, nil)
}

@(export)
rz_type_db_pdb_load :: proc "c" (typedb: ^types.Type_DB, pdb: ^binary.Pdb) {
	if !util.precondition(typedb != nil && pdb != nil) {
		return
	}
	stream := pdb.tpi
	if stream == nil {
		return
	}
	util.rz_list_free(stream.print_type)
	stream.print_type = util.rz_list_new()
	if stream.print_type == nil {
		return
	}
	iterator := util.rz_rbtree_first(stream.types)
	for iterator.length > 0 {
		type := container_of(iterator.path[iterator.length - 1], binary.Pdb_Type, "node")
		#partial switch type.kind {
		case .Class, .Union, .Enum:
			// The base type is in the database.
			types.rz_type_free(rz_type_db_pdb_parse(typedb, stream, type))
		}
		util.rz_rbtree_iter_next(&iterator)
	}
}
