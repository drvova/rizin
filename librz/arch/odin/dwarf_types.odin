// SPDX-FileCopyrightText: 2012-2020 houndthe <cgkajm@gmail.com>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The types which the entries of DWARF describe.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import types "rz:type/odin"
import util "rz:util/odin"

debug_identifier_kind :: #force_inline proc "contextless" (kind: types.Base_Type_Kind) -> types.Identifier_Kind {
	switch kind {
	case .Struct:
		return .Struct
	case .Union:
		return .Union
	case .Enum:
		return .Enum
	case .Typedef, .Atomic:
	}
	return .Unspecified
}

// Tells whether the value of an attribute is a single number, and not a block of bytes or a
// text, whose address must not be taken for a number.
dwarf_is_scalar :: #force_inline proc "contextless" (attribute: binary.Dwarf_Attribute) -> bool {
	#partial switch attribute.value.kind {
	case .Block, .Exprloc, .String:
		return false
	}
	return true
}

// Returns the offset of the entry to which an attribute refers, or max(u64) if it is no
// reference.
dwarf_reference :: #force_inline proc "contextless" (attribute: binary.Dwarf_Attribute) -> u64 {
	return attribute.value.unsigned if dwarf_is_scalar(attribute) else max(u64)
}

// Tells whether the value of an attribute is known, and not the value of another entry or
// of an expression at runtime.
@(private = "file")
dwarf_is_number :: #force_inline proc "contextless" (attribute: binary.Dwarf_Attribute) -> bool {
	kind := attribute.value.kind
	return dwarf_is_scalar(attribute) && kind != .Reference && kind != .Unit_Ref
}

// Returns the number of an attribute, or 0 if it is only known at runtime.
dwarf_number :: #force_inline proc "contextless" (attribute: binary.Dwarf_Attribute) -> u64 {
	return attribute.value.unsigned if dwarf_is_number(attribute) else 0
}

// Returns the offset of a member in bytes. DWARF 2 describes a constant offset with the
// expression DW_OP_plus_uconst.
@(private = "file")
dwarf_member_offset :: proc "contextless" (attribute: binary.Dwarf_Attribute) -> (offset: u64) {
	if attribute.value.kind != .Block {
		return dwarf_number(attribute)
	}
	expression := attribute.value.block.data[:attribute.value.block.length]
	if len(expression) < 2 || expression[0] != u8(binary.Dwarf_Op.Plus_Uconst) || expression[len(expression) - 1] & 0x80 != 0 {
		return 0
	}
	operand := expression[1:]
	end := util.rz_uleb128(raw_data(operand), c.int(len(operand)), &offset, nil)
	return offset if end == raw_data(operand)[len(operand):] else 0
}

// Returns 0 if the size is unknown.
@(private = "file")
dwarf_bit_size :: proc "contextless" (die: ^binary.Dwarf_Die) -> u64 {
	if size := binary.rz_bin_dwarf_die_get_attr(die, .Byte_Size); size != nil {
		return dwarf_number(size^) * 8
	}
	if size := binary.rz_bin_dwarf_die_get_attr(die, .Bit_Size); size != nil {
		return dwarf_number(size^)
	}
	return 0
}

@(private = "file")
dwarf_base_type_kind :: proc "contextless" (tag: binary.Dwarf_Tag) -> (kind: types.Base_Type_Kind, ok: bool) {
	#partial switch tag {
	case .Union_Type:
		return .Union, true
	case .Class_Type, .Structure_Type:
		return .Struct, true
	case .Unspecified_Type, .Base_Type:
		return .Atomic, true
	case .Enumeration_Type:
		return .Enum, true
	case .Typedef:
		return .Typedef, true
	}
	return .Atomic, false
}

// Returns false if an attribute refers to nothing.
@(private = "file")
dwarf_parse_base_type_attributes :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	type: ^types.Base_Type,
) -> bool {
	for &attribute in debug_elements(&die.attrs, binary.Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Specification:
			declaration := dwarf_die_at(im, dwarf_reference(attribute))
			if declaration == nil {
				return false
			}
			debug_replace_string(&type.name, dwarf_die_name(im, declaration))
		case .Name:
			debug_replace_string(&type.name, dwarf_text(im, &attribute))
		case .Byte_Size:
			type.size = dwarf_number(attribute) * 8
		case .Bit_Size:
			type.size = dwarf_number(attribute)
		case .Type:
			debug_replace_type(&type.type, dwarf_type_at(im, dwarf_reference(attribute), &type.size))
			if type.type == nil {
				return false
			}
		}
	}
	return true
}

// Adds a type to the ones with its name, unless there is an equal one.
@(private = "file")
dwarf_remember_name :: proc "contextless" (debug_info: ^Analysis_Debug_Info, type: ^types.Base_Type) {
	same_name := (^util.Pointer_Vector)(util.ht_sp_find(debug_info.base_types_by_name, type.name, nil))
	if same_name == nil {
		same_name = util.rz_pvector_new(nil)
		util.ht_sp_insert(debug_info.base_types_by_name, type.name, same_name)
	}
	for pointer in util.pointers(same_name) {
		other := (^types.Base_Type)(pointer)
		if type.kind == other.kind && type.attrs == other.attrs {
			return
		}
	}
	pointer := rawptr(type)
	util.rz_vector_push(&same_name.v, &pointer)
}

// Saves the type which an entry defines, or nothing if it is malformed.
dwarf_parse_base_type :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) {
	debug_info := im.analysis.debug_info
	if util.ht_up_find(debug_info.base_type_by_offset, die.offset, nil) != nil {
		return
	}
	kind := dwarf_base_type_kind(die.tag) or_else .Atomic
	type := types.rz_type_base_type_new(kind)
	if type == nil {
		return
	}
	is_complete := true
	#partial switch kind {
	case .Struct, .Union:
		is_complete = dwarf_parse_members(im, die, type)
	case .Enum:
		is_complete = dwarf_parse_enum_cases(im, die, type)
	}
	if !is_complete || !dwarf_parse_base_type_attributes(im, die, type) {
		types.rz_type_base_type_free(type)
		return
	}
	if type.name == nil {
		type.name = dwarf_anonymous_name(types.rz_type_base_type_kind_as_string(kind), die.offset)
	}
	if type.type == nil && kind != .Struct && kind != .Union {
		type.type = types.rz_type_identifier_of_base_type_str(im.analysis.typedb, "void")
	}
	if !util.ht_up_insert(debug_info.base_type_by_offset, die.offset, type) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Failed to save base type %s [0x%llx]\n",
			type.name,
			c.ulonglong(die.offset),
		)
	}
	dwarf_remember_name(debug_info, type)
}

// Returns 0 if the number of elements is unknown.
@(private = "file")
dwarf_array_count :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> u64 {
	if die.has_children == .No {
		return 0
	}
	dies := dwarf_siblings(im, die) or_else nil
	index := die.index
	for child in dwarf_next_child(dies, die, &index) {
		if child.tag != .Subrange_Type {
			continue
		}
		for &attribute in debug_elements(&child.attrs, binary.Dwarf_Attribute) {
			#partial switch attribute.at {
			case .Upper_Bound:
				return dwarf_number(attribute) + 1 if dwarf_is_number(attribute) else 0
			case .Count:
				return dwarf_number(attribute)
			}
		}
	}
	return 0
}

// Parses the type which an entry refers to. Without a reference it is void, or nil if
// that is not allowed.
@(private = "file")
dwarf_target_type :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	size: ^u64,
	active: ^Dwarf_Frame,
	allow_void := true,
) -> ^types.Type {
	attribute := binary.rz_bin_dwarf_die_get_attr(die, .Type)
	if attribute == nil {
		return types.rz_type_identifier_of_base_type_str(im.analysis.typedb, "void") if allow_void else nil
	}
	return dwarf_find_type(im, dwarf_reference(attribute^), size, active)
}

// Refers to a type with a name. The definition is parsed by dwarf_parse_base_type().
@(private = "file")
dwarf_named_type :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> ^types.Type {
	type := (^types.Type)(util.calloc(1, size_of(types.Type)))
	if type == nil {
		return nil
	}
	type.kind = .Identifier
	definition := (^types.Base_Type)(util.ht_up_find(im.analysis.debug_info.base_type_by_offset, die.offset, nil))
	if definition != nil {
		type.identifier.kind = debug_identifier_kind(definition.kind)
		type.identifier.name = util.rz_str_dup(definition.name)
		return type
	}
	kind := dwarf_base_type_kind(die.tag) or_else .Atomic
	type.identifier.kind = debug_identifier_kind(kind)
	type.identifier.name = dwarf_die_name(im, die)
	if type.identifier.name == nil {
		has_kind := die.tag != .Typedef && die.tag != .Unspecified_Type
		type.identifier.name = dwarf_anonymous_name(
			types.rz_type_base_type_kind_as_string(kind) if has_kind else "unspecified",
			die.offset,
		)
	}
	return type
}

@(private = "file")
dwarf_function_type :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> ^types.Type {
	callables := im.analysis.debug_info.callable_by_offset
	callable := (^types.Callable)(util.ht_up_find(callables, die.offset, nil))
	if callable == nil && dwarf_parse_function(im, die) {
		callable = (^types.Callable)(util.ht_up_find(callables, die.offset, nil))
	}
	return types.rz_type_callable(callable) if callable != nil else nil
}

// Parses the entry of a type. It is not final if another entry, to which this one refers,
// is malformed or active: the caller fails without a message then.
@(private = "file")
dwarf_parse_type :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	size: ^u64,
	active: ^Dwarf_Frame,
) -> (
	type: ^types.Type,
	is_final: bool,
) {
	typedb := im.analysis.typedb
	#partial switch die.tag {
	case .Pointer_Type, .Reference_Type, .Rvalue_Reference_Type, .Ptr_To_Member_Type:
		target := dwarf_target_type(im, die, size, active)
		if target == nil {
			return nil, false
		}
		type = types.rz_type_pointer_of_type(typedb, target, false)
		if type == nil {
			types.rz_type_free(target)
			return nil, false
		}
	case .Typedef, .Base_Type, .Structure_Type, .Enumeration_Type, .Union_Type, .Class_Type, .Unspecified_Type:
		type = dwarf_named_type(im, die)
		return type, type != nil
	case .Inlined_Subroutine, .Subroutine_Type:
		type = dwarf_function_type(im, die)
		return type, type != nil
	case .Array_Type:
		element := dwarf_target_type(im, die, size, active, allow_void = false)
		if element == nil {
			return nil, false
		}
		type = types.rz_type_array_of_type(typedb, element, c.size_t(dwarf_array_count(im, die)))
		if type == nil {
			types.rz_type_free(element)
		}
	case .Const_Type:
		type = dwarf_target_type(im, die, size, active)
		if type != nil {
			// Other kinds have no place for it.
			#partial switch type.kind {
			case .Identifier:
				type.identifier.is_const = true
			case .Pointer:
				type.pointer.is_const = true
			}
		}
	case .Volatile_Type, .Restrict_Type:
		type = dwarf_target_type(im, die, size, active)
	}
	return type, true
}

// Finds or parses the type at an offset, active are the types which refer to it.
@(private = "file")
dwarf_find_type :: proc "contextless" (
	im: ^Dwarf_Import,
	offset: u64,
	size: ^u64,
	active: ^Dwarf_Frame,
) -> ^types.Type {
	known := im.analysis.debug_info.type_by_offset
	if type := (^types.Type)(util.ht_up_find(known, offset, nil)); type != nil {
		return types.rz_type_clone_shallow(type)
	}
	if im.depth >= DWARF_MAX_DEPTH || dwarf_is_active(active, offset) {
		return nil
	}
	die := dwarf_die_at(im, offset)
	if die == nil {
		return nil
	}
	// The first type of a chain which has a size determines it.
	if size != nil && size^ == 0 {
		size^ = dwarf_bit_size(die)
	}
	im.depth += 1
	outer := dwarf_enter_unit(im, die)
	type, is_final := dwarf_parse_type(im, die, size, &{offset, active})
	im.unit = outer
	im.depth -= 1
	if !is_final {
		return nil
	}

	copy := types.rz_type_clone_shallow(type) if type != nil else nil
	if copy == nil || !util.ht_up_insert(known, offset, copy) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to insert RzType [0x%llx] into type_by_offset\n",
			c.ulonglong(offset),
		)
		types.rz_type_free(copy)
		return type
	}
	when BUILD_DEBUG {
		text := types.rz_type_as_string(im.analysis.typedb, type)
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Insert RzType [%s] into type_by_offset\n", text)
		util.free(rawptr(text))
	}
	return type
}

// Returns the owned type at an offset or nil. A size of 0 is replaced by the one of the
// type in bits, size can be nil.
dwarf_type_at :: proc "contextless" (im: ^Dwarf_Import, offset: u64, size: ^u64) -> ^types.Type {
	type := dwarf_find_type(im, offset, size, nil)
	if type == nil {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, "DWARF Type failed at 0x%llx\n", c.ulonglong(offset))
	}
	return type
}

@(private = "file")
dwarf_parse_member :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die) -> (member: types.Member, ok: bool) {
	for &attribute in debug_elements(&die.attrs, binary.Dwarf_Attribute) {
		#partial switch attribute.at {
		case .Name:
			debug_replace_string(&member.name, dwarf_text(im, &attribute))
		case .Type:
			debug_replace_type(&member.type, dwarf_type_at(im, dwarf_reference(attribute), nil))
		case .Data_Member_Location:
			// Only offsets in bytes, not the location descriptions.
			member.offset = c.size_t(dwarf_member_offset(attribute))
		case .Bit_Size:
			// DW_AT_byte_size is the size of the storage, not the one of a bitfield.
			member.size = c.size_t(dwarf_number(attribute))
		}
	}
	if member.type == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"DWARF [0x%llx] struct member missing type\n",
			c.ulonglong(die.offset),
		)
		util.free(rawptr(member.name))
		return {}, false
	}
	if member.name == nil {
		member.name = dwarf_anonymous_name("member", die.offset)
	}
	return member, true
}

@(private = "file")
dwarf_parse_members :: proc "contextless" (im: ^Dwarf_Import, die: ^binary.Dwarf_Die, type: ^types.Base_Type) -> bool {
	if die.has_children == .No {
		return true
	}
	dies := dwarf_siblings(im, die) or_return
	index := die.index
	for child in dwarf_next_child(dies, die, &index) {
		if child.depth != die.depth + 1 || child.tag != .Member {
			dwarf_parse_die(im, child)
			continue
		}
		member := dwarf_parse_member(im, child) or_return
		if util.rz_vector_push(&type.members, &member) == nil {
			types.rz_type_base_struct_member_free(&member, nil)
			return false
		}
	}
	return true
}

@(private = "file")
dwarf_parse_enum_cases :: proc "contextless" (
	im: ^Dwarf_Import,
	die: ^binary.Dwarf_Die,
	type: ^types.Base_Type,
) -> bool {
	if die.has_children == .No {
		return true
	}
	dies := dwarf_siblings(im, die) or_return
	index := die.index
	for child in dwarf_next_child(dies, die, &index) {
		if child.depth != die.depth + 1 || child.tag != .Enumerator {
			dwarf_parse_die(im, child)
			continue
		}
		value := binary.rz_bin_dwarf_die_get_attr(child, .Const_Value)
		if value == nil {
			return false
		}
		enum_case := types.Enum_Case {
			name = dwarf_die_name(im, child),
			val  = i64(dwarf_number(value^)),
		}
		if enum_case.name == nil {
			enum_case.name = dwarf_anonymous_name("enumerator", child.offset)
		}
		if util.rz_vector_push(&type.cases, &enum_case) == nil {
			types.rz_type_base_enum_case_free(&enum_case, nil)
			return false
		}
	}
	return true
}
