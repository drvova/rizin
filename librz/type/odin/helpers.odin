// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

@(export)
rz_type_identifier_of_base_type :: proc "c" (typedb: ^Type_DB, base: ^Base_Type, is_const: c.bool) -> ^Type {
	if !util.precondition(typedb != nil && base != nil) {
		return nil
	}
	type := new_type(.Identifier)
	if type == nil {
		return nil
	}
	type.identifier.name = util.rz_str_dup(base.name)
	type.identifier.is_const = is_const
	#partial switch base.kind {
	case .Struct:
		type.identifier.kind = .Struct
	case .Union:
		type.identifier.kind = .Union
	case .Enum:
		type.identifier.kind = .Enum
	}
	return type
}

@(export)
rz_type_identifier_of_base_type_str :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Type {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	base := rz_type_db_get_base_type(typedb, name)
	return rz_type_identifier_of_base_type(typedb, base, false) if base != nil else nil
}

@(private = "file")
new_pointer :: proc "contextless" (target: ^Type, is_const: c.bool) -> ^Type {
	type := new_type(.Pointer)
	if type != nil {
		type.pointer.type = target
		type.pointer.is_const = is_const
	}
	return type
}

@(private = "file")
new_array :: proc "contextless" (element: ^Type, count: c.size_t) -> ^Type {
	type := new_type(.Array)
	if type != nil {
		type.array.type = element
		type.array.count = u64(count)
	}
	return type
}

// is_const is for the pointer, not for the base type.
@(export)
rz_type_pointer_of_base_type :: proc "c" (typedb: ^Type_DB, base: ^Base_Type, is_const: c.bool) -> ^Type {
	target := rz_type_identifier_of_base_type(typedb, base, false)
	if target == nil {
		return nil
	}
	type := new_pointer(target, is_const)
	if type == nil {
		rz_type_free(target)
	}
	return type
}

@(export)
rz_type_pointer_of_base_type_str :: proc "c" (typedb: ^Type_DB, name: cstring, is_const: c.bool) -> ^Type {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	base := rz_type_db_get_base_type(typedb, name)
	return rz_type_pointer_of_base_type(typedb, base, is_const) if base != nil else nil
}

// Takes ownership of type.
@(export)
rz_type_pointer_of_type :: proc "c" (typedb: ^Type_DB, type: ^Type, is_const: c.bool) -> ^Type {
	return new_pointer(type, is_const) if util.precondition(typedb != nil && type != nil) else nil
}

@(export)
rz_type_array_of_base_type :: proc "c" (typedb: ^Type_DB, base: ^Base_Type, count: c.size_t) -> ^Type {
	element := rz_type_identifier_of_base_type(typedb, base, false)
	if element == nil {
		return nil
	}
	type := new_array(element, count)
	if type == nil {
		rz_type_free(element)
	}
	return type
}

@(export)
rz_type_array_of_base_type_str :: proc "c" (typedb: ^Type_DB, name: cstring, count: c.size_t) -> ^Type {
	if !util.precondition(typedb != nil && name != nil && count != 0) {
		return nil
	}
	base := rz_type_db_get_base_type(typedb, name)
	return rz_type_array_of_base_type(typedb, base, count) if base != nil else nil
}

// Takes ownership of type.
@(export)
rz_type_array_of_type :: proc "c" (typedb: ^Type_DB, type: ^Type, count: c.size_t) -> ^Type {
	return new_array(type, count)
}

// Returns a type which refers to the callable. rz_type_free() does not free the
// callable.
@(export)
rz_type_callable :: proc "c" (callable: ^Callable) -> ^Type {
	if !util.precondition(callable != nil) {
		return nil
	}
	type := new_type(.Callable)
	if type == nil {
		rz_type_callable_free(callable)
		return nil
	}
	type.callable = callable
	return type
}

@(private = "file")
is_same_atomic :: proc "contextless" (typedb: ^Type_DB, a_name, b_name: cstring) -> bool {
	a := rz_type_db_get_base_type(typedb, a_name)
	b := rz_type_db_get_base_type(typedb, b_name)
	if a == nil || b == nil || !util.precondition(a.kind == .Atomic && b.kind == .Atomic) {
		return false
	}
	return a == b
}

// Both types must be atomic.
@(export)
rz_type_atomic_eq :: proc "c" (typedb: ^Type_DB, a, b: ^Type) -> c.bool {
	if !util.precondition(a != nil && b != nil) ||
	   !util.precondition(a.kind == .Identifier && b.kind == .Identifier) ||
	   !util.precondition(a.identifier.kind == .Unspecified) ||
	   !util.precondition(b.identifier.kind == .Unspecified) ||
	   !util.precondition(a.identifier.name != nil) ||
	   !util.precondition(b.identifier.name != nil) {
		return false
	}
	return is_same_atomic(typedb, a.identifier.name, b.identifier.name)
}

// Same as rz_type_atomic_eq() for the name of the second type.
@(export)
rz_type_atomic_str_eq :: proc "c" (typedb: ^Type_DB, type: ^Type, name: cstring) -> c.bool {
	if !util.precondition(type != nil && name != nil) ||
	   !util.precondition(type.kind == .Identifier) ||
	   !util.precondition(type.identifier.kind == .Unspecified) ||
	   !util.precondition(type.identifier.name != nil) {
		return false
	}
	return is_same_atomic(typedb, type.identifier.name, name)
}

// Whether the type is "void", or a typedef of it. typedb is optional, typedefs
// are only followed with it.
@(export)
rz_type_atomic_is_void :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	if !util.precondition(type != nil) || type.kind != .Identifier {
		return false
	}
	if is_equal(type.identifier.name, "void") {
		return true
	}
	if typedb == nil {
		return false
	}
	base := rz_type_db_get_base_type(typedb, type.identifier.name)
	if base == nil || base.kind != .Typedef {
		return false
	}
	target := rz_type_db_base_type_unwrap_typedef(typedb, base)
	return target != nil && target.kind == .Identifier && is_equal(target.identifier.name, "void")
}

@(export)
rz_type_atomic_is_const :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && type.kind == .Identifier && bool(type.identifier.is_const)
}

@(export)
rz_type_pointer_is_const :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && type.kind == .Pointer && bool(type.pointer.is_const)
}

@(private = "file")
is_atomic_named :: proc "contextless" (type: ^Type, name: cstring) -> bool {
	return type.kind == .Identifier && type.identifier.kind == .Unspecified && util.strcmp(type.identifier.name, name) == 0
}

@(private = "file")
is_pointer_to :: proc "contextless" (type: ^Type, name: cstring) -> bool {
	if type.kind != .Pointer {
		return false
	}
	target := type.pointer.type
	return util.precondition(target != nil) && is_atomic_named(target, name)
}

@(private = "file")
is_nested_pointer_to :: proc "contextless" (type: ^Type, name: cstring) -> bool {
	if type.kind != .Pointer {
		return false
	}
	target := type
	for target.kind == .Pointer {
		target = target.pointer.type
		if !util.precondition(target != nil) {
			return false
		}
	}
	return is_atomic_named(target, name)
}

@(export)
rz_type_is_void_ptr :: proc "c" (type: ^Type) -> c.bool {
	return util.precondition(type != nil) && is_pointer_to(type, "void")
}

// Whether the type is "void *", "void **" and so on.
@(export)
rz_type_is_void_ptr_nested :: proc "c" (type: ^Type) -> c.bool {
	return util.precondition(type != nil) && is_nested_pointer_to(type, "void")
}

@(export)
rz_type_is_char_ptr :: proc "c" (type: ^Type) -> c.bool {
	return util.precondition(type != nil) && is_pointer_to(type, "char")
}

// Whether the type is "char *", "char **" and so on.
@(export)
rz_type_is_char_ptr_nested :: proc "c" (type: ^Type) -> c.bool {
	return util.precondition(type != nil) && is_nested_pointer_to(type, "char")
}

@(export)
rz_type_is_identifier :: proc "c" (type: ^Type) -> c.bool {
	return util.precondition(type != nil) && type.kind == .Identifier
}

// Whether the type is atomic itself. Typedefs of atomic types are not.
@(export)
rz_type_is_strictly_atomic :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	if !util.precondition(type != nil) || type.kind != .Identifier || type.identifier.kind != .Unspecified {
		return false
	}
	if !util.precondition(type.identifier.name != nil) {
		return false
	}
	base := rz_type_db_get_base_type(typedb, type.identifier.name)
	return base != nil && base.kind == .Atomic
}

// Whether the type is atomic or consists of pointers and arrays which lead to an
// atomic type.
@(export)
rz_type_is_atomic :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	type := type
	for util.precondition(type != nil) {
		#partial switch type.kind {
		case .Pointer:
			type = type.pointer.type
		case .Array:
			type = type.array.type
		case:
			return rz_type_is_strictly_atomic(typedb, type)
		}
	}
	return false
}

@(export)
rz_type_is_default :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return(
		util.precondition(type != nil) &&
		!type.identifier.is_const &&
		is_atomic_named(type, typedb.target.default_type) \
	)
}

// Returns nil if the default type of the target is not in the database.
@(export)
rz_type_new_default :: proc "c" (typedb: ^Type_DB) -> ^Type {
	if !util.precondition(typedb != nil) {
		return nil
	}
	return rz_type_identifier_of_base_type_str(typedb, typedb.target.default_type)
}

// Replaces an integral type by the one of the same size with the given sign.
// type^ is freed and set to a new type if it has another sign. Returns false if
// the type is not integral or there is no such type.
@(export)
rz_type_integral_set_sign :: proc "c" (typedb: ^Type_DB, type: ^^Type, is_signed: c.bool) -> c.bool {
	if !util.precondition(type != nil && type^ != nil) {
		return false
	}
	previous := type^
	if previous.kind != .Identifier || !rz_type_is_integral(typedb, previous) {
		return false
	}
	base := rz_type_db_get_base_type(typedb, previous.identifier.name)
	if base == nil {
		return false
	}
	class := Typeclass.Integral_Signed if is_signed else Typeclass.Integral_Unsigned
	if rz_base_type_typeclass(typedb, base) == class {
		return true
	}
	size := rz_type_db_base_get_bitsize(typedb, base)
	if size == 0 {
		return false
	}
	other := rz_type_typeclass_get_default_sized(typedb, class, c.size_t(size))
	if other == nil {
		return false
	}
	replacement := rz_type_identifier_of_base_type(typedb, other, false)
	if replacement == nil {
		return false
	}
	rz_type_free(previous)
	type^ = replacement
	return true
}
