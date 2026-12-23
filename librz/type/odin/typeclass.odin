// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

// Every type has one class:
//
//	None
//	Num
//	|- Integral
//	|  |- Signed Integral
//	|  |- Unsigned Integral
//	|  `- Address
//	`- Floating
@(private = "file")
INTEGRAL_CLASSES :: bit_set[Typeclass]{.Integral, .Integral_Signed, .Integral_Unsigned, .Address}

@(private = "file")
NUM_CLASSES :: INTEGRAL_CLASSES + {.Num, .Floating}

@(export)
rz_type_typeclass_as_string :: proc "c" (typeclass: Typeclass) -> cstring {
	switch typeclass {
	case .Num:
		return "Num"
	case .Integral:
		return "Integral"
	case .Floating:
		return "Floating"
	case .Address:
		return "Address"
	case .Integral_Signed:
		return "Signed Integral"
	case .Integral_Unsigned:
		return "Unsigned Integral"
	case .None:
		return "None"
	case .Invalid:
	}
	util.warn_if_reached()
	return "None"
}

// Returns .None for an unknown name.
@(export)
rz_type_typeclass_from_string :: proc "c" (name: cstring) -> Typeclass {
	if !util.precondition(name != nil && !is_empty(name)) {
		return .None
	}
	switch name {
	case "Integral":
		return .Integral
	case "Signed Integral":
		return .Integral_Signed
	case "Unsigned Integral":
		return .Integral_Unsigned
	case "Floating":
		return .Floating
	case "Address":
		return .Address
	case "Num":
		return .Num
	}
	return .None
}

// The class in the attributes, which can be any value of the mask. Typedefs have
// their own class, not the one of their target.
@(private = "file")
class_of_base :: #force_inline proc "contextless" (type: ^Base_Type) -> Typeclass {
	return Typeclass(type.attrs & ATTRIBUTE_TYPECLASS_MASK)
}

// The class of the base type which the pointers and arrays lead to, or .Invalid
// if it is not in the database.
@(private = "file")
class_of_type :: proc "contextless" (typedb: ^Type_DB, type: ^Type) -> Typeclass {
	name := rz_type_identifier(type)
	if name == nil {
		return .Invalid
	}
	base := rz_type_db_get_base_type(typedb, name)
	return class_of_base(base) if base != nil else .Invalid
}

@(private = "file")
is_num :: #force_inline proc "contextless" (class: Typeclass) -> bool {
	return class < .Invalid && class in NUM_CLASSES
}

@(private = "file")
is_integral :: #force_inline proc "contextless" (class: Typeclass) -> bool {
	return class < .Invalid && class in INTEGRAL_CLASSES
}

@(export)
rz_base_type_typeclass :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> Typeclass {
	return class_of_base(type) if util.precondition(type != nil) else .None
}

// Returns false if typeclass is not valid.
@(export)
rz_base_type_set_typeclass :: proc "c" (type: ^Base_Type, typeclass: Typeclass) -> c.bool {
	if !util.precondition(type != nil) || typeclass >= .Invalid {
		return false
	}
	type.attrs = type.attrs &~ ATTRIBUTE_TYPECLASS_MASK | Attributes(typeclass)
	return true
}

// Returns .Invalid if the base type is not in the database.
@(export)
rz_type_typeclass :: proc "c" (typedb: ^Type_DB, type: ^Type) -> Typeclass {
	return class_of_type(typedb, type) if util.precondition(type != nil) else .None
}

@(export)
rz_base_type_is_num :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	return util.precondition(type != nil) && is_num(class_of_base(type))
}

@(export)
rz_type_is_num :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && is_num(class_of_type(typedb, type))
}

@(export)
rz_base_type_is_integral :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	return util.precondition(type != nil) && is_integral(class_of_base(type))
}

@(export)
rz_type_is_integral :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && is_integral(class_of_type(typedb, type))
}

@(export)
rz_base_type_is_floating :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	return util.precondition(type != nil) && class_of_base(type) == .Floating
}

@(export)
rz_type_is_floating :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && class_of_type(typedb, type) == .Floating
}

@(export)
rz_base_type_is_integral_signed :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	return util.precondition(type != nil) && class_of_base(type) == .Integral_Signed
}

@(export)
rz_type_is_integral_signed :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && class_of_type(typedb, type) == .Integral_Signed
}

@(export)
rz_base_type_is_integral_unsigned :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> c.bool {
	return util.precondition(type != nil) && class_of_base(type) == .Integral_Unsigned
}

@(export)
rz_type_is_integral_unsigned :: proc "c" (typedb: ^Type_DB, type: ^Type) -> c.bool {
	return util.precondition(type != nil) && class_of_type(typedb, type) == .Integral_Unsigned
}

@(private = "file")
Class_Collector :: struct {
	types: ^util.List,
	class: Typeclass,
	size:  Maybe(u64),
}

@(private = "file")
collect_of_class :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	collector := (^Class_Collector)(user)
	type := (^Base_Type)(value)
	class := class_of_base(type)
	if class >= .Invalid {
		return false
	}
	size, has_size := collector.size.?
	if class == collector.class && (!has_size || type.size == size) {
		util.rz_list_append(collector.types, type)
	}
	return true
}

// Returns all base types of the class. The database still owns them.
@(export)
rz_type_typeclass_get_all :: proc "c" (typedb: ^Type_DB, typeclass: Typeclass) -> ^util.List {
	if !util.precondition(typedb != nil && typeclass != .None) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	if !util.precondition(typeclass < .Invalid) {
		return nil
	}
	collector := Class_Collector {
		types = util.rz_list_new(),
		class = typeclass,
	}
	util.ht_sp_foreach(typedb.types, collect_of_class, &collector)
	return collector.types
}

// Same as rz_type_typeclass_get_all() for the types with this size in bits.
@(export)
rz_type_typeclass_get_all_sized :: proc "c" (
	typedb: ^Type_DB,
	typeclass: Typeclass,
	size: c.size_t,
) -> ^util.List {
	if !util.precondition(typedb != nil && typeclass != .None) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	if !util.precondition(size != 0 && typeclass < .Invalid) {
		return nil
	}
	collector := Class_Collector{util.rz_list_new(), typeclass, u64(size)}
	util.ht_sp_foreach(typedb.types, collect_of_class, &collector)
	return collector.types
}

// Returns the last type of rz_type_typeclass_get_all_sized(), which the database
// still owns, or nil if there is none.
@(export)
rz_type_typeclass_get_default_sized :: proc "c" (
	typedb: ^Type_DB,
	typeclass: Typeclass,
	size: c.size_t,
) -> ^Base_Type {
	if !util.precondition(typedb != nil && typeclass != .None) ||
	   !util.precondition(size != 0 && typeclass < .Invalid) {
		return nil
	}
	types := rz_type_typeclass_get_all_sized(typedb, typeclass, size)
	if types == nil {
		return nil
	}
	type := (^Base_Type)(util.rz_list_pop(types))
	util.rz_list_free(types)
	return type
}
