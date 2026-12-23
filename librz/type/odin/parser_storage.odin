// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

// Finding, creating and storing the types and callables of the parser state.

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_base_type_free :: proc(type: ^Base_Type) ---
	rz_type_base_type_new :: proc(kind: Base_Type_Kind) -> ^Base_Type ---
	rz_type_callable_arg_free :: proc(argument: ^Callable_Arg) ---
	rz_type_free :: proc(type: ^Type) ---
}

parser_find_type :: #force_inline proc "contextless" (state: ^Parser_State, name: cstring) -> ^Base_Type {
	return (^Base_Type)(util.ht_sp_find(state.types, name, nil))
}

// Stores type, which then belongs to the table, and ends its forward definition.
// Returns false if there is a type with the same name already.
parser_store_type :: proc "contextless" (state: ^Parser_State, type: ^Base_Type) -> bool {
	if parser_find_type(state, type.name) != nil {
		return false
	}
	util.ht_sp_insert(state.types, type.name, type)
	util.ht_sp_delete(state.forward, type.name)
	return true
}

// Whether name has been used without a definition.
parser_is_forward :: proc "contextless" (state: ^Parser_State, name: cstring) -> bool {
	found: c.bool
	util.ht_sp_find(state.forward, name, &found)
	return bool(found)
}

parser_add_forward :: proc "contextless" (state: ^Parser_State, name: cstring) {
	util.ht_sp_insert(state.forward, name, nil)
}

parser_find_callable :: #force_inline proc "contextless" (state: ^Parser_State, name: cstring) -> ^Callable {
	return (^Callable)(util.ht_sp_find(state.callables, name, nil))
}

// Stores callable, which then belongs to the table, under its name. Returns
// false if there is a callable with the same name already.
parser_store_callable :: proc "contextless" (state: ^Parser_State, callable: ^Callable) -> bool {
	if parser_find_callable(state, callable.name) != nil {
		return false
	}
	util.ht_sp_insert(state.callables, callable.name, callable)
	add_debug(state, "Stored \"%s\" callable type\n", callable.name)
	return true
}

@(private = "file")
new_type :: #force_inline proc "contextless" (kind: Type_Kind) -> ^Type {
	type := (^Type)(util.calloc(1, size_of(Type)))
	if type != nil {
		type.kind = kind
	}
	return type
}

// Returns a type which refers to a base type by its name.
new_identifier_type :: proc "contextless" (
	name: cstring,
	kind: Identifier_Kind = .Unspecified,
	is_const: bool = false,
) -> ^Type {
	type := new_type(.Identifier)
	if type == nil {
		return nil
	}
	type.identifier.kind = kind
	type.identifier.is_const = c.bool(is_const)
	type.identifier.name = util.rz_str_dup(name)
	if type.identifier.name == nil {
		util.free(type)
		return nil
	}
	return type
}

// Takes ownership of target if it succeeds.
new_pointer_type :: proc "contextless" (target: ^Type, is_const: bool) -> ^Type {
	type := new_type(.Pointer)
	if type != nil {
		type.pointer.type = target
		type.pointer.is_const = c.bool(is_const)
	}
	return type
}

// Takes ownership of element if it succeeds.
new_array_type :: proc "contextless" (element: ^Type, count: u64) -> ^Type {
	type := new_type(.Array)
	if type != nil {
		type.array.type = element
		type.array.count = count
	}
	return type
}

// Returns a type with a new callable, which does not have a name and is not
// stored. Takes ownership of ret if it succeeds.
new_callable_type :: proc "contextless" (ret: ^Type) -> ^Type {
	type := new_type(.Callable)
	callable := (^Callable)(util.calloc(1, size_of(Callable)))
	arguments := util.rz_pvector_new((util.Pointer_Free)(rz_type_callable_arg_free))
	if type == nil || callable == nil || arguments == nil {
		util.free(type)
		util.free(callable)
		util.rz_pvector_free(arguments)
		return nil
	}
	callable.ret = ret
	callable.args = arguments
	type.callable = callable
	return type
}

// Returns a base type without elements, but with memory for count of them.
new_named_base_type :: proc "contextless" (kind: Base_Type_Kind, name: cstring, count: u32 = 0) -> ^Base_Type {
	type := rz_type_base_type_new(kind)
	if type == nil {
		return nil
	}
	type.name = util.rz_str_dup(name)
	elements := &type.cases if kind == .Enum else &type.members
	if type.name == nil || (count > 0 && util.rz_vector_reserve(elements, c.size_t(count)) == nil) {
		rz_type_base_type_free(type)
		return nil
	}
	return type
}

// Adds an argument to callable. Takes ownership of type in any case, returns
// false if there is an argument with the same name already.
add_callable_argument :: proc "contextless" (callable: ^Callable, name: cstring, type: ^Type) -> bool {
	arguments := ([^]^Callable_Arg)(callable.args.v.a)[:callable.args.v.len]
	for argument in arguments {
		if util.strcmp(argument.name, name) == 0 {
			rz_type_free(type)
			return false
		}
	}
	argument := (^Callable_Arg)(util.calloc(1, size_of(Callable_Arg)))
	if argument == nil {
		rz_type_free(type)
		return false
	}
	argument.name = util.rz_str_dup(name)
	argument.type = type
	if argument.name == nil || util.rz_vector_push(&callable.args.v, &argument) == nil {
		rz_type_callable_arg_free(argument)
		return false
	}
	return true
}

// Returns the next free name for an anonymous type, which the caller releases
// with free(). The counter starts again with every new parser state, but the
// table can have anonymous types of an earlier one.
new_anonymous_name :: proc "contextless" (state: ^Parser_State, kind: Base_Type_Kind) -> cstring {
	word: cstring
	counter: ^c.size_t
	#partial switch kind {
	case .Struct:
		word, counter = "struct", &state.anon.structs
	case .Union:
		word, counter = "union", &state.anon.unions
	case:
		word, counter = "enum", &state.anon.enums
	}
	for {
		name := util.rz_str_newf("anonymous %s %zu", word, counter^)
		counter^ += 1
		if name == nil || parser_find_type(state, name) == nil {
			return name
		}
		util.free(rawptr(name))
	}
}
