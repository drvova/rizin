// SPDX-FileCopyrightText: 2013-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2019-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

new_type :: #force_inline proc "contextless" (kind: Type_Kind) -> ^Type {
	type := (^Type)(util.calloc(1, size_of(Type)))
	if type != nil {
		type.kind = kind
	}
	return type
}

// Counterpart of rz_pvector_push(), which is inline in C.
push_pointer :: proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) {
	pointer := pointer
	util.rz_vector_push(&vector.v, &pointer)
}

// Returns the name of the type which the pointers and arrays lead to: "char" for
// "char **". The type still owns it.
@(export)
rz_type_identifier :: proc "c" (type: ^Type) -> cstring {
	type := type
	for {
		if !util.precondition(type != nil) {
			return nil
		}
		switch type.kind {
		case .Identifier:
			return type.identifier.name
		case .Pointer:
			type = type.pointer.type
		case .Array:
			type = type.array.type
		case .Callable:
			return type.callable.name
		case:
			return nil
		}
	}
}

@(private = "file")
clone_type :: proc "contextless" (source: ^Type, is_deep: bool) -> ^Type {
	if !util.precondition(source != nil) {
		return nil
	}
	type := new_type(source.kind)
	if type == nil {
		return nil
	}
	switch source.kind {
	case .Identifier:
		type.identifier = source.identifier
		type.identifier.name = util.rz_str_dup(source.identifier.name)
	case .Pointer:
		type.pointer.is_const = source.pointer.is_const
		type.pointer.type = clone_type(source.pointer.type, is_deep)
	case .Array:
		type.array.count = source.array.count
		type.array.type = clone_type(source.array.type, is_deep)
	case .Callable:
		type.callable = rz_type_callable_clone(source.callable) if is_deep else source.callable
	case:
		type.kind = {}
	}
	return type
}

// Returns a copy which shares the callables with the original.
@(export)
rz_type_clone_shallow :: proc "c" (type: ^Type) -> ^Type {
	return clone_type(type, false)
}

// Returns a copy with own callables, which rz_type_free() does not free.
@(export)
rz_type_clone :: proc "c" (type: ^Type) -> ^Type {
	return clone_type(type, true)
}

// Compares the names and the shape, but not whether a part is constant.
@(export)
rz_types_equal :: proc "c" (a, b: ^Type) -> c.bool {
	a, b := a, b
	for {
		if !util.precondition(a != nil && b != nil) {
			return false
		}
		if a.kind != b.kind {
			return false
		}
		switch a.kind {
		case .Identifier:
			return util.strcmp(a.identifier.name, b.identifier.name) == 0
		case .Pointer:
			a, b = a.pointer.type, b.pointer.type
		case .Array:
			if a.array.count != b.array.count {
				return false
			}
			a, b = a.array.type, b.array.type
		case .Callable:
			if !util.precondition(a.callable != nil && b.callable != nil) ||
			   !util.precondition(a.callable.name != nil && b.callable.name != nil) {
				return false
			}
			return util.strcmp(a.callable.name, b.callable.name) == 0
		case:
			util.warn_if_reached()
			return false
		}
	}
}

// Returns the base type which the pointers and arrays lead to.
@(export)
rz_type_get_base_type :: proc "c" (typedb: ^Type_DB, type: ^Type) -> ^Base_Type {
	if !util.precondition(type != nil) {
		return nil
	}
	name := rz_type_identifier(type)
	return rz_type_db_get_base_type(typedb, name) if name != nil else nil
}

// Frees the type, but neither the base type nor the callable, which belong to
// the database.
@(export)
rz_type_free :: proc "c" (type: ^Type) {
	type := type
	for type != nil {
		inner: ^Type
		#partial switch type.kind {
		case .Identifier:
			util.free(rawptr(type.identifier.name))
		case .Pointer:
			inner = type.pointer.type
		case .Array:
			inner = type.array.type
		}
		util.free(type)
		type = inner
	}
}

// The callables which a type was reached through. A callable can have an argument or
// a result which is the callable itself.
@(private = "file")
Callable_Chain :: struct {
	callable: ^Callable,
	outer:    ^Callable_Chain,
}

@(private = "file")
rename_in_callable :: proc "contextless" (callable: ^Callable, from, to: cstring, outer: ^Callable_Chain) {
	for link := outer; link != nil; link = link.outer {
		if link.callable == callable {
			return
		}
	}
	chain := Callable_Chain{callable, outer}
	rename_in_type(callable.ret, from, to, &chain)
	for pointer in util.pointers(callable.args) {
		if argument := (^Callable_Arg)(pointer); argument != nil {
			rename_in_type(argument.type, from, to, &chain)
		}
	}
}

@(private = "file")
rename_in_type :: proc "contextless" (type: ^Type, from, to: cstring, outer: ^Callable_Chain) {
	for type := type; type != nil; {
		#partial switch type.kind {
		case .Pointer:
			type = type.pointer.type
			continue
		case .Array:
			type = type.array.type
			continue
		case .Identifier:
			name := type.identifier.name
			if name != nil && util.strcmp(name, from) == 0 {
				util.free(rawptr(name))
				type.identifier.name = util.rz_str_dup(to)
			}
		case .Callable:
			if type.callable != nil {
				rename_in_callable(type.callable, from, to, outer)
			}
		}
		return
	}
}

// Replaces the name of a base type in the whole type, including the result and
// the arguments of callables. The names must not belong to the type.
@(export)
rz_type_rename_references :: proc "c" (type: ^Type, from, to: cstring) {
	if !util.precondition(from != nil && to != nil) {
		return
	}
	rename_in_type(type, from, to, nil)
}

// The new name of a base type.
Rename :: struct {
	from: cstring,
	to:   cstring,
}

// Callback for the table of callables. user is a ^Rename.
rename_in_callables :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	rename := (^Rename)(user)
	rename_in_callable((^Callable)(value), rename.from, rename.to, nil)
	return true
}
