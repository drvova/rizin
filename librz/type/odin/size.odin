// SPDX-FileCopyrightText: 2013-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2019-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import util "rz:util/odin"

// Size of an enum without a fixed underlying type in bits.
@(private = "file")
DEFAULT_ENUM_SIZE :: 32

// The types whose size is being calculated. They are on the
// stack of the recursion, from the innermost to the outermost.
@(private = "file")
Visited :: struct {
	type:  ^Base_Type,
	outer: ^Visited,
}

@(private = "file")
size_of_composite :: proc "contextless" (typedb: ^Type_DB, type: ^Base_Type, outer: ^Visited) -> (size: u64) {
	for entry := outer; entry != nil; entry = entry.outer {
		if entry.type == type {
			return 0
		}
	}
	visited := Visited{type, outer}
	#partial switch type.kind {
	case .Struct:
		for member in members_of(type) {
			size += size_of_type(typedb, member.type, &visited)
		}
	case .Union:
		for member in members_of(type) {
			size = max(size, size_of_type(typedb, member.type, &visited))
		}
	case .Enum:
		size = size_of_type(typedb, type.type, &visited)
	case .Typedef:
		if target := rz_type_db_base_type_unwrap_typedef(typedb, type); target != nil {
			size = size_of_type(typedb, target, &visited)
		}
	}
	return
}

@(private = "file")
size_of_base_type :: proc "contextless" (typedb: ^Type_DB, type: ^Base_Type, outer: ^Visited) -> u64 {
	if !util.precondition(typedb != nil && type != nil) {
		return 0
	}
	switch type.kind {
	case .Atomic:
		return type.size
	case .Struct, .Union:
		return size_of_composite(typedb, type, outer)
	case .Enum:
		return size_of_composite(typedb, type, outer) if type.type != nil else DEFAULT_ENUM_SIZE
	case .Typedef:
		return size_of_composite(typedb, type, outer) if util.precondition(type.type != nil) else 0
	}
	util.warn_if_reached()
	return 0
}

@(private = "file")
size_of_type :: proc "contextless" (typedb: ^Type_DB, type: ^Type, outer: ^Visited) -> u64 {
	if !util.precondition(typedb != nil && type != nil) {
		return 0
	}
	#partial switch type.kind {
	case .Pointer, .Callable:
		return u64(rz_type_db_pointer_size(typedb))
	case .Array:
		return type.array.count * size_of_type(typedb, type.array.type, outer)
	}
	base := rz_type_db_get_base_type(typedb, type.identifier.name)
	return size_of_base_type(typedb, base, outer) if base != nil else 0
}

// Returns the size in bits for the target. A type which contains itself by value
// counts as 0 where it is repeated.
@(export)
rz_type_db_base_get_bitsize :: proc "c" (typedb: ^Type_DB, type: ^Base_Type) -> u64 {
	return size_of_base_type(typedb, type, nil)
}

@(export)
rz_type_db_get_bitsize :: proc "c" (typedb: ^Type_DB, type: ^Type) -> u64 {
	return size_of_type(typedb, type, nil)
}
