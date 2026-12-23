// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Conversion between offsets into a type and paths to its members, for example
// "Struct.array[3].member".
package rz_type

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_db_base_type_unwrap_typedef :: proc(typedb: ^Type_DB, type: ^Base_Type) -> ^Type ---
	rz_type_db_get_base_type :: proc(typedb: ^Type_DB, name: cstring) -> ^Base_Type ---
	rz_type_db_get_base_types :: proc(typedb: ^Type_DB) -> ^util.List ---
	rz_type_db_get_bitsize :: proc(typedb: ^Type_DB, type: ^Type) -> u64 ---
	rz_type_free :: proc(type: ^Type) ---
	rz_type_get_base_type :: proc(typedb: ^Type_DB, type: ^Type) -> ^Base_Type ---
	rz_type_identifier_of_base_type_str :: proc(typedb: ^Type_DB, name: cstring) -> ^Type ---
}

// The path takes the ownership of the text, but not of the type.
@(export)
rz_type_path_new :: proc "c" (type: ^Type, path: cstring) -> ^Type_Path {
	if !util.precondition(type != nil && path != nil) {
		return nil
	}
	result := (^Type_Path)(util.calloc(1, size_of(Type_Path)))
	if result == nil {
		util.free(rawptr(path))
		return nil
	}
	result^ = {type, path}
	return result
}

@(export)
rz_type_path_free :: proc "c" (path: ^Type_Path) {
	if path == nil {
		return
	}
	util.free(rawptr(path.path))
	util.free(path)
}

@(private = "file")
release_path :: proc "c" (path: rawptr) {
	rz_type_path_free((^Type_Path)(path))
}

// Compares without the length of text, which is usually different from name.
@(private = "file")
has_text :: #force_inline proc "contextless" (text: cstring, name: string) -> bool {
	bytes := ([^]u8)(text)
	for i in 0 ..< len(name) {
		if bytes[i] != name[i] {
			return false
		}
	}
	return bytes[len(name)] == 0
}

@(private = "file")
log_error :: #force_no_inline proc "contextless" (format, argument: cstring, location := #caller_location) {
	util.rz_log("rz_type_offset_by_path", #file, u32(location.line), .Error, nil, format, argument)
}

@(private = "file")
log_character :: #force_no_inline proc "contextless" (format: cstring, character: u8, location := #caller_location) {
	util.rz_log("rz_type_offset_by_path", #file, u32(location.line), .Error, nil, format, c.int(i8(character)))
}

// The unread part of a path starts at position.
@(private = "file")
Cursor :: struct {
	path:     [^]u8,
	position: int,
}

@(private = "file")
current :: #force_inline proc "contextless" (cursor: ^Cursor) -> u8 {
	return cursor.path[cursor.position]
}

@(private = "file")
log_unexpected :: #force_no_inline proc "contextless" (cursor: ^Cursor, location := #caller_location) {
	util.rz_log(
		"rz_type_offset_by_path",
		#file,
		u32(location.line),
		.Error,
		nil,
		"Unexpected character '%c' at position %lu\n",
		c.int(i8(current(cursor))),
		c.ulong(cursor.position),
	)
}

@(private = "file")
is_identifier_character :: #force_inline proc "contextless" (character: u8) -> bool {
	switch character {
	case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '_':
		return true
	case 0 ..< 0x80:
		return false
	}
	// Depends on the locale.
	return libc.isalnum(c.int(character)) != 0
}

@(private = "file")
take_identifier :: proc "contextless" (cursor: ^Cursor) -> string {
	start := cursor.position
	for is_identifier_character(current(cursor)) {
		cursor.position += 1
	}
	return string(cursor.path[start:cursor.position])
}

// Returns the size in bits of an array element, which can be an array itself,
// or false if its type is unknown or the size is too large.
@(private = "file")
element_bitsize :: proc "contextless" (typedb: ^Type_DB, element: ^Type) -> (size: i64, ok: bool) {
	count: i64 = 1
	type := element
	for ; type.kind == .Array; type = type.array.type {
		product, overflow := intrinsics.overflow_mul(count, i64(type.array.count))
		if type.array.count > u64(max(i64)) || overflow {
			log_error("Too many array subscriptions\n", nil)
			return 0, false
		}
		count = product
	}
	bits: u64
	if type.kind == .Identifier {
		base := rz_type_get_base_type(typedb, type)
		if base == nil {
			log_error("Could not find the type of the array elements\n", nil)
			return 0, false
		}
		// Known sizes include the padding.
		bits = base.size
	}
	if bits == 0 {
		bits = rz_type_db_get_bitsize(typedb, type)
	}
	total, overflow := intrinsics.overflow_mul(count, i64(bits))
	if bits > u64(max(i64)) || overflow {
		log_error("The size of the array elements is too large\n", nil)
		return 0, false
	}
	return total, true
}

// Follows one subscript per dimension of the array, adds the distance in bits
// to offset and returns the type of the element, or nil on failure. An index
// may exceed the length of the array, for example to compute the offset of an
// access out of bounds.
@(private = "file")
walk_subscripts :: proc "contextless" (typedb: ^Type_DB, array: ^Type, cursor: ^Cursor, offset: ^i64) -> ^Type {
	type := array
	for type.kind == .Array {
		size, known := element_bitsize(typedb, type.array.type)
		if !known {
			return nil
		}
		if current(cursor) != '[' {
			log_character("Expected '[' got '%c'\n", current(cursor))
			return nil
		}
		cursor.position += 1
		start := cursor.position
		for current(cursor) >= '0' && current(cursor) <= '9' {
			cursor.position += 1
		}
		if current(cursor) != ']' {
			log_character("Expected ']' got '%c'\n", current(cursor))
			return nil
		}
		text := util.rz_str_ndup(cursor.path[start:], cursor.position - start)
		index := util.rz_num_math_ut64(nil, text)
		util.free(rawptr(text))
		cursor.position += 1

		offset^ += size * i64(index)
		type = type.array.type
	}
	return type
}

// Follows ".member" and its subscripts, adds the distance in bits to offset and
// returns the type there, or nil on failure.
@(private = "file")
walk_member :: proc "contextless" (typedb: ^Type_DB, parent: ^Type, cursor: ^Cursor, offset: ^i64) -> ^Type {
	cursor.position += 1
	start := cursor.position
	name := take_identifier(cursor)
	base := rz_type_get_base_type(typedb, parent)
	if base == nil {
		log_error("Could not found btype for parent '%s'\n", parent.identifier.name)
		return nil
	}
	// The kind of the identifier comes from the C expression and can differ from
	// the stored type.
	if base.kind != .Struct && base.kind != .Union {
		log_error("'%s' is not a struct or union\n", base.name)
		return nil
	}
	found: ^Member
	for &member in members_of(base) {
		if has_text(member.name, name) {
			found = &member
			break
		}
	}
	if found == nil || found.type == nil {
		text := util.rz_str_ndup(cursor.path[start:], len(name))
		log_error("Invalid member '%s' for parent type\n", text)
		util.free(rawptr(text))
		return nil
	}
	offset^ += i64(found.offset * 8)
	switch current(cursor) {
	case '[':
		if found.type.kind != .Array {
			log_error("Expected array, got another type\n", nil)
			return nil
		}
		return walk_subscripts(typedb, found.type, cursor, offset)
	case '.', 0:
		return found.type
	}
	log_unexpected(cursor)
	return nil
}

@(private = "file")
walk_path :: proc "contextless" (typedb: ^Type_DB, root: ^Type, cursor: ^Cursor) -> i64 {
	offset: i64
	for type := root; current(cursor) != 0; {
		if current(cursor) != '.' {
			log_unexpected(cursor)
			return -1
		}
		if type.kind != .Identifier {
			log_error("parent is not identifier\n", nil)
			return -1
		}
		if type.identifier.kind != .Struct && type.identifier.kind != .Union {
			log_error("parent type kind is not struct or union\n", nil)
			return -1
		}
		type = walk_member(typedb, type, cursor, &offset)
		if type == nil {
			return -1
		}
	}
	return offset
}

// Returns the offset in bits of a path like "a.b[20].c", which starts with the
// name of a struct or union, or -1 on failure.
@(export)
rz_type_offset_by_path :: proc "c" (typedb: ^Type_DB, path: cstring) -> i64 {
	if !util.precondition(typedb != nil && path != nil) {
		return -1
	}
	cursor := Cursor {
		path = ([^]u8)(path),
	}
	length := len(take_identifier(&cursor))
	if current(&cursor) != '.' {
		log_unexpected(&cursor)
		return -1
	}
	name := util.rz_str_ndup(cursor.path, length)
	defer util.free(rawptr(name))
	root := rz_type_identifier_of_base_type_str(typedb, name)
	if root == nil {
		log_error("Could not find the type '%s'\n", name)
		return -1
	}
	defer rz_type_free(root)
	return walk_path(typedb, root, &cursor)
}

// The types which contain the current one, innermost first. Type libraries and
// projects can have a type that contains itself.
@(private = "file")
Container :: struct {
	type:  ^Base_Type,
	outer: ^Container,
}

@(private = "file")
is_inside :: proc "contextless" (container: ^Container, type: ^Base_Type) -> bool {
	for current := container; current != nil; current = current.outer {
		if current.type == type {
			return true
		}
	}
	return false
}

@(private = "file")
append_path :: proc "contextless" (paths: ^util.List, type: ^Type, text: cstring) {
	path := rz_type_path_new(type, text)
	if path != nil {
		util.rz_list_append(paths, path)
	}
}

// Appends the paths into type which match the offset in bytes and have at most
// depth components. All of them start with the prefix.
@(private = "file")
collect_base_paths :: proc "contextless" (
	typedb: ^Type_DB,
	paths: ^util.List,
	type: ^Base_Type,
	prefix: cstring,
	offset: u64,
	depth: c.uint,
	outer: ^Container,
) {
	if depth == 0 || is_inside(outer, type) {
		return
	}
	container := Container{type, outer}
	#partial switch type.kind {
	case .Struct:
		// Members which come from C declarations have no offset, so their
		// position is the sum of the sizes in front of them.
		position: u64
		for &member in members_of(type) {
			if position == offset {
				append_path(paths, member.type, util.rz_str_newf("%s.%s", prefix, member.name))
			}
			size := rz_type_db_get_bitsize(typedb, member.type) / 8
			if position + size > offset {
				path := util.rz_str_newf("%s.%s", prefix, member.name)
				collect_paths(typedb, paths, member.type, path, offset - position, depth - 1, &container)
				util.free(rawptr(path))
				break
			}
			position += size
		}
	case .Union:
		for &member in members_of(type) {
			path := util.rz_str_newf("%s.%s", prefix, member.name)
			if offset == 0 {
				append_path(paths, member.type, path)
			}
			collect_paths(typedb, paths, member.type, path, offset, depth - 1, &container)
			if offset != 0 {
				util.free(rawptr(path))
			}
		}
	case .Typedef:
		// Not a visible component of the path.
		if target := rz_type_db_base_type_unwrap_typedef(typedb, type); target != nil {
			collect_paths(typedb, paths, target, prefix, offset, depth, &container)
		}
	}
}

@(private = "file")
collect_paths :: proc "contextless" (
	typedb: ^Type_DB,
	paths: ^util.List,
	type: ^Type,
	prefix: cstring,
	offset: u64,
	depth: c.uint,
	outer: ^Container,
) {
	if !util.precondition(type != nil && prefix != nil) || depth == 0 {
		return
	}
	#partial switch type.kind {
	case .Identifier:
		if !util.precondition(type.identifier.name != nil) {
			return
		}
		if base := rz_type_db_get_base_type(typedb, type.identifier.name); base != nil {
			collect_base_paths(typedb, paths, base, prefix, offset, depth, outer)
		}
	case .Array:
		element := type.array.type
		if !util.precondition(element != nil) {
			return
		}
		stride := rz_type_db_get_bitsize(typedb, element) / 8
		if stride == 0 {
			return
		}
		index, rest := offset / stride, offset % stride
		if index >= type.array.count {
			return
		}
		path := util.rz_str_newf("%s[%llu]", prefix, index)
		if rest == 0 {
			append_path(paths, element, path)
		}
		collect_paths(typedb, paths, element, path, rest, depth - 1, outer)
		if rest != 0 {
			util.free(rawptr(path))
		}
	}
}

// Returns a list with ^Type_Path of all paths into the type which match the
// offset in bytes and have at most max_depth components.
@(export)
rz_base_type_path_by_offset :: proc "c" (typedb: ^Type_DB, type: ^Base_Type, offset: u64, max_depth: c.uint) -> ^util.List {
	if !util.precondition(typedb != nil && type != nil && type.name != nil) {
		return nil
	}
	paths := util.rz_list_newf(release_path)
	if paths != nil {
		collect_base_paths(typedb, paths, type, "", offset, max_depth, nil)
	}
	return paths
}

// Like rz_base_type_path_by_offset(), for example for an array.
@(export)
rz_type_path_by_offset :: proc "c" (typedb: ^Type_DB, type: ^Type, offset: u64, max_depth: c.uint) -> ^util.List {
	if !util.precondition(typedb != nil && type != nil) {
		return nil
	}
	paths := util.rz_list_newf(release_path)
	if paths != nil {
		collect_paths(typedb, paths, type, "", offset, max_depth, nil)
	}
	return paths
}

// Returns a list with ^Type_Path of the members of all structs and unions which
// are at the offset in bytes. The paths start with the name of the type.
@(export)
rz_type_db_get_by_offset :: proc "c" (typedb: ^Type_DB, offset: u64) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	types := rz_type_db_get_base_types(typedb)
	defer util.rz_list_free(types)
	paths := util.rz_list_newf(release_path)
	if types == nil || paths == nil {
		return paths
	}
	for node := types.head; node != nil; node = node.next {
		type := (^Base_Type)(node.val)
		if type.kind == .Struct || type.kind == .Union {
			collect_base_paths(typedb, paths, type, type.name, offset, 1, nil)
		}
	}
	return paths
}

@(private = "file")
struct_members :: proc "contextless" (typedb: ^Type_DB, name: cstring) -> []Member {
	type := rz_type_db_get_base_type(typedb, name)
	if type == nil || type.kind != .Struct {
		return nil
	}
	return members_of(type)
}

// Returns the sum of the sizes in bits of the members in front of member. This
// is the size of the struct if it has no such member.
@(export)
rz_type_db_struct_member_packed_offset :: proc "c" (typedb: ^Type_DB, name, member: cstring) -> u64 {
	if !util.precondition(typedb != nil && name != nil && member != nil) {
		return 0
	}
	offset: u64
	for &candidate in struct_members(typedb, name) {
		if util.strcmp(candidate.name, member) == 0 {
			break
		}
		offset += rz_type_db_get_bitsize(typedb, candidate.type)
	}
	return offset
}

// Returns the offset of the member in bytes, or 0 if the struct has none of that
// name.
@(export)
rz_type_db_struct_member_offset :: proc "c" (typedb: ^Type_DB, name, member: cstring) -> u64 {
	if !util.precondition(typedb != nil && name != nil && member != nil) {
		return 0
	}
	for &candidate in struct_members(typedb, name) {
		if util.strcmp(candidate.name, member) == 0 {
			return u64(candidate.offset)
		}
	}
	return 0
}
