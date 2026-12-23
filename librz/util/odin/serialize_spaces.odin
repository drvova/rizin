// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The SDB has these keys and the sub-namespace KEY_SPACES, in which the names
// of the spaces are the keys. The stack is a JSON array of names, whose last
// element is the current space.
@(private = "file")
KEY_NAME :: "name"
@(private = "file")
KEY_STACK :: "spacestack"
@(private = "file")
KEY_SPACES :: "spaces"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_set :: proc(db: rawptr, key, value: cstring) -> c.bool ---
	sdb_get :: proc(db: rawptr, key: cstring) -> cstring ---
	sdb_ns :: proc(db: rawptr, name: cstring, create: c.int) -> rawptr ---
	sdb_foreach :: proc(db: rawptr, callback: proc "c" (user: rawptr, pair: ^HtSSKv) -> c.bool, user: rawptr) -> c.bool ---
}

@(export)
rz_serialize_spaces_save :: proc "c" (db: rawptr, spaces: ^Spaces) {
	sdb_set(db, KEY_NAME, spaces.name)

	json := pj_new()
	if json == nil {
		return
	}
	pj_a(json)
	for node := spaces.stack.head; node != nil; node = node.next {
		pj_s(json, cstring(node.val))
	}
	pj_s(json, selected_name(spaces))
	pj_end(json)
	sdb_set(db, KEY_STACK, cstring(pj_string(json)))
	pj_free(json)

	spaces_foreach(spaces, proc "contextless" (space: ^Space, db: rawptr) {
			sdb_set(db, space.name, "s")
		}, sdb_ns(db, KEY_SPACES, 1))
}

// Append an error to a RzSerializeResultInfo, which may be nil.
@(private = "file")
report :: proc "contextless" (result: ^List, message: cstring) {
	if result != nil {
		rz_list_push(result, rawptr(rz_str_dup(message)))
	}
}

@(private = "file")
load_space :: proc "c" (spaces: rawptr, pair: ^HtSSKv) -> c.bool {
	rz_spaces_add((^Spaces)(spaces), pair.key)
	return true
}

// Replace the content of spaces, and its name if load_name is set. The previous
// content is lost on failure, except if the name is missing.
@(export)
rz_serialize_spaces_load :: proc "c" (db: rawptr, spaces: ^Spaces, load_name: c.bool, result: ^List) -> c.bool {
	if load_name {
		name := sdb_get(db, KEY_NAME)
		if name == nil {
			report(result, "failed to get spaces name from db")
			return false
		}
		free(rawptr(spaces.name))
		spaces.name = name
	}

	rz_spaces_purge(spaces)

	db_spaces := sdb_ns(db, KEY_SPACES, 0)
	if db_spaces == nil {
		report(result, "failed to get spaces sub-namespace")
		return false
	}
	sdb_foreach(db_spaces, load_space, spaces)

	stack := sdb_get(db, KEY_STACK)
	if stack == nil {
		report(result, "spacestack is missing")
		return false
	}
	// The parser changes the text, and the result refers to it.
	json := rz_json_parse(([^]u8)(stack))
	ok := load_stack(spaces, json, result)
	rz_json_free(json)
	free(rawptr(stack))
	return c.bool(ok)
}

@(private = "file")
load_stack :: proc "contextless" (spaces: ^Spaces, json: ^Json, result: ^List) -> bool {
	if json == nil {
		report(result, "failed to parse stackspace json")
		return false
	}
	if json.type != .Array {
		report(result, "stackspace json is not an array")
		return false
	}
	for element := json.children.first; element != nil; element = element.next {
		if element.type != .String {
			report(result, "stackspace element is not a string")
			return false
		}
		space := rz_spaces_get(spaces, element.text)
		rz_list_append(spaces.stack, rawptr(space.name if space != nil else ALL_SPACES))
	}
	rz_spaces_pop(spaces)
	return true
}
