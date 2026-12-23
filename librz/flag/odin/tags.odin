// SPDX-FileCopyrightText: 2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_flag

import util "rz:util/odin"

@(private = "file")
PREFIX :: "tag."

@(private = "file")
Key :: [256]u8

// The key of a tag, whose name is truncated if it is too long.
@(private = "file")
tag_key :: proc "contextless" (buffer: ^Key, name: cstring) -> cstring {
	util.snprintf(raw_data(buffer), size_of(Key), PREFIX + "%s", name)
	return cstring(raw_data(buffer))
}

// Words are patterns for the names of flags, separated by spaces.
@(export)
rz_flag_tags_set :: proc "c" (flag: ^Flag, name, words: cstring) {
	if !util.precondition(flag != nil && name != nil && words != nil) {
		return
	}
	buffer: Key = ---
	util.sdb_set(flag.tags, tag_key(&buffer, name), words)
}

// Returns a new list of names, which it releases.
@(export)
rz_flag_tags_list :: proc "c" (flag: ^Flag) -> ^util.List {
	if !util.precondition(flag != nil) {
		return nil
	}
	names := util.rz_list_newf(util.free)
	pairs := util.sdb_get_items(flag.tags, false)
	defer util.rz_pvector_free(pairs)
	for entry in util.pointers(pairs) {
		key := (^util.SdbKv)(entry).key
		if len(key) > len(PREFIX) {
			util.rz_list_append(names, rawptr(util.rz_str_dup(cstring(([^]u8)(key)[len(PREFIX):]))))
		}
	}
	return names
}

// Remove all tags.
@(export)
rz_flag_tags_reset :: proc "c" (flag: ^Flag, name: cstring) {
	if util.precondition(flag != nil) {
		util.sdb_reset(flag.tags)
	}
}

// Returns a new list which borrows the flags of a tag. It has a flag once for each
// pattern which matches its name.
@(export)
rz_flag_tags_get :: proc "c" (flag: ^Flag, name: cstring) -> ^util.List {
	if !util.precondition(flag != nil && name != nil) {
		return nil
	}
	buffer: Key = ---
	items := util.rz_list_newf(nil)
	words := util.sdb_get(flag.tags, tag_key(&buffer, name))
	if words == nil {
		return items
	}
	defer util.free(rawptr(words))
	patterns := util.rz_str_split_list(([^]u8)(words), " ", 0)
	if patterns == nil {
		return items
	}
	defer util.rz_list_free(patterns)
	iterator := iterate_flags(flag)
	for item in next_flag(&iterator) {
		for node := patterns.head; node != nil; node = node.next {
			if util.rz_str_glob(item.name, cstring(node.val)) {
				util.rz_list_append(items, item)
			}
		}
	}
	return items
}
