// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Lists the spaces of variables, which are the parts of the names before the first dot.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
Space_Search :: struct {
	names: ^util.List,
	space: cstring,
}

// Returns the names of the spaces, or of the variables in a space without its name. The list owns
// the names.
@(export)
rz_core_config_in_space :: proc "c" (core: ^Core, space: cstring) -> ^util.List {
	if !util.precondition(core != nil && core.config != nil) {
		return nil
	}
	search := Space_Search {
		names = util.rz_list_newf(util.free),
		space = space,
	}
	if search.names != nil {
		config.rz_config_iterate_over(core.config, collect_name, &search)
	}
	return search.names
}

@(private = "file")
collect_name :: proc "c" (entry: ^config.Entry, user: rawptr) -> c.bool {
	search := (^Space_Search)(user)
	name := config.rz_config_entry_get_name(entry)
	dot := libc.strchr(name, '.')
	space_length := int(uintptr(dot) - uintptr(rawptr(name))) if dot != nil else int(libc.strlen(name))

	if util.str_is_empty(search.space) {
		add_name(search.names, util.rz_str_ndup(([^]u8)(name), space_length))
		return true
	}
	if dot != nil && string(([^]u8)(name)[:space_length]) == string(search.space) {
		add_name(search.names, util.rz_str_dup(cstring(dot[1:])))
	}
	return true
}

// Takes over the name. Each name is only added once.
@(private = "file")
add_name :: proc "contextless" (names: ^util.List, name: cstring) {
	for item := names.head; item != nil; item = item.next {
		if cstring(item.val) == name {
			util.free(rawptr(name))
			return
		}
	}
	util.rz_list_append(names, rawptr(name))
}
