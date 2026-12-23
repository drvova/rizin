// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Only the values of a configuration are serialized, as <name>=<value>.
package rz_config

import "core:c"
import util "rz:util/odin"

@(private = "file")
Loader :: struct {
	config:   ^Config,
	// nil if no name is excluded
	excluded: ^util.String_Set,
}

@(private = "file")
is_excluded :: #force_inline proc "contextless" (excluded: ^util.String_Set, name: cstring) -> bool {
	return excluded != nil && util.rz_set_s_contains(excluded, name)
}

// Copy an array of names, which ends with nil or is nil.
@(private = "file")
load_excluded :: proc "contextless" (names: [^]cstring) -> (excluded: ^util.String_Set, ok: bool) {
	if names == nil {
		return nil, true
	}
	excluded = util.rz_set_s_new(.Duplicate)
	if excluded == nil {
		return nil, false
	}
	for index := 0; names[index] != nil; index += 1 {
		util.rz_set_s_add(excluded, names[index])
	}
	return excluded, true
}

// The names in exclude, an array which ends with nil or is nil, are not saved.
@(export)
rz_serialize_config_save :: proc "c" (db: ^util.Sdb, config: ^Config, exclude: [^]cstring) {
	if !util.precondition(db != nil && config != nil) {
		return
	}
	excluded, ok := load_excluded(exclude)
	if !ok {
		return
	}
	defer util.rz_set_s_free(excluded)
	for index := 0; index < int(config.sorted_vars.len); index += 1 {
		entry := &entries(config)[index]
		name := entry_name(entry)
		switch {
		case is_excluded(excluded, name):
		case entry.is_variable:
			value := rz_config_var_as_string(&entry.variable)
			util.sdb_set(db, name, value)
			util.free(rawptr(value))
		case:
			util.sdb_set(db, name, entry.node.value)
		}
	}
}

@(private = "file")
load_value :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	loader := (^Loader)(user)
	if is_excluded(loader.excluded, pair.key) {
		return true
	}
	entry := find_entry(loader.config, pair.key)
	switch {
	case entry == nil:
	case entry.is_variable:
		variable_parse(&entry.variable, pair.value)
	case:
		rz_config_set(loader.config, pair.key, pair.value)
	}
	return true
}

// Set the values of the entries which exist, unless they are in exclude, an
// array which ends with nil or is nil.
@(export)
rz_serialize_config_load :: proc "c" (db: ^util.Sdb, config: ^Config, exclude: [^]cstring) -> c.bool {
	if !util.precondition(db != nil && config != nil) {
		return false
	}
	loader := Loader {
		config = config,
	}
	ok: bool
	loader.excluded, ok = load_excluded(exclude)
	if !ok {
		return false
	}
	util.sdb_foreach(db, load_value, &loader)
	util.rz_set_s_free(loader.excluded)
	return true
}
