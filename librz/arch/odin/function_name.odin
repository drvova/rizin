// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2019 thestr4ng3r <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The names of functions, and the search for the function of the type database
// which a name with prefixes and suffixes stands for.
package rz_arch

import "core:c"
import "core:c/libc"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_get_type_db :: proc(analysis: ^Analysis) -> ^types.Type_DB ---
}

@(private = "file")
MIN_MATCH_LENGTH :: 4

@(export)
rz_analysis_function_exists_with_name :: proc "c" (analysis: ^Analysis, name: cstring) -> c.bool {
	if !util.precondition(analysis != nil && !util.str_is_empty(name)) {
		return false
	}
	return util.ht_sp_find(analysis.ht_name_fun, name, nil) != nil
}

@(export)
rz_analysis_get_function_byname :: proc "c" (analysis: ^Analysis, name: cstring) -> ^Analysis_Function {
	return (^Analysis_Function)(util.ht_sp_find(analysis.ht_name_fun, name, nil))
}

// Returns false if another function has the name.
@(export)
rz_analysis_function_rename :: proc "c" (function: ^Analysis_Function, name: cstring) -> c.bool {
	if !util.precondition(function != nil && name != nil) {
		return false
	}
	table := function.analysis.ht_name_fun
	if existing := util.ht_sp_find(table, name, nil); existing != nil {
		return existing == function
	}
	new_name := util.rz_str_dup(name)
	if new_name == nil {
		return false
	}
	// A function which was never added is not in the table and may have no name yet.
	is_registered := function.name != nil && util.ht_sp_delete(table, function.name)
	util.free(rawptr(function.name))
	function.name = new_name
	if is_registered {
		util.ht_sp_insert(table, new_name, function)
	}
	return true
}

// Renames the function, with its address as a suffix if another one has the name.
// Returns the new name, or nil if that exists too.
@(export)
rz_analysis_function_force_rename :: proc "c" (function: ^Analysis_Function, name: cstring) -> cstring {
	if !util.precondition(function != nil && name != nil) {
		return nil
	}
	if rz_analysis_function_rename(function, name) {
		return function.name
	}
	unique := util.rz_str_newf("%s_%llx", name, function.addr)
	defer util.free(rawptr(unique))
	return function.name if rz_analysis_function_rename(function, unique) else nil
}

@(private = "file")
find_type_name :: proc "contextless" (typedb: ^types.Type_DB, name: cstring) -> cstring {
	if len(name) < MIN_MATCH_LENGTH || !types.rz_type_func_exist(typedb, name) {
		return nil
	}
	return util.rz_str_dup(name)
}

@(private = "file")
is_auto_named :: proc "contextless" (name: string) -> bool {
	return len(name) > 4 && (name[:4] == "fcn." || name[:4] == "loc.")
}

// Returns whether a prefix like "sym." or "imp." is at the offset.
@(private = "file")
has_prefix_at :: #force_inline proc "contextless" (name: string, offset: int) -> bool {
	return len(name) > 4 && offset + 3 < len(name) && name[offset + 3] == '.'
}

@(private = "file")
skip :: #force_inline proc "contextless" (name: cstring, count: int) -> cstring {
	return cstring(([^]u8)(name)[count:])
}

@(private = "file")
strip_standard_library :: proc "contextless" (name: cstring) -> cstring {
	switch {
	case bool(util.rz_str_startswith(name, "__isoc99_")):
		return skip(name, 9)
	case bool(util.rz_str_startswith(name, "__libc_")) && util.strstr(name, "_main") == nil:
		return skip(name, 7)
	case bool(util.rz_str_startswith(name, "__GI_")):
		return skip(name, 5)
	}
	return name
}

// Returns whether rizin made up the name, or added a prefix to it.
@(export)
rz_analysis_function_is_autonamed :: proc "c" (name: cstring) -> c.bool {
	text := string(name)
	return c.bool(len(text) >= MIN_MATCH_LENGTH && (is_auto_named(text) || has_prefix_at(text, 0)))
}

// Strips the prefixes of rizin, of the standard library and of Windows libraries,
// and then a numeric suffix, until the type database has a function with the name.
// Returns a new string, or nil.
@(export)
rz_analysis_function_name_guess :: proc "c" (typedb: ^types.Type_DB, name: cstring) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	text := string(name)
	if len(text) < MIN_MATCH_LENGTH || is_auto_named(text) {
		return nil
	}
	offset := 0
	for has_prefix_at(text, offset) {
		offset += 4
	}
	stripped := strip_standard_library(skip(name, offset))
	if library := util.strstr(stripped, "dll_"); library != nil {
		stripped = skip(library, 3)
	}
	if found := find_type_name(typedb, stripped); found != nil {
		return found
	}

	copy := util.rz_str_dup(stripped)
	if copy == nil {
		return nil
	}
	defer util.free(rawptr(copy))
	suffix := util.rz_str_lchr(copy, '_')
	if suffix != nil && util.rz_str_isnumber(skip(suffix, 1)) {
		([^]u8)(suffix)[0] = 0
	}
	if ([^]u8)(copy)[0] != '_' {
		return nil
	}
	return find_type_name(typedb, skip(copy, 1))
}

// Returns the name of the function in the type database for the name of a function,
// or nil. The caller frees it.
@(export)
rz_analysis_function_name_resolve :: proc "c" (analysis: ^Analysis, name: cstring) -> cstring {
	if !util.precondition(analysis != nil && !util.str_is_empty(name)) {
		return nil
	}
	typedb := rz_analysis_get_type_db(analysis)
	if types.rz_type_func_exist(typedb, name) {
		return util.rz_str_dup(name)
	}
	last := name
	if dot := libc.strrchr(([^]u8)(name), '.'); dot != nil {
		last = skip(cstring(dot), 1)
	}
	if types.rz_type_func_exist(typedb, last) {
		return util.rz_str_dup(last)
	}
	return rz_analysis_function_name_guess(typedb, name)
}
