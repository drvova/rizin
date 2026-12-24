// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// Global variables. The table by name owns them, the tree is sorted by address.
// A variable which was added also has a flag in the space "globals".
package rz_arch

import "core:c"
import flag "rz:flag/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_xrefs_get_to :: proc(analysis: ^Analysis, addr: u64) -> ^util.List ---
}

#assert(offset_of(Analysis_Var_Global, rb) == 0)

@(private = "file")
compare_address :: proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, _: rawptr) -> c.int {
	addr := (^u64)(incoming)^
	other := (^Analysis_Var_Global)(in_tree).addr
	return c.int(addr > other) - c.int(addr < other)
}

@(private = "file")
size_of_type :: proc "contextless" (analysis: ^Analysis, type: ^types.Type) -> u64 {
	return types.rz_type_db_get_bitsize(analysis.typedb, type) / 8 if type != nil else 0
}

@(export)
rz_analysis_var_global_new :: proc "c" (name: cstring, addr: u64) -> ^Analysis_Var_Global {
	if !util.precondition(name != nil) {
		return nil
	}
	global := (^Analysis_Var_Global)(util.calloc(1, size_of(Analysis_Var_Global)))
	if global == nil {
		return nil
	}
	global.name = util.rz_str_dup(name)
	global.addr = addr
	global.coord = {
		decl_line = max(u32),
		decl_col  = max(u32),
	}
	util.rz_vector_init(&global.constraints, size_of(types.Constraint), nil, nil)
	return global
}

@(private = "file")
set_type :: proc "contextless" (global: ^Analysis_Var_Global, type: ^types.Type) {
	global.type = type
	if item := rz_analysis_var_global_get_flag_item(global); item != nil {
		item.size = size_of_type(global.analysis, type)
	}
}

// Takes the ownership of global if it returns true. Neither its name nor its
// address may belong to another variable.
@(export)
rz_analysis_var_global_add :: proc "c" (analysis: ^Analysis, global: ^Analysis_Var_Global) -> c.bool {
	if !util.precondition(analysis != nil && global != nil) {
		return false
	}
	existing := rz_analysis_var_global_get_byaddr_in(analysis, global.addr)
	if existing == nil {
		// A variable of unknown size contains no address, but occupies its own one.
		existing = rz_analysis_var_global_get_byaddr_at(analysis, global.addr)
	}
	if existing == nil {
		existing = rz_analysis_var_global_get_byname(analysis, global.name)
	}
	if existing != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Global variable %s at 0x%llx already exists!\n",
			existing.name,
			c.ulonglong(existing.addr),
		)
		return false
	}
	tree := &analysis.global_var_tree
	if !util.rz_rbtree_aug_insert(tree, &global.addr, &global.rb, compare_address, nil, nil) {
		return false
	}
	if !util.ht_sp_insert(analysis.ht_global_var, global.name, global) {
		util.rz_rbtree_delete(tree, &global.addr, compare_address, nil, nil, nil)
		return false
	}

	global.analysis = analysis
	flags := analysis.flb.flag
	util.rz_spaces_push(&flags.spaces, "globals")
	flag.rz_flag_set(flags, global.name, global.addr, u32(size_of_type(analysis, global.type)))
	util.rz_spaces_pop(&flags.spaces)
	return true
}

// Creates and adds a variable, which owns type. type is also freed on failure.
@(export)
rz_analysis_var_global_create_with_sourceline :: proc "c" (
	analysis: ^Analysis,
	name: cstring,
	type: ^types.Type,
	addr: u64,
	file: cstring,
	line, column: u32,
) -> c.bool {
	if !util.precondition(analysis != nil && name != nil && type != nil) {
		return false
	}
	global := rz_analysis_var_global_new(name, addr)
	if global == nil {
		return false
	}
	set_type(global, type)
	if !rz_analysis_var_global_add(analysis, global) {
		rz_analysis_var_global_free(global)
		return false
	}
	global.coord = {
		decl_file = util.rz_str_constpool_get(&analysis.constpool, file),
		decl_line = line,
		decl_col  = column,
	}
	return true
}

@(export)
rz_analysis_var_global_create :: proc "c" (
	analysis: ^Analysis,
	name: cstring,
	type: ^types.Type,
	addr: u64,
) -> c.bool {
	if !util.precondition(analysis != nil && name != nil && type != nil) {
		return false
	}
	return rz_analysis_var_global_create_with_sourceline(analysis, name, type, addr, nil, max(u32), max(u32))
}

// Also removes its flag.
@(export)
rz_analysis_var_global_free :: proc "c" (global: ^Analysis_Var_Global) {
	if global == nil {
		return
	}
	if item := rz_analysis_var_global_get_flag_item(global); item != nil {
		flag.rz_flag_unset(global.analysis.flb.flag, item)
	}
	util.free(rawptr(global.name))
	types.rz_type_free(global.type)
	util.rz_vector_fini(&global.constraints)
	util.free(global)
}

// Returns the flag that was created along with the variable, or nil if it was
// deleted since then.
@(export)
rz_analysis_var_global_get_flag_item :: proc "c" (global: ^Analysis_Var_Global) -> ^flag.Flag_Item {
	if !util.precondition(global != nil) {
		return nil
	}
	if global.analysis == nil {
		return nil
	}
	item := flag.rz_flag_get(global.analysis.flb.flag, global.name)
	return item if item != nil && item.offset == global.addr else nil
}

// Removes and frees the variable.
@(export)
rz_analysis_var_global_delete :: proc "c" (analysis: ^Analysis, global: ^Analysis_Var_Global) -> c.bool {
	if !util.precondition(analysis != nil && global != nil) {
		return false
	}
	// The table frees the variable, so it must be the last one.
	return(
		util.rz_rbtree_delete(&analysis.global_var_tree, &global.addr, compare_address, nil, nil, nil) &&
		util.ht_sp_delete(analysis.ht_global_var, global.name) \
	)
}

@(export)
rz_analysis_var_global_delete_byname :: proc "c" (analysis: ^Analysis, name: cstring) -> c.bool {
	if !util.precondition(analysis != nil && name != nil) {
		return false
	}
	global := rz_analysis_var_global_get_byname(analysis, name)
	if global == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No global variable found having name %s\n", name)
		return false
	}
	return rz_analysis_var_global_delete(analysis, global)
}

@(export)
rz_analysis_var_global_delete_byaddr_at :: proc "c" (analysis: ^Analysis, addr: u64) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	global := rz_analysis_var_global_get_byaddr_at(analysis, addr)
	if global == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"No global variable found at 0x%llx\n",
			c.ulonglong(addr),
		)
		return false
	}
	return rz_analysis_var_global_delete(analysis, global)
}

@(export)
rz_analysis_var_global_delete_byaddr_in :: proc "c" (analysis: ^Analysis, addr: u64) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	global := rz_analysis_var_global_get_byaddr_in(analysis, addr)
	if global == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"No global variable found in 0x%llx\n",
			c.ulonglong(addr),
		)
		return false
	}
	return rz_analysis_var_global_delete(analysis, global)
}

@(export)
rz_analysis_var_global_get_byname :: proc "c" (analysis: ^Analysis, name: cstring) -> ^Analysis_Var_Global {
	if !util.precondition(analysis != nil && name != nil) {
		return nil
	}
	return (^Analysis_Var_Global)(util.ht_sp_find(analysis.ht_global_var, name, nil))
}

// Returns the variable which starts at addr.
@(export)
rz_analysis_var_global_get_byaddr_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Var_Global {
	if !util.precondition(analysis != nil) {
		return nil
	}
	key := addr
	return (^Analysis_Var_Global)(util.rz_rbtree_find(analysis.global_var_tree, &key, compare_address, nil))
}

// Returns the variable which contains addr.
@(export)
rz_analysis_var_global_get_byaddr_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Var_Global {
	if !util.precondition(analysis != nil) {
		return nil
	}
	key := addr
	global := (^Analysis_Var_Global)(
		util.rz_rbtree_upper_bound(analysis.global_var_tree, &key, compare_address, nil),
	)
	if global == nil || addr - global.addr >= size_of_type(analysis, global.type) {
		return nil
	}
	return global
}

// Returns a list which does not own the variables.
@(export)
rz_analysis_var_global_get_all :: proc "c" (analysis: ^Analysis) -> ^util.List {
	if !util.precondition(analysis != nil) {
		return nil
	}
	globals := util.rz_list_new()
	if globals == nil {
		return nil
	}
	util.ht_sp_foreach(analysis.ht_global_var, proc "c" (user: rawptr, _: cstring, global: rawptr) -> c.bool {
			util.rz_list_append((^util.List)(user), global)
			return true
		}, globals)
	return globals
}

// Changes nothing and returns false if there is no variable with the old name or
// already one with the new name.
@(export)
rz_analysis_var_global_rename :: proc "c" (analysis: ^Analysis, old_name, new_name: cstring) -> c.bool {
	if !util.precondition(analysis != nil && old_name != nil && new_name != nil) {
		return false
	}
	global := rz_analysis_var_global_get_byname(analysis, old_name)
	if global == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Global variable '%s' does not exist!\n", old_name)
		return false
	}
	if rz_analysis_var_global_get_byname(analysis, new_name) != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Global variable '%s' already exists!\n", new_name)
		return false
	}
	name := util.rz_str_dup(new_name)
	if name == nil {
		return false
	}
	if item := rz_analysis_var_global_get_flag_item(global); item != nil {
		flag.rz_flag_rename(analysis.flb.flag, item, new_name)
	}
	// old_name can be the name of the variable itself.
	is_updated := util.ht_sp_update_key(analysis.ht_global_var, old_name, new_name)
	util.free(rawptr(global.name))
	global.name = name
	return is_updated
}

// Takes the ownership of type.
@(export)
rz_analysis_var_global_set_type :: proc "c" (global: ^Analysis_Var_Global, type: ^types.Type) {
	if !util.precondition(global != nil && type != nil) {
		return
	}
	types.rz_type_free(global.type)
	set_type(global, type)
}

@(export)
rz_analysis_var_global_add_constraint :: proc "c" (global: ^Analysis_Var_Global, constraint: ^types.Constraint) {
	if !util.precondition(global != nil && constraint != nil) {
		return
	}
	util.rz_vector_push(&global.constraints, constraint)
}

@(export)
rz_analysis_var_global_clear_constraints :: proc "c" (global: ^Analysis_Var_Global) {
	if !util.precondition(global != nil) {
		return
	}
	util.rz_vector_clear(&global.constraints)
}

@(export)
rz_analysis_var_global_get_constraints_readable :: proc "c" (global: ^Analysis_Var_Global) -> cstring {
	if !util.precondition(global != nil) {
		return nil
	}
	return types.rz_type_interval_constraints_as_string(&global.constraints)
}

@(export)
rz_analysis_var_global_xrefs :: proc "c" (analysis: ^Analysis, global: ^Analysis_Var_Global) -> ^util.List {
	if !util.precondition(analysis != nil && global != nil) {
		return nil
	}
	return rz_analysis_xrefs_get_to(analysis, global.addr)
}
