// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "core:c"
import util "rz:util/odin"

@(export)
rz_il_variable_new :: proc "c" (name: cstring, sort: Sort) -> ^Variable {
	if !util.precondition(name != nil) {
		return nil
	}
	variable := (^Variable)(util.calloc(1, size_of(Variable)))
	if variable == nil {
		return nil
	}
	variable.name = util.rz_str_dup(name)
	if variable.name == nil {
		util.free(variable)
		return nil
	}
	variable.sort = sort
	return variable
}

@(export)
rz_il_variable_free :: proc "c" (variable: ^Variable) {
	if variable == nil {
		return
	}
	util.free(rawptr(variable.name))
	util.free(variable)
}

@(private = "file")
release_variable :: proc "c" (variable: rawptr) {
	rz_il_variable_free((^Variable)(variable))
}

@(private = "file")
release_value :: proc "c" (value: rawptr) {
	rz_il_value_free((^Value)(value))
}

// On failure all members are nil, so rz_il_var_set_fini() is possible, but not
// necessary.
@(export)
rz_il_var_set_init :: proc "c" (set: ^Variable_Set) -> c.bool {
	if !util.precondition(set != nil) {
		return false
	}
	set^ = {}
	vars := util.ht_sp_new(.Duplicate, nil, release_variable)
	if vars == nil {
		return false
	}
	contents := util.ht_sp_new(.Duplicate, nil, release_value)
	if contents == nil {
		util.ht_sp_free(vars)
		return false
	}
	set^ = {vars, contents}
	return true
}

@(export)
rz_il_var_set_fini :: proc "c" (set: ^Variable_Set) {
	util.ht_sp_free(set.vars)
	util.ht_sp_free(set.contents)
}

// This runs after every step of the VM, so it keeps the memory of the tables.
@(export)
rz_il_var_set_reset :: proc "c" (set: ^Variable_Set) {
	if set.vars == nil || set.contents == nil {
		// The initialization failed, try it again.
		rz_il_var_set_fini(set)
		rz_il_var_set_init(set)
		return
	}
	if set.vars.size != 0 {
		util.ht_sp_clear(set.vars)
	}
	if set.contents.size != 0 {
		util.ht_sp_clear(set.contents)
	}
}

// Returns nil if a variable of this name exists already, which is not changed.
@(export)
rz_il_var_set_create_var :: proc "c" (set: ^Variable_Set, name: cstring, sort: Sort) -> ^Variable {
	if !util.precondition(set != nil && name != nil) {
		return nil
	}
	if util.ht_sp_find(set.vars, name, nil) != nil {
		return nil
	}
	variable := rz_il_variable_new(name, sort)
	if variable == nil {
		return nil
	}
	util.ht_sp_insert(set.vars, name, variable)
	return variable
}

// Returns the value of the variable, which the caller has to free, or nil if it
// had none.
@(export)
rz_il_var_set_remove_var :: proc "c" (set: ^Variable_Set, name: cstring) -> ^Value {
	if !util.precondition(set != nil && name != nil) {
		return nil
	}
	util.ht_sp_delete(set.vars, name)
	content := util.ht_sp_find_kv(set.contents, name, nil)
	if content == nil {
		return nil
	}
	value := (^Value)(content.value)
	content.value = nil
	util.ht_sp_delete(set.contents, name)
	return value
}

// Set the value of an existing variable, whose sort must match. Always takes
// the ownership of value.
@(export)
rz_il_var_set_bind :: proc "c" (set: ^Variable_Set, name: cstring, value: ^Value) -> c.bool {
	if !util.precondition(set != nil && name != nil && value != nil) {
		return false
	}
	variable := (^Variable)(util.ht_sp_find(set.vars, name, nil))
	if variable == nil || !sort_is_equal(variable.sort, rz_il_value_get_sort(value)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Attempted to bind value to non-existent variable \"%s\"\n" if variable == nil else "Attempted to bind mis-sorted value to variable \"%s\"\n",
			name,
		)
		rz_il_value_free(value)
		return false
	}
	// ht_sp_update() would duplicate the name for each write.
	if content := util.ht_sp_find_kv(set.contents, name, nil); content != nil {
		rz_il_value_free((^Value)(content.value))
		content.value = value
		return true
	}
	util.ht_sp_insert(set.contents, name, value)
	return true
}

@(export)
rz_il_var_set_get :: proc "c" (set: ^Variable_Set, name: cstring) -> ^Variable {
	return (^Variable)(util.ht_sp_find(set.vars, name, nil))
}

@(private = "file")
collect_variable :: proc "c" (user: rawptr, name: cstring, variable: rawptr) -> c.bool {
	variable := variable
	util.rz_vector_push(&(^util.Pointer_Vector)(user).v, rawptr(&variable))
	return true
}

// Returns a vector of all ^Variable, which it does not own.
@(export)
rz_il_var_set_get_all :: proc "c" (set: ^Variable_Set) -> ^util.Pointer_Vector {
	if !util.precondition(set != nil) {
		return nil
	}
	result := util.rz_pvector_new(nil)
	if result == nil {
		return nil
	}
	util.ht_sp_foreach(set.vars, collect_variable, result)
	return result
}

@(export)
rz_il_var_set_get_value :: proc "c" (set: ^Variable_Set, name: cstring) -> ^Value {
	if !util.precondition(set != nil && name != nil) {
		return nil
	}
	return (^Value)(util.ht_sp_find(set.contents, name, nil))
}

@(export)
rz_il_var_kind_name :: proc "c" (kind: Variable_Kind) -> cstring {
	switch kind {
	case .Global:
		return "global"
	case .Local:
		return "local"
	case .Local_Pure:
		return "local pure"
	}
	return "invalid"
}
