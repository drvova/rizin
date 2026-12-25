// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The variables of functions.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// The n-th element of the vector of a function, whose elements may be removed
// in the course of a loop.
@(private = "file")
var_at :: #force_inline proc "contextless" (fcn: ^Analysis_Function, index: c.size_t) -> ^Analysis_Var {
	return (^Analysis_Var)(([^]rawptr)(fcn.vars.v.a)[index])
}

@(export)
rz_analysis_var_init :: proc "c" (var: ^Analysis_Var) {
	if !util.precondition(var != nil) {
		return
	}
	var^ = {}
	util.rz_vector_init(&var.accesses, size_of(Analysis_Var_Access), nil, nil)
	util.rz_vector_init(&var.constraints, size_of(types.Constraint), nil, nil)
}

@(export)
rz_analysis_var_fini :: proc "c" (var: ^Analysis_Var) {
	if !util.precondition(var != nil) {
		return
	}
	rz_analysis_var_clear_accesses(var)
	types.rz_type_free(var.type)
	var.type = nil
	util.rz_vector_fini(&var.constraints)
	util.free(rawptr(var.name))
	var.name = nil
	util.free(rawptr(var.comment))
	var.comment = nil
	rz_analysis_var_storage_fini(&var.storage)
}

@(export)
rz_analysis_var_new :: proc "c" () -> ^Analysis_Var {
	var := (^Analysis_Var)(util.malloc(size_of(Analysis_Var)))
	if var != nil {
		rz_analysis_var_init(var)
	}
	return var
}

@(export)
rz_analysis_var_free :: proc "c" (var: ^Analysis_Var) {
	if var != nil {
		rz_analysis_var_fini(var)
		util.free(var)
	}
}

// Removes the variable from its function and frees it.
@(export)
rz_analysis_var_delete :: proc "c" (var: ^Analysis_Var) {
	if !util.precondition(var != nil && var.fcn != nil) {
		return
	}
	util.rz_pvector_remove_data(&var.fcn.vars, var)
	rz_analysis_var_free(var)
}

@(private = "file")
type_name_of_size :: proc "contextless" (size: c.int) -> cstring {
	switch size {
	case 1:
		return "int8_t"
	case 2:
		return "int16_t"
	case 4:
		return "int32_t"
	case 8:
		return "int64_t"
	}
	return nil
}

@(private = "file")
default_type :: proc "contextless" (analysis: ^Analysis, size: c.int) -> ^types.Type {
	name := type_name_of_size(size)
	if name == nil {
		name = type_name_of_size(analysis.bits)
	}
	if name == nil {
		name = "int32_t"
	}
	type := (^types.Type)(util.calloc(1, size_of(types.Type)))
	if type == nil {
		return nil
	}
	type.kind = .Identifier
	type.identifier.kind = .Unspecified
	type.identifier.name = util.rz_str_dup(name)
	if type.identifier.name == nil {
		util.free(type)
		return nil
	}
	return type
}

// Deletes all other stack variables which start inside of var, unless var is an
// argument.
@(export)
rz_analysis_var_resolve_overlaps :: proc "c" (var: ^Analysis_Var) {
	if rz_analysis_var_is_arg(var) || var.storage.type != .Stack {
		return
	}
	fcn := var.fcn
	typedb := fcn.analysis.typedb
	// Access widths do not establish source variable boundaries: a wide
	// initializer may cover several scalars. Keep overlapping atomic
	// candidates until stronger type information is available.
	if types.rz_type_is_strictly_atomic(typedb, var.type) {
		return
	}
	size := types.rz_type_db_get_bitsize(typedb, var.type) / 8
	if size == 0 {
		return
	}
	for i: c.size_t = 0; i < fcn.vars.v.len; {
		other := var_at(fcn, i)
		if other != nil && other.storage.type == .Stack {
			// The variable can end at or above offset 0, so the end may wrap around.
			distance := u64(other.storage.stack_off) - u64(var.storage.stack_off)
			if distance != 0 && distance < size && util.strcmp(var.name, other.name) != 0 {
				rz_analysis_var_delete(other)
				continue
			}
		}
		i += 1
	}
}

// Adds or updates the variable at the given storage, which gets the name and a
// copy of the type. Without a type, a new variable gets a default one for size.
// Callable signatures referenced by type are borrowed and must outlive the
// variable. The variable takes the ownership of the pieces of a composite,
// unless nil is returned because the name already exists.
@(export)
rz_analysis_function_set_var :: proc "c" (
	fcn: ^Analysis_Function,
	storage: ^Analysis_Var_Storage,
	type: ^types.Type,
	size: c.int,
	name: cstring,
) -> ^Analysis_Var {
	if !util.precondition(fcn != nil && name != nil) {
		return nil
	}
	if existing := rz_analysis_function_get_var_byname(fcn, name); existing != nil {
		if !rz_analysis_var_storage_equals(&existing.storage, storage) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Info,
				nil,
				"var name %s already exists at a different kind+delta\n",
				name,
			)
		}
		return nil
	}
	var := rz_analysis_function_get_var_at(fcn, storage)
	if var == nil {
		var = rz_analysis_var_new()
		if var == nil {
			return nil
		}
		var.fcn = fcn
		util.rz_vector_push(&fcn.vars.v, &var)
	} else {
		util.free(rawptr(var.name))
		if var.storage.type == .Composite && var.storage.composite != storage.composite {
			rz_analysis_var_storage_fini(&var.storage)
		}
	}
	var.name = util.rz_str_dup(name)
	var.storage = storage^
	rz_analysis_var_storage_poolify(fcn.analysis, &var.storage)
	if type != nil {
		if var.type != type {
			types.rz_type_free(var.type)
			var.type = types.rz_type_clone_shallow(type)
		}
	} else if var.type == nil {
		var.type = default_type(fcn.analysis, size)
	}
	rz_analysis_var_resolve_overlaps(var)
	return var
}

// Deletes the variables of another origin which have the name or storage of var.
// Returns false, without a change, if there is one of the same origin with both.
@(private = "file")
replace_other_origins :: proc "contextless" (var: ^Analysis_Var) -> bool {
	fcn := var.fcn
	for i in 0 ..< len(util.pointers(&fcn.vars)) {
		other := var_at(fcn, c.size_t(i))
		if other.origin.kind == var.origin.kind &&
		   util.rz_str_cmp(other.name, var.name, -1) == 0 &&
		   rz_analysis_var_storage_equals(&other.storage, &var.storage) {
			return false
		}
	}
	for i: c.size_t = 0; i < fcn.vars.v.len; {
		other := var_at(fcn, i)
		if other.origin.kind != var.origin.kind &&
		   (util.rz_str_cmp(other.name, var.name, -1) == 0 ||
				   rz_analysis_var_storage_equals(&other.storage, &var.storage)) {
			rz_analysis_var_delete(other)
			continue
		}
		i += 1
	}
	return true
}

// Adds var, which belongs to fcn, and takes its ownership also if nil is
// returned.
//
// Different variables in DWARF may have the same location. All formal parameters
// are expected to be added first, and variables from DWARF never replace each
// other. This assumes that the locations of the parameters do not overlap.
@(export)
rz_analysis_function_add_var :: proc "c" (fcn: ^Analysis_Function, var: ^Analysis_Var) -> ^Analysis_Var {
	if !util.precondition(fcn != nil && var != nil && var.name != nil && var.type != nil) {
		return nil
	}
	if !replace_other_origins(var) {
		rz_analysis_var_free(var)
		return nil
	}
	element := var
	util.rz_vector_push(&fcn.vars.v, &element)
	rz_analysis_var_storage_poolify(fcn.analysis, &var.storage)
	rz_analysis_var_resolve_overlaps(var)
	return var
}

// Takes the ownership of type.
@(export)
rz_analysis_var_set_type :: proc "c" (var: ^Analysis_Var, type: ^types.Type, resolve_overlaps: c.bool) {
	if !util.precondition(var != nil && type != nil) {
		return
	}
	types.rz_type_free(var.type)
	var.type = type
	if resolve_overlaps {
		rz_analysis_var_resolve_overlaps(var)
	}
}

@(export)
rz_analysis_function_delete_vars_by_storage_type :: proc "c" (
	fcn: ^Analysis_Function,
	type: Analysis_Var_Storage_Type,
) {
	if !util.precondition(fcn != nil) {
		return
	}
	for i: c.size_t = 0; i < fcn.vars.v.len; {
		if var := var_at(fcn, i); var.storage.type == type {
			util.rz_pvector_remove_at(&fcn.vars, i)
			rz_analysis_var_free(var)
			continue
		}
		i += 1
	}
}

@(export)
rz_analysis_function_delete_arg_vars :: proc "c" (fcn: ^Analysis_Function) {
	if !util.precondition(fcn != nil) {
		return
	}
	for i: c.size_t = 0; i < fcn.vars.v.len; {
		if var := var_at(fcn, i); rz_analysis_var_is_arg(var) {
			util.rz_pvector_remove_at(&fcn.vars, i)
			rz_analysis_var_free(var)
			continue
		}
		i += 1
	}
}

@(export)
rz_analysis_function_delete_all_vars :: proc "c" (fcn: ^Analysis_Function) {
	util.rz_pvector_clear(&fcn.vars)
	fcn.argnum = 0
}

// Deletes all variables which are neither read nor written.
@(export)
rz_analysis_function_delete_unused_vars :: proc "c" (fcn: ^Analysis_Function) {
	for i: c.size_t = 0; i < fcn.vars.v.len; {
		if var := var_at(fcn, i); var.accesses.len == 0 {
			rz_analysis_function_delete_var(fcn, var)
			continue
		}
		i += 1
	}
}

@(export)
rz_analysis_function_delete_var :: proc "c" (fcn: ^Analysis_Function, var: ^Analysis_Var) {
	if !util.precondition(fcn != nil && var != nil) {
		return
	}
	util.rz_pvector_remove_data(&fcn.vars, var)
	rz_analysis_var_free(var)
}

@(export)
rz_analysis_function_get_var_byname :: proc "c" (fcn: ^Analysis_Function, name: cstring) -> ^Analysis_Var {
	if !util.precondition(fcn != nil && name != nil) {
		return nil
	}
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		if util.strcmp(var.name, name) == 0 {
			return var
		}
	}
	return nil
}

// Returns a new variable without a name and function, whose storage is the one of
// the return value of fcn, or nil if its calling convention does not have any.
@(export)
rz_analysis_function_get_ret_var :: proc "c" (fcn: ^Analysis_Function) -> ^Analysis_Var {
	if !util.precondition(fcn != nil && fcn.analysis != nil) {
		return nil
	}
	if fcn.cc == nil {
		return nil
	}
	location := rz_analysis_cc_ret(fcn.analysis, fcn.cc)
	if location == nil {
		return nil
	}
	var := rz_analysis_var_new()
	if !util.precondition(var != nil) {
		return nil
	}
	var.kind = .Variable
	var.storage = var_storage_parse(fcn.analysis, location)
	return var
}

// Returns the variable which is located exactly at storage, or nil.
@(export)
rz_analysis_function_get_var_at :: proc "c" (fcn: ^Analysis_Function, storage: ^Analysis_Var_Storage) -> ^Analysis_Var {
	if !util.precondition(fcn != nil && storage != nil) {
		return nil
	}
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		if var.storage.type == storage.type && rz_analysis_var_storage_cmp(&var.storage, storage) == 0 {
			return var
		}
	}
	return nil
}

@(export)
rz_analysis_function_get_stack_var_at :: proc "c" (fcn: ^Analysis_Function, offset: Stack_Addr) -> ^Analysis_Var {
	if !util.precondition(fcn != nil) {
		return nil
	}
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		if var.storage.type == .Stack && var.storage.stack_off == offset {
			return var
		}
	}
	return nil
}

// Returns the stack variable with the highest address less than or equal to
// offset. Its size is not checked, so the offset might be beyond its end.
@(export)
rz_analysis_function_get_stack_var_in :: proc "c" (fcn: ^Analysis_Function, offset: Stack_Addr) -> ^Analysis_Var {
	if !util.precondition(fcn != nil) {
		return nil
	}
	best: ^Analysis_Var
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		if var.storage.type != .Stack || var.storage.stack_off > offset {
			continue
		}
		if var.storage.stack_off == offset {
			return var
		}
		if best == nil || var.storage.stack_off > best.storage.stack_off {
			best = var
		}
	}
	return best
}

@(export)
rz_analysis_function_get_reg_var_at :: proc "c" (fcn: ^Analysis_Function, reg: cstring) -> ^Analysis_Var {
	if !util.precondition(fcn != nil && reg != nil) {
		return nil
	}
	storage := var_storage_reg(reg)
	return rz_analysis_function_get_var_at(fcn, &storage)
}

@(export)
rz_analysis_var_check_name :: proc "c" (name: cstring) -> c.bool {
	switch ([^]u8)(name)[0] {
	case 0, '0' ..= '9', '.', ',', ' ', '=', '/':
		return false
	}
	return true
}

@(export)
rz_analysis_var_rename :: proc "c" (var: ^Analysis_Var, name: cstring, verbose: c.bool) -> c.bool {
	if !util.precondition(var != nil) {
		return false
	}
	if !rz_analysis_var_check_name(name) {
		return false
	}
	if rz_analysis_function_get_var_byname(var.fcn, name) != nil {
		if verbose {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"variable or arg with name `%s` already exist\n",
				name,
			)
		}
		return false
	}
	copy := util.rz_str_dup(name)
	if copy == nil {
		return false
	}
	util.free(rawptr(var.name))
	var.name = copy
	return true
}

// Returns the index of the argument in the calling convention, or -1 if var is
// not an argument in a register.
@(export)
rz_analysis_var_get_argnum :: proc "c" (var: ^Analysis_Var) -> c.int {
	if !util.precondition(var != nil) {
		return -1
	}
	if var.storage.type != .Reg || !rz_analysis_var_is_arg(var) {
		return -1
	}
	fcn := var.fcn
	analysis := fcn.analysis
	item := regs.rz_reg_get(analysis.reg, var.storage.reg, -1)
	if item == nil || util.str_is_empty(fcn.cc) {
		return -1
	}
	count := rz_analysis_cc_max_arg(analysis, fcn.cc)
	for i in 0 ..< count {
		reg := rz_analysis_cc_arg(analysis, fcn.cc, i)
		if reg != nil && util.strcmp(item.name, reg) == 0 {
			return i
		}
	}
	return -1
}

@(export)
rz_analysis_var_add_constraint :: proc "c" (var: ^Analysis_Var, constraint: ^types.Constraint) {
	util.rz_vector_push(&var.constraints, constraint)
}

@(export)
rz_analysis_var_clear_constraints :: proc "c" (var: ^Analysis_Var) {
	if !util.precondition(var != nil) {
		return
	}
	util.rz_vector_clear(&var.constraints)
}

// Describes the bounds of the value only. Constraints like "== 0", which come
// from the ubiquitous checks for null, would clutter the list of variables.
@(export)
rz_analysis_var_get_constraints_readable :: proc "c" (var: ^Analysis_Var) -> cstring {
	if !util.precondition(var != nil) {
		return nil
	}
	bounds: util.Vector
	util.rz_vector_init(&bounds, size_of(types.Constraint), nil, nil)
	defer util.rz_vector_fini(&bounds)
	for &constraint in ([^]types.Constraint)(var.constraints.a)[:var.constraints.len] {
		#partial switch constraint.cond {
		case .Le, .Lt, .Ge, .Gt:
			util.rz_vector_push(&bounds, &constraint)
		}
	}
	return types.rz_type_interval_constraints_as_string(&bounds)
}

// The part of the stack below the shadow space belongs to the function.
var_is_stack_arg :: proc "contextless" (fcn: ^Analysis_Function, offset: Stack_Addr) -> bool {
	return offset >= (rz_analysis_cc_shadow_store(fcn.analysis, fcn.cc) if fcn.cc != nil else 0)
}

@(private = "file")
is_reg_arg :: proc "contextless" (fcn: ^Analysis_Function, reg: cstring) -> bool {
	if util.str_is_empty(fcn.cc) || util.str_is_empty(reg) {
		return false
	}
	count := rz_analysis_cc_max_arg(fcn.analysis, fcn.cc)
	for i in 0 ..< count {
		candidate := rz_analysis_cc_arg(fcn.analysis, fcn.cc, i)
		if candidate != nil && util.strcmp(candidate, reg) == 0 {
			return true
		}
	}
	return false
}

@(export)
rz_analysis_var_is_arg :: proc "c" (var: ^Analysis_Var) -> c.bool {
	if !util.precondition(var != nil) {
		return false
	}
	#partial switch var.kind {
	case .Formal_Parameter:
		return true
	case .Variable:
		return false
	case .Invalid:
		// Arguments from debug information are complete, so the calling
		// convention does not matter anymore.
		if var.fcn.has_debuginfo {
			return false
		}
	}
	#partial switch var.storage.type {
	case .Reg:
		return c.bool(is_reg_arg(var.fcn, var.storage.reg))
	case .Stack:
		return c.bool(var_is_stack_arg(var.fcn, var.storage.stack_off))
	}
	return false
}

@(private = "file")
count_vars :: proc "contextless" (fcn: ^Analysis_Function, args: bool) -> (count: c.size_t) {
	for var in util.pointers(&fcn.vars) {
		if bool(rz_analysis_var_is_arg((^Analysis_Var)(var))) == args {
			count += 1
		}
	}
	return
}

// Counts the variables which are not arguments.
@(export)
rz_analysis_var_local_count :: proc "c" (fcn: ^Analysis_Function) -> c.size_t {
	if !util.precondition(fcn != nil) {
		return 0
	}
	return count_vars(fcn, false)
}

@(export)
rz_analysis_arg_count :: proc "c" (fcn: ^Analysis_Function) -> c.size_t {
	if !util.precondition(fcn != nil) {
		return 0
	}
	return count_vars(fcn, true)
}

// Returns a list of the variables with this type of storage, which does not own
// them.
@(export)
rz_analysis_var_list :: proc "c" (fcn: ^Analysis_Function, type: Analysis_Var_Storage_Type) -> ^util.List {
	if !util.precondition(fcn != nil) {
		return nil
	}
	list := util.rz_list_new()
	if list == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "analysis: Cannot allocate RzList for RzAnalysisVar\n")
		return nil
	}
	for var in util.pointers(&fcn.vars) {
		if (^Analysis_Var)(var).storage.type == type {
			util.rz_list_append(list, var)
		}
	}
	return list
}

// Returns the size in bits.
@(export)
rz_analysis_var_size :: proc "c" (analysis: ^Analysis, var: ^Analysis_Var) -> u64 {
	if !util.precondition(analysis != nil && var != nil) {
		return max(u64)
	}
	return types.rz_type_db_get_bitsize(analysis.typedb, var.type)
}
