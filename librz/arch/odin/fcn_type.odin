// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The types of functions: their arguments, signatures and calling conventions, and
// the connection with the callables of the type database.
package rz_arch

import "core:c"
import "core:c/libc"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_var_is_arg :: proc(var: ^Analysis_Var) -> c.bool ---
	rz_analysis_var_get_argnum :: proc(var: ^Analysis_Var) -> c.int ---
	rz_analysis_var_storage_dump_pj :: proc(j: ^util.Pj, var: ^Analysis_Var, storage: ^Analysis_Var_Storage) ---
	rz_analysis_function_set_var :: proc(fcn: ^Analysis_Function, storage: ^Analysis_Var_Storage, type: ^types.Type, size: c.int, name: cstring) -> ^Analysis_Var ---
	rz_analysis_function_delete_arg_vars :: proc(fcn: ^Analysis_Function) ---
	rz_analysis_noreturn_at_addr :: proc(analysis: ^Analysis, addr: u64) -> c.bool ---
	rz_analysis_cc_exist :: proc(analysis: ^Analysis, convention: cstring) -> c.bool ---
	rz_analysis_cc_arg :: proc(analysis: ^Analysis, convention: cstring, n: c.int) -> cstring ---
	rz_analysis_cc_shadow_store :: proc(analysis: ^Analysis, convention: cstring) -> Stack_Addr ---
	rz_analysis_fcn_sig_arg_var :: proc(fcn: ^Analysis_Function, name: cstring, type: ^types.Type) -> ^Analysis_Var ---
	rz_analysis_fcn_callable_with_location :: proc(analysis: ^Analysis, fcn: ^Analysis_Function, callable: ^types.Callable, shown: ^util.Pointer_Vector) -> cstring ---
}

// Stores the variable at the index, with nil at all new positions before it.
@(private = "file")
place_arg :: proc "contextless" (args: ^util.Pointer_Vector, index: c.size_t, var: ^Analysis_Var) -> bool {
	for args.v.len <= index {
		if !append_pointer(args, nil) {
			return false
		}
	}
	util.pointers(args)[index] = var
	return true
}

// Returns the arguments of the function and updates their number. Arguments in
// registers have the positions of the calling convention, with nil for the unknown
// ones, and the ones on the stack follow. The caller frees the vector.
@(export)
rz_analysis_function_args :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
) -> ^util.Pointer_Vector {
	if analysis == nil || function == nil {
		return nil
	}
	args := util.rz_pvector_new(nil)
	if args == nil {
		return nil
	}
	function.argnum = 0
	vars := util.pointers(&function.vars)
	for element in vars {
		var := (^Analysis_Var)(element)
		if var.storage.type != .Reg || !rz_analysis_var_is_arg(var) {
			continue
		}
		index := rz_analysis_var_get_argnum(var)
		if index < 0 {
			util.rz_log(#procedure, #file, #line, .Info, nil, "%s : arg \"%s\" has wrong position: %d\n", function.name, var.name, index)
			continue
		}
		if !place_arg(args, c.size_t(index), var) {
			return args
		}
		function.argnum += 1
	}
	for element in vars {
		var := (^Analysis_Var)(element)
		if var.storage.type == .Reg || !rz_analysis_var_is_arg(var) {
			continue
		}
		if !append_pointer(args, var) {
			return args
		}
		function.argnum += 1
	}
	return args
}

// Returns the variables of the function which are no arguments. The caller frees the
// vector.
@(export)
rz_analysis_function_vars :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
) -> ^util.Pointer_Vector {
	if !util.precondition(analysis != nil && function != nil) {
		return nil
	}
	locals := util.rz_pvector_new(nil)
	if locals == nil {
		return nil
	}
	for element in util.pointers(&function.vars) {
		if !rz_analysis_var_is_arg((^Analysis_Var)(element)) {
			append_pointer(locals, element)
		}
	}
	return locals
}

// Returns the number of arguments of the type of the function, which is derived and
// saved if it does not exist, or -1.
@(export)
rz_analysis_function_get_arg_count :: proc "c" (analysis: ^Analysis, function: ^Analysis_Function) -> c.int {
	callable := rz_analysis_function_derive_type(analysis, function)
	if callable == nil {
		return -1
	}
	count := c.int(callable.args.v.len) if callable.args != nil else 0
	// The database only takes a callable with a new name.
	if !types.rz_type_func_save(analysis.typedb, callable) {
		types.rz_type_callable_free(callable)
	}
	return count
}

@(export)
rz_analysis_function_get_arg_idx :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	index: c.size_t,
) -> ^Analysis_Var {
	TOO_FEW :: "Function %s has less arguments (%zu) than requested (%zu)\n"
	if !util.precondition(analysis != nil && function != nil) {
		return nil
	}
	count := rz_analysis_function_get_arg_count(analysis, function)
	if count < 1 {
		return nil
	}
	if index >= c.size_t(count) {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, TOO_FEW, function.name, c.size_t(count), index)
	}
	args := rz_analysis_function_args(analysis, function)
	if args == nil {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, "Function %s has no arguments\n", function.name)
		return nil
	}
	defer util.rz_pvector_free(args)
	if args.v.len <= index {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, TOO_FEW, function.name, args.v.len, index)
		return nil
	}
	return (^Analysis_Var)(util.pointers(args)[index])
}

@(private = "file")
compare_types :: proc "c" (value, other, user: rawptr) -> c.int {
	return c.int(!types.rz_types_equal((^types.Type)(value), (^types.Type)(other)))
}

// Returns all different types of the variables and arguments. They belong to the
// variables, the caller only frees the list.
@(export)
rz_analysis_types_from_fcn :: proc "c" (analysis: ^Analysis, function: ^Analysis_Function) -> ^util.List {
	used := util.rz_list_new()
	for element in util.pointers(&function.vars) {
		util.rz_list_append(used, (^Analysis_Var)(element).type)
	}
	unique := util.rz_list_uniq(used, compare_types, nil)
	util.rz_list_free(used)
	return unique
}

// Returns a copy of the type which the database has for the name of the function, or
// nil.
@(export)
rz_analysis_function_clone_type :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
) -> ^types.Callable {
	if !util.precondition(analysis != nil && function != nil) {
		return nil
	}
	name := rz_analysis_function_name_guess(analysis.typedb, function.name)
	callable := types.rz_type_func_get(analysis.typedb, name if name != nil else function.name)
	util.free(rawptr(name))
	return types.rz_type_callable_clone(callable) if callable != nil else nil
}

// Returns a new type with the name of the function, or nil.
@(export)
rz_analysis_function_create_type :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
) -> ^types.Callable {
	return types.rz_type_func_new(analysis.typedb, function.name, nil)
}

@(export)
rz_analysis_function_derive_return_type :: proc "c" (function: ^Analysis_Function, callable: ^^types.Callable) {
	if function.ret_type != nil {
		callable^.ret = types.rz_type_clone(function.ret_type)
	}
}

// Adds the known arguments of the function to the callable. Frees the callable and
// returns false if that fails.
@(export)
rz_analysis_function_derive_args :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	callable: ^^types.Callable,
) -> c.bool {
	args := rz_analysis_function_args(analysis, function)
	if args == nil {
		return true
	}
	defer util.rz_pvector_free(args)
	for element in util.pointers(args) {
		var := (^Analysis_Var)(element)
		if var == nil {
			continue
		}
		type := types.rz_type_clone(var.type)
		if type == nil {
			types.rz_type_callable_free(callable^)
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot parse function's argument type\n")
			return false
		}
		arg := types.rz_type_callable_arg_new(analysis.typedb, var.name, type)
		if arg == nil {
			types.rz_type_callable_free(callable^)
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot create callable argument\n")
			return false
		}
		types.rz_type_callable_arg_add(callable^, arg)
	}
	return true
}

// Returns a copy of the type of the function in the database, or else a new one of
// its return type and arguments. The caller frees it.
@(export)
rz_analysis_function_derive_type :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
) -> ^types.Callable {
	callable := rz_analysis_function_clone_type(analysis, function)
	if callable != nil {
		return callable
	}
	callable = rz_analysis_function_create_type(analysis, function)
	if callable == nil {
		return nil
	}
	rz_analysis_function_derive_return_type(function, &callable)
	return callable if rz_analysis_function_derive_args(analysis, function, &callable) else nil
}

// Prints the type as JSON. If shows_storage is set, arguments with a variable have
// its storage, too.
@(private = "file")
print_json :: proc "contextless" (function: ^Analysis_Function, shows_storage: bool) -> cstring {
	analysis := function.analysis
	typedb := analysis.typedb
	return_type := types.rz_type_func_ret(typedb, function.name)
	return_text := types.rz_type_as_string(typedb, return_type) if return_type != nil else nil
	defer util.free(rawptr(return_text))
	count := rz_analysis_function_get_arg_count(analysis, function)

	j := util.pj_new()
	util.pj_o(j)
	util.pj_ks(j, "name", function.name)
	util.pj_kb(j, "noreturn", rz_analysis_noreturn_at_addr(analysis, function.addr))
	util.pj_ks(j, "ret", return_text if return_text != nil else "void")
	if function.cc != nil {
		util.pj_ks(j, "cc", function.cc)
	}
	util.pj_k(j, "args")
	util.pj_a(j)
	for i in 0 ..< count {
		util.pj_o(j)
		name := types.rz_type_func_args_name(typedb, function.name, i)
		type := types.rz_type_func_args_type(typedb, function.name, i)
		type_text := types.rz_type_as_string(typedb, type)
		util.pj_ks(j, "name", name)
		util.pj_ks(j, "type", type_text)
		util.free(rawptr(type_text))

		role: [16]u8
		util.snprintf(raw_data(&role), len(role), "A%d", i)
		register := regs.rz_reg_get_name(analysis.reg, regs.rz_reg_get_name_idx(cstring(&role[0])))
		if register != nil {
			util.pj_ks(j, "cc", register)
		}
		if shows_storage {
			if var := rz_analysis_fcn_sig_arg_var(function, name, type); var != nil {
				rz_analysis_var_storage_dump_pj(j, var, &var.storage)
			}
		}
		util.pj_end(j)
	}
	util.pj_end(j)
	util.pj_end(j)
	return cstring(util.pj_drain(j))
}

// The type as JSON, for `tfj` and `afTj`. The caller frees it.
@(export)
rz_analysis_function_get_json :: proc "c" (function: ^Analysis_Function) -> cstring {
	return print_json(function, false)
}

// Like rz_analysis_function_get_json(), but an argument with a variable of the same
// name and type has the object "storage" of `afvlj`. This is for `afsj`.
@(export)
rz_analysis_function_get_json_with_location :: proc "c" (function: ^Analysis_Function) -> cstring {
	if !util.precondition(function != nil) {
		return nil
	}
	return print_json(function, true)
}

@(private = "file")
print_signature :: proc "contextless" (function: ^Analysis_Function, shows_location: bool) -> cstring {
	analysis := function.analysis
	callable := rz_analysis_function_derive_type(analysis, function)
	if callable == nil {
		return nil
	}
	signature: cstring
	if shows_location {
		shown: util.Pointer_Vector
		util.rz_pvector_init(&shown, nil)
		signature = rz_analysis_fcn_callable_with_location(analysis, function, callable, &shown)
		util.rz_pvector_fini(&shown)
	} else {
		signature = types.rz_type_callable_as_string(analysis.typedb, callable)
	}
	types.rz_type_callable_free(callable)
	defer util.free(rawptr(signature))
	return util.rz_str_newf("%s;", signature)
}

// The prototype of the function in C. The caller frees it.
@(export)
rz_analysis_function_get_signature :: proc "c" (function: ^Analysis_Function) -> cstring {
	if !util.precondition(function != nil) {
		return nil
	}
	return print_signature(function, false)
}

// Like rz_analysis_function_get_signature(), but the location follows each argument
// which has a variable of the same name and type:
// `int main(int argc @ rdi, char **argv @ rsi);`. This is no C any more.
@(export)
rz_analysis_function_get_signature_with_location :: proc "c" (function: ^Analysis_Function) -> cstring {
	if !util.precondition(function != nil) {
		return nil
	}
	return print_signature(function, true)
}

// Sets the arguments, the return type, and whether the function returns. The callable
// also gives the calling convention if it has one.
@(export)
rz_analysis_function_set_type :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	callable: ^types.Callable,
) {
	if !util.precondition(analysis != nil && function != nil && callable != nil) {
		return
	}
	typedb := analysis.typedb
	// The arguments below depend on it.
	if callable.cc != nil {
		function.cc = util.rz_str_constpool_get(&analysis.constpool, callable.cc)
	}
	rz_analysis_function_delete_arg_vars(function)
	// The arguments are behind the return address.
	stack_offset := Stack_Addr(types.rz_type_db_pointer_size(typedb) / 8)
	if function.cc != nil {
		stack_offset += rz_analysis_cc_shadow_store(analysis, function.cc)
	}
	args := util.pointers(callable.args) if callable.args != nil else nil
	for element, index in args {
		arg := (^types.Callable_Arg)(element)
		if arg == nil || arg.type == nil {
			continue
		}
		location: cstring = "stack"
		if function.cc != nil {
			location = rz_analysis_cc_arg(analysis, function.cc, c.int(index))
		}
		storage: Analysis_Var_Storage
		if location == nil || util.rz_str_startswith(location, "stack") {
			storage.type = .Stack
			storage.stack_off = stack_offset
			stack_offset += Stack_Addr((types.rz_type_db_get_bitsize(typedb, arg.type) + 7) / 8)
		} else {
			storage.type = .Reg
			storage.reg = util.rz_str_constpool_get(&analysis.constpool, location)
		}
		rz_analysis_function_set_var(function, &storage, arg.type, 0, arg.name)
	}
	function.is_noreturn = .Noret in callable.flags
	types.rz_type_free(function.ret_type)
	function.ret_type = types.rz_type_clone(callable.ret) if callable.ret != nil else nil
}

// Parses a declaration with a name, and applies it to the function if it is a
// callable.
@(private = "file")
apply_declaration :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	declaration: cstring,
	suffix: cstring,
) -> bool {
	message: cstring
	type := types.rz_type_parse_string_declaration_single(analysis.typedb.parser, declaration, &message)
	defer util.free(rawptr(message))
	if type == nil {
		if message != nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
		}
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot parse callable type\n")
		return false
	}
	defer types.rz_type_free(type)
	if type.kind != .Callable {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Parsed function signature should be RzCallable\n")
		return false
	}
	callable := type.callable
	if callable == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Parsed function signature should not be NULL\n")
		return false
	}
	rz_analysis_function_set_type(analysis, function, callable)
	if suffix != nil && util.rz_str_cmp(suffix, callable.name, -1) == 0 {
		types.rz_type_func_delete(analysis.typedb, suffix)
	}
	return true
}

// Sets the type of the function to a declaration in C with a name, like
// `int *func(char arg0, const int *arg1, float foo[]);`. This replaces the one of
// the type database.
@(export)
rz_analysis_function_set_type_str :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	signature: cstring,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && signature != nil) {
		return false
	}
	typedb := analysis.typedb
	if function.name != nil && types.rz_type_func_exist(typedb, function.name) {
		types.rz_type_func_delete(typedb, function.name)
	}

	// The parser takes only the last part of a name with dots, like sym.strlen, and
	// adds a callable with that name to the database. Another one there must survive.
	suffix: cstring
	saved: ^types.Callable
	if function.name != nil {
		if dot := ([^]u8)(libc.strrchr(([^]u8)(function.name), '.')); dot != nil && dot[1] != 0 {
			suffix = cstring(dot[1:])
			pair := util.ht_sp_find_kv(typedb.callables, suffix, nil)
			if pair != nil && pair.value != nil {
				saved = (^types.Callable)(pair.value)
				pair.value = nil
				util.ht_sp_delete(typedb.callables, suffix)
			}
		}
	}

	is_applied := apply_declaration(analysis, function, signature, suffix)
	if !is_applied && suffix != nil {
		types.rz_type_func_delete(typedb, suffix)
	}
	if saved != nil && !util.ht_sp_insert(typedb.callables, suffix, saved) {
		types.rz_type_callable_free(saved)
	}
	return c.bool(is_applied)
}

// Sets the calling convention, or clears it for an empty name. Returns false if it
// does not exist.
@(export)
rz_analysis_function_set_cc :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	convention: cstring,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil) {
		return false
	}
	if util.str_is_empty(convention) {
		function.cc = nil
		return true
	}
	if !rz_analysis_cc_exist(analysis, convention) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "analysis: calling convention '%s' does not exist\n", convention)
		return false
	}
	function.cc = util.rz_str_constpool_get(&analysis.constpool, convention)
	return true
}
