// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The signatures of functions, made of their variables or known types.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_function_name_guess :: proc(typedb: ^types.Type_DB, name: cstring) -> cstring ---
	rz_analysis_function_is_autonamed :: proc(name: cstring) -> c.bool ---
}

// Variables from DWARF are sorted by their DIE and the other ones by their storage,
// with the order of the calling convention for registers. Arguments are not
// separated from local variables.
@(private = "file")
compare_vars :: proc "c" (value, other, user: rawptr) -> c.int {
	a, b := (^Analysis_Var)(value), (^Analysis_Var)(other)
	if a.origin.kind != b.origin.kind {
		return c.int(a.origin.kind) - c.int(b.origin.kind)
	}
	if a.origin.kind == .Dwarf && a.origin.dw_var != nil && b.origin.dw_var != nil {
		x, y := a.origin.dw_var.offset, b.origin.dw_var.offset
		return c.int(x > y) - c.int(x < y)
	}
	if a.storage.type == .Reg && b.storage.type == .Reg {
		return c.int(a.argnum > b.argnum) - c.int(a.argnum < b.argnum)
	}
	return rz_analysis_var_storage_cmp(&a.storage, &b.storage)
}

// Fills cache with sorted lists of the variables of fcn, which do not own them.
// Also updates the argnum of the variables.
@(export)
rz_analysis_fcn_vars_cache_init :: proc "c" (
	analysis: ^Analysis,
	cache: ^Analysis_Fcn_Vars_Cache,
	fcn: ^Analysis_Function,
) {
	if !util.precondition(analysis != nil && cache != nil && fcn != nil) {
		return
	}
	cache.sorted_vars = util.rz_list_new_from_array(([^]rawptr)(fcn.vars.v.a), fcn.vars.v.len)
	cache.arg_vars = util.rz_list_new()
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		var.argnum = rz_analysis_var_get_argnum(var)
		if rz_analysis_var_is_arg(var) {
			util.rz_list_append(cache.arg_vars, var)
		}
	}
	util.rz_list_sort(cache.sorted_vars, compare_vars, nil)
	util.rz_list_sort(cache.arg_vars, compare_vars, nil)
}

@(export)
rz_analysis_fcn_vars_cache_from_fcn :: proc "c" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
) -> ^Analysis_Fcn_Vars_Cache {
	if !util.precondition(analysis != nil && fcn != nil) {
		return nil
	}
	cache := (^Analysis_Fcn_Vars_Cache)(util.calloc(1, size_of(Analysis_Fcn_Vars_Cache)))
	if cache != nil {
		rz_analysis_fcn_vars_cache_init(analysis, cache, fcn)
	}
	return cache
}

// Releases the lists, but not cache itself.
@(export)
rz_analysis_fcn_vars_cache_fini :: proc "c" (cache: ^Analysis_Fcn_Vars_Cache) {
	if cache != nil {
		util.rz_list_free(cache.sorted_vars)
		util.rz_list_free(cache.arg_vars)
	}
}

// Returns the argument of fcn that a signature shows with this name and type, or
// nil. A variable of another type is not the argument that the signature describes.
@(export)
rz_analysis_fcn_sig_arg_var :: proc "c" (
	fcn: ^Analysis_Function,
	name: cstring,
	type: ^types.Type,
) -> ^Analysis_Var {
	if !util.precondition(fcn != nil) {
		return nil
	}
	if name == nil || type == nil {
		return nil
	}
	var := rz_analysis_function_get_var_byname(fcn, name)
	if var == nil || var.type == nil || !rz_analysis_var_is_arg(var) || !types.rz_types_equal(var.type, type) {
		return nil
	}
	return var
}

@(private = "file")
Location_Context :: struct {
	analysis: ^Analysis,
	fcn:      ^Analysis_Function,
	// Of ^Analysis_Var
	shown:    ^util.Pointer_Vector,
}

// Appends the location of the argument, unless it was already shown.
@(private = "file")
append_location :: proc "contextless" (
	ctx: ^Location_Context,
	buffer: ^util.String_Buffer,
	name: cstring,
	type: ^types.Type,
) {
	var := rz_analysis_fcn_sig_arg_var(ctx.fcn, name, type)
	if var == nil || util.rz_pvector_contains(ctx.shown, var) != nil {
		return
	}
	// "..." reads as variadic arguments in a signature, and says nothing anyway.
	if var.storage.type != .Eval_Pending || var_is_loclist(var) {
		util.rz_strbuf_append(buffer, " @ ")
		rz_analysis_var_storage_dump(ctx.analysis, buffer, var, &var.storage)
	}
	util.rz_vector_push(&ctx.shown.v, &var)
}

// Returns the declaration of callable, with the locations of the arguments of fcn
// which it describes. These are added to shown.
@(export)
rz_analysis_fcn_callable_with_location :: proc "c" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
	callable: ^types.Callable,
	shown: ^util.Pointer_Vector,
) -> cstring {
	if !util.precondition(analysis != nil && fcn != nil && callable != nil && shown != nil) {
		return nil
	}
	ctx := Location_Context{analysis, fcn, shown}
	return types.rz_type_callable_as_string_with_suffix(
		analysis.typedb,
		callable,
		proc "c" (buffer: ^util.String_Buffer, argument: ^types.Callable_Arg, user: rawptr) {
			// A function pointer is printed with the name of its callable, so the
			// argument would lose its name.
			if argument.type == nil || !types.rz_type_is_callable_ptr_nested(argument.type) {
				append_location((^Location_Context)(user), buffer, argument.name, argument.type)
			}
		},
		&ctx,
	)
}

@(private = "file")
signature_from_debuginfo :: proc "contextless" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
	name: cstring,
	shown: ^util.Pointer_Vector,
) -> cstring {
	if !fcn.has_debuginfo || !util.rz_str_startswith(name, "dbg.") {
		return nil
	}
	callable := types.rz_type_func_get(analysis.typedb, cstring(([^]u8)(name)[len("dbg."):]))
	if callable == nil {
		return nil
	}
	if shown != nil {
		return rz_analysis_fcn_callable_with_location(analysis, fcn, callable, shown)
	}
	return types.rz_type_callable_as_string(analysis.typedb, callable)
}

@(private = "file")
separator_after :: proc "contextless" (type: ^types.Type) -> cstring {
	return "" if type.kind == .Pointer else " "
}

// Appends the arguments of a function in the database of types. This avoids the
// false positives of the recovery of arguments.
@(private = "file")
append_known_args :: proc "contextless" (
	ctx: ^Location_Context,
	buffer: ^util.String_Buffer,
	known_name: cstring,
) {
	typedb := ctx.analysis.typedb
	count := types.rz_type_func_args_count(typedb, known_name)
	for i in 0 ..< count {
		type := types.rz_type_func_args_type(typedb, known_name, i)
		name := types.rz_type_func_args_name(typedb, known_name, i)
		if type == nil || name == nil {
			util.rz_log(
				"rz_analysis_fcn_format_sig",
				#file,
				#line,
				.Error,
				nil,
				"Missing type for %s\n",
				known_name,
			)
			return
		}
		text := types.rz_type_as_string(typedb, type)
		util.rz_strbuf_appendf(buffer, "%s%s%s", text, separator_after(type), name)
		util.free(rawptr(text))
		if ctx.shown != nil {
			append_location(ctx, buffer, name, type)
		}
		if i < count - 1 {
			util.rz_strbuf_append(buffer, ", ")
		}
	}
}

@(private = "file")
append_arg_vars :: proc "contextless" (ctx: ^Location_Context, buffer: ^util.String_Buffer, vars: ^util.List) {
	for node := vars.head if vars != nil else nil; node != nil; node = node.next {
		var := (^Analysis_Var)(node.val)
		text := types.rz_type_as_string(ctx.analysis.typedb, var.type)
		if text != nil {
			length := len(text)
			is_pointer := length != 0 && ([^]u8)(text)[length - 1] == '*'
			util.rz_strbuf_append(buffer, text)
			util.rz_strbuf_append(buffer, "" if is_pointer else " ")
			util.free(rawptr(text))
		}
		util.rz_strbuf_append(buffer, var.name)
		if ctx.shown != nil {
			append_location(ctx, buffer, var.name, var.type)
		}
		if node.next != nil {
			util.rz_strbuf_append(buffer, ", ")
		}
	}
}

// Returns the signature of fcn as C.
//
// The name defaults to the one of fcn and is written between prefix and suffix,
// which can highlight it. Any of them may be nil. reuse_cache avoids that the
// variables are sorted again.
//
// If shown is not nil, then every argument of the signature that describes a
// variable of fcn with the same name and type is followed by its location, as in
// "int argc @ rdi", and the variable is added to shown.
@(export)
rz_analysis_fcn_format_sig :: proc "c" (
	analysis: ^Analysis,
	fcn: ^Analysis_Function,
	fcn_name: cstring,
	reuse_cache: ^Analysis_Fcn_Vars_Cache,
	prefix, suffix: cstring,
	shown: ^util.Pointer_Vector,
) -> cstring {
	name := fcn_name if fcn_name != nil else fcn.name
	if name == nil {
		return nil
	}
	signature := signature_from_debuginfo(analysis, fcn, name, shown)
	if !util.str_is_empty(signature) {
		return signature
	}
	util.free(rawptr(signature))

	buffer := util.rz_strbuf_new(nil)
	if buffer == nil {
		return nil
	}
	typedb := analysis.typedb
	known_name := rz_analysis_function_name_guess(typedb, name)
	defer util.free(rawptr(known_name))
	is_known := known_name != nil && bool(types.rz_type_func_exist(typedb, known_name))
	if is_known {
		if type := types.rz_type_func_ret(typedb, known_name); type != nil {
			if text := types.rz_type_as_string(typedb, type); text != nil {
				util.rz_strbuf_append(buffer, text)
				util.rz_strbuf_append(buffer, separator_after(type))
				util.free(rawptr(text))
			}
		}
	}
	if prefix != nil {
		util.rz_strbuf_append(buffer, prefix)
	}
	util.rz_strbuf_append(buffer, name)
	if suffix != nil {
		util.rz_strbuf_append(buffer, suffix)
	}
	util.rz_strbuf_append(buffer, "(")

	ctx := Location_Context{analysis, fcn, shown}
	own_cache: Analysis_Fcn_Vars_Cache
	cache := reuse_cache
	if cache == nil {
		// Also needed for a known function, because it updates the variables.
		rz_analysis_fcn_vars_cache_init(analysis, &own_cache, fcn)
		cache = &own_cache
	}
	if is_known {
		append_known_args(&ctx, buffer, known_name)
	} else {
		append_arg_vars(&ctx, buffer, cache.arg_vars)
	}
	rz_analysis_fcn_vars_cache_fini(&own_cache)
	util.rz_strbuf_append(buffer, ");")
	return cstring(util.rz_strbuf_drain(buffer))
}

// Adds the function with the types of its arguments to the database of types,
// unless there is already one with this name or the name was made up.
@(export)
rz_analysis_fcn_vars_add_types :: proc "c" (analysis: ^Analysis, fcn: ^Analysis_Function) {
	if !util.precondition(analysis != nil && fcn != nil && fcn.name != nil) {
		return
	}
	typedb := analysis.typedb
	if types.rz_type_func_exist(typedb, fcn.name) || rz_analysis_function_is_autonamed(fcn.name) {
		return
	}
	callable := types.rz_type_func_new(typedb, fcn.name, nil)
	for element in util.pointers(&fcn.vars) {
		var := (^Analysis_Var)(element)
		var.argnum = rz_analysis_var_get_argnum(var)
		if !rz_analysis_var_is_arg(var) {
			continue
		}
		argument := types.rz_type_callable_arg_new(typedb, var.name, types.rz_type_clone(var.type))
		if argument != nil {
			types.rz_type_callable_arg_add(callable, argument)
		}
	}
	if !types.rz_type_func_save(typedb, callable) {
		types.rz_type_callable_free(callable)
	}
}
