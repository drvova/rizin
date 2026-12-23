// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2013-2020 sivaramaaa <sivaramaaa@gmail.com>
// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

release_callable :: proc "c" (callable: rawptr) {
	rz_type_callable_free((^Callable)(callable))
}

@(private = "file")
release_argument :: proc "c" (argument: rawptr) {
	rz_type_callable_arg_free((^Callable_Arg)(argument))
}

@(export)
rz_type_callable_new :: proc "c" (name: cstring) -> ^Callable {
	callable := (^Callable)(util.calloc(1, size_of(Callable)))
	if callable == nil {
		return nil
	}
	callable.name = util.rz_str_dup(name)
	callable.args = util.rz_pvector_new(release_argument)
	return callable
}

@(export)
rz_type_callable_clone :: proc "c" (callable: ^Callable) -> ^Callable {
	if !util.precondition(callable != nil) {
		return nil
	}
	clone := rz_type_callable_new(callable.name)
	if clone == nil {
		return nil
	}
	clone.cc = callable.cc
	clone.flags = callable.flags
	clone.ret = rz_type_clone_shallow(callable.ret) if callable.ret != nil else nil
	for argument in util.pointers(callable.args) {
		push_pointer(clone.args, rz_type_callable_arg_clone((^Callable_Arg)(argument)))
	}
	return clone
}

@(export)
rz_type_callable_free :: proc "c" (callable: ^Callable) {
	if callable == nil {
		return
	}
	rz_type_free(callable.ret)
	util.rz_pvector_free(callable.args)
	util.free(rawptr(callable.name))
	util.free(callable)
}

// Takes ownership of type.
@(export)
rz_type_callable_arg_new :: proc "c" (typedb: ^Type_DB, name: cstring, type: ^Type) -> ^Callable_Arg {
	if !util.precondition(typedb != nil && name != nil && type != nil) {
		return nil
	}
	argument := (^Callable_Arg)(util.calloc(1, size_of(Callable_Arg)))
	if argument == nil {
		rz_type_free(type)
		return nil
	}
	argument.name = util.rz_str_dup(name)
	argument.type = type
	return argument
}

@(export)
rz_type_callable_arg_clone :: proc "c" (argument: ^Callable_Arg) -> ^Callable_Arg {
	if !util.precondition(argument != nil) {
		return nil
	}
	clone := (^Callable_Arg)(util.calloc(1, size_of(Callable_Arg)))
	if clone == nil {
		return nil
	}
	clone.name = util.rz_str_dup(argument.name)
	clone.type = rz_type_clone_shallow(argument.type)
	return clone
}

@(export)
rz_type_callable_arg_free :: proc "c" (argument: ^Callable_Arg) {
	if argument == nil {
		return
	}
	util.free(rawptr(argument.name))
	rz_type_free(argument.type)
	util.free(argument)
}

// Takes ownership of argument.
@(export)
rz_type_callable_arg_add :: proc "c" (callable: ^Callable, argument: ^Callable_Arg) -> c.bool {
	if !util.precondition(callable != nil && argument != nil) {
		return false
	}
	push_pointer(callable.args, argument)
	return true
}

// Returns a callable which is not in the database. Takes ownership of type, the
// optional type of the result.
@(export)
rz_type_func_new :: proc "c" (typedb: ^Type_DB, name: cstring, type: ^Type) -> ^Callable {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	callable := rz_type_callable_new(name)
	if callable == nil {
		rz_type_free(type)
		return nil
	}
	callable.ret = type
	return callable
}

// Stores the callable. Returns false if its name is already used, then the
// caller still owns it.
@(export)
rz_type_func_save :: proc "c" (typedb: ^Type_DB, callable: ^Callable) -> c.bool {
	if !util.precondition(typedb != nil && callable != nil && callable.name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	if rz_type_func_exist(typedb, callable.name) {
		return false
	}
	return util.ht_sp_insert(typedb.callables, callable.name, callable)
}

// Takes the callable out of its entry, but keeps it until the database is freed.
// The Type of a function pointer refers to the callable by address, and the
// members and arguments with such types can stay longer than the entry.
@(private = "file")
detach_callable :: proc "contextless" (typedb: ^Type_DB, entry: ^rawptr) {
	if entry^ != nil {
		push_pointer(typedb.removed_callables, entry^)
		entry^ = nil
	}
}

// Stores the callable in place of the one with the same name and takes ownership
// of it. Types of function pointers which use the previous one keep it.
@(export)
rz_type_func_update :: proc "c" (typedb: ^Type_DB, callable: ^Callable) -> c.bool {
	if !util.precondition(typedb != nil && callable != nil && callable.name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	if pair := util.ht_sp_find_kv(typedb.callables, callable.name, nil); pair != nil {
		if pair.value == callable {
			return true
		}
		detach_callable(typedb, &pair.value)
	}
	if !util.ht_sp_update(typedb.callables, callable.name, callable) {
		rz_type_callable_free(callable)
		return false
	}
	return true
}

@(export)
rz_type_func_get :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Callable {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	callable := (^Callable)(util.ht_sp_find(typedb.callables, name, nil))
	if callable == nil {
		log_debug("Cannot find function type \"%s\"\n", name, #procedure)
	}
	return callable
}

@(export)
rz_type_func_delete :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	if pair := util.ht_sp_find_kv(typedb.callables, name, nil); pair != nil {
		detach_callable(typedb, &pair.value)
		util.ht_sp_delete(typedb.callables, name)
	}
	return true
}

@(export)
rz_type_func_delete_all :: proc "c" (typedb: ^Type_DB) {
	rz_type_db_load_pending(typedb)
	iterator: util.Iterator
	util.ht_sp_as_iter_mut(typedb.callables, &iterator)
	for {
		entry := (^rawptr)(util.rz_iterator_next(&iterator))
		if entry == nil {
			break
		}
		detach_callable(typedb, entry)
	}
	util.rz_iterator_fini(&iterator)
	// The table itself has to stay, because the parser refers to it.
	util.ht_sp_clear(typedb.callables)
}

@(export)
rz_type_func_exist :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	return util.ht_sp_find(typedb.callables, name, nil) != nil
}

@(export)
rz_type_func_ret :: proc "c" (typedb: ^Type_DB, name: cstring) -> ^Type {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	callable := rz_type_func_get(typedb, name)
	return callable.ret if callable != nil else nil
}

@(export)
rz_type_func_cc :: proc "c" (typedb: ^Type_DB, name: cstring) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	callable := rz_type_func_get(typedb, name)
	return callable.cc if callable != nil else nil
}

// Sets the name of the calling convention, which is copied.
@(export)
rz_type_func_cc_set :: proc "c" (typedb: ^Type_DB, name, cc: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	callable := rz_type_func_get(typedb, name)
	if callable == nil {
		return false
	}
	callable.cc = cstring(util.rz_str_constpool_get(&typedb.cc_names, cc))
	return true
}

// Returns the number of arguments, or -1 if there is no such callable.
@(export)
rz_type_func_args_count :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.int {
	if !util.precondition(typedb != nil && name != nil) {
		return 0
	}
	callable := rz_type_func_get(typedb, name)
	return c.int(len(util.pointers(callable.args))) if callable != nil else -1
}

@(private = "file")
argument_at :: proc "contextless" (typedb: ^Type_DB, name: cstring, index: c.int) -> ^Callable_Arg {
	callable := rz_type_func_get(typedb, name)
	if callable == nil {
		return nil
	}
	arguments := util.pointers(callable.args)
	if index < 0 || int(index) >= len(arguments) {
		return nil
	}
	argument := (^Callable_Arg)(arguments[index])
	if argument == nil {
		util.warn_if_reached()
	}
	return argument
}

@(export)
rz_type_func_args_type :: proc "c" (typedb: ^Type_DB, name: cstring, index: c.int) -> ^Type {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	argument := argument_at(typedb, name, index)
	return argument.type if argument != nil else nil
}

@(export)
rz_type_func_args_name :: proc "c" (typedb: ^Type_DB, name: cstring, index: c.int) -> cstring {
	if !util.precondition(typedb != nil && name != nil) {
		return nil
	}
	argument := argument_at(typedb, name, index)
	return argument.name if argument != nil else nil
}

// Appends an argument to the stored callable. Takes ownership of argument_type.
@(export)
rz_type_func_arg_add :: proc "c" (
	typedb: ^Type_DB,
	name, argument_name: cstring,
	argument_type: ^Type,
) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	callable := rz_type_func_get(typedb, name)
	if callable == nil {
		rz_type_free(argument_type)
		return false
	}
	argument := rz_type_callable_arg_new(typedb, argument_name, argument_type)
	if argument == nil {
		return false
	}
	push_pointer(callable.args, argument)
	return true
}

// Sets the type of the result, which is copied.
@(export)
rz_type_func_ret_set :: proc "c" (typedb: ^Type_DB, name: cstring, type: ^Type) -> c.bool {
	if !util.precondition(typedb != nil && name != nil && type != nil) {
		return false
	}
	callable := rz_type_func_get(typedb, name)
	if callable == nil {
		return false
	}
	rz_type_free(callable.ret)
	callable.ret = rz_type_clone_shallow(type)
	return true
}

@(export)
rz_type_is_callable :: proc "c" (type: ^Type) -> c.bool {
	return util.precondition(type != nil) && type.kind == .Callable
}

// Whether the type consists of pointers which lead to a callable.
@(export)
rz_type_is_callable_ptr :: proc "c" (type: ^Type) -> c.bool {
	if !util.precondition(type != nil) || type.kind != .Pointer {
		return false
	}
	target := type.pointer.type
	for target.kind == .Pointer {
		target = target.pointer.type
	}
	return target.kind == .Callable
}

// Whether the type consists of pointers and arrays which lead to a callable, for
// example "int (*func)(int a)" or "int (*func[3])(int a)".
@(export)
rz_type_is_callable_ptr_nested :: proc "c" (type: ^Type) -> c.bool {
	if !util.precondition(type != nil) {
		return false
	}
	type := type
	for {
		target: ^Type
		#partial switch type.kind {
		case .Pointer:
			target = type.pointer.type
		case .Array:
			target = type.array.type
		case:
			return false
		}
		if !util.precondition(target != nil) {
			return false
		}
		if target.kind == .Callable {
			// There are no arrays of callables.
			return util.precondition(type.kind == .Pointer)
		}
		type = target
	}
}

// Appends the name of the callable with the pointers and arrays around it, like
// "(*name)". Without pointers and arrays it is only the name.
@(private = "file")
append_callable_name :: proc "contextless" (
	buffer: ^util.String_Buffer,
	callable: ^Callable,
	wrapper: ^Type,
	zero_vla: bool,
) {
	if wrapper == nil {
		append_text(buffer, text_or_empty(callable.name))
		return
	}
	name: util.String_Buffer
	append_text(&name, text_or_empty(callable.name))
	was_pointer: bool
	for type := wrapper; type.kind == .Pointer || type.kind == .Array; {
		count := i64(-1) if type.kind == .Pointer else i64(type.array.count)
		// A count which does not fit is printed as a pointer.
		is_pointer := count < 0
		if type != wrapper && is_pointer != was_pointer {
			util.rz_strbuf_prepend(&name, "(")
			append_text(&name, ")")
		}
		was_pointer = is_pointer
		if is_pointer {
			util.rz_strbuf_prepend(&name, "*")
		} else {
			append_dimension(&name, count, zero_vla)
		}
		type = type.pointer.type if type.kind == .Pointer else type.array.type
	}
	append_text(buffer, "(")
	append_text(buffer, cstring(util.rz_strbuf_get(&name)))
	append_text(buffer, ")")
	util.rz_strbuf_fini(&name)
}

@(private = "file")
append_callable :: proc "contextless" (
	typedb: ^Type_DB,
	callable: ^Callable,
	wrapper: ^Type,
	buffer: ^util.String_Buffer,
	zero_vla: bool,
	suffix: Callable_Arg_Suffix,
	user: rawptr,
) {
	if .Noret in callable.flags {
		append_text(buffer, "__attribute__((noreturn)) ")
	}
	if callable.ret == nil || !append_type_text(typedb, callable.ret, buffer) {
		append_text(buffer, "void")
	}
	append_text(buffer, " ")
	append_callable_name(buffer, callable, wrapper, zero_vla)
	append_text(buffer, "(")
	is_first := true
	arguments := util.pointers(callable.args)
	for pointer in arguments {
		argument := (^Callable_Arg)(pointer)
		if argument == nil {
			continue
		}
		if !is_first {
			append_text(buffer, ", ")
		}
		is_first = false
		if !append_argument_text(typedb, argument.type, text_or_empty(argument.name), buffer) {
			append_text(buffer, "(null)")
		}
		if suffix != nil {
			suffix(buffer, argument, user)
		}
	}
	if .Has_Unspecified_Parameters in callable.flags {
		append_text(buffer, ", ..." if len(arguments) != 0 else "...")
	}
	append_text(buffer, ")")
}

@(private = "file")
target_callable :: proc "contextless" (type: ^Type) -> ^Callable {
	type := type
	for util.precondition(type != nil) {
		#partial switch type.kind {
		case .Pointer:
			type = type.pointer.type
		case .Array:
			type = type.array.type
		case .Callable:
			return type.callable
		case:
			return nil
		}
	}
	return nil
}

// Appends a type for which rz_type_is_callable_ptr_nested() is true.
append_callable_pointer :: proc "contextless" (
	typedb: ^Type_DB,
	type: ^Type,
	buffer: ^util.String_Buffer,
	zero_vla: bool,
) {
	if callable := target_callable(type); callable != nil {
		append_callable(typedb, callable, type, buffer, zero_vla, nil, nil)
	}
}

// Returns the pointer to a callable in C syntax, or nil if type is another
// pointer or array. zero_vla prints arrays of variable length as [0].
@(export)
rz_type_callable_ptr_as_string :: proc "c" (typedb: ^Type_DB, type: ^Type, zero_vla: c.bool) -> cstring {
	if !util.precondition(typedb != nil && type != nil) ||
	   !util.precondition(type.kind == .Pointer || type.kind == .Array) {
		return nil
	}
	callable := target_callable(type)
	if callable == nil {
		return nil
	}
	text: util.String_Buffer
	append_callable(typedb, callable, type, &text, bool(zero_vla), nil, nil)
	return take_text(&text)
}

@(export)
rz_type_callable_as_string :: proc "c" (typedb: ^Type_DB, callable: ^Callable) -> cstring {
	return rz_type_callable_as_string_with_suffix(typedb, callable, nil, nil)
}

// Returns the callable in C syntax. suffix is called after each argument to
// append text to it.
@(export)
rz_type_callable_as_string_with_suffix :: proc "c" (
	typedb: ^Type_DB,
	callable: ^Callable,
	suffix: Callable_Arg_Suffix,
	user: rawptr,
) -> cstring {
	if !util.precondition(typedb != nil && callable != nil) {
		return nil
	}
	text: util.String_Buffer
	append_callable(typedb, callable, nil, &text, false, suffix, user)
	return take_text(&text)
}

@(export)
rz_type_func_is_noreturn :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	callable := rz_type_func_get(typedb, name)
	return callable != nil && .Noret in callable.flags
}

// Marks the callable as not returning. If there is none, one without arguments
// is stored.
@(export)
rz_type_func_noreturn_add :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	if callable := rz_type_func_get(typedb, name); callable != nil {
		callable.flags += {.Noret}
		return true
	}
	callable := rz_type_func_new(typedb, name, nil)
	if callable == nil {
		return false
	}
	callable.flags += {.Noret}
	if !rz_type_func_save(typedb, callable) {
		rz_type_callable_free(callable)
		return false
	}
	return true
}

@(export)
rz_type_func_noreturn_drop :: proc "c" (typedb: ^Type_DB, name: cstring) -> c.bool {
	if !util.precondition(typedb != nil && name != nil) {
		return false
	}
	callable := rz_type_func_get(typedb, name)
	if callable == nil {
		return false
	}
	callable.flags -= {.Noret}
	return true
}

@(private = "file")
collect_name :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	callable := (^Callable)(value)
	util.rz_list_append((^util.List)(user), rawptr(util.rz_str_dup(callable.name)))
	return true
}

@(private = "file")
collect_noreturn_name :: proc "c" (user: rawptr, key: cstring, value: rawptr) -> c.bool {
	callable := (^Callable)(value)
	return collect_name(user, key, value) if .Noret in callable.flags else true
}

// Returns copies of the names of all callables.
@(export)
rz_type_function_names :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	names := util.rz_list_newf(util.free)
	util.ht_sp_foreach(typedb.callables, collect_name, names)
	return names
}

// Returns copies of the names of all callables which do not return.
@(export)
rz_type_noreturn_function_names :: proc "c" (typedb: ^Type_DB) -> ^util.List {
	if !util.precondition(typedb != nil) {
		return nil
	}
	rz_type_db_load_pending(typedb)
	names := util.rz_list_newf(util.free)
	util.ht_sp_foreach(typedb.callables, collect_noreturn_name, names)
	return names
}
