// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Loads and saves the function types. An SDB has these records for one:
//
//	f=func
//	func.f.args=2
//	func.f.arg.0=<type>,<name>
//	func.f.arg.1=<type>
//	func.f.ret=<type>
//	func.f.noreturn=true
//
// <type> is a C expression. The name and the last two records are optional.
package rz_type

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
BUILD_DEBUG :: #config(RZ_BUILD_DEBUG, false)

@(private = "file", default_calling_convention = "c")
foreign {
	rz_type_as_string :: proc(typedb: ^Type_DB, type: ^Type) -> cstring ---
	rz_type_callable_arg_free :: proc(argument: ^Callable_Arg) ---
	rz_type_callable_arg_new :: proc(typedb: ^Type_DB, name: cstring, type: ^Type) -> ^Callable_Arg ---
	rz_type_callable_free :: proc(callable: ^Callable) ---
	rz_type_clone :: proc(type: ^Type) -> ^Type ---
	rz_type_db_load_pending :: proc(typedb: ^Type_DB) ---
	rz_type_func_new :: proc(typedb: ^Type_DB, name: cstring, type: ^Type) -> ^Callable ---
	rz_type_parse_string_single :: proc(parser: ^Type_Parser, code: cstring, error_message: ^cstring) -> ^Type ---
}

@(private = "file")
Loader :: struct {
	typedb: ^Type_DB,
	sdb:    ^util.Sdb,
	// C expression to the ^Type which it was parsed to. Parsing is slow and most
	// expressions occur many times. The types belong to the loaded callables.
	cache:  ^util.HtSP,
	// Reused for all keys.
	key:    util.String_Buffer,
}

@(private = "file")
Expression :: enum {
	Argument,
	Return,
}

// Returns a type which the caller owns, or nil after printing the error.
@(private = "file")
parse_type :: proc "contextless" (loader: ^Loader, name, text: cstring, expression: Expression) -> ^Type {
	if cached := (^Type)(util.ht_sp_find(loader.cache, text, nil)); cached != nil {
		return rz_type_clone(cached)
	}
	error_message: cstring
	type := rz_type_parse_string_single(loader.typedb.parser, text, &error_message)
	if type != nil {
		util.ht_sp_insert(loader.cache, text, type)
		return type
	}
	switch expression {
	case .Argument:
		libc.fprintf(libc.stderr, "error parsing \"%s\" func arg type \"%s\": %s\n", name, text, error_message)
	case .Return:
		libc.fprintf(libc.stderr, "error parsing \"%s\" func return type \"%s\": %s \n", name, text, error_message)
	}
	util.free(rawptr(error_message))
	return nil
}

@(private = "file")
get_argument :: proc "contextless" (loader: ^Loader, name: cstring, index: c.int) -> [^]u8 {
	key := util.rz_strbuf_setf(&loader.key, "func.%s.arg.%d", name, index)
	return ([^]u8)(util.sdb_get(loader.sdb, cstring(key)))
}

// Appends the argument to the callable. The type is nil if it could not be
// parsed.
@(private = "file")
load_argument :: proc "contextless" (loader: ^Loader, callable: ^Callable, index: c.int) -> bool {
	value := get_argument(loader, callable.name, index)
	if value == nil {
		return false
	}
	defer util.free(value)
	name := cstring(split_serialized_type(value))
	automatic_name: [32]u8 = ---
	if name == nil {
		util.snprintf(raw_data(&automatic_name), size_of(automatic_name), "arg%d", index)
		name = cstring(raw_data(&automatic_name))
	}
	type := parse_type(loader, callable.name, cstring(value), .Argument)
	if type == nil {
		return false
	}
	argument := rz_type_callable_arg_new(loader.typedb, name, type)
	if argument == nil {
		// The type is gone, but the cache could have it.
		util.ht_sp_delete(loader.cache, cstring(value))
		return false
	}
	if util.rz_vector_push(&callable.args.v, &argument) == nil {
		util.ht_sp_delete(loader.cache, cstring(value))
		rz_type_callable_arg_free(argument)
		return false
	}
	return true
}

// Removes the types which belong to the callable from the cache.
@(private = "file")
forget_types :: proc "contextless" (loader: ^Loader, callable: ^Callable) {
	for entry, i in util.pointers(callable.args) {
		value := get_argument(loader, callable.name, c.int(i))
		if value == nil {
			continue
		}
		split_serialized_type(value)
		if util.ht_sp_find(loader.cache, cstring(value), nil) == (^Callable_Arg)(entry).type {
			util.ht_sp_delete(loader.cache, cstring(value))
		}
		util.free(value)
	}
}

@(private = "file")
load_signature :: proc "contextless" (loader: ^Loader, callable: ^Callable) -> bool {
	name := callable.name
	count := util.sdb_num_get(loader.sdb, cstring(util.rz_strbuf_setf(&loader.key, "func.%s.args", name)))
	if count > 0 && util.rz_vector_reserve(&callable.args.v, c.size_t(count)) == nil {
		return false
	}
	for i in 0 ..< count {
		load_argument(loader, callable, c.int(i)) or_return
	}
	result := util.sdb_const_get(loader.sdb, cstring(util.rz_strbuf_setf(&loader.key, "func.%s.ret", name)))
	// The best guess for a broken database.
	callable.ret = parse_type(loader, name, result if result != nil else "void", .Return)
	if callable.ret == nil {
		return false
	}
	if util.sdb_bool_get(loader.sdb, cstring(util.rz_strbuf_setf(&loader.key, "func.%s.noreturn", name))) {
		callable.flags += {.Noret}
	}
	return true
}

// Stores the callable under its name. The type of a function pointer refers to
// its stored callable by address, so an existing one is changed in place.
@(private = "file")
store_callable :: proc "contextless" (typedb: ^Type_DB, callable: ^Callable) {
	stored := (^Callable)(util.ht_sp_find(typedb.callables, callable.name, nil))
	if stored == nil {
		util.ht_sp_update(typedb.callables, callable.name, callable)
		return
	}
	stored^, callable^ = callable^, stored^
	rz_type_callable_free(callable)
}

@(private = "file")
load_callables :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb) -> bool {
	if !util.precondition(typedb != nil && sdb != nil) {
		return false
	}
	rz_type_db_load_pending(typedb)
	loader := Loader {
		typedb = typedb,
		sdb    = sdb,
		cache  = util.ht_sp_new(.Duplicate, nil, nil),
	}
	if loader.cache == nil {
		return false
	}
	defer util.ht_sp_free(loader.cache)
	util.rz_strbuf_init(&loader.key)
	defer util.rz_strbuf_fini(&loader.key)
	pairs := util.sdb_get_items_filter(sdb, proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
			return pair.lengths.value == 4 && util.strcmp(pair.value, "func") == 0
		}, nil, false)
	if pairs == nil {
		return true
	}
	defer util.rz_pvector_free(pairs)
	for entry in util.pointers(pairs) {
		name := (^util.SdbKv)(entry).key
		if !util.precondition(!is_empty(name)) {
			continue
		}
		callable := rz_type_func_new(typedb, name, nil)
		if callable == nil {
			continue
		}
		if load_signature(&loader, callable) {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "inserting the \"%s\" callable type\n", name)
			}
			store_callable(typedb, callable)
		} else {
			forget_types(&loader, callable)
			rz_type_callable_free(callable)
		}
	}
	return true
}

@(private = "file")
save_callable :: proc "contextless" (typedb: ^Type_DB, sdb: ^util.Sdb, callable: ^Callable) {
	if !util.precondition(callable != nil && callable.name != nil) {
		return
	}
	name := callable.name
	util.sdb_set(sdb, name, "func")
	key, value: util.String_Buffer
	util.rz_strbuf_init(&key)
	util.rz_strbuf_init(&value)
	defer util.rz_strbuf_fini(&key)
	defer util.rz_strbuf_fini(&value)
	arguments := util.pointers(callable.args)
	util.sdb_num_set(sdb, cstring(util.rz_strbuf_setf(&key, "func.%s.args", name)), u64(len(arguments)))
	for entry, i in arguments {
		argument := (^Callable_Arg)(entry)
		sanitized := cstring(util.rz_str_sanitize_sdb_key(argument.name))
		type := rz_type_as_string(typedb, argument.type)
		util.sdb_set(
			sdb,
			cstring(util.rz_strbuf_setf(&key, "func.%s.arg.%zu", name, c.size_t(i))),
			cstring(
				util.rz_strbuf_setf(
					&value,
					"%s%s%s",
					type,
					cstring("," if sanitized != nil else ""),
					text_or_empty(sanitized),
				),
			),
		)
		util.free(rawptr(sanitized))
		util.free(rawptr(type))
	}
	if callable.ret != nil {
		type := rz_type_as_string(typedb, callable.ret)
		util.sdb_set_owned(sdb, cstring(util.rz_strbuf_setf(&key, "func.%s.ret", name)), ([^]u8)(type))
	}
	if .Noret in callable.flags {
		util.sdb_bool_set(sdb, cstring(util.rz_strbuf_setf(&key, "func.%s.noreturn", name)), true)
	}
}

// Loads the callables from a compiled SDB file.
@(export)
rz_type_db_load_callables_sdb :: proc "c" (typedb: ^Type_DB, path: cstring) -> c.bool {
	if !util.precondition(typedb != nil && path != nil) {
		return false
	}
	if !util.rz_file_exists(path) {
		return false
	}
	sdb := util.sdb_new(nil, path, 0)
	defer util.sdb_free(sdb)
	loaded := load_callables(typedb, sdb)
	util.sdb_close(sdb)
	return c.bool(loaded)
}

// Loads the callables from the text of an SDB, one key=value per line.
@(export)
rz_type_db_load_callables_sdb_str :: proc "c" (typedb: ^Type_DB, text: cstring) -> c.bool {
	if !util.precondition(typedb != nil && text != nil) {
		return false
	}
	if is_empty(text) {
		return false
	}
	sdb := util.sdb_new0()
	defer util.sdb_free(sdb)
	util.sdb_query_lines(sdb, text)
	loaded := load_callables(typedb, sdb)
	util.sdb_close(sdb)
	return c.bool(loaded)
}

@(export)
rz_serialize_callables_save :: proc "c" (sdb: ^util.Sdb, typedb: ^Type_DB) {
	if !util.precondition(sdb != nil && typedb != nil) {
		return
	}
	rz_type_db_load_pending(typedb)
	Target_SDB :: struct {
		typedb: ^Type_DB,
		sdb:    ^util.Sdb,
	}
	target := Target_SDB{typedb, sdb}
	// The table does not keep the pointer.
	util.ht_sp_foreach(typedb.callables, proc "c" (user: rawptr, name: cstring, callable: rawptr) -> c.bool {
			target := (^Target_SDB)(user)
			save_callable(target.typedb, target.sdb, (^Callable)(callable))
			return true
		}, rawptr(&target))
}

@(export)
rz_serialize_callables_load :: proc "c" (sdb: ^util.Sdb, typedb: ^Type_DB, result: rawptr) -> c.bool {
	if !util.precondition(sdb != nil && typedb != nil) {
		return false
	}
	return c.bool(load_callables(typedb, sdb))
}
