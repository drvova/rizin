// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Printing of the type database.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_kuery_print :: proc(core: ^Core, query: cstring) ---
}

// Highlights C with the palette if colors are enabled. This only happens here, so that generated
// declarations are also usable for editors.
@(export)
rz_core_types_print_c :: proc "c" (console: ^cons.Cons, source: cstring) {
	if !util.precondition(console != nil && source != nil) {
		return
	}
	if console.current.color_mode == 0 {
		cons.rz_cons_strcat(console, source)
		return
	}
	code := types.rz_type_c_highlight(source)
	if code != nil && code.annotations.len > 0 {
		rz_core_annotated_code_print(code, nil, console)
	} else {
		cons.rz_cons_strcat(console, source)
	}
	util.rz_annotated_code_free(code)
}

@(export)
rz_core_types_calling_conventions_print :: proc "c" (core: ^Core, mode: Output_Mode) {
	list := arch.rz_analysis_calling_conventions(core.analysis)
	first := list.head if list != nil else nil
	#partial switch mode {
	case .Standard:
		for node := first; node != nil; node = node.next {
			cons.rz_cons_println(core.cons, cstring(node.val))
		}
	case .Json:
		pj := util.pj_new()
		util.pj_a(pj)
		for node := first; node != nil; node = node.next {
			rz_core_analysis_cc_print(core, cstring(node.val), pj)
		}
		util.pj_end(pj)
		cons.rz_cons_printf(core.cons, "%s\n", util.pj_string(pj))
		util.pj_free(pj)
	case .Long:
		for node := first; node != nil; node = node.next {
			text := arch.rz_analysis_cc_get(core.analysis, cstring(node.val))
			if text != nil {
				rz_core_types_print_c(core.cons, text)
				cons.rz_cons_newline(core.cons)
				util.free(rawptr(text))
			}
		}
	case .Sdb:
		rz_core_kuery_print(core, "analysis/cc/*")
	case:
		util.warn_if_reached()
	}
	util.rz_list_free(list)
}

@(private = "file")
Print_Type :: proc "c" (core: ^Core, type: ^types.Base_Type, mode: Output_Mode, pj: ^util.Pj)

@(private = "file")
print_all_of_kind :: proc "contextless" (
	core: ^Core,
	kind: types.Base_Type_Kind,
	mode: Output_Mode,
	print: Print_Type,
) {
	list := types.rz_type_db_get_base_types_of_kind(arch.rz_analysis_get_type_db(core.analysis), kind)
	pj: ^util.Pj
	if mode == .Json {
		pj = util.pj_new()
		util.pj_a(pj)
	}
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		print(core, (^types.Base_Type)(node.val), mode, pj)
	}
	util.rz_list_free(list)
	if mode == .Json {
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		util.pj_free(pj)
	}
}

@(private = "file")
type_as_c :: proc "contextless" (
	typedb: ^types.Type_DB,
	type: ^types.Base_Type,
	is_multiline: bool,
) -> cstring {
	options := types.Print_Options{.End_Newline, .Anonymous}
	if is_multiline {
		options += {.Multiline}
	}
	return types.rz_type_db_base_type_as_pretty_string(typedb, type, options, 1)
}

@(private = "file")
typedef_as_c :: proc "contextless" (typedb: ^types.Type_DB, type: ^types.Base_Type) -> cstring {
	return types.rz_type_db_base_type_as_pretty_string(typedb, type, {.End_Newline, .Show_Typedef}, 1)
}

@(private = "file")
append_kind_as_c :: proc "contextless" (
	buffer: ^util.String_Buffer,
	typedb: ^types.Type_DB,
	kind: types.Base_Type_Kind,
	is_multiline: bool,
) {
	list := types.rz_type_db_get_base_types_of_kind(typedb, kind)
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		type := (^types.Base_Type)(node.val)
		text := typedef_as_c(typedb, type) if kind == .Typedef else type_as_c(typedb, type, is_multiline)
		if text != nil {
			util.rz_strbuf_append(buffer, text)
			util.free(rawptr(text))
		}
	}
	util.rz_list_free(list)
}

@(private = "file")
kind_as_c :: proc "contextless" (
	typedb: ^types.Type_DB,
	kind: types.Base_Type_Kind,
	is_multiline: bool,
) -> [^]u8 {
	buffer := util.rz_strbuf_new("")
	append_kind_as_c(buffer, typedb, kind, is_multiline)
	return util.rz_strbuf_drain(buffer)
}

@(export)
rz_core_types_enum_print :: proc "c" (
	core: ^Core,
	type: ^types.Base_Type,
	mode: Output_Mode,
	pj: ^util.Pj,
) {
	if !util.precondition(core != nil && type != nil) || !util.precondition(type.kind == .Enum) {
		return
	}
	cases := ([^]types.Enum_Case)(type.cases.a)[:type.cases.len]
	#partial switch mode {
	case .Json:
		if !util.precondition(pj != nil) {
			return
		}
		util.pj_o(pj)
		if len(cases) > 0 {
			util.pj_ks(pj, "name", type.name)
			util.pj_k(pj, "values")
			util.pj_o(pj)
			for item in cases {
				util.pj_kn(pj, item.name, u64(item.val))
			}
			util.pj_end(pj)
		}
		util.pj_end(pj)
	case .Standard:
		for item in cases {
			cons.rz_cons_printf(core.cons, "%s = 0x%llx\n", item.name, item.val)
		}
	case .Quiet:
		cons.rz_cons_println(core.cons, type.name)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_types_enum_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	print_all_of_kind(core, .Enum, mode, rz_core_types_enum_print)
}

@(export)
rz_core_types_enum_as_c :: proc "c" (
	typedb: ^types.Type_DB,
	type: ^types.Base_Type,
	is_multiline: c.bool,
) -> cstring {
	if !util.precondition(type != nil) || !util.precondition(type.kind == .Enum) {
		return nil
	}
	return type_as_c(typedb, type, bool(is_multiline))
}

@(export)
rz_core_types_enum_as_c_all :: proc "c" (typedb: ^types.Type_DB, is_multiline: c.bool) -> [^]u8 {
	return kind_as_c(typedb, .Enum, bool(is_multiline))
}

@(private = "file")
print_members_json :: proc "contextless" (
	pj: ^util.Pj,
	typedb: ^types.Type_DB,
	type: ^types.Base_Type,
	members: []types.Member,
) {
	util.pj_ks(pj, "name", type.name)
	util.pj_k(pj, "members")
	util.pj_o(pj)
	for member in members {
		text := types.rz_type_as_string(typedb, member.type)
		util.pj_ks(pj, member.name, text)
		util.free(rawptr(text))
	}
	util.pj_end(pj)
}

// Prints the name and the type of the member. Returns its size in bytes.
@(private = "file")
print_member :: proc "contextless" (core: ^Core, typedb: ^types.Type_DB, member: types.Member) -> u64 {
	text := types.rz_type_as_string(typedb, member.type)
	cons.rz_cons_printf(core.cons, "\t%s: ", member.name)
	if text != nil {
		rz_core_types_print_c(core.cons, text)
		util.free(rawptr(text))
	}
	return types.rz_type_db_get_bitsize(typedb, member.type) / 8
}

@(export)
rz_core_types_union_print :: proc "c" (
	core: ^Core,
	type: ^types.Base_Type,
	mode: Output_Mode,
	pj: ^util.Pj,
) {
	if !util.precondition(core != nil && type != nil) || !util.precondition(type.kind == .Union) {
		return
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	members := ([^]types.Member)(type.members.a)[:type.members.len]
	#partial switch mode {
	case .Json:
		if !util.precondition(pj != nil) {
			return
		}
		util.pj_o(pj)
		if len(members) > 0 {
			print_members_json(pj, typedb, type, members)
		}
		util.pj_end(pj)
	case .Long:
		cons.rz_cons_printf(core.cons, "union %s:\n", type.name)
		for member in members {
			size := print_member(core, typedb, member)
			cons.rz_cons_printf(core.cons, " (size = %lld)\n", size)
		}
	case .Standard, .Quiet:
		cons.rz_cons_println(core.cons, type.name)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_types_union_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	print_all_of_kind(core, .Union, mode, rz_core_types_union_print)
}

@(export)
rz_core_types_union_as_c :: proc "c" (
	typedb: ^types.Type_DB,
	type: ^types.Base_Type,
	is_multiline: c.bool,
) -> cstring {
	if !util.precondition(type != nil) || !util.precondition(type.kind == .Union) {
		return nil
	}
	return type_as_c(typedb, type, bool(is_multiline))
}

@(export)
rz_core_types_union_as_c_all :: proc "c" (typedb: ^types.Type_DB, is_multiline: c.bool) -> [^]u8 {
	return kind_as_c(typedb, .Union, bool(is_multiline))
}

@(export)
rz_core_types_struct_print :: proc "c" (
	core: ^Core,
	type: ^types.Base_Type,
	mode: Output_Mode,
	pj: ^util.Pj,
) {
	if !util.precondition(core != nil && type != nil) || !util.precondition(type.kind == .Struct) {
		return
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	members := ([^]types.Member)(type.members.a)[:type.members.len]
	#partial switch mode {
	case .Json:
		if !util.precondition(pj != nil) {
			return
		}
		util.pj_o(pj)
		print_members_json(pj, typedb, type, members)
		util.pj_end(pj)
	case .Long:
		cons.rz_cons_printf(core.cons, "struct %s:\n", type.name)
		offset: u64
		for member in members {
			size := print_member(core, typedb, member)
			cons.rz_cons_printf(core.cons, " (size = %lld, offset = %lld)\n", size, offset)
			offset += size
		}
	case .Standard, .Quiet:
		cons.rz_cons_println(core.cons, type.name)
	case:
		util.warn_if_reached()
	}
}

@(export)
rz_core_types_struct_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	print_all_of_kind(core, .Struct, mode, rz_core_types_struct_print)
}

@(export)
rz_core_types_struct_as_c :: proc "c" (
	typedb: ^types.Type_DB,
	type: ^types.Base_Type,
	is_multiline: c.bool,
) -> cstring {
	if !util.precondition(type != nil) || !util.precondition(type.kind == .Struct) {
		return nil
	}
	return type_as_c(typedb, type, bool(is_multiline))
}

@(export)
rz_core_types_struct_as_c_all :: proc "c" (typedb: ^types.Type_DB, is_multiline: c.bool) -> [^]u8 {
	return kind_as_c(typedb, .Struct, bool(is_multiline))
}

@(export)
rz_core_types_typedef_print :: proc "c" (
	core: ^Core,
	type: ^types.Base_Type,
	mode: Output_Mode,
	pj: ^util.Pj,
) {
	if !util.precondition(core != nil && type != nil) || !util.precondition(type.kind == .Typedef) {
		return
	}
	text := types.rz_type_as_string(arch.rz_analysis_get_type_db(core.analysis), type.type)
	#partial switch mode {
	case .Json:
		if util.precondition(pj != nil) {
			util.pj_o(pj)
			util.pj_ks(pj, "name", type.name)
			util.pj_ks(pj, "type", text)
			util.pj_end(pj)
		}
	case .Standard:
		cons.rz_cons_printf(core.cons, "%s = ", type.name)
		if text != nil {
			rz_core_types_print_c(core.cons, text)
		}
		cons.rz_cons_newline(core.cons)
	case .Quiet:
		cons.rz_cons_println(core.cons, type.name)
	case:
		util.warn_if_reached()
	}
	util.free(rawptr(text))
}

@(export)
rz_core_types_typedef_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	print_all_of_kind(core, .Typedef, mode, rz_core_types_typedef_print)
}

@(export)
rz_core_types_typedef_as_c :: proc "c" (typedb: ^types.Type_DB, type: ^types.Base_Type) -> cstring {
	if !util.precondition(type != nil) || !util.precondition(type.kind == .Typedef) {
		return nil
	}
	return typedef_as_c(typedb, type)
}

@(export)
rz_core_types_typedef_as_c_all :: proc "c" (typedb: ^types.Type_DB) -> [^]u8 {
	return kind_as_c(typedb, .Typedef, false)
}

@(export)
rz_core_base_type_as_c :: proc "c" (core: ^Core, type: ^types.Base_Type, is_multiline: c.bool) -> cstring {
	if !util.precondition(type != nil) {
		return nil
	}
	return type_as_c(arch.rz_analysis_get_type_db(core.analysis), type, bool(is_multiline))
}

@(export)
rz_core_types_as_c :: proc "c" (core: ^Core, name: cstring, is_multiline: c.bool) -> cstring {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	type := types.rz_type_db_get_base_type(typedb, name)
	return type_as_c(typedb, type, bool(is_multiline)) if type != nil else nil
}

@(export)
rz_core_types_as_c_all :: proc "c" (core: ^Core, is_multiline: c.bool) -> [^]u8 {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	buffer := util.rz_strbuf_new("")
	for kind in ([?]types.Base_Type_Kind{.Union, .Struct, .Typedef, .Enum}) {
		append_kind_as_c(buffer, typedb, kind, bool(is_multiline))
	}
	return util.rz_strbuf_drain(buffer)
}

@(private = "file")
name_or_null :: proc "contextless" (text: cstring) -> cstring {
	return text if text != nil else "(null)"
}

@(export)
rz_core_types_function_print :: proc "c" (
	console: ^cons.Cons,
	typedb: ^types.Type_DB,
	name: cstring,
	mode: Output_Mode,
	pj: ^util.Pj,
) {
	if !util.precondition(name != nil && console != nil) {
		return
	}
	callable := types.rz_type_func_get(typedb, name)
	if callable == nil {
		return
	}
	if mode != .Json {
		text := types.rz_type_callable_as_string(typedb, callable)
		if text != nil {
			rz_core_types_print_c(console, text)
			cons.rz_cons_strcat(console, ";\n")
			util.free(rawptr(text))
		}
		return
	}
	if !util.precondition(pj != nil) {
		return
	}
	result := types.rz_type_as_string(typedb, callable.ret) if callable.ret != nil else nil
	util.pj_o(pj)
	util.pj_ks(pj, "name", name)
	util.pj_ks(pj, "ret", result)
	util.pj_k(pj, "args")
	util.pj_a(pj)
	arguments := ([^]^types.Callable_Arg)(callable.args.v.a)[:callable.args.v.len]
	for argument in arguments {
		text := types.rz_type_as_string(typedb, argument.type)
		util.pj_o(pj)
		util.pj_ks(pj, "type", name_or_null(text))
		util.pj_ks(pj, "name", name_or_null(argument.name))
		util.pj_end(pj)
		util.free(rawptr(text))
	}
	util.pj_end(pj)
	util.pj_end(pj)
	util.free(rawptr(result))
}

@(private = "file")
compare_names :: proc "c" (a, b, user: rawptr) -> c.int {
	return util.strcmp(cstring(a), cstring(b))
}

@(export)
rz_core_types_function_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	pj: ^util.Pj
	if mode == .Json {
		pj = util.pj_new()
		util.pj_a(pj)
	}
	names := types.rz_type_function_names(typedb)
	util.rz_list_sort(names, compare_names, nil)
	for node := names.head if names != nil else nil; node != nil; node = node.next {
		rz_core_types_function_print(core.cons, typedb, cstring(node.val), mode, pj)
	}
	util.rz_list_free(names)
	if mode == .Json {
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		util.pj_free(pj)
	}
}

@(export)
rz_core_types_function_noreturn_print :: proc "c" (core: ^Core, mode: Output_Mode) {
	names := types.rz_type_noreturn_function_names(arch.rz_analysis_get_type_db(core.analysis))
	first := names.head if names != nil else nil
	if mode == .Json {
		pj := util.pj_new()
		util.pj_a(pj)
		for node := first; node != nil; node = node.next {
			util.pj_s(pj, cstring(node.val))
		}
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		util.pj_free(pj)
	} else {
		for node := first; node != nil; node = node.next {
			cons.rz_cons_println(core.cons, cstring(node.val))
		}
	}
	util.rz_list_free(names)
}

@(export)
rz_core_types_show_format :: proc "c" (core: ^Core, name: cstring, mode: Output_Mode) {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	format := types.rz_type_format(typedb, name)
	if format == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find '%s' type's format\n", name)
		return
	}
	type := types.rz_type_db_get_base_type(typedb, name)
	size := types.rz_type_db_base_get_bitsize(typedb, type)
	kind := types.rz_type_base_type_kind_as_string(type.kind)
	if util.str_is_empty(format) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: '%s' type has empty format\n", name)
		util.free(rawptr(format))
		return
	}
	#partial switch mode {
	case .Json:
		pj := util.pj_new()
		if pj != nil {
			util.pj_o(pj)
			util.pj_ks(pj, "name", name)
			util.pj_ks(pj, "kind", kind)
			util.pj_ks(pj, "format", format)
			util.pj_ki(pj, "size", c.int(size))
			util.pj_end(pj)
			cons.rz_cons_printf(core.cons, "%s", util.pj_string(pj))
			util.pj_free(pj)
		}
	case .Long:
		cons.rz_cons_printf(core.cons, "%s %s (0x%llx) \"%s\"\n", kind, name, size, format)
	case .Standard:
		cons.rz_cons_printf(core.cons, "pf \"%s\"\n", format)
	}
	util.free(rawptr(format))
}

@(private = "file")
print_formats :: proc "contextless" (core: ^Core, kind: types.Base_Type_Kind) {
	list := types.rz_type_db_get_base_types_of_kind(arch.rz_analysis_get_type_db(core.analysis), kind)
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		rz_core_types_show_format(core, (^types.Base_Type)(node.val).name, .Standard)
	}
	util.rz_list_free(list)
}

@(export)
rz_core_types_struct_print_format_all :: proc "c" (core: ^Core) {
	print_formats(core, .Struct)
}

@(export)
rz_core_types_union_print_format_all :: proc "c" (core: ^Core) {
	print_formats(core, .Union)
}

@(private = "file")
compare_types :: proc "c" (a, b, user: rawptr) -> c.int {
	return util.strcmp((^types.Base_Type)(a).name, (^types.Base_Type)(b).name)
}

@(export)
rz_core_types_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	list := types.rz_type_db_get_base_types(typedb)
	util.rz_list_sort(list, compare_types, nil)
	first := list.head if list != nil else nil
	#partial switch mode {
	case .Json:
		pj := util.pj_new()
		util.pj_a(pj)
		for node := first; node != nil; node = node.next {
			type := (^types.Base_Type)(node.val)
			util.pj_o(pj)
			util.pj_ks(pj, "type", type.name)
			util.pj_ks(pj, "kind", types.rz_type_base_type_kind_as_string(type.kind))
			util.pj_ki(pj, "size", c.int(types.rz_type_db_base_get_bitsize(typedb, type)))
			util.pj_end(pj)
		}
		util.pj_end(pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
		util.pj_free(pj)
	case .Standard:
		for node := first; node != nil; node = node.next {
			cons.rz_cons_println(core.cons, (^types.Base_Type)(node.val).name)
		}
	case .Long:
		for node := first; node != nil; node = node.next {
			type := (^types.Base_Type)(node.val)
			size := types.rz_type_db_base_get_bitsize(typedb, type)
			kind := types.rz_type_base_type_kind_as_string(type.kind)
			cons.rz_cons_printf(core.cons, "%s %s (0x%llx)\n", kind, type.name, size)
		}
	case:
		util.warn_if_reached()
	}
	util.rz_list_free(list)
}

@(private = "file")
Class_Visitor :: struct {
	console: ^cons.Cons,
	table:   ^util.Table,
	pj:      ^util.Pj,
}

// The table and JSON are used if they are not nil.
@(private = "file")
print_types_of_class :: proc "contextless" (
	visitor: Class_Visitor,
	typedb: ^types.Type_DB,
	class: types.Typeclass,
) {
	list := types.rz_type_typeclass_get_all(typedb, class)
	for node := list.head if list != nil else nil; node != nil; node = node.next {
		name := (^types.Base_Type)(node.val).name
		if visitor.table != nil {
			util.rz_table_add_rowf(visitor.table, "ss", types.rz_type_typeclass_as_string(class), name)
		} else if visitor.pj != nil {
			util.pj_s(visitor.pj, name)
		} else {
			cons.rz_cons_printf(visitor.console, "  %s\n", name)
		}
	}
	util.rz_list_free(list)
}

// The mode Standard only prints the names of the type classes, the others also their types.
@(export)
rz_core_types_typeclass_print_all :: proc "c" (core: ^Core, mode: Output_Mode) {
	if !util.precondition(core != nil && core.analysis != nil) {
		return
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	visitor := Class_Visitor {
		console = core.cons,
	}
	#partial switch mode {
	case .Standard:
		for class in types.Typeclass.Num ..< types.Typeclass.Invalid {
			cons.rz_cons_println(core.cons, types.rz_type_typeclass_as_string(class))
		}
	case .Long:
		for class in types.Typeclass.Num ..< types.Typeclass.Invalid {
			cons.rz_cons_printf(core.cons, "%s:\n", types.rz_type_typeclass_as_string(class))
			print_types_of_class(visitor, typedb, class)
		}
	case .Table:
		visitor.table = util.rz_table_new()
		util.rz_table_set_columnsf(visitor.table, "ss", cstring("typeclass"), cstring("type"))
		for class in types.Typeclass.Num ..< types.Typeclass.Invalid {
			print_types_of_class(visitor, typedb, class)
		}
		text := util.rz_table_tostring(visitor.table)
		cons.rz_cons_strcat(core.cons, cstring(text))
		util.free(text)
		util.rz_table_free(visitor.table)
	case .Json:
		visitor.pj = util.pj_new()
		util.pj_o(visitor.pj)
		for class in types.Typeclass.Num ..< types.Typeclass.Invalid {
			util.pj_ka(visitor.pj, types.rz_type_typeclass_as_string(class))
			print_types_of_class(visitor, typedb, class)
			util.pj_end(visitor.pj)
		}
		util.pj_end(visitor.pj)
		cons.rz_cons_println(core.cons, cstring(util.pj_string(visitor.pj)))
		util.pj_free(visitor.pj)
	case:
		util.warn_if_reached()
	}
}
