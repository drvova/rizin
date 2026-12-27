// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ac: classes with their methods and base classes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
method_type_name :: proc "contextless" (type: arch.Analysis_Method_Type) -> cstring {
	switch type {
	case .Default:
		return "DEFAULT"
	case .Virtual:
		return "VIRTUAL"
	case .Virtual_Destructor:
		return "V_DESTRUCTOR"
	case .Destructor:
		return "DESTRUCTOR"
	case .Constructor:
		return "CONSTRUCTOR"
	}
	// The type is read from the project.
	return "UNKNOWN"
}

@(private = "file")
print_methods :: proc "contextless" (console: ^cons.Cons, methods: []arch.Analysis_Method) {
	table := util.rz_table_new()
	util.rz_table_set_columnsf(
		table,
		"dXXss",
		cstring("nth"),
		cstring("addr"),
		cstring("vt_offset"),
		cstring("type"),
		cstring("name"),
	)
	util.rz_table_align(table, 2, .Right)
	for &method, index in methods {
		util.rz_table_add_rowf(
			table,
			"dXXss",
			c.int(index + 1),
			method.addr,
			u64(method.vtable_offset) if method.vtable_offset >= 0 else max(u64),
			method_type_name(method.method_type),
			method.real_name,
		)
	}
	text := util.rz_table_tostring(table)
	cons.rz_cons_printf(console, "%s\n", text)
	util.free(text)
	util.rz_table_free(table)
}

@(private = "file")
print_class :: proc "contextless" (core: ^Core, name: cstring, is_long: bool) {
	analysis, console := core.analysis, core.cons
	cons.rz_cons_printf(console, "[%s", name)
	bases := arch.rz_analysis_class_base_get_all(analysis, name)
	for &base, index in vector_elements(bases, arch.Analysis_Base_Class) {
		cons.rz_cons_strcat(console, ": " if index == 0 else ", ")
		cons.rz_cons_strcat(console, base.class_name)
	}
	util.rz_vector_free(bases)
	cons.rz_cons_strcat(console, "]\n")
	if !is_long {
		return
	}

	vtables := arch.rz_analysis_class_vtable_get_all(analysis, name)
	for &vtable in vector_elements(vtables, arch.Class_Vtable) {
		cons.rz_cons_printf(console, "  (vtable at 0x%llx", vtable.addr)
		if vtable.offset > 0 {
			cons.rz_cons_printf(console, " in class at +0x%llx", vtable.offset)
		}
		cons.rz_cons_strcat(console, ")\n")
	}
	util.rz_vector_free(vtables)

	list := arch.rz_analysis_class_method_get_all(analysis, name)
	if methods := vector_elements(list, arch.Analysis_Method); len(methods) > 0 {
		print_methods(console, methods)
	}
	util.rz_vector_free(list)
}

@(private = "file")
put_bases :: proc "contextless" (pj: ^util.Pj, bases: []arch.Analysis_Base_Class) {
	util.pj_a(pj)
	for &base in bases {
		util.pj_o(pj)
		util.pj_ks(pj, "id", base.id)
		util.pj_ks(pj, "name", base.class_name)
		util.pj_kn(pj, "offset", base.offset)
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

@(private)
put_vtables :: proc "contextless" (pj: ^util.Pj, vtables: []arch.Class_Vtable, with_size: bool) {
	util.pj_a(pj)
	for &vtable in vtables {
		util.pj_o(pj)
		util.pj_ks(pj, "id", vtable.id)
		util.pj_kn(pj, "addr", vtable.addr)
		util.pj_kn(pj, "offset", vtable.offset)
		if with_size {
			util.pj_kn(pj, "size", vtable.size)
		}
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

@(private = "file")
put_class :: proc "contextless" (analysis: ^arch.Analysis, pj: ^util.Pj, name: cstring) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", name)

	util.pj_k(pj, "bases")
	bases := arch.rz_analysis_class_base_get_all(analysis, name)
	put_bases(pj, vector_elements(bases, arch.Analysis_Base_Class))
	util.rz_vector_free(bases)

	util.pj_k(pj, "vtables")
	vtables := arch.rz_analysis_class_vtable_get_all(analysis, name)
	put_vtables(pj, vector_elements(vtables, arch.Class_Vtable), false)
	util.rz_vector_free(vtables)

	util.pj_ka(pj, "methods")
	methods := arch.rz_analysis_class_method_get_all(analysis, name)
	for &method in vector_elements(methods, arch.Analysis_Method) {
		util.pj_o(pj)
		util.pj_ks(pj, "name", method.real_name)
		util.pj_kn(pj, "addr", method.addr)
		util.pj_ks(pj, "type", method_type_name(method.method_type))
		if method.vtable_offset >= 0 {
			util.pj_kn(pj, "vtable_offset", u64(method.vtable_offset))
		}
		util.pj_end(pj)
	}
	util.rz_vector_free(methods)
	util.pj_end(pj)

	util.pj_end(pj)
}

@(private = "file")
Class_Writer :: struct {
	analysis: ^arch.Analysis,
	pj:       ^util.Pj,
}

@(private = "file")
put_next_class :: proc "c" (user: rawptr, pair: ^util.SdbKv) -> c.bool {
	writer := (^Class_Writer)(user)
	put_class(writer.analysis, writer.pj, cstring(pair.key))
	return true
}

@(export)
rz_analysis_class_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if state.mode == .Json {
		writer := Class_Writer{core.analysis, state.d.pj}
		util.pj_a(state.d.pj)
		arch.rz_analysis_class_foreach(core.analysis, put_next_class, &writer)
		util.pj_end(state.d.pj)
		return .Ok
	}
	classes := arch.rz_analysis_class_get_all(core.analysis, true)
	for item in vector_pointers(classes) {
		print_class(core, cstring((^util.SdbKv)(item).key), state.mode == .Long)
	}
	util.rz_pvector_free(classes)
	return .Ok
}

@(export)
rz_analysis_class_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !class_exists(core, argv[1]) {
		return .Error
	}
	#partial switch state.mode {
	case .Standard, .Long:
		print_class(core, argv[1], state.mode == .Long)
	case .Json:
		put_class(core.analysis, state.d.pj, argv[1])
	case:
		util.warn_if_reached()
	}
	return .Ok
}

// Logs an error if there is no such class.
@(private)
class_exists :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	if arch.rz_analysis_class_exists(core.analysis, name) {
		return true
	}
	class_status(.Nonexistent_Class)
	return false
}

// Logs the error of a change of a class. The messages are for an attribute, for example a method,
// which does not exist or which exists already.
@(private)
class_status :: proc "contextless" (
	err: arch.Analysis_Class_Err,
	missing: cstring = nil,
	existing: cstring = "A class with this name already exists.\n",
) -> Command_Status {
	switch err {
	case .Success:
		return .Ok
	case .Nonexistent_Class:
		log_failure("Class does not exist.\n")
	case .Nonexistent_Attr:
		if missing != nil {
			log_failure(missing)
		}
	case .Clash:
		log_failure(existing)
	case .Other:
	}
	return .Error
}

@(private = "file")
is_class_name :: proc "contextless" (name: cstring) -> bool {
	for text := ([^]u8)(name); text[0] != 0; text = text[1:] {
		if text[0] == ' ' {
			log_failure("Invalid class name.\n")
			return false
		}
	}
	return true
}

@(export)
rz_analysis_class_add_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !is_class_name(argv[1]) {
		return .Wrong_Args
	}
	return class_status(arch.rz_analysis_class_create(core.analysis, argv[1]))
}

@(export)
rz_analysis_class_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	arch.rz_analysis_class_delete(core.analysis, argv[1])
	return .Ok
}

@(export)
rz_analysis_class_rename_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if !is_class_name(argv[2]) {
		return .Wrong_Args
	}
	return class_status(arch.rz_analysis_class_rename(core.analysis, argv[1], argv[2]))
}

@(export)
rz_analysis_class_graph_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	graph: ^util.Graph
	if argc > 1 {
		if !class_exists(core, argv[1]) {
			return .Error
		}
		graph = arch.rz_analysis_class_get_inheritance_graph_by_name(core.analysis, argv[1])
	} else {
		graph = arch.rz_analysis_class_get_inheritance_graph(core.analysis)
	}
	if graph == nil {
		log_failure("Couldn't create graph.\n")
		return .Error
	}
	core.graph.is_callgraph = false
	rz_core_graph_print_graph(core, graph, .Ascii_Art, false)
	util.rz_graph_free(graph)
	return .Ok
}

@(private = "file")
method_status :: proc "contextless" (err: arch.Analysis_Class_Err) -> Command_Status {
	return class_status(err, "Method does not exist.\n", "Method already exists.\n")
}

// Arguments: the class, the name, the address and optionally the offset in the vtable.
@(export)
rz_analysis_class_method_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	method := arch.Analysis_Method {
		name          = util.rz_str_dup(argv[2]),
		real_name     = util.rz_str_dup(argv[2]),
		addr          = evaluate(core, argv[3]),
		vtable_offset = i64(evaluate_argument(core, argc, argv, 4, max(u64))),
	}
	err := arch.rz_analysis_class_method_set(core.analysis, argv[1], &method)
	arch.rz_analysis_class_method_fini(&method)
	return method_status(err)
}

@(export)
rz_analysis_class_method_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return method_status(arch.rz_analysis_class_method_delete(core.analysis, argv[1], argv[2]))
}

@(export)
rz_analysis_class_method_rename_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return method_status(arch.rz_analysis_class_method_rename(core.analysis, argv[1], argv[2], argv[3]))
}

@(private = "file")
base_status :: proc "contextless" (err: arch.Analysis_Class_Err) -> Command_Status {
	return class_status(err, "Base class does not exist.\n", "Base class already exists.\n")
}

// Arguments: the class, the name of the base and optionally its offset inside the class.
@(export)
rz_analysis_class_base_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	base := arch.Analysis_Base_Class {
		class_name = util.rz_str_dup(argv[2]),
		offset     = evaluate(core, argv[3]) if argc == 4 else 0,
	}
	err := arch.rz_analysis_class_base_set(core.analysis, argv[1], &base)
	arch.rz_analysis_class_base_fini(&base)
	return base_status(err)
}

@(export)
rz_analysis_class_base_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return base_status(arch.rz_analysis_class_base_delete(core.analysis, argv[1], argv[2]))
}

// Tells apart a missing class from an empty list. Only lists as text have a heading.
@(private)
begin_class_list :: proc "contextless" (core: ^Core, name: cstring, mode: Output_Mode) -> bool {
	if !class_exists(core, name) {
		return false
	}
	if mode == .Standard {
		key := util.rz_str_sanitize_sdb_key(name)
		if key == nil {
			return false
		}
		cons.rz_cons_printf(core.cons, "%s:\n", key)
		util.free(key)
	}
	return true
}

@(export)
rz_analysis_class_base_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !begin_class_list(core, argv[1], state.mode) {
		return .Error
	}
	list := arch.rz_analysis_class_base_get_all(core.analysis, argv[1])
	if list == nil {
		return .Error
	}
	defer util.rz_vector_free(list)
	bases := vector_elements(list, arch.Analysis_Base_Class)
	if state.mode == .Json {
		put_bases(state.d.pj, bases)
		return .Ok
	}
	for &base in bases {
		cons.rz_cons_printf(core.cons, "  %4s %s @ +0x%llx\n", base.id, base.class_name, base.offset)
	}
	return .Ok
}
