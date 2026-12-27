// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2009-2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 Jody Frankowski <jody.frankowski@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands t, which show and change the type database. See also
// type_function_commands.odin, type_print_commands.odin and type_xref_commands.odin.
package rz_core

import "core:c"
import "core:c/libc"
import analysis "rz:arch/odin"
import cons "rz:cons/odin"
import types "rz:type/odin"
import util "rz:util/odin"

core_types :: proc "contextless" (core: ^Core) -> ^types.Type_DB {
	return analysis.rz_analysis_get_type_db(core.analysis)
}

// Prints C code and releases it.
@(private = "file")
print_code :: proc "contextless" (core: ^Core, code: cstring) -> Command_Status {
	if code == nil {
		return .Error
	}
	rz_core_types_print_c(core.cons, code)
	util.free(rawptr(code))
	return .Ok
}

@(export)
rz_type_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring, mode: Output_Mode) -> Command_Status {
	if argc > 1 {
		rz_core_types_show_format(core, argv[1], mode)
	} else {
		rz_core_types_print_all(core, mode)
	}
	return .Ok
}

@(export)
rz_type_del_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types.rz_type_db_del(core_types(core), argv[1])
	return .Ok
}

@(export)
rz_type_del_all_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	types.rz_type_db_purge(core_types(core))
	types.rz_type_parse_reset(core_types(core))
	return .Ok
}

@(export)
rz_type_rename_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_types_rename(core, argv[1], argv[2])))
}

@(private = "file")
list_as_c :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	is_multiline: c.bool,
) -> Command_Status {
	if argc > 1 {
		code := rz_core_types_as_c(core, argv[1], is_multiline)
		if code == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Type \"%s\" not found\n", argv[1])
		}
		return print_code(core, code)
	}
	print_code(core, cstring(rz_core_types_as_c_all(core, is_multiline)))
	return .Ok
}

@(export)
rz_type_list_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_as_c(core, argc, argv, true)
}

@(export)
rz_type_list_c_nl_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_as_c(core, argc, argv, false)
}

@(export)
rz_type_define_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_types_define(core, data_argument(argc, argv, 1))))
}

// Defines a type from a format of pf, which is either the name of a saved one or the format
// itself.
@(export)
rz_type_define_from_format_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	name, argument := argv[1], argv[2]
	typedb := core_types(core)
	format := types.rz_type_db_format_get(typedb, argument)
	if format == nil {
		format = argument
	}

	error: cstring
	declaration := types.rz_type_format_to_c_declaration(name, format, &error)
	if declaration == nil {
		reason := error if error != nil else "unknown error"
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot build a type from format \"%s\": %s\n",
			argument,
			reason,
		)
		util.free(rawptr(error))
		return .Error
	}
	defer util.free(rawptr(declaration))

	parse_error: cstring
	is_failed := types.rz_type_parse_string_stateless(typedb.parser, declaration, &parse_error) != 0
	defer util.free(rawptr(parse_error))
	if is_failed && parse_error != nil {
		util.rz_str_trim_tail(([^]u8)(parse_error))
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to define type \"%s\": %s\n",
			name,
			parse_error,
		)
		return .Error
	}
	if types.rz_type_db_get_base_type(typedb, name) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Type \"%s\" was not registered (check the format)\n",
			name,
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_type_open_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_types_open_file(core, argv[1])))
}

@(export)
rz_type_open_editor_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_types_open_editor(core, argv[1])))
}

@(export)
rz_type_open_sdb_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !types.rz_type_db_load_sdb(core_types(core), argv[1]) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Failed to load SDB types from '%s'\n",
			argv[1],
		)
		return .Error
	}
	return .Ok
}

// The kinds of types which have the same commands.
@(private = "file")
Type_Kind :: enum {
	Enumeration,
	Structure,
	Alias,
	Union,
}

@(private = "file")
Print_Type :: proc "c" (core: ^Core, type: ^types.Base_Type, mode: Output_Mode, pj: ^util.Pj)

@(private = "file")
Type_Kind_Operations :: struct {
	name:      cstring,
	find:      proc "c" (typedb: ^types.Type_DB, name: cstring) -> ^types.Base_Type,
	print:     Print_Type,
	print_all: proc "c" (core: ^Core, mode: Output_Mode),
}

@(rodata, private = "file")
TYPE_KINDS := [Type_Kind]Type_Kind_Operations {
	.Enumeration = {
		"enum",
		types.rz_type_db_get_enum,
		rz_core_types_enum_print,
		rz_core_types_enum_print_all,
	},
	.Structure = {
		"struct",
		types.rz_type_db_get_struct,
		rz_core_types_struct_print,
		rz_core_types_struct_print_all,
	},
	.Alias = {
		"typedef",
		types.rz_type_db_get_typedef,
		rz_core_types_typedef_print,
		rz_core_types_typedef_print_all,
	},
	.Union = {
		"union",
		types.rz_type_db_get_union,
		rz_core_types_union_print,
		rz_core_types_union_print_all,
	},
}

@(private = "file")
find_type :: proc "contextless" (core: ^Core, kind: Type_Kind, name: cstring) -> ^types.Base_Type {
	operations := TYPE_KINDS[kind]
	type := operations.find(core_types(core), name)
	if type == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find \"%s\" %s type\n",
			name,
			operations.name,
		)
	}
	return type
}

// Prints the type of the argument, or all types of the kind.
@(private = "file")
list_types :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
	kind: Type_Kind,
) -> Command_Status {
	operations := TYPE_KINDS[kind]
	if argc < 2 {
		operations.print_all(core, mode)
		return .Ok
	}
	type := find_type(core, kind, argv[1])
	if type == nil {
		return .Error
	}
	if mode != .Json {
		operations.print(core, type, mode, nil)
		return .Ok
	}
	pj := util.pj_new()
	defer util.pj_free(pj)
	operations.print(core, type, mode, pj)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
	return .Ok
}

@(private = "file")
type_code :: proc "contextless" (
	typedb: ^types.Type_DB,
	type: ^types.Base_Type,
	kind: Type_Kind,
	is_multiline: c.bool,
) -> cstring {
	switch kind {
	case .Enumeration:
		return rz_core_types_enum_as_c(typedb, type, is_multiline)
	case .Structure:
		return rz_core_types_struct_as_c(typedb, type, is_multiline)
	case .Alias:
		return rz_core_types_typedef_as_c(typedb, type)
	case .Union:
		return rz_core_types_union_as_c(typedb, type, is_multiline)
	}
	return nil
}

@(private = "file")
code_of_all_types :: proc "contextless" (
	typedb: ^types.Type_DB,
	kind: Type_Kind,
	is_multiline: c.bool,
) -> cstring {
	switch kind {
	case .Enumeration:
		return cstring(rz_core_types_enum_as_c_all(typedb, is_multiline))
	case .Structure:
		return cstring(rz_core_types_struct_as_c_all(typedb, is_multiline))
	case .Alias:
		return cstring(rz_core_types_typedef_as_c_all(typedb))
	case .Union:
		return cstring(rz_core_types_union_as_c_all(typedb, is_multiline))
	}
	return nil
}

@(private = "file")
list_types_as_c :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	kind: Type_Kind,
	is_multiline: c.bool = true,
) -> Command_Status {
	typedb := core_types(core)
	if argc < 2 {
		return print_code(core, code_of_all_types(typedb, kind, is_multiline))
	}
	type := find_type(core, kind, argv[1])
	if type == nil {
		return .Error
	}
	code := type_code(typedb, type, kind, is_multiline)
	if code == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot get C representation of \"%s\" %s type\n",
			argv[1],
			TYPE_KINDS[kind].name,
		)
	}
	return print_code(core, code)
}

// Prints the member of the enumeration with the value.
@(private = "file")
print_enum_member :: proc "contextless" (core: ^Core, name, expression: cstring, mode: Output_Mode) -> Command_Status {
	value := data_number(core, expression)
	member := types.rz_type_db_enum_member_by_val(core_types(core), name, value)
	if member == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find matching enum member\n")
		return .Error
	}
	if mode != .Json {
		cons.rz_cons_println(core.cons, member)
		return .Ok
	}
	pj := util.pj_new()
	defer util.pj_free(pj)
	util.pj_o(pj)
	util.pj_ks(pj, "name", name)
	util.pj_ko(pj, "values")
	util.pj_kn(pj, member, value)
	util.pj_end(pj)
	util.pj_end(pj)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
	return .Ok
}

@(export)
rz_type_list_enum_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if argc > 2 {
		return print_enum_member(core, argv[1], argv[2], mode)
	}
	// Only the names by default
	is_list_of_names := argc < 2 && mode == .Standard
	return list_types(core, argc, argv, .Quiet if is_list_of_names else mode, .Enumeration)
}

@(export)
rz_type_enum_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Enumeration)
}

@(export)
rz_type_enum_c_nl_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Enumeration, false)
}

@(export)
rz_type_enum_bitfield_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	name, member := data_argument(argc, argv, 1), data_argument(argc, argv, 2)
	value := types.rz_type_db_enum_member_by_name(core_types(core), name, member)
	if value == -1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot find anything matching the specified bitfield\n",
		)
		return .Error
	}
	cons.rz_cons_printf(core.cons, "0x%x\n", value)
	return .Ok
}

// Prints the members with the value of all enumerations.
@(export)
rz_type_enum_find_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if !util.precondition(argc > 1) {
		return .Error
	}
	value := data_number(core, argv[1])
	matches := types.rz_type_db_find_enums_by_val(core_types(core), value)
	defer util.rz_list_free(matches)
	if matches == nil || matches.length == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find matching enum member\n")
		return .Error
	}
	rz_cmd_state_output_array_start(state)
	for node := matches.head; node != nil; node = node.next {
		text := cstring(node.val)
		if state.mode != .Json {
			cons.rz_cons_println(core.cons, text)
			continue
		}
		// "enum.member", and the name of a member has no dot
		dot := libc.strrchr(([^]u8)(text), '.')
		if dot == nil {
			continue
		}
		dot[0] = 0
		util.pj_o(state.d.pj)
		util.pj_ks(state.d.pj, "enum", text)
		util.pj_ks(state.d.pj, "member", cstring(dot[1:]))
		util.pj_end(state.d.pj)
	}
	rz_cmd_state_output_array_end(state)
	return .Ok
}

@(export)
rz_type_list_structure_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if argc > 1 && mode == .Standard {
		rz_core_types_show_format(core, argv[1], mode)
		return .Ok
	}
	return list_types(core, argc, argv, mode, .Structure)
}

@(export)
rz_type_structure_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Structure)
}

@(export)
rz_type_structure_c_nl_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Structure, false)
}

@(export)
rz_type_list_typedef_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return list_types(core, argc, argv, mode, .Alias)
}

@(export)
rz_type_typedef_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Alias)
}

@(export)
rz_type_list_union_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if argc > 1 && mode == .Standard {
		rz_core_types_show_format(core, argv[1], mode)
		return .Ok
	}
	return list_types(core, argc, argv, mode, .Union)
}

@(export)
rz_type_union_c_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Union)
}

@(export)
rz_type_union_c_nl_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return list_types_as_c(core, argc, argv, .Union, false)
}

@(private = "file")
find_any_type :: proc "contextless" (core: ^Core, name: cstring) -> ^types.Base_Type {
	type := types.rz_type_db_get_base_type(core_types(core), name)
	if type == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Type \"%s\" does not exist\n", name)
	}
	return type
}

@(export)
rz_type_typeclass_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	type := find_any_type(core, argv[1])
	if type == nil {
		return .Error
	}
	typeclass := types.rz_base_type_typeclass(core_types(core), type)
	cons.rz_cons_println(core.cons, types.rz_type_typeclass_as_string(typeclass))
	return .Ok
}

@(export)
rz_type_typeclass_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	rz_core_types_typeclass_print_all(core, mode)
	return .Ok
}

@(export)
rz_type_typeclass_set_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	type := find_any_type(core, argv[1])
	if type == nil {
		return .Error
	}
	// also None for an unknown name
	typeclass := types.rz_type_typeclass_from_string(argv[2])
	if typeclass == .None && argv[2] != "None" {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown typeclass \"%s\"\n", argv[2])
		return .Error
	}
	if !types.rz_base_type_set_typeclass(type, typeclass) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot set typeclass \"%s\" on type \"%s\"\n",
			argv[2],
			argv[1],
		)
		return .Error
	}
	return .Ok
}
