// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands i, which show information about the current binary. See also
// info_pdb_commands.odin, info_demangler_commands.odin, info_hash_command.odin and
// info_source_commands.odin.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

info_current_file :: proc "contextless" (core: ^Core) -> ^binary.Bin_File {
	file := binary.rz_bin_cur(core.bin)
	if file == nil || file.o == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No binary object currently selected.\n")
		return nil
	}
	return file
}

@(private = "file")
Print_Information :: proc "c" (core: ^Core, file: ^binary.Bin_File, state: ^Command_Output) -> c.bool

@(private = "file")
print_information :: proc "contextless" (core: ^Core, state: ^Command_Output, print: Print_Information) -> Command_Status {
	file := info_current_file(core)
	return data_status(file != nil && bool(print(core, file, state)))
}

@(export)
rz_cmd_info_entry_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_entries_print)
}

@(export)
rz_cmd_info_entryexits_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_initfini_print)
}

@(export)
rz_cmd_info_cur_export_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_cur_export_print)
}

@(export)
rz_cmd_info_cur_symbol_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_cur_symbol_print)
}

@(export)
rz_cmd_info_libs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_libs_print)
}

@(export)
rz_cmd_info_main_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_main_print)
}

@(export)
rz_cmd_info_relocs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_relocs_print)
}

@(export)
rz_cmd_info_strings_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_strings_print)
}

@(export)
rz_cmd_info_classes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_classes_print)
}

@(export)
rz_cmd_info_signature_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_signatures_print)
}

@(export)
rz_cmd_info_fields_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_fields_print)
}

@(export)
rz_cmd_info_binary_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_info_print)
}

@(export)
rz_cmd_info_dwarf_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_dwarf_print)
}

@(export)
rz_cmd_info_memory_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_memory_print)
}

@(export)
rz_cmd_info_versions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_versions_print)
}

@(export)
rz_cmd_info_trycatch_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_information(core, state, rz_core_bin_trycatch_print)
}

@(private = "file")
Print_Filtered :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	filter: ^Bin_Filter,
) -> c.bool

@(private = "file")
print_everything :: proc "contextless" (core: ^Core, state: ^Command_Output, print: Print_Filtered) -> Command_Status {
	file := info_current_file(core)
	return data_status(file != nil && bool(print(core, file, state, nil)))
}

@(export)
rz_cmd_info_exports_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_everything(core, state, rz_core_bin_exports_print)
}

@(export)
rz_cmd_info_symbols_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_everything(core, state, rz_core_bin_symbols_print)
}

@(export)
rz_cmd_info_imports_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_everything(core, state, rz_core_bin_imports_print)
}

// The arguments are the names of hash algorithms.
@(private = "file")
Print_With_Hashes :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	algorithms: ^util.List,
) -> c.bool

@(private = "file")
print_with_hashes :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
	print: Print_With_Hashes,
) -> Command_Status {
	file := info_current_file(core)
	if file == nil {
		return .Error
	}
	algorithms := util.rz_list_new_from_array(([^]rawptr)(argv[1:]), c.size_t(argc - 1))
	if algorithms == nil {
		return .Error
	}
	defer util.rz_list_free(algorithms)
	return data_status(bool(print(core, file, state, algorithms)))
}

@(private = "file")
print_all_sections :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	algorithms: ^util.List,
) -> c.bool {
	return rz_core_bin_sections_print(core, file, state, nil, algorithms)
}

@(private = "file")
print_all_segments :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
	algorithms: ^util.List,
) -> c.bool {
	return rz_core_bin_segments_print(core, file, state, nil, algorithms)
}

@(export)
rz_cmd_info_sections_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_with_hashes(core, argc, argv, state, print_all_sections)
}

@(export)
rz_cmd_info_cur_section_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_with_hashes(core, argc, argv, state, rz_core_bin_cur_section_print)
}

@(export)
rz_cmd_info_segments_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_with_hashes(core, argc, argv, state, print_all_segments)
}

@(export)
rz_cmd_info_cur_segment_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_with_hashes(core, argc, argv, state, rz_core_bin_cur_segment_print)
}

@(export)
rz_cmd_info_resources_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_with_hashes(core, argc, argv, state, rz_core_bin_resources_print)
}

// The current file, or nil if it could not be loaded, to search in the data of the core instead.
@(private = "file")
file_with_data :: proc "contextless" (core: ^Core) -> ^binary.Bin_File {
	file := binary.rz_bin_cur(core.bin)
	return file if file != nil && file.buf != nil else nil
}

@(export)
rz_cmd_info_whole_strings_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return data_status(bool(rz_core_bin_whole_strings_print(core, file_with_data(core), state)))
}

@(export)
rz_cmd_info_xrefs_strings_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return data_status(bool(rz_core_bin_xrefs_strings_print(core, file_with_data(core), state)))
}

@(export)
rz_cmd_info_archs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return data_status(bool(rz_core_bin_archs_print(core, core.bin, state)))
}

@(export)
rz_cmd_info_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	file := info_current_file(core)
	if file == nil {
		return .Error
	}
	mask := Bin_Information {
		.Info,
		.Imports,
		.Entries,
		.Exports,
		.Classes,
		.Symbols,
		.Sections,
		.Memory,
		.Strings,
	}
	if state.mode == .Json {
		util.pj_o(state.d.pj)
	}
	ok := rz_core_bin_print(core, file, mask, nil, state, nil)
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return data_status(bool(ok))
}

@(private = "file")
is_executable :: proc "contextless" (object: ^binary.Bin_Object) -> bool {
	if object == nil {
		return false
	}
	if object.info != nil && object.info.arch != nil {
		return true
	}
	for section in util.pointers(object.sections) {
		if (^binary.Bin_Section)(section).perm & u32(io.PERM_X) != 0 {
			return true
		}
	}
	return false
}

@(export)
rz_cmd_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if core.file == nil {
		return .Error
	}
	is_json := state.mode == .Json
	if is_json {
		util.pj_o(state.d.pj)
		util.pj_k(state.d.pj, "core")
	}
	file := binary.rz_bin_cur(core.bin)
	ok := rz_core_file_info_print(core, file, state)
	if file != nil && is_executable(file.o) {
		if is_json {
			util.pj_k(state.d.pj, "bin")
		}
		rz_core_bin_info_print(core, file, state)
	}
	if is_json {
		util.pj_end(state.d.pj)
	}
	return data_status(bool(ok))
}

@(export)
rz_cmd_info_guess_size_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	file := info_current_file(core)
	if file == nil {
		return .Error
	}
	if state.mode == .Json {
		util.pj_o(state.d.pj)
		util.pj_k(state.d.pj, "size")
	}
	ok := rz_core_bin_size_print(core, file, state)
	if state.mode == .Json {
		util.pj_end(state.d.pj)
	}
	return data_status(bool(ok))
}

@(export)
rz_cmd_info_query_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil || object.kv == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No object file loaded to query.\n")
		return .Error
	}
	result := util.sdb_querys(object.kv, nil, 0, argv[1] if argc > 1 else "*")
	cons.rz_cons_strcat(core.cons, cstring(result))
	util.free(result)
	return .Ok
}

@(export)
rz_cmd_info_section_bars_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No binary object at current address\n")
		return .Error
	}
	sections := binary.rz_bin_object_get_sections(object)
	if sections == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot retrieve sections\n")
		return .Error
	}
	defer util.rz_pvector_free(sections)
	ranges := util.rz_list_newf(open_range_free)
	if ranges == nil {
		return .Error
	}
	defer util.rz_list_free(ranges)
	for value in util.pointers(sections) {
		section := (^binary.Bin_Section)(value)
		size_text: [8]u8
		util.rz_num_units(raw_data(&size_text), len(size_text), section.size)
		range := debug.rz_debug_listinfo_new(
			section.name,
			{section.paddr, section.size},
			{section.vaddr, section.vsize},
			c.int(section.perm),
			cstring(raw_data(&size_text)),
		)
		if range == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot print section bars\n")
			return .Error
		}
		util.rz_list_append(ranges, range)
	}
	table := rz_core_table(core)
	if table == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot print section bars\n")
		return .Error
	}
	defer util.rz_table_free(table)
	columns := cons.rz_cons_get_size(core.cons, nil)
	rz_core_debug_listinfo_to_table(table, ranges, core.offset, 1, columns, core.io.va != 0)
	text := util.rz_table_tostring(table)
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot print section bars\n")
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%s\n", text)
	util.free(text)
	return .Ok
}

// Excludes the string at the current offset.
@(export)
rz_cmd_info_purge_string_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	excluded := text_or_empty(core.bin.strpurge)
	separator: cstring = "" if util.str_is_empty(excluded) else ","
	extended := util.rz_str_newf("%s%s0x%llx", excluded, separator, core.offset)
	if extended == nil {
		return .Error
	}
	config.rz_config_set(core.config, "bin.str.purge", extended)
	util.free(rawptr(extended))
	return .Ok
}

@(export)
rz_cmd_info_class_apply_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	addr := data_number(core, argv[2]) if argc > 2 else core.offset
	return rz_core_bin_class_apply_print(core, argv[1], addr)
}

@(export)
rz_cmd_info_classes_to_struct_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	file := info_current_file(core)
	return data_status(file != nil && bool(rz_core_bin_classes_to_struct(core, file)))
}

@(export)
rz_cmd_info_class_as_source_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	file := info_current_file(core)
	return data_status(file != nil && bool(rz_core_bin_class_as_source_print(core, file, argv[1])))
}

@(export)
rz_cmd_info_class_fields_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	file := info_current_file(core)
	return data_status(file != nil && bool(rz_core_bin_class_fields_print(core, file, state, argv[1])))
}

@(export)
rz_cmd_info_class_methods_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	file := info_current_file(core)
	return data_status(file != nil && bool(rz_core_bin_class_methods_print(core, file, state, argv[1])))
}

@(export)
rz_cmd_info_structured_data_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	if info_current_file(core) == nil {
		return .Error
	}
	object := binary.rz_bin_cur_object(core.bin)
	data := binary.rz_bin_object_get_structured_data(object) if object != nil else nil
	if data == nil {
		if mode == .Json {
			cons.rz_cons_strcat(core.cons, "{}\n")
		}
		return .Ok
	}
	text: [^]u8
	#partial switch mode {
	case .Json:
		text = util.rz_structured_data_to_json(data)
	case .Standard:
		text = util.rz_structured_data_to_yaml(data)
	case:
		util.warn_if_reached()
	}
	if !util.precondition(text != nil) {
		return .Error
	}
	cons.rz_cons_printf(core.cons, "%s\n", text)
	util.free(text)
	return .Ok
}

// Lists all plugins, or shows the one with the name.
@(export)
rz_cmd_info_plugins_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc < 2 {
		rz_core_bin_plugins_print(core.bin, state, core.cons)
		return .Ok
	}
	if plugin := binary.rz_bin_plugin_get(core.bin, argv[1]); plugin != nil {
		rz_core_bin_plugin_print(plugin, state, core.cons)
		return .Ok
	}
	if plugin := binary.rz_bin_xtrplugin_get(core.bin, argv[1]); plugin != nil {
		rz_core_binxtr_plugin_print(plugin, state, core.cons)
		return .Ok
	}
	return .Error
}
