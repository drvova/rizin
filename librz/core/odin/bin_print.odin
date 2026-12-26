// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints several kinds of information about a binary, each one with a header.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_init :: proc(state: ^Command_Output, mode: Output_Mode, core: ^Core) -> c.bool ---
	rz_cmd_state_output_fini :: proc(state: ^Command_Output) ---
}

@(private = "file")
Request :: struct {
	core:   ^Core,
	file:   ^binary.Bin_File,
	// Can be nil
	filter: ^Bin_Filter,
	// Names of hash algorithms for sections, segments and resources, or nil
	hashes: ^util.List,
}

// Modes other than the standard one, which stands for the default of a topic.
@(private = "file")
Topic_Mode :: enum {
	Json,
	Table,
	Quiet,
	Quietest,
}

@(private = "file")
Topic_Modes :: bit_set[Topic_Mode]

@(private = "file")
Topic :: struct {
	kind:         Bin_Information_Kind,
	header:       cstring,
	// Table or standard
	default_mode: Output_Mode,
	modes:        Topic_Modes,
}

@(private = "file")
LISTED :: Topic_Modes{.Json, .Table, .Quiet}

@(private = "file")
NAMED :: Topic_Modes{.Json, .Table, .Quiet, .Quietest}

// Topics in the order of the output.
@(rodata, private = "file")
topics := []Topic {
	{.Info, "info", .Table, LISTED},
	{.Imports, "imports", .Table, NAMED},
	{.Entries, "entries", .Table, LISTED},
	{.Exports, "exports", .Table, NAMED},
	{.Classes, "classes", .Table, NAMED},
	{.Symbols, "symbols", .Table, NAMED},
	{.Sections, "sections", .Table, LISTED},
	{.Segments, "segments", .Table, LISTED},
	{.Memory, "memory", .Table, LISTED},
	{.Strings, "strings", .Table, NAMED},
	{.Main, "main", .Table, LISTED},
	{.Dwarf, "dwarf", .Standard, {.Json}},
	{.Relocs, "relocs", .Table, LISTED},
	{.Resources, "resources", .Standard, {.Json, .Table}},
	{.Fields, "fields", .Table, LISTED},
	{.Libs, "libs", .Table, LISTED},
	{.Size, "size", .Standard, {.Json}},
	{.Pdb, "pdb", .Standard, {.Json}},
	{.Version_Info, "versioninfo", .Standard, {.Json}},
	{.Signature, "signatures", .Standard, {.Json}},
	{.Init_Fini, "initfini", .Table, LISTED},
	{.Trycatch, "trycatch", .Table, {.Json, .Table}},
	{.Sections_Mapping, "sections mapping", .Table, {.Table}},
	{.Basefind, "basefind", .Table, {.Table}},
}

@(private = "file")
print_pdb :: proc "contextless" (core: ^Core, state: ^Command_Output) -> c.bool {
	pdb := rz_core_pdb_load_info(core, core.bin.file)
	if pdb == nil {
		return false
	}
	defer binary.rz_bin_pdb_free(pdb)
	rz_core_pdb_info_print(core, arch.rz_analysis_get_type_db(core.analysis), pdb, state)
	return true
}

@(private = "file")
print_content :: proc "contextless" (
	request: Request,
	kind: Bin_Information_Kind,
	state: ^Command_Output,
) -> c.bool {
	core, file, filter, hashes := expand_values(request)
	#partial switch kind {
	case .Info:
		return rz_core_bin_info_print(core, file, state)
	case .Imports:
		return rz_core_bin_imports_print(core, file, state, filter)
	case .Entries:
		return rz_core_bin_entries_print(core, file, state)
	case .Exports:
		return rz_core_bin_exports_print(core, file, state, filter)
	case .Classes:
		return rz_core_bin_classes_print(core, file, state)
	case .Symbols:
		return rz_core_bin_symbols_print(core, file, state, filter)
	case .Sections:
		return rz_core_bin_sections_print(core, file, state, filter, hashes)
	case .Segments:
		return rz_core_bin_segments_print(core, file, state, filter, hashes)
	case .Memory:
		return rz_core_bin_memory_print(core, file, state)
	case .Strings:
		return rz_core_bin_strings_print(core, file, state)
	case .Main:
		return rz_core_bin_main_print(core, file, state)
	case .Dwarf:
		return rz_core_bin_dwarf_print(core, file, state)
	case .Relocs:
		return rz_core_bin_relocs_print(core, file, state)
	case .Resources:
		return rz_core_bin_resources_print(core, file, state, hashes)
	case .Fields:
		return rz_core_bin_fields_print(core, file, state)
	case .Libs:
		return rz_core_bin_libs_print(core, file, state)
	case .Size:
		return rz_core_bin_size_print(core, file, state)
	case .Pdb:
		return print_pdb(core, state)
	case .Version_Info:
		return rz_core_bin_versions_print(core, file, state)
	case .Signature:
		return rz_core_bin_signatures_print(core, file, state)
	case .Init_Fini:
		return rz_core_bin_initfini_print(core, file, state)
	case .Trycatch:
		return rz_core_bin_trycatch_print(core, file, state)
	case .Sections_Mapping:
		return rz_core_bin_sections_mapping_print(core, file, state)
	case .Basefind:
		return rz_core_bin_basefind_print(core, 32, state)
	}
	return false
}

@(private = "file")
supports_mode :: proc "contextless" (topic: Topic, mode: Output_Mode) -> bool {
	#partial switch mode {
	case .Standard:
		return true
	case .Json:
		return .Json in topic.modes
	case .Table:
		return .Table in topic.modes
	case .Quiet:
		return .Quiet in topic.modes
	case .Quietest:
		return .Quietest in topic.modes
	}
	return false
}

@(private = "file")
print_header :: proc "contextless" (console: ^cons.Cons, header: cstring) {
	name := util.str_slice(header)
	cons.rz_cons_printf(console, "[%c%s]\n", c.int(name[0] - 'a' + 'A'), cstring(raw_data(name[1:])))
}

// Prints one topic with its header into the console or into the given state.
@(private = "file")
print_topic :: proc "contextless" (request: Request, topic: ^Topic, state: ^Command_Output) -> bool {
	core := request.core
	part: Command_Output
	rz_cmd_state_output_init(&part, topic.default_mode if state.mode == .Standard else state.mode, core)
	defer rz_cmd_state_output_fini(&part)
	#partial switch part.mode {
	case .Table, .Standard:
		print_header(core.cons, topic.header)
	case .Json:
		util.pj_k(state.d.pj, topic.header)
	}
	is_printed := bool(print_content(request, topic.kind, &part))
	#partial switch part.mode {
	case .Table:
		if text := util.rz_table_tostring(part.d.t); text != nil {
			defer util.free(text)
			cons.rz_cons_printf(core.cons, "%s\n", cstring(text))
		}
	case .Json:
		// A topic which can't be printed leaves no value for its key.
		if text := cstring(util.pj_string(part.d.pj)); util.str_is_empty(text) {
			util.pj_null(state.d.pj)
		} else {
			util.pj_raw(state.d.pj, text)
		}
	}
	return is_printed
}

// Returns whether every requested topic was printed. The output ends at a PDB
// file which can't be loaded.
@(export)
rz_core_bin_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	mask: Bin_Information,
	filter: ^Bin_Filter,
	state: ^Command_Output,
	hashes: ^util.List,
) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	request := Request{core, file, filter, hashes}
	are_printed := true
	for &topic in topics {
		if topic.kind not_in mask || !supports_mode(topic, state.mode) {
			continue
		}
		if !print_topic(request, &topic, state) {
			are_printed = false
			if topic.kind == .Pdb {
				break
			}
		}
	}
	return c.bool(are_printed)
}
