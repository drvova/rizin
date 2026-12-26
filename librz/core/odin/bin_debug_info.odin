// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Applies the debug information of a binary, DWARF or STABS: types, variables
// and source lines.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import types "rz:type/odin"
import util "rz:util/odin"

// Mirrors RZ_SDB_TYPES.
@(private = "file")
TYPES_DIRECTORY :: #config(RZ_SDB, "share/rizin") + "/types"

// Returns the debug information from a separate file, whose parent is the one
// of the binary itself.
@(private = "file")
with_parent :: proc "contextless" (separate, parent: ^binary.Dwarf) -> ^binary.Dwarf {
	if separate != nil {
		separate.parent = parent
	}
	return separate
}

@(private = "file")
dwarf_from_directories :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) -> ^binary.Dwarf {
	setting := config.rz_config_get(core.config, "bin.dbginfo.debug_file_directory")
	if util.str_is_empty(setting) {
		return nil
	}
	directories := util.rz_str_split_duplist(setting, ";", true)
	if directories == nil {
		return nil
	}
	defer util.rz_list_free(directories)
	return binary.rz_bin_dwarf_search_debug_file_directory(file, directories)
}

@(private = "file")
dwarf_from_servers :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) -> ^binary.Dwarf {
	if !config.rz_config_get_b(core.config, "bin.dbginfo.debuginfod") {
		return nil
	}
	setting := config.rz_config_get(core.config, "bin.dbginfo.debuginfod_urls")
	from_environment: [^]u8
	defer util.free(from_environment)
	if util.str_is_empty(setting) {
		from_environment = util.rz_sys_getenv("DEBUGINFOD_URLS")
		setting = cstring(from_environment)
	}
	if util.str_is_empty(setting) {
		return nil
	}
	urls := util.rz_str_split_duplist(setting, " ", true)
	if urls == nil {
		return nil
	}
	defer util.rz_list_free(urls)
	return binary.rz_bin_dwarf_from_debuginfod(file, urls)
}

// Prefers the information of separate files to the one in the binary.
@(private)
bin_load_dwarf :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) -> ^binary.Dwarf {
	own := binary.rz_bin_dwarf_from_file(file)
	path := config.rz_config_get(core.config, "bin.dbginfo.dwo_path")
	if !util.str_is_empty(path) {
		if split := binary.rz_bin_dwarf_from_path(path, own); split != nil {
			return split
		}
	}
	if info := bin_file_info(file); info != nil && info.rclass != nil && info.rclass == "mach0" {
		if separate := with_parent(binary.rz_bin_dwarf_load_dsym(file), own); separate != nil {
			return separate
		}
	}
	if separate := with_parent(dwarf_from_directories(core, file), own); separate != nil {
		return separate
	}
	if separate := with_parent(dwarf_from_servers(core, file), own); separate != nil {
		return separate
	}
	return own
}

@(private = "file")
merge_lines :: proc "contextless" (object: ^binary.Bin_Object, lines: ^binary.Bin_Source_Line_Info) {
	if object.lines == nil {
		object.lines = (^binary.Bin_Source_Line_Info)(util.calloc(1, size_of(binary.Bin_Source_Line_Info)))
		util.rz_str_constpool_init(&object.lines.filename_pool)
	}
	binary.rz_bin_source_line_info_merge(object.lines, lines)
}

@(export)
rz_core_bin_apply_dwarf :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && file != nil) {
		return false
	}
	if config.rz_config_get_i(core.config, "bin.dbginfo") == 0 || file.o == nil {
		return false
	}
	dwarf := bin_load_dwarf(core, file)
	if dwarf == nil {
		return false
	}
	analysis := core.analysis
	typedb := arch.rz_analysis_get_type_db(analysis)
	types.rz_type_db_purge(typedb)
	directory := cstring(util.rz_path_system(core.sys_path, TYPES_DIRECTORY))
	if directory == nil {
		binary.rz_bin_dwarf_free(dwarf)
		return false
	}
	defer util.free(rawptr(directory))
	types.rz_type_db_reload(typedb, directory)

	arch.rz_analysis_debug_info_free(arch.rz_analysis_get_debug_info(analysis))
	debug_info := arch.rz_analysis_debug_info_new()
	debug_info.dw = dwarf
	arch.rz_analysis_set_debug_info(analysis, debug_info)
	if dwarf.info != nil {
		arch.rz_analysis_dwarf_process_info(analysis, dwarf)
	}
	if line := binary.dwarf_line(dwarf); line != nil {
		merge_lines(file.o, line.lines)
	}
	return true
}

// Global variables of STABS have no address, but there is a symbol for them.
@(private = "file")
stabs_variable_address :: proc "contextless" (
	object: ^binary.Bin_Object,
	symbol: ^binary.Stabs_Symbol,
) -> (
	address: u64,
	ok: bool,
) {
	#partial switch symbol.kind {
	case .Static:
		return symbol.value, true
	case .Global:
		if symbol.name == nil {
			return 0, false
		}
		for candidate in binary.elements(object.symbols, binary.Bin_Symbol) {
			if candidate.name != nil && candidate.name == symbol.name {
				return candidate.vaddr, candidate.vaddr != max(u64)
			}
		}
	}
	return 0, false
}

@(private = "file")
apply_stabs_lines :: proc "contextless" (object: ^binary.Bin_Object, stabs: ^binary.Stabs) -> bool {
	lines := binary.rz_bin_stabs_source_line_info(stabs)
	if lines == nil {
		return false
	}
	defer binary.rz_bin_source_line_info_free(lines)
	if lines.samples_count == 0 {
		return false
	}
	merge_lines(object, lines)
	return true
}

// The types and the prototypes of functions are added to the database by the
// parser.
@(private = "file")
apply_stabs_variables :: proc "contextless" (
	core: ^Core,
	object: ^binary.Bin_Object,
	stabs: ^binary.Stabs,
) -> bool {
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	if typedb == nil {
		return false
	}
	info := binary.rz_bin_stabs_debug_info(stabs, typedb)
	if info == nil {
		return false
	}
	defer binary.rz_bin_stabs_debug_info_free(info)
	is_applied := false
	for symbol in binary.elements(&info.symbols, binary.Stabs_Symbol) {
		if symbol.type == nil {
			continue
		}
		address, ok := stabs_variable_address(object, symbol)
		if !ok {
			continue
		}
		type := types.rz_type_clone(symbol.type)
		if arch.rz_analysis_var_global_create(core.analysis, symbol.name, type, address) {
			is_applied = true
		}
	}
	return is_applied
}

@(export)
rz_core_bin_apply_stabs :: proc "c" (core: ^Core, file: ^binary.Bin_File) -> c.bool {
	if !util.precondition(core != nil && core.analysis != nil && file != nil) {
		return false
	}
	if !config.rz_config_get_b(core.config, "bin.dbginfo") || file.o == nil {
		return false
	}
	stabs := binary.rz_bin_stabs_parse(file)
	if stabs == nil {
		return false
	}
	defer binary.rz_bin_stabs_free(stabs)
	has_lines := apply_stabs_lines(file.o, stabs)
	has_variables := apply_stabs_variables(core, file.o, stabs)
	return c.bool(has_lines || has_variables)
}
