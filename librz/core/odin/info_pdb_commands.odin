// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands idp for debug information in PDB files.
package rz_core

import "core:c"
import analysis "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import util "rz:util/odin"

// The PDB file of the argument or of the current binary. The caller owns the result, which is
// nil if there is no such file.
@(private = "file")
pdb_path :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> cstring {
	path := util.rz_str_dup(argv[1]) if argc > 1 else rz_core_bin_pdb_get_filename(core)
	if path == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find the right PDB file to load\n")
		return nil
	}
	if !util.rz_file_exists(path) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file '%s'\n", path)
		util.free(rawptr(path))
		return nil
	}
	return path
}

@(export)
rz_cmd_info_pdb_load_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	path := pdb_path(core, argc, argv)
	if path == nil {
		return .Error
	}
	defer util.free(rawptr(path))
	return data_status(bool(rz_core_bin_pdb_load(core, path)))
}

@(export)
rz_cmd_info_pdb_show_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	path := pdb_path(core, argc, argv)
	if path == nil {
		return .Error
	}
	defer util.free(rawptr(path))
	pdb := rz_core_pdb_load_info(core, path)
	if pdb == nil {
		return .Error
	}
	rz_core_pdb_info_print(core, analysis.rz_analysis_get_type_db(core.analysis), pdb, state)
	binary.rz_bin_pdb_free(pdb)
	return .Ok
}

@(export)
rz_cmd_info_pdb_download_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	options := binary.Pdb_Options {
		symbol_server     = config.rz_config_get_string(core.config, "pdb.server"),
		symbol_store_path = config.rz_config_get_string(core.config, "pdb.symstore"),
		extract           = config.rz_config_get_b(core.config, "pdb.extract"),
	}
	if state.mode == .Json {
		// The result is in the JSON
		util.pj_o(state.d.pj)
		binary.rz_bin_pdb_download(core.bin, state.d.pj, 1, &options, core.cons)
		util.pj_end(state.d.pj)
		return .Ok
	}
	if binary.rz_bin_pdb_download(core.bin, nil, 0, &options, core.cons) > 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Error while downloading pdb file\n")
		return .Error
	}
	return .Ok
}

@(export)
rz_cmd_pdb_extract_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(binary.rz_bin_pdb_extract_in_folder(argv[1], argv[2])))
}
