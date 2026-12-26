// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds and loads the PDB file which belongs to a binary.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import config "rz:config/odin"
import util "rz:util/odin"

// Returns the path of the PDB file, which is owned by the caller: as it is in
// the binary, or in the current directory, or next to the binary, or else where
// a symbol server would store it. Returns nil if the binary has none.
@(export)
rz_core_bin_pdb_get_filename :: proc "c" (core: ^Core) -> cstring {
	object := binary.rz_bin_cur_object(core.bin)
	info := binary.rz_bin_object_get_info(object) if object != nil else nil
	if info == nil || info.debug_file_name == nil {
		return nil
	}
	if util.rz_file_exists(info.debug_file_name) {
		return util.rz_str_dup(info.debug_file_name)
	}
	name := util.rz_file_dos_basename(info.debug_file_name)
	if util.rz_file_exists(name) {
		return util.rz_str_dup(name)
	}
	directory := util.rz_file_dirname(core.bin.cur.file)
	defer util.free(directory)
	path := util.rz_str_newf("%s/%s", cstring(directory), name)
	if util.rz_file_exists(path) {
		return path
	}
	util.free(rawptr(path))
	store := config.rz_config_get(core.config, "pdb.symstore")
	return util.rz_str_newf("%s/%s/%s/%s", store, name, info.guid, name)
}

@(export)
rz_core_bin_pdb_load :: proc "c" (core: ^Core, path: cstring) -> c.bool {
	if !util.precondition(core != nil && path != nil) {
		return false
	}
	pdb := rz_core_pdb_load_info(core, path)
	if pdb == nil {
		return false
	}
	binary.rz_bin_pdb_free(pdb)
	return true
}
