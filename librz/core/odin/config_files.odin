// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Runs the configuration files of the user when Rizin starts.
package rz_core

import util "rz:util/odin"

// Runs the script RZ_RCFILE or ~/.rizinrc, then the one in the directory for configurations, then
// all in its directory rizinrc.d.
@(export)
rz_core_parse_rizinrc :: proc "c" (core: ^Core) {
	path := cstring(util.rz_sys_getenv("RZ_RCFILE"))
	if util.str_is_empty(path) {
		util.free(rawptr(path))
		path = cstring(util.rz_path_home_rc())
	}
	run_file(core, path, path)
	util.free(rawptr(path))

	path = cstring(util.rz_path_home_config_rc())
	run_file(core, path, path)
	util.free(rawptr(path))

	path = cstring(util.rz_path_home_config_rcdir())
	run_directory(core, path)
	util.free(rawptr(path))
}

@(private = "file")
run_directory :: proc "contextless" (core: ^Core, directory: cstring) {
	if directory == nil || !util.rz_file_is_directory(directory) {
		return
	}
	names := util.rz_sys_dir(directory)
	defer util.rz_list_free(names)
	if names == nil {
		return
	}
	for item := names.head; item != nil; item = item.next {
		if ([^]u8)(item.val)[0] == '.' {
			continue
		}
		path := util.rz_str_newf("%s/%s", directory, cstring(item.val))
		run_file(core, path, directory)
		util.free(rawptr(path))
	}
}

// Does nothing if there is no such file. The source is only for the message.
@(private = "file")
run_file :: proc "contextless" (core: ^Core, path, source: cstring) {
	if path == nil || !util.rz_file_is_regular(path) {
		return
	}
	if util.rz_sys_getenv_as_bool("RZ_DEBUG", false) {
		util.rz_log(#procedure, #file, #line, .Info, nil, "USER CONFIG loaded from %s\n", source)
	}
	rz_core_cmd_file(core, path)
}
