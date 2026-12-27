// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands P.
package rz_core

import "core:c"
import config "rz:config/odin"
import util "rz:util/odin"

@(export)
rz_project_save_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	file := data_argument(argc, argv, 1)
	if argc == 1 {
		file = config.rz_config_get(core.config, "prj.file")
		if util.str_is_empty(file) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: There is no project file associated with the current session yet.\nSpecify the file explicitly as `Ps <file.rzdb>` or set it manually with `e prj.file=<project-path>`.\n",
			)
			return .Error
		}
	}
	compress := config.rz_config_get_b(core.config, "prj.compress")
	error := rz_project_save_file(core, file, compress)
	if error != .Success {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Failed to save project to file %s: %s\n",
			file,
			rz_project_err_message(error),
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_project_open_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_project_load_for_cli(core, argv[1], true)))
}

@(export)
rz_project_open_no_bin_io_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return data_status(bool(rz_core_project_load_for_cli(core, argv[1], false)))
}
