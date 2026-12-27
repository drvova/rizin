// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The messages which are shown at the start, one of each line of a file.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_clippy_print :: proc(core: ^Core, message: cstring) ---
}

// Mirrors RZ_FORTUNES of rz_userconf.h.
@(private = "file")
RZ_FORTUNES :: #config(RZ_FORTUNES, "share/rizin/fortunes")

// The value of cfg.fortunes.file is a type of fortunes or a path. The caller owns the
// result, which can be nil.
@(private = "file")
fortune_file :: proc "contextless" (core: ^Core) -> cstring {
	type := config.rz_config_get(core.config, "cfg.fortunes.file")
	if type == nil {
		return nil
	}
	if !util.rz_str_startswith(type, "tips") && !util.rz_str_startswith(type, "fun") {
		return util.rz_str_dup(type)
	}
	if !util.precondition(core.sys_path != nil) {
		return nil
	}
	directory := cstring(util.rz_path_system(core.sys_path, RZ_FORTUNES))
	if directory == nil {
		return nil
	}
	defer util.free(rawptr(directory))
	return util.rz_str_newf("%s/fortunes.%s", directory, type)
}

@(export)
rz_core_fortune_list_types :: proc "c" (console: ^cons.Cons) {
	cons.rz_cons_printf(console, "tips\nfun\n")
}

// Prints the lines of the file which end with a newline.
@(export)
rz_core_fortune_list :: proc "c" (core: ^Core) {
	file := fortune_file(core)
	if file == nil {
		return
	}
	defer util.free(rawptr(file))
	content := util.rz_file_slurp(file, nil)
	if content == nil {
		return
	}
	defer util.free(content)
	start := 0
	for index := 0; content[index] != 0; index += 1 {
		if content[index] == '\n' {
			content[index] = 0
			cons.rz_cons_printf(core.cons, "%s\n", content[start:])
			start = index + 1
		}
	}
}

// The caller owns the result, which can be nil.
@(export)
rz_core_fortune_get_random :: proc "c" (core: ^Core) -> cstring {
	file := fortune_file(core)
	if file == nil {
		return nil
	}
	defer util.free(rawptr(file))
	line_count: c.int
	return cstring(util.rz_file_slurp_random_line_count(file, &line_count))
}

@(export)
rz_core_fortune_print_random :: proc "c" (core: ^Core) {
	line := rz_core_fortune_get_random(core)
	if line == nil {
		line = rz_core_fortune_get_random(core)
	}
	if line == nil {
		return
	}
	defer util.free(rawptr(line))
	if config.rz_config_get_i(core.config, "cfg.fortunes.clippy") != 0 {
		rz_core_clippy_print(core, line)
	} else {
		cons.rz_cons_printf(core.cons, " -- %s\n", line)
	}
}
