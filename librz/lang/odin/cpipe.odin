// SPDX-FileCopyrightText: 2011-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_lang

import "core:c"
import util "rz:util/odin"

@(private = "file")
PROLOGUE ::
	"#include <rz_socket.h>\n\n" +
	"#define RZP(x,y...) rzpipe_cmdf(rzp,x,##y)\n" +
	"int main() {\n" +
	"  RzPipe *rzp = rzpipe_open(NULL);"

@(private = "file")
build_and_run :: proc "contextless" (lang: ^Lang, file, options: cstring) {
	program := build_source(lang, file, options, "rz_socket")
	if program == nil {
		return
	}
	defer remove_private_file(program)
	previous := util.rz_sys_getenv("LD_LIBRARY_PATH")
	defer util.free(previous)
	libraries := util.rz_path_libdir(lang.sys_path)
	util.rz_sys_setenv("LD_LIBRARY_PATH", cstring(libraries))
	util.free(libraries)

	quoted := util.rz_str_escape_sh(program)
	defer util.free(quoted)
	command := util.rz_str_newf("\"%s\"", quoted)
	defer util.free(rawptr(command))
	run_program(lang, command)
	util.rz_sys_setenv("LD_LIBRARY_PATH", cstring(previous))
}

@(private = "file")
run_file :: proc "c" (lang: ^Lang, file: cstring) -> c.int {
	build_and_run(lang, file, "")
	return 0
}

@(private = "file")
init :: proc "c" (lang: ^Lang) -> c.int {
	return 1
}

@(private = "file")
run :: proc "c" (lang: ^Lang, code: cstring, length: c.int) -> c.int {
	source := write_source(PROLOGUE, code)
	if source == nil {
		return 0
	}
	defer remove_private_file(source)
	// Files of the working directory can be included.
	build_and_run(lang, source, "-iquote .")
	return 1
}

@(export)
rz_lang_plugin_cpipe: Plugin = {
	name        = "cpipe",
	extension   = "c2",
	description = "rzpipe scripting in C",
	license     = "LGPL",
	run         = run,
	init        = init,
	run_file    = run_file,
}
