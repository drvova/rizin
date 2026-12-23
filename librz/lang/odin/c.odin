// SPDX-FileCopyrightText: 2011-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_lang

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
PROLOGUE :: "#include <rz_core.h>\n\nvoid entry(RzCore *core, int argc, const char **argv) {\n"

@(private = "file")
OPTIONS :: "-fPIC -shared"

@(private = "file")
Entry :: #type proc "c" (core: rawptr, argc: c.int, argv: [^]cstring)

@(private = "file")
set_argv :: proc "c" (lang: ^Lang, argc: c.int, argv: [^]cstring) -> c.int {
	lang.argc = argc
	lang.argv = argv
	return 1
}

@(private = "file")
call_entry :: proc "contextless" (lang: ^Lang, path: cstring) {
	library := util.rz_sys_dlopen(path)
	if library == nil {
		libc.fprintf(libc.stderr, "Cannot open library\n")
		return
	}
	defer util.rz_sys_dlclose(library)
	entry := Entry(util.rz_sys_dlsym(library, "entry"))
	if entry != nil {
		entry(lang.user, lang.argc, lang.argv)
	} else {
		libc.fprintf(libc.stderr, "Cannot find 'entry' symbol in library\n")
	}
}

@(private = "file")
build_and_call :: proc "contextless" (lang: ^Lang, file, options: cstring) {
	if library := build_source(lang, file, options, "rz_core"); library != nil {
		call_entry(lang, library)
		remove_private_file(library)
	}
	// The arguments belong to the caller of set_argv and are only valid for one run.
	lang.argc = 0
	lang.argv = nil
}

@(private = "file")
run_file :: proc "c" (lang: ^Lang, file: cstring) -> c.int {
	build_and_call(lang, file, OPTIONS)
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
	build_and_call(lang, source, OPTIONS + " -iquote .")
	return 1
}

@(export)
rz_lang_plugin_c: Plugin = {
	name        = "c",
	extension   = "c",
	description = "C language extension",
	license     = "LGPL",
	run         = run,
	init        = init,
	run_file    = run_file,
	set_argv    = set_argv,
}
