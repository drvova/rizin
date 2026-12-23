// SPDX-FileCopyrightText: 2017-2020 condret
// SPDX-License-Identifier: LGPL-3.0-only

package rz_lang

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

when ODIN_OS == .Linux {
	// Mirrors RZ_LIB_EXT in rz_lib.h.
	@(private = "file")
	LIBRARY_EXTENSION :: "so"
} else {
	#panic("RZ_LIB_EXT is only known for Linux")
}

@(private = "file")
init :: proc "c" (lang: ^Lang) -> c.int {
	return 1
}

// Returns the path of a library, whose extension may be omitted, or nil if it
// does not exist. It has a directory, because the linker searches a plain name.
@(private = "file")
find_library :: proc "contextless" (file: cstring) -> cstring {
	if file == nil {
		return nil
	}
	has_directory := util.rz_str_startswith(file, "/") || util.rz_str_startswith(file, "./")
	path := util.rz_str_newf("%s%s", cstring("" if has_directory else "./"), file)
	if util.rz_file_exists(path) {
		return path
	}
	if !util.rz_str_endswith(path, LIBRARY_EXTENSION) {
		path = cstring(util.rz_str_appendf(([^]u8)(path), "." + LIBRARY_EXTENSION))
		if util.rz_file_exists(path) {
			return path
		}
	}
	util.free(rawptr(path))
	return nil
}

@(private = "file")
run_file :: proc "c" (lang: ^Lang, file: cstring) -> c.int {
	path := find_library(file)
	if path == nil {
		return -1
	}
	defer util.free(rawptr(path))
	library := util.rz_sys_dlopen(path)
	if library == nil {
		return 0
	}
	defer util.rz_sys_dlclose(library)
	entry := (proc "c" (core: rawptr))(util.rz_sys_dlsym(library, "entry"))
	if entry != nil {
		entry(lang.user)
	} else {
		libc.fprintf(libc.stderr, "Cannot find 'entry' symbol in library\n")
	}
	return 0
}

@(export)
rz_lang_plugin_lib: Plugin = {
	name        = "lib",
	extension   = LIBRARY_EXTENSION,
	description = "Load libs directly into rizin",
	license     = "LGPL",
	init        = init,
	run_file    = run_file,
}
