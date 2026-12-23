// SPDX-FileCopyrightText: 2011-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Compiling scripts written in C, for the plugins c and cpipe.
package rz_lang

import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("Scripts in C were only ported for Linux")
}

@(private = "file")
new_private_directory :: proc "contextless" () -> cstring {
	parent := util.rz_file_tmpdir()
	defer util.free(parent)
	if parent != nil {
		path := util.rz_str_newf("%s/rz.lang.XXXXXX", parent)
		if path != nil && posix.mkdtemp(([^]u8)(path)) != nil {
			return path
		}
		util.free(rawptr(path))
	}
	libc.fprintf(libc.stderr, "Cannot create a temporary directory\n")
	return nil
}

// Returns the path of the source file, whose extension may be omitted, or nil if
// it does not exist.
@(private = "file")
find_source :: proc "contextless" (file: cstring) -> cstring {
	slash := util.rz_str_lchr(file, '/')
	name := cstring(([^]u8)(slash)[1:]) if slash != nil else file
	path := util.rz_str_newf(
		"%s%s%s",
		// The compiler takes a leading dash for an option.
		cstring("./" if ([^]u8)(file)[0] == '-' else ""),
		file,
		cstring("" if util.strstr(name, ".c") != nil else ".c"),
	)
	if path != nil && !util.rz_file_exists(path) {
		libc.fprintf(libc.stderr, "file not found (%s)\n", path)
		util.free(rawptr(path))
		return nil
	}
	return path
}

@(private = "file")
compiler :: proc "contextless" () -> cstring {
	name := util.rz_sys_getenv("CC")
	if name != nil && name[0] != 0 {
		return cstring(name)
	}
	util.free(name)
	return util.rz_str_dup("gcc")
}

// Compile and link a file written in C. options is text for the shell, library is
// the one for pkg-config that the program uses. Returns the path of the result in a
// private directory, to release with remove_private_file(), or nil on failure.
build_source :: proc "contextless" (lang: ^Lang, file, options, library: cstring) -> cstring {
	source := find_source(file)
	if source == nil {
		return nil
	}
	defer util.free(rawptr(source))
	directory := new_private_directory()
	if directory == nil {
		return nil
	}
	defer util.free(rawptr(directory))
	output := cstring(util.rz_file_path_join(directory, "script"))

	cc := compiler()
	defer util.free(rawptr(cc))
	library_directory := util.rz_path_libdir(lang.sys_path)
	defer util.free(library_directory)
	packages := util.rz_file_path_join(cstring(library_directory), "pkgconfig")
	defer util.free(packages)
	quoted_packages := util.rz_str_escape_sh(cstring(packages))
	defer util.free(quoted_packages)
	quoted_source := util.rz_str_escape_sh(source)
	defer util.free(quoted_source)
	quoted_output := util.rz_str_escape_sh(output)
	defer util.free(quoted_output)
	// The compiler does not know the extension of cpipe.
	is_c2 := bool(util.rz_str_endswith(source, ".c2"))
	command := util.rz_str_newf(
		"%s %s %s\"%s\"%s -o \"%s\" $(PKG_CONFIG_PATH=\"%s\" pkg-config --cflags --libs %s)",
		cc,
		options,
		cstring("-x c " if is_c2 else ""),
		quoted_source,
		cstring(" -x none" if is_c2 else ""),
		quoted_output,
		quoted_packages,
		library,
	)
	defer util.free(rawptr(command))
	if libc.system(command) != 0 {
		remove_private_file(output)
		return nil
	}
	return output
}

// Write a source file for build_source(). Returns its path in a private directory,
// to release with remove_private_file(), or nil on failure.
write_source :: proc "contextless" (prologue, code: cstring) -> cstring {
	directory := new_private_directory()
	if directory == nil {
		return nil
	}
	defer util.free(rawptr(directory))
	path := cstring(util.rz_file_path_join(directory, "script.c"))
	file := util.rz_sys_fopen(path, "w")
	is_written := file != nil && libc.fprintf(file, "%s%s\n}\n", prologue, code) >= 0
	if file != nil && libc.fclose(file) != 0 {
		is_written = false
	}
	if !is_written {
		libc.fprintf(libc.stderr, "Cannot write %s\n", path)
		remove_private_file(path)
		return nil
	}
	return path
}

// Delete a file together with its private directory, and release path.
remove_private_file :: proc "contextless" (path: cstring) {
	if path == nil {
		return
	}
	util.rz_file_rm(path)
	directory := util.rz_file_dirname(path)
	util.rz_file_rm(cstring(directory))
	util.free(directory)
	util.free(rawptr(path))
}
