// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The color themes, which are scripts in the directories for themes.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Mirrors RZ_THEMES of rz_userconf.h.
@(private = "file")
RZ_THEMES :: #config(RZ_THEMES, "share/rizin/cons")

// Mirrors RzConsPalSeekMode.
Theme_Seek_Mode :: enum c.int {
	Previous,
	Next,
}

@(private = "file")
DEFAULT_THEME :: "default"

// Of the user, the system and the extra prefix. The caller owns the entries, which can be nil.
@(private = "file")
theme_directories :: proc "contextless" (core: ^Core) -> [3]cstring {
	return {
		cstring(util.rz_path_home_prefix(RZ_THEMES)),
		cstring(util.rz_path_system(core.sys_path, RZ_THEMES)),
		cstring(util.rz_path_extra(RZ_THEMES)),
	}
}

@(private = "file")
free_all_of :: proc "contextless" (paths: []cstring) {
	for path in paths {
		util.free(rawptr(path))
	}
}

@(private = "file")
run_theme :: proc "contextless" (core: ^Core, path: cstring) -> bool {
	if !util.rz_file_exists(path) || rz_core_cmd_file(core, path) == 0 {
		return false
	}
	cons.rz_cons_pal_update_event(core.cons)
	return true
}

@(private = "file")
find_and_run_theme :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	directories := theme_directories(core)
	defer free_all_of(directories[:])
	for directory in directories {
		if directory == nil {
			continue
		}
		file := util.rz_file_path_join(directory, name)
		defer util.free(file)
		if run_theme(core, cstring(file)) {
			return true
		}
	}
	return run_theme(core, name)
}

// name can be a path as well. A prefix of "default" resets the colors.
@(export)
rz_core_theme_load :: proc "c" (core: ^Core, name: cstring) -> c.bool {
	if util.str_is_empty(name) {
		return false
	}
	if util.rz_str_startswith(DEFAULT_THEME, name) {
		cons.rz_cons_pal_init(core.cons.current)
	} else if !find_and_run_theme(core, name) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot open colorscheme profile (%s)\n", name)
		return false
	}
	// name can be the current theme
	loaded := util.rz_str_dup(name)
	util.free(rawptr(core.curtheme))
	core.curtheme = loaded
	return true
}

@(export)
rz_core_theme_get :: proc "c" (core: ^Core) -> cstring {
	return core.curtheme
}

@(private = "file")
compare_names :: proc "c" (a, b, user: rawptr) -> c.int {
	return libc.strcmp(cstring(a), cstring(b))
}

// The names of all themes, sorted.
@(export)
rz_core_get_themes :: proc "c" (core: ^Core) -> ^util.Pointer_Vector {
	if !util.precondition(core != nil) {
		return nil
	}
	names := util.rz_set_s_new(.Duplicate)
	if names == nil {
		return nil
	}
	defer util.rz_set_s_free(names)
	directories := theme_directories(core)
	defer free_all_of(directories[:])
	for directory in directories {
		if directory == nil {
			continue
		}
		files := util.rz_sys_dir(directory)
		if files == nil {
			continue
		}
		for node := files.head; node != nil; node = node.next {
			file := ([^]u8)(node.val)
			if file[0] != 0 && file[0] != '.' {
				util.rz_set_s_add(names, cstring(file))
			}
		}
		util.rz_list_free(files)
	}
	themes := util.rz_set_s_to_vector(names)
	if themes == nil {
		return nil
	}
	name := util.rz_str_dup(DEFAULT_THEME)
	util.rz_vector_push(&themes.v, &name)
	util.rz_pvector_sort(themes, compare_names, nil)
	return themes
}

// The names of the themes for the completion of an argument, up to a nil.
@(export)
rz_core_autocomplete_rotate_theme :: proc "c" (core: ^Core) -> [^]cstring {
	themes := rz_core_get_themes(core)
	if themes == nil {
		return nil
	}
	defer util.rz_pvector_free(themes)
	themes_slice := util.pointers(themes)
	names := ([^]cstring)(util.calloc(uint(len(themes_slice) + 1), size_of(cstring)))
	if names != nil {
		for theme, i in themes_slice {
			names[i] = util.rz_str_dup(cstring(theme))
		}
	}
	return names
}

// Loads the theme in front of or behind the current one, if there is any.
@(export)
rz_core_theme_nextpal :: proc "c" (core: ^Core, mode: Theme_Seek_Mode) {
	if !util.precondition(core != nil && core.curtheme != nil) {
		return
	}
	themes := rz_core_get_themes(core)
	if themes == nil {
		return
	}
	defer util.rz_pvector_free(themes)
	names := util.pointers(themes)
	for name, i in names {
		if cstring(name) != core.curtheme {
			continue
		}
		index := i - 1 if mode == .Previous else i + 1
		if index >= 0 && index < len(names) {
			rz_core_theme_load(core, cstring(names[index]))
		}
		return
	}
}
