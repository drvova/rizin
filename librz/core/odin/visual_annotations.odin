// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Comments and marks at the addresses which the visual mode shows.
package rz_core

import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Asks for a comment and adds it to the one at the address. "-" removes that one, "!" edits it.
@(private)
ask_comment :: proc "contextless" (core: ^Core, addr: u64, message: cstring) {
	cons.rz_cons_strcat(core.cons, message)
	rz_core_visual_showcursor(core, 1)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_set_raw(core.cons, false)
	cons.rz_line_set_prompt(core.cons.line, ":> ")
	cons.rz_cons_enable_mouse(core.cons, false)
	buffer: [1024]u8
	if cons.rz_cons_fgets(core.cons, &buffer[0], len(buffer), 0, nil) < 0 {
		buffer[0] = 0
	}
	comment := cstring(&buffer[0])
	switch comment {
	case "":
	case "-":
		arch.rz_meta_del(core.analysis, .Comment, addr, 1)
	case "!":
		rz_core_meta_editor(core, .Comment, addr)
	case:
		rz_core_meta_append(core, comment, .Comment, addr)
	}
	rz_core_visual_showcursor(core, 0)
	cons.rz_cons_set_raw(core.cons, true)
}

@(private)
press_comment :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	ask_comment(core, visual_address(core), "Enter a comment: ('-' to remove, '!' to use cfg.editor)\n")
}

// The directory of the files which comments refer to with ",(name)": that of the project, or the
// current one.
@(private)
comment_file_directory :: proc "contextless" (core: ^Core) -> cstring {
	projects := config.rz_config_get(core.config, "dir.projects")
	project := config.rz_config_get(core.config, "prj.name")
	if util.str_is_empty(projects) || util.str_is_empty(project) {
		return cstring(util.rz_sys_getdir())
	}
	path := util.rz_file_abspath(projects)
	defer util.free(path)
	return cstring(util.rz_str_newf("%s/%s.d", path, project))
}

// Asks for the name of a file and refers to it in the comment. Returns nil if there is none.
@(private = "file")
link_comment_file :: proc "contextless" (core: ^Core, addr: u64, comment: cstring) -> [^]u8 {
	name := cons.rz_cons_input(core.cons, "<comment-file> ")
	if util.str_is_empty(name) {
		util.free(rawptr(name))
		return nil
	}
	text :=
		util.rz_str_newf(",(%s)", name) if util.str_is_empty(comment) else util.rz_str_newf("%s ,(%s)", comment, name)
	arch.rz_meta_set_string(core.analysis, .Comment, addr, cstring(text))
	util.free(rawptr(text))
	return ([^]u8)(name)
}

@(private = "file")
edit_file :: proc "contextless" (core: ^Core, path: cstring) {
	old_text := util.rz_file_slurp(path, nil)
	if old_text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Could not open '%s'.\n", path)
		return
	}
	defer util.free(old_text)
	// nil if the editor fails: keep the file then
	if text := rz_core_editor(core, nil, cstring(old_text)); text != nil {
		util.rz_file_dump(path, ([^]u8)(text), -1, false)
		util.free(rawptr(text))
	}
}

// Edits the file which the comment refers to.
@(private)
press_comment_file :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	was_mouse_enabled := suspend_mouse(core)
	defer resume_mouse(core, was_mouse_enabled)
	addr := visual_address(core)
	comment := arch.rz_meta_get_string(core.analysis, .Comment, addr)
	name := util.rz_str_between(comment, ",(", ")")
	if name == nil {
		name = link_comment_file(core, addr, comment)
	}
	if name == nil {
		report_error("core: No commafile found.\n")
		return
	}
	defer util.free(name)
	directory := comment_file_directory(core)
	defer util.free(rawptr(directory))
	path := cstring(util.rz_str_newf("%s/%s", directory, cstring(name)))
	defer util.free(rawptr(path))
	edit_file(core, path)
}

@(private)
press_set_mark :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	cons.rz_cons_printf(
		core.cons,
		cons.CLEAR_LINE + "Set shortcut key for 0x%llx\n",
		core.offset,
	)
	cons.rz_cons_flush(core.cons)
	rz_core_visual_mark(core, u8(cons.rz_cons_readchar(core.cons)))
}

@(private)
press_remove_mark :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	if rz_core_visual_mark_dump(core) {
		cons.rz_cons_strcat(core.cons, cons.CLEAR_LINE + "Remove a shortcut key from the list\n")
		cons.rz_cons_flush(core.cons)
		rz_core_visual_mark_del(core, u8(cons.rz_cons_readchar(core.cons)))
	}
}

@(private)
press_go_to_mark :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	if rz_core_visual_mark_dump(core) {
		cons.rz_cons_flush(core.cons)
		rz_core_visual_mark_seek(core, u8(cons.rz_cons_readchar(core.cons)))
	}
}
