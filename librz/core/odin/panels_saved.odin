// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// Layouts, which are saved as JSON files in the directory of the user.
package rz_core

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Larger positions and sizes than of any terminal are errors
@(private = "file")
SAVED_POSITION_LIMIT :: 0xffff

@(private = "file")
layout_directory :: proc "contextless" () -> cstring {
	home := util.rz_path_home_prefix(DATA_DIRECTORY)
	defer util.free(rawptr(home))
	return cstring(util.rz_file_path_join(cstring(home), ".RzPanelsTab"))
}

// The names of the files, or nil if there is no directory. The list is released by the caller.
@(private)
panels_layout_files :: proc "contextless" () -> ^util.List {
	directory := layout_directory()
	defer util.free(rawptr(directory))
	return util.rz_sys_dir(directory)
}

// Returns false if there is no directory.
@(private)
delete_panels_layout_files :: proc "contextless" () -> bool {
	files := panels_layout_files()
	if files == nil {
		return false
	}
	defer util.rz_list_free(files)
	directory := layout_directory()
	defer util.free(rawptr(directory))
	for node := files.head; node != nil; node = node.next {
		name := cstring(node.val)
		if name == "." || name == ".." {
			continue
		}
		path := util.rz_str_newf("%s/%s", directory, name)
		util.rz_file_rm(path)
		util.free(rawptr(path))
	}
	util.rz_file_rm(directory)
	return true
}

// The path of an existing layout, or nil.
@(private = "file")
find_layout :: proc "contextless" (name: cstring) -> cstring {
	files := panels_layout_files()
	if files == nil {
		return nil
	}
	defer util.rz_list_free(files)
	for node := files.head; node != nil; node = node.next {
		if cstring(node.val) == name {
			directory := layout_directory()
			defer util.free(rawptr(directory))
			return util.rz_str_newf("%s/%s", directory, name)
		}
	}
	return nil
}

// Returns false if the file cannot be written.
@(private = "file")
write_layout :: proc "contextless" (tab: ^Panels_Tab, name: cstring) -> bool {
	json := util.pj_new()
	defer util.pj_free(json)
	util.pj_a(json)
	for panel in visible_panels(tab) {
		position := panel.position
		util.pj_o(json)
		util.pj_ks(json, "title", panel.model.title)
		util.pj_ks(json, "cmd", panel.model.command)
		util.pj_kn(json, "x", u64(position.x))
		util.pj_kn(json, "y", u64(position.y))
		util.pj_kn(json, "w", u64(position.w))
		util.pj_kn(json, "h", u64(position.h))
		util.pj_end(json)
	}
	util.pj_end(json)
	directory := layout_directory()
	defer util.free(rawptr(directory))
	util.rz_sys_mkdirp(directory)
	path := util.rz_str_newf("%s/%s", directory, name)
	defer util.free(rawptr(path))
	file := util.rz_sys_fopen(path, "w")
	if file == nil {
		return false
	}
	libc.fprintf(file, "%s\n", util.pj_string(json))
	libc.fclose(file)
	return true
}

// Asks for the name if it is empty.
@(export)
rz_save_panels_layout :: proc "c" (core: ^Core, name: cstring) {
	visual := visual_of(core)
	if visual == nil || visual.panels_root == nil || visual.panels_root.active_tab == nil {
		return
	}
	answer: cstring
	defer util.free(rawptr(answer))
	name := name
	if util.str_is_empty(name) {
		answer = ask_in_panels(core, "Name for the layout: ")
		name = answer
	}
	if util.str_is_empty(name) {
		show_panels_status(core, "Name can't be empty!")
		return
	}
	if write_layout(panels_tab(core), name) {
		renew_saved_layouts(core)
		show_panels_status(core, "Panels layout saved!")
	}
}

// Borrows the texts from the JSON value.
@(private = "file")
Saved_Panel :: struct {
	title, command: cstring,
	position:       Panel_Position,
}

@(private = "file")
read_text :: proc "contextless" (object: ^util.Json, key: cstring) -> (text: cstring, ok: bool) {
	value := util.rz_json_get(object, key)
	if value == nil || value.type != .String {
		return
	}
	return cstring(value.text), true
}

// A number which is missing is 0.
@(private = "file")
read_number :: proc "contextless" (object: ^util.Json, key: cstring) -> (number: c.int, ok: bool) {
	value := util.rz_json_get(object, key)
	if value == nil {
		return 0, true
	}
	signed := value.number.signed
	if value.type != .Integer || signed < -SAVED_POSITION_LIMIT || signed > SAVED_POSITION_LIMIT {
		return
	}
	return c.int(signed), true
}

@(private = "file")
read_saved_panel :: proc "contextless" (object: ^util.Json) -> (panel: Saved_Panel, ok: bool) {
	panel.title = read_text(object, "title") or_return
	panel.command = read_text(object, "cmd") or_return
	panel.position = {
		x = read_number(object, "x") or_return,
		y = read_number(object, "y") or_return,
		w = read_number(object, "w") or_return,
		h = read_number(object, "h") or_return,
	}
	return panel, true
}

// Reads panels until the limit or a value which is no object.
@(private = "file")
read_saved_panels :: proc "contextless" (json: ^util.Json, panels: ^[PANEL_LIMIT]Saved_Panel) -> (count: int, ok: bool) {
	if json == nil || json.type != .Array {
		return
	}
	for object := json.children.first; object != nil && count < len(panels); object = object.next {
		if object.type != .Object {
			break
		}
		panels[count] = read_saved_panel(object) or_return
		count += 1
	}
	return count, true
}

@(private = "file")
show_saved_panels :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panels: []Saved_Panel) {
	if tab.mode == .Zoom {
		set_panels_mode(core, .Default)
	}
	clear_panels(core)
	tab.count = 0
	select_panel(tab, 0)
	for saved in panels {
		panel := tab.panels[tab.count]
		panel.position = saved.position
		init_panel(core, panel, saved.title, saved.command)
		if is_help_command(string(saved.command)) {
			set_panel_help(core, panel, .Default)
		}
	}
	// Turns the cache of the lists on, which init_panel() turned off
	clear_panel_outputs(tab, keeps_console = true)
}

@(private = "file")
show_layout_problem :: proc "contextless" (core: ^Core, format, name: cstring) {
	message := util.rz_str_newf(format, name)
	show_panels_status(core, message)
	util.free(rawptr(message))
}

// Replaces the panels of the current tab. They do not change if there is no valid layout.
@(export)
rz_load_panels_layout :: proc "c" (core: ^Core, name: cstring) -> c.bool {
	visual := visual_of(core)
	if visual == nil || visual.panels_root == nil || visual.panels_root.active_tab == nil {
		return false
	}
	path := find_layout(name)
	if path == nil {
		show_layout_problem(core, "No saved layout found for the name: %s", name)
		return false
	}
	defer util.free(rawptr(path))
	text := util.rz_file_slurp(path, nil)
	if text == nil {
		show_layout_problem(core, "Layout is empty: %s", name)
		return false
	}
	defer util.free(rawptr(text))
	json := util.rz_json_parse(text)
	defer util.rz_json_free(json)
	panels: [PANEL_LIMIT]Saved_Panel
	count, ok := read_saved_panels(json, &panels)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Malformed Visual Panels config: %s\n", name)
		return false
	}
	if count > 0 {
		show_saved_panels(core, panels_tab(core), panels[:count])
	}
	return count > 0
}
