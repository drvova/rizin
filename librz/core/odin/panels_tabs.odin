// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The tabs, each of which has own panels and an own menu.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
TAB_LIMIT :: 9

@(private = "file")
create_tab :: proc "contextless" (core: ^Core) -> ^Panels_Tab {
	tab := new_zeroed(Panels_Tab)
	if tab == nil {
		return nil
	}
	w := cons.rz_cons_get_size(core.cons, nil)
	tab.column_width = 80 if w >= 140 else w / 3
	tab.is_debugging = config.rz_config_get_b(core.config, "cfg.debug")
	tab.is_first_run = true
	init_panels(tab)
	if !init_panels_menu(core, tab) {
		free_panels_tab(tab)
		return nil
	}
	tab.canvas = create_panels_canvas(core)
	return tab
}

@(private)
free_panels_tab :: proc "c" (data: rawptr) {
	tab := (^Panels_Tab)(data)
	if tab == nil {
		return
	}
	cons.rz_cons_canvas_free(tab.canvas)
	free_panels(tab)
	free_panels_menu(tab)
	util.free(rawptr(tab.name))
	util.free(tab)
}

// Adds a tab with the default panels.
@(private)
add_panels_tab :: proc "contextless" (core: ^Core) {
	root := visual_of(core).panels_root
	if root.tabs.v.len >= TAB_LIMIT {
		return
	}
	tab := create_tab(core)
	if tab == nil {
		return
	}
	push_pointer(&root.tabs, tab)
	previous := root.active_tab
	root.active_tab = tab
	set_panel_cursor(core, false)
	create_default_panels(core)
	root.active_tab = previous
}

// Moves the current panel into a new tab.
@(private = "file")
move_panel_to_new_tab :: proc "contextless" (core: ^Core) {
	root := visual_of(core).panels_root
	old_tab := panels_tab(core)
	if old_tab.count <= 1 || root.tabs.v.len + 1 >= TAB_LIMIT {
		return
	}
	tab := create_tab(core)
	if tab == nil {
		return
	}
	push_pointer(&root.tabs, tab)
	root.active_tab = tab
	old, new := current_panel(old_tab), tab.panels[0]
	init_panel(core, new, old.model.title, old.model.command)
	new.model.is_cached = old.model.is_cached
	new.model.function_name = util.rz_str_dup(old.model.function_name)
	set_panel_output(new, util.rz_str_dup(old.model.output))
	fill_screen(tab)
	update_panels_help(core, tab)
	root.active_tab = old_tab
	delete_panel(old_tab, old_tab.current)
	switch_to_tab(root, c.int(root.tabs.v.len) - 1)
}

@(private = "file")
switch_to_tab :: proc "contextless" (root: ^Panels_Root, index: c.int) {
	root.cur_tab = index
	root.state = .Rotate
}

// Selects the tab of a digit.
@(private)
select_panels_tab :: proc "contextless" (core: ^Core, key: c.int) {
	root := visual_of(core).panels_root
	index := key - '1'
	if index >= 0 && index != root.cur_tab && index < c.int(root.tabs.v.len) {
		switch_to_tab(root, index)
	}
}

// Deletes the current tab. The panels end with the last one.
@(private)
delete_panels_tab :: proc "contextless" (root: ^Panels_Root) {
	if root.tabs.v.len <= 1 {
		util.rz_pvector_clear(&root.tabs)
		root.state = .Quit
		return
	}
	free_panels_tab(util.rz_pvector_remove_at(&root.tabs, c.size_t(root.cur_tab)))
	root.cur_tab = min(root.cur_tab, c.int(root.tabs.v.len) - 1)
}

// Asks for a key and runs the command of the tabs.
@(private)
handle_tab_command :: proc "contextless" (core: ^Core) {
	root := visual_of(core).panels_root
	count := c.int(root.tabs.v.len)
	color := core.cons.current.pal.graph_box2
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	if count <= 1 {
		cons.rz_cons_printf(
			core.cons,
			cons.CLEAR_LINE + "%s[Tab] t:new T:new with current panel -:del =:name" + cons.ANSI_RESET,
			color,
		)
	} else {
		cons.rz_cons_printf(
			core.cons,
			cons.CLEAR_LINE +
			"%s[Tab] [%d..%d]:select; p:prev; n:next; t:new T:new with current panel -:del =:name" +
			cons.ANSI_RESET,
			color,
			c.int(1),
			count,
		)
	}
	cons.rz_cons_flush(core.cons)
	key := cons.rz_cons_readchar(core.cons)
	switch key {
	case '0' ..= '9':
		select_panels_tab(core, key)
	case 'n':
		if count > 1 {
			switch_to_tab(root, (root.cur_tab + 1) % count)
		}
	case 'p':
		if count > 1 {
			switch_to_tab(root, (root.cur_tab + count - 1) % count)
		}
	case '-':
		root.state = .Delete
	case '=':
		tab := panels_tab(core)
		util.free(rawptr(tab.name))
		tab.name = nil
		tab.name = ask_in_panels(core, "tab name: ")
	case 't':
		add_panels_tab(core)
	case 'T':
		move_panel_to_new_tab(core)
	}
}
