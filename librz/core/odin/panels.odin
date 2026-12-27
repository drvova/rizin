// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The panels: tabs with up to nine panels which show the output of commands, with a menu.
package rz_core

when ODIN_OS != .Linux {
	#panic("The panels are only ported for Linux")
}

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
load_configured_layout :: proc "contextless" (core: ^Core) {
	if layout := config.rz_config_get(core.config, "scr.layout"); !util.str_is_empty(layout) {
		rz_load_panels_layout(core, layout)
	}
}

// Draws the panels again after a change of the size.
@(private)
watch_terminal_size :: proc "contextless" (core: ^Core) {
	console := core.cons
	// The old handler must not run with the new data
	console.event_resize = nil
	console.event_data = core
	console.event_resize = handle_panels_resize
}

@(private = "file")
handle_keys :: proc "contextless" (core: ^Core, root: ^Panels_Root, tab: ^Panels_Tab) {
	console := core.cons
	for root.state == .Default {
		cons.rz_cons_enable_mouse(console, config.rz_config_get_b(core.config, "scr.wheel"))
		root.active_tab = tab
		watch_terminal_size(core)
		draw_panels(core)
		key := cons.rz_cons_arrow_to_hjkl(console, cons.rz_cons_readchar(console))
		if !handle_panels_mouse(core, &key) {
			cons.rz_cons_switchbuf(console, true)
			handle_panels_key(core, tab, key)
		}
	}
}

// Shows a tab until the user leaves it. The state of the root says what follows.
@(private = "file")
run_tab :: proc "contextless" (core: ^Core, root: ^Panels_Root, tab: ^Panels_Tab) {
	console, print := core.cons, core.print
	previous_tab := root.active_tab
	root.active_tab = tab
	defer root.active_tab = previous_tab
	tab.updates_itself = true
	cons.rz_cons_canvas_free(tab.canvas)
	tab.canvas = create_panels_canvas(core)
	cons.rz_cons_switchbuf(console, false)

	old_cursor := print.cur
	print.cur = 0
	print.cur_enabled = false
	print.col = 0
	defer {
		print.cur = old_cursor
		print.cur_enabled = false
		print.col = 0
	}
	was_visual := core.vmode
	core.vmode = true
	defer core.vmode = was_visual
	load_configured_layout(core)

	was_interactive := cons.rz_cons_is_interactive(console)
	cons.rz_cons_set_interactive(console, true)
	defer cons.rz_cons_set_interactive(console, was_interactive)
	rz_core_visual_showcursor(core, 0)
	cons.rz_cons_enable_mouse(console, false)
	defer if !was_visual {
		rz_core_visual_showcursor(core, 1)
	}
	old_event, old_event_data := console.event_resize, console.event_data
	handle_keys(core, root, tab)
	// Another view, like the graph, can go on after the panels
	console.event_resize = nil
	console.event_data = old_event_data
	console.event_resize = old_event
}

@(private = "file")
create_root :: proc "contextless" (core: ^Core) -> ^Panels_Root {
	root := new_zeroed(Panels_Root)
	if root != nil {
		util.rz_pvector_init(&root.tabs, free_panels_tab)
		root.themes = rz_core_get_themes(core)
	}
	return root
}

@(export)
rz_panels_root_free :: proc "c" (root: ^Panels_Root) {
	if root != nil {
		util.rz_pvector_fini(&root.tabs)
		util.rz_pvector_free(root.themes)
		util.free(root)
	}
}

// Runs the panels. Without a root, it creates the one of the visual mode. Can be called while the
// panels run, from their prompt or graph: then no tab is deleted, the caller goes on with its own.
@(export)
rz_core_visual_panels_root :: proc "c" (core: ^Core, root: ^Panels_Root) -> c.bool {
	root := root
	if root == nil {
		root = create_root(core)
		if root == nil {
			return false
		}
		visual_of(core).panels_root = root
	}
	if root.tabs.v.len == 0 {
		root.cur_tab = 0
		add_panels_tab(core)
	}
	is_nested := root.active_tab != nil
	outer_from_visual, outer_tab := root.from_visual, root.cur_tab
	root.from_visual = core.vmode
	load_configured_layout(core)
	if tabs := util.pointers(&root.tabs); int(root.cur_tab) < len(tabs) {
		for panel in visible_panels((^Panels_Tab)(tabs[root.cur_tab])) {
			panel.model.address = core.offset
		}
	}
	for root.tabs.v.len > 0 {
		root.state = .Default
		run_tab(core, root, (^Panels_Tab)(util.pointers(&root.tabs)[root.cur_tab]))
		if is_nested && root.state != .Rotate {
			root.state = .Default
			root.from_visual = outer_from_visual
			root.cur_tab = outer_tab
			return true
		}
		if root.state == .Delete {
			delete_panels_tab(root)
		}
		if root.state == .Quit {
			break
		}
	}
	cons.rz_cons_enable_mouse(core.cons, false)
	if root.from_visual {
		rz_core_visual(core, "")
	}
	return true
}
