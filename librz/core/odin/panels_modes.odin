// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The modes in which a panel fills the screen (zoom), and in which the keys move and resize the
// panels (window).
package rz_core

import "core:c"
import cons "rz:cons/odin"

// Turns the cursor off and closes the menus.
@(private)
set_panels_mode :: proc "contextless" (core: ^Core, mode: Panels_Mode) {
	tab := panels_tab(core)
	set_panel_cursor(core, false)
	tab.mode = mode
	if mode != .Menu {
		hide_menus(tab)
	}
	update_panels_help(core, tab)
}

// Lets the current panel cover the other ones.
@(private)
fill_screen :: proc "contextless" (tab: ^Panels_Tab) {
	panel := current_panel(tab)
	panel.position = {0, 1, tab.canvas.w, tab.canvas.h - 1}
}

@(private = "file")
zoom_into_panel :: proc "contextless" (tab: ^Panels_Tab) {
	panel := current_panel(tab)
	panel.saved_position = panel.position
	fill_screen(tab)
}

@(private = "file")
enter_mode :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, mode: Panels_Mode) {
	tab.previous_mode = tab.mode
	set_panels_mode(core, mode)
}

@(private = "file")
return_to_previous_mode :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	set_panels_mode(core, tab.previous_mode)
	tab.previous_mode = .Default
}

@(private)
toggle_zoom_mode :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	if tab.mode != .Zoom {
		enter_mode(core, tab, .Zoom)
		zoom_into_panel(tab)
	} else {
		return_to_previous_mode(core, tab)
		panel := current_panel(tab)
		panel.position = panel.saved_position
	}
}

@(private)
toggle_window_mode :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	if tab.mode != .Window {
		enter_mode(core, tab, .Window)
	} else {
		return_to_previous_mode(core, tab)
	}
}

// Selects the next or previous panel. From the menu it is the first or the last one.
@(private)
select_panel_in_order :: proc "contextless" (core: ^Core, is_backward: bool) {
	set_panel_cursor(core, false)
	tab := panels_tab(core)
	cons.rz_cons_switchbuf(core.cons, false)
	if tab.mode == .Menu {
		select_panel(tab, tab.count - 1 if is_backward else 0)
		set_panels_mode(core, .Default)
	} else {
		select_panel(tab, tab.current - 1 if is_backward else tab.current + 1)
	}
}

// Returns false for the keys which work as in the default mode.
@(private)
handle_zoom_key :: proc "contextless" (core: ^Core, key: c.int) -> bool {
	tab := panels_tab(core)
	cons.rz_cons_switchbuf(core.cons, false)
	switch key {
	case 'Q', 'q', '\r':
		toggle_zoom_mode(core)
	case 'c', 'C', ';', ' ', '_', '/', '"', 'A', 'r', '0' ..= '9', 'u', 'U', 'b', 'd', 'n', 'N', 'g':
		return false
	case 'h', 'j', 'k', 'l', 'J', 'K', '.', 'R', 'p', 'P', 's', 'S', 't', 'T', 'x', ':', '[', ']':
		return false
	case KEY_END_OF_INPUT:
		return false
	case 'X':
		if tab.count > 1 {
			toggle_zoom_mode(core)
			delete_panel(tab, tab.current)
			toggle_zoom_mode(core)
		}
	case '\t', 'Z':
		panel := current_panel(tab)
		panel.position = panel.saved_position
		select_panel_in_order(core, key == 'Z')
		zoom_into_panel(tab)
	case '?':
		toggle_zoom_mode(core)
		toggle_panels_help(core)
		toggle_zoom_mode(core)
	}
	return true
}

// Returns false for the keys which work as in the default mode.
@(private)
handle_window_key :: proc "contextless" (core: ^Core, key: c.int) -> bool {
	tab := panels_tab(core)
	cons.rz_cons_switchbuf(core.cons, false)
	switch key {
	case 'Q', 'q', 'w':
		toggle_window_mode(core)
	case '\r':
		toggle_zoom_mode(core)
	case '\t', 'Z':
		select_panel_in_order(core, key == 'Z')
	case 'e':
		ask_for_panel_command(core)
	case 'h':
		select_neighbour(tab, .Left)
	case 'j':
		select_neighbour(tab, .Down)
	case 'k':
		select_neighbour(tab, .Up)
	case 'l':
		select_neighbour(tab, .Right)
	case 'H':
		resize_current_panel(tab, .Left)
	case 'J':
		resize_current_panel(tab, .Down)
	case 'K':
		resize_current_panel(tab, .Up)
	case 'L':
		resize_current_panel(tab, .Right)
	case 'n':
		create_panel_with_answer(core, current_panel(tab), .Vertical, nil)
	case 'N':
		create_panel_with_answer(core, current_panel(tab), .Horizontal, nil)
	case 'X':
		delete_panel(tab, tab.current)
	case '"', ':', ';', '/', 'd', 'b', 'p', 'P', 't', 'T', '?', '|', '-', KEY_END_OF_INPUT:
		return false
	}
	return true
}
