// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The help of the modes, which is a panel.
package rz_core

import util "rz:util/odin"

// Keys, arguments and descriptions
@(private = "file", rodata)
DEFAULT_KEYS := [?]cstring {
	"|", "", "split the current panel vertically",
	"-", "", "split the current panel horizontally",
	":", "", "run rizin command in prompt",
	";", "", "add/remove comment",
	"_", "", "start the hud input mode",
	"\\", "", "show the user-friendly hud",
	"?", "", "show this help",
	".", "", "seek to PC or entrypoint",
	"\"", "", "create a panel from the list and replace the current one",
	"/", "", "highlight the keyword",
	"&", "", "toggle cache",
	"[1-9]", "", "follow jmp/call identified by shortcut (like ;[1])",
	"' '", "", "(space) toggle graph / panels",
	"tab", "", "go to the next panel",
	"Enter", "", "start Zoom mode",
	"b", "", "browse symbols, flags, configurations, classes, ...",
	"c", "", "toggle cursor",
	"C", "", "toggle color",
	"d", "", "define in the current address. Same as Vd",
	"D", "", "show disassembly in the current panel",
	"e", "", "change title and command of current panel",
	"f", "", "set/add filter keywords",
	"F", "", "remove all the filters",
	"g", "", "go/seek to given offset",
	"G", "", "go/seek to highlight",
	"i", "", "insert hex",
	"hjkl", "", "move around (left-down-up-right)",
	"HJKL", "", "move around (left-down-up-right) by page",
	"m", "", "select the menu panel",
	"M", "", "open new custom frame",
	"n/N", "", "seek next/prev function/flag/hit (scr.nkey)",
	"p/P", "", "rotate panel layout",
	"q", "", "quit, or close a tab",
	"Q", "", "close all the tabs and quit",
	"r", "", "toggle callhints/jmphints/leahints",
	"R", "", "changes the theme or randomizes colors if scr.randpal option is true.",
	"s/S", "", "step in / step over",
	"t/T", "", "tab prompt / close a tab",
	"u/U", "", "undo / redo seek",
	"w", "", "start Window mode",
	"V", "", "go to the graph mode",
	"xX", "", "show xrefs/refs of current function from/to data/code",
	"z", "", "swap current panel with the first one",
}

@(private = "file", rodata)
WINDOW_KEYS := [?]cstring {
	":", "", "run rizin command in prompt",
	";", "", "add/remove comment",
	"\"", "", "create a panel from the list and replace the current one",
	"?", "", "show this help",
	"|", "", "split the current panel vertically",
	"-", "", "split the current panel horizontally",
	"tab", "", "go to the next panel",
	"Enter", "", "start Zoom mode",
	"d", "", "define in the current address. Same as Vd",
	"b", "", "browse symbols, flags, configurations, classes, ...",
	"hjkl", "", "move around (left-down-up-right)",
	"HJKL", "", "resize panels vertically/horizontally",
	"Q/q/w", "", "quit Window mode",
	"p/P", "", "rotate panel layout",
	"t/T", "", "rotate related commands in a panel",
	"X", "", "close current panel",
}

@(private = "file", rodata)
ZOOM_KEYS := [?]cstring {
	"?", "", "show this help",
	":", "", "run rizin command in prompt",
	";", "", "add/remove comment",
	"\"", "", "create a panel from the list and replace the current one",
	"' '", "", "(space) toggle graph / panels",
	"tab", "", "go to the next panel",
	"b", "", "browse symbols, flags, configurations, classes, ...",
	"d", "", "define in the current address. Same as Vd",
	"c", "", "toggle cursor",
	"C", "", "toggle color",
	"hjkl", "", "move around (left-down-up-right)",
	"p/P", "", "seek to next or previous scr.nkey",
	"s/S", "", "step in / step over",
	"t/T", "", "rotate related commands in a panel",
	"xX", "", "show xrefs/refs of current function from/to data/code",
	"q/Q/Enter", "", "quit Zoom mode",
}

@(private)
is_help_command :: proc "contextless" (command: string) -> bool {
	return len(command) >= len(PANEL_HELP) && command[len(command) - len(PANEL_HELP):] == PANEL_HELP
}

// Shows the keys of the mode in the panel.
@(private)
set_panel_help :: proc "contextless" (core: ^Core, panel: ^Panel, mode: Panels_Mode) {
	command, title: cstring = PANEL_HELP, "Visual Ascii Art Panels"
	keys := DEFAULT_KEYS[:]
	switch mode {
	case .Default, .Menu:
	case .Window:
		command, title = "Window Mode Help", "Panels Window mode help"
		keys = WINDOW_KEYS[:]
	case .Zoom:
		command, title = "Zoom Mode Help", "Panels Zoom mode help"
		keys = ZOOM_KEYS[:]
	}
	replace_text(&panel.model.title, command)
	replace_text(&panel.model.command, command)
	// A constant array can not contain nil
	terminated: [len(DEFAULT_KEYS) + 1]cstring
	copy(terminated[:], keys)
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	rz_core_visual_append_help(core, &text, title, raw_data(terminated[:]))
	set_panel_read_only(panel, cstring(util.rz_strbuf_get(&text)))
}

@(private)
update_panels_help :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	for panel in visible_panels(tab) {
		if is_help_command(string(panel.model.command)) {
			set_panel_help(core, panel, tab.mode)
		}
	}
}

@(private = "file")
add_help_panel :: proc "contextless" (core: ^Core) {
	if !has_room_for_panel(core) {
		return
	}
	insert_side_panel(core, PANEL_HELP, PANEL_HELP)
	select_panel(panels_tab(core), 0)
}

// Shows or hides the help and leaves the menu.
@(private)
toggle_panels_help :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	index := -1
	for panel, i in visible_panels(tab) {
		if is_help_command(string(panel.model.command)) {
			index = i
			break
		}
	}
	if index >= 0 {
		delete_panel(tab, index)
	} else {
		add_help_panel(core)
	}
	if tab.mode == .Menu {
		set_panels_mode(core, .Default)
	}
	if index < 0 {
		update_panels_help(core, tab)
	}
}
