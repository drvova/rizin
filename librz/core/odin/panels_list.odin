// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// The panels with their commands, and the list in the middle of the screen from which the user
// chooses one.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
LIST_WIDTH :: 40
@(private = "file")
LIST_HEIGHT :: 20

// Runs instead of the insertion of a panel. The panel is the one to split.
@(private = "file")
Panel_List_Action :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, title: cstring)

@(private = "file")
Panel_List_Entry :: struct {
	title:          cstring,
	command:        cstring,
	action:         Panel_List_Action,
	needs_debugger: bool,
}

// In the order of the list
@(private = "file", rodata)
PANEL_LIST := [?]Panel_List_Entry {
	{title = "Backtrace", command = "dbt"},
	{title = "Breakpoints", command = PANEL_BREAKPOINTS},
	{title = "Change Command of Current Panel", action = ask_for_other_command},
	{title = "Classes", command = "icq"},
	{title = "Clipboard", command = "yx"},
	{title = "Comments", command = "CC"},
	{title = "Console", command = PANEL_CONSOLE},
	{title = "Continue", action = choose_continue, needs_debugger = true},
	{title = "Create New", action = create_panel_with_answer},
	{title = "DRX", command = "drx"},
	{title = "Database", command = "k ***"},
	{title = "Disassemble Summary", command = PANEL_DISASSEMBLY_SUMMARY},
	{title = PANEL_DISASSEMBLY_TITLE, command = PANEL_DISASSEMBLY},
	{title = "Entropy", command = "p=e 100"},
	{title = "Entropy Fire", command = "p==e 100"},
	{title = "File Hashes", command = "iT"},
	{title = "Function Calls", command = "aflm"},
	{title = "Functions", command = PANEL_FUNCTIONS},
	{title = "Graph", command = PANEL_GRAPH},
	{title = "Headers", command = "iH"},
	{title = "Hexdump", command = PANEL_HEXDUMP},
	{title = "Imports", command = "iiq"},
	{title = "Info", command = "i"},
	{title = "Locals", command = "afvd"},
	{title = "Maps", command = "dm"},
	{title = "Methods", command = "ic"},
	{title = "Modules", command = "dmm"},
	{title = "New", command = "o"},
	{title = "Put Breakpoints", action = choose_breakpoint, needs_debugger = true},
	{title = "RegisterRefs", command = "drr"},
	{title = "Registers", command = PANEL_REGISTERS},
	{title = "Relocs", command = "ir"},
	{title = "Search strings in data sections", action = search_data_strings},
	{title = "Search strings in the whole bin", action = search_all_strings},
	{title = "Sections", command = "iSq"},
	{title = "Segments", command = "iSSq"},
	{title = "Stack", command = "px 256@r:SP"},
	{title = "Step", action = choose_step_in, needs_debugger = true},
	{title = "Step Over", action = choose_step_over, needs_debugger = true},
	{title = PANEL_DATA_STRINGS_TITLE, command = "izq"},
	{title = PANEL_ALL_STRINGS_TITLE, command = "izzq"},
	{title = "Summary", command = PANEL_DISASSEMBLY_SUMMARY},
	{title = "Symbols", command = PANEL_SYMBOLS},
	{title = "Tiny Graph", command = "agft"},
	{title = "Var READ address", command = "afvR"},
	{title = "Var WRITE address", command = "afvW"},
	{title = "Xrefs", command = "axl"},
}

@(private)
Panel_List_Set :: bit_set[0 ..< len(PANEL_LIST)]

// The command of a title, or nil.
@(private)
panel_command :: proc "contextless" (title: cstring) -> cstring {
	for entry in PANEL_LIST {
		if entry.title == title {
			return entry.command
		}
	}
	return nil
}

@(private)
create_panel_with_answer :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, _: cstring) {
	command := ask_in_panels(core, "Command: ")
	if command != nil {
		place_new_panel(core, panel, split, command, command)
		util.free(rawptr(command))
	}
}

@(private = "file")
ask_for_other_command :: proc "contextless" (core: ^Core, _: ^Panel, _: Panel_Split, _: cstring) {
	ask_for_panel_command(core)
}

@(private = "file")
search_strings :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, title, strings: cstring) {
	word := ask_in_panels(core, "Search Strings: ")
	defer util.free(rawptr(word))
	command := util.rz_str_newf("%s~%s", panel_command(strings), word)
	defer util.free(rawptr(command))
	place_new_panel(core, panel, split, title, command)
}

@(private = "file")
search_data_strings :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, title: cstring) {
	search_strings(core, panel, split, title, PANEL_DATA_STRINGS_TITLE)
}

@(private = "file")
search_all_strings :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, title: cstring) {
	search_strings(core, panel, split, title, PANEL_ALL_STRINGS_TITLE)
}

@(private = "file")
choose_breakpoint :: proc "contextless" (core: ^Core, _: ^Panel, _: Panel_Split, _: cstring) {
	toggle_breakpoint(core)
}

@(private = "file")
choose_continue :: proc "contextless" (core: ^Core, _: ^Panel, _: Panel_Split, _: cstring) {
	continue_execution(core)
	show_in_disassembly(core)
}

@(private = "file")
choose_step_in :: proc "contextless" (core: ^Core, _: ^Panel, _: Panel_Split, _: cstring) {
	step_in(core)
}

@(private = "file")
choose_step_over :: proc "contextless" (core: ^Core, _: ^Panel, _: Panel_Split, _: cstring) {
	step_over(core)
}

@(private = "file")
Panel_List :: struct {
	x, y:     c.int,
	// The indices of the entries in PANEL_LIST which the tab shows
	entries:  [len(PANEL_LIST)]int,
	count:    int,
	selected: int,
	// The first visible entry
	offset:   int,
}

@(private = "file")
collect_entries :: proc "contextless" (list: ^Panel_List, tab: ^Panels_Tab) {
	list.count = 0
	for entry, i in PANEL_LIST {
		if i in tab.removed_entries || entry.needs_debugger && !tab.is_debugging {
			continue
		}
		list.entries[list.count] = i
		list.count += 1
	}
}

// Scrolls by one line. Moving over an end selects the other one.
@(private = "file")
scroll_to_selected :: proc "contextless" (list: ^Panel_List) {
	switch {
	case list.selected >= list.count:
		list.selected = 0
		list.offset = 0
	case list.selected >= list.offset + LIST_HEIGHT:
		list.offset += 1
	case list.selected < 0:
		list.offset = max(list.count - LIST_HEIGHT, 0)
		list.selected = list.count - 1
	case list.selected < list.offset:
		list.offset -= 1
	}
}

@(private = "file")
draw_list :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, list: ^Panel_List) {
	collect_entries(list, tab)
	scroll_to_selected(list)
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	color := core.cons.current.pal.graph_box2
	for i in list.offset ..< min(list.offset + LIST_HEIGHT, list.count) {
		title := PANEL_LIST[list.entries[i]].title
		if i == list.selected {
			util.rz_strbuf_appendf(&text, ">  %s%s" + cons.ANSI_RESET, color, title)
		} else {
			util.rz_strbuf_appendf(&text, "   %s", title)
		}
		util.rz_strbuf_append(&text, "          \n")
	}
	canvas := tab.canvas
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	cons.rz_cons_canvas_fill(canvas, list.x, list.y, LIST_WIDTH + 2, LIST_HEIGHT + 2, ' ')
	cons.rz_cons_canvas_gotoxy(canvas, list.x + 2, list.y + 1)
	cons.rz_cons_canvas_write(canvas, cstring(util.rz_strbuf_get(&text)))
	cons.rz_cons_canvas_box(canvas, list.x, list.y, LIST_WIDTH + 2, LIST_HEIGHT + 2, color)
	cons.rz_cons_canvas_print(core.cons, canvas)
	cons.rz_cons_flush(core.cons)
}

@(private = "file")
choose_entry :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, entry: Panel_List_Entry) {
	if entry.action != nil {
		entry.action(core, panel, split, entry.title)
	} else {
		place_new_panel(core, panel, split, entry.title, entry.command)
	}
}

@(private = "file")
choose_selected_entry :: proc "contextless" (core: ^Core, panel: ^Panel, split: Panel_Split, list: ^Panel_List) {
	if 0 <= list.selected && list.selected < list.count {
		choose_entry(core, panel, split, PANEL_LIST[list.entries[list.selected]])
	}
}

// Returns whether the click closes the list.
@(private = "file")
click_list :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panel: ^Panel, list: ^Panel_List) -> bool {
	x, y: c.int
	if !cons.rz_cons_get_click(core.cons, &x, &y) {
		return false
	}
	if x < list.x || list.x + LIST_WIDTH < x || y < list.y || list.y + LIST_HEIGHT < y {
		return true
	}
	title := menu_entry_at(tab, x, y)
	defer util.free(rawptr(title))
	for i in list.entries[:list.count] {
		if PANEL_LIST[i].title == title {
			choose_entry(core, panel, .Replace, PANEL_LIST[i])
			return true
		}
	}
	return false
}

// Lets the user choose an entry. A new panel is split off the given one, or replaces the current one.
@(private)
show_panel_list :: proc "contextless" (core: ^Core, panel: ^Panel) {
	set_panel_cursor(core, false)
	tab := panels_tab(core)
	list := Panel_List {
		x = (tab.canvas.w - LIST_WIDTH) / 2,
		y = (tab.canvas.h - LIST_HEIGHT) / 2,
	}
	for {
		draw_list(core, tab, &list)
		is_changed := false
		for !is_changed {
			key := cons.rz_cons_arrow_to_hjkl(core.cons, cons.rz_cons_readchar(core.cons))
			is_changed = true
			switch key {
			case 0:
				if click_list(core, tab, panel, &list) {
					return
				}
				is_changed = false
			case 'j':
				list.selected += 1
			case 'k':
				list.selected -= 1
			case '-':
				if 0 <= list.selected && list.selected < list.count {
					tab.removed_entries += {list.entries[list.selected]}
				}
			case 'e':
				ask_for_panel_command(core)
				return
			case 'v':
				choose_selected_entry(core, panel, .Vertical, &list)
				return
			case 'h':
				choose_selected_entry(core, panel, .Horizontal, &list)
				return
			case '\r':
				choose_selected_entry(core, panel, .Replace, &list)
				return
			case 'q', '"', KEY_END_OF_INPUT:
				return
			case:
				is_changed = false
			}
		}
	}
}
