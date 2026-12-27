// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// Clicks on the menu, on the titles and into the panels. Positions start at 1.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file")
WORD_SEPARATORS :: ":=*+-/()[,] "

@(private = "file")
is_separator :: proc "contextless" (character: u8) -> bool {
	return find_byte(WORD_SEPARATORS, character) >= 0
}

// The text of a line without colors, and the index of its first part which looks like the one at
// the position. The index is negative if there is none.
@(private = "file")
line_at :: proc "contextless" (text: cstring, x, y: c.int) -> (line: cstring, index: int) {
	line = cstring(util.rz_str_ansi_crop(text, 0, u32(y - 1), u32(x + 1024), u32(y)))
	util.rz_str_ansi_filter(([^]u8)(line), nil, nil, -1)
	rest := cstring(util.rz_str_ansi_crop(text, u32(x - 1), u32(y - 1), u32(x + 1024), u32(y)))
	defer util.free(rawptr(rest))
	util.rz_str_ansi_filter(([^]u8)(rest), nil, nil, -1)
	if line == nil || rest == nil {
		return line, -1
	}
	found := util.strstr(line, rest)
	return line, int(uintptr(rawptr(found)) - uintptr(rawptr(line))) if found != nil else -1
}

// The word at the position of the screen, which is released with free().
@(private = "file")
word_at :: proc "contextless" (tab: ^Panels_Tab, x, y: c.int) -> cstring {
	content := cons.rz_cons_canvas_to_string(tab.canvas)
	defer util.free(content)
	screen := util.rz_str_newf(" %s", content)
	defer util.free(rawptr(screen))
	line, index := line_at(screen, x, y)
	defer util.free(rawptr(line))
	text := string(line)
	index = max(index, 0)
	start := index
	for i := min(index, len(text) - 1); i >= 0; i -= 1 {
		if is_separator(text[i]) {
			start = i + 1
			break
		}
	}
	end := start
	for end < len(text) && !is_separator(text[end]) {
		end += 1
	}
	return util.rz_str_ndup(raw_data(text[start:]), end - start)
}

// The entry of a menu or of the list of panels at the position. Two spaces separate it from other
// text, and the selected entry has a mark. The text is released with free().
@(private)
menu_entry_at :: proc "contextless" (tab: ^Panels_Tab, x, y: c.int) -> cstring {
	is_padding :: proc "contextless" (text: string) -> bool {
		return len(text) >= 2 && text[:2] == "  "
	}
	screen := cstring(cons.rz_cons_canvas_to_string(tab.canvas))
	defer util.free(rawptr(screen))
	line, index := line_at(screen, x, y)
	defer util.free(rawptr(line))
	if index < 0 {
		return util.rz_str_dup("")
	}
	text := string(line)
	start, end := index, index
	for start > 0 && !is_padding(text[start:]) {
		start -= 1
	}
	for end < len(text) && !is_padding(text[end:]) {
		end += 1
	}
	if is_padding(text[start:]) {
		start = min(start + 2, max(end, start))
	}
	entry := text[start:end]
	for i in 0 ..< len(entry) - 1 {
		if entry[i:i + 2] == "> " {
			entry = entry[i + 2:]
			break
		}
	}
	return util.rz_str_ndup(raw_data(entry), len(entry))
}

@(private = "file")
panel_index_at :: proc "contextless" (tab: ^Panels_Tab, x, y: c.int) -> (index: int, found: bool) {
	if tab.mode == .Zoom {
		// The other panels are covered
		return tab.current, true
	}
	for panel, i in visible_panels(tab) {
		position := panel.position
		if position.x <= x && x < position.x + position.w && position.y <= y && y < position.y + position.h {
			return i, true
		}
	}
	return
}

@(private = "file")
click_first_line :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, x, y: c.int) -> bool {
	word := word_at(tab, x, y)
	defer util.free(rawptr(word))
	for item, i in menu_items(tab.menu.root) {
		if item.name == word {
			set_panels_mode(core, .Menu)
			close_all_menus(tab)
			tab.menu.root.selected = i
			item.action(core)
			return true
		}
	}
	if word == "Tab" {
		add_panels_tab(core)
		return true
	}
	if libc.atoi(word) != 0 {
		select_panels_tab(core, c.int(([^]u8)(word)[0]))
		return true
	}
	return false
}

@(private = "file")
click_menu :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, x, y: c.int) {
	entry := menu_entry_at(tab, x, y)
	defer util.free(rawptr(entry))
	for tab.menu.depth > 1 {
		menu := innermost_menu(tab)
		for item, i in menu_items(menu) {
			if item.name == entry {
				menu.selected = i
				item.action(core)
				update_menu_text(core, menu)
				return
			}
		}
		close_innermost_menu(tab)
	}
	close_all_menus(tab)
	set_panels_mode(core, .Default)
}

// The title has a cross, the name which opens the list of panels, and the state of the cache.
@(private = "file")
click_title :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, x, y: c.int) -> bool {
	CROSS_WIDTH :: 5
	CACHE_WIDTH :: 13
	index, found := panel_index_at(tab, x, y)
	if !found || y != tab.panels[index].position.y + 2 {
		return false
	}
	panel := tab.panels[index]
	start, end := panel.position.x, panel.position.x + panel.position.w
	select_panel(tab, index)
	clear_panel_outputs(tab, keeps_console = false)
	if end - CACHE_WIDTH < x && x < end {
		toggle_panel_cache(panel)
	} else if start < x && x < start + CROSS_WIDTH {
		delete_panel(tab, index)
	} else {
		show_panel_list(core, tab.panels[0])
		set_panels_mode(core, .Default)
	}
	return true
}

// Selects the panel and the address of the word. Returns whether it is at the left border, which
// turns on the cursor.
@(private = "file")
click_panel :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, index: int, x, y: c.int) -> bool {
	was_functions := panel_shows(current_panel(tab), PANEL_FUNCTIONS)
	word := word_at(tab, x, y)
	defer util.free(rawptr(word))
	select_panel(tab, index)
	clear_panel_outputs(tab, keeps_console = false)
	address := evaluate(core, word)
	if was_functions && address > 0 {
		rz_core_seek_and_save(core, address, true)
	}
	flag.rz_flag_set(core.flags, "panel.addr", address, 1)
	cons.rz_cons_highlight(core.cons, word)
	if address > 0 {
		for panel in visible_panels(tab) {
			panel.model.address = address
		}
	}
	start := current_panel(tab).position.x
	return start <= x && x < start + 4
}

// Handles the click or the end of a drag which a key of 0 stands for. Returns false if the main
// loop handles the key, which can be another one then.
@(private)
handle_panels_mouse :: proc "contextless" (core: ^Core, key: ^c.int) -> bool {
	tab := panels_tab(core)
	if finish_border_drag(core) {
		return true
	}
	if key^ == c.int(max(i8)) {
		key^ = '"'
		return false
	}
	x, y: c.int
	if key^ != 0 || !cons.rz_cons_get_click(core.cons, &x, &y) {
		return false
	}
	if y == 1 && click_first_line(core, tab, x, y) {
		return true
	}
	if tab.mode == .Menu {
		click_menu(core, tab, x, y)
		return true
	}
	if click_title(core, tab, x, y) {
		return true
	}
	if x <= 1 || x >= tab.canvas.w - 1 || y <= 0 || y >= tab.canvas.h {
		tab.is_dragging_x = false
		tab.is_dragging_y = false
		return true
	}
	if start_border_drag(core, x, y) {
		return true
	}
	index, found := panel_index_at(tab, x, y)
	if !found || core.cons.mouse_event != .Left_Press {
		return false
	}
	if click_panel(core, tab, index, x, y) {
		key^ = 'c'
		return false
	}
	return true
}
