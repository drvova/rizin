// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// Drawing the panels, the menu and the line at the top.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private)
create_panels_canvas :: proc "contextless" (core: ^Core) -> ^cons.Canvas {
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	canvas := cons.rz_cons_canvas_new(w, h, core.cons)
	if canvas == nil {
		report_error("core: Cannot create RzCons.canvas context\n")
		return nil
	}
	cons.rz_cons_canvas_fill(canvas, 0, 0, w, h, ' ')
	canvas.linemode = c.int(config.rz_config_get_i(core.config, "graph.linemode"))
	canvas.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
	return canvas
}

@(private = "file")
write_at :: proc "contextless" (canvas: ^cons.Canvas, x, y: c.int, text: cstring) {
	if cons.rz_cons_canvas_gotoxy(canvas, x, y) {
		cons.rz_cons_canvas_write(canvas, text)
	}
}

// A negative scroll_x moves the text to the right.
@(private = "file")
draw_text :: proc "contextless" (
	canvas: ^cons.Canvas,
	position: Panel_Position,
	text: cstring,
	scroll_x, scroll_y, skipped_lines: c.int,
) {
	cons.rz_cons_canvas_gotoxy(canvas, position.x + 2, position.y + 2)
	right := u32(position.w + scroll_x - 3)
	bottom := u32(position.h - 2 + scroll_y)
	top := u32(scroll_y + skipped_lines)
	visible := cstring(util.rz_str_ansi_crop(text, u32(max(scroll_x, 0)), top, right, bottom))
	defer util.free(rawptr(visible))
	if scroll_x < 0 {
		spaces := cstring(util.rz_str_pad(' ', int(min(-scroll_x, 127))))
		defer util.free(rawptr(spaces))
		if indented := cstring(util.rz_str_prefix_all(visible, spaces)); indented != nil {
			util.free(rawptr(visible))
			visible = indented
		}
	}
	if visible != nil {
		cons.rz_cons_canvas_write(canvas, visible)
	}
}

@(private)
draw_panel_output :: proc "contextless" (core: ^Core, panel: ^Panel, output: cstring) {
	canvas := panels_tab(core).canvas
	position := panel.position
	if position.x >= canvas.w || position.y >= canvas.h {
		return
	}
	has_cursor := core.print.cur_enabled && panel_has_line_cursor(panel)
	// Without the empty line above a graph
	skipped_lines := c.int(panel_shows(panel, PANEL_GRAPH))
	scroll_x := -2 if has_cursor else panel.scroll_x
	draw_text(canvas, position, output, scroll_x, max(panel.scroll_y, 0), skipped_lines)
	if has_cursor {
		cons.rz_cons_canvas_gotoxy(canvas, position.x + 2, position.y + 2 + panel.cursor - panel.scroll_y)
		cons.rz_cons_canvas_write(canvas, "*")
	}
}

@(private = "file")
draw_cache_state :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panel: ^Panel, state: cstring, limit: c.size_t) {
	title: util.String_Buffer
	util.rz_strbuf_init(&title)
	defer util.rz_strbuf_fini(&title)
	if panel == current_panel(tab) {
		util.rz_strbuf_setf(&title, "%s[Cache] %s" + cons.ANSI_RESET, core.cons.current.pal.graph_box2, state)
	} else {
		util.rz_strbuf_setf(&title, "[Cache] %s", state)
	}
	util.rz_strbuf_slice(&title, 0, limit)
	text := cstring(util.rz_strbuf_get(&title))
	length := c.int(util.rz_str_ansi_len(text))
	write_at(tab.canvas, panel.position.x + panel.position.w - length - 2, panel.position.y + 1, text)
}

@(private = "file")
draw_read_only :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panel: ^Panel) {
	draw_text(tab.canvas, panel.position, panel.model.read_only, panel.scroll_x, max(panel.scroll_y, 0), 0)
	title: util.String_Buffer
	util.rz_strbuf_init(&title)
	defer util.rz_strbuf_fini(&title)
	if panel == current_panel(tab) {
		color := core.cons.current.pal.graph_box2
		util.rz_strbuf_setf(&title, "%s[X] %s" + cons.ANSI_RESET, color, panel.model.title)
	} else {
		util.rz_strbuf_setf(&title, "[X]   %s   ", panel.model.title)
	}
	write_at(tab.canvas, panel.position.x + 1, panel.position.y + 1, cstring(util.rz_strbuf_get(&title)))
	draw_cache_state(core, tab, panel, "N/A", max(c.size_t))
}

@(private = "file")
draw_title :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, panel: ^Panel) {
	command := filtered_command(core, panel)
	defer util.free(rawptr(command))
	name := panel.model.title
	is_command := name == text_or_empty(command)
	title: util.String_Buffer
	util.rz_strbuf_init(&title)
	defer util.rz_strbuf_fini(&title)
	color := core.cons.current.pal.graph_box2
	is_current := panel == current_panel(tab)
	switch {
	case is_current && is_command:
		util.rz_strbuf_setf(&title, "%s[X] %s" + cons.ANSI_RESET, color, name)
	case is_current:
		util.rz_strbuf_setf(&title, "%s[X] %s (%s)" + cons.ANSI_RESET, color, name, command)
	case is_command:
		util.rz_strbuf_setf(&title, "[X]   %s   ", name)
	case:
		util.rz_strbuf_setf(&title, "[X]   %s (%s)  ", name, command)
	}
	limit := c.size_t(panel.position.w)
	util.rz_strbuf_slice(&title, 0, limit)
	write_at(tab.canvas, panel.position.x + 1, panel.position.y + 1, cstring(util.rz_strbuf_get(&title)))
	draw_cache_state(core, tab, panel, "On" if panel.model.is_cached else "Off", limit)
}

@(private = "file")
draw_border :: proc "contextless" (canvas: ^cons.Canvas, position: Panel_Position, color: cstring) {
	w := min(position.w, canvas.w - position.x)
	h := min(position.h, canvas.h - position.y)
	cons.rz_cons_canvas_box(canvas, position.x, position.y, w, h, color)
}

@(private = "file")
clear_area :: proc "contextless" (canvas: ^cons.Canvas, position: Panel_Position) {
	cons.rz_cons_canvas_fill(canvas, position.x, position.y, position.w, position.h, ' ')
}

@(private = "file")
is_on_canvas :: proc "contextless" (canvas: ^cons.Canvas, position: Panel_Position) -> bool {
	return position.x < canvas.w && position.y < canvas.h
}

@(private = "file")
draw_panel :: proc "contextless" (core: ^Core, panel: ^Panel, has_focus: bool) {
	tab := panels_tab(core)
	if !is_on_canvas(tab.canvas, panel.position) {
		return
	}
	clear_area(tab.canvas, panel.position)
	has_cursor := core.print.cur_enabled
	core.print.cur_enabled = has_cursor && panel == current_panel(tab)
	if panel.model.read_only != nil {
		draw_read_only(core, tab, panel)
	} else if panel.model.command != nil {
		print_panel(core, panel)
		draw_title(core, tab, panel)
	}
	core.print.cur_enabled = has_cursor
	palette := &core.cons.current.pal
	draw_border(tab.canvas, panel.position, palette.graph_box2 if has_focus else palette.graph_box)
}

@(private = "file")
draw_open_menu :: proc "contextless" (core: ^Core, item: ^Panels_Menu_Item) {
	canvas := panels_tab(core).canvas
	position := item.position
	if !is_on_canvas(canvas, position) {
		return
	}
	clear_area(canvas, position)
	cons.rz_cons_canvas_gotoxy(canvas, position.x + 2, position.y + 2)
	text := cstring(util.rz_str_ansi_crop(item.text, 0, 0, u32(position.w), u32(position.h)))
	cons.rz_cons_canvas_write(canvas, text if text != nil else item.text)
	util.free(rawptr(text))
	draw_border(canvas, position, core.cons.current.pal.graph_box2)
}

// Writes the names of the menus or the keys of the mode, and leaves the text in line.
@(private = "file")
draw_mode_line :: proc "contextless" (core: ^Core, tab: ^Panels_Tab, line: ^util.String_Buffer) {
	color := core.cons.current.pal.graph_box2
	util.rz_strbuf_set(line, " ")
	switch tab.mode {
	case .Zoom:
		util.rz_strbuf_appendf(line, "%s Zoom Mode | Press Enter or q to quit" + cons.ANSI_RESET, color)
	case .Window:
		util.rz_strbuf_appendf(
			line,
			"%s Window Mode | hjkl: move around the panels | q: quit the mode | Enter: Zoom mode" + cons.ANSI_RESET,
			color,
		)
	case .Default, .Menu:
		root := tab.menu.root
		for item, i in menu_items(root) {
			if tab.mode == .Menu && i == root.selected {
				util.rz_strbuf_appendf(line, "%s[%s]" + cons.ANSI_RESET, color, item.name)
			} else {
				util.rz_strbuf_appendf(line, " %s ", item.name)
			}
		}
	}
	text := cstring(util.rz_strbuf_get(line))
	cons.rz_cons_canvas_write(tab.canvas, cons.ANSI_BLUE if tab.mode == .Menu else cons.ANSI_RESET)
	cons.rz_cons_canvas_write(tab.canvas, text)
	if tab.mode == .Menu {
		cons.rz_cons_canvas_write(tab.canvas, cons.ANSI_RESET)
	}
}

// Writes the tabs from the right to the left, in front of the current address.
@(private = "file")
draw_tabs_line :: proc "contextless" (core: ^Core, canvas: ^cons.Canvas, line: ^util.String_Buffer) {
	write_line :: proc "contextless" (canvas: ^cons.Canvas, x: c.int, line: ^util.String_Buffer) {
		cons.rz_cons_canvas_gotoxy(canvas, x, 0)
		cons.rz_cons_canvas_write(canvas, cstring(util.rz_strbuf_get(line)))
	}

	color := core.cons.current.pal.graph_box2
	util.rz_strbuf_setf(line, "[0x%08llx]", core.offset)
	x := canvas.w - c.int(util.rz_strbuf_length(line))
	write_line(canvas, x, line)
	root := visual_of(core).panels_root
	#reverse for item, i in util.pointers(&root.tabs) {
		name := (^Panels_Tab)(item).name
		number := c.int(i + 1)
		if i == int(root.cur_tab) {
			if name == nil {
				util.rz_strbuf_setf(line, "%s[%d] " + cons.ANSI_RESET, color, number)
			} else {
				util.rz_strbuf_setf(line, "%s[%s] " + cons.ANSI_RESET, color, name)
			}
			x -= c.int(util.rz_str_ansi_len(cstring(util.rz_strbuf_get(line))))
		} else {
			if name == nil {
				util.rz_strbuf_setf(line, "%d ", number)
			} else {
				util.rz_strbuf_setf(line, "%s ", name)
			}
			x -= c.int(util.rz_strbuf_length(line))
		}
		write_line(canvas, x, line)
	}
	util.rz_strbuf_set(line, "Tab ")
	write_line(canvas, x - c.int(util.rz_strbuf_length(line)), line)
}

@(private = "file")
draw_all :: proc "contextless" (core: ^Core, tab: ^Panels_Tab) {
	canvas := tab.canvas
	panel := current_panel(tab)
	if panel_shows(panel, PANEL_DISASSEMBLY) {
		core.offset = panel.model.address
	}
	for other, i in visible_panels(tab) {
		if i != tab.current {
			draw_panel(core, other, false)
		}
	}
	draw_panel(core, current_panel(tab), tab.mode != .Menu)
	for item in open_menus(tab) {
		draw_open_menu(core, item)
	}
	cons.rz_cons_canvas_gotoxy(canvas, 0, 0)
	cons.rz_cons_canvas_fill(canvas, 0, 0, canvas.w, 1, ' ')
	line: util.String_Buffer
	util.rz_strbuf_init(&line)
	defer util.rz_strbuf_fini(&line)
	draw_mode_line(core, tab, &line)
	draw_tabs_line(core, canvas, &line)
}

@(private = "file")
resize_canvas :: proc "contextless" (core: ^Core, canvas: ^cons.Canvas) -> bool {
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	return cons.rz_cons_canvas_resize(canvas, w, h) != 0
}

@(private = "file")
draw_screen :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	if tab.canvas == nil || !resize_canvas(core, tab.canvas) {
		return
	}
	if tab.is_first_run {
		// The first output is made twice, at first without UTF-8
		has_utf8 := config.rz_config_get_b(core.config, "scr.utf8")
		config.rz_config_set_b(core.config, "scr.utf8", false)
		draw_all(core, tab)
		tab.is_first_run = false
		config.rz_config_set_b(core.config, "scr.utf8", has_utf8)
		if !resize_canvas(core, tab.canvas) {
			return
		}
	}
	draw_all(core, tab)
	cons.rz_cons_canvas_print(core.cons, tab.canvas)
	cons.rz_cons_flush(core.cons)
}

@(private)
draw_panels :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	hide_invalid_panels(tab)
	update_panel_edges(tab)
	update_stack_addresses(core)
	draw_screen(core)
}

@(private)
clear_panels :: proc "contextless" (core: ^Core) {
	tab := panels_tab(core)
	for panel in visible_panels(tab) {
		clear_area(tab.canvas, panel.position)
	}
	cons.rz_cons_canvas_print(core.cons, tab.canvas)
	cons.rz_cons_flush(core.cons)
}

@(private = "file")
adapt_to_new_size :: proc "c" (user: rawptr) {
	core := (^Core)(user)
	tab := panels_tab(core)
	if tab == nil {
		return
	}
	h: c.int
	w := cons.rz_cons_get_size(core.cons, &h)
	extend_panels_to_edges(tab, w, h)
	clear_panels(core)
	draw_panels(core)
}

// The event of a new size of the terminal comes from a signal handler.
@(private)
handle_panels_resize :: proc "c" (user: rawptr) {
	rz_core_task_enqueue_oneshot(&(^Core)(user).tasks, adapt_to_new_size, user)
}
