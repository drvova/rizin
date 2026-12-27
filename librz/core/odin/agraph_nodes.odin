// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// Draws the nodes of an ASCII graph.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private)
ZOOM_DEFAULT :: 100
@(private = "file")
MARGIN_TEXT_Y :: 2
@(private = "file")
MINIGRAPH_CURRENT_NODE :: cstring("<@@@@@@>")
// The characters of a title which are shown in the minigraph
@(private = "file")
MINIGRAPH_TITLE_LENGTH :: 4
@(private = "file")
MINIGRAPH_CENTER_X :: 3

@(private = "file")
Title_Buffer :: [128]u8

@(private = "file")
format_title :: proc "contextless" (buffer: ^Title_Buffer, format: cstring, title: cstring) -> cstring {
	libc.snprintf(raw_data(buffer), len(buffer) - 1, format, title)
	return cstring(raw_data(buffer))
}

// Appends as much of the shortcut of a node to its title as there is space for.
@(private = "file")
append_shortcut :: proc "contextless" (graph: ^Ascii_Graph, buffer: ^Title_Buffer, title: cstring) {
	key: [127]u8
	libc.snprintf(raw_data(&key), len(key), "agraph.nodes.%s.shortcut", title)
	shortcut := util.sdb_const_get(graph.db, cstring(raw_data(&key)))
	if shortcut == nil {
		return
	}
	used := util.strlen(cstring(raw_data(buffer)))
	format: cstring = util.COLOR_YELLOW + "[o%s]" + util.COLOR_RESET_ALL if graph.can.color != 0 else "[o%s]"
	libc.snprintf(raw_data(buffer[used:]), len(buffer) - used, format, shortcut)
}

@(private = "file")
write_cropped :: proc "contextless" (canvas: ^cons.Canvas, text: cstring, x, y, x2, y2: u32) -> bool {
	cropped := util.rz_str_ansi_crop(text, x, y, x2, y2)
	if cropped == nil {
		return false
	}
	cons.rz_cons_canvas_write(canvas, cstring(cropped))
	util.free(cropped)
	return true
}

// Shows the current node of the minigraph with its text at the top of the screen.
@(private = "file")
draw_current_mini_node :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, hidden_width: c.int, scroll: c.int) {
	canvas := graph.can
	if int(hidden_width) < len(MINIGRAPH_CURRENT_NODE) {
		cons.rz_cons_canvas_write(canvas, text_after(MINIGRAPH_CURRENT_NODE, int(hidden_width)))
	}
	cons.rz_cons_canvas_gotoxy(canvas, -canvas.sx, -canvas.sy + 2)
	buffer: Title_Buffer
	cons.rz_cons_canvas_write(canvas, format_title(&buffer, "[ %s ]", node.title))
	cons.rz_cons_canvas_gotoxy(canvas, -canvas.sx, -canvas.sy + 3)
	if scroll > 0 {
		write_cropped(canvas, node.body, 0, u32(scroll), max(u32), max(u32))
	} else {
		cons.rz_cons_canvas_write(canvas, node.body)
	}
}

// Draws a node of the minigraph or a folded node.
@(private = "file")
draw_mini_node :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, scroll: c.int, is_current: bool) {
	canvas := graph.can
	left := node.x + MINIGRAPH_CENTER_X
	is_visible :=
		cons.rz_cons_canvas_gotoxy(canvas, left, node.y) ||
		cons.rz_cons_canvas_gotoxy(canvas, left + node.w, node.y)
	hidden_width := max(0, -(left + canvas.sx))
	if !is_visible || !cons.rz_cons_canvas_gotoxy(canvas, left + hidden_width, node.y) {
		return
	}
	buffer: Title_Buffer
	if !is_mini_graph(graph) {
		format: cstring = "[ %s ]" if is_current else "  %s  "
		cons.rz_cons_canvas_write(canvas, format_title(&buffer, format, node.title))
		return
	}
	if is_current {
		draw_current_mini_node(graph, node, hidden_width, scroll)
		return
	}
	end := text_after(node.title, max(0, int(util.strlen(node.title)) - MINIGRAPH_TITLE_LENGTH))
	format_title(&buffer, util.COLOR_RESET_ALL + "__%s__" if canvas.color != 0 else "__%s__", end)
	append_shortcut(graph, &buffer, node.title)
	write_cropped(canvas, cstring(raw_data(&buffer)), u32(hidden_width), 0, 20, 1)
}

@(private = "file")
draw_title :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, hidden_width: u32, is_current: bool) {
	canvas := graph.can
	buffer: Title_Buffer
	switch {
	case is_current:
		format_title(&buffer, "[%s]", node.title)
	case canvas.color != 0:
		format_title(&buffer, " " + util.COLOR_RESET_ALL + "%s ", node.title)
	case:
		format_title(&buffer, " %s ", node.title)
	}
	if !is_current {
		append_shortcut(graph, &buffer, node.title)
	}
	title := cstring(raw_data(&buffer))
	if c.size_t(hidden_width) < util.strlen(title) &&
	   cons.rz_cons_canvas_gotoxy(canvas, node.x + MARGIN_TEXT_X + c.int(hidden_width), node.y + 1) {
		write_cropped(canvas, title, hidden_width, 0, u32(node.w - BORDER_WIDTH), 1)
	}
}

// The arithmetic wraps: the hidden height is max(u32) for a node without a line, whose last row is
// hidden then.
@(private = "file")
draw_body :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, hidden_width, hidden_height: u32) {
	canvas := graph.can
	// The body is centered in an enlarged node.
	center_x, center_y: u32
	if graph.zoom > ZOOM_DEFAULT {
		center_x = u32(graph.zoom - ZOOM_DEFAULT) / 10
		center_y = u32(graph.zoom - ZOOM_DEFAULT) / 30
	}
	x := u32(node.x) + MARGIN_TEXT_X + hidden_width + center_x - min(hidden_width, center_x)
	y := u32(node.y) + MARGIN_TEXT_Y + hidden_height + center_y - min(hidden_height, center_y)
	if !cons.rz_cons_canvas_gotoxy(canvas, c.int(x), c.int(y)) {
		return
	}
	is_reduced := graph.zoom < ZOOM_DEFAULT
	first_column := 0 if center_x >= hidden_width else hidden_width - center_x
	first_line := 0 if center_y >= hidden_height else hidden_height - center_y
	end_line := u32(max(1, node.h - BORDER_HEIGHT))
	if is_reduced {
		end_line -= 1
	}
	if first_line + 1 <= end_line {
		if !write_cropped(canvas, node.body, first_column, first_line, u32(node.w - BORDER_WIDTH), end_line) {
			cons.rz_cons_canvas_write(canvas, node.body)
		} else if is_reduced {
			cons.rz_cons_canvas_write(canvas, "\n")
		}
	}
	dots :: cstring("...")
	if is_reduced && !util.str_is_empty(node.body) && first_line <= end_line && hidden_width < u32(len(dots)) {
		cons.rz_cons_canvas_write(canvas, text_after(dots, int(hidden_width)))
	}
}

@(private = "file")
draw_boxed_node :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, is_current: bool) {
	x, y := node.x + graph.can.sx, node.y + graph.can.sy
	if x + node.w < -MARGIN_TEXT_X {
		return
	}
	hidden_width := u32(max(0, -(x + MARGIN_TEXT_X)))
	hidden_height: u32
	if y < -1 {
		hidden_height = u32(min(node.h - BORDER_HEIGHT - 1, -y - MARGIN_TEXT_Y))
	}
	if graph.show_node_titles {
		draw_title(graph, node, hidden_width, is_current)
	}
	if graph.show_node_body {
		draw_body(graph, node, hidden_width, hidden_height)
	}
	palette := &graph.cons.current.pal
	color := palette.graph_box2 if is_current else palette.graph_box
	cons.rz_cons_canvas_box(graph.can, node.x, node.y, node.w, node.h, color)
}

@(private = "file")
draw_node :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, scroll: c.int) {
	is_current := graph.curnode == node.gnode
	switch {
	case node.is_dummy != 0:
	case is_mini_graph(graph), bool(node.is_mini):
		draw_mini_node(graph, node, scroll, is_current)
	case:
		draw_boxed_node(graph, node, is_current)
	}
}

// Draws the current node on top of the others. scroll is the first line of its text in a minigraph.
@(private)
draw_nodes :: proc "contextless" (graph: ^Ascii_Graph, scroll: c.int) {
	index: int
	for node in next_ascii_node(graph, &index) {
		if node.gnode != graph.curnode {
			draw_node(graph, node, scroll)
		}
	}
	if graph.curnode != nil {
		draw_node(graph, ascii_node(graph.curnode), scroll)
	}
}
