// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// Prints ASCII graphs and keeps the interactive one up to date.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// What the wheel of the mouse moves
@(private)
Mouse_Mode :: enum {
	Canvas_Y,
	Canvas_X,
	Node_Y,
	Node_X,
}

@(private)
Graph_Display_Mode :: enum {
	Raw,
	Pseudo,
	Esil,
}

// The characters of a graph which is printed at once. They are in memory several times.
@(private = "file")
MAX_PRINTED_SIZE :: 1 << 27

@(private)
Graph_View :: struct {
	graph:          ^Ascii_Graph,
	// Nil if a graph is only printed
	core:           ^Core,
	// Nil if no function is shown or if it was deleted
	function:       ^arch.Analysis_Function,
	// Whether the graph was made from a function
	is_of_function: bool,
	// Show the function at the current address
	is_following:   bool,
	is_interactive: bool,
	// The keys move the current node instead of the canvas
	has_cursor:     bool,
	display_mode:   Graph_Display_Mode,
	mouse_mode:     Mouse_Mode,
	// The first line of the text which is shown in a minigraph
	scroll:         c.int,
}

@(private)
current_node :: #force_inline proc "contextless" (graph: ^Ascii_Graph) -> ^Ascii_Node {
	return ascii_node(graph.curnode)
}

// The canvas is moved to the node before the graph is drawn the next time, with is_forced also if the
// node is visible.
@(private)
request_seek :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, is_forced: bool) {
	graph.update_seek_on = node
	graph.force_update_seek = c.int(is_forced)
}

@(private = "file")
move_canvas_to :: proc "contextless" (canvas: ^cons.Canvas, node: ^Ascii_Node, is_forced: bool) {
	x, y := node.x + canvas.sx, node.y + canvas.sy
	is_visible := y >= 0 && y + 5 <= canvas.h && x + 5 <= canvas.w && x + node.w + 5 >= 0
	if is_visible && !is_forced {
		return
	}
	// The start of a node which is too large is shown.
	canvas.sx = -node.x
	if node.w <= canvas.w {
		canvas.sx += canvas.w / 2 - node.w / 2
	}
	canvas.sy = -node.y
	if node.h <= canvas.h {
		canvas.sy += canvas.h / 4 - node.h / 8
	}
}

@(private = "file")
update_title :: proc "contextless" (view: ^Graph_View) {
	signature := rz_core_analysis_function_signature(view.core, .Standard, nil)
	defer util.free(rawptr(signature))
	node := current_node(view.graph)
	title := util.rz_str_newf(
		"%s[0x%08llx]> %s # %s ",
		cstring("(cursor)" if view.has_cursor else ""),
		view.function.addr,
		node.title if node != nil else cstring(""),
		signature,
	)
	defer util.free(rawptr(title))
	rz_agraph_set_title(view.graph, title)
}

// Selects the node of the block at the current address.
@(private = "file")
follow_address :: proc "contextless" (view: ^Graph_View) {
	graph := view.graph
	block := arch.rz_analysis_find_most_relevant_block_in(view.core.analysis, view.core.offset)
	if view.function == nil || block == nil {
		return
	}
	buffer: Address_Title
	title := address_title(&buffer, block.addr)
	if node := current_node(graph); node == nil {
		if !view.is_interactive {
			return
		}
	} else if util.strcmp(node.title, title) == 0 {
		return
	}
	node := rz_agraph_get_node(graph, title)
	graph.update_seek_on = node
	if node != nil {
		rz_agraph_set_curnode(graph, node)
		graph.force_update_seek = 1
	}
}

// Applies all changes since the graph was drawn. Returns false if the nodes cannot be loaded or laid out.
@(private)
update_graph :: proc "contextless" (view: ^Graph_View) -> bool {
	graph, core := view.graph, view.core
	saved_x, saved_y: c.int
	if graph.need_reload_nodes && core != nil {
		if graph.update_seek_on == nil && graph.force_update_seek == 0 {
			saved_x, saved_y = graph.can.sx, graph.can.sy
		}
		reload_nodes(graph, core, view.function) or_return
	}
	if core != nil && config.rz_config_get_i(core.config, "graph.trace") != 0 {
		fold_untraced_nodes(core, graph)
	}
	if graph.need_update_dim != 0 || graph.need_reload_nodes || !view.is_interactive {
		update_node_sizes(graph)
	}
	if graph.need_set_layout || graph.need_reload_nodes || !view.is_interactive {
		if !lay_out_graph(graph) {
			if view.is_interactive {
				// The caller draws over the message
				cons.rz_cons_any_key(graph.cons, nil)
			}
			return false
		}
	}
	if core != nil {
		follow_address(view)
		graph.can.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
		graph.hints = config.rz_config_get_i(core.config, "graph.hints") != 0
	}
	if graph.update_seek_on != nil || graph.force_update_seek != 0 {
		node := graph.update_seek_on if graph.update_seek_on != nil else current_node(graph)
		if node != nil {
			move_canvas_to(graph.can, node, graph.force_update_seek != 0)
		}
	}
	if view.function != nil {
		update_title(view)
	}
	if saved_x != 0 || saved_y != 0 {
		graph.can.sx, graph.can.sy = saved_x, saved_y
	}
	graph.need_reload_nodes = false
	graph.need_update_dim = 0
	graph.need_set_layout = false
	graph.update_seek_on = nil
	graph.force_update_seek = 0
	return true
}

// Draws the instructions at the program counter over the graph.
@(private = "file")
draw_disassembly :: proc "contextless" (graph: ^Ascii_Graph, core: ^Core) {
	cons.rz_cons_canvas_gotoxy(graph.can, -graph.can.sx + 1, -graph.can.sy + 2)
	options := [?]cstring{"scr.utf8", "asm.bytes", "asm.cmt.right"}
	values: [len(options)]u64
	for option, i in options {
		values[i] = config.rz_config_get_i(core.config, option)
	}
	for option in options {
		config.rz_config_set_i(core.config, option, 0)
	}
	text := rz_core_cmd_str(core, "pd $r")
	cons.rz_cons_canvas_write(graph.can, text)
	util.free(rawptr(text))
	for option, i in options {
		config.rz_config_set_i(core.config, option, values[i])
	}
}

@(private = "file")
draw_graph :: proc "contextless" (view: ^Graph_View, width: c.int) {
	graph := view.graph
	canvas := graph.can
	has_title := !util.str_is_empty(graph.title)
	canvas.sy += c.int(has_title)
	draw_edges(graph)
	draw_nodes(graph, view.scroll)
	canvas.sy -= c.int(has_title)

	cons.rz_cons_canvas_gotoxy(canvas, -canvas.sx, -canvas.sy)
	cons.rz_cons_canvas_write(canvas, graph.title)
	if view.is_interactive && graph.title != nil {
		length := c.int(util.strlen(graph.title))
		cons.rz_cons_canvas_fill(canvas, -canvas.sx + length, -canvas.sy, width - length, 1, ' ')
	}
}

// Returns false if the graph cannot be drawn.
@(private)
print_graph :: proc "contextless" (view: ^Graph_View) -> bool {
	graph, core := view.graph, view.core
	console := graph.cons
	height: c.int
	width := cons.rz_cons_get_size(console, &height)
	update_graph(view) or_return
	if view.is_interactive {
		cons.rz_cons_clear00(console)
	} else {
		update_graph_size(graph)
		width, height = graph.w + 2, graph.h + 1
		if u64(width) * u64(height) > MAX_PRINTED_SIZE {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: the graph is too large to be printed, it has %d columns and %d rows. " +
				"Use another format or the interactive graph\n",
				width,
				height,
			)
			return false
		}
	}
	if cons.rz_cons_canvas_resize(graph.can, width, height) == 0 {
		return false
	}
	if !view.is_interactive {
		graph.can.sx, graph.can.sy = -graph.x, -graph.y - 1
	}
	if graph.is_dis && core != nil {
		draw_disassembly(graph, core)
	}
	draw_graph(view, width)
	cons.rz_cons_canvas_print_region(console, graph.can)

	if view.is_interactive {
		cons.rz_cons_newline(console)
		command := config.rz_config_get(core.config, "cmd.gprompt")
		cons.rz_cons_visual_flush(console)
		if !util.str_is_empty(command) {
			cons.rz_cons_gotoxy(console, 0, 2)
			cons.rz_cons_strcat(console, util.COLOR_RESET_ALL)
			rz_core_cmd0(core, command)
			cons.rz_cons_flush(console)
		}
	}
	return true
}

@(private)
reanalyze_modified_function :: proc "contextless" (core: ^Core, function: ^arch.Analysis_Function) {
	if !arch.rz_analysis_function_was_modified(function) {
		return
	}
	if config.rz_config_get_i(core.config, "analysis.detectwrites") != 0 ||
	   cons.rz_cons_yesno(core.cons, 'y', "Function was modified. Reanalyze? (Y/n)") {
		arch.rz_analysis_function_update_analysis(function)
	}
}

// A command which the user runs from the graph can delete the function that is shown.
@(private)
forget_deleted_function :: proc "contextless" (view: ^Graph_View) {
	if !util.rz_list_contains(arch.rz_analysis_function_list(view.core.analysis), view.function) {
		view.function = nil
	}
}

// Seeks to the program counter after a step which has left the current node.
@(private = "file")
follow_program_counter :: proc "contextless" (view: ^Graph_View) {
	core := view.core
	registers := (^regs.Reg)(core.dbg.reg)
	item := regs.rz_reg_get_by_role(registers, debug.ROLE_PC)
	addr := regs.rz_reg_get_value(registers, item)
	if block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr); block != nil {
		addr = block.addr
	}
	title: Address_Title
	node := current_node(view.graph)
	if node == nil || util.strcmp(node.title, address_title(&title, addr)) != 0 {
		rz_core_seek_to_register(core, "PC", false)
	}
	view.graph.is_instep = 0
}

// Changes to the function at the current address, which the user can define. Returns false if the
// user does not want to.
@(private = "file")
follow_function :: proc "contextless" (view: ^Graph_View) -> bool {
	graph, core := view.graph, view.core
	if !io.rz_io_is_valid_offset(core.io, core.offset, 0) {
		cons.rz_cons_message(graph.cons, "This is not a valid offset\n")
		cons.rz_cons_flush(graph.cons)
		return true
	}
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
	if function == nil {
		if !graph.is_dis {
			question :: "\rNo function at 0x%08llx. Define it here (Y/n)? "
			if !cons.rz_cons_yesno(graph.cons, 'y', question, core.offset) {
				return false
			}
			rz_core_analysis_function_add(core, nil, core.offset, false)
		}
		function = arch.rz_analysis_get_fcn_in(core.analysis, core.offset, 0)
		graph.need_reload_nodes = true
	}
	if function != nil && function != view.function {
		view.function = function
		reanalyze_modified_function(core, function)
		graph.need_reload_nodes = true
		graph.force_update_seek = 1
	}
	return true
}

// Draws the interactive graph with all changes. Returns false if it cannot be shown any more.
@(private)
refresh_view :: proc "contextless" (view: ^Graph_View) -> bool {
	graph, core := view.graph, view.core
	// Set again each time because another view can have changed it. rz_core_visual_graph() restores it.
	graph.cons.event_data = rawptr(uintptr(view))
	if !view.is_of_function {
		return print_graph(view)
	}
	forget_deleted_function(view)
	if graph.is_instep != 0 && bool(core.bin.is_debugger) {
		follow_program_counter(view)
	}
	if view.is_following {
		follow_function(view) or_return
	}
	is_printed := print_graph(view)
	if config.rz_config_get_i(core.config, "scr.scrollbar") != 0 {
		rz_core_visual_scrollbar(core)
	}
	return is_printed
}
