// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// Moves the current node, the canvas and the seek of the interactive graph.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Forwards is down, or right in the same row.
@(private)
Node_Order :: enum {
	Backwards,
	Forwards,
}

@(private = "file")
is_in_front :: proc "contextless" (node, other: ^Ascii_Node) -> bool {
	return node.y < other.y || node.y == other.y && node.x < other.x
}

// The node which follows in the order, without a node the first one. Starts again after the last node.
@(private)
find_next_node :: proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	order: Node_Order,
) -> (
	nearest: ^Ascii_Node,
) {
	index: int
	for other in next_ascii_node(graph, &index) {
		if order == .Forwards {
			if (node == nil || is_in_front(node, other)) && (nearest == nil || is_in_front(other, nearest)) {
				nearest = other
			}
		} else {
			if (node == nil || is_in_front(other, node)) && (nearest == nil || is_in_front(nearest, other)) {
				nearest = other
			}
		}
	}
	if nearest == nil && node != nil {
		return find_next_node(graph, nil, order)
	}
	return
}

@(private)
select_next_node :: proc "contextless" (graph: ^Ascii_Graph, order: Node_Order) {
	node := find_next_node(graph, current_node(graph), order)
	for node != nil && node.is_dummy != 0 {
		node = find_next_node(graph, node, order)
	}
	rz_agraph_set_curnode(graph, node)
	request_seek(graph, current_node(graph), false)
}

@(private)
follow_edge :: proc "contextless" (graph: ^Ascii_Graph, nth: int) {
	if node := current_node(graph); node != nil {
		edges := collect_edges(graph, node, .Out, true)
		defer util.rz_pvector_fini(&edges)
		if targets := pointers_of(&edges, ^util.Graph_Edge); nth < len(targets) {
			rz_agraph_set_curnode(graph, skip_dummies(graph, ascii_node(targets[nth].to), .Out))
		}
	}
	request_seek(graph, current_node(graph), false)
}

// The node or the first one with a title behind it. Can be nil.
@(private = "file")
titled_node :: proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	direction: util.Graph_Direction,
) -> ^Ascii_Node {
	node := node
	// Nodes without a title can be in a cycle.
	for _ in 0 ..= len(util.graph_nodes(graph.graph)) {
		if node == nil || !util.str_is_empty(node.title) {
			return node
		}
		node = first_neighbor(graph, node, direction)
	}
	return nil
}

@(private = "file")
read_index :: proc "contextless" (console: ^cons.Cons, count: c.int) -> (index: c.int, ok: bool) {
	switch {
	case count == 1:
		return 0, true
	case count < 10:
		key := cons.rz_cons_readchar(console)
		return key - '0', '0' <= key && key <= '9'
	}
	cons.rz_cons_show_cursor(console, 1)
	cons.rz_cons_enable_mouse(console, false)
	text := cons.rz_cons_input(console, "index> ")
	if text == nil {
		return
	}
	defer util.free(rawptr(text))
	index = libc.atoi(text)
	return index, index > 0 || ([^]u8)(text)[0] == '0'
}

// Lets the user select a neighbor of the current node.
@(private)
select_neighbor :: proc "contextless" (graph: ^Ascii_Graph, direction: util.Graph_Direction) {
	node := current_node(graph)
	if node == nil {
		return
	}
	edges := collect_edges(graph, node, direction, true)
	defer util.rz_pvector_fini(&edges)
	if edges.v.len == 0 {
		return
	}
	cons.rz_cons_gotoxy(graph.cons, 0, 2)
	print_line :: cons.rz_cons_printf
	print_line(graph.cons, "Output nodes:\n" if direction == .Out else "Input nodes:\n")
	neighbors: util.Pointer_Vector
	util.rz_pvector_init(&neighbors, nil)
	defer util.rz_pvector_fini(&neighbors)
	for edge in pointers_of(&edges, ^util.Graph_Edge) {
		neighbor := titled_node(graph, ascii_node(edge.to if direction == .Out else edge.from), direction)
		if neighbor != nil {
			print_line(graph.cons, "%d %s\n", c.int(neighbors.v.len), neighbor.title)
			push_pointer(&neighbors, neighbor)
		}
	}
	cons.rz_cons_flush(graph.cons)
	index, ok := read_index(graph.cons, c.int(edges.v.len))
	if ok && c.size_t(index) < neighbors.v.len {
		rz_agraph_set_curnode(graph, pointers_of(&neighbors, ^Ascii_Node)[index])
	}
	request_seek(graph, current_node(graph), false)
}

@(private)
Move_Direction :: enum {
	Left,
	Right,
	Up,
	Down,
}

@(private = "file")
offset_of_move :: proc "contextless" (direction: Move_Direction, distance: c.int) -> (x, y: c.int) {
	switch direction {
	case .Left:
		return -distance, 0
	case .Right:
		return distance, 0
	case .Up:
		return 0, -distance
	case .Down:
		return 0, distance
	}
	return
}

// Moves the current node, or the text of a minigraph.
@(private)
move_node :: proc "contextless" (view: ^Graph_View, direction: Move_Direction, distance: c.int) {
	graph := view.graph
	x, y := offset_of_move(direction, distance)
	is_horizontal := direction == .Left || direction == .Right
	switch {
	case is_mini_graph(graph):
		view.scroll = 0 if is_horizontal else view.scroll + y
	case graph.is_dis && !is_horizontal:
		rz_core_seek_opcode(view.core, y * 4, false)
	case:
		if node := current_node(graph); node != nil {
			node.x += x
			node.y += y
		}
	}
}

@(private)
move_canvas :: proc "contextless" (view: ^Graph_View, direction: Move_Direction, distance: c.int) {
	is_inverted := config.rz_config_get_i(view.core.config, "graph.invscroll") != 0
	x, y := offset_of_move(direction, -distance if is_inverted else distance)
	view.graph.can.sx -= x
	view.graph.can.sy -= y
}

// Called when the current node has changed.
@(private)
seek_to_node :: proc "c" (node: ^Ascii_Node, user: rawptr) {
	core := (^Core)(user)
	addr := core.offset
	if block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr); block != nil {
		addr = block.addr
	}
	title: Address_Title
	if util.strcmp(address_title(&title, addr), node.title) == 0 {
		return
	}
	command := util.rz_str_newf("s %s", node.title)
	rz_core_cmd0(core, command)
	util.free(rawptr(command))
}

// Reads one of the shortcuts which are shown behind the titles and at jumps.
@(private)
follow_shortcut :: proc "contextless" (graph: ^Ascii_Graph, core: ^Core) {
	console := graph.cons
	rows: c.int
	cons.rz_cons_get_size(console, &rows)
	cons.rz_cons_gotoxy(console, 0, rows)
	cons.rz_cons_clear_line(console, libc.stdout)
	cons.rz_cons_strcat(console, util.COLOR_RESET_ALL)
	cons.rz_cons_strcat(console, "[Fast goto call/jmp]> ")
	cons.rz_cons_flush(console)

	shortcut: [ASMQJMPS_LEN_LETTERS + 1]u8
	for &character in shortcut[:ASMQJMPS_LEN_LETTERS] {
		character = u8(cons.rz_cons_readchar(console))
		cons.rz_cons_printf(console, "%c", c.int(character))
		if character < 'A' || character > 'Z' {
			break
		}
	}
	cons.rz_cons_flush(console)

	addr := rz_core_get_asmqjmps(core, cstring(raw_data(&shortcut)))
	if addr == max(u64) {
		return
	}
	node := node_at_address(graph, addr)
	if node == nil {
		rz_core_seek_and_save(core, addr, false)
		return
	}
	rz_agraph_set_curnode(graph, node)
	rz_core_seek(core, addr, false)
	request_seek(graph, node, true)
}
