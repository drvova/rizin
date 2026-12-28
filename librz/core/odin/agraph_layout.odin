// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The layout of an ASCII graph after K. Sugiyama: the graph is made acyclic, its nodes are distributed
// to layers and placed in them, and the cycles are restored.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private)
MARGIN_TEXT_X :: 2
@(private)
BORDER_WIDTH :: 2
@(private)
BORDER_HEIGHT :: 3
@(private)
MINIGRAPH_NODE_WIDTH :: 12
// The distance between an edge and the corner of a node. Mirrors RZ_EDGES_X_INC.
@(private)
EDGES_X_INC :: 4
@(private = "file")
VERTICAL_NODE_SPACING :: 2
@(private = "file")
MIN_NODE_WIDTH :: 12
@(private = "file")
FOLDED_NODE_WIDTH :: 16
@(private = "file")
MAX_SHORTCUT_WIDTH :: 12
// The rows or columns between two layers in addition to the gap
@(private = "file")
LAYER_SPACING :: 3

// A row or column which back edges need outside of the nodes. The elements of Ascii_Graph.edges.
@(private = "file")
Reserved_Line :: struct {
	is_row:   bool,
	position: c.int,
}

@(private)
is_mini_graph :: #force_inline proc "contextless" (graph: ^Ascii_Graph) -> bool {
	return graph.mode == AGRAPH_MODE_MINI
}

@(private = "file")
update_node_size :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node) {
	node.w = util.rz_str_bounds(node.body, &node.h)
	node.w = max(node.w, c.int(util.strlen(node.title)) + MARGIN_TEXT_X)
	node.w += BORDER_WIDTH * 2 + min(c.int(node.shortcut_w), MAX_SHORTCUT_WIDTH)
	node.h += BORDER_HEIGHT
	node.w = max(MIN_NODE_WIDTH, node.w * graph.zoom / 100)
	node.h = max(BORDER_HEIGHT, node.h * graph.zoom / 100)
	if graph.edgemode != 2 || graph.is_callgraph {
		return
	}
	// There has to be space for all edges.
	degree := max(out_degree(graph, node), in_degree(graph, node))
	if graph.layout == 0 {
		node.w = max(node.w, degree * 2 + 1 + EDGES_X_INC * 2)
	} else {
		node.h = max(node.h, degree + 1 + EDGES_X_INC)
	}
}

@(private)
update_node_sizes :: proc "contextless" (graph: ^Ascii_Graph) {
	index: int
	for node in next_ascii_node(graph, &index) {
		switch {
		case is_mini_graph(graph):
			node.w, node.h = MINIGRAPH_NODE_WIDTH, 1
		case bool(node.is_mini):
			node.w, node.h = FOLDED_NODE_WIDTH, 1
		case:
			update_node_size(graph, node)
		}
	}
}

@(private = "file")
update_layer_sizes :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	for &layer in layers {
		for node in layer.nodes {
			layer.width = max(layer.width, node.w)
			layer.height = max(layer.height, node.h)
		}
		for node in layer.nodes {
			if node.is_dummy != 0 && graph.layout == 0 {
				node.h = layer.height
			} else if node.is_dummy != 0 {
				node.w = layer.width
			}
			node.layer_height = layer.height
			node.layer_width = layer.width
		}
	}
}

// Deletes the dummy nodes of an edge which was reversed, but no node of the user.
@(private = "file")
delete_reversed_dummies :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer, from, to: ^Ascii_Node) {
	edges := collect_edges(graph, from, .Out, true)
	defer util.rz_pvector_fini(&edges)
	for edge in pointers_of(&edges, ^util.Graph_Edge) {
		node := ascii_node(edge.to)
		if skip_dummies(graph, node, .Out) != to {
			continue
		}
		for node != nil && node != to {
			next := first_neighbor(graph, node, .Out)
			layer := &layers[node.layer]
			for other, position in layer.nodes {
				if other == node {
					copy(layer.nodes[position:], layer.nodes[position + 1:])
					layer.nodes = layer.nodes[:len(layer.nodes) - 1]
					break
				}
			}
			util.rz_graph_del_node(graph.graph, node.gnode)
			node.gnode = nil
			node = next
		}
		return
	}
}

@(private = "file")
restore_back_edges :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer, back_edges: []Back_Edge) {
	for edge in back_edges {
		if edge.is_reversed {
			delete_reversed_dummies(graph, layers, edge.to, edge.from)
			delete_edge(graph, edge.to, edge.from)
		}
		add_edge_with_data(graph, edge.from.gnode, edge.to.gnode, edge.data)
	}
}

// Whether the edge needs a row or column of its own between the layers.
@(private)
needs_lane :: proc "contextless" (from, to: ^Ascii_Node, is_vertical: bool) -> bool {
	is_straight := from.x == to.x if is_vertical else from.y == to.y && from.h == to.h
	return !is_straight || to.layer <= from.layer || (from.is_dummy != 0) != (to.is_dummy != 0)
}

@(private = "file")
set_layer_gaps :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	layers[0].gap = 0
	for layer, number in layers {
		has_next := number + 1 < len(layers)
		if has_next {
			layers[number + 1].gap = 0
		}
		gap: c.int
		for node in layer.nodes {
			cursor := edges_of(graph, node, .Out)
			for edge in next_edge(&cursor) {
				target := ascii_node(edge.to)
				if !needs_lane(node, target, graph.layout == 0) {
					continue
				}
				gap += 1
				if target.layer <= node.layer {
					layers[target.layer].gap += 1
				}
			}
		}
		if has_next {
			layers[number + 1].gap += gap
		}
	}
}

@(private = "file")
set_vertical_coordinates :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	for layer in layers {
		for node in layer.nodes {
			node.x -= node.w / 2
		}
	}
	set_layer_gaps(graph, layers)
	y: c.int
	for layer, number in layers {
		y += layer.gap
		if number > 0 {
			y += layers[number - 1].height + LAYER_SPACING
		}
		for node in layer.nodes {
			node.y = y
		}
	}
}

@(private = "file")
set_horizontal_coordinates :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	for layer in layers {
		y: c.int = 1
		for node in layer.nodes {
			node.y = y
			y -= node.h + VERTICAL_NODE_SPACING
		}
	}
	set_layer_gaps(graph, layers)
	x: c.int = 2
	for layer, number in layers {
		x += layer.gap
		if number > 0 {
			x += layers[number - 1].width + LAYER_SPACING
		}
		for node in layer.nodes {
			node.x = x
		}
	}
}

@(private = "file")
Range :: struct {
	start, end: c.int,
}

@(private = "file")
range_of_layer :: proc "contextless" (graph: ^Ascii_Graph, layer: Graph_Layer) -> (range: Range) {
	for node, position in layer.nodes {
		start, length := node.x, node.w
		if graph.layout != 0 {
			start, length = node.y, node.h
		}
		if position == 0 {
			range = {start, start + length}
		}
		range.start = min(range.start, start)
		range.end = max(range.end, start + length)
	}
	return
}

@(private = "file")
reserve_line :: proc "contextless" (graph: ^Ascii_Graph, is_row: bool, position: c.int) {
	line := new_zeroed(Reserved_Line)
	if line != nil {
		line^ = {is_row, position}
		util.rz_list_append(graph.edges, line)
	}
}

// Reserves the shorter side of the layers between the nodes for a back edge, and moves the borders of
// these layers.
@(private = "file")
reserve_side :: proc "contextless" (graph: ^Ascii_Graph, ranges: []Range, from, to: ^Ascii_Node) {
	nth := out_slot(graph, from, to)
	start, end: c.int
	if graph.layout == 0 {
		offset := EDGES_X_INC + 2 * (nth + 1)
		start, end = from.x + offset, to.x + offset
		if nth == 0 && end > start {
			start += 4
		}
	} else {
		start, end = from.y + from.h / 2 + nth, to.y + to.h / 2 + nth
	}
	passed := ranges[to.layer:from.layer + 1]
	border := passed[0]
	for range in passed {
		border.start = min(border.start, range.start)
		border.end = max(border.end, range.end)
	}
	is_behind := (border.end - start) + (border.end - end) < (start - border.start) + (end - border.start)
	for &range in passed {
		if is_behind {
			range.end = border.end + 1
		} else {
			range.start = border.start - 1
		}
	}
	reserve_line(graph, graph.layout != 0, border.end + 1 if is_behind else border.start - 1)
}

@(private = "file")
reserve_back_edges :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	ranges := new_array(Range, len(layers))
	defer free_array(ranges)
	edges_to_first, edges_from_last: c.int
	for layer, number in layers {
		ranges[number] = range_of_layer(graph, layer)
		for node in layer.nodes {
			if node.is_dummy != 0 {
				continue
			}
			if number == 0 {
				edges_to_first += in_degree(graph, node)
			} else if number == len(layers) - 1 {
				edges_from_last += out_degree(graph, node)
			}
			edges := collect_edges(graph, node, .Out, true)
			for edge in pointers_of(&edges, ^util.Graph_Edge) {
				if target := ascii_node(edge.to); target.layer <= node.layer {
					reserve_side(graph, ranges, node, target)
				}
			}
			util.rz_pvector_fini(&edges)
		}
	}

	is_vertical := graph.layout == 0
	if edges_to_first != 0 {
		node := layers[0].nodes[0]
		reserve_line(graph, is_vertical, (node.y if is_vertical else node.x) - 1 - edges_to_first)
	}
	if edges_from_last != 0 {
		layer := layers[len(layers) - 1]
		node := layer.nodes[0]
		end := node.y + layer.height if is_vertical else node.x + layer.width
		reserve_line(graph, is_vertical, end + 2 + edges_from_last)
	}
}

// Sets the layer and the coordinates of all nodes. The dummy nodes stay in the graph. Returns false and
// keeps the graph as it is if a layout would need too much memory.
@(private)
set_layout :: proc "contextless" (graph: ^Ascii_Graph) -> bool {
	util.rz_list_free(graph.edges)
	graph.edges = util.rz_list_newf(free_edge_data)

	remove_dummy_nodes(graph)
	back_edges := remove_cycles(graph)
	defer free_array(back_edges)
	assign_layers(graph)
	if count := count_dummy_nodes(graph); count > MAX_DUMMY_NODES {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the graph is too large for a layout, its long edges need %llu dummy nodes. " +
			"Use another format, or graph.dummy=false in the interactive graph\n",
			count,
		)
		restore_back_edges(graph, nil, back_edges)
		return false
	}
	create_dummy_nodes(graph, back_edges)
	layers := create_layers(graph)
	first_node := layers[0].nodes
	defer {
		layers[0].nodes = first_node
		free_layers(layers)
	}
	minimize_crossings(graph, layers)
	update_layer_sizes(graph, layers)
	place_nodes(graph, layers)
	restore_back_edges(graph, layers, back_edges)
	if graph.layout == 1 {
		set_horizontal_coordinates(graph, layers)
	} else {
		set_vertical_coordinates(graph, layers)
	}
	reserve_back_edges(graph, layers)
	return true
}

@(export)
rz_agraph_compute_layout :: proc "c" (graph: ^Ascii_Graph) {
	if util.precondition(graph != nil) {
		set_layout(graph)
	}
}

@(private = "file")
Bounds :: struct {
	left, top, right, bottom: c.int,
}

@(private = "file")
include_reserved_lines :: proc "contextless" (graph: ^Ascii_Graph, bounds: ^Bounds) {
	if graph.edges == nil {
		return
	}
	list_node := graph.edges.head
	for line in next_list_value(&list_node, ^Reserved_Line) {
		if line.is_row {
			bounds.top = min(bounds.top, line.position)
			bounds.bottom = max(bounds.bottom, line.position + 1)
		} else {
			bounds.left = min(bounds.left, line.position)
			bounds.right = max(bounds.right, line.position + 1)
		}
	}
}

// The bounds of the graph with the lines in front of and behind the nodes
@(private = "file")
bounds_of_graph :: proc "contextless" (graph: ^Ascii_Graph) -> Bounds {
	bounds := Bounds{max(c.int), max(c.int), min(c.int), min(c.int)}
	top_node: ^Ascii_Node
	index: int
	for node in next_ascii_node(graph, &index) {
		bounds.left = min(bounds.left, node.x)
		bounds.right = max(bounds.right, node.x + node.w)
		if top := node.y - in_degree(graph, node) - 1; top < bounds.top {
			bounds.top = top
			top_node = node
		}
		bounds.bottom = max(bounds.bottom, node.y + node.h + out_degree(graph, node) + 2)
	}
	include_reserved_lines(graph, &bounds)
	if top_node != nil && in_degree(graph, top_node) > 0 {
		bounds.top -= 1
		bounds.bottom += 1
	}
	if top_node != nil && out_degree(graph, top_node) > 0 {
		bounds.bottom += 1
	}
	return bounds
}

@(private)
update_graph_size :: proc "contextless" (graph: ^Ascii_Graph) {
	bounds := bounds_of_graph(graph)
	if bounds.left != max(c.int) && bounds.top != max(c.int) {
		graph.x, graph.y = bounds.left, bounds.top
		graph.w = bounds.right - bounds.left
		if graph.title != nil {
			graph.w = max(graph.w, c.int(util.strlen(graph.title)))
		}
		graph.h = bounds.bottom - bounds.top
	} else {
		graph.x, graph.y, graph.w, graph.h = 0, 0, 0, 0
	}
	util.sdb_num_set(graph.db, "agraph.w", u64(graph.w))
	util.sdb_num_set(graph.db, "agraph.h", u64(graph.h))
	// The offsets which make all coordinates in the database positive
	util.sdb_num_set(graph.db, "agraph.delta_x", u64(max(0, -graph.x)))
	util.sdb_num_set(graph.db, "agraph.delta_y", u64(max(0, -graph.y)))
}

// Lays the graph out and writes the result to its database. Returns false if the graph is too large.
@(private)
lay_out_graph :: proc "contextless" (graph: ^Ascii_Graph) -> bool {
	set_layout(graph) or_return
	update_graph_size(graph)
	// Only agraph.delta_y says that y can be negative, scripts add it themselves.
	offset := max(0, -graph.x)
	index: int
	for node in next_ascii_node(graph, &index) {
		if node.is_dummy != 0 {
			continue
		}
		set_node_number :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node, field: cstring, value: c.int) {
			key: Node_Key
			util.sdb_num_set(graph.db, node_key(&key, node.title, field), u64(value))
		}
		set_node_number(graph, node, "x", node.x + offset)
		set_node_number(graph, node, "y", node.y + offset)
		set_node_number(graph, node, "w", node.w)
		set_node_number(graph, node, "h", node.h)
	}
	return true
}
