// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// Draws the edges of an ASCII graph.
package rz_core

import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

// What is drawn of a layer. The extent is the one across the direction of the graph.
@(private = "file")
Layer_Lanes :: struct {
	is_used:         bool,
	start:           c.int,
	end:             c.int,
	edge_count:      c.int,
	back_edge_count: c.int,
}

// An edge to a layer which is not behind the one of the source, drawn after all others
@(private = "file")
Drawn_Back_Edge :: struct {
	x, y, x2, y2: c.int,
	bend:         c.int,
	from_layer:   int,
	to_layer:     int,
	style:        cons.Canvas_Line_Style,
}

@(private = "file")
Edge_Drawing :: struct {
	graph:       ^Ascii_Graph,
	is_vertical: bool,
	// By the number of the layer + 1, as nodes which were not laid out are in layer -1
	lanes:       []Layer_Lanes,
	// Of Drawn_Back_Edge
	back_edges:  util.Vector,
	// For all dummy nodes, by the number of the node in the graph
	starts:      []Long_Edge_Start,
}

// Where the edge starts which a dummy node belongs to
@(private = "file")
Long_Edge_Start :: struct {
	// The node in front of all dummy nodes of the edge, nil if there is none
	source: ^Ascii_Node,
	// The first dummy node
	first:  ^Ascii_Node,
}

// The part of an edge between a node and a neighbor
@(private = "file")
Edge_Part :: struct {
	from, to:      ^Ascii_Node,
	// The index among the neighbors in the order in which they are drawn
	index:         int,
	out_slot:      c.int,
	in_slot:       c.int,
	// The outgoing edges of from
	sibling_count: c.int,
	style:         cons.Canvas_Line_Style,
}

// The lowest and rightmost node comes first.
@(private = "file")
compare_positions :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	left, right := (^Ascii_Node)(a), (^Ascii_Node)(b)
	switch {
	case left.y != right.y:
		return -1 if left.y > right.y else 1
	case left.x != right.x:
		return -1 if left.x > right.x else 1
	}
	return compare_addresses(left.gnode.vec_id, right.gnode.vec_id)
}

// By the age of the nodes to which the edges lead
@(private = "file")
compare_targets :: proc "c" (a, b: rawptr, user: rawptr) -> c.int {
	graph := (^Ascii_Graph)(user)
	left, right := (^Ascii_Node)(a), (^Ascii_Node)(b)
	order := compare_addresses(
		skip_dummies(graph, left, .Out).gnode.vec_id,
		skip_dummies(graph, right, .Out).gnode.vec_id,
	)
	return order if order != 0 else compare_addresses(left.gnode.vec_id, right.gnode.vec_id)
}

// The neighbors behind a node in the order in which the edges leave it. The caller releases the
// vector with rz_pvector_fini().
@(private = "file")
collect_drawn_neighbors :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node) -> util.Pointer_Vector {
	neighbors := collect_edges(graph, node, .Out, !graph.is_callgraph)
	for &element in pointers_of(&neighbors, rawptr) {
		element = (^util.Graph_Edge)(element).to.data
	}
	if graph.is_callgraph && neighbors.v.len > 1 {
		util.rz_pvector_sort(&neighbors, compare_targets, graph)
	} else if !graph.is_callgraph && neighbors.v.len > 2 {
		util.rz_pvector_sort(&neighbors, compare_positions, nil)
	}
	return neighbors
}

// An edge has a dummy node in each layer which it passes, so to look for its start at each of them would
// need the square of its length. The caller owns the result.
@(private = "file")
find_long_edge_starts :: proc "contextless" (graph: ^Ascii_Graph) -> []Long_Edge_Start {
	starts := new_array(Long_Edge_Start, len(util.graph_nodes(graph.graph)))
	index: int
	for source in next_ascii_node(graph, &index) {
		if source.is_dummy != 0 {
			continue
		}
		cursor := edges_of(graph, source, .Out)
		for edge in next_edge(&cursor) {
			first := ascii_node(edge.to)
			node := first
			for node != nil && node.is_dummy != 0 && starts[node.gnode.vec_id].source == nil {
				starts[node.gnode.vec_id] = {source, first}
				node = first_neighbor(graph, node, .Out)
			}
		}
	}
	return starts
}

// The index at which the whole edge leaves its source, -1 for the only edge.
@(private = "file")
drawn_slot :: proc "contextless" (graph: ^Ascii_Graph, starts: []Long_Edge_Start, part: Edge_Part) -> c.int {
	if graph.is_callgraph {
		return 0
	}
	if part.from.is_dummy == 0 {
		return c.int(part.index) if part.sibling_count != 1 else -1
	}
	start := starts[part.from.gnode.vec_id]
	source, branch := start.source, start.first
	if source == nil {
		return 0
	}
	if out_degree(graph, source) == 1 {
		return -1
	}
	neighbors := collect_drawn_neighbors(graph, source)
	defer util.rz_pvector_fini(&neighbors)
	for neighbor, index in pointers_of(&neighbors, ^Ascii_Node) {
		if neighbor == branch {
			return c.int(index)
		}
	}
	return 0
}

@(private = "file")
line_style :: proc "contextless" (
	graph: ^Ascii_Graph,
	starts: []Long_Edge_Start,
	part: Edge_Part,
) -> cons.Canvas_Line_Style {
	source := part.from if part.from.is_dummy == 0 else starts[part.from.gnode.vec_id].source
	if graph.is_il || part.sibling_count > 2 || (source != nil && out_degree(graph, source) > 2) {
		return {color = cons.LINE_UNCJMP}
	}
	branch := part.out_slot
	if part.out_slot >= 0 && part.sibling_count > 1 {
		edge := util.rz_graph_find_edge(graph.graph, part.from.gnode, part.to.gnode)
		if kind := edge_data(edge).kind; kind != .Unknown {
			branch = c.int(kind)
		}
	}
	switch branch {
	case 0:
		return {color = cons.LINE_TRUE, dot_style = cons.DOT_STYLE_CONDITIONAL}
	case 1:
		return {color = cons.LINE_FALSE, dot_style = cons.DOT_STYLE_CONDITIONAL}
	case -1:
		return {color = cons.LINE_UNCJMP}
	}
	return {color = cons.LINE_NONE}
}

@(private = "file")
draw_vertical_part :: proc "contextless" (drawing: ^Edge_Drawing, part: Edge_Part) {
	graph, from, to := drawing.graph, part.from, part.to
	lanes := &drawing.lanes[from.layer + 1]
	style := part.style
	style.symbol = cons.LINE_NOSYM_VERT if !graph.hints || from.is_dummy != 0 else style.color
	if from.y + from.h > to.y {
		style.dot_style = cons.DOT_STYLE_BACKEDGE
	}

	x, y := from.x, from.y + from.h
	x2, y2 := to.x, to.y - 1
	out_offset := EDGES_X_INC + 2 * (part.out_slot + 1)
	if to.is_dummy == 0 {
		x2 += EDGES_X_INC + 2 * (part.in_slot + 1)
	}
	bend := lanes.edge_count
	is_centered := part.sibling_count > 2 && !graph.is_callgraph
	if is_centered {
		width := EDGES_X_INC + 2 * (part.sibling_count + 1)
		x += from.w / 2 + width / 2 - out_offset
		bend = part.sibling_count - part.out_slot if x2 < x else part.out_slot
	} else if from.is_dummy == 0 {
		x += out_offset
		// The first edge would cross the next one.
		if part.index == 0 && part.out_slot == 0 && x2 > x {
			x += 4
		}
	}
	if from.h < from.layer_height {
		cons.rz_cons_canvas_line(graph.cons, graph.can, x, y, x, y + from.layer_height - from.h, &style)
		y = from.y + from.layer_height
		style.symbol = cons.LINE_NOSYM_VERT
	}
	if y2 >= y {
		cons.rz_cons_canvas_line_square_defined(graph.cons, graph.can, x, y, x2, y2, &style, bend, 1)
	} else {
		add_back_edge(drawing, {x, y, x2, y2, bend, int(from.layer), int(to.layer), style})
	}
	if to.is_dummy != 0 {
		style.symbol = cons.LINE_NOSYM_VERT
		cons.rz_cons_canvas_line(graph.cons, graph.can, x2, y2, x2, to.y + to.h, &style)
	}
}

@(private = "file")
draw_horizontal_part :: proc "contextless" (drawing: ^Edge_Drawing, part: Edge_Part) {
	graph, from, to := drawing.graph, part.from, part.to
	lanes := &drawing.lanes[from.layer + 1]
	style := part.style
	style.symbol = cons.LINE_NOSYM_HORIZ if !graph.hints || from.is_dummy != 0 else style.color
	if from.x + from.w > to.x {
		style.dot_style = cons.DOT_STYLE_BACKEDGE
	}

	x, y := from.x + (from.w if graph.zoom > 0 else 1), from.y
	if from.is_dummy == 0 && graph.zoom > 0 {
		y += EDGES_X_INC + part.out_slot
	}
	x2, y2 := to.x - 1, to.y
	if to.is_dummy == 0 && graph.zoom > 0 {
		y2 += EDGES_X_INC + part.out_slot
	}
	if from.w < from.layer_width {
		end := from.x + from.layer_width
		cons.rz_cons_canvas_line_square_defined(graph.cons, graph.can, x, y, end, y, &style, 0, 0)
		x = end if graph.zoom > 1 else from.x + 1
		style.symbol = cons.LINE_NOSYM_HORIZ
	}
	if x2 >= x {
		cons.rz_cons_canvas_line_square_defined(
			graph.cons,
			graph.can,
			x,
			y,
			x2,
			y2,
			&style,
			lanes.edge_count,
			0,
		)
	} else {
		add_back_edge(drawing, {x, y, x2, y2, lanes.edge_count, int(from.layer), int(to.layer), style})
	}
	if to.is_dummy != 0 {
		style.symbol = cons.LINE_NOSYM_HORIZ
		cons.rz_cons_canvas_line_square_defined(
			graph.cons,
			graph.can,
			x2,
			y2,
			x2 + to.layer_width,
			y2,
			&style,
			0,
			0,
		)
	}
}

@(private = "file")
add_back_edge :: proc "contextless" (drawing: ^Edge_Drawing, edge: Drawn_Back_Edge) {
	copied := edge
	util.rz_vector_push(&drawing.back_edges, &copied)
}

@(private = "file")
draw_edges_of_node :: proc "contextless" (drawing: ^Edge_Drawing, node: ^Ascii_Node) {
	graph := drawing.graph
	lanes := &drawing.lanes[node.layer + 1]
	neighbors := collect_drawn_neighbors(graph, node)
	defer util.rz_pvector_fini(&neighbors)
	for neighbor, index in pointers_of(&neighbors, ^Ascii_Node) {
		part := Edge_Part {
			from          = node,
			to            = neighbor,
			index         = index,
			in_slot       = in_slot(graph, node, neighbor),
			sibling_count = c.int(neighbors.v.len),
		}
		part.out_slot = drawn_slot(graph, drawing.starts, part)
		part.style = line_style(graph, drawing.starts, part)
		if drawing.is_vertical {
			draw_vertical_part(drawing, part)
		} else {
			draw_horizontal_part(drawing, part)
		}
		if needs_lane(node, neighbor, drawing.is_vertical) {
			lanes.edge_count += 1
		}
	}
}

@(private = "file")
include_in_lanes :: proc "contextless" (drawing: ^Edge_Drawing, node: ^Ascii_Node) {
	start, length := node.x, node.w
	if drawing.graph.layout != 0 {
		start, length = node.y, node.h
	}
	lanes := &drawing.lanes[node.layer + 1]
	if !lanes.is_used {
		lanes.is_used = true
		lanes.start, lanes.end = start, start + length
	}
	lanes.start = min(lanes.start, start)
	lanes.end = max(lanes.end, start + length)
}

// Draws the edge around the layers which it passes, at the side where it is shorter, and widens them.
@(private = "file")
draw_back_edge :: proc "contextless" (drawing: ^Edge_Drawing, edge: ^Drawn_Back_Edge) {
	graph := drawing.graph
	target := &drawing.lanes[edge.to_layer + 1]
	target.back_edge_count += 1
	start, end := target.start, target.end
	// At least one layer behind the target is passed, also for an edge in the same layer.
	for lanes, index in drawing.lanes[edge.to_layer + 2:] {
		if !lanes.is_used {
			continue
		}
		start = min(start, lanes.start)
		end = max(end, lanes.end)
		if edge.to_layer + 1 + index >= edge.from_layer {
			break
		}
	}
	near, far := edge.x, edge.x2
	if graph.layout != 0 {
		near, far = edge.y, edge.y2
	}
	is_behind := (end - near) + (end - far) < (near - start) + (far - start)
	cons.rz_cons_canvas_line_back_edge(
		graph.cons,
		graph.can,
		edge.x,
		edge.y,
		edge.x2,
		edge.y2,
		&edge.style,
		edge.bend,
		end + 1 if is_behind else start - 1,
		target.back_edge_count,
		c.int(graph.layout == 0),
	)
	for &lanes in drawing.lanes[edge.to_layer + 1:max(edge.from_layer, edge.to_layer) + 2] {
		if is_behind {
			lanes.end = end + 1
		} else {
			lanes.start = start - 1
		}
	}
}

// Straight lines between the centers of the nodes
@(private = "file")
draw_simple_edges :: proc "contextless" (graph: ^Ascii_Graph) {
	style: cons.Canvas_Line_Style
	index: int
	for node in next_ascii_node(graph, &index) {
		edges := collect_edges(graph, node, .Out, true)
		defer util.rz_pvector_fini(&edges)
		for edge in pointers_of(&edges, ^util.Graph_Edge) {
			target := ascii_node(edge.to)
			x, y := node.x + node.w / 2, node.y + node.h
			x2 := target.x + target.w / 2
			cons.rz_cons_canvas_line(graph.cons, graph.can, x, y, x2, target.y, &style)
			if target.is_dummy != 0 {
				cons.rz_cons_canvas_line(graph.cons, graph.can, x2, target.y - 1, x2, target.y + target.h, &style)
			}
		}
	}
}

@(private = "file")
draw_square_edges :: proc "contextless" (graph: ^Ascii_Graph) {
	last_layer: c.int = -1
	index: int
	for node in next_ascii_node(graph, &index) {
		last_layer = max(last_layer, node.layer)
	}
	drawing := Edge_Drawing {
		graph       = graph,
		is_vertical = graph.layout != 1,
		lanes       = new_array(Layer_Lanes, int(last_layer) + 2),
		starts      = find_long_edge_starts(graph),
	}
	defer free_array(drawing.lanes)
	defer free_array(drawing.starts)
	util.rz_vector_init(&drawing.back_edges, size_of(Drawn_Back_Edge), nil, nil)
	defer util.rz_vector_fini(&drawing.back_edges)
	index = 0
	for node in next_ascii_node(graph, &index) {
		if util.rz_interrupt_is_breaked(graph.intr) {
			return
		}
		include_in_lanes(&drawing, node)
		draw_edges_of_node(&drawing, node)
	}
	for &edge in elements_of(&drawing.back_edges, Drawn_Back_Edge) {
		draw_back_edge(&drawing, &edge)
	}
}

@(private)
draw_edges :: proc "contextless" (graph: ^Ascii_Graph) {
	switch graph.edgemode {
	case 0:
	case 1:
		draw_simple_edges(graph)
	case:
		draw_square_edges(graph)
	}
}
