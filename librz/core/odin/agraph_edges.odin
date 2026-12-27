// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The edges of an ASCII graph and their order, on which the layout and the drawing depend.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private)
Ascii_Edge_Kind :: enum c.int {
	Unknown = -1,
	True    = 0,
	False   = 1,
}

// The data of the edges of Ascii_Graph.graph
@(private)
Ascii_Edge :: struct {
	// The position among the outgoing edges, or -1
	nth:            c.int,
	kind:           Ascii_Edge_Kind,
	creation_order: u64,
}

@(private)
DEFAULT_ASCII_EDGE :: Ascii_Edge {
	nth            = -1,
	kind           = .Unknown,
	creation_order = max(u64),
}

@(private)
ascii_node :: #force_inline proc "contextless" (graph_node: ^util.Graph_Node) -> ^Ascii_Node {
	return (^Ascii_Node)(graph_node.data) if graph_node != nil else nil
}

// Visits the nodes of a graph: `index: int; for node in next_ascii_node(graph, &index)`.
@(private)
next_ascii_node :: proc "contextless" (graph: ^Ascii_Graph, index: ^int) -> (node: ^Ascii_Node, ok: bool) {
	nodes := util.graph_nodes(graph.graph)
	for index^ < len(nodes) {
		graph_node := nodes[index^]
		index^ += 1
		if graph_node != nil {
			return (^Ascii_Node)(graph_node.data), true
		}
	}
	return
}

@(private)
edge_data :: #force_inline proc "contextless" (edge: ^util.Graph_Edge) -> Ascii_Edge {
	if edge == nil || edge.data == nil {
		return DEFAULT_ASCII_EDGE
	}
	return (^Ascii_Edge)(edge.data)^
}

@(private)
set_edge_kind :: proc "contextless" (graph: ^Ascii_Graph, from, to: ^Ascii_Node, kind: Ascii_Edge_Kind) {
	edge := util.rz_graph_find_edge(graph.graph, from.gnode, to.gnode)
	if edge != nil && edge.data != nil {
		(^Ascii_Edge)(edge.data).kind = kind
	}
}

@(private)
free_edge_data :: proc "c" (data: rawptr) {
	util.free(data)
}

// Returns false if the nodes are connected already.
@(private)
add_edge_with_data :: proc "contextless" (graph: ^Ascii_Graph, from, to: ^util.Graph_Node, data: Ascii_Edge) -> bool {
	copied := (^Ascii_Edge)(util.malloc(size_of(Ascii_Edge)))
	if copied == nil {
		return false
	}
	copied^ = data
	if util.rz_graph_add_edge(graph.graph, from, to, copied) != .Ok {
		return false
	}
	if data.creation_order != max(u64) {
		graph.next_edge_creation_order = max(graph.next_edge_creation_order, data.creation_order + 1)
	}
	return true
}

// Adds an edge behind all others.
@(private)
add_new_edge :: proc "contextless" (
	graph: ^Ascii_Graph,
	from, to: ^util.Graph_Node,
	nth: c.int = -1,
	kind: Ascii_Edge_Kind = .Unknown,
) {
	order := graph.next_edge_creation_order
	graph.next_edge_creation_order += 1
	add_edge_with_data(graph, from, to, {nth, kind, order})
}

// The outgoing edges with an explicit position come first. The last criterion makes the order total,
// because two edges of a node have different targets.
@(private)
compare_out_edges :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	left, right := (^util.Graph_Edge)(a), (^util.Graph_Edge)(b)
	left_data, right_data := edge_data(left), edge_data(right)
	left_is_placed, right_is_placed := left_data.nth >= 0, right_data.nth >= 0
	switch {
	case left_is_placed != right_is_placed:
		return -1 if left_is_placed else 1
	case left_is_placed && left_data.nth != right_data.nth:
		return -1 if left_data.nth < right_data.nth else 1
	case left_data.creation_order != right_data.creation_order:
		return -1 if left_data.creation_order < right_data.creation_order else 1
	}
	return compare_addresses(left.to.vec_id, right.to.vec_id)
}

// Edges from dummy nodes come behind the others, a self loop comes last.
@(private = "file")
compare_in_edges :: proc "c" (a, b: rawptr, _: rawptr) -> c.int {
	left, right := (^util.Graph_Edge)(a), (^util.Graph_Edge)(b)
	left_is_loop, right_is_loop := left.from == left.to, right.from == right.to
	if left_is_loop != right_is_loop {
		return 1 if left_is_loop else -1
	}
	left_node, right_node := ascii_node(left.from), ascii_node(right.from)
	if left_node.is_dummy != right_node.is_dummy {
		return 1 if left_node.is_dummy != 0 else -1
	}
	left_order, right_order := edge_data(left).creation_order, edge_data(right).creation_order
	if left_order != right_order {
		return -1 if left_order < right_order else 1
	}
	return compare_addresses(left.from.vec_id, right.from.vec_id)
}

// Visits the edges of a node: `cursor := graph_edges(graph, node, .Out); for edge in next_edge(&cursor)`.
// The loop has to run to its end, which releases the cursor.
@(private)
graph_edges :: proc "contextless" (
	graph: ^util.Graph,
	node: ^util.Graph_Node,
	direction: util.Graph_Direction,
) -> (
	cursor: util.Iterator,
) {
	if direction == .Out {
		util.rz_graph_out_edges(graph, node, &cursor)
	} else {
		util.rz_graph_in_edges(graph, node, &cursor)
	}
	return
}

@(private)
next_edge :: #force_inline proc "contextless" (cursor: ^util.Iterator) -> (edge: ^util.Graph_Edge, ok: bool) {
	// Not initialized if there is no edge
	if cursor.next == nil {
		return
	}
	edge = (^util.Graph_Edge)(util.rz_iterator_next(cursor))
	if edge == nil {
		util.rz_iterator_fini(cursor)
	}
	return edge, edge != nil
}

@(private)
edges_of :: #force_inline proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	direction: util.Graph_Direction,
) -> util.Iterator {
	return graph_edges(graph.graph, node.gnode, direction)
}

@(private)
out_degree :: #force_inline proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node) -> c.int {
	return c.int(util.rz_graph_out_degree(graph.graph, node.gnode))
}

@(private)
in_degree :: #force_inline proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node) -> c.int {
	return c.int(util.rz_graph_in_degree(graph.graph, node.gnode))
}

// The caller releases the vector with rz_pvector_fini(). It is not affected by changes of the graph,
// but the edges in it are.
@(private)
collect_edges :: proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	direction: util.Graph_Direction,
	is_sorted: bool,
) -> (
	edges: util.Pointer_Vector,
) {
	util.rz_pvector_init(&edges, nil)
	cursor := edges_of(graph, node, direction)
	for edge in next_edge(&cursor) {
		push_pointer(&edges, edge)
	}
	if is_sorted && edges.v.len > 1 {
		util.rz_pvector_sort(&edges, compare_out_edges if direction == .Out else compare_in_edges, nil)
	}
	return
}

// The neighbor of the first edge, or nil. A dummy node has only one neighbor in each direction.
@(private)
first_neighbor :: proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	direction: util.Graph_Direction,
) -> ^Ascii_Node {
	first: ^util.Graph_Edge
	cursor := edges_of(graph, node, direction)
	for edge in next_edge(&cursor) {
		is_before :=
			first == nil ||
			(compare_out_edges(edge, first, nil) if direction == .Out else compare_in_edges(edge, first, nil)) < 0
		if is_before {
			first = edge
		}
	}
	if first == nil {
		return nil
	}
	return ascii_node(first.to if direction == .Out else first.from)
}

// The node itself or the first one behind its dummy nodes. Can be nil.
@(private)
skip_dummies :: proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	direction: util.Graph_Direction,
) -> ^Ascii_Node {
	current := node
	for current != nil && current.is_dummy != 0 {
		current = first_neighbor(graph, current, direction)
	}
	return current
}

// The number of edges in front of the edge
@(private = "file")
rank_of_edge :: proc "contextless" (
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	edge: ^util.Graph_Edge,
	direction: util.Graph_Direction,
) -> (
	rank: c.int,
) {
	if edge == nil {
		return 0
	}
	cursor := edges_of(graph, node, direction)
	for other in next_edge(&cursor) {
		order := compare_out_edges(other, edge, nil) if direction == .Out else compare_in_edges(other, edge, nil)
		if order < 0 {
			rank += 1
		}
	}
	return
}

// The logical index of an edge among the outgoing edges of the source, -1 for its only edge. It does
// not depend on the positions of the nodes, in contrast to the index at which the edge is drawn.
@(private)
out_slot :: proc "contextless" (graph: ^Ascii_Graph, from, to: ^Ascii_Node) -> c.int {
	source, target := from, to
	for source.is_dummy != 0 {
		target = source
		source = first_neighbor(graph, source, .In)
	}
	if graph.is_callgraph {
		return 0
	}
	if out_degree(graph, source) == 1 {
		return -1
	}
	edge := util.rz_graph_find_edge(graph.graph, source.gnode, target.gnode)
	if nth := edge_data(edge).nth; nth >= 0 {
		return nth
	}
	return rank_of_edge(graph, source, edge, .Out)
}

// Same as out_slot() among the incoming edges of the target
@(private)
in_slot :: proc "contextless" (graph: ^Ascii_Graph, from, to: ^Ascii_Node) -> c.int {
	if graph.is_callgraph {
		return 0
	}
	if in_degree(graph, to) == 1 {
		return -1
	}
	edge := util.rz_graph_find_edge(graph.graph, from.gnode, to.gnode)
	return rank_of_edge(graph, to, edge, .In)
}
