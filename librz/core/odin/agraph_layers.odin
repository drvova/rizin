// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The first half of the layout of an ASCII graph: the nodes are distributed to layers, so that all
// edges lead to a later layer, and each layer is ordered to have few crossing edges.
package rz_core

import "core:c"
import util "rz:util/odin"

@(private)
Graph_Layer :: struct {
	nodes:  []^Ascii_Node,
	height: c.int,
	width:  c.int,
	// The rows or columns for edges in front of the layer
	gap:    c.int,
}

// An edge which is reversed while the graph is laid out
@(private)
Back_Edge :: struct {
	from, to:    ^Ascii_Node,
	data:        Ascii_Edge,
	// False for self loops and if the nodes are connected in both directions
	is_reversed: bool,
}

// A copy of an edge between nodes which are not in adjacent layers
@(private = "file")
Long_Edge :: struct {
	from, to: ^Ascii_Node,
	data:     Ascii_Edge,
}

@(private = "file")
SWEEP_LIMIT :: 4095

// A layout with more dummy nodes needs more than half a GiB and practically never ends.
@(private)
MAX_DUMMY_NODES :: 1 << 20

@(private)
new_array :: proc "contextless" ($T: typeid, count: int) -> []T {
	return ([^]T)(util.calloc(c.size_t(max(count, 1)), size_of(T)))[:count]
}

@(private)
free_array :: #force_inline proc "contextless" (array: []$T) {
	util.free(raw_data(array))
}

@(private = "file")
compare_back_edges :: proc "c" (a, b: ^util.Graph_Edge, _: rawptr) -> c.int {
	return compare_out_edges(a, b, nil)
}

// Reverses edges until there is no cycle. The caller owns the result.
@(private)
remove_cycles :: proc "contextless" (graph: ^Ascii_Graph) -> []Back_Edge {
	found := util.rz_graph_find_back_edges(graph.graph, compare_back_edges, nil)
	defer util.rz_list_free(found)
	back_edges := new_array(Back_Edge, list_length(found))
	node := found.head if found != nil else nil
	for &back_edge in back_edges {
		edge := next_list_value(&node, ^util.Graph_Edge) or_break
		back_edge = {ascii_node(edge.from), ascii_node(edge.to), edge_data(edge), false}
	}
	for &edge in back_edges {
		util.rz_graph_del_edge(graph.graph, edge.from.gnode, edge.to.gnode)
		if edge.from != edge.to {
			edge.is_reversed = add_edge_with_data(graph, edge.to.gnode, edge.from.gnode, edge.data)
		}
	}
	return back_edges
}

// The layer of a node is the length of the longest path to it. A node is visited when the layer of
// all nodes in front of it is final.
@(private)
assign_layers :: proc "contextless" (graph: ^Ascii_Graph) {
	node_count := len(util.graph_nodes(graph.graph))
	remaining := new_array(c.int, node_count)
	defer free_array(remaining)
	queue := new_array(^Ascii_Node, node_count)
	defer free_array(queue)
	tail := 0

	index: int
	for node in next_ascii_node(graph, &index) {
		node.layer = 0
		degree := in_degree(graph, node)
		remaining[node.gnode.vec_id] = degree
		if degree == 0 {
			queue[tail] = node
			tail += 1
		}
	}
	for head := 0; head < tail; head += 1 {
		node := queue[head]
		cursor := edges_of(graph, node, .Out)
		for edge in next_edge(&cursor) {
			target := ascii_node(edge.to)
			target.layer = max(target.layer, node.layer + 1)
			remaining[edge.to.vec_id] -= 1
			if remaining[edge.to.vec_id] == 0 {
				queue[tail] = target
				tail += 1
			}
		}
	}
}

@(private = "file")
find_long_edges :: proc "contextless" (graph: ^Ascii_Graph) -> (long_edges: util.Vector) {
	util.rz_vector_init(&long_edges, size_of(Long_Edge), nil, nil)
	index: int
	for node in next_ascii_node(graph, &index) {
		cursor := edges_of(graph, node, .Out)
		for edge in next_edge(&cursor) {
			target := ascii_node(edge.to)
			if abs(node.layer - target.layer) > 1 {
				util.rz_vector_push(&long_edges, &Long_Edge{node, target, edge_data(edge)})
			}
		}
	}
	return
}

@(private = "file")
is_reversal :: proc "contextless" (back_edges: []Back_Edge, edge: Long_Edge) -> bool {
	for back_edge in back_edges {
		if back_edge.from == edge.to && back_edge.to == edge.from {
			return true
		}
	}
	return false
}

// The number of nodes which create_dummy_nodes() is going to add
@(private)
count_dummy_nodes :: proc "contextless" (graph: ^Ascii_Graph) -> (count: u64) {
	if !graph.dummy {
		return
	}
	index: int
	for node in next_ascii_node(graph, &index) {
		cursor := edges_of(graph, node, .Out)
		for edge in next_edge(&cursor) {
			count += u64(max(abs(node.layer - ascii_node(edge.to).layer) - 1, 0))
		}
	}
	return
}

// Splits the edges over several layers with a dummy node in each layer between.
@(private)
create_dummy_nodes :: proc "contextless" (graph: ^Ascii_Graph, back_edges: []Back_Edge) {
	if !graph.dummy {
		return
	}
	long_edges := find_long_edges(graph)
	defer util.rz_vector_fini(&long_edges)
	for edge in elements_of(&long_edges, Long_Edge) {
		is_reversed := is_reversal(back_edges, edge)
		util.rz_graph_del_edge(graph.graph, edge.from.gnode, edge.to.gnode)
		previous := edge.from
		for layer in edge.from.layer + 1 ..< edge.to.layer {
			dummy := rz_agraph_add_node(graph, nil, nil)
			if dummy == nil {
				return
			}
			graph.has_dummy_nodes = true
			dummy.is_dummy = 1
			dummy.is_reversed = c.int(is_reversed)
			dummy.layer = layer
			dummy.w = 1
			// The first part has the data of the whole edge, remove_dummy_nodes() reads it
			if previous == edge.from {
				add_edge_with_data(graph, previous.gnode, dummy.gnode, edge.data)
			} else {
				add_new_edge(graph, previous.gnode, dummy.gnode, kind = edge.data.kind)
			}
			previous = dummy
		}
		add_new_edge(graph, previous.gnode, edge.to.gnode, kind = edge.data.kind)
	}
}

// Replaces the dummy nodes of the last layout by the edges which they stand for. The layout leaves
// them in the graph because they are needed to draw it, but everything else has to see the graph of
// the user.
@(private)
remove_dummy_nodes :: proc "contextless" (graph: ^Ascii_Graph) {
	if !graph.has_dummy_nodes {
		return
	}
	graph.has_dummy_nodes = false
	graph.need_set_layout = true
	long_edges: util.Vector
	util.rz_vector_init(&long_edges, size_of(Long_Edge), nil, nil)
	defer util.rz_vector_fini(&long_edges)
	index: int
	for node in next_ascii_node(graph, &index) {
		if node.is_dummy != 0 {
			continue
		}
		cursor := edges_of(graph, node, .Out)
		for edge in next_edge(&cursor) {
			next := ascii_node(edge.to)
			target := skip_dummies(graph, next, .Out)
			if target != nil && target != next {
				util.rz_vector_push(&long_edges, &Long_Edge{node, target, edge_data(edge)})
			}
		}
	}

	if graph.update_seek_on != nil && graph.update_seek_on.is_dummy != 0 {
		graph.update_seek_on = nil
	}
	list_node := graph.dummy_nodes.head
	for list_node != nil {
		current := list_node
		node := next_list_value(&list_node, ^Ascii_Node) or_break
		if node.is_dummy != 0 {
			if node.gnode != nil {
				util.rz_graph_del_node(graph.graph, node.gnode)
			}
			util.rz_list_delete(graph.dummy_nodes, current)
		}
	}
	for edge in elements_of(&long_edges, Long_Edge) {
		add_edge_with_data(graph, edge.from.gnode, edge.to.gnode, edge.data)
	}
}

// The nodes of all layers in one array, in the order of the graph. There is at least one layer.
// Released with free_layers().
@(private)
create_layers :: proc "contextless" (graph: ^Ascii_Graph) -> []Graph_Layer {
	last_layer: c.int
	count: int
	index: int
	for node in next_ascii_node(graph, &index) {
		last_layer = max(last_layer, node.layer)
		count += 1
	}
	graph.n_layers = c.uint(last_layer) + 1
	layers := new_array(Graph_Layer, int(graph.n_layers))
	sizes := new_array(int, len(layers))
	defer free_array(sizes)
	index = 0
	for node in next_ascii_node(graph, &index) {
		sizes[node.layer] += 1
	}
	unused := new_array(^Ascii_Node, count)
	for &layer, number in layers {
		layer.nodes, unused = unused[:sizes[number]], unused[sizes[number]:]
		sizes[number] = 0
	}
	index = 0
	for node in next_ascii_node(graph, &index) {
		position := &sizes[node.layer]
		layers[node.layer].nodes[position^] = node
		node.pos_in_layer = c.int(position^)
		position^ += 1
	}
	return layers
}

@(private)
free_layers :: proc "contextless" (layers: []Graph_Layer) {
	free_array(layers[0].nodes)
	free_array(layers)
}

// The neighbors of each node in one direction, indexed by Graph_Node.vec_id. The parts refer to one
// array.
@(private)
Neighbor_Table :: struct {
	nodes: []^Ascii_Node,
	parts: [][]^Ascii_Node,
}

// The order is the one of the edges. If is_adjacent, only neighbors in the layer in front of the
// node or behind it are in the table.
@(private)
create_neighbor_table :: proc "contextless" (
	graph: ^Ascii_Graph,
	direction: util.Graph_Direction,
	is_adjacent: bool,
) -> (
	table: Neighbor_Table,
) {
	table.parts = new_array([]^Ascii_Node, len(util.graph_nodes(graph.graph)))
	table.nodes = new_array(^Ascii_Node, int(util.rz_graph_get_n_edges(graph.graph)))
	unused := table.nodes
	index: int
	for node in next_ascii_node(graph, &index) {
		edges := collect_edges(graph, node, direction, true)
		count := 0
		for edge in pointers_of(&edges, ^util.Graph_Edge) {
			neighbor := ascii_node(edge.to if direction == .Out else edge.from)
			if !is_adjacent || abs(node.layer - neighbor.layer) == 1 {
				unused[count] = neighbor
				count += 1
			}
		}
		util.rz_pvector_fini(&edges)
		table.parts[node.gnode.vec_id], unused = unused[:count], unused[count:]
	}
	return
}

@(private)
free_neighbor_table :: proc "contextless" (table: Neighbor_Table) {
	free_array(table.nodes)
	free_array(table.parts)
}

@(private)
neighbors_in :: #force_inline proc "contextless" (table: Neighbor_Table, node: ^Ascii_Node) -> []^Ascii_Node {
	return table.parts[node.gnode.vec_id]
}

// The neighbors are nearly sorted from the last sweep.
@(private = "file")
sort_by_position :: proc "contextless" (nodes: []^Ascii_Node) {
	for i in 1 ..< len(nodes) {
		node := nodes[i]
		position := i
		for position > 0 && nodes[position - 1].pos_in_layer > node.pos_in_layer {
			nodes[position] = nodes[position - 1]
			position -= 1
		}
		nodes[position] = node
	}
}

// Whether the edges of two adjacent nodes cross less often if the nodes are swapped. Both lists of
// neighbors are sorted by the position.
@(private = "file")
is_swap_better :: proc "contextless" (left, right: []^Ascii_Node) -> bool {
	// The pairs of edges which cross now, and those which would cross after the swap
	crossings, swapped: int
	smaller, not_greater: int
	for node in left {
		for smaller < len(right) && right[smaller].pos_in_layer < node.pos_in_layer {
			smaller += 1
		}
		for not_greater < len(right) && right[not_greater].pos_in_layer <= node.pos_in_layer {
			not_greater += 1
		}
		crossings += smaller
		swapped += len(right) - not_greater
	}
	return crossings > swapped
}

// Returns whether the order of the layer has changed.
@(private = "file")
order_layer :: proc "contextless" (layer: Graph_Layer, neighbors: Neighbor_Table) -> (is_changed: bool) {
	for node in layer.nodes {
		sort_by_position(neighbors_in(neighbors, node))
	}
	for i in 1 ..< len(layer.nodes) {
		left, right := layer.nodes[i - 1], layer.nodes[i]
		if is_swap_better(neighbors_in(neighbors, left), neighbors_in(neighbors, right)) {
			layer.nodes[i - 1], layer.nodes[i] = right, left
			is_changed = true
		}
	}
	for node, position in layer.nodes {
		node.pos_in_layer = c.int(position)
	}
	return
}

// Orders the layers downwards by the layer in front of each, then upwards by the one behind it. The order
// is only for a better look, so an interruption ends the sweeps, but not the layout.
@(private)
minimize_crossings :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	above := create_neighbor_table(graph, .In, true)
	defer free_neighbor_table(above)
	for _ in 0 ..= SWEEP_LIMIT {
		is_changed := false
		for layer in layers {
			is_changed |= order_layer(layer, above)
		}
		if !is_changed || util.rz_interrupt_is_breaked(graph.intr) {
			break
		}
	}
	// Without dummy nodes, edges lead to any of the later layers
	below := create_neighbor_table(graph, .Out, false)
	defer free_neighbor_table(below)
	for _ in 0 ..= SWEEP_LIMIT {
		is_changed := false
		#reverse for layer in layers {
			is_changed |= order_layer(layer, below)
		}
		if !is_changed || util.rz_interrupt_is_breaked(graph.intr) {
			break
		}
	}
}
