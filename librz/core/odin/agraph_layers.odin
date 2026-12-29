// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// The first half of the layout of an ASCII graph: the nodes are distributed to layers, so that all
// edges lead to a later layer, and each layer is ordered to have few crossing edges.
package rz_core

import "core:c"
import "core:c/libc"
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

// The state of the sweeps which order the layers. A node is an index: the place in all layers one after
// another before the first sweep. The neighbors decide the order of a layer, and the dependents of a node
// are those which have it as neighbor. Both are stored one node after another, and the entries of a node
// start at first_neighbor[node] and end at first_neighbor[node + 1].
@(private = "file")
Crossing_Sweep :: struct {
	nodes:           []^Ascii_Node,
	// The nodes in the current order of their layers
	order:           []u32,
	// The position of each node in its layer
	positions:       []u32,
	// For each node the place of the first node of its layer
	starts:          []u32,
	neighbors:       []u32,
	first_neighbor:  []u32,
	dependents:      []u32,
	first_dependent: []u32,
	// For nodes with a neighbor which moved since they were sorted by position
	is_unsorted:     []bool,
	// For each place whether the node there has to be compared with the next one, 1 or 0
	unchecked:       []u8,
}

@(private = "file")
begin_sweep :: proc "contextless" (layers: []Graph_Layer, table: Neighbor_Table) -> (sweep: Crossing_Sweep) {
	layer_starts := new_array(u32, len(layers))
	defer free_array(layer_starts)
	count := 0
	for layer, number in layers {
		layer_starts[number] = u32(count)
		count += len(layer.nodes)
	}
	sweep.nodes = new_array(^Ascii_Node, count)
	sweep.order = new_array(u32, count)
	sweep.positions = new_array(u32, count)
	sweep.starts = new_array(u32, count)
	sweep.is_unsorted = new_array(bool, count)
	sweep.unchecked = new_array(u8, count)
	sweep.neighbors = new_array(u32, len(table.nodes))
	sweep.first_neighbor = new_array(u32, count + 1)
	sweep.dependents = new_array(u32, len(table.nodes))
	sweep.first_dependent = new_array(u32, count + 2)
	id := 0
	for layer, number in layers {
		for node, position in layer.nodes {
			sweep.nodes[id] = node
			sweep.order[id] = u32(id)
			sweep.positions[id] = u32(position)
			sweep.starts[id] = layer_starts[number]
			sweep.is_unsorted[id] = true
			sweep.unchecked[id] = 1
			id += 1
		}
	}
	end: u32
	for node, index in sweep.nodes {
		sweep.first_neighbor[index] = end
		for neighbor in neighbors_in(table, node) {
			neighbor_id := layer_starts[neighbor.layer] + u32(neighbor.pos_in_layer)
			sweep.neighbors[end] = neighbor_id
			sweep.first_dependent[neighbor_id + 2] += 1
			end += 1
		}
	}
	sweep.first_neighbor[count] = end

	// first_dependent[node + 1] is the place for the next dependent of the node until all are stored
	for index in 2 ..< len(sweep.first_dependent) {
		sweep.first_dependent[index] += sweep.first_dependent[index - 1]
	}
	for index in 0 ..< count {
		for neighbor in sweep.neighbors[sweep.first_neighbor[index]:sweep.first_neighbor[index + 1]] {
			sweep.dependents[sweep.first_dependent[neighbor + 1]] = u32(index)
			sweep.first_dependent[neighbor + 1] += 1
		}
	}
	return
}

// Sets the order of the layers and releases the sweep.
@(private = "file")
end_sweep :: proc "contextless" (sweep: Crossing_Sweep, layers: []Graph_Layer) {
	place := 0
	for layer in layers {
		for &node, position in layer.nodes {
			node = sweep.nodes[sweep.order[place]]
			node.pos_in_layer = c.int(position)
			place += 1
		}
	}
	free_array(sweep.nodes)
	free_array(sweep.order)
	free_array(sweep.positions)
	free_array(sweep.starts)
	free_array(sweep.neighbors)
	free_array(sweep.first_neighbor)
	free_array(sweep.dependents)
	free_array(sweep.first_dependent)
	free_array(sweep.is_unsorted)
	free_array(sweep.unchecked)
}

// The neighbors of a node by their position. They are nearly sorted from the last sweep.
@(private = "file")
sorted_neighbors :: proc "contextless" (sweep: ^Crossing_Sweep, id: u32) -> []u32 {
	nodes := sweep.neighbors[sweep.first_neighbor[id]:sweep.first_neighbor[id + 1]]
	if !sweep.is_unsorted[id] {
		return nodes
	}
	sweep.is_unsorted[id] = false
	for i in 1 ..< len(nodes) {
		node := nodes[i]
		place := i
		for place > 0 && sweep.positions[nodes[place - 1]] > sweep.positions[node] {
			nodes[place] = nodes[place - 1]
			place -= 1
		}
		nodes[place] = node
	}
	return nodes
}

// Whether the edges of two adjacent nodes cross less often if the nodes are swapped.
@(private = "file")
is_swap_better :: proc "contextless" (sweep: ^Crossing_Sweep, left_id, right_id: u32) -> bool {
	left, right := sorted_neighbors(sweep, left_id), sorted_neighbors(sweep, right_id)
	if len(left) == 1 && len(right) == 1 {
		return sweep.positions[left[0]] > sweep.positions[right[0]]
	}
	// The pairs of edges which cross now, and those which would cross after the swap
	crossings, swapped: int
	smaller, not_greater: int
	for node in left {
		position := sweep.positions[node]
		for smaller < len(right) && sweep.positions[right[smaller]] < position {
			smaller += 1
		}
		for not_greater < len(right) && sweep.positions[right[not_greater]] <= position {
			not_greater += 1
		}
		crossings += smaller
		swapped += len(right) - not_greater
	}
	return crossings > swapped
}

// Compares the adjacent nodes of a layer from the first to the last one and swaps them if that is better.
// Only those are compared which were not adjacent before or which have a neighbor that moved: all others
// would stay as they are. start is the place of the first node. Returns whether the order has changed.
@(private = "file")
order_layer :: proc "contextless" (sweep: ^Crossing_Sweep, start, count: int) -> bool {
	order := sweep.order[start:start + count]
	unchecked := sweep.unchecked[start:start + count]
	first_moved, last_moved := -1, -1
	for i := 0; i < count - 1; i += 1 {
		if unchecked[i] == 0 {
			next := libc.memchr(&unchecked[i], 1, c.size_t(count - 1 - i))
			if next == nil {
				break
			}
			i = int(uintptr(next) - uintptr(raw_data(unchecked)))
		}
		unchecked[i] = 0
		left, right := order[i], order[i + 1]
		if !is_swap_better(sweep, left, right) {
			continue
		}
		order[i], order[i + 1] = right, left
		unchecked[i + 1] = 1
		if i > 0 {
			unchecked[i - 1] = 1
		}
		if first_moved < 0 {
			first_moved = i
		}
		last_moved = i + 1
	}
	if first_moved < 0 {
		return false
	}
	for id, index in order[first_moved:last_moved + 1] {
		position := u32(first_moved + index)
		if sweep.positions[id] == position {
			continue
		}
		sweep.positions[id] = position
		for dependent in sweep.dependents[sweep.first_dependent[id]:sweep.first_dependent[id + 1]] {
			place := sweep.starts[dependent] + sweep.positions[dependent]
			sweep.is_unsorted[dependent] = true
			sweep.unchecked[place] = 1
			if sweep.positions[dependent] > 0 {
				sweep.unchecked[place - 1] = 1
			}
		}
	}
	return true
}

// Orders the layers downwards by the layer in front of each, then upwards by the one behind it. The order
// is only for a better look, so an interruption ends the sweeps, but not the layout.
@(private)
minimize_crossings :: proc "contextless" (graph: ^Ascii_Graph, layers: []Graph_Layer) {
	above := create_neighbor_table(graph, .In, true)
	defer free_neighbor_table(above)
	down := begin_sweep(layers, above)
	for _ in 0 ..= SWEEP_LIMIT {
		is_changed := false
		start := 0
		for layer in layers {
			is_changed |= order_layer(&down, start, len(layer.nodes))
			start += len(layer.nodes)
		}
		if !is_changed || util.rz_interrupt_is_breaked(graph.intr) {
			break
		}
	}
	end_sweep(down, layers)
	// Without dummy nodes, edges lead to any of the later layers
	below := create_neighbor_table(graph, .Out, false)
	defer free_neighbor_table(below)
	up := begin_sweep(layers, below)
	for _ in 0 ..= SWEEP_LIMIT {
		is_changed := false
		start := len(up.nodes)
		#reverse for layer in layers {
			start -= len(layer.nodes)
			is_changed |= order_layer(&up, start, len(layer.nodes))
		}
		if !is_changed || util.rz_interrupt_is_breaked(graph.intr) {
			break
		}
	}
	end_sweep(up, layers)
}
