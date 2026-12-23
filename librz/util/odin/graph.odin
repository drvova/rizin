// SPDX-FileCopyrightText: 2025-2026 heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzGraphImplType in rz_graph.h.
Graph_Type :: enum c.int {
	List,
	Matrix,
}

// Mirrors RzGraphStatus.
Graph_Status :: enum c.int {
	Ok,
	Existed,
	Missing_Node,
	Missing_Edge,
	Updated,
	Not_Updated,
	Error,
}

Graph_Hash :: proc "c" (data: rawptr) -> u64
Graph_Data_Free :: proc "c" (data: rawptr)
Graph_Edge_Chooser :: proc "c" (edge: ^Graph_Edge, user: rawptr) -> c.bool
Graph_Edge_Formatter :: proc "c" (edge: ^Graph_Edge) -> cstring
Graph_Node_Formatter :: proc "c" (node: ^Graph_Node) -> cstring

// Mirrors struct rz_graph_node_t_new in graph_priv.h, which rz_core also uses.
Graph_Node :: struct {
	hash_id: u64,
	// Index in Graph.nodes. It is reused after the node is deleted.
	vec_id:  u64,
	data:    rawptr,
}

// Mirrors struct rz_graph_edge_t_new.
Graph_Edge :: struct {
	from: ^Graph_Node,
	to:   ^Graph_Node,
	data: rawptr,
}

// Mirrors struct rz_graph_impl_ops_t. The callbacks update edge_count only when
// they delete a node or several edges.
Graph_Operations :: struct {
	add_edge:      proc "c" (graph: ^Graph, from, to: ^Graph_Node, data: rawptr) -> Graph_Status,
	del_edge:      proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status,
	del_edges:     proc "c" (graph: ^Graph, choose: Graph_Edge_Chooser, user: rawptr) -> Graph_Status,
	has_edge:      proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status,
	find_edge:     proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> ^Graph_Edge,
	mem_usage:     proc "c" (graph: ^Graph) -> u64,
	get_out_edges: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool,
	get_in_edges:  proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool,
	add_node:      proc "c" (graph: ^Graph, node: ^Graph_Node) -> c.bool,
	del_node:      proc "c" (graph: ^Graph, node: ^Graph_Node) -> c.bool,
	fini:          proc "c" (backend: rawptr),
}

// Mirrors struct rz_graph_t_new.
Graph :: struct {
	node_count:     u64,
	edge_count:     u64,
	nodes_by_id:    ^HtUP,
	// Indices of deleted nodes in nodes, which are reused in the order of deletion.
	free_ids:       ^Vector,
	// Owns the nodes. Contains nil for deleted ones.
	nodes:          ^Pointer_Vector,
	operations:     ^Graph_Operations,
	backend:        rawptr,
	type:           Graph_Type,
	hash:           Graph_Hash,
	node_data_free: Graph_Data_Free,
	edge_data_free: Graph_Data_Free,
}

// test_graph_layout checks the C side of the same layout.
#assert(offset_of(Graph_Node, vec_id) == 8)
#assert(offset_of(Graph_Node, data) == 16)
#assert(offset_of(Graph_Edge, to) == size_of(rawptr))
#assert(offset_of(Graph_Edge, data) == 2 * size_of(rawptr))
#assert(size_of(Graph_Edge) == 3 * size_of(rawptr))
#assert(offset_of(Graph_Operations, find_edge) == 4 * size_of(rawptr))
#assert(offset_of(Graph_Operations, get_out_edges) == 6 * size_of(rawptr))
#assert(offset_of(Graph_Operations, fini) == 10 * size_of(rawptr))
#assert(size_of(Graph_Operations) == 11 * size_of(rawptr))
#assert(offset_of(Graph, nodes_by_id) == 16)
#assert(offset_of(Graph, free_ids) == 16 + size_of(rawptr))
#assert(offset_of(Graph, nodes) == 16 + 2 * size_of(rawptr))
#assert(offset_of(Graph, operations) == 16 + 3 * size_of(rawptr))
#assert(offset_of(Graph, backend) == 16 + 4 * size_of(rawptr))
#assert(offset_of(Graph, type) == 16 + 5 * size_of(rawptr))
#assert(offset_of(Graph, hash) == 16 + 6 * size_of(rawptr))
#assert(offset_of(Graph, node_data_free) == 16 + 7 * size_of(rawptr))
#assert(offset_of(Graph, edge_data_free) == 16 + 8 * size_of(rawptr))

@(private = "file")
hash_pointer :: proc "c" (data: rawptr) -> u64 {
	return u64(uintptr(data))
}

// The nodes including nil for deleted ones, indexed by Graph_Node.vec_id.
graph_nodes :: #force_inline proc "contextless" (graph: ^Graph) -> []^Graph_Node {
	return ([^]^Graph_Node)(graph.nodes.v.a)[:graph.nodes.v.len]
}

// Returns nil if there is not enough memory.
graph_edge_new :: proc "contextless" (from, to: ^Graph_Node, data: rawptr) -> ^Graph_Edge {
	edge := (^Graph_Edge)(malloc(size_of(Graph_Edge)))
	if edge != nil {
		edge^ = {from, to, data}
	}
	return edge
}

// Free data which could not be attached to an edge, because the caller has
// passed on its ownership.
graph_reject_edge_data :: proc "contextless" (graph: ^Graph, data: rawptr) {
	if graph.edge_data_free != nil {
		graph.edge_data_free(data)
	}
}

graph_free_edge :: proc "contextless" (graph: ^Graph, edge: ^Graph_Edge) {
	if graph.edge_data_free != nil && edge.data != nil {
		graph.edge_data_free(edge.data)
	}
	free(edge)
}

Graph_Direction :: enum {
	Out,
	In,
}

// The edges of a node in one direction. It is invalid after a change of the graph.
Graph_Edge_Cursor :: struct {
	// May contain nil.
	edges:  [^]^Graph_Edge,
	stride: int,
	index:  int,
	length: int,
}

graph_edge_cursor :: #force_inline proc "contextless" (
	graph: ^Graph,
	vec_id: u64,
	direction: Graph_Direction,
) -> Graph_Edge_Cursor {
	if graph.type == .List {
		return graph_list_cursor(graph, vec_id, direction)
	}
	return graph_matrix_cursor(graph, vec_id, direction)
}

graph_next_edge :: #force_inline proc "contextless" (cursor: ^Graph_Edge_Cursor) -> (edge: ^Graph_Edge, ok: bool) {
	for cursor.index < cursor.length {
		edge = cursor.edges[cursor.index * cursor.stride]
		cursor.index += 1
		if edge != nil {
			return edge, true
		}
	}
	return nil, false
}

@(private = "file")
neighbor :: #force_inline proc "contextless" (edge: ^Graph_Edge, direction: Graph_Direction) -> ^Graph_Node {
	return edge.to if direction == .Out else edge.from
}

// State of the exported iterators. The position is an index, so that the graph
// may change during the iteration.
@(private = "file")
Iteration :: struct {
	graph:     ^Graph,
	vec_id:    u64,
	index:     int,
	direction: Graph_Direction,
}

@(private = "file")
next_edge :: proc "c" (iterator: ^Iterator) -> rawptr {
	state := (^Iteration)(iterator.user)
	cursor := graph_edge_cursor(state.graph, state.vec_id, state.direction)
	cursor.index = state.index
	edge := graph_next_edge(&cursor) or_else nil
	state.index = cursor.index
	return edge
}

@(private = "file")
next_neighbor :: proc "c" (iterator: ^Iterator) -> rawptr {
	edge := (^Graph_Edge)(next_edge(iterator))
	return neighbor(edge, (^Iteration)(iterator.user).direction) if edge != nil else nil
}

@(private = "file")
next_node :: proc "c" (iterator: ^Iterator) -> rawptr {
	state := (^Iteration)(iterator.user)
	nodes := graph_nodes(state.graph)
	for state.index < len(nodes) {
		node := nodes[state.index]
		state.index += 1
		if node != nil {
			return node
		}
	}
	return nil
}

@(private = "file")
start_iteration :: proc "contextless" (iteration: Iteration, next: Iterator_Next, iterator: ^Iterator) -> bool {
	state := (^Iteration)(malloc(size_of(Iteration)))
	if state == nil {
		iterator^ = {}
		return false
	}
	state^ = iteration
	iterator^ = {
		user      = state,
		next      = next,
		free_user = free,
	}
	return true
}

// Fails without changing iterator if there are no edges, but only for lists.
@(private = "file")
iterate_edges :: proc "contextless" (
	graph: ^Graph,
	node: ^Graph_Node,
	direction: Graph_Direction,
	next: Iterator_Next,
	iterator: ^Iterator,
) -> bool {
	if graph.type == .List && graph_edge_cursor(graph, node.vec_id, direction).length == 0 {
		return false
	}
	return start_iteration({graph = graph, vec_id = node.vec_id, direction = direction}, next, iterator)
}

// Implementations of Graph_Operations which are shared by the backends.
graph_get_out_edges :: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool {
	return node != nil && iterate_edges(graph, node, .Out, next_edge, iterator)
}

graph_get_in_edges :: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool {
	return node != nil && iterate_edges(graph, node, .In, next_edge, iterator)
}

@(private = "file")
create_containers :: proc "contextless" (graph: ^Graph) -> bool {
	graph.nodes_by_id = ht_up_new(nil, nil)
	graph.free_ids = rz_vector_new(size_of(c.size_t), nil, nil)
	graph.nodes = rz_pvector_new(nil)
	return graph.nodes_by_id != nil && graph.free_ids != nil && graph.nodes != nil
}

@(private = "file")
free_containers :: proc "contextless" (graph: ^Graph) {
	ht_up_free(graph.nodes_by_id)
	rz_vector_free(graph.free_ids)
	rz_pvector_free(graph.nodes)
	graph.nodes_by_id = nil
	graph.free_ids = nil
	graph.nodes = nil
}

@(private = "file")
create_backend :: proc "contextless" (graph: ^Graph) -> bool {
	switch graph.type {
	case .List:
		graph.operations = &graph_list_operations
		graph.backend = graph_list_new()
	case .Matrix:
		graph.operations = &graph_matrix_operations
		graph.backend = graph_matrix_new()
	case:
		return false
	}
	return graph.backend != nil
}

// Free all nodes, edges and their data, the backend and the containers.
@(private = "file")
free_content :: proc "contextless" (graph: ^Graph) {
	nodes := graph_nodes(graph) if graph.nodes != nil else nil
	if graph.edge_data_free != nil && graph.backend != nil {
		for node in nodes {
			if node == nil {
				continue
			}
			edges := graph_edge_cursor(graph, node.vec_id, .Out)
			for edge in graph_next_edge(&edges) {
				if edge.data != nil {
					graph.edge_data_free(edge.data)
				}
			}
		}
	}
	if graph.backend != nil {
		graph.operations.fini(graph.backend)
		graph.backend = nil
	}
	for node in nodes {
		if node == nil {
			continue
		}
		if graph.node_data_free != nil && node.data != nil {
			graph.node_data_free(node.data)
		}
		free(node)
	}
	free_containers(graph)
}

// Create a graph whose nodes are identified by hash of their data, or by the
// data pointer if hash is nil. The graph owns the data for which there is a free
// function. Returns nil on failure.
@(export)
rz_graph_new :: proc "c" (type: Graph_Type, hash: Graph_Hash, node_free, edge_free: Graph_Data_Free) -> ^Graph {
	graph := (^Graph)(calloc(1, size_of(Graph)))
	if graph == nil {
		return nil
	}
	graph.type = type
	graph.hash = hash if hash != nil else hash_pointer
	graph.node_data_free = node_free
	graph.edge_data_free = edge_free
	if !create_containers(graph) || !create_backend(graph) {
		free_containers(graph)
		free(graph)
		return nil
	}
	return graph
}

@(export)
rz_graph_free :: proc "c" (graph: ^Graph) {
	if graph != nil {
		free_content(graph)
		free(graph)
	}
}

// Remove all nodes and edges.
@(export)
rz_graph_reset :: proc "c" (graph: ^Graph) {
	if !precondition(graph != nil) {
		return
	}
	free_content(graph)
	graph.node_count = 0
	graph.edge_count = 0
	if !create_containers(graph) || !create_backend(graph) {
		rz_log(#procedure, #file, #line, .Warn, nil, "Failed to reset, clear data only\n")
	}
}

@(export)
rz_graph_get_n_nodes :: proc "c" (graph: ^Graph) -> u64 {
	return graph.node_count if precondition(graph != nil) else 0
}

@(export)
rz_graph_get_n_edges :: proc "c" (graph: ^Graph) -> u64 {
	return graph.edge_count if precondition(graph != nil) else 0
}

@(export)
rz_graph_count_nodes :: proc "c" (graph: ^Graph) -> u64 {
	return graph.node_count if precondition(graph != nil) else 0
}

@(export)
rz_graph_count_edges :: proc "c" (graph: ^Graph) -> u64 {
	return graph.edge_count if precondition(graph != nil) else 0
}

// Returns INT_MAX if graph is nil.
@(export)
rz_graph_get_impl_type :: proc "c" (graph: ^Graph) -> Graph_Type {
	return graph.type if precondition(graph != nil) else Graph_Type(max(c.int))
}

// Returns the memory used by the matrix in bytes, or 0 for lists.
@(export)
rz_graph_mem_usage :: proc "c" (graph: ^Graph) -> u64 {
	if !precondition(graph != nil) || graph.operations.mem_usage == nil {
		return 0
	}
	return graph.operations.mem_usage(graph)
}

// Deprecated in rz_graph.h.
@(export)
rz_graph_get_node_vec :: proc "c" (graph: ^Graph) -> ^Pointer_Vector {
	return graph.nodes if precondition(graph != nil) else nil
}

@(export)
rz_graph_node_get_id :: proc "c" (node: ^Graph_Node) -> u64 {
	return node.hash_id if precondition(node != nil) else 0
}

// Deprecated in rz_graph.h.
@(export)
rz_graph_node_get_vec_id :: proc "c" (node: ^Graph_Node) -> u64 {
	return node.vec_id if precondition(node != nil) else 0
}

@(export)
rz_graph_node_get_data :: proc "c" (node: ^Graph_Node) -> rawptr {
	return node.data if precondition(node != nil) else nil
}

@(export)
rz_graph_node_get_data_mut :: proc "c" (node: ^Graph_Node) -> rawptr {
	return node.data if precondition(node != nil) else nil
}

// Does not free the previous data.
@(export)
rz_graph_edge_set_data :: proc "c" (edge: ^Graph_Edge, data: rawptr) {
	if precondition(edge != nil) {
		edge.data = data
	}
}

@(export)
rz_graph_edge_get_data :: proc "c" (edge: ^Graph_Edge) -> rawptr {
	return edge.data if precondition(edge != nil) else nil
}

@(export)
rz_graph_edge_get_data_mut :: proc "c" (edge: ^Graph_Edge) -> rawptr {
	return edge.data if precondition(edge != nil) else nil
}

@(export)
rz_graph_edge_get_from :: proc "c" (edge: ^Graph_Edge) -> ^Graph_Node {
	return edge.from if precondition(edge != nil) else nil
}

@(export)
rz_graph_edge_get_to :: proc "c" (edge: ^Graph_Edge) -> ^Graph_Node {
	return edge.to if precondition(edge != nil) else nil
}

// Add a node which owns data. If there is one with the same hash already, data is
// freed, unless it belongs to that node. The new or existing node is written to
// out, if that is not nil. On .Error, out is unchanged and data is not freed.
@(export)
rz_graph_add_node :: proc "c" (graph: ^Graph, data: rawptr, out: ^^Graph_Node) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	hash_id := graph.hash(data)
	node := (^Graph_Node)(malloc(size_of(Graph_Node)))
	if node == nil {
		return .Error
	}
	node^ = {
		hash_id = hash_id,
		data    = data,
	}

	if !ht_up_insert(graph.nodes_by_id, hash_id, node) {
		free(node)
		existing := (^Graph_Node)(ht_up_find(graph.nodes_by_id, hash_id, nil))
		if graph.node_data_free != nil && data != nil && (existing == nil || existing.data != data) {
			graph.node_data_free(data)
		}
		if out != nil {
			out^ = existing
		}
		return .Existed
	}

	// The backends rely on the length of nodes, so they are called last.
	is_reused := graph.free_ids.len > 0
	if is_reused {
		id: c.size_t
		rz_vector_pop_front(graph.free_ids, &id)
		node.vec_id = u64(id)
		graph_nodes(graph)[id] = node
	} else {
		node.vec_id = u64(graph.nodes.v.len)
		if rz_vector_push(&graph.nodes.v, &node) == nil {
			ht_up_delete(graph.nodes_by_id, hash_id)
			free(node)
			return .Error
		}
	}
	if !graph.operations.add_node(graph, node) {
		if is_reused {
			release_id(graph, node)
		} else {
			rz_vector_pop(&graph.nodes.v, nil)
		}
		ht_up_delete(graph.nodes_by_id, hash_id)
		free(node)
		return .Error
	}
	graph.node_count += 1
	if out != nil {
		out^ = node
	}
	return .Ok
}

@(private = "file")
release_id :: proc "contextless" (graph: ^Graph, node: ^Graph_Node) {
	id := c.size_t(node.vec_id)
	graph_nodes(graph)[id] = nil
	rz_vector_push(graph.free_ids, &id)
}

// Delete a node with its edges and all their data. Returns .Existed on success.
@(export)
rz_graph_del_node :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> Graph_Status {
	if !precondition(graph != nil && node != nil) {
		return .Error
	}
	if !graph.operations.del_node(graph, node) {
		rz_log(#procedure, #file, #line, .Warn, nil, "Impl failed to delete node, failed to delete\n")
		return .Error
	}
	ht_up_delete(graph.nodes_by_id, node.hash_id)
	release_id(graph, node)
	if graph.node_data_free != nil && node.data != nil {
		graph.node_data_free(node.data)
	}
	free(node)
	graph.node_count -= 1
	return .Existed
}

// Returns .Ok if there is no such node.
@(export)
rz_graph_del_node_by_id :: proc "c" (graph: ^Graph, id: u64) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	node := find_node(graph, id)
	return rz_graph_del_node(graph, node) if node != nil else .Ok
}

@(private = "file")
find_node :: #force_inline proc "contextless" (graph: ^Graph, id: u64) -> ^Graph_Node {
	return (^Graph_Node)(ht_up_find(graph.nodes_by_id, id, nil))
}

@(private = "file")
find_nodes :: proc "contextless" (graph: ^Graph, from_id, to_id: u64) -> (from, to: ^Graph_Node, ok: bool) {
	from, to = find_node(graph, from_id), find_node(graph, to_id)
	return from, to, from != nil && to != nil
}

@(export)
rz_graph_find_node :: proc "c" (graph: ^Graph, id: u64) -> ^Graph_Node {
	return find_node(graph, id) if precondition(graph != nil) else nil
}

@(private = "file")
add_edge :: proc "contextless" (graph: ^Graph, from, to: ^Graph_Node, data: rawptr) -> Graph_Status {
	status := graph.operations.add_edge(graph, from, to, data)
	if status == .Ok {
		graph.edge_count += 1
	}
	return status
}

// Add an edge which owns data. data is freed if the edge exists already.
@(export)
rz_graph_add_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node, data: rawptr) -> Graph_Status {
	if !precondition(graph != nil && from != nil && to != nil) {
		return .Error
	}
	return add_edge(graph, from, to, data)
}

// Same as rz_graph_add_edge(). data is also freed if a node is missing.
@(export)
rz_graph_add_edge_by_id :: proc "c" (graph: ^Graph, from_id, to_id: u64, data: rawptr) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	from, to, ok := find_nodes(graph, from_id, to_id)
	if !ok {
		graph_reject_edge_data(graph, data)
		return .Missing_Node
	}
	return add_edge(graph, from, to, data)
}

// Replace the data of an edge and free the previous one, or add the edge if there
// is none. If choose is not nil and returns false for an existing edge, data is
// freed instead.
@(export)
rz_graph_update_edge :: proc "c" (
	graph: ^Graph,
	from, to: ^Graph_Node,
	data: rawptr,
	choose: Graph_Edge_Chooser,
	user: rawptr,
) -> Graph_Status {
	if !precondition(graph != nil && from != nil && to != nil) {
		return .Error
	}
	edge := graph.operations.find_edge(graph, from, to)
	if edge == nil {
		return .Error if add_edge(graph, from, to, data) == .Error else .Ok
	}
	if choose != nil && !choose(edge, user) {
		graph_reject_edge_data(graph, data)
		return .Not_Updated
	}
	if graph.edge_data_free != nil {
		graph.edge_data_free(edge.data)
	}
	edge.data = data
	return .Updated
}

@(export)
rz_graph_update_edge_by_id :: proc "c" (
	graph: ^Graph,
	from_id, to_id: u64,
	data: rawptr,
	choose: Graph_Edge_Chooser,
	user: rawptr,
) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	from, to, ok := find_nodes(graph, from_id, to_id)
	if !ok {
		graph_reject_edge_data(graph, data)
		return .Missing_Node
	}
	return rz_graph_update_edge(graph, from, to, data, choose, user)
}

// Returns .Existed if the edge was deleted, or .Ok if there was none.
@(export)
rz_graph_del_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status {
	if !precondition(graph != nil && from != nil && to != nil) {
		return .Error
	}
	status := graph.operations.del_edge(graph, from, to)
	if status == .Existed {
		graph.edge_count -= 1
	}
	return status
}

@(export)
rz_graph_del_edge_by_id :: proc "c" (graph: ^Graph, from_id, to_id: u64) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	from, to, ok := find_nodes(graph, from_id, to_id)
	return rz_graph_del_edge(graph, from, to) if ok else .Ok
}

// Delete all edges for which choose returns true, or all if it is nil. It is
// called exactly once for each edge. Returns .Existed if any edge was deleted.
@(export)
rz_graph_del_edges :: proc "c" (graph: ^Graph, choose: Graph_Edge_Chooser, user: rawptr) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	return graph.operations.del_edges(graph, choose, user)
}

// Returns .Ok or .Missing_Edge.
@(export)
rz_graph_has_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status {
	if !precondition(graph != nil && from != nil && to != nil) {
		return .Error
	}
	return graph.operations.has_edge(graph, from, to)
}

@(export)
rz_graph_has_edge_by_id :: proc "c" (graph: ^Graph, from_id, to_id: u64) -> Graph_Status {
	if !precondition(graph != nil) {
		return .Error
	}
	from, to, ok := find_nodes(graph, from_id, to_id)
	return graph.operations.has_edge(graph, from, to) if ok else .Missing_Edge
}

@(export)
rz_graph_find_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> ^Graph_Edge {
	if !precondition(graph != nil && from != nil && to != nil) {
		return nil
	}
	return graph.operations.find_edge(graph, from, to)
}

@(export)
rz_graph_find_edge_by_id :: proc "c" (graph: ^Graph, from_id, to_id: u64) -> ^Graph_Edge {
	if !precondition(graph != nil) {
		return nil
	}
	from, to, ok := find_nodes(graph, from_id, to_id)
	return graph.operations.find_edge(graph, from, to) if ok else nil
}

// All functions below which initialize an iterator return false on failure. This
// includes a list based graph without a matching edge. On success, the iterator
// must be released with rz_iterator_fini().
@(export)
rz_graph_get_nodes :: proc "c" (graph: ^Graph, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil) && start_iteration({graph = graph}, next_node, iterator)
}

@(export)
rz_graph_out_edges :: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil && node != nil) && graph.operations.get_out_edges(graph, node, iterator)
}

@(export)
rz_graph_in_edges :: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil && node != nil) && graph.operations.get_in_edges(graph, node, iterator)
}

@(export)
rz_graph_out_neighbors :: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil && node != nil) && iterate_edges(graph, node, .Out, next_neighbor, iterator)
}

@(export)
rz_graph_in_neighbors :: proc "c" (graph: ^Graph, node: ^Graph_Node, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil && node != nil) && iterate_edges(graph, node, .In, next_neighbor, iterator)
}

@(private = "file")
iterate_edges_by_id :: proc "contextless" (
	graph: ^Graph,
	id: u64,
	direction: Graph_Direction,
	next: Iterator_Next,
	iterator: ^Iterator,
) -> bool {
	node := find_node(graph, id)
	return node != nil && iterate_edges(graph, node, direction, next, iterator)
}

@(export)
rz_graph_out_edges_by_id :: proc "c" (graph: ^Graph, id: u64, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil) && iterate_edges_by_id(graph, id, .Out, next_edge, iterator)
}

@(export)
rz_graph_in_edges_by_id :: proc "c" (graph: ^Graph, id: u64, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil) && iterate_edges_by_id(graph, id, .In, next_edge, iterator)
}

@(export)
rz_graph_out_neighbors_by_id :: proc "c" (graph: ^Graph, id: u64, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil) && iterate_edges_by_id(graph, id, .Out, next_neighbor, iterator)
}

@(export)
rz_graph_in_neighbors_by_id :: proc "c" (graph: ^Graph, id: u64, iterator: ^Iterator) -> c.bool {
	return precondition(graph != nil) && iterate_edges_by_id(graph, id, .In, next_neighbor, iterator)
}

@(private = "file")
count_edges :: proc "contextless" (graph: ^Graph, node: ^Graph_Node, direction: Graph_Direction) -> (count: u64) {
	edges := graph_edge_cursor(graph, node.vec_id, direction)
	for _ in graph_next_edge(&edges) {
		count += 1
	}
	return count
}

@(export)
rz_graph_out_degree :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> u64 {
	return count_edges(graph, node, .Out) if precondition(graph != nil && node != nil) else 0
}

@(export)
rz_graph_in_degree :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> u64 {
	return count_edges(graph, node, .In) if precondition(graph != nil && node != nil) else 0
}

@(export)
rz_graph_out_degree_by_id :: proc "c" (graph: ^Graph, id: u64) -> u64 {
	if !precondition(graph != nil) {
		return 0
	}
	node := find_node(graph, id)
	return count_edges(graph, node, .Out) if node != nil else 0
}

@(export)
rz_graph_in_degree_by_id :: proc "c" (graph: ^Graph, id: u64) -> u64 {
	if !precondition(graph != nil) {
		return 0
	}
	node := find_node(graph, id)
	return count_edges(graph, node, .In) if node != nil else 0
}

// Returns the neighbor with the index nth, or nil if there are not that many.
@(export)
rz_graph_nth_neighbour :: proc "c" (graph: ^Graph, node: ^Graph_Node, nth: u64, outgoing: c.bool) -> ^Graph_Node {
	if !precondition(graph != nil && node != nil) {
		return nil
	}
	direction: Graph_Direction = .Out if outgoing else .In
	edges := graph_edge_cursor(graph, node.vec_id, direction)
	remaining := nth
	for edge in graph_next_edge(&edges) {
		if remaining == 0 {
			return neighbor(edge, direction)
		}
		remaining -= 1
	}
	return nil
}

@(export)
rz_graph_nth_neighbour_by_id :: proc "c" (graph: ^Graph, id: u64, nth: u64, outgoing: c.bool) -> ^Graph_Node {
	if !precondition(graph != nil) {
		return nil
	}
	node := find_node(graph, id)
	return rz_graph_nth_neighbour(graph, node, nth, outgoing) if node != nil else nil
}

// Returns the graph in the dot format, to be released with free(). The formatters
// are optional and return "[<options>]", which is freed here, or nil.
@(export)
rz_graph_as_dot_str :: proc "c" (
	graph: ^Graph,
	name: cstring,
	format_node: Graph_Node_Formatter,
	format_edge: Graph_Edge_Formatter,
) -> [^]u8 {
	if !precondition(graph != nil) {
		return nil
	}
	dot: String_Buffer
	if name != nil {
		rz_strbuf_appendf(&dot, "digraph \"%s\" {\n", name)
	} else {
		rz_strbuf_append(&dot, "digraph {\n")
	}
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		options := format_node(node) if format_node != nil else nil
		if options != nil {
			rz_strbuf_appendf(&dot, "   %lld %s\n", c.longlong(node.hash_id), options)
			free(rawptr(options))
		}
		edges := graph_edge_cursor(graph, node.vec_id, .Out)
		for edge in graph_next_edge(&edges) {
			rz_strbuf_appendf(&dot, "   %lld -> %lld", c.longlong(node.hash_id), c.longlong(edge.to.hash_id))
			options = format_edge(edge) if format_edge != nil else nil
			if options != nil {
				rz_strbuf_appendf(&dot, " %s\n", options)
				free(rawptr(options))
			} else {
				rz_strbuf_append(&dot, "\n")
			}
		}
	}
	rz_strbuf_append(&dot, "}\n")
	return rz_strbuf_drain_nofree(&dot)
}
