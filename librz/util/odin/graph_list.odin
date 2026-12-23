// SPDX-FileCopyrightText: 2025-2026 heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Backend of graphs with the type .List: each node has a list of its outgoing and
// one of its incoming edges. Removing an edge moves the last one to its place,
// which determines the order of iteration.

@(private = "file")
Edge_List :: struct {
	edges:    [^]^Graph_Edge,
	length:   u32,
	capacity: u32,
}

// Every edge is in one list of each direction.
@(private = "file")
Edge_Lists :: [Graph_Direction]Edge_List

@(private = "file")
List_Backend :: struct {
	// Indexed by Graph_Node.vec_id.
	lists:    [^]Edge_Lists,
	capacity: int,
}

@(private = "file")
MINIMUM_NODES :: 16

@(private = "file")
MINIMUM_EDGES :: 4

@(private = "file")
edge_list :: #force_inline proc "contextless" (graph: ^Graph, node: ^Graph_Node, direction: Graph_Direction) -> ^Edge_List {
	return &(^List_Backend)(graph.backend).lists[node.vec_id][direction]
}

@(private = "file")
entries :: #force_inline proc "contextless" (list: ^Edge_List) -> []^Graph_Edge {
	return list.edges[:list.length]
}

@(private = "file")
reserve_edge :: proc "contextless" (list: ^Edge_List) -> bool {
	if list.length < list.capacity {
		return true
	}
	if list.capacity > max(u32) / 2 {
		return false
	}
	capacity := max(list.capacity * 2, MINIMUM_EDGES)
	edges := ([^]^Graph_Edge)(realloc(list.edges, c.size_t(capacity) * size_of(^Graph_Edge)))
	if edges == nil {
		return false
	}
	list.edges = edges
	list.capacity = capacity
	return true
}

@(private = "file")
append_edge :: #force_inline proc "contextless" (list: ^Edge_List, edge: ^Graph_Edge) {
	list.edges[list.length] = edge
	list.length += 1
}

@(private = "file")
remove_edge_at :: #force_inline proc "contextless" (list: ^Edge_List, index: int) {
	list.length -= 1
	list.edges[index] = list.edges[list.length]
}

@(private = "file")
remove_edge :: proc "contextless" (list: ^Edge_List, edge: ^Graph_Edge) {
	for candidate, i in entries(list) {
		if candidate == edge {
			remove_edge_at(list, i)
			return
		}
	}
}

@(private = "file")
find_edge :: proc "contextless" (graph: ^Graph, from, to: ^Graph_Node) -> (edge: ^Graph_Edge, index: int) {
	for candidate, i in entries(edge_list(graph, from, .Out)) {
		if candidate.to == to {
			return candidate, i
		}
	}
	return nil, -1
}

graph_list_new :: proc "contextless" () -> rawptr {
	return calloc(1, size_of(List_Backend))
}

graph_list_cursor :: #force_inline proc "contextless" (
	graph: ^Graph,
	vec_id: u64,
	direction: Graph_Direction,
) -> Graph_Edge_Cursor {
	list := &(^List_Backend)(graph.backend).lists[vec_id][direction]
	return {edges = list.edges, stride = 1, length = int(list.length)}
}

@(private = "file")
list_add_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node, data: rawptr) -> Graph_Status {
	if existing, _ := find_edge(graph, from, to); existing != nil {
		graph_reject_edge_data(graph, data)
		return .Existed
	}
	outgoing, incoming := edge_list(graph, from, .Out), edge_list(graph, to, .In)
	edge: ^Graph_Edge
	if reserve_edge(outgoing) && reserve_edge(incoming) {
		edge = graph_edge_new(from, to, data)
	}
	if edge == nil {
		graph_reject_edge_data(graph, data)
		return .Error
	}
	append_edge(outgoing, edge)
	append_edge(incoming, edge)
	return .Ok
}

@(private = "file")
list_del_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status {
	edge, index := find_edge(graph, from, to)
	if edge == nil {
		return .Ok
	}
	remove_edge_at(edge_list(graph, from, .Out), index)
	remove_edge(edge_list(graph, to, .In), edge)
	graph_free_edge(graph, edge)
	return .Existed
}

@(private = "file")
list_del_edges :: proc "c" (graph: ^Graph, choose: Graph_Edge_Chooser, user: rawptr) -> Graph_Status {
	backend := (^List_Backend)(graph.backend)
	node_count := int(graph.nodes.v.len)
	// choose is asked once for each edge. It may read all incoming edges, so they
	// stay valid until it was asked for the last time.
	for &lists in backend.lists[:node_count] {
		for i := 0; i < int(lists[.Out].length); {
			if choose != nil && !choose(lists[.Out].edges[i], user) {
				i += 1
				continue
			}
			remove_edge_at(&lists[.Out], i)
		}
	}
	deleted: u64
	for &lists in backend.lists[:node_count] {
		for i := 0; i < int(lists[.In].length); {
			edge := lists[.In].edges[i]
			// Chosen edges are no longer among the outgoing edges of their source.
			if kept, _ := find_edge(graph, edge.from, edge.to); kept != nil {
				i += 1
				continue
			}
			remove_edge_at(&lists[.In], i)
			graph_free_edge(graph, edge)
			deleted += 1
		}
	}
	graph.edge_count -= deleted
	return .Existed if deleted > 0 else .Ok
}

@(private = "file")
list_has_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status {
	edge, _ := find_edge(graph, from, to)
	return .Ok if edge != nil else .Missing_Edge
}

@(private = "file")
list_find_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> ^Graph_Edge {
	edge, _ := find_edge(graph, from, to)
	return edge
}

@(private = "file")
list_add_node :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> c.bool {
	backend := (^List_Backend)(graph.backend)
	required := int(graph.nodes.v.len)
	if required <= backend.capacity {
		return true
	}
	capacity := max(required, backend.capacity * 2, MINIMUM_NODES)
	lists := ([^]Edge_Lists)(realloc(backend.lists, c.size_t(capacity) * size_of(Edge_Lists)))
	if lists == nil {
		return false
	}
	intrinsics.mem_zero(lists[backend.capacity:], (capacity - backend.capacity) * size_of(Edge_Lists))
	backend.lists = lists
	backend.capacity = capacity
	return true
}

@(private = "file")
list_del_node :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> c.bool {
	outgoing := edge_list(graph, node, .Out)
	for outgoing.length > 0 {
		edge := outgoing.edges[outgoing.length - 1]
		outgoing.length -= 1
		remove_edge(edge_list(graph, edge.to, .In), edge)
		graph_free_edge(graph, edge)
		graph.edge_count -= 1
	}
	incoming := edge_list(graph, node, .In)
	for incoming.length > 0 {
		edge := incoming.edges[incoming.length - 1]
		incoming.length -= 1
		remove_edge(edge_list(graph, edge.from, .Out), edge)
		graph_free_edge(graph, edge)
		graph.edge_count -= 1
	}
	return true
}

@(private = "file")
list_fini :: proc "c" (backend: rawptr) {
	if backend == nil {
		return
	}
	backend := (^List_Backend)(backend)
	for &lists in backend.lists[:backend.capacity] {
		for edge in entries(&lists[.In]) {
			free(edge)
		}
		free(lists[.In].edges)
		free(lists[.Out].edges)
	}
	free(backend.lists)
	free(backend)
}

@(rodata)
graph_list_operations := Graph_Operations {
	add_edge      = list_add_edge,
	del_edge      = list_del_edge,
	del_edges     = list_del_edges,
	has_edge      = list_has_edge,
	find_edge     = list_find_edge,
	get_out_edges = graph_get_out_edges,
	get_in_edges  = graph_get_in_edges,
	add_node      = list_add_node,
	del_node      = list_del_node,
	fini          = list_fini,
}
