// SPDX-FileCopyrightText: 2025-2026 heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// Backend of graphs with the type .Matrix: a square matrix of edges, with one row
// for each source and one column for each target.

@(private = "file")
Matrix_Backend :: struct {
	// Indexed by from.vec_id * capacity + to.vec_id.
	cells:    [^]^Graph_Edge,
	capacity: u64,
}

// Mirrors RZ_GRAPH_MATRIX_DEFAULT_CAPACITY in rz_graph.h.
@(private = "file")
DEFAULT_CAPACITY :: 256

@(private = "file")
cell :: #force_inline proc "contextless" (graph: ^Graph, from, to: u64) -> ^^Graph_Edge {
	backend := (^Matrix_Backend)(graph.backend)
	return &backend.cells[from * backend.capacity + to]
}

@(private = "file")
cells_new :: proc "contextless" (capacity: u64) -> [^]^Graph_Edge {
	return ([^]^Graph_Edge)(calloc(c.size_t(capacity * capacity), size_of(^Graph_Edge)))
}

graph_matrix_new :: proc "contextless" () -> rawptr {
	backend := (^Matrix_Backend)(malloc(size_of(Matrix_Backend)))
	if backend == nil {
		return nil
	}
	backend^ = {
		cells    = cells_new(DEFAULT_CAPACITY),
		capacity = DEFAULT_CAPACITY,
	}
	if backend.cells == nil {
		rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Failed to init graph matrix with capacity %llu\n",
			c.ulonglong(DEFAULT_CAPACITY),
		)
		free(backend)
		return nil
	}
	return backend
}

graph_matrix_cursor :: #force_inline proc "contextless" (
	graph: ^Graph,
	vec_id: u64,
	direction: Graph_Direction,
) -> Graph_Edge_Cursor {
	backend := (^Matrix_Backend)(graph.backend)
	length := int(graph.nodes.v.len)
	if direction == .Out {
		return {edges = backend.cells[vec_id * backend.capacity:], stride = 1, length = length}
	}
	return {edges = backend.cells[vec_id:], stride = int(backend.capacity), length = length}
}

@(private = "file")
matrix_add_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node, data: rawptr) -> Graph_Status {
	slot := cell(graph, from.vec_id, to.vec_id)
	if slot^ != nil {
		graph_reject_edge_data(graph, data)
		return .Existed
	}
	slot^ = graph_edge_new(from, to, data)
	if slot^ == nil {
		graph_reject_edge_data(graph, data)
		return .Error
	}
	return .Ok
}

@(private = "file")
matrix_del_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status {
	slot := cell(graph, from.vec_id, to.vec_id)
	if slot^ == nil {
		return .Ok
	}
	graph_free_edge(graph, slot^)
	slot^ = nil
	return .Existed
}

@(private = "file")
matrix_del_edges :: proc "c" (graph: ^Graph, choose: Graph_Edge_Chooser, user: rawptr) -> Graph_Status {
	node_count := u64(graph.nodes.v.len)
	deleted: u64
	for from in 0 ..< node_count {
		for to in 0 ..< node_count {
			slot := cell(graph, from, to)
			if slot^ == nil || (choose != nil && !choose(slot^, user)) {
				continue
			}
			// Unlike other functions, this one also passes nil to edge_data_free.
			graph_reject_edge_data(graph, slot^.data)
			free(slot^)
			slot^ = nil
			deleted += 1
		}
	}
	graph.edge_count -= deleted
	return .Existed if deleted > 0 else .Ok
}

@(private = "file")
matrix_has_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> Graph_Status {
	return .Ok if cell(graph, from.vec_id, to.vec_id)^ != nil else .Missing_Edge
}

@(private = "file")
matrix_find_edge :: proc "c" (graph: ^Graph, from, to: ^Graph_Node) -> ^Graph_Edge {
	return cell(graph, from.vec_id, to.vec_id)^
}

@(private = "file")
matrix_mem_usage :: proc "c" (graph: ^Graph) -> u64 {
	capacity := (^Matrix_Backend)(graph.backend).capacity
	return capacity * capacity * size_of(^Graph_Edge)
}

@(private = "file")
matrix_add_node :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> c.bool {
	backend := (^Matrix_Backend)(graph.backend)
	if node.vec_id < backend.capacity {
		return true
	}
	capacity := backend.capacity
	for capacity <= node.vec_id {
		capacity += capacity / 4
	}
	cells := cells_new(capacity)
	if cells == nil {
		rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Failed to adjust matrix capacity to %llu\n",
			c.ulonglong(capacity),
		)
		return false
	}
	for row in 0 ..< backend.capacity {
		intrinsics.mem_copy_non_overlapping(
			cells[row * capacity:],
			backend.cells[row * backend.capacity:],
			int(backend.capacity) * size_of(^Graph_Edge),
		)
	}
	free(backend.cells)
	backend.cells = cells
	backend.capacity = capacity
	return true
}

@(private = "file")
clear_cell :: #force_inline proc "contextless" (graph: ^Graph, slot: ^^Graph_Edge) {
	if slot^ != nil {
		graph_free_edge(graph, slot^)
		slot^ = nil
		graph.edge_count -= 1
	}
}

@(private = "file")
matrix_del_node :: proc "c" (graph: ^Graph, node: ^Graph_Node) -> c.bool {
	backend := (^Matrix_Backend)(graph.backend)
	node_count := u64(graph.nodes.v.len)
	for to in 0 ..< node_count {
		clear_cell(graph, &backend.cells[node.vec_id * backend.capacity + to])
	}
	for from in 0 ..< node_count {
		clear_cell(graph, &backend.cells[from * backend.capacity + node.vec_id])
	}
	return true
}

@(private = "file")
matrix_fini :: proc "c" (backend: rawptr) {
	if backend == nil {
		return
	}
	backend := (^Matrix_Backend)(backend)
	for edge in backend.cells[:backend.capacity * backend.capacity] {
		if edge != nil {
			free(edge)
		}
	}
	free(backend.cells)
	free(backend)
}

@(rodata)
graph_matrix_operations := Graph_Operations {
	add_edge      = matrix_add_edge,
	del_edge      = matrix_del_edge,
	del_edges     = matrix_del_edges,
	has_edge      = matrix_has_edge,
	find_edge     = matrix_find_edge,
	mem_usage     = matrix_mem_usage,
	get_out_edges = graph_get_out_edges,
	get_in_edges  = graph_get_in_edges,
	add_node      = matrix_add_node,
	del_node      = matrix_del_node,
	fini          = matrix_fini,
}
