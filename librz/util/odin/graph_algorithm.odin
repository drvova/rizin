// SPDX-FileCopyrightText: 2025-2026 heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2007-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// Mirrors RzGraphVisitor in rz_graph.h. All callbacks are optional.
Graph_Visitor :: struct {
	discover_node: proc "c" (node: ^Graph_Node, visitor: ^Graph_Visitor),
	finish_node:   proc "c" (node: ^Graph_Node, visitor: ^Graph_Visitor),
	tree_edge:     Graph_Edge_Visitor,
	back_edge:     Graph_Edge_Visitor,
	fcross_edge:   Graph_Edge_Visitor,
	// Edges for which it returns false are not walked.
	edge_selector: proc "c" (edge: ^Graph_Edge, visitor: ^Graph_Visitor) -> c.bool,
	user:          rawptr,
}

Graph_Edge_Visitor :: proc "c" (edge: ^Graph_Edge, visitor: ^Graph_Visitor)
Graph_Edge_Compare :: proc "c" (a, b: ^Graph_Edge, user: rawptr) -> c.int

// test_graph_layout checks the C side of the same layout.
#assert(offset_of(Graph_Visitor, finish_node) == size_of(rawptr))
#assert(offset_of(Graph_Visitor, tree_edge) == 2 * size_of(rawptr))
#assert(offset_of(Graph_Visitor, back_edge) == 3 * size_of(rawptr))
#assert(offset_of(Graph_Visitor, fcross_edge) == 4 * size_of(rawptr))
#assert(offset_of(Graph_Visitor, edge_selector) == 5 * size_of(rawptr))
#assert(offset_of(Graph_Visitor, user) == 6 * size_of(rawptr))
#assert(size_of(Graph_Visitor) == 7 * size_of(rawptr))

@(private = "file")
Color :: enum u8 {
	Unvisited,
	Open,
	Finished,
}

@(private = "file")
Growing_Stack :: struct($T: typeid) {
	items:    [^]T,
	length:   int,
	capacity: int,
}

@(private = "file")
STACK_INITIAL_CAPACITY :: 64

@(private = "file")
push :: #force_inline proc "contextless" (stack: ^Growing_Stack($T), item: T) -> bool {
	if stack.length == stack.capacity {
		capacity := max(stack.capacity * 2, STACK_INITIAL_CAPACITY)
		items := ([^]T)(realloc(stack.items, c.size_t(capacity) * size_of(T)))
		if items == nil {
			return false
		}
		stack.items = items
		stack.capacity = capacity
	}
	stack.items[stack.length] = item
	stack.length += 1
	return true
}

@(private = "file")
pop :: #force_inline proc "contextless" (stack: ^Growing_Stack($T)) -> (item: T, ok: bool) {
	if stack.length == 0 {
		return {}, false
	}
	stack.length -= 1
	return stack.items[stack.length], true
}

// An edge to walk. The start of a walk has no from, and if to is nil, all edges of
// from have been walked. Refers to nodes instead of an edge, because the visitor
// may delete the edge.
@(private = "file")
Step :: struct {
	from, to: ^Graph_Node,
}

// Returns false if the edge must not be walked.
@(private = "file")
visit_edge :: proc "contextless" (
	graph: ^Graph,
	step: Step,
	color: Color,
	direction: Graph_Direction,
	visitor: ^Graph_Visitor,
) -> bool {
	existing: ^Graph_Edge
	if direction == .Out {
		existing = graph.operations.find_edge(graph, step.from, step.to)
	} else {
		existing = graph.operations.find_edge(graph, step.to, step.from)
	}
	// The handlers get the edge in the direction in which it is walked.
	edge := Graph_Edge {
		from = step.from,
		to   = step.to,
		data = existing.data if existing != nil else nil,
	}
	if visitor.edge_selector != nil && !visitor.edge_selector(existing, visitor) {
		return false
	}
	handler: Graph_Edge_Visitor
	switch color {
	case .Unvisited:
		handler = visitor.tree_edge
	case .Open:
		handler = visitor.back_edge
	case .Finished:
		handler = visitor.fcross_edge
	}
	if handler != nil {
		handler(&edge, visitor)
	}
	return true
}

@(private = "file")
walk_from :: proc "contextless" (
	graph: ^Graph,
	root: ^Graph_Node,
	direction: Graph_Direction,
	visitor: ^Graph_Visitor,
	colors: []Color,
	stack: ^Growing_Stack(Step),
) {
	push(stack, Step{to = root})
	for step in pop(stack) {
		from, to := step.from, step.to
		if to == nil {
			if colors[from.vec_id] != .Finished {
				if visitor.finish_node != nil {
					visitor.finish_node(from, visitor)
				}
				colors[from.vec_id] = .Finished
			}
			continue
		}
		if from != nil && !visit_edge(graph, step, colors[to.vec_id], direction, visitor) {
			continue
		}
		if colors[to.vec_id] != .Unvisited {
			continue
		}
		if visitor.discover_node != nil {
			visitor.discover_node(to, visitor)
		}
		colors[to.vec_id] = .Open
		if !push(stack, Step{from = to}) {
			return
		}
		edges := graph_edge_cursor(graph, to.vec_id, direction)
		for edge in graph_next_edge(&edges) {
			push(stack, Step{to, edge.to if direction == .Out else edge.from})
		}
	}
}

// Depth-first search from start, or from each node which is not visited yet if
// start is nil.
@(private = "file")
walk :: proc "contextless" (graph: ^Graph, start: ^Graph_Node, direction: Graph_Direction, visitor: ^Graph_Visitor) {
	if !precondition(graph != nil && visitor != nil) || graph.nodes.v.len == 0 {
		return
	}
	colors_data := calloc(graph.nodes.v.len, size_of(Color))
	if colors_data == nil {
		return
	}
	defer free(colors_data)
	colors := ([^]Color)(colors_data)[:graph.nodes.v.len]
	stack: Growing_Stack(Step)
	defer free(stack.items)

	if start != nil {
		walk_from(graph, start, direction, visitor, colors, &stack)
		return
	}
	for i in 0 ..< len(colors) {
		// The visitor may change the nodes.
		nodes := graph_nodes(graph)
		root := nodes[i] if i < len(nodes) else nil
		if root != nil && colors[i] == .Unvisited {
			walk_from(graph, root, direction, visitor, colors, &stack)
		}
	}
}

@(export)
rz_graph_dfs :: proc "c" (graph: ^Graph, visitor: ^Graph_Visitor) {
	walk(graph, nil, .Out, visitor)
}

@(export)
rz_graph_dfs_reverse :: proc "c" (graph: ^Graph, visitor: ^Graph_Visitor) {
	walk(graph, nil, .In, visitor)
}

// All nodes are visited if start is nil.
@(export)
rz_graph_dfs_from_node :: proc "c" (graph: ^Graph, start: ^Graph_Node, visitor: ^Graph_Visitor) {
	walk(graph, start, .Out, visitor)
}

@(export)
rz_graph_dfs_reverse_from_node :: proc "c" (graph: ^Graph, start: ^Graph_Node, visitor: ^Graph_Visitor) {
	walk(graph, start, .In, visitor)
}

// An outgoing edge of node to walk. If edge is nil, all of them have been walked.
@(private = "file")
Edge_Step :: struct {
	node: ^Graph_Node,
	edge: ^Graph_Edge,
}

@(private = "file")
Edge_Order :: struct {
	compare: Graph_Edge_Compare,
	user:    rawptr,
	// Buffer for sorting.
	edges:   Pointer_Vector,
}

// Push the outgoing edges of node, so that they are walked from the last to the
// first one in the order.
@(private = "file")
push_edges :: proc "contextless" (
	graph: ^Graph,
	node: ^Graph_Node,
	stack: ^Growing_Stack(Edge_Step),
	order: ^Edge_Order,
) {
	if !push(stack, Edge_Step{node = node}) {
		return
	}
	edges := graph_edge_cursor(graph, node.vec_id, .Out)
	if order.compare == nil {
		for edge in graph_next_edge(&edges) {
			push(stack, Edge_Step{node, edge})
		}
		return
	}
	rz_vector_purge(&order.edges.v)
	for edge in graph_next_edge(&edges) {
		pointer := edge
		rz_vector_push(&order.edges.v, &pointer)
	}
	if order.edges.v.len > 1 {
		rz_pvector_sort(&order.edges, Vector_Compare(rawptr(order.compare)), order.user)
	}
	for edge in ([^]^Graph_Edge)(order.edges.v.a)[:order.edges.v.len] {
		push(stack, Edge_Step{node, edge})
	}
}

// Returns a new list which borrows the edges that lead back to a node whose
// outgoing edges are still being walked in a depth-first search. If compare is not
// nil, the outgoing edges of a node are walked in descending order.
@(export)
rz_graph_find_back_edges :: proc "c" (graph: ^Graph, compare: Graph_Edge_Compare, user: rawptr) -> ^List {
	if !precondition(graph != nil) {
		return nil
	}
	back_edges := rz_list_new()
	if back_edges == nil || graph.nodes.v.len == 0 {
		return back_edges
	}
	colors_data := calloc(graph.nodes.v.len, size_of(Color))
	if colors_data == nil {
		rz_list_free(back_edges)
		return nil
	}
	defer free(colors_data)
	colors := ([^]Color)(colors_data)[:graph.nodes.v.len]
	stack: Growing_Stack(Edge_Step)
	defer free(stack.items)
	order := Edge_Order {
		compare = compare,
		user    = user,
	}
	rz_pvector_init(&order.edges, nil)
	defer rz_pvector_fini(&order.edges)

	for root in graph_nodes(graph) {
		if root == nil || colors[root.vec_id] != .Unvisited {
			continue
		}
		colors[root.vec_id] = .Open
		push_edges(graph, root, &stack, &order)
		for step in pop(&stack) {
			if step.edge == nil {
				colors[step.node.vec_id] = .Finished
				continue
			}
			to := step.edge.to
			switch colors[to.vec_id] {
			case .Unvisited:
				colors[to.vec_id] = .Open
				push_edges(graph, to, &stack, &order)
			case .Open:
				rz_list_append(back_edges, step.edge)
			case .Finished:
			}
		}
	}
	return back_edges
}

// State of a node in Tarjan's algorithm.
@(private = "file")
Component_State :: struct {
	// Position in the order of discovery, 0 if not discovered yet, or ASSIGNED.
	order: u64,
	// Lowest order which is known to be reachable within the component.
	low:   u64,
}

// The node is a part of a finished component. It must be greater than any low.
@(private = "file")
ASSIGNED :: max(u64)

@(private = "file")
Component_Frame :: struct {
	node:  ^Graph_Node,
	edges: Graph_Edge_Cursor,
}

// Returns a new vector which owns one vector for each strongly connected
// component. Those borrow the nodes. Components may be missing if there is not
// enough memory.
@(export)
rz_graph_find_sccs :: proc "c" (graph: ^Graph) -> ^Pointer_Vector {
	if !precondition(graph != nil) {
		return nil
	}
	components := rz_pvector_new(Pointer_Free(rawptr(rz_pvector_free)))
	if components == nil || graph.nodes.v.len == 0 {
		return components
	}
	states_data := calloc(graph.nodes.v.len, size_of(Component_State))
	if states_data == nil {
		rz_pvector_free(components)
		return nil
	}
	defer free(states_data)
	states := ([^]Component_State)(states_data)[:graph.nodes.v.len]
	// Discovered nodes which are not assigned to a component yet.
	pending: Growing_Stack(^Graph_Node)
	defer free(pending.items)
	frames: Growing_Stack(Component_Frame)
	defer free(frames.items)

	discovered: u64
	for root in graph_nodes(graph) {
		if root == nil || states[root.vec_id].order != 0 {
			continue
		}
		if !enter_component(graph, root, states, &discovered, &pending, &frames) {
			return components
		}
		for frames.length > 0 {
			frame := &frames.items[frames.length - 1]
			state := &states[frame.node.vec_id]
			if edge, ok := graph_next_edge(&frame.edges); ok {
				target := states[edge.to.vec_id]
				if target.order == 0 {
					if !enter_component(graph, edge.to, states, &discovered, &pending, &frames) {
						return components
					}
				} else {
					state.low = min(state.low, target.order)
				}
				continue
			}
			node := frame.node
			frames.length -= 1
			if frames.length > 0 {
				parent := &states[frames.items[frames.length - 1].node.vec_id]
				parent.low = min(parent.low, state.low)
			}
			if state.low == state.order && !append_component(components, node, states, &pending) {
				return components
			}
		}
	}
	return components
}

@(private = "file")
enter_component :: proc "contextless" (
	graph: ^Graph,
	node: ^Graph_Node,
	states: []Component_State,
	discovered: ^u64,
	pending: ^Growing_Stack(^Graph_Node),
	frames: ^Growing_Stack(Component_Frame),
) -> bool {
	discovered^ += 1
	states[node.vec_id] = {discovered^, discovered^}
	return push(pending, node) && push(frames, Component_Frame{node, graph_edge_cursor(graph, node.vec_id, .Out)})
}

// Move the nodes which were discovered since root to a new component.
@(private = "file")
append_component :: proc "contextless" (
	components: ^Pointer_Vector,
	root: ^Graph_Node,
	states: []Component_State,
	pending: ^Growing_Stack(^Graph_Node),
) -> bool {
	component := rz_pvector_new(nil)
	if component == nil {
		return false
	}
	for node in pop(pending) {
		states[node.vec_id].order = ASSIGNED
		pointer := node
		rz_vector_push(&component.v, &pointer)
		if node == root {
			break
		}
	}
	if rz_vector_push(&components.v, &component) == nil {
		rz_pvector_free(component)
		return false
	}
	return true
}
