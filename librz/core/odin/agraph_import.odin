// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// Creates an ASCII graph from a generic graph, whose data is of ^util.Graph_Node_Info.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Returns nil for an info of an unknown type. The titles are ASCII only unless utf8 is set.
@(export)
rz_agraph_add_node_from_node_info :: proc "c" (
	graph: ^Ascii_Graph,
	info: ^util.Graph_Node_Info,
	utf8: c.bool,
) -> ^Ascii_Node {
	if !util.precondition(graph != nil && info != nil) {
		return nil
	}
	node: ^Ascii_Node
	offset: u64
	title: [64]u8
	#partial switch info.type {
	case .Default:
		node = rz_agraph_add_node(graph, info.text.title, info.text.body)
		offset = info.text.offset
	case .CFG:
		annotation := util.rz_graph_get_node_subtype_annotation(info.flags, utf8)
		if !util.precondition(annotation != nil) {
			return nil
		}
		defer util.free(annotation)
		full_title := util.rz_str_newf("0x%llx%s", info.cfg.address, annotation)
		defer util.free(rawptr(full_title))
		node = rz_agraph_add_node(graph, full_title, "")
		offset = info.cfg.address
	case .ICFG:
		suffix: cstring = " (alloc)" if .Malloc in info.flags else ""
		libc.snprintf(raw_data(&title), len(title), "0x%llx%s", info.icfg.address, suffix)
		node = rz_agraph_add_node(graph, cstring(raw_data(&title)), "")
		offset = info.icfg.address
	case:
		util.rz_log(#procedure, #file, #line, .Error, nil, "Node type %d not handled.\n", c.int(info.type))
	}
	if node != nil {
		node.offset = offset
	}
	return node
}

// The first two edges of a condition are its branches.
@(private = "file")
import_cfg_edges :: proc "contextless" (
	graph: ^Ascii_Graph,
	source: ^util.Graph,
	source_node: ^util.Graph_Node,
	nodes: []^Ascii_Node,
) {
	info := (^util.Graph_Node_Info)(source_node.data)
	from := nodes[source_node.vec_id]
	cursor := graph_edges(source, source_node, .Out)
	nth: c.int
	for edge in next_edge(&cursor) {
		to := nodes[edge.to.vec_id]
		if .Condition in info.flags && nth < 2 {
			rz_agraph_add_edge_at(graph, from, to, nth)
			set_edge_kind(graph, from, to, .True if nth == 0 else .False)
		} else {
			rz_agraph_add_edge(graph, from, to)
		}
		nth += 1
	}
}

// The edges are added by their targets. The layout depends on this order.
@(private = "file")
import_edges_to :: proc "contextless" (
	graph: ^Ascii_Graph,
	source: ^util.Graph,
	source_node: ^util.Graph_Node,
	nodes: []^Ascii_Node,
) {
	cursor := graph_edges(source, source_node, .In)
	for edge in next_edge(&cursor) {
		rz_agraph_add_edge(graph, nodes[edge.from.vec_id], nodes[source_node.vec_id])
	}
}

@(private = "file")
import_graph :: proc "contextless" (graph: ^Ascii_Graph, source: ^util.Graph, utf8: c.bool) -> bool {
	source_nodes := util.graph_nodes(source)
	// Indexed by Graph_Node.vec_id of the source. Nodes with the same title become one.
	nodes := new_array(^Ascii_Node, len(source_nodes))
	defer free_array(nodes)
	for source_node in source_nodes {
		if source_node == nil {
			continue
		}
		node := rz_agraph_add_node_from_node_info(graph, (^util.Graph_Node_Info)(source_node.data), utf8)
		if node == nil {
			return false
		}
		nodes[source_node.vec_id] = node
	}
	for source_node in source_nodes {
		if source_node == nil {
			continue
		}
		if (^util.Graph_Node_Info)(source_node.data).type == .CFG {
			import_cfg_edges(graph, source, source_node, nodes)
		} else {
			import_edges_to(graph, source, source_node, nodes)
		}
	}
	return true
}

// Adds the nodes of the source to the graph. In case of an error the graph is released or cleared.
@(export)
rz_core_create_agraph_from_graph_at :: proc "c" (
	graph: ^Ascii_Graph,
	source: ^util.Graph,
	free_on_fail, utf8: c.bool,
) -> c.bool {
	if !util.precondition(graph != nil && source != nil) {
		return false
	}
	graph.need_reload_nodes = false
	if import_graph(graph, source, utf8) {
		return true
	}
	if free_on_fail {
		rz_agraph_free(graph)
	} else {
		rz_agraph_reset(graph)
	}
	return false
}

// The caller owns the result, which is nil in case of an error.
@(export)
rz_core_create_agraph_from_graph :: proc "c" (
	source: ^util.Graph,
	utf8: c.bool,
	console: ^cons.Cons,
) -> ^Ascii_Graph {
	if !util.precondition(console != nil && source != nil) {
		return nil
	}
	graph := rz_agraph_new(cons.rz_cons_canvas_new(1, 1, console), console)
	if graph == nil || !rz_core_create_agraph_from_graph_at(graph, source, true, utf8) {
		return nil
	}
	return graph
}
