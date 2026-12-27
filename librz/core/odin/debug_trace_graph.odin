// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dtg: a graph of the calls which dtc traced.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// The graph while it is built from the tree. Its nodes have a ^Trace_Node as data.
@(private = "file")
Call_Graph :: struct {
	graph: ^util.Graph,
	// Address => ^util.Graph_Node
	nodes: ^util.HtUP,
}

@(private = "file")
graph_node_of :: proc "contextless" (calls: ^Call_Graph, traced: ^Trace_Node) -> ^util.Graph_Node {
	node := (^util.Graph_Node)(util.ht_up_find(calls.nodes, traced.addr, nil))
	if node == nil && util.rz_graph_add_node(calls.graph, traced, &node) != .Error {
		util.ht_up_insert(calls.nodes, traced.addr, node)
	}
	return node
}

@(private = "file")
add_call_node :: proc "c" (node: ^util.Tree_Node, visitor: ^util.Tree_Visitor) {
	if node.data != nil {
		graph_node_of((^Call_Graph)(visitor.data), (^Trace_Node)(node.data))
	}
}

@(private = "file")
add_call_edge :: proc "c" (node: ^util.Tree_Node, visitor: ^util.Tree_Visitor) {
	if node.data == nil || node.parent.data == nil {
		return
	}
	calls := (^Call_Graph)(visitor.data)
	target := graph_node_of(calls, (^Trace_Node)(node.data))
	source := graph_node_of(calls, (^Trace_Node)(node.parent.data))
	if util.rz_graph_has_edge(calls.graph, source, target) == .Missing_Edge {
		util.rz_graph_add_edge(calls.graph, source, target, nil)
	}
}

@(private = "file")
show_node :: proc "contextless" (core: ^Core, traced: ^Trace_Node, is_interactive: bool) {
	addr := traced.addr
	if !is_interactive {
		cons.rz_cons_printf(
			core.cons,
			"\"0x%08llx\" [URL=\"0x%08llx\" color=\"lightgray\" label=\"0x%08llx (%d)\"]\n",
			addr,
			addr,
			addr,
			traced.refs,
		)
		return
	}
	title := util.rz_str_newf("0x%08llx", addr)
	defer util.free(rawptr(title))
	rz_core_agraph_add_node(core, title, "")
}

@(private = "file")
show_edge :: proc "contextless" (core: ^Core, source, target: ^Trace_Node, is_interactive: bool) {
	if !is_interactive {
		cons.rz_cons_printf(
			core.cons,
			"\"0x%08llx\" -> \"0x%08llx\" [color=\"red\"];\n",
			source.addr,
			target.addr,
		)
		return
	}
	from := util.rz_str_newf("0x%08llx", source.addr)
	defer util.free(rawptr(from))
	to := util.rz_str_newf("0x%08llx", target.addr)
	defer util.free(rawptr(to))
	// The target may not have been visited yet
	rz_core_agraph_add_node(core, to, "")
	rz_core_agraph_add_edge(core, from, to)
}

@(private = "file")
show_graph :: proc "contextless" (core: ^Core, graph: ^util.Graph, is_interactive: bool) {
	nodes: util.Iterator
	if !util.rz_graph_get_nodes(graph, &nodes) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to get graph nodes\n")
		return
	}
	defer util.rz_iterator_fini(&nodes)
	if is_interactive {
		rz_core_agraph_reset(core)
	} else {
		font := config.rz_config_get(core.config, "graph.font")
		cons.rz_cons_printf(
			core.cons,
			"digraph code {\ngraph [bgcolor=white];\n    node [color=lightgray, style=filled shape=box fontname=\"%s\" fontsize=\"8\"];\n",
			font,
		)
	}
	for item := nodes.next(&nodes); item != nil; item = nodes.next(&nodes) {
		node := (^util.Graph_Node)(item)
		source := (^Trace_Node)(util.rz_graph_node_get_data(node))
		show_node(core, source, is_interactive)
		targets: util.Iterator
		if !util.rz_graph_out_neighbors(graph, node, &targets) {
			continue
		}
		defer util.rz_iterator_fini(&targets)
		for other := targets.next(&targets); other != nil; other = targets.next(&targets) {
			target := (^Trace_Node)(util.rz_graph_node_get_data((^util.Graph_Node)(other)))
			show_edge(core, source, target, is_interactive)
		}
	}
	if is_interactive {
		rz_core_agraph_print_interactive(core)
	} else {
		cons.rz_cons_strcat(core.cons, "}\n")
	}
}

@(private = "file")
show_traced_calls :: proc "contextless" (core: ^Core, is_interactive: bool) -> Command_Status {
	calls := Call_Graph {
		graph = util.rz_graph_new(.List, nil, nil, nil),
		nodes = util.ht_up_new(nil, nil),
	}
	defer util.rz_graph_free(calls.graph)
	defer util.ht_up_free(calls.nodes)
	visitor := util.Tree_Visitor {
		pre_visit      = add_call_node,
		discover_child = add_call_edge,
		data           = &calls,
	}
	util.rz_tree_bfs(core.dbg.tree, &visitor)
	show_graph(core, calls.graph, is_interactive)
	return .Ok
}

// dtg
@(export)
rz_cmd_debug_trace_graph_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	return show_traced_calls(core, false)
}

// dtgi
@(export)
rz_cmd_debug_trace_interactive_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return show_traced_calls(core, true)
}
