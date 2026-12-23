// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Converts operations to graphs with an edge from each operation to its
// operands.
package rz_il

import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_il_float_stringify_rmode :: proc(mode: util.Float_Rounding_Mode) -> cstring ---
}

// Returns the new node, which has an edge from parent.
@(private = "file")
add_node :: proc "contextless" (graph: ^util.Graph, parent: ^util.Graph_Node, title: cstring) -> ^util.Graph_Node {
	node := util.rz_graph_add_node_info(graph, title, nil, max(u64))
	if node != nil {
		util.rz_graph_add_edge(graph, parent, node, nil)
	}
	return node
}

@(private = "file")
add_unknown :: proc "contextless" (graph: ^util.Graph, parent: ^util.Graph_Node, code: u32) {
	util.warn_if_reached()
	title: [32]u8
	util.snprintf(raw_data(&title), len(title), "unk_%u", code)
	add_node(graph, parent, cstring(raw_data(&title)))
}

// Add the node of an operation and everything below it, and release the title.
@(private = "file")
add_operation :: proc "contextless" (
	graph: ^util.Graph,
	parent: ^util.Graph_Node,
	title: ^util.String_Buffer,
	list: ^Operands,
) {
	rounding := list.rounding
	if rounding != nil && rounding.kind != .Dynamic {
		util.rz_strbuf_append(title, " ")
		if rounding.kind == .Static {
			util.rz_strbuf_append(title, rz_il_float_stringify_rmode(rounding.value.static_mode))
		} else {
			util.warn_if_reached()
			util.rz_strbuf_append(title, "invalid_rmode")
		}
	}
	node := add_node(graph, parent, cstring(util.rz_strbuf_get(title)))
	util.rz_strbuf_fini(title)
	if node == nil {
		return
	}
	if rounding != nil && rounding.kind == .Dynamic {
		add_pure(graph, node, rounding.value.dynamic_mode)
	}
	for &operand in list.items[:list.count] {
		switch op in operand.op {
		case ^Pure:
			add_pure(graph, node, op)
		case ^Effect:
			add_effect(graph, node, op)
		}
	}
}

@(private = "file")
add_pure :: proc "contextless" (graph: ^util.Graph, parent: ^util.Graph_Node, op: ^Pure) {
	if op == nil {
		return
	}
	if !pure_is_known(op.code) {
		add_unknown(graph, parent, u32(op.code))
		return
	}
	buffer: util.String_Buffer
	// add_operation() releases the content, and nothing keeps the pointer.
	title := (^util.String_Buffer)(rawptr(&buffer))
	util.rz_strbuf_append(title, pure_names[op.code].graph)
	append_pure_arguments(title, op, ": ")
	list := operands_of_pure(op)
	add_operation(graph, parent, title, &list)
}

@(private = "file")
add_effect :: proc "contextless" (graph: ^util.Graph, parent: ^util.Graph_Node, op: ^Effect) {
	if op == nil {
		add_node(graph, parent, "nop")
		return
	}
	if !effect_is_known(op.code) {
		add_unknown(graph, parent, u32(op.code))
		return
	}
	// A sequence has no node, its parts belong to the parent.
	if op.code == .Seq {
		add_effect(graph, parent, op.op.seq.x)
		add_effect(graph, parent, op.op.seq.y)
		return
	}
	buffer: util.String_Buffer
	// add_operation() releases the content, and nothing keeps the pointer.
	title := (^util.String_Buffer)(rawptr(&buffer))
	util.rz_strbuf_append(title, effect_names[op.code].code)
	append_effect_arguments(title, op, ": ")
	list := operands_of_effect(op)
	add_operation(graph, parent, title, &list)
}

@(private = "file")
graph_new :: proc "contextless" () -> ^util.Graph {
	return util.rz_graph_new(.List, nil, util.rz_graph_free_node_info, nil)
}

// name is the title of the root node, "pure" if it is nil. Returns a graph of
// Graph_Node_Info without edge data, or nil on failure.
@(export)
rz_il_op_pure_graph :: proc "c" (op: ^Pure, name: cstring) -> ^util.Graph {
	if !util.precondition(op != nil) {
		return nil
	}
	graph := graph_new()
	if graph != nil {
		root := util.rz_graph_add_node_info(graph, name if name != nil else "pure", nil, max(u64))
		add_pure(graph, root, op)
	}
	return graph
}

// Same as rz_il_op_pure_graph(), but the default for name is "effect".
@(export)
rz_il_op_effect_graph :: proc "c" (op: ^Effect, name: cstring) -> ^util.Graph {
	if !util.precondition(op != nil) {
		return nil
	}
	graph := graph_new()
	if graph != nil {
		root := util.rz_graph_add_node_info(graph, name if name != nil else "effect", nil, max(u64))
		add_effect(graph, root, op)
	}
	return graph
}
