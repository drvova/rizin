// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The graph core.graph, which the user edits with commands and which all other
// graphs are drawn with.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_agraph_reset :: proc(graph: ^Ascii_Graph) ---
	rz_agraph_set_title :: proc(graph: ^Ascii_Graph, title: cstring) ---
	rz_agraph_get_first_node :: proc(graph: ^Ascii_Graph) -> ^Ascii_Node ---
	rz_agraph_get_node :: proc(graph: ^Ascii_Graph, title: cstring) -> ^Ascii_Node ---
	rz_agraph_add_node :: proc(graph: ^Ascii_Graph, title, body: cstring) -> ^Ascii_Node ---
	rz_agraph_del_node :: proc(graph: ^Ascii_Graph, title: cstring) -> c.bool ---
	rz_agraph_add_edge :: proc(graph: ^Ascii_Graph, from, to: ^Ascii_Node) ---
	rz_agraph_del_edge :: proc(graph: ^Ascii_Graph, from, to: ^Ascii_Node) ---
	rz_agraph_print :: proc(graph: ^Ascii_Graph) ---
	rz_agraph_print_json :: proc(graph: ^Ascii_Graph, pj: ^util.Pj) ---
	rz_agraph_get_sdb :: proc(graph: ^Ascii_Graph) -> ^util.Sdb ---
	rz_agraph_foreach :: proc(graph: ^Ascii_Graph, callback: Ascii_Node_Callback, user: rawptr) ---
	rz_agraph_foreach_edge :: proc(graph: ^Ascii_Graph, callback: Ascii_Edge_Callback, user: rawptr) ---
	rz_agraph_set_curnode :: proc(graph: ^Ascii_Graph, node: ^Ascii_Node) ---
	rz_core_create_agraph_from_graph_at :: proc(ag: ^Ascii_Graph, graph: ^util.Graph, free_on_fail, utf8: c.bool) -> c.bool ---
	rz_core_visual_graph :: proc(core: ^Core, graph: ^Ascii_Graph, function: rawptr, is_interactive: c.int) -> c.int ---
	rz_core_add_asmqjmp :: proc(core: ^Core, addr: u64) -> cstring ---
}

@(private = "file")
BASE64_PREFIX :: "base64:"

@(private = "file")
DOT_HEADER :: "digraph code {\nrankdir=LR;\noutputorder=edgesfirst\ngraph [bgcolor=azure];\n" +
	"edge [arrowhead=normal, color=\"#3030c0\" style=bold weight=2];\n" +
	"node [fillcolor=white, style=filled shape=box fontname=\"%s\" fontsize=\"8\"];\n"

@(private = "file")
graph_of :: #force_inline proc "contextless" (core: ^Core) -> ^Ascii_Graph {
	return (^Ascii_Graph)(core.graph)
}

@(export)
rz_core_agraph_reset :: proc "c" (core: ^Core) {
	rz_agraph_reset(graph_of(core))
}

// Returns nil if the body is not valid. The text can contain "\n" as two characters.
@(private = "file")
decode_body :: proc "contextless" (body: cstring) -> cstring {
	encoded := util.rz_str_replace(([^]u8)(util.rz_str_dup(body)), "\\n", "", 1)
	if encoded == nil {
		return nil
	}
	defer util.free(encoded)
	return cstring(util.rz_base64_decode_dyn(encoded[len(BASE64_PREFIX):], -1))
}

// The body can be encoded, with the prefix "base64:".
@(export)
rz_core_agraph_add_node :: proc "c" (core: ^Core, title, body: cstring) {
	text: cstring
	if util.rz_str_startswith(body, BASE64_PREFIX) {
		text = decode_body(body)
		if text == nil {
			return
		}
	} else {
		text = util.rz_str_dup(body)
	}
	if !util.str_is_empty(text) {
		text = cstring(util.rz_str_append(([^]u8)(text), "\n"))
	}
	rz_agraph_add_node(graph_of(core), title, text)
	util.free(rawptr(text))
}

@(export)
rz_core_agraph_del_node :: proc "c" (core: ^Core, title: cstring) {
	rz_agraph_del_node(graph_of(core), title)
}

@(private = "file")
find_edge_nodes :: proc "contextless" (core: ^Core, from, to: cstring) -> (from_node, to_node: ^Ascii_Node, ok: bool) {
	from_node = rz_agraph_get_node(graph_of(core), from)
	to_node = rz_agraph_get_node(graph_of(core), to)
	ok = from_node != nil && to_node != nil
	if !ok {
		cons.rz_cons_printf(core.cons, "Node %s not found!\n", to if from_node != nil else from)
	}
	return
}

@(export)
rz_core_agraph_add_edge :: proc "c" (core: ^Core, from, to: cstring) {
	if from_node, to_node, ok := find_edge_nodes(core, from, to); ok {
		rz_agraph_add_edge(graph_of(core), from_node, to_node)
	}
}

@(export)
rz_core_agraph_del_edge :: proc "c" (core: ^Core, from, to: cstring) {
	if from_node, to_node, ok := find_edge_nodes(core, from, to); ok {
		rz_agraph_del_edge(graph_of(core), from_node, to_node)
	}
}

@(private = "file")
print_ascii :: proc "contextless" (core: ^Core) {
	graph := graph_of(core)
	graph.can.linemode = c.int(config.rz_config_get_i(core.config, "graph.linemode"))
	graph.can.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
	rz_agraph_set_title(graph, config.rz_config_get(core.config, "graph.title"))
	rz_agraph_print(graph)
}

@(private = "file")
print_sdb :: proc "contextless" (core: ^Core) {
	text := util.sdb_querys(rz_agraph_get_sdb(graph_of(core)), nil, 0, "*")
	print_text(core, cstring(text))
	util.free(text)
}

@(export)
rz_core_agraph_print_interactive :: proc "c" (core: ^Core) {
	graph := graph_of(core)
	first := rz_agraph_get_first_node(graph)
	if first == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: this graph contains no nodes\n")
		return
	}
	offset := core.offset
	rz_agraph_set_title(graph, config.rz_config_get(core.config, "graph.title"))
	rz_agraph_set_curnode(graph, first)
	graph.force_update_seek = 1
	graph.need_set_layout = true
	graph.layout = c.int(config.rz_config_get_i(core.config, "graph.layout"))
	was_interactive := cons.rz_cons_is_interactive(core.cons)
	graph.need_update_dim = 1
	update_seek := rz_core_visual_graph(core, graph, nil, 1)
	config.rz_config_set_i(core.config, "scr.interactive", u64(was_interactive))
	cons.rz_cons_show_cursor(core.cons, 1)
	cons.rz_cons_enable_mouse(core.cons, false)
	if update_seek != -1 {
		rz_core_seek(core, offset, false)
	}
}

@(private = "file")
print_node_dot :: proc "c" (node: ^Ascii_Node, user: rawptr) {
	console := (^cons.Cons)(user)
	if util.str_is_empty(node.body) {
		cons.rz_cons_printf(
			console,
			"\"%s\" [URL=\"%s\", color=\"lightgray\", label=\"%s\"]\n",
			node.title,
			node.title,
			node.title,
		)
		return
	}
	label := util.rz_str_dup(node.body)
	defer util.free(rawptr(label))
	util.rz_str_replace_ch(([^]u8)(label), '"', '\'', true)
	cons.rz_cons_printf(
		console,
		"\"%s\" [URL=\"%s\", color=\"lightgray\", label=\"%s\\n%s\"]\n",
		node.title,
		node.title,
		node.title,
		label,
	)
}

@(private = "file")
print_edge_dot :: proc "c" (from, to: ^Ascii_Node, user: rawptr) {
	cons.rz_cons_printf((^cons.Cons)(user), "\"%s\" -> \"%s\"\n", from.title, to.title)
}

@(private = "file")
print_dot :: proc "contextless" (core: ^Core) {
	graph := graph_of(core)
	cons.rz_cons_printf(core.cons, DOT_HEADER, config.rz_config_get(core.config, "graph.font"))
	rz_agraph_foreach(graph, print_node_dot, core.cons)
	rz_agraph_foreach_edge(graph, print_edge_dot, core.cons)
	print_text(core, "}\n")
}

@(private = "file")
print_node_command :: proc "c" (node: ^Ascii_Node, user: rawptr) {
	console := (^cons.Cons)(user)
	if util.str_is_empty(node.body) {
		cons.rz_cons_printf(console, "agn \"%s\"\n", node.title)
		return
	}
	length := util.strlen(node.body)
	body := ([^]u8)(node.body)
	if body[length - 1] == '\n' {
		length -= 1
	}
	encoded := util.rz_base64_encode_dyn(body, length)
	cons.rz_cons_printf(console, "agn \"%s\" base64:%s\n", node.title, encoded)
	util.free(encoded)
}

@(private = "file")
print_edge_command :: proc "c" (from, to: ^Ascii_Node, user: rawptr) {
	cons.rz_cons_printf((^cons.Cons)(user), "age \"%s\" \"%s\"\n", from.title, to.title)
}

@(private = "file")
print_commands :: proc "contextless" (core: ^Core) {
	graph := graph_of(core)
	rz_agraph_foreach(graph, print_node_command, core.cons)
	rz_agraph_foreach_edge(graph, print_edge_command, core.cons)
}

@(private = "file")
print_graph_json :: proc "contextless" (core: ^Core) {
	pj := util.pj_new()
	if pj == nil {
		return
	}
	defer util.pj_free(pj)
	util.pj_o(pj)
	util.pj_ka(pj, "nodes")
	rz_agraph_print_json(graph_of(core), pj)
	util.pj_end(pj)
	util.pj_end(pj)
	cons.rz_cons_println(core.cons, cstring(util.pj_string(pj)))
}

@(private = "file")
gml_id :: #force_inline proc "contextless" (node: ^Ascii_Node) -> c.int {
	return c.int(node.gnode.vec_id)
}

@(private = "file")
print_node_gml :: proc "c" (node: ^Ascii_Node, user: rawptr) {
	cons.rz_cons_printf(
		(^cons.Cons)(user),
		"  node [\n    id  %d\n    label  \"%s\"\n  ]\n",
		gml_id(node),
		node.title,
	)
}

@(private = "file")
print_edge_gml :: proc "c" (from, to: ^Ascii_Node, user: rawptr) {
	cons.rz_cons_printf(
		(^cons.Cons)(user),
		"  edge [\n    source  %d\n    target  %d\n  ]\n",
		gml_id(from),
		gml_id(to),
	)
}

@(private = "file")
print_gml :: proc "contextless" (core: ^Core) {
	graph := graph_of(core)
	print_text(core, "graph\n[\nhierarchic 1\nlabel \"\"\ndirected 1\n")
	rz_agraph_foreach(graph, print_node_gml, core.cons)
	rz_agraph_foreach_edge(graph, print_edge_gml, core.cons)
	print_text(core, "]\n")
}

@(export)
rz_core_agraph_print :: proc "c" (core: ^Core, format: Graph_Format) -> c.bool {
	#partial switch format {
	case .Ascii_Art:
		print_ascii(core)
	case .Sdb:
		print_sdb(core)
	case .Visual:
		rz_core_agraph_print_interactive(core)
	case .Dot:
		print_dot(core)
	case .Cmd:
		print_commands(core)
	case .Json, .Json_Disasm:
		print_graph_json(core)
	case .Gml:
		print_gml(core)
	case:
		util.warn_if_reached()
	}
	return true
}

// Whether the nodes of the graph get shortcuts for seeking.
@(export)
rz_core_agraph_is_shortcuts :: proc "c" (core: ^Core, graph: ^Ascii_Graph) -> c.bool {
	if !util.precondition(graph != nil && core != nil) {
		return false
	}
	return graph.is_interactive && config.rz_config_get_i(core.config, "graph.nodejmps") != 0
}

@(export)
rz_core_agraph_add_shortcut :: proc "c" (
	core: ^Core,
	graph: ^Ascii_Graph,
	node: ^Ascii_Node,
	addr: u64,
	title: cstring,
) -> c.bool {
	if !util.precondition(core != nil && graph != nil && node != nil && title != nil) {
		return false
	}
	shortcut := rz_core_add_asmqjmp(core, addr)
	if shortcut == nil {
		return false
	}
	defer util.free(rawptr(shortcut))
	key := util.rz_str_newf("agraph.nodes.%s.shortcut", title)
	util.sdb_set(graph.db, key, shortcut)
	util.free(rawptr(key))
	// The title is followed by " [shortcut]"
	node.shortcut_w = u32(util.strlen(shortcut)) + 3
	return true
}

// Replaces the content of core.graph with the graph, whose data is of
// ^util.Graph_Node_Info.
@(export)
rz_core_agraph_apply :: proc "c" (core: ^Core, graph: ^util.Graph) -> c.bool {
	if core == nil || core.graph == nil || graph == nil {
		return false
	}
	target := graph_of(core)
	is_utf8 := config.rz_config_get_b(core.config, "scr.utf8")
	if !rz_core_create_agraph_from_graph_at(target, graph, false, is_utf8) {
		return false
	}
	if rz_core_agraph_is_shortcuts(core, target) {
		for graph_node in util.graph_nodes(target.graph) {
			if graph_node != nil {
				node := (^Ascii_Node)(graph_node.data)
				rz_core_agraph_add_shortcut(core, target, node, node.offset, node.title)
			}
		}
	}
	return true
}
