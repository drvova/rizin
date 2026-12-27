// SPDX-FileCopyrightText: 2014-2020 pancake
// SPDX-FileCopyrightText: 2014-2020 ret2libc
// SPDX-License-Identifier: LGPL-3.0-only

// ASCII graphs: their nodes and edges, and the database which describes them.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
MAX_TITLE_LENGTH :: 255

@(private)
Node_Key :: [384]u8

// Returns the key of the field in the database of the graph. It is borrowed from the buffer.
@(private)
node_key :: proc "contextless" (buffer: ^Node_Key, title, field: cstring) -> cstring {
	libc.snprintf(raw_data(buffer), len(buffer), "agraph.nodes.%s.%s", title, field)
	return cstring(raw_data(buffer))
}

@(private = "file")
free_node :: proc "c" (data: rawptr) {
	node := (^Ascii_Node)(data)
	util.free(rawptr(node.title))
	util.free(rawptr(node.body))
	util.free(node)
}

@(private = "file")
create_node_tables :: proc "contextless" (graph: ^Ascii_Graph) {
	graph.nodes = util.ht_sp_new(.Constant, nil, free_node)
	graph.dummy_nodes = util.rz_list_newf(free_node)
}

@(private = "file")
init_database :: proc "contextless" (graph: ^Ascii_Graph) {
	set_encoded :: proc "contextless" (db: ^util.Sdb, key, text: cstring) {
		encoded := util.sdb_encode(([^]u8)(text), -1)
		util.sdb_set(db, key, cstring(encoded))
		util.free(encoded)
	}
	palette := &graph.cons.current.pal
	util.sdb_bool_set(graph.db, "agraph.is_callgraph", graph.is_callgraph)
	set_encoded(graph.db, "agraph.color_box", palette.graph_box)
	set_encoded(graph.db, "agraph.color_box2", palette.graph_box2)
	set_encoded(graph.db, "agraph.color_box3", palette.graph_box3)
	set_encoded(graph.db, "agraph.color_true", palette.graph_true)
	set_encoded(graph.db, "agraph.color_false", palette.graph_false)
}

// The graph owns the canvas.
@(export)
rz_agraph_new :: proc "c" (canvas: ^cons.Canvas, console: ^cons.Cons) -> ^Ascii_Graph {
	graph := new_zeroed(Ascii_Graph)
	if graph == nil {
		return nil
	}
	graph.cons = console
	graph.can = canvas
	graph.dummy = true
	graph.need_reload_nodes = true
	graph.show_node_titles = true
	graph.show_node_body = true
	graph.force_update_seek = 1
	graph.edgemode = 2
	graph.zoom = ZOOM_DEFAULT
	graph.hints = true
	graph.movspeed = DEFAULT_SPEED
	graph.graph = util.rz_graph_new(.List, nil, nil, free_edge_data)
	graph.db = util.sdb_new0()
	create_node_tables(graph)
	util.rz_vector_init(&graph.ghits.word_list, size_of(Text_Location), nil, nil)
	init_database(graph)
	return graph
}

@(export)
rz_agraph_free :: proc "c" (graph: ^Ascii_Graph) {
	if graph == nil {
		return
	}
	util.ht_sp_free(graph.nodes)
	util.rz_list_free(graph.dummy_nodes)
	util.rz_graph_free(graph.graph)
	util.rz_list_free(graph.edges)
	util.free(rawptr(graph.title))
	util.sdb_free(graph.db)
	cons.rz_cons_canvas_free(graph.can)
	util.free(graph)
}

// Removes the nodes and the title. The options are kept.
@(export)
rz_agraph_reset :: proc "c" (graph: ^Ascii_Graph) {
	util.ht_sp_free(graph.nodes)
	util.rz_list_free(graph.dummy_nodes)
	util.rz_graph_reset(graph.graph)
	rz_agraph_set_title(graph, nil)
	util.sdb_reset(graph.db)
	if graph.edges != nil {
		util.rz_list_purge(graph.edges)
	}
	create_node_tables(graph)
	graph.curnode = nil
	graph.update_seek_on = nil
	graph.need_reload_nodes = false
	graph.need_set_layout = true
	graph.need_update_dim = 1
	graph.next_edge_creation_order = 0
	graph.has_dummy_nodes = false
	graph.x, graph.y, graph.w, graph.h = 0, 0, 0, 0
	init_database(graph)
}

@(export)
rz_agraph_set_title :: proc "c" (graph: ^Ascii_Graph, title: cstring) {
	util.free(rawptr(graph.title))
	graph.title = util.rz_str_dup(title)
	util.sdb_set(graph.db, "agraph.title", graph.title)
}

@(private = "file")
shorten_title :: proc "contextless" (title: cstring) -> cstring {
	return cstring(util.rz_str_trunc_ellipsis(title, MAX_TITLE_LENGTH))
}

@(export)
rz_agraph_get_first_node :: proc "c" (graph: ^Ascii_Graph) -> ^Ascii_Node {
	if graph == nil {
		return nil
	}
	index: int
	node, _ := next_ascii_node(graph, &index)
	return node
}

@(export)
rz_agraph_get_node :: proc "c" (graph: ^Ascii_Graph, title: cstring) -> ^Ascii_Node {
	if title == nil {
		return nil
	}
	shortened := shorten_title(title)
	if shortened == nil {
		return nil
	}
	defer util.free(rawptr(shortened))
	return (^Ascii_Node)(util.ht_sp_find(graph.nodes, shortened, nil))
}

// Adds the node to the database, with the body without a newline at the end.
@(private = "file")
store_node :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node) {
	util.sdb_array_add(graph.db, "agraph.nodes", node.title)
	length := util.strlen(node.body)
	if length > 0 && ([^]u8)(node.body)[length - 1] == '\n' {
		length -= 1
	}
	encoded := util.sdb_encode(([^]u8)(node.body), c.int(length))
	key: Node_Key
	util.sdb_set_owned(graph.db, node_key(&key, node.title, "body"), ([^]u8)(util.rz_str_newf("base64:%s", encoded)))
	util.free(encoded)
}

// Returns the node with the title if there is one, which is not changed. Nodes without a title cannot
// be found later. The graph owns the result.
@(export)
rz_agraph_add_node :: proc "c" (graph: ^Ascii_Graph, title, body: cstring) -> ^Ascii_Node {
	if existing := rz_agraph_get_node(graph, title); existing != nil {
		return existing
	}
	node := new_zeroed(Ascii_Node)
	if node == nil {
		return nil
	}
	node.title = shorten_title(title) if title != nil else util.rz_str_dup("")
	node.body = util.rz_str_dup(body if body != nil else "")
	node.layer = -1
	node.pos_in_layer = -1
	node.klass = -1
	node.offset = max(u64)
	if util.rz_graph_add_node(graph.graph, node, &node.gnode) == .Error {
		util.warn_if_reached()
	}
	if util.str_is_empty(node.title) || graph.is_il {
		util.rz_list_append(graph.dummy_nodes, node)
	} else {
		util.ht_sp_update(graph.nodes, node.title, node)
		store_node(graph, node)
	}
	return node
}

@(private = "file", rodata)
NODE_FIELDS := [?]cstring{"body", "x", "y", "w", "h", "neighbours"}

@(export)
rz_agraph_del_node :: proc "c" (graph: ^Ascii_Graph, title: cstring) -> c.bool {
	node := rz_agraph_get_node(graph, title)
	if node == nil {
		return false
	}
	remove_dummy_nodes(graph)
	util.sdb_array_remove(graph.db, "agraph.nodes", node.title)
	key: Node_Key
	for i in 0 ..< len(NODE_FIELDS) {
		util.sdb_set(graph.db, node_key(&key, node.title, NODE_FIELDS[i]), nil)
	}
	cursor := edges_of(graph, node, .In)
	for edge in next_edge(&cursor) {
		util.sdb_array_remove(graph.db, node_key(&key, ascii_node(edge.from).title, "neighbours"), node.title)
	}

	if graph.curnode == node.gnode {
		graph.curnode = nil
	}
	if graph.update_seek_on == node {
		graph.update_seek_on = nil
	}
	util.rz_graph_del_node(graph.graph, node.gnode)
	node.gnode = nil
	util.ht_sp_delete(graph.nodes, node.title)
	return true
}

@(export)
rz_agraph_add_edge :: proc "c" (graph: ^Ascii_Graph, from, to: ^Ascii_Node) {
	if !util.precondition(graph != nil && from != nil && to != nil) {
		return
	}
	remove_dummy_nodes(graph)
	add_new_edge(graph, from.gnode, to.gnode)
	key: Node_Key
	util.sdb_array_add(graph.db, node_key(&key, from.title, "neighbours"), to.title)
}

// Same as rz_agraph_add_edge() with the position of the edge among the outgoing edges
@(export)
rz_agraph_add_edge_at :: proc "c" (graph: ^Ascii_Graph, from, to: ^Ascii_Node, nth: c.int) {
	if !util.precondition(graph != nil && from != nil && to != nil) {
		return
	}
	remove_dummy_nodes(graph)
	key: Node_Key
	util.sdb_array_insert(graph.db, node_key(&key, from.title, "neighbours"), nth, to.title)
	add_new_edge(graph, from.gnode, to.gnode, nth)
}

@(private)
delete_edge :: proc "contextless" (graph: ^Ascii_Graph, from, to: ^Ascii_Node) {
	key: Node_Key
	util.sdb_array_remove(graph.db, node_key(&key, from.title, "neighbours"), to.title)
	util.rz_graph_del_edge(graph.graph, from.gnode, to.gnode)
}

@(export)
rz_agraph_del_edge :: proc "c" (graph: ^Ascii_Graph, from, to: ^Ascii_Node) {
	if util.precondition(graph != nil && from != nil && to != nil) {
		remove_dummy_nodes(graph)
		delete_edge(graph, from, to)
	}
}

@(private = "file")
Visitor :: struct {
	graph:         ^Ascii_Graph,
	node_callback: Ascii_Node_Callback,
	edge_callback: Ascii_Edge_Callback,
	user:          rawptr,
}

@(private = "file")
visit_node :: proc "c" (user: rawptr, _: cstring, value: rawptr) -> c.bool {
	visitor := (^Visitor)(user)
	visitor.node_callback((^Ascii_Node)(value), visitor.user)
	return true
}

@(private = "file")
visit_edges :: proc "c" (user: rawptr, _: cstring, value: rawptr) -> c.bool {
	visitor := (^Visitor)(user)
	node := (^Ascii_Node)(value)
	edges := collect_edges(visitor.graph, node, .Out, true)
	defer util.rz_pvector_fini(&edges)
	for edge in pointers_of(&edges, ^util.Graph_Edge) {
		visitor.edge_callback(node, ascii_node(edge.to), visitor.user)
	}
	return true
}

// Visits the nodes which have a title, in no particular order.
@(export)
rz_agraph_foreach :: proc "c" (graph: ^Ascii_Graph, callback: Ascii_Node_Callback, user: rawptr) {
	visitor := Visitor {
		node_callback = callback,
		user          = user,
	}
	util.ht_sp_foreach(graph.nodes, visit_node, &visitor)
}

// Visits the outgoing edges of the nodes which have a title.
@(export)
rz_agraph_foreach_edge :: proc "c" (graph: ^Ascii_Graph, callback: Ascii_Edge_Callback, user: rawptr) {
	visitor := Visitor {
		graph         = graph,
		edge_callback = callback,
		user          = user,
	}
	remove_dummy_nodes(graph)
	util.ht_sp_foreach(graph.nodes, visit_edges, &visitor)
}

@(export)
rz_agraph_set_curnode :: proc "c" (graph: ^Ascii_Graph, node: ^Ascii_Node) {
	if node == nil {
		return
	}
	graph.curnode = node.gnode
	util.sdb_set(graph.db, "agraph.curnode", node.title)
	if graph.on_curnode_change != nil {
		graph.on_curnode_change(node, graph.on_curnode_change_data)
	}
}

// Appends the titles of the targets, separated by commas. If branches are known, the title is at the
// position of the edge, and that of the true branch stays empty.
@(private = "file")
append_neighbors :: proc "contextless" (output: ^util.String_Buffer, edges: []^util.Graph_Edge) {
	has_false_branch := false
	last_position: c.int = -1
	for edge in edges {
		data := edge_data(edge)
		has_false_branch |= data.kind == .False
		last_position = max(last_position, data.nth)
	}
	if !has_false_branch || last_position < 0 {
		for edge, index in edges {
			if index > 0 {
				util.rz_strbuf_append(output, ",")
			}
			util.rz_strbuf_append(output, ascii_node(edge.to).title)
		}
		return
	}
	for position in 0 ..= last_position {
		if position > 0 {
			util.rz_strbuf_append(output, ",")
		}
		for edge in edges {
			data := edge_data(edge)
			if data.nth == position && data.kind != .True {
				util.rz_strbuf_append(output, ascii_node(edge.to).title)
				break
			}
		}
	}
}

@(private = "file")
store_neighbors :: proc "contextless" (graph: ^Ascii_Graph, node: ^Ascii_Node) {
	edges := collect_edges(graph, node, .Out, true)
	defer util.rz_pvector_fini(&edges)
	output: util.String_Buffer
	util.rz_strbuf_init(&output)
	defer util.rz_strbuf_fini(&output)
	append_neighbors(&output, pointers_of(&edges, ^util.Graph_Edge))
	is_empty := util.rz_strbuf_is_empty(&output)
	key: Node_Key
	util.sdb_set(
		graph.db,
		node_key(&key, node.title, "neighbours"),
		nil if is_empty else cstring(util.rz_strbuf_get(&output)),
	)
}

// Lays out the graph and returns its database, which is borrowed.
@(export)
rz_agraph_get_sdb :: proc "c" (graph: ^Ascii_Graph) -> ^util.Sdb {
	graph.need_update_dim = 1
	graph.need_set_layout = true
	update_graph(&{graph = graph})
	remove_dummy_nodes(graph)
	index: int
	for node in next_ascii_node(graph, &index) {
		if !util.str_is_empty(node.title) {
			store_neighbors(graph, node)
		}
	}
	return graph.db
}

@(export)
rz_agraph_print :: proc "c" (graph: ^Ascii_Graph) {
	print_graph(&{graph = graph})
	if util.rz_graph_get_n_nodes(graph.graph) > 0 {
		cons.rz_cons_newline(graph.cons)
	}
}

// Writes the elements of an array.
@(export)
rz_agraph_print_json :: proc "c" (graph: ^Ascii_Graph, pj: ^util.Pj) {
	if pj == nil {
		return
	}
	remove_dummy_nodes(graph)
	index: int
	for node in next_ascii_node(graph, &index) {
		util.pj_o(pj)
		util.pj_ki(pj, "id", c.int(node.gnode.vec_id))
		util.pj_ks(pj, "title", node.title)
		util.pj_ks(pj, "body", node.body)
		util.pj_ka(pj, "out_nodes")
		edges := collect_edges(graph, node, .Out, true)
		for edge in pointers_of(&edges, ^util.Graph_Edge) {
			util.pj_i(pj, c.int(edge.to.vec_id))
		}
		util.rz_pvector_fini(&edges)
		util.pj_end(pj)
		util.pj_end(pj)
	}
}
