// SPDX-FileCopyrightText: 2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-FileCopyrightText: 2020 karliss <karlis3p70l1ij@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// The JSON writer is a PJ.
@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_replace_ch :: proc(text: [^]u8, from, to: i8, global: c.bool) -> c.int ---
	pj_new :: proc() -> rawptr ---
	pj_drain :: proc(json: rawptr) -> [^]u8 ---
	pj_o :: proc(json: rawptr) -> rawptr ---
	pj_a :: proc(json: rawptr) -> rawptr ---
	pj_end :: proc(json: rawptr) -> rawptr ---
	pj_k :: proc(json: rawptr, key: cstring) -> rawptr ---
	pj_n :: proc(json: rawptr, value: u64) -> rawptr ---
	pj_kn :: proc(json: rawptr, key: cstring, value: u64) -> rawptr ---
	pj_kb :: proc(json: rawptr, key: cstring, value: c.bool) -> rawptr ---
	pj_ks :: proc(json: rawptr, key, value: cstring) -> rawptr ---
}

// Mirrors RzGraphNodeType in rz_graph_drawable.h.
Graph_Node_Type :: enum c.int {
	None,
	Default,
	CFG,
	ICFG,
}

// Mirrors the flags in RzGraphNodeSubType.
Graph_Node_Flag :: enum u32 {
	Entry,
	Call,
	Return,
	Exit,
	Condition,
	Malloc,
}
Graph_Node_Flags :: bit_set[Graph_Node_Flag;u32]

// Mirrors RzGraphNodeInfo.
Graph_Node_Info :: struct {
	type:       Graph_Node_Type,
	flags:      Graph_Node_Flags,
	using data: struct #raw_union {
		// For .Default.
		text: struct {
			title:  cstring,
			body:   cstring,
			offset: u64,
		},
		// For .CFG. call_address is max(u64) if invalid.
		cfg:  struct {
			address:      u64,
			call_address: u64,
		},
		// For .ICFG.
		icfg: struct {
			address:   u64,
			is_malloc: c.bool,
		},
	},
}

// test_graph_layout checks the C side of the same layout.
#assert(offset_of(Graph_Node_Info, flags) == 4)
#assert(offset_of(Graph_Node_Info, data) == 8)
#assert(offset_of(type_of(Graph_Node_Info{}.text), body) == size_of(rawptr))
#assert(offset_of(type_of(Graph_Node_Info{}.text), offset) == 2 * size_of(rawptr))
#assert(offset_of(type_of(Graph_Node_Info{}.cfg), call_address) == 8)
#assert(offset_of(type_of(Graph_Node_Info{}.icfg), is_malloc) == 8)
#assert(size_of(Graph_Node_Info) == 16 + 2 * size_of(rawptr))

@(private = "file")
append_annotation :: proc "contextless" (buffer: ^String_Buffer, flags: Graph_Node_Flags, utf8: bool) {
	Symbol :: struct {
		flag:        Graph_Node_Flag,
		utf8, ascii: cstring,
	}
	@(static, rodata)
	symbols := [?]Symbol {
		{.Entry, "↓", "e"},
		{.Call, "⇢", "C"},
		{.Return, "↑", "r"},
		{.Condition, "⤹", "c"},
		{.Exit, "⭳", "E"},
	}
	rz_strbuf_append(buffer, " " if utf8 else " (")
	if flags == {} {
		rz_strbuf_append(buffer, "○" if utf8 else ".")
	}
	for symbol in symbols {
		if symbol.flag in flags {
			rz_strbuf_append(buffer, symbol.utf8 if utf8 else symbol.ascii)
		}
	}
	if !utf8 {
		rz_strbuf_append(buffer, ")")
	}
}

// Returns symbols for the flags of a CFG node, to be released with free().
@(export)
rz_graph_get_node_subtype_annotation :: proc "c" (flags: Graph_Node_Flags, utf8: c.bool) -> [^]u8 {
	buffer: String_Buffer
	append_annotation(&buffer, flags, bool(utf8))
	return rz_strbuf_drain_nofree(&buffer)
}

// Returns data if it has a known type, otherwise nil.
@(export)
rz_graph_get_node_info_data :: proc "c" (data: rawptr) -> ^Graph_Node_Info {
	if !precondition(data != nil) {
		return nil
	}
	info := (^Graph_Node_Info)(data)
	#partial switch info.type {
	case .Default, .CFG, .ICFG:
		return info
	}
	rz_log(#procedure, #file, #line, .Error, nil, "Unhandled graph node info type %d\n", c.int(info.type))
	return nil
}

@(export)
rz_graph_free_node_info :: proc "c" (data: rawptr) {
	if data == nil {
		return
	}
	info := (^Graph_Node_Info)(data)
	#partial switch info.type {
	case .Default:
		free(rawptr(info.text.body))
		free(rawptr(info.text.title))
	case .CFG, .ICFG:
	case:
		rz_log(#procedure, #file, #line, .Warn, nil, "Not handled RzGraphNodeInfoType\n")
	}
	free(info)
}

@(private = "file")
info_new :: proc "contextless" (type: Graph_Node_Type, flags: Graph_Node_Flags) -> ^Graph_Node_Info {
	info := (^Graph_Node_Info)(calloc(1, size_of(Graph_Node_Info)))
	if info != nil {
		info.type = type
		info.flags = flags
	}
	return info
}

// The strings are copied and may be nil. This and the following functions return
// info to be released with rz_graph_free_node_info(), or nil on failure.
@(export)
rz_graph_create_node_info_default :: proc "c" (title, body: cstring, offset: u64) -> ^Graph_Node_Info {
	info := info_new(.Default, {})
	if info != nil {
		info.text = {
			title  = rz_str_dup(title) if title != nil else nil,
			body   = rz_str_dup(body) if body != nil else nil,
			offset = offset,
		}
	}
	return info
}

// type is ignored.
@(export)
rz_graph_create_node_info_cfg :: proc "c" (
	address, call_address: u64,
	type: Graph_Node_Type,
	flags: Graph_Node_Flags,
) -> ^Graph_Node_Info {
	info := info_new(.CFG, flags)
	if info != nil {
		info.cfg = {address, call_address}
	}
	return info
}

// type is ignored.
@(export)
rz_graph_create_node_info_icfg :: proc "c" (
	address: u64,
	type: Graph_Node_Type,
	flags: Graph_Node_Flags,
) -> ^Graph_Node_Info {
	info := info_new(.ICFG, flags)
	if info != nil {
		info.icfg = {address, .Malloc in flags}
	}
	return info
}

// Returns the new node, or the existing one if the graph has one with the same
// identifier.
@(export)
rz_graph_add_node_info :: proc "c" (graph: ^Graph, title, body: cstring, offset: u64) -> ^Graph_Node {
	if !precondition(graph != nil) {
		return nil
	}
	info := rz_graph_create_node_info_default(title, body, offset)
	if info == nil {
		return nil
	}
	node: ^Graph_Node
	status := rz_graph_add_node(graph, info, &node)
	// The graph frees the data of an existing node itself, if it knows how to.
	if status == .Error || (status == .Existed && graph.node_data_free == nil) {
		rz_graph_free_node_info(info)
	}
	return node
}

// Returns the position of each node among the existing ones, indexed by
// Graph_Node.vec_id, to be released with free(). Unlike the indices and the
// identifiers, it does not depend on deleted nodes and addresses.
@(private = "file")
positions_new :: proc "contextless" (graph: ^Graph) -> [^]u64 {
	nodes := graph_nodes(graph)
	positions := ([^]u64)(malloc(c.size_t(len(nodes) + 1) * size_of(u64)))
	if positions == nil {
		return nil
	}
	position: u64
	for node, i in nodes {
		if node != nil {
			positions[i] = position
			position += 1
		}
	}
	return positions
}

@(private = "file")
node_info :: #force_inline proc "contextless" (node: ^Graph_Node) -> ^Graph_Node_Info {
	return (^Graph_Node_Info)(node.data)
}

@(private = "file")
UNHANDLED_TYPE :: "Unhandled node type. Graph node either doesn't support dot graph printing or it isn't implemented.\n"

// Returns false if the type of the node is unknown.
@(private = "file")
append_dot_node :: proc "contextless" (dot: ^String_Buffer, info: ^Graph_Node_Info, position: u64) -> bool {
	Suffix :: struct {
		flag: Graph_Node_Flag,
		text: cstring,
	}
	@(static, rodata)
	suffixes := [?]Suffix {
		{.Entry, " (entry)"},
		{.Call, " (call)"},
		{.Return, " (ret)"},
		{.Condition, " (cond)"},
		{.Exit, " (exit)"},
	}
	label: String_Buffer
	defer rz_strbuf_fini(&label)
	url: cstring
	#partial switch info.type {
	case .CFG:
		rz_strbuf_appendf(&label, "0x%llx", c.ulonglong(info.cfg.address))
		for suffix in suffixes {
			if suffix.flag in info.flags {
				rz_strbuf_append(&label, suffix.text)
			}
		}
		url = cstring(rz_strbuf_get(&label))
	case .ICFG:
		rz_strbuf_appendf(&label, "0x%llx", c.ulonglong(info.icfg.address))
		if info.flags == {.Malloc} {
			rz_strbuf_append(&label, " (alloc)")
		}
		url = cstring(rz_strbuf_get(&label))
	case .Default:
		url = info.text.title
		body := ([^]u8)(info.text.body)
		if body != nil && body[0] != 0 {
			rz_str_replace_ch(body, '"', '\'', true)
			rz_strbuf_appendf(&label, "%s\\n%s", info.text.title, info.text.body)
		} else {
			rz_strbuf_append(&label, info.text.title)
		}
	case:
		return false
	}
	rz_strbuf_appendf(
		dot,
		"%lld [URL=\"%s\", color=\"lightgray\", label=\"%s\"]\n",
		c.longlong(position),
		url,
		cstring(rz_strbuf_get(&label)),
	)
	return true
}

// Returns the graph in the dot format, to be released with free(), or nil if a
// node has an unknown type. The optional properties are added to the defaults for
// nodes and edges. Double quotes in the bodies of the nodes are replaced.
@(export)
rz_graph_drawable_to_dot :: proc "c" (graph: ^Graph, node_properties, edge_properties: cstring) -> [^]u8 {
	if !precondition(graph != nil) {
		return nil
	}
	positions := positions_new(graph)
	if positions == nil {
		return nil
	}
	defer free(positions)
	dot: String_Buffer
	rz_strbuf_appendf(
		&dot,
		"digraph code {\nrankdir=LR;\noutputorder=edgesfirst\ngraph [bgcolor=azure];\n" +
		"edge [arrowhead=normal, color=\"#3030c0\" style=bold weight=2 %s];\n" +
		"node [fillcolor=white, style=filled shape=box fontsize=\"8\" %s];\n",
		edge_properties if edge_properties != nil else "",
		node_properties if node_properties != nil else "",
	)
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		position := positions[node.vec_id]
		if !append_dot_node(&dot, node_info(node), position) {
			rz_log(#procedure, #file, #line, .Error, nil, UNHANDLED_TYPE)
			rz_strbuf_fini(&dot)
			return nil
		}
		edges := graph_edge_cursor(graph, node.vec_id, .Out)
		for edge in graph_next_edge(&edges) {
			rz_strbuf_appendf(&dot, "%lld -> %lld\n", c.longlong(position), c.longlong(positions[edge.to.vec_id]))
		}
	}
	rz_strbuf_append(&dot, "}\n")
	return rz_strbuf_drain_nofree(&dot)
}

// Append the graph as an object to json, a PJ. Offsets of nodes with a text are
// only included if use_offset is set.
@(export)
rz_graph_drawable_to_json :: proc "c" (graph: ^Graph, json: rawptr, use_offset: c.bool) {
	if !precondition(graph != nil && json != nil) {
		return
	}
	positions := positions_new(graph)
	if positions == nil {
		return
	}
	defer free(positions)
	pj_o(json)
	pj_k(json, "nodes")
	pj_a(json)
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		pj_o(json)
		pj_kn(json, "id", positions[node.vec_id])
		info := node_info(node)
		#partial switch info.type {
		case .Default:
			if info.text.title != nil {
				pj_ks(json, "title", info.text.title)
			}
			if info.text.body != nil {
				pj_ks(json, "body", info.text.body)
			}
			if use_offset {
				pj_kn(json, "offset", info.text.offset)
			}
		case .ICFG:
			pj_kn(json, "address", info.icfg.address)
			pj_kb(json, "is_malloc", .Malloc in info.flags)
		case .CFG:
			pj_kn(json, "address", info.cfg.address)
			pj_kb(json, "is_call", .Call in info.flags)
			if .Call in info.flags && info.cfg.call_address != max(u64) {
				pj_kn(json, "call_address", info.cfg.call_address)
			}
			pj_kb(json, "is_entry", .Entry in info.flags)
			pj_kb(json, "is_exit", .Exit in info.flags)
			pj_kb(json, "is_return", .Return in info.flags)
		}
		pj_k(json, "out_nodes")
		pj_a(json)
		edges := graph_edge_cursor(graph, node.vec_id, .Out)
		for edge in graph_next_edge(&edges) {
			pj_n(json, positions[edge.to.vec_id])
		}
		pj_end(json)
		pj_end(json)
	}
	pj_end(json)
	pj_end(json)
}

// Same as rz_graph_drawable_to_json(), but returns a line to be released with
// free().
@(export)
rz_graph_drawable_to_json_str :: proc "c" (graph: ^Graph, use_offset: c.bool) -> [^]u8 {
	if !precondition(graph != nil) {
		return nil
	}
	json := pj_new()
	if json == nil {
		return nil
	}
	rz_graph_drawable_to_json(graph, json, use_offset)
	text := pj_drain(json)
	defer free(text)
	line: String_Buffer
	rz_strbuf_append(&line, cstring(text))
	rz_strbuf_append(&line, "\n")
	return rz_strbuf_drain_nofree(&line)
}

// Returns the title which identifies a node in the commands. CFG and iCFG nodes
// get the same one as in the ASCII art graph, which is stored in buffer.
@(private = "file")
command_title :: proc "contextless" (info: ^Graph_Node_Info, buffer: ^String_Buffer) -> cstring {
	#partial switch info.type {
	case .CFG:
		rz_strbuf_setf(buffer, "0x%llx", c.ulonglong(info.cfg.address))
		append_annotation(buffer, info.flags, false)
	case .ICFG:
		rz_strbuf_setf(buffer, "0x%llx", c.ulonglong(info.icfg.address))
		if .Malloc in info.flags {
			rz_strbuf_append(buffer, " (alloc)")
		}
	case:
		return info.text.title
	}
	return cstring(rz_strbuf_get(buffer))
}

// Returns the rizin commands which create the graph, to be released with free(),
// or nil if a node has an unknown type.
@(export)
rz_graph_drawable_to_cmd :: proc "c" (graph: ^Graph) -> [^]u8 {
	if !precondition(graph != nil) {
		return nil
	}
	commands, title, target_title: String_Buffer
	defer rz_strbuf_fini(&title)
	defer rz_strbuf_fini(&target_title)
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		info := node_info(node)
		body: cstring
		#partial switch info.type {
		case .CFG, .ICFG:
		case .Default:
			body = info.text.body
		case:
			rz_log(#procedure, #file, #line, .Error, nil, "Unhandled graph node info type %d\n", c.int(info.type))
			rz_strbuf_fini(&commands)
			return nil
		}
		rz_strbuf_appendf(&commands, "agn \"%s\"", command_title(info, &title))
		length := strlen(body) if body != nil else 0
		if length > 0 {
			bytes := ([^]u8)(body)
			if bytes[length - 1] == '\n' {
				length -= 1
			}
			encoded := rz_base64_encode_dyn(bytes, length)
			rz_strbuf_appendf(&commands, " base64:%s", cstring(encoded))
			free(encoded)
		}
		rz_strbuf_append(&commands, "\n")
	}
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		from := command_title(node_info(node), &title)
		edges := graph_edge_cursor(graph, node.vec_id, .Out)
		for edge in graph_next_edge(&edges) {
			to := command_title(node_info(edge.to), &target_title)
			rz_strbuf_appendf(&commands, "age \"%s\" \"%s\"\n", from, to)
		}
	}
	return rz_strbuf_drain_nofree(&commands)
}

// Returns the graph in the Graph Modelling Language, to be released with free(),
// or nil if a node has an unknown type.
@(export)
rz_graph_drawable_to_gml :: proc "c" (graph: ^Graph) -> [^]u8 {
	if !precondition(graph != nil) {
		return nil
	}
	positions := positions_new(graph)
	if positions == nil {
		return nil
	}
	defer free(positions)
	gml, label: String_Buffer
	defer rz_strbuf_fini(&label)
	rz_strbuf_append(&gml, "graph\n[\nhierarchic 1\nlabel \"\"\ndirected 1\n")
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		info := node_info(node)
		title: cstring
		#partial switch info.type {
		case .CFG:
			title = cstring(rz_strbuf_setf(&label, "0x%llx", c.ulonglong(info.cfg.address)))
		case .ICFG:
			title = cstring(rz_strbuf_setf(&label, "0x%llx", c.ulonglong(info.icfg.address)))
		case .Default:
			title = info.text.title
		case:
			rz_log(#procedure, #file, #line, .Error, nil, UNHANDLED_TYPE)
			rz_strbuf_fini(&gml)
			return nil
		}
		rz_strbuf_appendf(
			&gml,
			"  node [\n    id  %lld\n    label  \"%s\"\n  ]\n",
			c.longlong(positions[node.vec_id]),
			title,
		)
	}
	for node in graph_nodes(graph) {
		if node == nil {
			continue
		}
		edges := graph_edge_cursor(graph, node.vec_id, .Out)
		for edge in graph_next_edge(&edges) {
			rz_strbuf_appendf(
				&gml,
				"  edge [\n    source  %lld\n    target  %lld\n  ]\n",
				c.longlong(positions[node.vec_id]),
				c.longlong(positions[edge.to.vec_id]),
			)
		}
	}
	rz_strbuf_append(&gml, "]\n")
	return rz_strbuf_drain_nofree(&gml)
}
