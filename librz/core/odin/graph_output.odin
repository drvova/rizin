// SPDX-FileCopyrightText: 2022 imbillow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Selects the kind of a graph, and prints or saves it.
package rz_core

when ODIN_OS != .Linux {
	#panic("the programs for showing images of graphs are those of Unix desktops")
}

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd0 :: proc(core: ^Core, command: cstring) -> c.int ---
	rz_agraph_get_sdb :: proc(graph: ^Ascii_Graph) -> ^util.Sdb ---
}

// Returns nil for .Diff, .Custom and .Unknown, which are no graphs of the core.
@(export)
rz_core_graph :: proc "c" (core: ^Core, type: Graph_Type, addr: u64) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	#partial switch type {
	case .Dataref:
		return rz_core_graph_datarefs(core, addr)
	case .Funcall:
		return rz_core_graph_callgraph(core, addr)
	case .Block_Fun:
		return rz_core_graph_function(core, addr)
	case .Import:
		return rz_core_graph_importxrefs(core)
	case .Ref:
		return rz_core_graph_coderefs(core, addr)
	case .Xref:
		return rz_core_graph_codexrefs(core, addr)
	case .Line:
		return rz_core_graph_line(core, addr)
	case .Normal:
		return rz_core_graph_normal(core, addr)
	case .Il:
		return rz_core_graph_il(core, addr)
	case .Icfg:
		return rz_core_graph_icfg(core)
	case .Cfg:
		return rz_core_graph_cfg(core, addr)
	}
	util.warn_if_reached()
	return nil
}

@(private = "file")
Format_Name :: struct {
	name:   cstring,
	letter: cstring,
	format: Graph_Format,
}

@(private = "file", rodata)
FORMATS := [?]Format_Name {
	{"ascii", " ", .Ascii_Art},
	{"cmd", "*", .Cmd},
	{"dot", "d", .Dot},
	{"gml", "g", .Gml},
	{"json_disasm", "J", .Json_Disasm},
	{"json", "j", .Json},
	{"sdb", "k", .Sdb},
	{"interactive", "v", .Visual},
}

// The names of formats are also valid as one letter.
@(export)
rz_core_graph_format_from_string :: proc "c" (text: cstring) -> Graph_Format {
	if util.str_is_empty(text) {
		return .Ascii_Art
	}
	for i in 0 ..< len(FORMATS) {
		if text == FORMATS[i].name || text == FORMATS[i].letter {
			return FORMATS[i].format
		}
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "invalid graph format: %s\n", text)
	return .Unknown
}

@(private = "file")
Type_Name :: struct {
	name: cstring,
	type: Graph_Type,
}

@(private = "file", rodata)
TYPES := [?]Type_Name {
	{"dataref", .Dataref},
	{"funcall", .Funcall},
	{"diff", .Diff},
	{"funblock", .Block_Fun},
	{"import", .Import},
	{"ref", .Ref},
	{"line", .Line},
	{"xref", .Xref},
	{"custom", .Custom},
}

@(export)
rz_core_graph_type_from_string :: proc "c" (text: cstring) -> Graph_Type {
	if text == nil {
		return .Unknown
	}
	for i in 0 ..< len(TYPES) {
		if text == TYPES[i].name {
			return TYPES[i].type
		}
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "invalid graph type: %s\n", text)
	return .Unknown
}

// Returns false for the formats which are drawn by the graph of the core.
@(export)
rz_core_graph_print_graph :: proc "c" (
	core: ^Core,
	graph: ^util.Graph,
	format: Graph_Format,
	use_offset: c.bool,
) -> c.bool {
	if !util.precondition(core != nil && graph != nil) {
		return false
	}
	text: cstring
	switch format {
	case .Ascii_Art, .Visual, .Sdb:
		rz_core_agraph_reset(core)
		(^Ascii_Graph)(core.graph).is_interactive = format == .Visual
		rz_core_agraph_apply(core, graph)
		rz_core_agraph_print(core, format)
	case .Cmd:
		text = cstring(util.rz_graph_drawable_to_cmd(graph))
	case .Dot:
		text = rz_core_graph_to_dot_str(core, graph)
	case .Json, .Json_Disasm:
		text = cstring(util.rz_graph_drawable_to_json_str(graph, use_offset))
	case .Gml:
		text = cstring(util.rz_graph_drawable_to_gml(graph))
	case .Unknown:
		fallthrough
	case:
		util.warn_if_reached()
	}
	if text == nil {
		return false
	}
	print_text(core, text)
	util.free(rawptr(text))
	return true
}

@(export)
rz_core_graph_print :: proc "c" (core: ^Core, addr: u64, type: Graph_Type, format: Graph_Format) -> c.bool {
	graph := rz_core_graph(core, type, addr)
	if graph == nil {
		return false
	}
	defer util.rz_graph_free(graph)
	ascii_graph := (^Ascii_Graph)(core.graph)
	ascii_graph.is_callgraph = type == .Funcall || type == .Icfg
	ascii_graph.is_il = type == .Il
	rz_core_graph_print_graph(core, graph, format, type != .Il)
	return true
}

// Returns nil if there is no such program. The path is released with free().
@(private = "file")
find_program :: proc "contextless" (name: cstring) -> cstring {
	path := cstring(util.rz_file_path(name))
	if util.str_is_empty(path) || path == name {
		util.free(rawptr(path))
		return nil
	}
	return path
}

// Returns the file name of Graphviz. The shell finds it again.
@(private = "file")
find_graphviz :: proc "contextless" () -> cstring {
	path := find_program("dot")
	if path == nil {
		path = find_program("xdot")
	}
	if path == nil {
		return nil
	}
	defer util.free(rawptr(path))
	parts := util.rz_str_split_duplist(path, "/", true)
	if parts == nil {
		return nil
	}
	defer util.rz_list_free(parts)
	return cstring(util.rz_list_pop(parts))
}

@(private = "file", rodata)
VIEWERS := [?]cstring{"open", "geeqie", "gqview", "eog", "xdg-open"}

@(private = "file")
find_viewer :: proc "contextless" () -> cstring {
	for i in 0 ..< len(VIEWERS) {
		if path := find_program(VIEWERS[i]); path != nil {
			return path
		}
	}
	return nil
}

// Converts a.dot, and shows the image if the path is empty.
@(private = "file")
convert_to_image :: proc "contextless" (core: ^Core, path: cstring) -> bool {
	graphviz := find_graphviz()
	if graphviz == nil {
		libc.fprintf(libc.stderr, "Graphviz not found\n")
		return false
	}
	defer util.free(rawptr(graphviz))
	format := config.rz_config_get(core.config, "graph.gv.format")
	command: cstring
	if util.str_is_empty(path) {
		viewer := find_viewer()
		if viewer == nil {
			libc.fprintf(libc.stderr, "Cannot find a valid picture viewer\n")
			return false
		}
		defer util.free(rawptr(viewer))
		command = util.rz_str_newf("!%s -T%s -oa.%s a.dot;!%s a.%s", graphviz, format, format, viewer, format)
	} else {
		command = util.rz_str_newf("!%s -T%s -o%s a.dot;", graphviz, format, path)
	}
	defer util.free(rawptr(command))
	util.rz_log(#procedure, #file, #line, .Verbose, nil, "%s\n", command)
	rz_core_cmd0(core, command)
	return true
}

// Returns the graph in the language of Graphviz.
@(export)
rz_core_graph_to_dot_str :: proc "c" (core: ^Core, graph: ^util.Graph) -> cstring {
	if !util.precondition(core != nil && graph != nil) {
		return nil
	}
	properties := util.rz_str_newf("fontname=\"%s\"", config.rz_config_get(core.config, "graph.font"))
	defer util.free(rawptr(properties))
	return cstring(util.rz_graph_drawable_to_dot(graph, properties, nil))
}

// Returns the graph as "key=value" lines.
@(export)
rz_core_graph_to_sdb_str :: proc "c" (core: ^Core, graph: ^util.Graph) -> cstring {
	if !util.precondition(core != nil && graph != nil) {
		return nil
	}
	rz_core_agraph_reset(core)
	rz_core_agraph_apply(core, graph)
	return cstring(util.sdb_querys(rz_agraph_get_sdb((^Ascii_Graph)(core.graph)), nil, 0, "*"))
}

// Writes an image of the graph with Graphviz, and a.dot in the current directory. The
// image is shown instead if the path is empty.
@(export)
rz_core_graph_write_graph :: proc "c" (core: ^Core, graph: ^util.Graph, path: cstring) -> c.bool {
	if !util.precondition(core != nil && graph != nil && path != nil) {
		return false
	}
	text := rz_core_graph_to_dot_str(core, graph)
	if text == nil {
		return false
	}
	defer util.free(rawptr(text))
	if !util.str_is_empty(path) {
		cons.rz_cons_printf(core.cons, "Saving to file '%s'...\n", path)
		cons.rz_cons_flush(core.cons)
	}
	return util.rz_file_dump("a.dot", ([^]u8)(text), -1, false) && convert_to_image(core, path)
}

// Like rz_core_graph_write_graph() for one of the graphs of the core.
@(export)
rz_core_graph_write :: proc "c" (core: ^Core, addr: u64, type: Graph_Type, path: cstring) -> c.bool {
	if !util.precondition(core != nil && path != nil) {
		return false
	}
	graph := rz_core_graph(core, type, addr)
	if graph == nil {
		return false
	}
	defer util.rz_graph_free(graph)
	return rz_core_graph_write_graph(core, graph, path)
}
