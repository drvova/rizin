// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ag: graphs of the program and the graph which the user draws.
package rz_core

import "core:c"
import util "rz:util/odin"

// A graph of the whole program instead of one address.
@(private = "file")
EVERYTHING :: max(u64)

@(private = "file")
GRAPH_FORMATS := [?]cstring {
	"ascii",
	"cmd",
	"dot",
	"gml",
	"json",
	"json_disasm",
	"sdb",
	"interactive",
}

// The caller owns the array, which ends with nil, and its strings.
@(export)
rz_analysis_graph_format_choices :: proc "c" (core: ^Core) -> [^]cstring {
	choices := ([^]cstring)(util.malloc((len(GRAPH_FORMATS) + 1) * size_of(cstring)))
	if choices == nil {
		return nil
	}
	for format, index in GRAPH_FORMATS {
		choices[index] = util.rz_str_dup(format)
	}
	choices[len(GRAPH_FORMATS)] = nil
	return choices
}

@(private = "file")
print_graph :: proc "contextless" (
	core: ^Core,
	addr: u64,
	type: Graph_Type,
	format_name: cstring,
) -> Command_Status {
	format := rz_core_graph_format_from_string(format_name)
	if format == .Unknown {
		return .Error
	}
	return status_of(rz_core_graph_print(core, addr, type, format))
}

@(export)
rz_analysis_graph_dataref_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Dataref, argv[1])
}

@(export)
rz_analysis_graph_dataref_global_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, EVERYTHING, .Dataref, argv[1])
}

@(export)
rz_analysis_graph_callgraph_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Funcall, argv[1])
}

@(export)
rz_analysis_graph_callgraph_global_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, EVERYTHING, .Funcall, argv[1])
}

@(export)
rz_analysis_graph_bb_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Block_Fun, argv[1])
}

@(export)
rz_analysis_graph_imports_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, EVERYTHING, .Import, argv[1])
}

@(export)
rz_analysis_graph_refs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Ref, argv[1])
}

@(export)
rz_analysis_graph_refs_global_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, EVERYTHING, .Ref, argv[1])
}

@(export)
rz_analysis_graph_normal_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Normal, argv[1])
}

@(export)
rz_analysis_graph_line_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Line, argv[1])
}

@(export)
rz_analysis_graph_xrefs_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Xref, argv[1])
}

@(export)
rz_analysis_graph_il_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Il, argv[1])
}

@(export)
rz_analysis_graph_icfg_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Icfg, argv[1])
}

@(export)
rz_analysis_graph_cfg_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	return print_graph(core, core.offset, .Cfg, argv[1])
}

@(export)
rz_analysis_graph_custom_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	format := rz_core_graph_format_from_string(argv[1])
	if format == .Unknown {
		return .Error
	}
	return status_of(rz_core_agraph_print(core, format))
}

// Arguments: the type, the path and optionally -global.
@(export)
rz_analysis_graph_write_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	if util.str_is_empty(argv[1]) || util.str_is_empty(argv[2]) {
		return .Error
	}
	type := rz_core_graph_type_from_string(argv[1])
	if type == .Unknown {
		return .Error
	}
	is_global := argc > 3 && (argv[3] == "-global" || argv[3] == "-g")
	addr := EVERYTHING if is_global else core.offset
	return status_of(rz_core_graph_write(core, addr, type, argv[2]))
}

@(export)
rz_analysis_graph_custom_clear_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_agraph_reset(core)
	return .Ok
}

@(export)
rz_analysis_graph_custom_node_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_agraph_add_node(core, argv[1], argv[2] if argc > 2 else "")
	return .Ok
}

@(export)
rz_analysis_graph_custom_node_remove_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_agraph_del_node(core, argv[1])
	return .Ok
}

@(export)
rz_analysis_graph_custom_edge_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_agraph_add_edge(core, argv[1], argv[2])
	return .Ok
}

@(export)
rz_analysis_graph_custom_edge_remove_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	rz_core_agraph_del_edge(core, argv[1], argv[2])
	return .Ok
}
