// SPDX-FileCopyrightText: 2022 imbillow <billow.fun@gmail.com>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2023 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Graphs of the references between functions, data and imports.
package rz_core

import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private)
new_info_graph :: proc "contextless" () -> ^util.Graph {
	return util.rz_graph_new(.List, nil, util.rz_graph_free_node_info, nil)
}

// The range of functions to show in graphs of the whole file.
@(private)
Graph_Range :: struct {
	from, to: u64,
}

@(private)
graph_range :: proc "contextless" (core: ^Core) -> Graph_Range {
	return {config.rz_config_get_i(core.config, "graph.from"), config.rz_config_get_i(core.config, "graph.to")}
}

@(private)
in_graph_range :: proc "contextless" (range: Graph_Range, addr: u64) -> bool {
	is_unlimited := range.from == max(u64) && range.to == max(u64)
	return is_unlimited || range.from <= addr && addr <= range.to
}

// Adds a node for the address, which is named after the flag there if there is one.
@(private = "file")
add_address_node :: proc "contextless" (core: ^Core, graph: ^util.Graph, addr: u64) -> ^util.Graph_Node {
	item := flag.rz_flag_get_i(core.flags, addr)
	if item != nil {
		return util.rz_graph_add_node_info(graph, item.name, nil, addr)
	}
	name := util.rz_str_newf("0x%08llx", addr)
	defer util.free(rawptr(name))
	return util.rz_graph_add_node_info(graph, name, nil, addr)
}

@(private = "file")
References :: enum {
	Data,
	Code,
	Calls,
}

@(private = "file")
references_of :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	references: References,
) -> ^util.List {
	switch references {
	case .Data:
		return arch.rz_analysis_function_get_xrefs_from(function)
	case .Code:
		return arch.rz_analysis_xrefs_get_from(core.analysis, function.addr)
	case .Calls:
		return rz_core_analysis_fcn_get_calls(core, function)
	}
	return nil
}

@(private = "file")
is_data_address :: proc "contextless" (object: ^binary.Bin_Object, addr: u64) -> bool {
	section := binary.rz_bin_get_section_at(object, addr, true)
	return section != nil && section.is_data
}

@(private = "file")
add_references :: proc "contextless" (
	core: ^Core,
	graph: ^util.Graph,
	function: ^arch.Analysis_Function,
	references: References,
) {
	if function == nil {
		return
	}
	function_node := util.rz_graph_add_node_info(graph, function.name, nil, function.addr)
	if function_node == nil {
		return
	}
	object := binary.rz_bin_cur_object(core.bin) if references == .Data else nil
	xrefs := references_of(core, function, references)
	if xrefs == nil {
		return
	}
	defer util.rz_list_free(xrefs)
	node := xrefs.head
	for xref in next_list_value(&node, ^arch.Xref) {
		if references != .Data || is_data_address(object, xref.to) {
			util.rz_graph_add_edge(graph, function_node, add_address_node(core, graph, xref.to), nil)
		}
	}
}

// The function at the address, or all if it is max(u64).
@(private = "file")
reference_graph :: proc "contextless" (core: ^Core, addr: u64, references: References) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	graph := new_info_graph()
	if graph == nil {
		return nil
	}
	if addr != max(u64) {
		add_references(core, graph, arch.rz_analysis_get_fcn_in(core.analysis, addr, -1), references)
		return graph
	}
	range := graph_range(core)
	node := arch.rz_analysis_function_list(core.analysis).head
	for function in next_list_value(&node, ^arch.Analysis_Function) {
		if in_graph_range(range, function.addr) {
			add_references(core, graph, function, references)
		}
	}
	return graph
}

// Returns the graph of the data which the function at the address uses, or that of all
// functions if the address is max(u64).
@(export)
rz_core_graph_datarefs :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	return reference_graph(core, addr, .Data)
}

// Like rz_core_graph_datarefs() for the references from the first instruction.
@(export)
rz_core_graph_coderefs :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	return reference_graph(core, addr, .Code)
}

// Like rz_core_graph_datarefs() for the called functions.
@(export)
rz_core_graph_callgraph :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	return reference_graph(core, addr, .Calls)
}

@(private = "file")
add_references_to :: proc "contextless" (core: ^Core, graph: ^util.Graph, addr: u64) {
	target := add_address_node(core, graph, addr)
	if target == nil {
		return
	}
	xrefs := arch.rz_analysis_xrefs_get_to(core.analysis, addr)
	if xrefs == nil {
		return
	}
	defer util.rz_list_free(xrefs)
	node := xrefs.head
	for xref in next_list_value(&node, ^arch.Xref) {
		util.rz_graph_add_edge(graph, add_address_node(core, graph, xref.from), target, nil)
	}
}

// Returns the graph of the references to the address.
@(export)
rz_core_graph_codexrefs :: proc "c" (core: ^Core, addr: u64) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	graph := new_info_graph()
	if graph != nil {
		add_references_to(core, graph, addr)
	}
	return graph
}

// Returns 0 or max(u64) if it is unknown.
@(private = "file")
import_address :: proc "contextless" (
	object: ^binary.Bin_Object,
	import_: ^binary.Bin_Import,
	is_virtual: bool,
) -> u64 {
	symbol := binary.rz_bin_object_get_symbol_of_import(object, import_)
	switch {
	case symbol == nil:
		return max(u64)
	case is_virtual:
		return binary.rz_bin_object_get_vaddr(object, symbol.paddr, symbol.vaddr)
	}
	return symbol.paddr
}

// Returns the graph of the references to all imports, or nil without a file.
@(export)
rz_core_graph_importxrefs :: proc "c" (core: ^Core) -> ^util.Graph {
	if !util.precondition(core != nil && core.analysis != nil) {
		return nil
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return nil
	}
	graph := new_info_graph()
	if graph == nil {
		return nil
	}
	is_virtual := core.io.va != 0 || core.bin.is_debugger != 0
	for import_ in pointers_of(object.imports, ^binary.Bin_Import) {
		switch addr := import_address(object, import_, is_virtual); addr {
		case 0, max(u64):
			util.rz_graph_add_node_info(graph, import_.name, nil, 0)
		case:
			add_references_to(core, graph, addr)
		}
	}
	return graph
}
