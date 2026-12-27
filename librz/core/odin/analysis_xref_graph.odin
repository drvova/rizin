// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The command axg: the tree of the functions which lead to an address.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
MAX_INDENTATION :: 124

@(private = "file")
Xref_Tree :: struct {
	core:    ^Core,
	// Addresses whose sources are in the output
	visited: ^util.HtUU,
	// Nil for text
	pj:      ^util.Pj,
}

@(private = "file")
function_around :: proc "contextless" (core: ^Core, addr: u64) -> ^arch.Analysis_Function {
	return arch.rz_analysis_get_fcn_in_bounds(core.analysis, addr, arch.FCN_TYPE_ANY)
}

// Opens the object of the address, which close_node() closes, or prints its line.
@(private = "file")
open_node :: proc "contextless" (
	tree: ^Xref_Tree,
	function: ^arch.Analysis_Function,
	addr: u64,
	indentation: c.int,
	unknown: cstring,
) {
	pj := tree.pj
	if pj == nil {
		console := tree.core.cons
		cons.rz_cons_printf(console, "%*s- 0x%08llx", indentation, cstring(""), addr)
		if function != nil {
			cons.rz_cons_printf(console, " fcn 0x%08llx %s\n", function.addr, function.name)
		} else if unknown != nil {
			cons.rz_cons_printf(console, " %s\n", unknown)
		} else {
			cons.rz_cons_newline(console)
		}
		return
	}
	digits: [util.SDB_NUMBER_SIZE]u8
	util.pj_o(pj)
	util.pj_k(pj, cstring(util.sdb_itoa(addr, &digits[0], 10)))
	util.pj_o(pj)
	if function != nil {
		util.pj_ks(pj, "type", "fcn")
		util.pj_kn(pj, "fcn_addr", function.addr)
		util.pj_ks(pj, "name", function.name)
	} else if unknown != nil {
		util.pj_ks(pj, "type", unknown)
	}
	util.pj_ka(pj, "refs")
}

@(private = "file")
close_node :: proc "contextless" (tree: ^Xref_Tree) {
	if tree.pj != nil {
		util.pj_end(tree.pj)
		util.pj_end(tree.pj)
		util.pj_end(tree.pj)
	}
}

@(private = "file")
add_sources :: proc "contextless" (tree: ^Xref_Tree, addr: u64, level: c.int) {
	list := arch.rz_analysis_xrefs_get_to(tree.core.analysis, addr)
	defer util.rz_list_free(list)
	if list_is_empty(list) {
		return
	}
	indentation := min((level + 1) * 2, MAX_INDENTATION)
	open_node(tree, function_around(tree.core, addr), addr, indentation - 2, nil)
	for node := first_node(list); node != nil; node = node.next {
		from := xref_of(node).from
		function := function_around(tree.core, from)
		open_node(tree, function, from, indentation, "???")
		next := function.addr if function != nil else from
		if util.ht_uu_insert(tree.visited, next, 1) {
			add_sources(tree, next, level + 1)
		}
		close_node(tree)
	}
	close_node(tree)
}

@(export)
rz_analysis_xrefs_graph_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	tree := Xref_Tree {
		core    = core,
		visited = util.ht_uu_new(),
		pj      = state.d.pj if state.mode == .Json else nil,
	}
	if tree.visited == nil {
		return .Error
	}
	add_sources(&tree, core.offset, 0)
	util.ht_uu_free(tree.visited)
	return .Ok
}
