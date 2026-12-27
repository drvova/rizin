// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints all paths through the blocks between two addresses.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
Path_Printer :: struct {
	core:          ^Core,
	// The addresses of the blocks in path
	visited:       ^util.HtUU,
	// Of arch.Analysis_Block
	path:          ^util.List,
	target:        ^arch.Analysis_Block,
	follows_calls: bool,
	// Paths which may still be printed, less than 1 for no limit
	remaining:     c.int,
	// nil for text
	pj:            ^util.Pj,
}

// Returns false after the last path which may be printed.
@(private = "file")
print_path :: proc "contextless" (printer: ^Path_Printer) -> bool {
	console := printer.core.cons
	if printer.pj != nil {
		util.pj_a(printer.pj)
	} else {
		cons.rz_cons_strcat(console, "pdb @@= ")
	}
	for node := printer.path.head; node != nil; node = node.next {
		addr := (^arch.Analysis_Block)(node.val).addr
		if printer.pj != nil {
			util.pj_n(printer.pj, addr)
		} else {
			cons.rz_cons_printf(console, "0x%08llx ", addr)
		}
	}
	if printer.pj != nil {
		util.pj_end(printer.pj)
	} else {
		cons.rz_cons_strcat(console, "\n")
	}
	if printer.remaining < 1 {
		return true
	}
	printer.remaining -= 1
	return printer.remaining > 0
}

@(private = "file")
follow_path :: proc "contextless" (printer: ^Path_Printer, addr: u64, depth: c.int) -> bool {
	if addr == max(u64) {
		return true
	}
	block := arch.rz_analysis_find_most_relevant_block_in(printer.core.analysis, addr)
	return block == nil || print_paths_through(printer, block, depth)
}

@(private = "file")
follow_path_calls :: proc "contextless" (
	printer: ^Path_Printer,
	block: ^arch.Analysis_Block,
	depth: c.int,
) -> bool {
	for i in 0 ..< block.ninstr {
		addr := arch.rz_analysis_block_get_op_addr(block, c.size_t(i))
		op := rz_core_analysis_op(printer.core, addr, arch.OP_MASK_BASIC)
		is_call := op != nil && op.type == arch.OP_TYPE_CALL
		target := op.jump if is_call else max(u64)
		arch.rz_analysis_op_free(op)
		if is_call && !follow_path(printer, target, depth) {
			return false
		}
	}
	return true
}

// Prints the paths which start with the current one and the block. The path can still get less
// than depth blocks, 0 is for no limit. Returns false to stop the search.
@(private = "file")
print_paths_through :: proc "contextless" (
	printer: ^Path_Printer,
	block: ^arch.Analysis_Block,
	depth: c.int,
) -> bool {
	if util.rz_interrupt_is_breaked(printer.core.intr) {
		return false
	}
	is_visited: c.bool
	util.ht_uu_find(printer.visited, block.addr, &is_visited)
	if is_visited || depth == 1 {
		return true
	}
	util.rz_list_append(printer.path, block)
	defer util.rz_list_pop(printer.path)
	if block == printer.target {
		return print_path(printer)
	}
	util.ht_uu_insert(printer.visited, block.addr, 1)
	defer util.ht_uu_delete(printer.visited, block.addr)
	next_depth := depth - 1 if depth != 0 else 0
	return(
		follow_path(printer, block.jump, next_depth) &&
		follow_path(printer, block.fail, next_depth) &&
		(!printer.follows_calls || follow_path_calls(printer, block, next_depth)) \
	)
}

@(private = "file")
find_path_block :: proc "contextless" (core: ^Core, addr: u64) -> ^arch.Analysis_Block {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr)
	if block == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot find basic block for 0x%08llx\n",
			addr,
		)
	}
	return block
}

// Prints the paths between two addresses with less than followDepth blocks, or all for 0.
@(export)
rz_core_analysis_paths :: proc "c" (
	core: ^Core,
	from, to: u64,
	followCalls: c.bool,
	followDepth: c.int,
	is_json: c.bool,
) {
	start := find_path_block(core, from)
	if start == nil {
		return
	}
	target := find_path_block(core, to)
	if target == nil {
		return
	}
	printer := Path_Printer {
		core          = core,
		visited       = util.ht_uu_new(),
		path          = util.rz_list_new(),
		target        = target,
		follows_calls = bool(followCalls),
		remaining     = c.int(config.rz_config_get_i(core.config, "search.maxhits")),
	}
	if is_json {
		printer.pj = util.pj_new()
		util.pj_a(printer.pj)
	}
	print_paths_through(&printer, start, followDepth)
	if is_json {
		util.pj_end(printer.pj)
		cons.rz_cons_strcat(core.cons, cstring(util.pj_string(printer.pj)))
		util.pj_free(printer.pj)
	}
	util.ht_uu_free(printer.visited)
	util.rz_list_free(printer.path)
}
