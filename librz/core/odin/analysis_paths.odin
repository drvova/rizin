// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Paths between basic blocks, also through calls.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file")
Path_Search :: struct {
	core:    ^Core,
	target:  u64,
	// Blocks which the path must not enter, by address
	avoid:   ^util.HtUP,
	// Blocks which the search has seen, by address
	visited: ^util.HtUP,
	// The path, of arch.Analysis_Block
	blocks:  ^util.List,
}

@(private = "file")
has_key :: proc "contextless" (table: ^util.HtUP, key: u64) -> bool {
	return util.ht_up_find(table, key, nil) != nil
}

@(private = "file")
find_path_through :: proc "contextless" (search: ^Path_Search, next: u64, depth: int) -> bool {
	return(
		!has_key(search.avoid, next) &&
		!has_key(search.visited, next) &&
		find_path(search, next, depth) \
	)
}

// Follows the calls in the block.
@(private = "file")
find_path_through_calls :: proc "contextless" (
	search: ^Path_Search,
	from: u64,
	block: ^arch.Analysis_Block,
	depth: int,
) -> bool {
	fcn := arch.rz_analysis_get_fcn_in(search.core.analysis, from, arch.FCN_TYPE_NULL)
	if fcn == nil {
		return false
	}
	xrefs := arch.rz_analysis_function_get_xrefs_from(fcn)
	defer util.rz_list_free(xrefs)
	for node := xrefs.head if xrefs != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type == .Call &&
		   xref.from != xref.to &&
		   block_contains(block, xref.from) &&
		   !has_key(search.visited, xref.to) &&
		   find_path(search, xref.to, depth) {
			return true
		}
	}
	return false
}

@(private = "file")
find_path :: proc "contextless" (search: ^Path_Search, from: u64, depth: int) -> bool {
	block := arch.rz_analysis_find_most_relevant_block_in(search.core.analysis, from)
	if depth < 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: maximum recursive depth reached (%d)\n",
			c.int(depth),
		)
		return false
	}
	if block == nil {
		return false
	}
	util.ht_up_update(search.visited, from, block)
	if !block_contains(block, search.target) &&
	   !find_path_through(search, block.jump, depth - 1) &&
	   !find_path_through(search, block.fail, depth - 1) &&
	   !find_path_through_calls(search, from, block, depth - 1) {
		return false
	}
	util.rz_list_prepend(search.blocks, block)
	return true
}

// Searches from the address, then from the callers of its function. tried has the addresses of
// the calls from which the search started already, as calls can be recursive.
@(private = "file")
find_path_from :: proc "contextless" (
	core: ^Core,
	from, target: u64,
	depth: int,
	avoid, tried: ^util.HtUP,
) -> ^util.List {
	if depth < 1 {
		return nil
	}
	fcn := arch.rz_analysis_get_fcn_in(core.analysis, from, arch.FCN_TYPE_NULL)
	if fcn == nil {
		return nil
	}
	search := Path_Search {
		core    = core,
		target  = target,
		avoid   = avoid,
		visited = util.ht_up_new(nil, nil),
		blocks  = util.rz_list_new(),
	}
	defer util.ht_up_free(search.visited)
	if search.visited != nil && search.blocks != nil && find_path(&search, from, depth - 1) {
		return search.blocks
	}
	util.rz_list_free(search.blocks)
	callers := arch.rz_analysis_xrefs_get_to(core.analysis, fcn.addr)
	defer util.rz_list_free(callers)
	for node := callers.head if callers != nil else nil; node != nil; node = node.next {
		xref := xref_of(node)
		if xref.type != .Call || has_key(tried, xref.from) {
			continue
		}
		util.ht_up_insert(tried, xref.from, core)
		path := find_path_from(core, xref.from, target, depth - 1, avoid, tried)
		if list_length(path) > 0 {
			return path
		}
		util.rz_list_free(path)
	}
	return nil
}

// Finds up to n paths from the current offset to the address. The caller owns the list and the
// lists of arch.Analysis_Block in it.
@(export)
rz_core_analysis_graph_to :: proc "c" (core: ^Core, addr: u64, n: c.int) -> ^util.List {
	depth := int(i32(config.rz_config_get_i(core.config, "analysis.graph_depth")))
	paths := util.rz_list_new()
	avoid := util.ht_up_new(nil, nil)
	defer util.ht_up_free(avoid)
	for remaining := n; remaining != 0; remaining -= 1 {
		tried := util.ht_up_new(nil, nil)
		path := find_path_from(core, core.offset, addr, depth, avoid, tried)
		util.ht_up_free(tried)
		if path == nil {
			break
		}
		util.rz_list_append(paths, path)
		if list_length(path) < 2 {
			break
		}
		// The next path must enter the target another way
		last := (^arch.Analysis_Block)(util.rz_list_get_n(path, c.uint(path.length - 2)))
		util.ht_up_update(avoid, last.addr, last)
	}
	return paths
}
