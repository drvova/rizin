// SPDX-FileCopyrightText: 2019-2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Walks through the graph of basic blocks. The order of the visits is a part of
// the interface: the analysis of functions and the graphs of rz_core depend on it.
package rz_arch

import "core:c"
import util "rz:util/odin"

// Calls the callback with the addresses of all successors, which do not need to
// have a block, until it returns false. Returns whether it never did.
@(export)
rz_analysis_block_successor_addrs_foreach :: proc "c" (
	block: ^Analysis_Block,
	callback: Analysis_Addr_Callback,
	user: rawptr,
) -> c.bool {
	if block.jump != max(u64) && !callback(block.jump, user) {
		return false
	}
	if block.fail != max(u64) && !callback(block.fail, user) {
		return false
	}
	if block.switch_op == nil || block.switch_op.cases == nil {
		return true
	}
	for node := block.switch_op.cases.head; node != nil; node = node.next {
		target := (^Analysis_Case_Op)(node.val).jump
		if target != max(u64) && !callback(target, user) {
			return false
		}
	}
	return true
}

@(private = "file")
Walk :: struct {
	analysis: ^Analysis,
	// ^Analysis_Block, the last one is visited next.
	to_visit: util.Pointer_Vector,
	// Addresses of blocks, and of successors without a block.
	visited:  ^util.HtUP,
}

@(private = "file")
add_successor :: proc "c" (addr: u64, user: rawptr) -> c.bool {
	walk := (^Walk)(user)
	// Fails if the address is in the table already.
	if !util.ht_up_insert(walk.visited, addr, nil) {
		return true
	}
	if block := rz_analysis_get_block_at(walk.analysis, addr); block != nil {
		append_pointer(&walk.to_visit, block)
	}
	return true
}

// Returns whether the callback never returned false. This either stops the walk or
// only excludes the successors of the block.
@(private = "file")
recurse :: proc "contextless" (
	block: ^Analysis_Block,
	callback: Analysis_Block_Callback,
	user: rawptr,
	stops: bool,
) -> c.bool {
	walk := Walk {
		analysis = block.analysis,
		visited  = util.ht_up_new(nil, nil),
	}
	if walk.visited == nil {
		return true
	}
	defer util.ht_up_free(walk.visited)
	util.rz_pvector_init(&walk.to_visit, nil)
	defer util.rz_pvector_clear(&walk.to_visit)

	util.ht_up_insert(walk.visited, block.addr, nil)
	append_pointer(&walk.to_visit, block)
	is_complete := true
	for walk.to_visit.v.len != 0 {
		current := (^Analysis_Block)(util.rz_pvector_pop(&walk.to_visit))
		if callback(current, user) {
			rz_analysis_block_successor_addrs_foreach(current, add_successor, &walk)
			continue
		}
		is_complete = false
		if stops {
			break
		}
	}
	return c.bool(is_complete)
}

// Visits the block and its recursive successors until the callback returns false.
// Returns whether it never did.
@(export)
rz_analysis_block_recurse :: proc "c" (
	block: ^Analysis_Block,
	callback: Analysis_Block_Callback,
	user: rawptr,
) -> c.bool {
	return recurse(block, callback, user, true)
}

// Like rz_analysis_block_recurse(), but only the successors of a block for which
// the callback returns false are left out.
@(export)
rz_analysis_block_recurse_followthrough :: proc "c" (
	block: ^Analysis_Block,
	callback: Analysis_Block_Callback,
	user: rawptr,
) -> c.bool {
	return recurse(block, callback, user, false)
}

@(export)
rz_analysis_block_recurse_list :: proc "c" (block: ^Analysis_Block) -> ^util.List {
	list := util.rz_list_newf(block_unref_element)
	if list != nil {
		rz_analysis_block_recurse(block, block_append_to_list, list)
	}
	return list
}

@(private = "file")
Path_Element :: struct {
	block:     ^Analysis_Block,
	// The case which was followed last.
	case_node: ^util.List_Node,
}

@(private = "file")
is_visited :: #force_inline proc "contextless" (visited: ^util.HtUP, addr: u64) -> bool {
	return util.ht_up_find_kv(visited, addr, nil) != nil
}

// Returns the next successor of the element to visit. A successor without a block
// gives nil too, which ends the visit of the element.
@(private = "file")
next_successor :: proc "contextless" (element: ^Path_Element, visited: ^util.HtUP) -> ^Analysis_Block {
	block := element.block
	analysis := block.analysis
	if block.jump != max(u64) && !is_visited(visited, block.jump) {
		return rz_analysis_get_block_at(analysis, block.jump)
	}
	if block.fail != max(u64) && !is_visited(visited, block.fail) {
		return rz_analysis_get_block_at(analysis, block.fail)
	}
	if element.case_node != nil {
		element.case_node = element.case_node.next
	} else if block.switch_op != nil && block.switch_op.cases != nil {
		element.case_node = block.switch_op.cases.head
	}
	for ; element.case_node != nil; element.case_node = element.case_node.next {
		target := (^Analysis_Case_Op)(element.case_node.val).jump
		if !is_visited(visited, target) {
			return rz_analysis_get_block_at(analysis, target)
		}
	}
	return nil
}

// Visits the block and its recursive successors in depth-first order. A successor
// without a block ends its predecessor: the successors after it are not visited
// from there.
//
// callback is called for each block before its successors, and returns false to
// stop. on_exit is optional and called for each block after its successors, but not
// after a stop. Its result is ignored. Returns whether the walk was not stopped.
@(export)
rz_analysis_block_recurse_depth_first :: proc "c" (
	block: ^Analysis_Block,
	callback, on_exit: Analysis_Block_Callback,
	user: rawptr,
) -> c.bool {
	if !util.precondition(block != nil && callback != nil) {
		return true
	}
	visited := util.ht_up_new(nil, nil)
	if visited == nil {
		return true
	}
	defer util.ht_up_free(visited)
	path: util.Vector
	util.rz_vector_init(&path, size_of(Path_Element), nil, nil)
	defer util.rz_vector_clear(&path)

	next := block
	for {
		if next != nil {
			entered := Path_Element {
				block = next,
			}
			util.rz_vector_push(&path, &entered)
			util.ht_up_insert(visited, next.addr, nil)
			if !callback(next, user) {
				return false
			}
		} else {
			left: Path_Element
			util.rz_vector_pop(&path, &left)
			if on_exit != nil {
				on_exit(left.block, user)
			}
		}
		if path.len == 0 {
			return true
		}
		next = next_successor(&([^]Path_Element)(path.a)[path.len - 1], visited)
	}
}

@(private = "file")
Path_Search :: struct {
	analysis:    ^Analysis,
	parent:      ^Analysis_Block,
	destination: u64,
	// ^Analysis_Block of the next level.
	next_visit:  ^util.Pointer_Vector,
	// Address to the block before it, which is nil for the first one.
	visited:     ^util.HtUP,
}

@(private = "file")
search_successor :: proc "c" (addr: u64, user: rawptr) -> c.bool {
	search := (^Path_Search)(user)
	if !util.ht_up_insert(search.visited, addr, search.parent) {
		return true
	}
	if block := rz_analysis_get_block_at(search.analysis, addr); block != nil {
		append_pointer(search.next_visit, block)
	}
	return addr != search.destination
}

// Returns the blocks of the shortest path to the one at the destination, with both
// ends, or nil if there is none.
@(export)
rz_analysis_block_shortest_path :: proc "c" (block: ^Analysis_Block, destination: u64) -> ^util.List {
	levels: [2]util.Pointer_Vector
	for &level in levels {
		util.rz_pvector_init(&level, nil)
	}
	defer for &level in levels {
		util.rz_pvector_clear(&level)
	}
	search := Path_Search {
		analysis    = block.analysis,
		destination = destination,
		visited     = util.ht_up_new(nil, nil),
	}
	if search.visited == nil {
		return nil
	}
	defer util.ht_up_free(search.visited)

	util.ht_up_insert(search.visited, block.addr, nil)
	current := 0
	append_pointer(&levels[current], block)
	for levels[current].v.len != 0 {
		search.next_visit = &levels[1 - current]
		for element in util.pointers(&levels[current]) {
			search.parent = (^Analysis_Block)(element)
			rz_analysis_block_successor_addrs_foreach(search.parent, search_successor, &search)
		}
		util.rz_pvector_clear(&levels[current])
		current = 1 - current
	}

	is_found: c.bool
	previous := (^Analysis_Block)(util.ht_up_find(search.visited, destination, &is_found))
	last := rz_analysis_get_block_at(block.analysis, destination)
	if !is_found || last == nil {
		return nil
	}
	path := util.rz_list_newf(block_unref_element)
	if path == nil {
		return nil
	}
	rz_analysis_block_ref(last)
	util.rz_list_prepend(path, last)
	for previous != nil {
		rz_analysis_block_ref(previous)
		util.rz_list_prepend(path, previous)
		previous = (^Analysis_Block)(util.ht_up_find(search.visited, previous.addr, nil))
	}
	return path
}
