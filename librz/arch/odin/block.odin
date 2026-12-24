// SPDX-FileCopyrightText: 2019-2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Basic blocks: the tree of all blocks of an analysis, their life cycle, and the
// queries by address.
package rz_arch

import "core:c"
import hash "rz:hash/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_cond_free :: proc(condition: ^Analysis_Cond) ---
	rz_analysis_switch_op_new :: proc(addr, min_val, max_val, def_val: u64) -> ^Analysis_Switch_Op ---
	rz_analysis_switch_op_free :: proc(switch_op: ^Analysis_Switch_Op) ---
	rz_analysis_switch_op_add_case :: proc(switch_op: ^Analysis_Switch_Op, addr, value, jump: u64) -> ^Analysis_Case_Op ---
}

@(private = "file")
INITIAL_OP_POS_SIZE :: 3

#assert(offset_of(Analysis_Block, _rb) == 0)

// The node is the first member of the block, a nil node gives a nil block.
@(private = "file")
of_node :: #force_inline proc "contextless" (node: ^util.RB_Node) -> ^Analysis_Block {
	return (^Analysis_Block)(node)
}

@(private = "file")
update_max_end :: proc "c" (node: ^util.RB_Node) {
	block := of_node(node)
	block._max_end = block.addr + block.size
	for child in node.child {
		if child != nil {
			block._max_end = max(block._max_end, of_node(child)._max_end)
		}
	}
}

@(private = "file")
compare_addr :: proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, user: rawptr) -> c.int {
	addr := (^u64)(incoming)^
	other := of_node(in_tree).addr
	return c.int(addr > other) - c.int(addr < other)
}

// Adds the block to the tree at its current address.
block_tree_insert :: proc "contextless" (block: ^Analysis_Block) {
	util.rz_rbtree_aug_insert(&block.analysis.bb_tree, &block.addr, &block._rb, compare_addr, nil, update_max_end)
}

// Updates the ends which the tree caches, after the size of the block changed.
block_tree_update :: proc "contextless" (block: ^Analysis_Block) {
	util.rz_rbtree_aug_update_sum(block.analysis.bb_tree, &block.addr, &block._rb, compare_addr, nil, update_max_end)
}

// Removes the block from the tree and frees it, without a look at its references.
block_tree_delete :: proc "contextless" (block: ^Analysis_Block) {
	util.rz_rbtree_aug_delete(
		&block.analysis.bb_tree,
		&block.addr,
		compare_addr,
		nil,
		__block_free_rb,
		nil,
		update_max_end,
	)
}

// Allocates a block with one reference, which is not in the tree yet.
block_new :: proc "contextless" (analysis: ^Analysis, addr, size: u64) -> ^Analysis_Block {
	block := (^Analysis_Block)(util.calloc(1, size_of(Analysis_Block)))
	if block == nil {
		return nil
	}
	block.addr = addr
	block.size = size
	block.analysis = analysis
	block.ref = 1
	block.jump = max(u64)
	block.fail = max(u64)
	block.op_pos = ([^]u16)(util.calloc(INITIAL_OP_POS_SIZE, size_of(u16)))
	block.op_pos_size = INITIAL_OP_POS_SIZE
	block.sp_entry = STACK_ADDR_INVALID
	util.rz_vector_init(&block.sp_delta, size_of(i16), nil, nil)
	block.cmpval = max(u64)
	block.fcns = util.rz_list_new()
	if size != 0 {
		rz_analysis_block_update_hash(block)
	}
	return block
}

// Frees a block of the tree of an analysis which is freed itself.
@(export)
__block_free_rb :: proc "c" (node: ^util.RB_Node, user: rawptr) {
	block := of_node(node)
	if block == nil {
		return
	}
	rz_analysis_cond_free(block.cond)
	util.free(block.op_bytes)
	rz_analysis_switch_op_free(block.switch_op)
	util.rz_list_free(block.fcns)
	util.free(block.op_pos)
	util.rz_vector_fini(&block.sp_delta)
	util.free(block.parent_reg_arena)
	util.free(block)
}

@(export)
rz_analysis_block_ref :: proc "c" (block: ^Analysis_Block) {
	// A block without references must have been freed already.
	if !util.precondition(block.ref > 0) {
		return
	}
	block.ref += 1
}

@(export)
rz_analysis_block_unref :: proc "c" (block: ^Analysis_Block) {
	if block == nil || !util.precondition(block.ref > 0) {
		return
	}
	block.ref -= 1
	functions := block.fcns.length if block.fcns != nil else 0
	// Every function of the block has a reference to it.
	if !util.precondition(u32(block.ref) >= functions) {
		return
	}
	if block.ref == 0 {
		block_tree_delete(block)
	}
}

// Counterpart of rz_pvector_push().
append_pointer :: #force_inline proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) -> bool {
	element := pointer
	return util.rz_vector_push(&vector.v, &element) != nil
}

// Releases an element of a list or vector which owns references to blocks.
block_unref_element :: proc "c" (block: rawptr) {
	rz_analysis_block_unref((^Analysis_Block)(block))
}

// HOT: called for every branch and every instruction of the analysis.
@(export)
rz_analysis_get_block_at :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Block {
	node := analysis.bb_tree
	for node != nil {
		block := of_node(node)
		if addr == block.addr {
			return block
		}
		node = node.child[int(addr > block.addr)]
	}
	return nil
}

// Visits a block before its children, and stops when the callback returns false.
// HOT: called for every instruction of the analysis.
@(private = "file")
visit_containing :: proc "contextless" (
	root: ^Analysis_Block,
	addr: u64,
	callback: Analysis_Block_Callback,
	user: rawptr,
) -> bool {
	block := root
	for block != nil {
		if addr < block.addr {
			// Blocks further down can still contain the address.
			block = of_node(block._rb.child[0])
			continue
		}
		if addr >= block._max_end {
			return true
		}
		if addr < block.addr + block.size && !callback(block, user) {
			return false
		}
		if !visit_containing(of_node(block._rb.child[0]), addr, callback, user) {
			return false
		}
		block = of_node(block._rb.child[1])
	}
	return true
}

// Calls the callback for all blocks which contain the address, until it returns
// false. Returns whether it never did.
@(export)
rz_analysis_blocks_foreach_in :: proc "c" (
	analysis: ^Analysis,
	addr: u64,
	callback: Analysis_Block_Callback,
	user: rawptr,
) -> c.bool {
	return c.bool(visit_containing(of_node(analysis.bb_tree), addr, callback, user))
}

// Adds a new reference to the block to the list, which owns its elements.
block_append_to_list :: proc "c" (block: ^Analysis_Block, list: rawptr) -> c.bool {
	rz_analysis_block_ref(block)
	util.rz_list_push((^util.List)(list), block)
	return true
}

@(export)
rz_analysis_get_blocks_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^util.List {
	list := util.rz_list_newf(block_unref_element)
	if list != nil {
		rz_analysis_blocks_foreach_in(analysis, addr, block_append_to_list, list)
	}
	return list
}

@(private = "file")
visit_intersecting :: proc "contextless" (
	root: ^Analysis_Block,
	addr, end: u64,
	callback: Analysis_Block_Callback,
	user: rawptr,
) {
	block := root
	for block != nil {
		if end <= block.addr {
			block = of_node(block._rb.child[0])
			continue
		}
		if addr >= block._max_end {
			return
		}
		if addr < block.addr + block.size {
			callback(block, user)
		}
		visit_intersecting(of_node(block._rb.child[0]), addr, end, callback, user)
		block = of_node(block._rb.child[1])
	}
}

// Calls the callback for all blocks which intersect the range. Its result is
// ignored.
@(export)
rz_analysis_blocks_foreach_intersect :: proc "c" (
	analysis: ^Analysis,
	addr, size: u64,
	callback: Analysis_Block_Callback,
	user: rawptr,
) {
	visit_intersecting(of_node(analysis.bb_tree), addr, addr + size, callback, user)
}

@(export)
rz_analysis_get_blocks_intersect :: proc "c" (analysis: ^Analysis, addr, size: u64) -> ^util.List {
	list := util.rz_list_newf(block_unref_element)
	if list != nil {
		rz_analysis_blocks_foreach_intersect(analysis, addr, size, block_append_to_list, list)
	}
	return list
}

@(private = "file")
Relevant_Block :: struct {
	addr:  u64,
	block: ^Analysis_Block,
}

@(private = "file")
pick_relevant :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	result := (^Relevant_Block)(user)
	if rz_analysis_block_op_starts_at(block, result.addr) {
		result.block = block
		return false
	}
	if result.block == nil || result.block.addr < block.addr {
		result.block = block
	}
	return true
}

// Returns the block with an instruction at the address, or else the closest one
// which contains it. Blocks can overlap, so this is only for interfaces which can
// show just one. Use rz_analysis_get_blocks_in() in all other cases.
@(export)
rz_analysis_find_most_relevant_block_in :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Block {
	result := Relevant_Block {
		addr = addr,
	}
	rz_analysis_blocks_foreach_in(analysis, addr, pick_relevant, &result)
	return result.block
}

// Returns nil if there is a block at the address already.
@(export)
rz_analysis_create_block :: proc "c" (analysis: ^Analysis, addr, size: u64) -> ^Analysis_Block {
	if rz_analysis_get_block_at(analysis, addr) != nil {
		return nil
	}
	block := block_new(analysis, addr, size)
	if block != nil {
		block_tree_insert(block)
	}
	return block
}

// Removes the block from all of its functions, which then no longer keep it alive.
block_remove_from_functions :: proc "contextless" (block: ^Analysis_Block) {
	for block.fcns != nil && block.fcns.length != 0 {
		rz_analysis_function_remove_block((^Analysis_Function)(block.fcns.head.val), block)
	}
}

@(export)
rz_analysis_delete_block :: proc "c" (block: ^Analysis_Block) {
	rz_analysis_block_ref(block)
	block_remove_from_functions(block)
	rz_analysis_block_unref(block)
}

// The head of the list of the functions of the block.
@(private = "file")
first_function :: #force_inline proc "contextless" (block: ^Analysis_Block) -> ^util.List_Node {
	return block.fcns.head if block.fcns != nil else nil
}

@(export)
rz_analysis_block_set_size :: proc "c" (block: ^Analysis_Block, size: u64) {
	if block.size == size {
		return
	}
	old_end := block.addr + block.size
	new_end := block.addr + size
	for node := first_function(block); node != nil; node = node.next {
		meta := &(^Analysis_Function)(node.val).meta
		if meta._min == max(u64) {
			continue
		}
		if new_end > meta._max {
			meta._max = new_end
		} else if old_end == meta._max {
			// Another block can be the last one now, the range is calculated on demand.
			meta._min = max(u64)
		}
	}
	block.size = size
	block_tree_update(block)
}

// Moves the block and its hash to another range. Returns false if there is another
// block at the address.
@(export)
rz_analysis_block_relocate :: proc "c" (block: ^Analysis_Block, addr, size: u64) -> c.bool {
	if block.addr == addr {
		rz_analysis_block_set_size(block, size)
		rz_analysis_block_update_hash(block)
		return true
	}
	if rz_analysis_get_block_at(block.analysis, addr) != nil {
		return false
	}

	old_end := block.addr + block.size
	new_end := addr + size
	for node := first_function(block); node != nil; node = node.next {
		meta := &(^Analysis_Function)(node.val).meta
		if meta._min == max(u64) {
			continue
		}
		if new_end > meta._max {
			meta._max = new_end
		} else if old_end == meta._max && new_end != old_end {
			meta._min = max(u64)
			continue
		}
		if addr < meta._min {
			meta._min = addr
		} else if block.addr == meta._min {
			meta._min = max(u64)
		}
	}

	util.rz_rbtree_aug_delete(
		&block.analysis.bb_tree,
		&block.addr,
		compare_addr,
		nil,
		nil,
		nil,
		update_max_end,
	)
	block.addr = addr
	block.size = size
	rz_analysis_block_update_hash(block)
	block_tree_insert(block)
	return true
}

@(export)
rz_analysis_block_add_switch_case :: proc "c" (block: ^Analysis_Block, switch_addr, case_value, case_addr: u64) {
	if block.switch_op == nil {
		block.switch_op = rz_analysis_switch_op_new(switch_addr, 0, 0, 0)
	}
	rz_analysis_switch_op_add_case(block.switch_op, case_addr, case_value, case_addr)
}

// Reads the whole block, the caller frees the result. Returns nil if a part of it
// cannot be read.
block_read :: proc "contextless" (block: ^Analysis_Block) -> [^]u8 {
	io := &block.analysis.iob
	if io.read_at == nil {
		return nil
	}
	data := ([^]u8)(util.malloc(c.size_t(block.size)))
	if data == nil {
		return nil
	}
	if !io.read_at(io.io, block.addr, data, c.size_t(block.size)) {
		util.free(data)
		return nil
	}
	return data
}

// Returns whether the memory differs from the one at the last update of the hash.
// A block which cannot be read is not modified.
@(export)
rz_analysis_block_was_modified :: proc "c" (block: ^Analysis_Block) -> c.bool {
	if !util.precondition(block != nil) {
		return false
	}
	data := block_read(block)
	if data == nil {
		return false
	}
	current := hash.rz_hash_xxhash(data, c.size_t(block.size))
	util.free(data)
	return block.bbhash != current
}

@(export)
rz_analysis_block_update_hash :: proc "c" (block: ^Analysis_Block) {
	if !util.precondition(block != nil) {
		return
	}
	data := block_read(block)
	if data == nil {
		return
	}
	block.bbhash = hash.rz_hash_xxhash(data, c.size_t(block.size))
	util.free(data)
}
