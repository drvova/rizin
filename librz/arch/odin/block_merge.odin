// SPDX-FileCopyrightText: 2019-2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Operations which change the graph of basic blocks: split, merge, and the removal
// of blocks behind a call which does not return.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_switch_op_free :: proc(switch_op: ^Analysis_Switch_Op) ---
}

// Moves the instructions behind the end of the first block to the second one, which
// was split from it. They stay unknown there if the split is within an instruction.
@(private = "file")
split_ops :: proc "contextless" (first, second: ^Analysis_Block) {
	count := first.ninstr
	kept: c.int
	for kept < count && u64(rz_analysis_block_get_op_offset(first, c.size_t(kept))) < first.size {
		kept += 1
	}
	defer first.ninstr = kept

	base_delta := rz_analysis_block_get_op_sp_delta(first, c.size_t(kept - 1)) if kept > 0 else 0
	if second.addr - first.addr != u64(rz_analysis_block_get_op_offset(first, c.size_t(kept))) {
		return
	}
	for i in kept ..< count {
		offset := rz_analysis_block_get_op_offset(first, c.size_t(i))
		if u64(offset) >= first.size + second.size {
			break
		}
		index := c.size_t(second.ninstr)
		second.ninstr += 1
		rz_analysis_block_set_op_offset(second, index, u16(u64(offset) - first.size))
		delta := rz_analysis_block_get_op_sp_delta(first, c.size_t(i))
		if base_delta != max(i16) && delta != max(i16) {
			rz_analysis_block_set_op_sp_delta(second, index, delta - base_delta)
		}
	}
}

// Splits the block at the address and returns the block there with a new reference
// for the caller, which is the block itself if it starts there. Returns nil if there
// is another block already.
@(export)
rz_analysis_block_split :: proc "c" (block: ^Analysis_Block, addr: u64) -> ^Analysis_Block {
	if !util.precondition(block != nil && is_block_containing(block, addr) && addr != max(u64)) {
		return nil
	}
	if addr == block.addr {
		rz_analysis_block_ref(block)
		return block
	}
	if rz_analysis_get_block_at(block.analysis, addr) != nil {
		return nil
	}
	second := block_new(block.analysis, addr, block.addr + block.size - addr)
	if second == nil {
		return nil
	}
	second.jump = block.jump
	second.fail = block.fail
	second.sp_entry = rz_analysis_block_get_sp_at(block, addr)
	second.switch_op = block.switch_op

	rz_analysis_block_set_size(block, addr - block.addr)
	block.jump = addr
	block.fail = max(u64)
	block.switch_op = nil
	rz_analysis_block_update_hash(block)

	block_tree_insert(second)
	if block.fcns != nil {
		for node := block.fcns.head; node != nil; node = node.next {
			rz_analysis_function_add_block((^Analysis_Function)(node.val), second)
		}
	}
	split_ops(block, second)
	return second
}

@(private = "file")
have_same_functions :: proc "contextless" (a, b: ^Analysis_Block) -> bool {
	if a.fcns == nil || b.fcns == nil {
		return (a.fcns == nil || a.fcns.length == 0) && (b.fcns == nil || b.fcns.length == 0)
	}
	if a.fcns.length != b.fcns.length {
		return false
	}
	for node := a.fcns.head; node != nil; node = node.next {
		if !util.rz_list_contains(b.fcns, node.val) {
			return false
		}
	}
	return true
}

// Appends b to a and frees b. This needs contiguous blocks of the same functions,
// and returns false otherwise.
@(export)
rz_analysis_block_merge :: proc "c" (a, b: ^Analysis_Block) -> c.bool {
	if a == b || !are_blocks_contiguous(a, b) || !have_same_functions(a, b) {
		return false
	}
	if a.size + b.size > u64(i64(a.analysis.opt.bb_max_size)) {
		return false
	}

	// Its functions must not free it.
	rz_analysis_block_ref(b)
	block_remove_from_functions(b)

	for i in 0 ..< c.size_t(b.ninstr) {
		index := c.size_t(a.ninstr)
		a.ninstr += 1
		rz_analysis_block_set_op_offset(a, index, u16(a.size + u64(rz_analysis_block_get_op_offset(b, i))))
	}
	a.size += b.size
	a.jump = b.jump
	a.fail = b.fail
	if a.switch_op != nil {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "Dropping switch table at 0x%llx of block at 0x%llx\n", a.switch_op.addr, a.addr)
		}
		rz_analysis_switch_op_free(a.switch_op)
	}
	a.switch_op = b.switch_op
	b.switch_op = nil
	rz_analysis_block_update_hash(a)

	block_tree_delete(b)
	// The deletion only updates a if it is an ancestor of b.
	block_tree_update(a)

	if a.fcns != nil {
		for node := a.fcns.head; node != nil; node = node.next {
			(^Analysis_Function)(node.val).meta._min = max(u64)
		}
	}
	return true
}

// A recursive successor of the block which is chopped. It has a reference to it.
@(private = "file")
Chop_Successor :: struct {
	block:        ^Analysis_Block,
	is_reachable: bool,
}

@(private = "file")
free_chop_successor :: proc "c" (value: rawptr) {
	rz_analysis_block_unref((^Chop_Successor)(value).block)
	util.free(value)
}

@(private = "file")
collect_successor :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	successor := (^Chop_Successor)(util.calloc(1, size_of(Chop_Successor)))
	if successor == nil {
		return false
	}
	rz_analysis_block_ref(block)
	successor.block = block
	util.ht_up_insert((^util.HtUP)(user), block.addr, successor)
	return true
}

@(private = "file")
mark_reachable :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	successor := (^Chop_Successor)(util.ht_up_find((^util.HtUP)(user), block.addr, nil))
	if successor != nil {
		successor.is_reachable = true
	}
	return true
}

// Resets the mark for the next function too.
@(private = "file")
remove_unreachable :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	function := (^Analysis_Function)(user)
	successor := (^Chop_Successor)(value)
	if !successor.is_reachable && util.rz_list_contains(successor.block.fcns, function) {
		rz_analysis_function_remove_block(function, successor.block)
	}
	successor.is_reachable = false
	return true
}

@(private = "file")
collect_block :: proc "c" (user: rawptr, addr: u64, value: rawptr) -> c.bool {
	block := (^Chop_Successor)(value).block
	rz_analysis_block_ref(block)
	append_pointer((^util.Pointer_Vector)(user), block)
	return true
}

// Ends the block at the address right after a call which does not return, and
// removes the blocks from its functions which cannot be reached any more. Without
// such an address in the block nothing happens. If it is the end of the block, then
// only its successors are removed.
//
// Returns the block, or nil if it was freed or merged into its predecessor.
@(export)
rz_analysis_block_chop_noreturn :: proc "c" (block: ^Analysis_Block, addr: u64) -> ^Analysis_Block {
	if !util.precondition(block != nil) {
		return nil
	}
	if addr <= block.addr || addr > block.addr + block.size {
		return block
	}
	successors := util.ht_up_new(nil, free_chop_successor)
	if successors == nil {
		return block
	}
	rz_analysis_block_ref(block)
	rz_analysis_block_recurse(block, collect_successor, successors)

	if addr - block.addr < block.size {
		block.ninstr = rz_analysis_block_get_op_index_in(block, addr - 1) + 1
		kept := c.size_t(block.ninstr)
		if block.sp_delta.len > kept {
			util.rz_vector_remove_range(&block.sp_delta, kept, block.sp_delta.len - kept, nil)
		}
		rz_analysis_block_set_size(block, addr - block.addr)
	}
	rz_analysis_block_update_hash(block)
	block.jump = max(u64)
	block.fail = max(u64)
	rz_analysis_switch_op_free(block.switch_op)
	block.switch_op = nil

	// The list of the block can change in the loop.
	functions := util.rz_list_clone(block.fcns)
	if functions != nil {
		for node := functions.head; node != nil; node = node.next {
			function := (^Analysis_Function)(node.val)
			entry := rz_analysis_get_block_at(block.analysis, function.addr)
			if entry != nil && util.rz_list_contains(entry.fcns, function) {
				rz_analysis_block_recurse(entry, mark_reachable, successors)
			}
			util.ht_up_foreach(successors, remove_unreachable, function)
		}
		util.rz_list_free(functions)
	}

	// Blocks can be merged with their predecessors now.
	remaining := util.rz_pvector_new(block_unref_element)
	if remaining == nil {
		rz_analysis_block_unref(block)
		util.ht_up_free(successors)
		return nil
	}
	defer util.rz_pvector_free(remaining)
	util.ht_up_foreach(successors, collect_block, remaining)

	// The merge needs blocks which only their functions and the vector refer to.
	block_addr := block.addr
	rz_analysis_block_unref(block)
	util.ht_up_free(successors)
	rz_analysis_block_automerge(remaining)

	for element in util.pointers(remaining) {
		candidate := (^Analysis_Block)(element)
		if candidate.addr == block_addr {
			// Without functions only the vector refers to the block.
			return candidate if candidate.ref > 1 else nil
		}
	}
	return nil
}

@(private = "file")
Automerge :: struct {
	// Address to a ^Analysis_Block which can be merged into its predecessor.
	blocks:            ^util.HtUP,
	// ^Analysis_Block to its predecessor, or to nil if there are several.
	predecessors:      ^util.HtUP,
	// ^Analysis_Block to the number of its successors.
	successor_counts:  ^util.HtUP,
	current:           ^Analysis_Block,
	current_count:    uint,
}

@(private = "file")
key :: #force_inline proc "contextless" (pointer: rawptr) -> u64 {
	return u64(uintptr(pointer))
}

@(private = "file")
count_successor :: proc "c" (addr: u64, user: rawptr) -> c.bool {
	(^uint)(user)^ += 1
	return true
}

@(private = "file")
register_predecessor :: proc "c" (addr: u64, user: rawptr) -> c.bool {
	merge := (^Automerge)(user)
	merge.current_count += 1
	block := util.ht_up_find(merge.blocks, addr, nil)
	if block == nil {
		return true
	}
	pair := util.ht_up_find_kv(merge.predecessors, key(block), nil)
	if pair == nil {
		util.ht_up_insert(merge.predecessors, key(block), merge.current)
	} else {
		pair.value = nil
	}
	return true
}

@(private = "file")
register_function :: proc "c" (user: rawptr, function: u64, value: rawptr) -> c.bool {
	merge := (^Automerge)(user)
	for element in util.pointers((^Analysis_Function)(uintptr(function)).bbs) {
		if util.ht_up_find_kv(merge.successor_counts, key(element), nil) != nil {
			continue
		}
		merge.current = (^Analysis_Block)(element)
		merge.current_count = 0
		rz_analysis_block_successor_addrs_foreach(merge.current, register_predecessor, merge)
		util.ht_up_insert(merge.successor_counts, key(element), rawptr(uintptr(merge.current_count)))
	}
	return true
}

// Merges the block at the index into its predecessor if this is possible.
@(private = "file")
merge_into_predecessor :: proc "contextless" (
	merge: ^Automerge,
	blocks: ^util.Pointer_Vector,
	index: c.size_t,
) -> bool {
	block := (^Analysis_Block)(util.pointers(blocks)[index])
	predecessor := (^Analysis_Block)(util.ht_up_find(merge.predecessors, key(block), nil))
	if predecessor == nil {
		return false
	}
	if uintptr(util.ht_up_find(merge.successor_counts, key(predecessor), nil)) != 1 {
		return false
	}
	// This frees the block, whose pointer is only used as a key afterwards.
	if !rz_analysis_block_merge(predecessor, block) {
		return false
	}
	count: uint
	rz_analysis_block_successor_addrs_foreach(predecessor, count_successor, &count)
	util.ht_up_update(merge.successor_counts, key(predecessor), rawptr(uintptr(count)))
	for other in util.pointers(blocks)[index + 1:] {
		pair := util.ht_up_find_kv(merge.predecessors, key(other), nil)
		if pair != nil && pair.value == rawptr(block) {
			pair.value = predecessor
		}
	}
	util.rz_pvector_remove_at(blocks, index)
	return true
}

// Merges the blocks into the contiguous blocks before them, if these have no other
// successor and are the only predecessor. Blocks which are merged into another one
// are freed and removed from the vector.
@(export)
rz_analysis_block_automerge :: proc "c" (blocks: ^util.Pointer_Vector) {
	if !util.precondition(blocks != nil) {
		return
	}
	merge := Automerge {
		blocks           = util.ht_up_new(nil, nil),
		predecessors     = util.ht_up_new(nil, nil),
		successor_counts = util.ht_up_new(nil, nil),
	}
	// A set of ^Analysis_Function.
	functions := util.ht_up_new(nil, nil)
	defer {
		util.ht_up_free(merge.blocks)
		util.ht_up_free(merge.predecessors)
		util.ht_up_free(merge.successor_counts)
		util.ht_up_free(functions)
	}
	if merge.blocks == nil || merge.predecessors == nil || merge.successor_counts == nil || functions == nil {
		return
	}

	for element in util.pointers(blocks) {
		block := (^Analysis_Block)(element)
		if block.fcns != nil {
			for node := block.fcns.head; node != nil; node = node.next {
				util.ht_up_insert(functions, key(node.val), nil)
			}
		}
		util.ht_up_insert(merge.blocks, block.addr, block)
	}
	util.ht_up_foreach(functions, register_function, &merge)

	for i: c.size_t = 0; i < blocks.v.len; {
		if !merge_into_predecessor(&merge, blocks, i) {
			i += 1
		}
	}
}
