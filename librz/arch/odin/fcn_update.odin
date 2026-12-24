// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The update of functions after a write to their code. Modified blocks are removed
// and analyzed again, together with everything that is reachable from them.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
	rz_analysis_archinfo :: proc(analysis: ^Analysis, query: Analysis_Info_Type) -> c.int ---
	rz_analysis_extract_vars :: proc(analysis: ^Analysis, fcn: ^Analysis_Function, op: ^Analysis_Op, sp: Stack_Addr) ---
	rz_analysis_function_get_vars_used_at :: proc(fcn: ^Analysis_Function, addr: u64) -> ^util.Pointer_Vector ---
	rz_analysis_function_delete_unused_vars :: proc(fcn: ^Analysis_Function) ---
	rz_analysis_var_remove_access_at :: proc(var: ^Analysis_Var, addr: u64) ---
}

// Functions with removed blocks.
@(private = "file")
Update :: struct {
	// ^Analysis_Function
	functions: ^util.List,
	// ^Analysis_Function to a set of the addresses which were reachable before the
	// first removal, a ^util.HtUP. The entry of a function can move, so it is no key.
	reachable: ^util.HtUP,
}

@(private = "file")
free_table :: proc "c" (table: rawptr) {
	util.ht_up_free((^util.HtUP)(table))
}

@(private = "file")
function_key :: #force_inline proc "contextless" (function: ^Analysis_Function) -> u64 {
	return u64(uintptr(function))
}

@(private = "file")
start_update :: proc "contextless" () -> Update {
	return {util.rz_list_new(), util.ht_up_new(nil, free_table)}
}

@(private = "file")
Block_Walk :: struct {
	function: ^Analysis_Function,
	// A set of addresses.
	visited:  ^util.HtUP,
}

@(private = "file")
mark_visited :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	util.ht_up_insert((^Block_Walk)(user).visited, block.addr, nil)
	return true
}

// Analyzes a successor which has no block of the function.
@(private = "file")
analyze_successor :: proc "c" (addr: u64, user: rawptr) -> c.bool {
	walk := (^Block_Walk)(user)
	function := walk.function
	analysis := function.analysis
	block := rz_analysis_get_block_at(analysis, addr)
	if block == nil || util.rz_pvector_contains(function.bbs, block) == nil {
		old_count := function.bbs.v.len
		fcn_analyze_locally(analysis, function, addr)
		if function.bbs.v.len != old_count {
			if added := rz_analysis_get_block_at(analysis, addr); added != nil {
				rz_analysis_block_recurse(added, mark_visited, walk)
			}
		}
	}
	util.ht_up_insert(walk.visited, addr, nil)
	return true
}

@(private = "file")
analyze_successors :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	return rz_analysis_block_successor_addrs_foreach(block, analyze_successor, user)
}

// Removes the accesses of the instructions in the range from the variables.
@(private = "file")
clear_vars :: proc "contextless" (function: ^Analysis_Function, block: ^Analysis_Block, from, to: u64) {
	if function.vars.v.len == 0 {
		return
	}
	for i in 0 ..< c.size_t(block.ninstr) {
		addr := rz_analysis_block_get_op_addr(block, i)
		if addr < from {
			continue
		}
		if addr >= to || addr == max(u64) {
			break
		}
		used := rz_analysis_function_get_vars_used_at(function, addr)
		if used == nil {
			continue
		}
		// The removal of an access changes the vector.
		vars := (^util.Pointer_Vector)(util.rz_vector_clone(&used.v))
		if vars == nil {
			continue
		}
		for var in util.pointers(vars) {
			rz_analysis_var_remove_access_at((^Analysis_Var)(var), addr)
		}
		util.rz_pvector_free(vars)
	}
}

// Extracts the variables of the instructions in the range, which gets the alignment
// of instructions.
@(private = "file")
update_vars :: proc "contextless" (
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	alignment: u64,
	from, to: u64,
) {
	analysis := function.analysis
	start := from - from % alignment
	end := to
	if rest := to % alignment; rest != 0 {
		end += alignment - rest
	}
	if end < start {
		return
	}
	size := end - start
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return
	}
	defer util.free(data)
	if !analysis.iob.read_at(analysis.iob.io, start, data, c.size_t(size)) {
		return
	}
	op: Analysis_Op
	for offset: u64 = 0; offset < size; {
		addr := start + offset
		rz_analysis_op_init(&op)
		defer rz_analysis_op_fini(&op)
		length := rz_analysis_op(
			analysis,
			&op,
			addr,
			data[offset:],
			size - offset,
			OP_MASK_ESIL | OP_MASK_VAL,
		)
		if length < 1 || op.size < 1 {
			return
		}
		rz_analysis_extract_vars(analysis, function, &op, rz_analysis_block_get_sp_at(block, addr))
		offset += u64(op.size)
	}
}

@(private = "file")
remove_block :: proc "contextless" (update: ^Update, function: ^Analysis_Function, block: ^Analysis_Block) {
	clear_vars(function, block, block.addr, block.addr + block.size)
	if !util.rz_list_contains(update.functions, function) {
		util.rz_list_append(update.functions, function)
		walk := Block_Walk{function, util.ht_up_new(nil, nil)}
		if entry := rz_analysis_get_block_at(function.analysis, function.addr); entry != nil {
			rz_analysis_block_recurse(entry, mark_visited, &walk)
		}
		util.ht_up_insert(update.reachable, function_key(function), walk.visited)
	}
	function.ninstr -= block.ninstr
	rz_analysis_function_remove_block(function, block)
}

// Analyzes the missing blocks of the function. Removes the ones which cannot be
// reached any more, but not if this was the case before the update.
@(private = "file")
update_function :: proc "contextless" (update: ^Update, function: ^Analysis_Function) {
	analysis := function.analysis
	entry := rz_analysis_get_block_at(analysis, function.addr)
	if entry == nil {
		fcn_analyze_locally(analysis, function, function.addr)
		entry = rz_analysis_get_block_at(analysis, function.addr)
		if entry == nil {
			return
		}
	}
	walk := Block_Walk{function, util.ht_up_new(nil, nil)}
	defer util.ht_up_free(walk.visited)
	util.ht_up_insert(walk.visited, entry.addr, nil)
	rz_analysis_block_recurse(entry, analyze_successors, &walk)

	was_reachable := (^util.HtUP)(util.ht_up_find(update.reachable, function_key(function), nil))
	for i := 0; i < int(function.bbs.v.len); {
		block := (^Analysis_Block)(util.pointers(function.bbs)[i])
		if util.ht_up_find_kv(walk.visited, block.addr, nil) != nil ||
		   util.ht_up_find_kv(was_reachable, block.addr, nil) == nil {
			i += 1
			continue
		}
		function.ninstr -= block.ninstr
		rz_analysis_function_remove_block(function, block)
	}

	// This removes blocks from the vector.
	blocks := (^util.Pointer_Vector)(util.rz_vector_clone(&function.bbs.v))
	rz_analysis_block_automerge(blocks)
	rz_analysis_function_delete_unused_vars(function)
	util.rz_pvector_free(blocks)
}

@(private = "file")
finish_update :: proc "contextless" (update: ^Update, analysis: ^Analysis) {
	saved := analysis.opt.jmpmid
	analysis.opt.jmpmid = true
	for node := update.functions.head; node != nil; node = node.next {
		update_function(update, (^Analysis_Function)(node.val))
	}
	analysis.opt.jmpmid = saved
	util.ht_up_free(update.reachable)
	util.rz_list_free(update.functions)
}

// Updates all functions with modified blocks which intersect the range of a write.
@(export)
rz_analysis_update_analysis_range :: proc "c" (analysis: ^Analysis, addr: u64, size: c.int) {
	if !util.precondition(analysis != nil) {
		return
	}
	blocks := rz_analysis_get_blocks_intersect(analysis, addr, u64(i64(size)))
	if blocks == nil {
		return
	}
	if blocks.length == 0 {
		util.rz_list_free(blocks)
		return
	}
	update := start_update()
	alignment := rz_analysis_archinfo(analysis, .Text_Align)
	write_end := addr + u64(i64(size))
	for node := blocks.head; node != nil; node = node.next {
		block := (^Analysis_Block)(node.val)
		if !rz_analysis_block_was_modified(block) || block.fcns == nil {
			continue
		}
		next: ^util.List_Node
		for function_node := block.fcns.head; function_node != nil; function_node = next {
			next = function_node.next
			function := (^Analysis_Function)(function_node.val)
			last := rz_analysis_block_get_op_addr(block, c.size_t(block.ninstr - 1))
			if alignment > 1 &&
			   write_end < last &&
			   (block.switch_op == nil || write_end < block.switch_op.addr) {
				// Aligned instructions do not change the ones behind them, and the jump at
				// the end of the block is the same. Only variables can differ.
				write_start := max(addr, block.addr)
				clear_vars(function, block, write_start, write_end)
				update_vars(function, block, u64(alignment), write_start, write_end)
				rz_analysis_function_delete_unused_vars(function)
				continue
			}
			remove_block(&update, function, block)
		}
	}
	// This frees the blocks which no function has any more.
	util.rz_list_free(blocks)
	finish_update(&update, analysis)
}

// Updates the function, and all others which share a modified block with it.
@(export)
rz_analysis_function_update_analysis :: proc "c" (function: ^Analysis_Function) {
	if !util.precondition(function != nil) {
		return
	}
	analysis := function.analysis
	update := start_update()
	for i := 0; i < int(function.bbs.v.len); {
		block := (^Analysis_Block)(util.pointers(function.bbs)[i])
		if !rz_analysis_block_was_modified(block) {
			i += 1
			continue
		}
		// The removal from the last function frees the block.
		rz_analysis_block_ref(block)
		for block.fcns.head != nil {
			remove_block(&update, (^Analysis_Function)(block.fcns.head.val), block)
		}
		rz_analysis_block_unref(block)
	}
	finish_update(&update, analysis)
}
