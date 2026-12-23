// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The results of the interpreter, and how they are added to the analysis.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

FUNCTION_TYPE_FUNCTION :: 1
META_TYPE_COMMENT :: 7

@(private = "file")
EXISTING_BLOCK_REASON :: " because there is already a block and handling this is not yet implemented"

// The address of an edge that a block does not have.
@(private = "file")
NO_TARGET :: max(u64)

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_analysis_create_function :: proc(analysis: ^Analysis, name: cstring, addr: u64, type: c.uint) -> ^Analysis_Function ---
	rz_analysis_function_add_block :: proc(function: ^Analysis_Function, block: ^Analysis_Block) ---
	rz_analysis_create_block :: proc(analysis: ^Analysis, addr, size: u64) -> ^Analysis_Block ---
	rz_analysis_get_block_at :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Block ---
	rz_analysis_block_analyze_ops :: proc(block: ^Analysis_Block) ---
	rz_analysis_block_unref :: proc(block: ^Analysis_Block) ---
	rz_analysis_xrefs_set :: proc(analysis: ^Analysis, from, to: u64, type: Xref_Type) -> c.bool ---
	rz_meta_set_string :: proc(analysis: ^Analysis, type: c.uint, addr: u64, text: cstring) -> c.bool ---
}

// The instance is needed to free the blocks.
@(export)
rz_absint_result_free :: proc "c" (instance: ^Instance, result: ^Result) {
	if result == nil {
		return
	}
	util.rz_vector_fini(&result.xrefs)
	util.ht_up_free(result.comments)
	if instance != nil {
		free_blocks(instance, &result.blocks)
	}
	util.free(result)
}

@(private = "file")
add_target :: proc "contextless" (block: ^Analysis_Block, target: u64) {
	if block.jump == NO_TARGET && block.fail != target {
		block.jump = target
	} else if block.fail == NO_TARGET && block.jump != target {
		block.fail = target
	} else if block.fail != target && block.jump != target {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"The basic block at 0x%llx has more than two outgoing edges.\n" +
			"\t\tHas jump = 0x%llx fail = 0x%llx. Will miss = 0x%llx\n",
			block.addr,
			block.jump,
			block.fail,
			target,
		)
	}
}

// Returns the block that starts at the address if it is only reached by
// falling through, for an iterator before that address.
@(private = "file")
next_mergeable :: proc "contextless" (iterator: ^util.RB_Iterator, addr: u64) -> ^Block {
	for {
		util.rz_rbtree_iter_next(iterator)
		node := interval_node(iterator)
		if node == nil || node.start > addr {
			return nil
		}
		if node.start == addr {
			block := (^Block)(node.data)
			return nil if block.non_fallthrough_in else block
		}
	}
}

@(private = "file")
add_block :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	first: ^Block,
	iterator: util.RB_Iterator,
) {
	start := block_start(first)
	last := first
	end := block_end(last) + 1
	// Merge consecutive blocks without an in-edge between them. They were split
	// because a block only reaches until the first jump, which may be a call
	// that just falls through.
	next := iterator
	for last.is_fallthrough && last.jump_targets.len == 0 {
		block := next_mergeable(&next, end)
		if block == nil {
			break
		}
		block.added_to_analysis = true
		last = block
		end = block_end(last) + 1
	}

	block := rz_analysis_create_block(analysis, start, end - start)
	if block == nil {
		// An existing block is not updated with the new information.
		has_block := rz_analysis_get_block_at(analysis, start) != nil
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Failed to create block @ 0x%llx%s\n",
			start,
			cstring(EXISTING_BLOCK_REASON) if has_block else cstring(""),
		)
		return
	}
	// The function has its own reference.
	defer rz_analysis_block_unref(block)

	// This does its own analysis instead of using our information, which might
	// come from several merged blocks, and is about instruction packets, not
	// instructions.
	rz_analysis_block_analyze_ops(block)

	rz_analysis_function_add_block(function, block)
	block.jump = NO_TARGET
	block.fail = NO_TARGET
	for target in block_jump_targets(last) {
		add_target(block, target)
	}
	if last.is_fallthrough {
		add_target(block, end)
	}
}

// Creates a function from the blocks, and adds the xrefs and comments. A nil
// name gives a generated one.
@(export)
rz_absint_result_apply_to_analysis :: proc "c" (result: ^Result, analysis: ^Analysis, name: cstring) -> c.bool {
	if !util.precondition(result != nil && analysis != nil) {
		return false
	}
	name := name
	generated: [32]u8
	if name == nil {
		util.snprintf(raw_data(&generated), len(generated), "inquiry.0x%llx", result.entry)
		name = cstring(raw_data(&generated))
	}
	function := rz_analysis_create_function(analysis, name, result.entry, FUNCTION_TYPE_FUNCTION)
	if function == nil {
		// Such as when there is a function already. Its analysis is kept.
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Could not apply analysis result as function @ 0x%llx: func == NULL\n",
			result.entry,
		)
		return false
	}
	iterator := first_interval(&result.blocks)
	for node := interval_node(&iterator); node != nil; node = interval_node(&iterator) {
		block := (^Block)(node.data)
		if !block.added_to_analysis {
			add_block(analysis, function, block, iterator)
		}
		util.rz_rbtree_iter_next(&iterator)
	}

	// The blocks also have the information of some of the xrefs of code and
	// calls, so the interpreter could omit them as an optimization.
	for xref in ([^]Xref)(result.xrefs.a)[:result.xrefs.len] {
		if !rz_analysis_xrefs_set(analysis, xref.from, xref.to, xref.type) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "failed to set xref\n")
		}
	}

	if result.comments != nil {
		util.ht_up_foreach_kv(result.comments, proc "c" (user: rawptr, pair: ^util.HtUPKv) -> c.bool {
			rz_meta_set_string((^Analysis)(user), META_TYPE_COMMENT, pair.key, cstring(pair.value))
			return true
		}, analysis)
	}
	return true
}
