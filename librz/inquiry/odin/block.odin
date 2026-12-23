// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Blocks that are discovered during the interpretation, and their bounds.
package rz_inquiry

import "core:c"
import util "rz:util/odin"

block_start :: #force_inline proc "contextless" (block: ^Block) -> u64 {
	return block.entry_state.pc
}

// The end is inclusive.
block_end :: #force_inline proc "contextless" (block: ^Block) -> u64 {
	return block.node.end
}

block_jump_targets :: proc "contextless" (block: ^Block) -> []u64 {
	return ([^]u64)(block.jump_targets.a)[:block.jump_targets.len]
}

@(private = "file")
block_insn_offsets :: proc "contextless" (block: ^Block) -> []u32 {
	return ([^]u32)(block.insn_offsets.a)[:block.insn_offsets.len]
}

// Returns the node of the iterator, or nil at the end.
interval_node :: #force_inline proc "contextless" (iterator: ^util.RB_Iterator) -> ^util.Interval_Node {
	if iterator.length == 0 {
		return nil
	}
	return (^util.Interval_Node)(iterator.path[iterator.length - 1])
}

first_interval :: #force_inline proc "contextless" (tree: ^util.Interval_Tree) -> util.RB_Iterator {
	return util.rz_rbtree_first(tree.root)
}

@(private = "file")
free_block :: proc "contextless" (instance: ^Instance, block: ^Block) {
	rz_absint_state_free(instance, block.entry_state)
	util.rz_vector_fini(&block.insn_offsets)
	util.rz_vector_fini(&block.jump_targets)
	util.free(block)
}

free_blocks :: proc "contextless" (instance: ^Instance, blocks: ^util.Interval_Tree) {
	iterator := first_interval(blocks)
	for node := interval_node(&iterator); node != nil; node = interval_node(&iterator) {
		free_block(instance, (^Block)(node.data))
		util.rz_rbtree_iter_next(&iterator)
	}
	util.rz_interval_tree_fini(blocks)
}

// Adds a block that starts at the constant pc of entry_state to blocks, which
// own it. The state is copied. Returns nil without memory.
@(export)
rz_absint_block_create :: proc "c" (instance: ^Instance, blocks: ^util.Interval_Tree, entry_state: ^State) -> ^Block {
	if !util.precondition(
		instance != nil && blocks != nil && entry_state != nil && entry_state.pc_state == .Const,
	) {
		return nil
	}
	block := (^Block)(util.calloc(1, size_of(Block)))
	if block == nil {
		return nil
	}
	block.entry_state = rz_absint_state_clone(instance, entry_state)
	if block.entry_state == nil {
		util.free(block)
		return nil
	}
	util.rz_vector_init(&block.insn_offsets, size_of(u32), nil, nil)
	util.rz_vector_init(&block.jump_targets, size_of(u64), nil, nil)
	start := block_start(block)
	block.node = util.rz_interval_tree_insert(blocks, start, start, block)
	if block.node == nil {
		util.warn_if_reached()
		free_block(instance, block)
		return nil
	}
	return block
}

add_jump_target :: proc "contextless" (block: ^Block, target: u64) {
	// A block has only few targets in practice.
	for known in block_jump_targets(block) {
		if known == target {
			return
		}
	}
	target := target
	util.rz_vector_push(&block.jump_targets, &target)
}

// Returns the block that starts at the address, or nil.
@(export)
rz_absint_block_at :: proc "c" (run: ^Run_Context, addr: u64) -> ^Block {
	if !util.precondition(run != nil) {
		return nil
	}
	node := util.rz_interval_tree_node_at(&run.blocks, addr)
	return (^Block)(node.data) if node != nil else nil
}

// Queues a block whose current entry_state has not been explored yet.
mark_uninterpreted :: proc "contextless" (run: ^Run_Context, block: ^Block) {
	if block.uninterpreted {
		return
	}
	block.uninterpreted = true
	util.rz_list_push(run.workqueue, block)
}

@(private = "file")
Instruction_Search :: struct {
	addr:  u64,
	block: ^Block,
	// The index in insn_offsets of block
	index: uint,
}

// Finds a block that has an instruction other than its first at the address.
@(private = "file")
find_instruction :: proc "contextless" (run: ^Run_Context, addr: u64) -> (block: ^Block, index: uint) {
	search := Instruction_Search {
		addr = addr,
	}
	util.rz_interval_tree_all_in(
		&run.blocks,
		addr,
		true,
		proc "c" (node: ^util.Interval_Node, user: rawptr) -> c.bool {
			search := (^Instruction_Search)(user)
			block := (^Block)(node.data)
			distance := search.addr - block_start(block)
			if distance > u64(max(u32)) {
				return true
			}
			offset := u32(distance)
			index := util.rz_vector_find_sorted(
				&block.insn_offsets,
				&offset,
				proc "c" (a, b, user: rawptr) -> c.int {
					x := (^u32)(a)^
					y := (^u32)(b)^
					return c.int(x > y) - c.int(x < y)
				},
				nil,
			)
			if index == util.NOT_FOUND {
				return true
			}
			search.block = block
			search.index = index
			return false
		},
		&search,
	)
	return search.block, search.index
}

@(private = "file")
resize_block :: proc "contextless" (run: ^Run_Context, block: ^Block, new_end: u64) {
	// This keeps the node because the start does not change.
	util.rz_interval_tree_resize(&run.blocks, block.node, block_start(block), new_end)
}

// Moves the instructions of preceding from the one at index of its insn_offsets
// on, which is the start of block, with the out-edges to block.
@(private = "file")
split_preceding :: proc "contextless" (run: ^Run_Context, block, preceding: ^Block, index: uint) {
	start := block_start(block)
	distance := u32(start - block_start(preceding))
	offsets := block_insn_offsets(preceding)
	count := preceding.insn_offsets.len
	util.rz_vector_reserve(&block.insn_offsets, count - index - 1)
	for offset in offsets[index + 1:] {
		moved := offset - distance
		util.rz_vector_push(&block.insn_offsets, &moved)
	}
	util.rz_vector_remove_range(&preceding.insn_offsets, index, count - index, nil)
	util.rz_vector_shrink(&preceding.insn_offsets)
	resize_block(run, block, block_end(preceding))
	resize_block(run, preceding, start - 1)
	preceding.is_fallthrough = true
	util.rz_vector_fini(&block.jump_targets)
	block.jump_targets = preceding.jump_targets
	util.rz_vector_init(&preceding.jump_targets, size_of(u64), nil, nil)

	// The state at the end of preceding has to be joined into our entry state.
	// It would be faster to interpret preceding before block, which will likely
	// be interpreted twice now.
	mark_uninterpreted(run, preceding)
}

// Fills insn_offsets and the end of the block from the instructions of
// il_block. No block may start at an instruction of another one, so depending
// on the order in which the blocks are discovered:
//
// - If the block starts at an instruction of a preceding block, that one is
//   split and falls through to the block.
// - Otherwise, the block ends at the start of the next block that one of its
//   instructions hits.
//
// Blocks may still overlap if the instructions do.
@(export)
rz_absint_block_resolve_bounds :: proc "c" (run: ^Run_Context, block: ^Block, il_block: ^IL_Block) {
	if block.bounds_resolved {
		return
	}
	block.bounds_resolved = true
	trace := .Bounds in run.instance.config.trace_options
	start := block_start(block)
	if trace {
		util.rz_log(#procedure, #file, #line, .Info, nil, "Resolving bounds of absint block @ 0x%llx\n", start)
	}

	if preceding, index := find_instruction(run, start); preceding != nil {
		split_preceding(run, block, preceding, index)
		if trace {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Info,
				nil,
				"  hit an instruction of a preceding block @ 0x%llx\n\n",
				block_start(preceding),
			)
		}
		return
	}

	// Two instructions that are not the start of a block could also hit each
	// other. This is ignored because the results are still correct.
	packets := block_packets(il_block)
	if !util.precondition(len(packets) > 0) {
		return
	}
	next_start := start + 1
	iterator := util.rz_rbtree_lower_bound_forward(
		run.blocks.root,
		&next_start,
		proc "c" (incoming: rawptr, in_tree: ^util.RB_Node, user: rawptr) -> c.int {
			x := (^u64)(incoming)^
			y := (^util.Interval_Node)(in_tree).start
			return c.int(x > y) - c.int(x < y)
		},
		nil,
	)
	util.rz_vector_reserve(&block.insn_offsets, len(packets))
	current := start + u64(packets[0].size)
	for packet in packets[1:] {
		next := interval_node(&iterator)
		for next != nil && next.start < current {
			util.rz_rbtree_iter_next(&iterator)
			next = interval_node(&iterator)
		}
		if next != nil && next.start == current {
			if trace {
				util.rz_log(
					#procedure,
					#file,
					#line,
					.Info,
					nil,
					"  closing early because an op hit a following block @ 0x%llx\n\n",
					current,
				)
			}
			resize_block(run, block, current - 1)
			return
		}
		offset := u32(current - start)
		util.rz_vector_push(&block.insn_offsets, &offset)
		if trace {
			util.rz_log(#procedure, #file, #line, .Info, nil, "  insn packet @ 0x%llx\n", current)
		}
		current += u64(packet.size)
	}
	if trace {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"  resolved until 0x%llx (exclusive) without touching another block\n\n",
			current,
		)
	}
	resize_block(run, block, current - 1)
}

print_blocks :: proc "contextless" (blocks: ^util.Interval_Tree, output: ^util.String_Buffer) {
	util.rz_strbuf_append(output, "============ final absint blocks ============\n\n")
	iterator := first_interval(blocks)
	for node := interval_node(&iterator); node != nil; node = interval_node(&iterator) {
		block := (^Block)(node.data)
		util.rz_strbuf_appendf(output, "0x%llx", block_start(block))
		util.rz_strbuf_append(output, " <-\n" if block.non_fallthrough_in else "\n")
		if block.is_fallthrough {
			util.rz_strbuf_appendf(output, "  -> 0x%llx (fallthrough)\n", block_end(block) + 1)
		}
		for target in block_jump_targets(block) {
			util.rz_strbuf_appendf(output, "  -> 0x%llx\n", target)
		}
		util.rz_strbuf_append(output, "\n")
		util.rz_rbtree_iter_next(&iterator)
	}
}
