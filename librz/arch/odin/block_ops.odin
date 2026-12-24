// SPDX-FileCopyrightText: 2019-2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2019-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of a basic block: their offsets, and the stack pointer after
// each of them. Offsets have 16 bits, max(u16) is the one of an unknown instruction,
// and max(i16) an unknown delta of the stack pointer.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
	rz_analysis_op_apply_sp_effect_tracked :: proc(analysis: ^Analysis, op: ^Analysis_Op, sp: Stack_Addr, track: ^Analysis_Sp_Track) -> Stack_Addr ---
}

// HOT: called for all instructions of a block in many loops.
@(export)
rz_analysis_block_get_op_offset :: proc "c" (block: ^Analysis_Block, index: c.size_t) -> u16 {
	if index >= c.size_t(block.ninstr) {
		return max(u16)
	}
	// The offset of the first instruction is not stored, because it is always 0.
	return block.op_pos[index - 1] if index > 0 && index - 1 < c.size_t(block.op_pos_size) else 0
}

// Returns max(u64) for an invalid index.
@(export)
rz_analysis_block_get_op_addr :: proc "c" (block: ^Analysis_Block, index: c.size_t) -> u64 {
	offset := rz_analysis_block_get_op_offset(block, index)
	return max(u64) if offset == max(u16) else block.addr + u64(offset)
}

// The index can be beyond the number of instructions.
@(export)
rz_analysis_block_set_op_offset :: proc "c" (block: ^Analysis_Block, index: c.size_t, offset: u16) -> c.bool {
	if index == 0 || offset == 0 {
		return true
	}
	old_size := c.size_t(block.op_pos_size)
	if index >= old_size {
		new_size := index * 2
		positions := ([^]u16)(util.realloc(block.op_pos, new_size * size_of(u16)))
		if positions == nil {
			return false
		}
		util.memset(positions[old_size:], 0, (new_size - old_size) * size_of(u16))
		block.op_pos_size = c.int(new_size)
		block.op_pos = positions
	}
	block.op_pos[index - 1] = offset
	return true
}

@(export)
rz_analysis_block_op_starts_at :: proc "c" (block: ^Analysis_Block, addr: u64) -> c.bool {
	if !is_block_containing(block, addr) {
		return false
	}
	offset := addr - block.addr
	if offset > u64(max(u16)) {
		return false
	}
	for i in 0 ..< c.size_t(block.ninstr) {
		if u64(rz_analysis_block_get_op_offset(block, i)) == offset {
			return true
		}
	}
	return false
}

// Returns the index of the instruction which occupies the address, or -1.
@(export)
rz_analysis_block_get_op_index_in :: proc "c" (block: ^Analysis_Block, addr: u64) -> c.int {
	if !is_block_containing(block, addr) {
		return -1
	}
	offset := addr - block.addr
	for i in 0 ..< block.ninstr {
		if u64(rz_analysis_block_get_op_offset(block, c.size_t(i))) > offset {
			return i - 1
		}
	}
	return block.ninstr - 1
}

// Returns the address of the instruction which occupies the given one, or max(u64).
@(export)
rz_analysis_block_get_op_addr_in :: proc "c" (block: ^Analysis_Block, addr: u64) -> u64 {
	index := rz_analysis_block_get_op_index_in(block, addr)
	return max(u64) if index < 0 else rz_analysis_block_get_op_addr(block, c.size_t(index))
}

// Returns max(u64) for an invalid index.
@(export)
rz_analysis_block_get_op_size :: proc "c" (block: ^Analysis_Block, index: c.size_t) -> u64 {
	if index >= c.size_t(block.ninstr) {
		return max(u64)
	}
	start := u64(rz_analysis_block_get_op_offset(block, index))
	next := rz_analysis_block_get_op_offset(block, index + 1)
	return (block.size if next == max(u16) else u64(next)) - start
}

// The delta between the stack pointer after the instruction and the one at the
// entry of the block.
@(export)
rz_analysis_block_get_op_sp_delta :: proc "c" (block: ^Analysis_Block, index: c.size_t) -> i16 {
	if !util.precondition(block != nil) {
		return max(i16)
	}
	if index >= c.size_t(block.ninstr) || index >= block.sp_delta.len {
		return max(i16)
	}
	return ([^]i16)(block.sp_delta.a)[index]
}

// Returns whether the delta was stored, which needs a valid index.
@(export)
rz_analysis_block_set_op_sp_delta :: proc "c" (block: ^Analysis_Block, index: c.size_t, delta: i16) -> c.bool {
	if !util.precondition(block != nil) {
		return false
	}
	count := c.size_t(block.ninstr)
	if index >= count {
		return false
	}
	length := block.sp_delta.len
	if length <= index {
		added := ([^]i16)(util.rz_vector_insert_range(&block.sp_delta, length, nil, count - length))
		if added == nil {
			return false
		}
		for &unknown in added[:count - length] {
			unknown = max(i16)
		}
	}
	([^]i16)(block.sp_delta.a)[index] = delta
	return true
}

// The delta before the instruction which occupies the address.
@(export)
rz_analysis_block_get_sp_delta_at :: proc "c" (block: ^Analysis_Block, addr: u64) -> i16 {
	if !util.precondition(block != nil) {
		return max(i16)
	}
	index := rz_analysis_block_get_op_index_in(block, addr)
	if index == 0 || addr == block.addr {
		return 0
	}
	if index < 0 {
		return max(i16)
	}
	return rz_analysis_block_get_op_sp_delta(block, c.size_t(index - 1))
}

// The delta after the last instruction.
@(export)
rz_analysis_block_get_sp_delta_at_end :: proc "c" (block: ^Analysis_Block) -> i16 {
	if !util.precondition(block != nil) {
		return max(i16)
	}
	if block.ninstr == 0 {
		return max(i16)
	}
	return rz_analysis_block_get_op_sp_delta(block, c.size_t(block.ninstr - 1))
}

@(private = "file")
apply_sp_delta :: #force_inline proc "contextless" (sp: Stack_Addr, delta: i16) -> Stack_Addr {
	return STACK_ADDR_INVALID if delta == max(i16) else sp + Stack_Addr(delta)
}

// Returns STACK_ADDR_INVALID if the value is unknown.
@(export)
rz_analysis_block_get_sp_at_end :: proc "c" (block: ^Analysis_Block) -> Stack_Addr {
	if !util.precondition(block != nil) {
		return STACK_ADDR_INVALID
	}
	if block.sp_entry == STACK_ADDR_INVALID {
		return STACK_ADDR_INVALID
	}
	return apply_sp_delta(block.sp_entry, rz_analysis_block_get_sp_delta_at_end(block))
}

// Returns STACK_ADDR_INVALID if the value is unknown.
@(export)
rz_analysis_block_get_sp_at :: proc "c" (block: ^Analysis_Block, addr: u64) -> Stack_Addr {
	if !util.precondition(block != nil) {
		return STACK_ADDR_INVALID
	}
	if block.sp_entry == STACK_ADDR_INVALID {
		return STACK_ADDR_INVALID
	}
	return apply_sp_delta(block.sp_entry, rz_analysis_block_get_sp_delta_at(block, addr))
}

// Disassembles the block to update its instructions. This is for blocks which are
// created or changed after the analysis of a function, it does not change the size
// or anything else.
@(export)
rz_analysis_block_analyze_ops :: proc "c" (block: ^Analysis_Block) {
	if !util.precondition(block != nil) {
		return
	}
	analysis := block.analysis
	if block.addr + block.size <= block.addr {
		return
	}
	data := block_read(block)
	if data == nil {
		return
	}
	defer util.free(data)

	// The deltas are right for an unknown stack pointer too.
	entry_sp := block.sp_entry if block.sp_entry != STACK_ADDR_INVALID else 0
	sp := entry_sp
	mask: c.uint = OP_MASK_VAL if is_x86_32_or_64(analysis) else OP_MASK_BASIC
	op: Analysis_Op
	track: Analysis_Sp_Track
	offset: u64
	// An offset of max(u16) is not possible, because it is the unknown one.
	for i: c.size_t = 0; offset < block.size && offset < u64(max(u16)); i += 1 {
		rz_analysis_op_init(&op)
		if rz_analysis_op(analysis, &op, block.addr + offset, data[offset:], block.size - offset, mask) <= 0 {
			rz_analysis_op_fini(&op)
			break
		}
		block.ninstr = c.int(i + 1)
		sp = rz_analysis_op_apply_sp_effect_tracked(analysis, &op, sp, &track)
		rz_analysis_block_set_op_sp_delta(block, i, i16(sp - entry_sp))
		if i > 0 {
			rz_analysis_block_set_op_offset(block, i, u16(offset))
		}
		offset += u64(op.size) if op.size > 0 else 1
		rz_analysis_op_fini(&op)
	}
}

// A walk through the instructions of a block, which are disassembled again.
Block_Ops :: struct {
	block:  ^Analysis_Block,
	mask:   c.uint,
	data:   [^]u8,
	offset: u64,
}

// Returns false if there is not enough memory. Otherwise block_ops_finish() has to
// be called. Parts of the block which cannot be read have the bytes which the
// IO layer gives.
block_ops_start :: proc "contextless" (ops: ^Block_Ops, block: ^Analysis_Block, mask: c.uint) -> bool {
	ops^ = {
		block = block,
		mask  = mask,
		data  = ([^]u8)(util.malloc(c.size_t(block.size))),
	}
	if ops.data == nil {
		return false
	}
	io := &block.analysis.iob
	io.read_at(io.io, block.addr, ops.data, c.size_t(block.size))
	return true
}

// Decodes the next instruction, which the caller has to release. Invalid ones have a
// size of 1.
block_ops_next :: proc "contextless" (ops: ^Block_Ops, op: ^Analysis_Op) -> bool {
	block := ops.block
	if ops.offset >= block.size {
		return false
	}
	rz_analysis_op_init(op)
	rz_analysis_op(
		block.analysis,
		op,
		block.addr + ops.offset,
		ops.data[ops.offset:],
		block.size - ops.offset,
		ops.mask,
	)
	op.size = max(op.size, 1)
	ops.offset += u64(op.size)
	return true
}

block_ops_finish :: proc "contextless" (ops: ^Block_Ops) {
	util.free(ops.data)
	ops.data = nil
}
