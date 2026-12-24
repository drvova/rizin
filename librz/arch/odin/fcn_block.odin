// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The search for the block at an address during the analysis, and the transfer of
// blocks from one function to another.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
	rz_analysis_function_get_vars_used_at :: proc(fcn: ^Analysis_Function, addr: u64) -> ^util.Pointer_Vector ---
	rz_analysis_function_get_var_at :: proc(fcn: ^Analysis_Function, storage: ^Analysis_Var_Storage) -> ^Analysis_Var ---
	rz_analysis_function_set_var :: proc(fcn: ^Analysis_Function, storage: ^Analysis_Var_Storage, type: ^types.Type, size: c.int, name: cstring) -> ^Analysis_Var ---
	rz_analysis_function_delete_var :: proc(fcn: ^Analysis_Function, var: ^Analysis_Var) ---
	rz_analysis_var_get_access_at :: proc(var: ^Analysis_Var, addr: u64) -> ^Analysis_Var_Access ---
	rz_analysis_var_set_access :: proc(var: ^Analysis_Var, reg: cstring, addr: u64, type: c.int, reg_addend: i64) ---
	rz_analysis_var_remove_access_at :: proc(var: ^Analysis_Var, addr: u64) ---
	rz_analysis_var_storage_init_composite :: proc(storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_fini :: proc(storage: ^Analysis_Var_Storage) ---
	rz_analysis_var_storage_free :: proc(storage: ^Analysis_Var_Storage) ---
}

@(private = "file")
Block_Search :: struct {
	addr:         u64,
	needs_op:     bool,
	found:        ^Analysis_Block,
}

@(private = "file")
match_block :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	search := (^Block_Search)(user)
	if search.needs_op && !rz_analysis_block_op_starts_at(block, search.addr) {
		return true
	}
	if block.analysis.opt.delay && is_in_delay_slot(block, search.addr) {
		return true
	}
	search.found = block
	return false
}

// Returns whether the last branch with a delay before the address has the end of the
// block in its slots.
@(private = "file")
is_in_delay_slot :: proc "contextless" (block: ^Analysis_Block, addr: u64) -> bool {
	data := block_read(block)
	if data == nil {
		return false
	}
	defer util.free(data)
	last := block.ninstr - 1
	op: Analysis_Op
	for i := last; i >= 0; i -= 1 {
		offset := u64(rz_analysis_block_get_op_offset(block, c.size_t(i)))
		op_addr := block.addr + offset
		if addr <= op_addr || offset >= block.size {
			continue
		}
		rz_analysis_op_init(&op)
		size := rz_analysis_op(block.analysis, &op, op_addr, data[offset:], block.size - offset, OP_MASK_BASIC)
		delay := op.delay
		rz_analysis_op_fini(&op)
		if size > 0 && delay != 0 {
			return delay >= last - i
		}
	}
	return false
}

// Returns the first block which contains the address, but not in the slots of a
// delayed branch, or nil. With needs_op, one of its instructions has to start there.
// HOT: called for every instruction.
fcn_find_block :: proc "contextless" (analysis: ^Analysis, addr: u64, needs_op: bool) -> ^Analysis_Block {
	search := Block_Search {
		addr     = addr,
		needs_op = needs_op,
	}
	rz_analysis_blocks_foreach_in(analysis, addr, match_block, &search)
	return search.found
}

// Copies the storage with the pieces of a composite one, which each variable owns.
@(private = "file")
clone_var_storage :: proc "contextless" (target, source: ^Analysis_Var_Storage) -> bool {
	target^ = source^
	if source.type != .Composite || source.composite == nil {
		return true
	}
	rz_analysis_var_storage_init_composite(target)
	if target.composite == nil {
		return false
	}
	pieces := source.composite
	for piece in ([^]Analysis_Var_Storage_Piece)(pieces.a)[:pieces.len] {
		cloned := piece
		cloned.storage = nil
		if piece.storage != nil {
			storage := (^Analysis_Var_Storage)(util.calloc(1, size_of(Analysis_Var_Storage)))
			if storage == nil || !clone_var_storage(storage, piece.storage) {
				rz_analysis_var_storage_free(storage)
				rz_analysis_var_storage_fini(target)
				return false
			}
			cloned.storage = storage
		}
		if util.rz_vector_push(target.composite, &cloned) == nil {
			rz_analysis_var_storage_free(cloned.storage)
			rz_analysis_var_storage_fini(target)
			return false
		}
	}
	return true
}

// Moves the access of the instruction to the same variable of another function.
@(private = "file")
move_var_access :: proc "contextless" (var: ^Analysis_Var, from, to: ^Analysis_Function, addr: u64) {
	storage := var.storage
	if storage.type == .Stack && from.bp_frame && to.bp_frame {
		storage.stack_off += from.bp_off - to.bp_off
	}
	new_var := rz_analysis_function_get_var_at(to, &storage)
	if new_var == nil {
		new_storage: Analysis_Var_Storage
		if clone_var_storage(&new_storage, &storage) {
			new_var = rz_analysis_function_set_var(to, &new_storage, var.type, 0, var.name)
			if new_var == nil {
				rz_analysis_var_storage_fini(&new_storage)
			}
		}
	}
	if new_var != nil {
		access := rz_analysis_var_get_access_at(var, addr)
		rz_analysis_var_set_access(new_var, access.reg, addr, c.int(access.type), access.reg_addend)
	}
	rz_analysis_var_remove_access_at(var, addr)
	if var.accesses.len == 0 {
		rz_analysis_function_delete_var(from, var)
	}
}

@(private = "file")
Takeover :: struct {
	function: ^Analysis_Function,
	sp_delta: Stack_Addr,
}

@(private = "file")
takeover_block :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	takeover := (^Takeover)(user)
	function := takeover.function
	rz_analysis_block_ref(block)
	defer rz_analysis_block_unref(block)
	for block.fcns != nil && block.fcns.length != 0 {
		other := (^Analysis_Function)(block.fcns.head.val)
		if other.addr == block.addr {
			return false
		}
		for i in 0 ..< c.size_t(block.ninstr) {
			addr := rz_analysis_block_get_op_addr(block, i)
			vars := rz_analysis_function_get_vars_used_at(other, addr)
			if vars == nil {
				continue
			}
			// The removal of an access changes the vector.
			moved := (^util.Pointer_Vector)(util.rz_vector_clone(&vars.v))
			if moved == nil {
				continue
			}
			for var in util.pointers(moved) {
				move_var_access((^Analysis_Var)(var), other, function, addr)
			}
			util.rz_pvector_free(moved)
		}
		rz_analysis_function_remove_block(other, block)
	}
	block.sp_entry += takeover.sp_delta
	rz_analysis_function_add_block(function, block)
	return true
}

// Moves the block and its recursive successors, up to the entries of functions, from
// all of their functions to this one. sp is the stack pointer at the start.
fcn_takeover_block :: proc "contextless" (function: ^Analysis_Function, start: ^Analysis_Block, sp: Stack_Addr) {
	takeover := Takeover {
		function = function,
		sp_delta = sp - start.sp_entry,
	}
	rz_analysis_block_recurse_followthrough(start, takeover_block, &takeover)
}
