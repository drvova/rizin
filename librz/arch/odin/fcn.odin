// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Queries and small changes of functions which exist already. Their analysis is in
// fcn_analysis.odin, and the functions themselves are in function.odin.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
	rz_analysis_is_prelude :: proc(analysis: ^Analysis, data: [^]u8, size: c.size_t) -> c.bool ---
	rz_analysis_function_get_xrefs_from :: proc(function: ^Analysis_Function) -> ^util.List ---
	rz_analysis_xrefs_deln :: proc(analysis: ^Analysis, from, to: u64, type: Xref_Type) -> c.bool ---
}

@(export)
rz_analysis_fcntype_tostring :: proc "c" (type: c.int) -> cstring {
	switch type {
	case FCN_TYPE_NULL:
		return "null"
	case FCN_TYPE_FCN:
		return "fcn"
	case FCN_TYPE_LOC:
		return "loc"
	case FCN_TYPE_SYM:
		return "sym"
	case FCN_TYPE_IMP:
		return "imp"
	case FCN_TYPE_INT:
		return "int"
	case FCN_TYPE_ROOT:
		return "root"
	}
	return "unk"
}

// Cuts all blocks at the new size. ARM is left as it is.
@(export)
rz_analysis_function_resize :: proc "c" (function: ^Analysis_Function, new_size: c.int) -> c.int {
	if !util.precondition(function != nil) || new_size < 1 {
		return 0
	}
	if fcn_arch_starts_with(function.analysis, "arm") {
		return 1
	}
	end := function.addr + u64(new_size)
	for i := 0; i < int(function.bbs.v.len); {
		block := (^Analysis_Block)(util.pointers(function.bbs)[i])
		if block.addr >= end {
			rz_analysis_function_remove_block(function, block)
			continue
		}
		if block.addr + block.size >= end {
			rz_analysis_block_set_size(block, end - block.addr)
			rz_analysis_block_update_hash(block)
		}
		if block.jump >= end {
			block.jump = max(u64)
		}
		if block.fail >= end {
			block.fail = max(u64)
		}
		i += 1
	}
	return 1
}

// Returns whether the data looks like the start of a function: either a known
// prelude, or many stores to the stack, moves, and branches between low and high.
@(export)
rz_analysis_check_fcn :: proc "c" (
	analysis: ^Analysis,
	data: [^]u8,
	size: u16,
	addr, low, high: u64,
) -> c.bool {
	MAX_OPS :: 10
	MIN_TYPICAL_OPS :: 6
	if rz_analysis_is_prelude(analysis, data, c.size_t(size)) {
		return true
	}
	typical := 0
	op: Analysis_Op
	offset: c.int
	for count := 0; offset < c.int(size) && count < MAX_OPS; count += 1 {
		rz_analysis_op_init(&op)
		length := rz_analysis_op(
			analysis,
			&op,
			addr + u64(offset),
			data[offset:],
			u64(c.int(size) - offset),
			OP_MASK_BASIC | OP_MASK_HINT,
		)
		type, target := op.type, op.jump
		rz_analysis_op_fini(&op)
		if length < 1 {
			return false
		}
		switch type {
		case OP_TYPE_PUSH, OP_TYPE_UPUSH, OP_TYPE_RPUSH, OP_TYPE_MOV, OP_TYPE_CMOV:
			typical += 1
		case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_CALL:
			if target < low || target >= high {
				return false
			}
			typical += 1
		case OP_TYPE_UNK:
			return false
		}
		offset += length
	}
	return typical >= MIN_TYPICAL_OPS
}

// Deletes the references of jumps within the function. On x86 this only affects
// references from outside of its blocks.
@(export)
rz_analysis_trim_jmprefs :: proc "c" (analysis: ^Analysis, function: ^Analysis_Function) {
	arch := analysis.cur.arch
	is_x86 := arch != nil && util.strcmp(arch, "x86") == 0
	xrefs := rz_analysis_function_get_xrefs_from(function)
	if xrefs == nil {
		return
	}
	defer util.rz_list_free(xrefs)
	for node := xrefs.head; node != nil; node = node.next {
		xref := (^Xref)(node.val)
		if xref.type == .Code &&
		   rz_analysis_function_contains(function, xref.to) &&
		   (!is_x86 || !rz_analysis_function_contains(function, xref.from)) {
			rz_analysis_xrefs_deln(analysis, xref.from, xref.to, xref.type)
		}
	}
}

@(export)
rz_analysis_del_jmprefs :: proc "c" (analysis: ^Analysis, function: ^Analysis_Function) {
	xrefs := rz_analysis_function_get_xrefs_from(function)
	if xrefs == nil {
		return
	}
	defer util.rz_list_free(xrefs)
	for node := xrefs.head; node != nil; node = node.next {
		xref := (^Xref)(node.val)
		if xref.type == .Code {
			rz_analysis_xrefs_deln(analysis, xref.from, xref.to, xref.type)
		}
	}
}

// Deletes the function with its entry at the address, and all functions of the type
// loc which contain it.
@(export)
rz_analysis_fcn_del_locs :: proc "c" (analysis: ^Analysis, addr: u64) -> c.int {
	if rz_analysis_get_fcn_in(analysis, addr, FCN_TYPE_ROOT) == nil {
		return 0
	}
	next: ^util.List_Node
	for node := analysis.fcns.head; node != nil; node = next {
		next = node.next
		function := (^Analysis_Function)(node.val)
		if function.type == FCN_TYPE_LOC && bool(rz_analysis_function_contains(function, addr)) {
			rz_analysis_function_delete(function)
		}
	}
	rz_analysis_fcn_del(analysis, addr)
	return 1
}

// Deletes the function with its entry at the address.
@(export)
rz_analysis_fcn_del :: proc "c" (analysis: ^Analysis, addr: u64) -> c.int {
	if analysis.fcns == nil {
		return 1
	}
	next: ^util.List_Node
	for node := analysis.fcns.head; node != nil; node = next {
		next = node.next
		function := (^Analysis_Function)(node.val)
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "removing function at %llx %llx\n", function.addr, addr)
		}
		if function.addr == addr {
			rz_analysis_function_delete(function)
		}
	}
	return 1
}

@(private = "file")
Function_Search :: struct {
	addr:         u64,
	needs_entry:  bool,
	found:        ^Analysis_Function,
}

@(private = "file")
match_function :: proc "c" (block: ^Analysis_Block, user: rawptr) -> c.bool {
	search := (^Function_Search)(user)
	if block.fcns == nil {
		return true
	}
	for node := block.fcns.head; node != nil; node = node.next {
		function := (^Analysis_Function)(node.val)
		if !search.needs_entry || function.addr == search.addr {
			search.found = function
			return false
		}
	}
	return true
}

// Returns the first function with a block which contains the address. With the type
// FCN_TYPE_ROOT, this has to be its entry.
// HOT: called for every block of all functions.
@(export)
rz_analysis_get_fcn_in :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function {
	search := Function_Search {
		addr        = addr,
		needs_entry = type == FCN_TYPE_ROOT,
	}
	rz_analysis_blocks_foreach_in(analysis, addr, match_function, &search)
	return search.found
}

// Like rz_analysis_get_fcn_in(), but for one of the types, and in the order of the
// list of all functions.
@(export)
rz_analysis_get_fcn_in_bounds :: proc "c" (analysis: ^Analysis, addr: u64, type: c.int) -> ^Analysis_Function {
	if analysis.fcns == nil {
		return nil
	}
	for node := analysis.fcns.head; node != nil; node = node.next {
		function := (^Analysis_Function)(node.val)
		if type == FCN_TYPE_ROOT {
			if function.addr == addr {
				return function
			}
		} else if (type == 0 || function.type & type != 0) && bool(rz_analysis_function_contains(function, addr)) {
			return function
		}
	}
	return nil
}

// Adds a block to the function. It replaces another one at the address.
@(export)
rz_analysis_fcn_add_bb :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	addr, size, jump, fail: u64,
) -> c.bool {
	if size == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Empty basic block at 0x%08llx (not allowed).\n", addr)
		util.warn_if_reached()
		return false
	}
	if size > u64(i64(analysis.opt.bb_max_size)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate such big bb of %lld bytes at 0x%08llx\n", size, addr)
		util.warn_if_reached()
		return false
	}
	if existing := rz_analysis_get_block_at(analysis, addr); existing != nil {
		rz_analysis_delete_block(existing)
	}
	block := rz_analysis_create_block(analysis, addr, size)
	if block == nil {
		return false
	}
	rz_analysis_block_analyze_ops(block)
	rz_analysis_function_add_block(function, block)
	block.jump = jump
	block.fail = fail
	rz_analysis_block_unref(block)
	return true
}

// Returns the number of branches backwards.
@(export)
rz_analysis_function_loops :: proc "c" (function: ^Analysis_Function) -> u32 {
	loops: u32
	for element in fcn_blocks(function) {
		block := (^Analysis_Block)(element)
		// max(u64) is never below the address.
		loops += u32(block.jump < block.addr) + u32(block.fail < block.addr)
	}
	return loops
}

// Returns the cyclomatic complexity E - N + 2P, with the numbers of edges, nodes,
// and nodes without a successor.
@(export)
rz_analysis_function_complexity :: proc "c" (function: ^Analysis_Function) -> u32 {
	edges, exits: u32
	blocks := fcn_blocks(function)
	for element in blocks {
		block := (^Analysis_Block)(element)
		has_fail := block.fail != max(u64)
		is_exit := block.jump == max(u64) && !has_fail
		// A block with only a fail address counts as one with both.
		edges += u32(!is_exit) + u32(has_fail)
		exits += u32(is_exit)
		if block.switch_op != nil && block.switch_op.cases != nil {
			edges += block.switch_op.cases.length
		}
	}
	return edges - u32(len(blocks)) + 2 * exits
}

// Returns the number of edges between blocks. Stores the number of blocks without a
// successor if exits is not nil.
@(export)
rz_analysis_function_count_edges :: proc "c" (function: ^Analysis_Function, exits: ^c.int) -> u32 {
	if !util.precondition(function != nil) {
		return 0
	}
	edges: u32
	exit_count: c.int
	for element in fcn_blocks(function) {
		block := (^Analysis_Block)(element)
		has_jump, has_fail := block.jump != max(u64), block.fail != max(u64)
		edges += u32(has_jump) + u32(has_fail)
		exit_count += c.int(!has_jump && !has_fail)
	}
	if exits != nil {
		exits^ = exit_count
	}
	return edges
}

// Returns the sum of the cycles of all instructions.
@(export)
rz_analysis_function_cost :: proc "c" (function: ^Analysis_Function) -> u32 {
	if function == nil {
		return 0
	}
	cycles: u32
	op: Analysis_Op
	for element in fcn_blocks(function) {
		ops: Block_Ops
		if !block_ops_start(&ops, (^Analysis_Block)(element), OP_MASK_BASIC) {
			continue
		}
		for block_ops_next(&ops, &op) {
			cycles += u32(op.cycles)
			rz_analysis_op_fini(&op)
		}
		block_ops_finish(&ops)
	}
	return cycles
}

// Returns the function with the lowest entry behind the address, or nil.
@(export)
rz_analysis_fcn_next :: proc "c" (analysis: ^Analysis, addr: u64) -> ^Analysis_Function {
	closest: ^Analysis_Function
	if analysis.fcns == nil {
		return nil
	}
	for node := analysis.fcns.head; node != nil; node = node.next {
		function := (^Analysis_Function)(node.val)
		if function.addr > addr && (closest == nil || function.addr < closest.addr) {
			closest = function
		}
	}
	return closest
}

// Returns the number of functions with an entry in the range.
@(export)
rz_analysis_fcn_count :: proc "c" (analysis: ^Analysis, from, to: u64) -> u32 {
	count: u32
	if analysis.fcns == nil {
		return 0
	}
	for node := analysis.fcns.head; node != nil; node = node.next {
		addr := (^Analysis_Function)(node.val).addr
		count += u32(addr >= from && addr < to)
	}
	return count
}

// Returns the block of the function which contains the address, or nil. If the
// analysis allows jumps into instructions, one has to start there.
@(export)
rz_analysis_fcn_bbget_in :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	addr: u64,
) -> ^Analysis_Block {
	if !util.precondition(analysis != nil && function != nil) || addr == max(u64) {
		return nil
	}
	needs_op :=
		bool(analysis.opt.jmpmid) &&
		(fcn_arch_starts_with(analysis, "x86") || fcn_arch_starts_with(analysis, "dalvik"))
	for element in fcn_blocks(function) {
		block := (^Analysis_Block)(element)
		if is_block_containing(block, addr) && (!needs_op || bool(rz_analysis_block_op_starts_at(block, addr))) {
			return block
		}
	}
	return nil
}

// Returns the block at the address, which does not need to belong to the function.
@(export)
rz_analysis_fcn_bbget_at :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	addr: u64,
) -> ^Analysis_Block {
	if !util.precondition(function != nil && addr != max(u64)) {
		return nil
	}
	// All blocks of functions are in the tree.
	return rz_analysis_get_block_at(analysis, addr)
}

// Sets whether the function is pure, and does the same for all functions which it
// calls. checked is a set of the entries of functions.
@(private = "file")
check_purity :: proc "contextless" (checked: ^util.HtUP, function: ^Analysis_Function) {
	util.ht_up_insert(checked, function.addr, nil)
	function.is_pure = true
	xrefs := rz_analysis_function_get_xrefs_from(function)
	if xrefs == nil {
		return
	}
	defer util.rz_list_free(xrefs)
	for node := xrefs.head; node != nil; node = node.next {
		xref := (^Xref)(node.val)
		#partial switch xref.type {
		case .Data:
			function.is_pure = false
			return
		case .Call, .Code:
			callee := rz_analysis_get_fcn_in(function.analysis, xref.to, 0)
			if callee == nil {
				continue
			}
			if util.ht_up_find_kv(checked, callee.addr, nil) == nil {
				check_purity(checked, callee)
			}
			if !callee.is_pure {
				function.is_pure = false
				return
			}
		}
	}
}

// Returns whether the function, and all functions which it calls, neither read nor
// write data outside of them.
@(export)
rz_analysis_function_purity :: proc "c" (function: ^Analysis_Function) -> c.bool {
	if function.has_changed {
		if checked := util.ht_up_new(nil, nil); checked != nil {
			check_purity(checked, function)
			util.ht_up_free(checked)
		}
	}
	return c.bool(function.is_pure)
}

// Returns whether the function allocates memory, which only depends on its name.
@(export)
rz_analysis_function_is_malloc :: proc "c" (function: ^Analysis_Function) -> c.bool {
	if !util.precondition(function != nil) {
		return false
	}
	return util.rz_regex_contains(
		".*\\.([mc]|(re))?alloc.*",
		function.name,
		util.REGEX_ZERO_TERMINATED,
		util.REGEX_EXTENDED,
		0,
	)
}
