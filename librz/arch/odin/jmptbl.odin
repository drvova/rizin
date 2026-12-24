// SPDX-FileCopyrightText: 2010-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2019 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The tables of switch statements. A walk through a table adds a case to the block
// of the jump, and a task for the analysis of the code there.
package rz_arch

import "base:intrinsics"
import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_hint_set_immbase :: proc(analysis: ^Analysis, addr: u64, base: c.int) ---
	rz_analysis_hint_get :: proc(analysis: ^Analysis, addr: u64) -> ^Analysis_Hint ---
	rz_analysis_hint_free :: proc(hint: ^Analysis_Hint) ---
	rz_analysis_xrefs_set :: proc(analysis: ^Analysis, from, to: u64, type: Xref_Type) -> c.bool ---
	rz_analysis_is_beyond_limits :: proc(analysis: ^Analysis, addr: u64) -> c.bool ---
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
	rz_meta_set_data_at :: proc(analysis: ^Analysis, addr, word_size: u64) ---
	rz_meta_set_string :: proc(analysis: ^Analysis, type: Analysis_Meta_Type, addr: u64, text: cstring) -> c.bool ---
}

// A comparison with a larger value does not check the index of a table.
@(private = "file")
MAX_COMPARED_VALUE :: 0x200

// Marks an entry of a table, and adds its case to the switch and a task for its code.
@(private = "file")
add_case :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	params: ^Analysis_Jmp_Table_Params,
	target, id, entry_addr: u64,
) {
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "jump table: apply_case: 0x%llx from 0x%llx\n", target, entry_addr)
	}
	rz_meta_set_data_at(analysis, entry_addr, params.entry_size)
	rz_analysis_hint_set_immbase(analysis, entry_addr, 10)
	rz_analysis_xrefs_set(analysis, params.jmp_address, target, .Code)
	rz_analysis_block_add_switch_case(block, params.jmp_address, id, target)
	if analysis.flb.set != nil {
		name: [0x30]u8
		util.snprintf(raw_data(&name), len(name), "case.0x%llx.%d", params.jmp_address, c.int(id))
		analysis.flb.set(analysis.flb.flag, cstring(&name[0]), target, 1)
	}
	rz_analysis_task_item_new(analysis, params.tasks, function, nil, target, params.sp)
}

// Names the switch statement after its cases were added.
@(private = "file")
finish_switch :: proc "contextless" (analysis: ^Analysis, params: ^Analysis_Jmp_Table_Params, count: u64) {
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, "Creating switch table (%llu cases) at 0x%llx\n", count, params.jmptbl_loc)
	}
	switch_addr := params.jmp_address
	text: [0x30]u8
	util.snprintf(raw_data(&text), len(text), "switch table (%llu cases) at 0x%llx", count, params.jmptbl_loc)
	rz_meta_set_string(analysis, .Comment, switch_addr, cstring(&text[0]))
	if analysis.flb.set == nil {
		return
	}
	util.snprintf(raw_data(&text), len(text), "switch.0x%08llx", switch_addr)
	analysis.flb.set(analysis.flb.flag, cstring(&text[0]), switch_addr, 1)
	if params.default_case != max(u64) {
		rz_analysis_xrefs_set(analysis, switch_addr, params.default_case, .Code)
		util.snprintf(raw_data(&text), len(text), "case.default.0x%llx", switch_addr)
		analysis.flb.set(analysis.flb.flag, cstring(&text[0]), params.default_case, 1)
	}
}

// Applies a table of addresses to the function and analyzes its cases. The jump at
// jump_addr belongs to the block, and sp is the stack pointer after it. A count of 0
// is an unknown one, and a default address of max(u64) none. Returns false if the
// table is invalid.
@(export)
rz_analysis_jmptbl :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	jump_addr, table, count, default_addr: u64,
	sp: Stack_Addr,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && block != nil) {
		return false
	}
	tasks: util.Vector
	util.rz_vector_init(&tasks, size_of(Analysis_Task_Item), nil, nil)
	defer util.rz_vector_fini(&tasks)
	params := Analysis_Jmp_Table_Params {
		jmp_address  = jump_addr,
		jmptbl_loc   = table,
		casetbl_loc  = max(u64),
		jmptbl_off   = table,
		entry_size   = u64(analysis.bits >> 3),
		table_count  = count,
		default_case = default_addr,
		sp           = sp,
		tasks        = &tasks,
	}
	is_valid := rz_analysis_walkthrough_jmptbl(analysis, function, block, &params)
	if tasks.len != 0 {
		saved_stack := function.stack
		rz_analysis_run_tasks(&tasks)
		function.stack = saved_stack
	}
	return is_valid
}

// Entries are read as integers of 1, 2, 4 or 8 bytes, larger ones have padding.
@(private = "file")
is_size_valid :: proc "contextless" (params: ^Analysis_Jmp_Table_Params) -> bool {
	switch params.entry_size {
	case 0, 3, 5, 6, 7:
		return false
	}
	size, overflows := intrinsics.overflow_mul(params.table_count, params.entry_size)
	return !overflows && size <= u64(max(i32))
}

@(private = "file")
read_entry :: #force_inline proc "contextless" (data: [^]u8, entry_size: u64) -> u64 {
	switch entry_size {
	case 1:
		return u64(data[0])
	case 2:
		return u64(intrinsics.unaligned_load((^u16le)(data)))
	case 4:
		return u64(intrinsics.unaligned_load((^u32le)(data)))
	}
	return u64(intrinsics.unaligned_load((^u64le)(data)))
}

// A table of an unknown size ends at the first target which is not plausible.
@(private = "file")
is_too_far :: proc "contextless" (analysis: ^Analysis, function: ^Analysis_Function, jump_addr, target: u64) -> bool {
	if analysis.opt.jmpabove == 0 && target < function.addr {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, "Jump table target is above function start: 0x%llx\n", target)
		return true
	}
	limit := u64(analysis.opt.jmptbl_maxoffset)
	if limit == 0 {
		return false
	}
	last, has_no_last := intrinsics.overflow_add(jump_addr, limit)
	first, has_no_first := intrinsics.overflow_sub(jump_addr, limit)
	if (!has_no_last && target > last) || (!has_no_first && target < first) {
		util.rz_log(#procedure, #file, #line, .Verbose, nil, "Jump table target is too far away: 0x%llx\n", target)
		return true
	}
	return false
}

@(private = "file")
is_mapped :: #force_inline proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	return bool(analysis.iob.is_valid_offset(analysis.iob.io, addr, 0))
}

// These entries end a table. The start of the table itself would be a valid target
// for a delta of 0.
@(private = "file")
is_end_entry :: #force_inline proc "contextless" (entry: u64) -> bool {
	return entry == 0 || entry == u64(max(u32)) || entry == max(u64)
}

// Returns whether the target of a case can be code of the function.
@(private = "file")
is_target_accepted :: proc "contextless" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	params: ^Analysis_Jmp_Table_Params,
	target: u64,
	is_count_unknown: bool,
) -> bool {
	if rz_analysis_is_beyond_limits(analysis, target) {
		return false
	}
	return !is_count_unknown || !is_too_far(analysis, function, params.jmp_address, target)
}

// Sets the count of the parameters to the configured maximum if it is 0. Returns
// whether it was.
@(private = "file")
set_unknown_count :: proc "contextless" (analysis: ^Analysis, params: ^Analysis_Jmp_Table_Params) -> bool {
	if params.table_count != 0 {
		return false
	}
	params.table_count = u64(analysis.opt.jmptbl_maxcount)
	return true
}

@(private = "file")
log_table :: proc "contextless" (format: cstring, addr: u64) {
	when BUILD_DEBUG {
		util.rz_log(#procedure, #file, #line, .Debug, nil, format, addr)
	}
}

// Walks through a table of byte indices into the jump table, which many cases with
// few different targets have. Returns false if a table or an index is invalid.
@(export)
rz_analysis_walkthrough_casetbl :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	params: ^Analysis_Jmp_Table_Params,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && block != nil && params != nil) {
		return false
	}
	is_count_unknown := set_unknown_count(analysis, params)
	if params.jmptbl_loc == max(u64) {
		log_table("Invalid jump table location 0x%08llx\n", params.jmptbl_loc)
		return false
	}
	if params.casetbl_loc == max(u64) {
		log_table("Invalid case table location 0x%08llx\n", params.jmptbl_loc)
		return false
	}
	if !is_size_valid(params) {
		log_table("Invalid jump table size at 0x%08llx\n", params.jmp_address)
		return false
	}
	io := &analysis.iob
	count := params.table_count
	targets := ([^]u8)(util.calloc(c.size_t(count), c.size_t(params.entry_size)))
	defer util.free(targets)
	if targets == nil || !io.read_at(io.io, params.jmptbl_loc, targets, c.size_t(count * params.entry_size)) {
		return false
	}
	indices := ([^]u8)(util.calloc(c.size_t(count), 1))
	defer util.free(indices)
	if indices == nil || !io.read_at(io.io, params.casetbl_loc, indices, c.size_t(count)) {
		return false
	}

	is_valid := true
	stride := min(params.entry_size, 8)
	case_index: u64
	for ; case_index < count; case_index += 1 {
		index := u64(indices[case_index])
		if index >= count {
			is_valid = false
			break
		}
		target := read_entry(targets[index * stride:], params.entry_size)
		if is_end_entry(target) {
			break
		}
		if !is_mapped(analysis, target) {
			// The code adds a sign extended delta to the base.
			target = params.jmptbl_off + u64(i32(u32(target)))
			if !is_mapped(analysis, target) {
				break
			}
		}
		if !is_target_accepted(analysis, function, params, target, is_count_unknown) {
			break
		}
		index_addr := params.casetbl_loc + case_index
		rz_meta_set_data_at(analysis, index_addr, 1)
		rz_analysis_hint_set_immbase(analysis, index_addr, 10)
		add_case(
			analysis,
			function,
			block,
			params,
			target,
			case_index + u64(params.case_shift),
			params.jmptbl_loc + index * params.entry_size,
		)
	}
	if case_index > 0 {
		if params.default_case == 0 {
			params.default_case = max(u64)
		}
		finish_switch(analysis, params, case_index)
	}
	return c.bool(is_valid)
}

// Walks through a table of addresses, or of deltas to params.jmptbl_off. A delta
// which is a mapped address too is only taken as a delta if params.relative is set.
// Returns false if the table is invalid.
@(export)
rz_analysis_walkthrough_jmptbl :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	params: ^Analysis_Jmp_Table_Params,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && block != nil && params != nil) {
		return false
	}
	is_count_unknown := set_unknown_count(analysis, params)
	if params.jmptbl_loc == max(u64) {
		log_table("Invalid jump table location 0x%08llx\n", params.jmptbl_loc)
		return false
	}
	if !is_size_valid(params) {
		log_table("Invalid jump table size at 0x%08llx\n", params.jmp_address)
		return false
	}
	entry_size := params.entry_size
	table := ([^]u8)(util.calloc(c.size_t(params.table_count), c.size_t(entry_size)))
	if table == nil {
		return false
	}
	defer util.free(table)
	log_table("Detected jump table at 0x%llx, walking...\n", params.jmptbl_loc)

	is_arm := fcn_arch_starts_with(analysis, "arm")
	// Entries which cannot be read end the table.
	analysis.iob.read_at(analysis.iob.io, params.jmptbl_loc, table, c.size_t(params.table_count * entry_size))
	index: u64
	for ; index < params.table_count; index += 1 {
		offset := index * entry_size
		target := read_entry(table[offset:], entry_size)
		log_table("Checking jump table item pointing to 0x%llx\n", target)
		if is_end_entry(target) {
			break
		}
		if is_arm && entry_size <= 2 {
			// TBB and TBH have the number of halfwords to the target.
			target = params.jmp_address + 4 + target * 2
		} else if params.relative || !is_mapped(analysis, target) {
			// The code adds a sign extended delta to the base.
			target = params.jmptbl_off + u64(i32(u32(target)))
			if params.relative && analysis.bits == 32 {
				target &= u64(max(u32))
			}
			if !is_mapped(analysis, target) {
				break
			}
		}
		if !is_target_accepted(analysis, function, params, target, is_count_unknown) {
			break
		}
		add_case(
			analysis,
			function,
			block,
			params,
			target,
			index + u64(params.case_shift),
			params.jmptbl_loc + offset,
		)
	}
	if index > 0 {
		if params.default_case == 0 {
			params.default_case = max(u64)
		}
		finish_switch(analysis, params, index)
	}
	return true
}

// Adds the cases of a table of branch instructions, which `addls pc, pc, r0, lsl 2`
// jumps into. Each entry is the target of its own case.
@(export)
rz_analysis_walkthrough_arm_jmptbl_style :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	params: ^Analysis_Jmp_Table_Params,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && block != nil && params != nil) {
		return false
	}
	set_unknown_count(analysis, params)
	offset: u64
	for ; offset + params.entry_size - 1 < params.table_count * params.entry_size; offset += params.entry_size {
		target := params.jmptbl_loc + offset
		add_case(analysis, function, block, params, target, offset / params.entry_size, target)
	}
	if offset > 0 {
		if params.default_case == 0 || params.default_case == u64(max(u32)) {
			params.default_case = max(u64)
		}
		finish_switch(analysis, params, offset / params.entry_size)
	}
	return true
}

// Walks through the table of byte offsets behind a call of the function
// __gnu_thumb1_case_uqi of GCC. Returns false if it is empty or cannot be read.
@(export)
rz_analysis_walkthrough_arm_thumb1_case_uqi_table :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	params: ^Analysis_Jmp_Table_Params,
) -> c.bool {
	if !util.precondition(
		analysis != nil && analysis.cb.read_at != nil && function != nil && block != nil && params != nil,
	) {
		return false
	}
	set_unknown_count(analysis, params)
	// The index is an unsigned byte.
	params.table_count = min(params.table_count, 256)

	index: u64
	for ; index < params.table_count; index += 1 {
		halfwords: u8
		if !analysis.cb.read_at(analysis, params.jmptbl_loc + index, ([^]u8)(&halfwords), 1) {
			return false
		}
		if halfwords == 0 {
			break
		}
		add_case(
			analysis,
			function,
			block,
			params,
			params.jmptbl_loc + u64(halfwords) * 2,
			index,
			params.jmptbl_loc + index,
		)
	}
	if index == 0 {
		return false
	}
	if params.default_case == 0 || params.default_case == u64(max(u32)) {
		params.default_case = max(u64)
	}
	finish_switch(analysis, params, index)
	return true
}

// The register whose value a comparison checks, or nil.
@(private = "file")
compared_register :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op) -> ^regs.Item {
	if op.dst != nil && op.dst.reg != nil {
		return op.dst.reg
	}
	if op.reg != nil {
		return regs.rz_reg_get(analysis.reg, op.reg, c.int(regs.Register_Type.Any))
	}
	return op.src[0].reg if op.src[0] != nil else nil
}

// Stores the number of cases for a comparison of the index with an immediate, or
// with the memory which the instruction refers to. Returns whether it is plausible.
@(private = "file")
set_compared_count :: proc "contextless" (params: ^Analysis_Jmp_Table_Params, op: ^Analysis_Op, prefers_value: bool) -> bool {
	if op.val == max(u64) && op.refptr == 0 {
		// The walk through the table determines its size.
		params.table_count = 0
		return true
	}
	if op.refptr == 0 || (prefers_value && op.val != max(u64)) {
		params.table_count = op.val + 1
		return op.val < MAX_COMPARED_VALUE
	}
	params.table_count = u64(op.refptr) + 1
	return op.refptr < MAX_COMPARED_VALUE
}

// Follows the compared register one instruction back. Returns whether the search is
// over, because the shift of the index was found or the register is unknown.
@(private = "file")
find_case_shift :: proc "contextless" (op: ^Analysis_Op, register: ^^regs.Item, shift: ^i64) -> bool {
	if register^ == nil {
		return true
	}
	if op.dst == nil || op.dst.reg == nil || op.dst.reg.offset != register^.offset {
		return false
	}
	switch {
	case op.type == OP_TYPE_LEA && op.ptr == -1:
		shift^ = i64(0 - op.disp)
	case op.val != max(u64):
		// The arithmetic wraps at the width of the register.
		value := op.val
		if bits := op.dst.reg.size; bits > 0 && bits < 64 {
			sign := u64(1) << uint(bits - 1)
			value &= (sign << 1) - 1
			value = (value ~ sign) - sign
		}
		if op.type == OP_TYPE_ADD {
			shift^ = i64(0 - value)
		} else if op.type == OP_TYPE_SUB {
			shift^ = i64(value)
		}
	case op.type == OP_TYPE_MOV:
		register^ = op.src[0].reg if op.src[0] != nil else nil
		return false
	}
	return true
}

// Searches the comparison of the index between the instruction which loads the
// address of the table and the jump. Stores the number of cases, the shift of their
// values and the default address. Returns false if there is no plausible one.
@(export)
rz_analysis_get_delta_jmptbl_info :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	jump_addr, lea_addr: u64,
	params: ^Analysis_Jmp_Table_Params,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && params != nil) {
		return false
	}
	if lea_addr > jump_addr {
		return false
	}
	params.jmp_address = jump_addr
	size := u64(i32(u32(jump_addr - lea_addr)))
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return false
	}
	defer util.free(data)
	analysis.iob.read_at(analysis.iob.io, lea_addr, data, c.size_t(size))

	is_found, is_valid := false, false
	compare_offset: u64
	op: Analysis_Op
	length: u64
	for offset: u64 = 0; offset + 8 < size; offset += length {
		rz_analysis_op_init(&op)
		defer rz_analysis_op_fini(&op)
		length = u64(
			max(rz_analysis_op(analysis, &op, lea_addr + offset, data[offset:], size - offset, OP_MASK_BASIC), 1),
		)
		if is_found {
			if op.type == OP_TYPE_CJMP {
				params.default_case = op.jump
				break
			}
			continue
		}
		if op.type & OP_TYPE_MASK != OP_TYPE_CMP {
			continue
		}
		is_valid = set_compared_count(params, &op, false)
		is_found = true
		compare_offset = offset
	}
	if !is_valid {
		return false
	}

	params.case_shift = 0
	rz_analysis_op_init(&op)
	rz_analysis_op(analysis, &op, lea_addr + compare_offset, data[compare_offset:], size - compare_offset, OP_MASK_VAL)
	register := compared_register(analysis, &op)
	find_case_shift(&op, &register, &params.case_shift)
	rz_analysis_op_fini(&op)
	return true
}

// Stubs for imported functions jump through a table too, but not to cases.
@(private = "file")
is_in_import_stubs :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	section := analysis.binb.get_vsect_at(analysis.binb.bin, addr)
	if section == nil || util.str_is_empty(section.name) {
		return false
	}
	return util.strstr(section.name, ".plt") != nil || util.strstr(section.name, "_stubs") != nil
}

// Disassembles an instruction of a block with the data. The caller releases it, also
// when the result is less than 1.
@(private = "file")
analyze_block_op :: proc "contextless" (
	block: ^Analysis_Block,
	data: [^]u8,
	index: c.int,
	op: ^Analysis_Op,
	mask: c.uint,
) -> (
	length: c.int,
	is_in_block: bool,
) {
	offset := u64(rz_analysis_block_get_op_offset(block, c.size_t(index)))
	if offset >= block.size {
		return 0, false
	}
	addr := rz_analysis_block_get_op_addr(block, c.size_t(index))
	rz_analysis_op_init(op)
	left := u64(c.int(u32(block.size - offset)))
	return rz_analysis_op(block.analysis, op, addr, data[offset:], left, mask), true
}

// Like rz_analysis_get_delta_jmptbl_info(), but searches the comparison in the block
// before the one with the jump. That needs to end with a conditional jump, whose
// other target is the default case.
@(export)
rz_analysis_get_jmptbl_info :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	jump_addr: u64,
	params: ^Analysis_Jmp_Table_Params,
) -> c.bool {
	if !util.precondition(analysis != nil && function != nil && params != nil && block != nil) {
		return false
	}
	if function.bbs == nil {
		return false
	}
	params.jmp_address = jump_addr
	if is_in_import_stubs(analysis, jump_addr) {
		return false
	}

	previous: ^Analysis_Block
	for element in util.pointers(function.bbs) {
		candidate := (^Analysis_Block)(element)
		if candidate.jump == block.addr || candidate.fail == block.addr {
			previous = candidate
			break
		}
	}
	if previous == nil || previous.jump == 0 || previous.fail == 0 {
		log_table("Missing predecesessor on basic block conditional jump at 0x%08llx, required by jump table\n", jump_addr)
		return false
	}
	params.default_case = previous.fail if previous.jump == block.addr else previous.jump

	data := ([^]u8)(util.calloc(1, c.size_t(previous.size)))
	if data == nil {
		return false
	}
	defer util.free(data)
	analysis.iob.read_at(analysis.iob.io, previous.addr, data, c.size_t(previous.size))

	if hint := rz_analysis_hint_get(analysis, jump_addr); hint != nil {
		count := hint.val
		rz_analysis_hint_free(hint)
		if count != max(u64) {
			params.table_count = count
			return true
		}
	}

	is_valid := false
	op: Analysis_Op
	index := previous.ninstr - 1
	for ; index >= 0; index -= 1 {
		length := analyze_block_op(previous, data, index, &op, OP_MASK_BASIC | OP_MASK_HINT) or_continue
		if length < 1 || op.type & OP_TYPE_MASK != OP_TYPE_CMP {
			rz_analysis_op_fini(&op)
			continue
		}
		is_valid = set_compared_count(params, &op, true)
		rz_analysis_op_fini(&op)
		break
	}
	if !is_valid {
		return false
	}
	analyze_block_op(previous, data, index, &op, OP_MASK_VAL)
	register := compared_register(analysis, &op)
	rz_analysis_op_fini(&op)

	params.case_shift = 0
	for index -= 1; index >= 0; index -= 1 {
		_ = analyze_block_op(previous, data, index, &op, OP_MASK_VAL) or_continue
		is_done := find_case_shift(&op, &register, &params.case_shift)
		rz_analysis_op_fini(&op)
		if is_done {
			break
		}
	}
	return true
}
