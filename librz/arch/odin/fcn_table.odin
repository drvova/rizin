// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The detection of jump tables during the analysis of a function. The walks through
// the tables are in jmptbl.odin.
package rz_arch

import "base:intrinsics"
import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
}

// How far a jump can be from the instruction which loads the address of its table.
@(private = "file")
LEA_SEARCH_SIZE :: 64

// Entries of a table of deltas which have to be valid.
@(private = "file")
CHECKED_DELTAS :: 3

@(private = "file")
free_le_addr_pair :: proc "c" (value: rawptr) {
	pair := (^Analysis_Le_Addr_Pair)(value)
	if pair != nil {
		util.free(rawptr(pair.reg_name))
		util.free(pair)
	}
}

// Forgets the addresses which instructions have loaded to registers.
@(export)
rz_analysis_le_addr_pair_reset :: proc "c" (analysis: ^Analysis) -> c.bool {
	if !util.precondition(analysis != nil) {
		return false
	}
	util.rz_list_free(analysis.leaddrs)
	analysis.leaddrs = util.rz_list_newf(free_le_addr_pair)
	return analysis.leaddrs != nil
}

// Remembers that the instruction at op_addr loads the address to the register.
fcn_add_le_addr_pair :: proc "contextless" (
	analysis: ^Analysis,
	op_addr, le_addr: u64,
	register: cstring,
) -> bool {
	pair := (^Analysis_Le_Addr_Pair)(util.malloc(size_of(Analysis_Le_Addr_Pair)))
	if pair == nil {
		return false
	}
	pair^ = {op_addr, le_addr, util.rz_str_dup(register)}
	if util.rz_list_append(analysis.leaddrs, pair) == nil {
		free_le_addr_pair(pair)
		return false
	}
	return true
}

// Returns the parameters for a table which the current instruction uses.
fcn_table_params :: proc "contextless" (run: ^Fcn_Run, table, entry_size: u64) -> Analysis_Jmp_Table_Params {
	return Analysis_Jmp_Table_Params {
		jmp_address = run.op.addr,
		jmptbl_loc = table,
		jmptbl_off = table,
		entry_size = entry_size,
		sp = run.sp,
		tasks = run.tasks,
	}
}

@(private = "file")
walk_table :: proc "contextless" (run: ^Fcn_Run, params: ^Analysis_Jmp_Table_Params) -> bool {
	is_valid := rz_analysis_walkthrough_jmptbl(run.analysis, run.function, run.block, params)
	run.result = c.int(is_valid)
	return bool(is_valid)
}

@(private = "file")
Delta_Table :: struct {
	jump_addr:         u64,
	table, case_table: u64,
}

// What is needed of the last two moves before a jump.
@(private = "file")
Table_Move :: struct {
	is_found:    bool,
	addr, disp:  u64,
	destination: ^regs.Item,
}

// Searches the jump behind an instruction which loads the address base. Returns
// whether it can use a table of deltas to that address:
//
// lea reg1, [base_addr]
// mov reg2, dword [reg1 + index*4 + table_offset]
// add reg2, reg1
// jmp reg2
//
// or, with a table of byte indices into the jump table:
//
// lea reg1, [base_addr]
// movzx reg2, byte [reg1 + index + case_table_offset]
// mov reg3, dword [reg1 + reg2*4 + table_offset]
// add reg3, reg1
// jmp reg3
@(private = "file")
find_delta_table :: proc "contextless" (
	run: ^Fcn_Run,
	op: ^Analysis_Op,
	addr, base: u64,
) -> (
	table: Delta_Table,
	is_found: bool,
) {
	analysis := run.analysis
	data: [LEA_SEARCH_SIZE]u8
	fcn_read_ahead(run, addr, data[:])

	last, previous: Table_Move
	// Destination of the last move which has one, and index of the last one with a source.
	destination, index: ^regs.Item
	is_add_found := false
	add_addr: u64
	is_jump_found := false
	for offset := 0; offset + 8 < LEA_SEARCH_SIZE; {
		rz_analysis_op_init(op)
		length := rz_analysis_op(
			analysis,
			op,
			addr + u64(offset),
			raw_data(data[offset:]),
			u64(LEA_SEARCH_SIZE - offset),
			OP_MASK_BASIC | OP_MASK_HINT | OP_MASK_VAL,
		)
		if op.type == OP_TYPE_UJMP || op.type == OP_TYPE_RJMP {
			is_jump_found = true
			break
		}
		if op.type == OP_TYPE_JMP || op.type == OP_TYPE_CJMP {
			break
		}
		if op.type == OP_TYPE_MOV {
			previous = last
			previous.destination = destination
			last = {
				is_found = true,
				addr     = op.addr,
				disp     = op.disp,
			}
			if op.dst != nil {
				destination = op.dst.reg
			}
			if op.src[0] != nil {
				index = op.src[0].regdelta
			}
		} else if op.type == OP_TYPE_ADD {
			is_add_found = true
			add_addr = op.addr
		}
		rz_analysis_op_fini(op)
		offset += max(int(length), 1)
	}
	if !is_jump_found {
		return
	}

	table = {op.addr, base, base}
	if last.is_found &&
	   is_add_found &&
	   last.addr < add_addr &&
	   add_addr < op.addr &&
	   last.disp != 0 &&
	   last.disp != max(u64) {
		table.table += last.disp
		if previous.destination != nil &&
		   index != nil &&
		   previous.destination.offset == index.offset &&
		   previous.disp != max(u64) {
			table.case_table += previous.disp
		}
	}
	return table, are_deltas_valid(run, table, base)
}

@(private = "file")
are_deltas_valid :: proc "contextless" (run: ^Fcn_Run, table: Delta_Table, base: u64) -> bool {
	analysis := run.analysis
	limit := u64(analysis.opt.jmptbl_maxoffset)
	last, has_no_last := intrinsics.overflow_add(table.jump_addr, limit)
	first, has_no_first := intrinsics.overflow_sub(table.jump_addr, limit)

	deltas: [LEA_SEARCH_SIZE / size_of(i32le)]i32le
	fcn_read_ahead(run, table.table, ([^]u8)(&deltas)[:size_of(deltas)])
	for i in 0 ..< CHECKED_DELTAS {
		target := base + u64(i64(deltas[i]))
		if !analysis.iob.is_valid_offset(analysis.iob.io, target, 0) {
			util.rz_log(#procedure, #file, #line, .Verbose, nil, "Jump table target is not valid: 0x%llx\n", target)
			return false
		}
		if (!has_no_last && target > last) || (analysis.opt.jmpabove != 0 && !has_no_first && target < first) {
			util.rz_log(#procedure, #file, #line, .Verbose, nil, "Jump table target is too far away: 0x%llx\n", target)
			return false
		}
	}
	return true
}

// Handles `lea reg, [table]` with a jump behind it.
fcn_follow_delta_table :: proc "contextless" (run: ^Fcn_Run) {
	analysis, function, block, op := run.analysis, run.function, run.block, &run.op
	base := u64(op.ptr)
	jump: Analysis_Op
	defer rz_analysis_op_fini(&jump)
	table, is_found := find_delta_table(run, &jump, op.addr, base)
	if !is_found {
		return
	}
	params := fcn_table_params(run, table.table, 4)
	params.jmp_address = table.jump_addr
	params.casetbl_loc = table.case_table
	params.jmptbl_off = base
	// The block of the jump does not exist yet, which the first one needs. The second
	// one does not work if the address is loaded behind the comparison.
	if !rz_analysis_get_jmptbl_info(analysis, function, block, table.jump_addr, &params) &&
	   !rz_analysis_get_delta_jmptbl_info(analysis, function, table.jump_addr, op.addr, &params) {
		return
	}
	is_valid: bool
	if table.case_table == base {
		is_valid = walk_table(run, &params)
	} else {
		is_valid = bool(rz_analysis_walkthrough_casetbl(analysis, function, block, &params))
		run.result = c.int(is_valid)
	}
	if is_valid {
		analysis.lea_jmptbl_ip = table.jump_addr
	}
}

// Handles a conditional instruction which jumps through a table.
fcn_follow_conditional_table :: proc "contextless" (run: ^Fcn_Run) {
	analysis, function, op := run.analysis, run.function, &run.op
	if op.ptr == -1 ||
	   analysis.cmpval == max(u64) ||
	   op.fail == max(u64) ||
	   (op.reg == nil && op.ireg == nil) {
		return
	}
	table := u64(op.ptr)
	params := fcn_table_params(run, table, u64(analysis.bits >> 3))
	params.casetbl_loc = max(u64)
	params.table_count = analysis.cmpval + 1
	params.default_case = op.fail
	if op.ireg != nil {
		rz_analysis_walkthrough_jmptbl(analysis, function, run.block, &params)
	} else if util.rz_str_cmp(analysis.arch_target.arch, "arm", -1) == 0 {
		rz_analysis_walkthrough_arm_jmptbl_style(analysis, function, run.block, &params)
	}
	// The table itself is no code.
	if op.jump == table {
		op.jump = max(u64)
	} else if op.fail == table {
		op.fail = max(u64)
	}
	analysis.cmpval = max(u64)
}

// Handles an indirect jump, which can use a table in several ways.
fcn_follow_table :: proc "contextless" (run: ^Fcn_Run) {
	analysis, function, block, op := run.analysis, run.function, run.block, &run.op
	params := fcn_table_params(run, u64(op.ptr), u64(analysis.bits >> 3))
	switch {
	case run.is_x86 && analysis.bits == 32 && find_call_pop_table(run, &params):
		walk_table(run, &params)
	case op.ptr != -1 && op.ireg != nil:
		// An address relative to the PC has no index.
		if rz_analysis_get_jmptbl_info(analysis, function, block, op.addr, &params) &&
		   !walk_preceding_case_table(run, &params) {
			walk_table(run, &params)
		}
	case op.ptr != -1 && op.reg != nil:
		if rz_analysis_get_jmptbl_info(analysis, function, block, op.addr, &params) {
			walk_table(run, &params)
		}
	case run.table_disp != max(u64):
		params.jmptbl_off = loaded_address(run)
		if !rz_analysis_get_jmptbl_info(analysis, function, block, op.addr, &params) {
			params.table_count = analysis.cmpval + 1
			params.default_case = max(u64)
		}
		params.jmptbl_loc = params.jmptbl_off + run.table_disp
		params.entry_size = run.table_scale
		walk_table(run, &params)
		analysis.cmpval = max(u64)
	case run.is_arm && (op.ptrsize == 1 || op.ptrsize == 2):
		// TBB and TBH, whose table is behind the instruction.
		params.jmptbl_loc = op.addr + u64(i64(op.size))
		params.jmptbl_off = op.addr + 4
		params.default_case = max(u64)
		params.entry_size = u64(op.ptrsize)
		params.table_count = compared_value(run)
		if op.ptrsize == 2 {
			params.table_count += 1
		}
		walk_table(run, &params)
		run.offset += c.int(u32(params.table_count * params.entry_size))
	}
}

// Returns the address which the closest instruction before the current one loaded to
// the base register of the last move with an index, or 0.
@(private = "file")
loaded_address :: proc "contextless" (run: ^Fcn_Run) -> u64 {
	addr: u64
	if run.table_base == nil {
		return 0
	}
	distance := max(u64)
	for node := run.analysis.leaddrs.tail; node != nil; node = node.prev {
		pair := (^Analysis_Le_Addr_Pair)(node.val)
		if pair.op_addr >= run.op.addr {
			continue
		}
		if (distance == max(u64) || distance > run.op.addr - pair.op_addr) &&
		   pair.reg_name != nil &&
		   util.strcmp(run.table_base, pair.reg_name) == 0 {
			distance = run.op.addr - pair.op_addr
			addr = pair.le_addr
		}
	}
	return addr
}

// Handles a table of indices, which the instruction before the jump reads:
//
// movzx reg, byte [reg + case_table]
// jmp dword [reg*4 + jump_table]
@(private = "file")
walk_preceding_case_table :: proc "contextless" (run: ^Fcn_Run, params: ^Analysis_Jmp_Table_Params) -> bool {
	analysis, jump := run.analysis, &run.op
	// It is assumed to have the same size.
	addr := jump.addr - u64(i64(jump.size))
	data := &run.data
	analysis.iob.read_at(analysis.iob.io, addr, raw_data(data), len(data))
	op: Analysis_Op
	rz_analysis_op_init(&op)
	defer rz_analysis_op_fini(&op)
	if rz_analysis_op(analysis, &op, addr, raw_data(data), len(data), OP_MASK_VAL) <= 0 {
		return false
	}
	if op.type != OP_TYPE_MOV || op.disp == 0 || op.disp == max(u64) {
		return false
	}
	if op.dst == nil || op.dst.reg == nil || op.dst.reg.name == nil {
		return false
	}
	destination, source := op.dst.reg.name, jump.src[0]
	if util.strcmp(jump.ireg, destination) != 0 &&
	   (source == nil ||
			   source.reg == nil ||
			   source.reg.name == nil ||
			   util.strcmp(source.reg.name, destination) != 0) {
		return false
	}
	params.casetbl_loc = op.disp
	if !rz_analysis_walkthrough_casetbl(analysis, run.function, run.block, params) {
		return false
	}
	run.result = 1
	return true
}

// Returns the value which a block before the current one compares the index of the
// jump with, or else the last compared value.
@(private = "file")
compared_value :: proc "contextless" (run: ^Fcn_Run) -> u64 {
	index := run.op.ireg
	last := run.analysis.cmpval
	if !util.precondition(index != nil) {
		return last
	}
	for element in fcn_blocks(run.function) {
		block := (^Analysis_Block)(element)
		if block.jump != run.block.addr && block.fail != run.block.addr {
			continue
		}
		// The names of registers are the ones of the disassembler.
		if rawptr(block.cmpreg) != rawptr(index) {
			continue
		}
		value := block.cmpval
		if block.cond != nil && (block.cond.type == .Hi || block.cond.type == .Gt) {
			value += 1
		}
		return value if value != max(u64) else last
	}
	return last
}

// Returns whether the instruction at the address compares the index with the number
// of cases, and the next one jumps to the dispatch only for a valid one. This does
// not depend on the order in which the blocks are found.
@(private = "file")
is_bounds_check :: proc "contextless" (
	analysis: ^Analysis,
	addr, dispatch: u64,
	index: ^regs.Item,
	shift: u64,
	params: ^Analysis_Jmp_Table_Params,
) -> bool {
	data: [FCN_MAX_OP_SIZE]u8
	if !analysis.iob.read_at(analysis.iob.io, addr, raw_data(&data), len(data)) {
		return false
	}
	compare, branch: Analysis_Op
	defer {
		rz_analysis_op_fini(&compare)
		rz_analysis_op_fini(&branch)
	}
	size := rz_analysis_op(analysis, &compare, addr, raw_data(&data), len(data), OP_MASK_VAL)
	if size <= 0 || size >= len(data) || compare.type != OP_TYPE_CMP {
		return false
	}
	if compare.dst == nil ||
	   compare.dst.memref != 0 ||
	   compare.dst.reg != index ||
	   compare.val >= u64(i64(analysis.opt.jmptbl_maxcount)) {
		return false
	}
	left := u64(len(data) - size)
	if rz_analysis_op(analysis, &branch, addr + u64(size), raw_data(data[size:]), left, OP_MASK_BASIC) <= 0 ||
	   branch.type != OP_TYPE_CJMP {
		return false
	}

	count := compare.val
	default_case: u64
	switch dispatch {
	case branch.jump:
		default_case = branch.fail
		#partial switch branch.cond {
		case .Lt:
		case .Le:
			count += 1
		case:
			return false
		}
	case branch.fail:
		default_case = branch.jump
		#partial switch branch.cond {
		case .Ge:
		case .Gt:
			count += 1
		case:
			return false
		}
	case:
		return false
	}
	if count <= shift {
		return false
	}
	params.table_count = count - shift
	params.case_shift = i64(shift)
	params.default_case = default_case
	return true
}

// Searches the check of the index on a path to the dispatch. That can be reached by
// the default case before the block with the check, which is a task then.
@(private = "file")
find_bounds_check :: proc "contextless" (
	run: ^Fcn_Run,
	dispatch: u64,
	index: ^regs.Item,
	shift: u64,
	params: ^Analysis_Jmp_Table_Params,
) -> bool {
	for element in fcn_blocks(run.function) {
		block := (^Analysis_Block)(element)
		if block.ninstr < 2 || (block.jump != dispatch && block.fail != dispatch) {
			continue
		}
		addr := rz_analysis_block_get_op_addr(block, c.size_t(block.ninstr - 2))
		if is_bounds_check(run.analysis, addr, dispatch, index, shift, params) {
			return true
		}
	}
	for &task in ([^]Analysis_Task_Item)(run.tasks.a)[:run.tasks.len] {
		if task.fcn == run.function &&
		   is_bounds_check(run.analysis, task.start_address, dispatch, index, shift, params) {
			return true
		}
	}
	return false
}

// Recognizes a table of signed deltas to the PC, which position independent code for
// x86-32 has. All of it has to be in one block with a check of the index, because a
// jump to a register alone does not make a switch:
//
// sub index, shift
// call next
// next: pop reg
// add reg, dword [index*4 + table]
// jmp reg
@(private = "file")
find_call_pop_table :: proc "contextless" (run: ^Fcn_Run, params: ^Analysis_Jmp_Table_Params) -> bool {
	analysis, block, jump := run.analysis, run.block, &run.op
	if jump.type != OP_TYPE_RJMP || jump.reg == nil || block.ninstr < 4 {
		return false
	}
	data: [64]u8
	first := c.size_t(block.ninstr - 4)
	start := rz_analysis_block_get_op_addr(block, first)
	size := jump.addr - start
	if size == 0 || size > len(data) || !analysis.iob.read_at(analysis.iob.io, start, raw_data(&data), c.size_t(size)) {
		return false
	}
	ops: [4]Analysis_Op
	defer for &op in ops {
		rz_analysis_op_fini(&op)
	}
	offset: u64
	for &op in ops[:3] {
		if offset >= size {
			return false
		}
		length := rz_analysis_op(analysis, &op, start + offset, raw_data(data[offset:]), size - offset, OP_MASK_VAL)
		if length < 1 {
			return false
		}
		offset += u64(length)
	}
	call, pop, add, adjust := &ops[0], &ops[1], &ops[2], &ops[3]
	if offset != size || call.type != OP_TYPE_CALL || call.size != 5 || call.jump != pop.addr {
		return false
	}
	if pop.type != OP_TYPE_POP || pop.dst == nil || pop.dst.reg == nil || pop.dst.reg.size != 32 {
		return false
	}
	register, entry := pop.dst.reg, add.src[0]
	if add.type != OP_TYPE_ADD ||
	   add.dst == nil ||
	   add.dst.memref != 0 ||
	   add.dst.reg != register ||
	   util.rz_str_cmp(jump.reg, register.name, -1) != 0 {
		return false
	}
	if entry == nil || entry.type != .Mem || entry.reg != nil || entry.regdelta == nil || entry.mul != 4 {
		return false
	}

	index := entry.regdelta
	shift: u64
	dispatch := start
	if first > 0 {
		addr := rz_analysis_block_get_op_addr(block, first - 1)
		length := start - addr
		if length != 0 &&
		   length <= len(data) &&
		   bool(analysis.iob.read_at(analysis.iob.io, addr, raw_data(&data), c.size_t(length))) &&
		   u64(i64(rz_analysis_op(analysis, adjust, addr, raw_data(&data), length, OP_MASK_VAL))) == length &&
		   adjust.type == OP_TYPE_SUB &&
		   adjust.dst != nil &&
		   adjust.dst.memref == 0 &&
		   adjust.dst.reg == index &&
		   adjust.val != max(u64) {
			shift = adjust.val
			dispatch = addr
		}
	}
	if !find_bounds_check(run, dispatch, index, shift, params) {
		return false
	}
	params.jmptbl_loc = u64(u32(entry.delta))
	params.jmptbl_off = pop.addr
	params.entry_size = 4
	params.relative = true
	return true
}
