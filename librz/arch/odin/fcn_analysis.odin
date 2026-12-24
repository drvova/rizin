// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the code of a function. It starts with a task for the entry. A
// task gives one basic block, and every branch adds tasks for its targets. The last
// task is the next one, so the order of the calls of rz_analysis_task_item_new()
// decides about the blocks of the function.
package rz_arch

import "base:intrinsics"
import "core:c"
import binary "rz:bin/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_init :: proc(op: ^Analysis_Op) ---
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_op :: proc(analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, size: u64, mask: c.uint) -> c.int ---
	rz_analysis_op_apply_sp_effect_tracked :: proc(analysis: ^Analysis, op: ^Analysis_Op, sp: Stack_Addr, track: ^Analysis_Sp_Track) -> Stack_Addr ---
	rz_analysis_extract_vars :: proc(analysis: ^Analysis, fcn: ^Analysis_Function, op: ^Analysis_Op, sp: Stack_Addr) ---
	rz_analysis_xrefs_set :: proc(analysis: ^Analysis, from, to: u64, type: Xref_Type) -> c.bool ---
	rz_analysis_cond_free :: proc(condition: ^Analysis_Cond) ---
	rz_analysis_cond_new_from_op :: proc(op: ^Analysis_Op) -> ^Analysis_Cond ---
	rz_analysis_hint_set_bits :: proc(analysis: ^Analysis, addr: u64, bits: c.int) ---
	rz_analysis_has_valid_limits :: proc(analysis: ^Analysis) -> c.bool ---
	rz_analysis_hppa_switch :: proc(analysis: ^Analysis, addr: u64, bv: u32) -> ^Analysis_Switch_Op ---
	rz_meta_set :: proc(analysis: ^Analysis, type: Analysis_Meta_Type, addr, size: u64, text: cstring) -> c.bool ---
	rz_meta_get_in :: proc(analysis: ^Analysis, addr: u64, type: Analysis_Meta_Type) -> ^util.Interval_Node ---
	rz_meta_get_all_in :: proc(analysis: ^Analysis, addr: u64, type: Analysis_Meta_Type) -> ^util.Pointer_Vector ---
}

// Adds a task to analyze the code at the address, with the value of the stack
// pointer there. Without a block, the analysis creates one. An address which has a
// task already does not get another one.
//
// HOT: called for every branch.
@(export)
rz_analysis_task_item_new :: proc "c" (
	analysis: ^Analysis,
	tasks: ^util.Vector,
	function: ^Analysis_Function,
	block: ^Analysis_Block,
	address: u64,
	sp: Stack_Addr,
) -> c.bool {
	if !util.precondition(analysis != nil && tasks != nil && function != nil) {
		return false
	}
	for &pending in ([^]Analysis_Task_Item)(tasks.a)[:tasks.len] {
		if pending.start_address == address {
			return true
		}
	}
	item := Analysis_Task_Item {
		fcn           = function,
		block         = block,
		sp            = sp,
		start_address = address,
	}
	return util.rz_vector_push(tasks, &item) != nil
}

@(private = "file")
run_tasks :: proc "contextless" (tasks: ^util.Vector, keeps_entry_nop: bool) -> c.int {
	END :: c.int(Analysis_Block_End_Cause.End)
	result := c.int(Analysis_Block_End_Cause.Error)
	for tasks.len != 0 {
		item: Analysis_Task_Item
		util.rz_vector_pop(tasks, &item)
		interrupt := item.fcn.analysis.intr
		switch cause := analyze_block(&item, tasks, keeps_entry_nop); cause {
		case c.int(Analysis_Block_End_Cause.Branch), c.int(Analysis_Block_End_Cause.Cond):
			continue
		case c.int(Analysis_Block_End_Cause.Nop), c.int(Analysis_Block_End_Cause.Error):
			if result != END {
				result = cause
			}
		case:
			result = cause
		}
		if util.rz_interrupt_is_breaked(interrupt) {
			break
		}
	}
	return result
}

// Runs the tasks, and the ones which these add, until none is left or the user
// interrupts the analysis.
@(export)
rz_analysis_run_tasks :: proc "c" (tasks: ^util.Vector) -> c.int {
	if !util.precondition(tasks != nil) {
		return c.int(Analysis_Block_End_Cause.Error)
	}
	return run_tasks(tasks, false)
}

// Analyzes the code of the function from the address on, and keeps its stack.
fcn_analyze_locally :: proc "contextless" (analysis: ^Analysis, function: ^Analysis_Function, address: u64) {
	tasks: util.Vector
	util.rz_vector_init(&tasks, size_of(Analysis_Task_Item), nil, nil)
	defer util.rz_vector_fini(&tasks)
	saved_stack := function.stack
	rz_analysis_task_item_new(analysis, &tasks, function, nil, address, saved_stack)
	rz_analysis_run_tasks(&tasks)
	function.stack = i64(i32(saved_stack))
}

// Analyzes a function with an entry at the address, which was found by a reference of
// the type reftype. Returns 0 for data.
@(export)
rz_analysis_fcn :: proc "c" (
	analysis: ^Analysis,
	function: ^Analysis_Function,
	addr, length: u64,
	reftype: c.int,
) -> c.int {
	metas := rz_meta_get_all_in(analysis, addr, .Any)
	is_data := false
	if metas != nil {
		for element in util.pointers(metas) {
			#partial switch (^Analysis_Meta_Item)((^util.Interval_Node)(element).data).type {
			case .Data, .String, .Format:
				is_data = true
			}
		}
		util.rz_pvector_free(metas)
	}
	if is_data {
		return 0
	}

	if analysis.opt.norevisit {
		if analysis.visited == nil {
			analysis.visited = util.rz_set_u_new()
		}
		if util.rz_set_u_contains(analysis.visited, addr) {
			fcn_log_debug("rz_analysis_fcn: analysis.norevisit at 0x%08llx %c\n", addr, u64(reftype))
			return c.int(Analysis_Block_End_Cause.End)
		}
		util.rz_set_u_add(analysis.visited, addr)
	} else if analysis.visited != nil {
		util.rz_set_u_free(analysis.visited)
		analysis.visited = nil
	}

	// This is the prefix of its name.
	function.type = FCN_TYPE_LOC if reftype == c.int(Xref_Type.Code) else FCN_TYPE_FCN
	if function.addr == max(u64) {
		function.addr = addr
	}
	function.maxstack = 0
	tasks: util.Vector
	util.rz_vector_init(&tasks, size_of(Analysis_Task_Item), nil, nil)
	defer util.rz_vector_fini(&tasks)
	rz_analysis_task_item_new(analysis, &tasks, function, nil, addr, 0)
	return run_tasks(&tasks, reftype == c.int(Xref_Type.Call))
}

// How the analysis of a block goes on after an instruction.
Fcn_Step :: enum {
	// With the next instruction.
	Proceed,
	// The same, but what is known about the last instruction is not updated.
	Skip,
	// At run.offset, without a check of the limits.
	Repeat,
	// The block ends, and run.result is the cause.
	Stop,
}

@(private = "file")
READ_AHEAD_SIZE :: 1024

@(private = "file")
Read_Ahead :: struct {
	data:     [READ_AHEAD_SIZE]u8,
	addr:     u64,
	is_valid: bool,
}

// The transfer of a branch with a delay takes effect after the instructions in its
// slots. It is decoded a second time then.
@(private = "file")
Branch_Delay :: struct {
	// Slots which are left.
	count:           c.int,
	is_pending:      bool,
	// Offset of the branch.
	branch_offset:   c.int,
	// Offset behind the slots.
	continue_offset: c.int,
}

// The longest instruction.
FCN_MAX_OP_SIZE :: 32

// The state of the analysis of one basic block.
Fcn_Run :: struct {
	analysis:                 ^Analysis,
	function:                 ^Analysis_Function,
	tasks:                    ^util.Vector,
	block:                    ^Analysis_Block,
	sp:                       Stack_Addr,
	// The code starts here, and the next instruction is at the offset.
	start:                    u64,
	offset:                   c.int,
	// Offset behind the current instruction, also within a branch delay.
	end_offset:               c.int,
	op:                       Analysis_Op,
	op_addr:                  u64,
	op_size:                  c.int,
	data:                     [FCN_MAX_OP_SIZE]u8,
	ahead:                    Read_Ahead,
	delay:                    Branch_Delay,
	// An Analysis_Block_End_Cause, or a value which is not negative for a jump which
	// ended the block.
	result:                   c.int,
	keeps_entry_nop:          bool,
	// The instructions are the ones of another block already.
	is_overlapped:            bool,

	// Properties of the architecture.
	is_arm, is_x86:           bool,
	is_dalvik, is_hexagon:    bool,
	is_hppa:                  bool,
	has_separate_destination: bool,
	can_jump_into_op:         bool,

	// Can the function be variadic, because it did not change rax yet?
	tracks_variadic:          bool,
	bp, stack_register:       cstring,

	// The register which the last instruction set to a known value, and that one. The
	// name is owned.
	last_register:            cstring,
	last_value:               u64,
	is_last_value_known:      bool,
	is_last_push:             bool,
	is_last_mov_lr_pc:        bool,
	has_add_lr_pc:            bool,
	last_push_addr:           u64,

	// The last load `mov reg, [base + index * scale + disp]`, for a jump table. The
	// name of the base is owned.
	table_disp:               u64,
	table_scale:              u64,
	table_base:               cstring,
}

fcn_stop :: #force_inline proc "contextless" (run: ^Fcn_Run, cause: Analysis_Block_End_Cause) -> Fcn_Step {
	run.result = c.int(cause)
	return .Stop
}

fcn_add_task :: #force_inline proc "contextless" (run: ^Fcn_Run, addr: u64) {
	rz_analysis_task_item_new(run.analysis, run.tasks, run.function, nil, addr, run.sp)
}

// Sets the successors of the block, unless its last instruction belongs to another
// one.
fcn_set_branches :: #force_inline proc "contextless" (run: ^Fcn_Run, jump, fail: u64) {
	if !run.is_overlapped {
		run.block.jump = jump
		run.block.fail = fail
	}
}

// Prints up to two numbers in a debug build.
fcn_log_debug :: proc "contextless" (format: cstring, first: u64, second: u64 = 0, location := #caller_location) {
	when BUILD_DEBUG {
		util.rz_log("rz_analysis_fcn", "fcn_analysis.odin", c.uint(location.line), .Debug, nil, format, first, second)
	}
}

fcn_arch_starts_with :: proc "contextless" (analysis: ^Analysis, prefix: string) -> bool {
	if analysis.cur.arch == nil {
		return false
	}
	arch := string(analysis.cur.arch)
	return len(arch) >= len(prefix) && arch[:len(prefix)] == prefix
}

// Reads at most READ_AHEAD_SIZE bytes.
// HOT: called for every instruction.
fcn_read_ahead :: proc "contextless" (run: ^Fcn_Run, addr: u64, into: []u8) {
	ahead := &run.ahead
	length := u64(len(into))
	is_cached :=
		ahead.is_valid && addr >= ahead.addr && addr - ahead.addr + length < READ_AHEAD_SIZE && addr + length > addr
	if !is_cached {
		io := &run.analysis.iob
		io.read_at(io.io, addr, raw_data(&ahead.data), READ_AHEAD_SIZE)
		ahead.addr = addr
		ahead.is_valid = addr != max(u64)
	}
	copy(into, ahead.data[addr - ahead.addr:])
}

@(private = "file")
is_invalid_memory :: proc "contextless" (analysis: ^Analysis, data: []u8) -> bool {
	if limit := analysis.opt.nonull; limit > 0 {
		is_null := true
		for byte in data[:min(len(data), int(limit))] {
			if byte != 0 {
				is_null = false
				break
			}
		}
		if is_null {
			return true
		}
	}
	return intrinsics.unaligned_load((^u32)(raw_data(data))) == max(u32)
}

// A function which is not added to the analysis yet cannot be found by its address.
@(private = "file")
is_registered :: proc "contextless" (function: ^Analysis_Function) -> bool {
	return rz_analysis_get_function_at(function.analysis, function.addr) == function
}

@(private = "file")
can_move_entry :: proc "contextless" (function: ^Analysis_Function, addr: u64) -> bool {
	return !is_registered(function) || rz_analysis_get_function_at(function.analysis, addr) == nil
}

// Moves the entry, and the registration of the function if it has one.
@(private = "file")
move_entry :: proc "contextless" (function: ^Analysis_Function, addr: u64) {
	if is_registered(function) {
		rz_analysis_function_relocate(function, addr)
	} else {
		function.addr = addr
	}
}

// Moves the entry of the function behind an instruction without an effect, which the
// configuration does not want at the start.
@(private = "file")
skip_entry_op :: proc "contextless" (run: ^Fcn_Run) -> (is_skipped: bool) {
	function := run.function
	block := run.block
	size := u64(run.op_size)
	if run.start + u64(i64(run.end_offset)) - size == function.addr {
		item := run.analysis.flb.get_at(run.analysis.flb.flag, run.start, false)
		if (item == nil || !util.rz_str_startswith(item.name, "sym.")) &&
		   can_move_entry(function, function.addr + size) &&
		   rz_analysis_block_relocate(block, block.addr + size, block.size - size) {
			move_entry(function, function.addr + size)
			run.offset = run.end_offset
			return true
		}
	}
	switch run.op.type & OP_TYPE_MASK {
	case OP_TYPE_NOP:
		// It belongs to the callee if the entry is the target of a call.
		if run.keeps_entry_nop {
			return false
		}
	case OP_TYPE_TRAP, OP_TYPE_ILL:
	case:
		return false
	}
	next := run.op_addr + u64(i64(run.op.size))
	if !can_move_entry(function, next) || !rz_analysis_block_relocate(block, next, block.size) {
		return false
	}
	run.start = next
	move_entry(function, next)
	return true
}

// Moves the entry behind `mov reg, reg` or `lea reg, [reg]`. A flag marks the
// instruction, which ends the analysis if it is found again.
@(private = "file")
skip_hotpatch :: proc "contextless" (run: ^Fcn_Run, addr: u64) -> Fcn_Step {
	source, destination := run.op.src[0], run.op.dst
	if !util.precondition(source != nil && destination != nil) {
		return .Proceed
	}
	if source.reg == nil ||
	   destination.reg == nil ||
	   source.reg.name == nil ||
	   destination.reg.name == nil ||
	   util.strcmp(source.reg.name, destination.reg.name) != 0 {
		return .Proceed
	}
	function := run.function
	size := u64(run.op_size)
	if addr + u64(i64(run.end_offset)) - size != function.addr || !can_move_entry(function, function.addr + size) {
		return .Proceed
	}
	flags := &run.analysis.flb
	if flags.exist_at(flags.flag, "skip", 4, addr) {
		return fcn_stop(run, .End)
	}
	flags.set(flags.flag, "skip", addr, u32(run.op_size))
	move_entry(function, function.addr + size)
	rz_analysis_block_relocate(run.block, run.block.addr + size, run.block.size - size)
	run.offset = run.end_offset
	return .Repeat
}

// Returns the block for a task without one. If the address belongs to another block,
// that one is split instead, and the result is false.
@(private = "file")
create_block :: proc "contextless" (run: ^Fcn_Run) -> bool {
	analysis, function := run.analysis, run.function
	existing := fcn_find_block(analysis, run.start, run.can_jump_into_op)
	if existing == nil {
		run.block = rz_analysis_create_block(analysis, run.start, 0)
		if !util.precondition(run.block != nil) {
			run.result = c.int(Analysis_Block_End_Cause.Error)
			return false
		}
		rz_analysis_function_add_block(function, run.block)
		return true
	}
	is_in_function := util.rz_list_contains(existing.fcns, function)
	if split := rz_analysis_block_split(existing, run.start); split != nil {
		if !is_in_function && split.addr == function.addr {
			// The function starts here, so the block belongs to it.
			fcn_takeover_block(function, split, run.sp)
		}
		rz_analysis_block_unref(split)
	}
	if analysis.opt.recont != 0 {
		run.result = c.int(Analysis_Block_End_Cause.End)
		return false
	}
	fcn_log_debug("run_basic_block_analysis fails at 0x%llx.\n", run.start)
	run.result = c.int(Analysis_Block_End_Cause.Error)
	return false
}

@(private = "file")
detect_arch :: proc "contextless" (run: ^Fcn_Run) {
	analysis := run.analysis
	run.is_arm = fcn_arch_starts_with(analysis, "arm")
	run.is_x86 = fcn_arch_starts_with(analysis, "x86")
	run.is_dalvik = fcn_arch_starts_with(analysis, "dalvik")
	run.is_hexagon = fcn_arch_starts_with(analysis, "hexagon")
	run.is_hppa = analysis.cur.arch != nil && util.strcmp(analysis.cur.arch, "hppa") == 0
	run.has_separate_destination = fcn_has_separate_destination(analysis)
	run.can_jump_into_op = bool(analysis.opt.jmpmid) && (run.is_dalvik || run.is_x86)

	cc := run.function.cc
	run.tracks_variadic =
		run.is_x86 && cc != nil && util.strcmp(cc, "amd64") == 0 && variadic_register(analysis) != nil
}

// The caller of a variadic function stores the number of vector registers there.
@(private = "file")
variadic_register :: proc "contextless" (analysis: ^Analysis) -> ^regs.Item {
	return regs.rz_reg_get(analysis.reg, "rax", c.int(regs.Register_Type.Gpr))
}

// Fields and imported methods of Dalvik have no code.
@(private = "file")
is_dalvik_stub :: proc "contextless" (name: cstring) -> bool {
	return(
		name != nil &&
		bool(util.rz_str_startswith(name, "sym.")) &&
		(bool(util.rz_str_startswith(name, "sym.imp.")) || util.strstr(name, "field") != nil) \
	)
}

// Analyzes the instructions of the task until the block ends. Returns the cause,
// which is an Analysis_Block_End_Cause, or not negative for a jump.
//
// HOT: most of the time of the analysis is spent in here.
@(private = "file")
analyze_block :: proc "contextless" (item: ^Analysis_Task_Item, tasks: ^util.Vector, keeps_entry_nop: bool) -> c.int {
	function := item.fcn
	analysis := function.analysis
	run := Fcn_Run {
		analysis        = analysis,
		function        = function,
		tasks           = tasks,
		block           = item.block,
		sp              = item.sp,
		start           = item.start_address,
		result          = c.int(Analysis_Block_End_Cause.End),
		keeps_entry_nop = keeps_entry_nop,
		last_value      = max(u64),
		last_push_addr  = max(u64),
		table_disp      = max(u64),
	}
	detect_arch(&run)

	if util.rz_interrupt_is_breaked(analysis.intr) {
		rz_analysis_task_item_new(analysis, tasks, function, run.block, run.start, run.sp)
		return c.int(Analysis_Block_End_Cause.End)
	}
	if analysis.sleep != 0 {
		util.rz_sys_usleep(c.int(analysis.sleep))
	}
	if !analysis.iob.is_valid_offset(analysis.iob.io, run.start, 0) {
		if run.start != max(u64) && analysis.iob.io.va == 0 {
			fcn_log_debug("Invalid address 0x%llx. Try with io.va=true\n", run.start)
		}
		return c.int(Analysis_Block_End_Cause.Error)
	}
	if other := rz_analysis_get_function_at(analysis, run.start); other != nil && other != function {
		return c.int(Analysis_Block_End_Cause.Error)
	}
	if run.block == nil && !create_block(&run) {
		return run.result
	}
	run.block.sp_entry = run.sp

	analyze_ops(&run)

	rz_analysis_op_fini(&run.op)
	util.free(rawptr(run.last_register))
	util.free(rawptr(run.table_base))
	if run.block.size != 0 {
		rz_analysis_block_update_hash(run.block)
	} else {
		rz_analysis_function_remove_block(function, run.block)
	}
	rz_analysis_block_unref(run.block)
	return run.result
}

@(private = "file")
analyze_ops :: proc "contextless" (run: ^Fcn_Run) {
	analysis, function := run.analysis, run.function
	if analysis.leaddrs == nil && !rz_analysis_le_addr_pair_reset(analysis) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate list of pairs<reg, addr> values.\n")
		run.result = c.int(Analysis_Block_End_Cause.Error)
		return
	}
	if rz_analysis_has_valid_limits(analysis) && run.start < analysis.limit.addr {
		run.result = c.int(Analysis_Block_End_Cause.End)
		return
	}
	// The variables at this address are analyzed already then.
	other := rz_analysis_get_fcn_in(analysis, run.start, 0)
	has_vars := other != nil && other.vars.v.len != 0
	if run.is_dalvik && is_dalvik_stub(function.name) {
		run.result = c.int(Analysis_Block_End_Cause.End)
		return
	}

	track: Analysis_Sp_Track
	step := Fcn_Step.Proceed
	for {
		if step != .Repeat {
			if !run.is_last_value_known {
				util.free(rawptr(run.last_register))
				run.last_register = nil
			}
			if rz_analysis_has_valid_limits(analysis) &&
			   analysis.limit.addr + analysis.limit.size <= run.start + u64(i64(run.offset)) {
				return
			}
		}
		step = decode_op(run)
		if step == .Proceed {
			step = enter_op(run)
		}
		if step == .Proceed {
			step = leave_op(run, &track, has_vars)
		}
		if step == .Proceed {
			step = follow_op(run)
			if step == .Proceed {
				remember_op(run)
			}
		}
		if step == .Stop {
			return
		}
	}
}

// Decodes the instruction at the offset.
@(private = "file")
decode_op :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis := run.analysis
	addr := run.start + u64(u32(run.offset))
	run.op_addr = addr
	// The entries of jump tables are data on x86, but can be branches on ARM.
	if run.is_x86 && rz_meta_get_in(analysis, addr, .Data) != nil {
		return fcn_stop(run, .End)
	}
	if util.rz_interrupt_is_breaked(analysis.intr) {
		rz_analysis_task_item_new(analysis, run.tasks, run.function, run.block, addr, run.sp)
		return .Stop
	}
	fcn_read_ahead(run, addr, run.data[:])
	run.result = len(run.data)
	if is_invalid_memory(analysis, run.data[:]) {
		fcn_log_debug("FFFF opcode at 0x%08llx\n", addr)
		return fcn_stop(run, .Error)
	}

	op := &run.op
	rz_analysis_op_fini(op)
	rz_analysis_op_init(op)
	run.op_size = rz_analysis_op(
		analysis,
		op,
		addr,
		raw_data(&run.data),
		len(run.data),
		OP_MASK_ESIL | OP_MASK_VAL | OP_MASK_HINT,
	)
	if run.op_size < 1 {
		fcn_log_debug("Invalid instruction at 0x%llx with %d bits\n", addr, u64(analysis.bits))
		// An error would cause infinite loops.
		return fcn_stop(run, .End)
	}
	// The instruction can change the profile of the registers.
	run.bp = regs.rz_reg_get_name(analysis.reg, FCN_BP_ROLE)
	run.stack_register = regs.rz_reg_get_name(analysis.reg, FCN_SP_ROLE)

	if analysis.opt.nopskip != 0 && run.function.addr == addr && skip_entry_op(run) {
		return .Repeat
	}
	if op.hint.new_bits != 0 {
		rz_analysis_hint_set_bits(analysis, op.jump, op.hint.new_bits)
	}
	return .Proceed
}

// Adds the instruction to the block, and moves the offset behind it. The handling of
// a branch with a delay is put off until its slots were analyzed.
@(private = "file")
enter_op :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, function := run.analysis, run.function
	addr := run.op_addr
	delay := &run.delay
	is_revisited := delay.is_pending && delay.count == 0

	if run.offset > 0 && !run.is_overlapped && !is_revisited {
		other := fcn_find_block(analysis, addr, run.can_jump_into_op)
		if other != nil && other != run.block {
			run.block.jump = addr
			if run.can_jump_into_op {
				// This block was over the other one, and now the instructions match again.
				rz_analysis_block_unref(rz_analysis_block_split(other, addr))
			}
			run.is_overlapped = true
			fcn_log_debug("Overlapped at 0x%08llx\n", addr)
		}
	}
	if !run.is_overlapped && !is_revisited {
		if function.ninstr >= analysis.opt.fcn_max_size {
			return fcn_stop(run, .Error)
		}
		size := run.block.size + u64(run.op_size)
		if size >= u64(min(u32(analysis.opt.bb_max_size), u32(BLOCK_MAX_SIZE))) {
			// The offsets of the instructions have 16 bits.
			next := rz_analysis_create_block(analysis, addr, 0)
			if next == nil {
				return fcn_stop(run, .Error)
			}
			rz_analysis_function_add_block(function, next)
			// A jump would have ended the block already.
			run.block.jump = addr
			rz_analysis_block_update_hash(run.block)
			rz_analysis_block_unref(run.block)
			run.block = next
			next.sp_entry = run.sp
			size = next.size + u64(run.op_size)
		}
		block := run.block
		block.ninstr += 1
		rz_analysis_block_set_op_offset(block, c.size_t(block.ninstr - 1), u16(addr - block.addr))
		rz_analysis_block_set_size(block, size)
		function.ninstr += 1
	}
	if !is_revisited && bool(analysis.opt.trycatch) {
		add_trycatch_starts(run)
	}

	op_offset := run.offset
	run.offset += run.op_size
	run.end_offset = run.offset
	if bool(analysis.opt.delay) && run.op.delay > 0 && !delay.is_pending {
		if !run.is_overlapped {
			store_sp(run)
		}
		fcn_log_debug("Enter branch delay at 0x%08llx. bb->sz=%llu\n", addr, run.block.size)
		delay.branch_offset = op_offset
		delay.count = run.op.delay
		delay.is_pending = true
		return .Skip
	}
	if delay.count > 0 {
		delay.count -= 1
		if delay.count == 0 {
			fcn_log_debug("Last branch delayed opcode at 0x%08llx. bb->sz=%llu\n", addr, run.block.size)
			delay.continue_offset = run.offset
			run.offset = delay.branch_offset
		}
	} else if is_revisited {
		fcn_log_debug("Revisit branch delay jump at 0x%08llx. bb->sz=%llu\n", addr, run.block.size)
		run.offset = delay.continue_offset
		delay.is_pending = false
	}
	return .Proceed
}

// Adds the handlers of the try blocks which start at the instruction.
@(private = "file")
add_trycatch_starts :: proc "contextless" (run: ^Fcn_Run) {
	bin := &run.analysis.binb
	if bin.get_trycatch == nil {
		return
	}
	trycatches := bin.get_trycatch(bin.bin)
	if trycatches == nil {
		return
	}
	for element in util.pointers(trycatches) {
		trycatch := (^binary.Bin_Trycatch)(element)
		if trycatch.from != run.op_addr {
			continue
		}
		if trycatch.filter != 0 {
			rz_analysis_xrefs_set(run.analysis, run.op.addr, trycatch.filter, .Call)
		}
		rz_analysis_xrefs_set(run.analysis, run.op.addr, trycatch.handler, .Code)
		fcn_add_task(run, trycatch.handler)
	}
}

@(private = "file")
store_sp :: #force_inline proc "contextless" (run: ^Fcn_Run) {
	block := run.block
	rz_analysis_block_set_op_sp_delta(block, c.size_t(block.ninstr - 1), i16(run.sp - block.sp_entry))
}

// Applies the effects of the instruction on the variables and the stack, and adds
// the references to its data.
@(private = "file")
leave_op :: proc "contextless" (run: ^Fcn_Run, track: ^Analysis_Sp_Track, has_vars: bool) -> Fcn_Step {
	analysis, function, op := run.analysis, run.function, &run.op
	if bool(analysis.opt.vars) && !has_vars {
		rz_analysis_extract_vars(analysis, function, op, run.sp)
	}
	if run.has_separate_destination && fcn_op_sets_bp(op, run.bp, run.stack_register) && op.src[1] != nil {
		switch op.type & OP_TYPE_MASK {
		case OP_TYPE_ADD:
			function.bp_off = -run.sp - op.src[1].imm
		case OP_TYPE_SUB:
			function.bp_off = -run.sp + op.src[1].imm
		}
	}
	if run.is_x86 &&
	   analysis.bits != 16 &&
	   op.type == OP_TYPE_CALL &&
	   op.size == 5 &&
	   op.jump == op.addr + u64(op.size) {
		// A call of the next instruction saves the PC without a return.
		run.sp -= Stack_Addr(analysis.bits / 8)
	}
	run.sp = rz_analysis_op_apply_sp_effect_tracked(analysis, op, run.sp, track)
	function.stack = -run.sp
	if -run.sp > i64(function.maxstack) {
		function.maxstack = c.int(-run.sp)
	}
	if !run.is_overlapped {
		store_sp(run)
	}
	add_data_xrefs(run)

	if analysis.opt.retpoline && op.type & OP_TYPE_MASK == OP_TYPE_JMP {
		if register := retpoline_register(analysis, op.jump); register != nil {
			op.type = OP_TYPE_RJMP
			op.reg = register
		}
	}
	if op.type == OP_TYPE_RJMP &&
	   run.is_last_value_known &&
	   op.reg != nil &&
	   run.last_register != nil &&
	   util.strcmp(op.reg, run.last_register) == 0 {
		op.type = OP_TYPE_JMP
		op.jump = run.last_value
	}
	resolve_hppa_pc_link(analysis, op)
	if run.is_hppa && op.type == OP_TYPE_RJMP && analysis.bits == 32 && analysis.opt.jmptbl != 0 && op.size == 4 {
		code := intrinsics.unaligned_load((^u32)(&run.data))
		if analysis.big_endian != 0 {
			code = intrinsics.byte_swap(code)
		}
		op.switch_op = rz_analysis_hppa_switch(analysis, op.addr, code)
		if op.switch_op != nil {
			op.type = OP_TYPE_SWITCH
		}
	}
	return .Proceed
}

@(private = "file")
add_data_xrefs :: proc "contextless" (run: ^Fcn_Run) {
	analysis, op := run.analysis, &run.op
	if op.ptr == 0 || op.ptr == -1 || op.ptr == i64(max(u32)) {
		return
	}
	target := u64(op.ptr)
	if !rz_analysis_xrefs_set(analysis, op.addr, target, .Data) || (op.refptr != 4 && op.refptr != 8) {
		return
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		if op.ptrsize == 0 || op.ptrsize == op.refptr {
			follow_pointer(analysis, op, op.addr)
		}
	case OP_TYPE_MOV:
		// No moves of registers, stores, or loads of a part.
		if op.direction & OP_DIR_READ != 0 && op.refptr == analysis.bits / 8 {
			follow_pointer(analysis, op, target)
		}
	}
}

// Adds a reference to the data which the pointer at op.ptr refers to. Such pointers
// are in literal pools of ARM or in the GOT of MIPS. The one to the pointer itself
// remains.
@(private = "file")
follow_pointer :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, from: u64) {
	io := &analysis.iob
	if io.read_at == nil {
		return
	}
	data: [8]u8
	if !io.read_at(io.io, u64(op.ptr), raw_data(&data), c.size_t(op.refptr)) {
		return
	}
	target: u64
	if op.refptr == 4 {
		head := [4]u8{data[0], data[1], data[2], data[3]}
		target = u64(transmute(u32be)head) if analysis.big_endian != 0 else u64(transmute(u32le)head)
	} else {
		target = u64(transmute(u64be)data) if analysis.big_endian != 0 else u64(transmute(u64le)data)
	}
	// These are the values of slots which are empty or not relocated yet.
	if target < 0x100 || target == u64(max(u32)) || target == max(u64) || target == u64(op.ptr) {
		return
	}
	// This discards an address which is not mapped.
	rz_analysis_xrefs_set(analysis, from, target, .Data)
}

// The kernel jumps to a thunk instead of a register. The name of its flag ends with
// the one of the register.
@(private = "file")
retpoline_register :: proc "contextless" (analysis: ^Analysis, addr: u64) -> cstring {
	THUNK :: "x86_indirect_thunk_"
	item := analysis.cb.flag_get(analysis.flb.flag, addr)
	if item == nil {
		return nil
	}
	thunk := util.strstr(item.name, THUNK)
	return cstring(([^]u8)(thunk)[len(THUNK):]) if thunk != nil else nil
}

// Handles the instruction by its type, which adds tasks for its targets.
@(private = "file")
follow_op :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, op := run.analysis, &run.op
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_MOV, OP_TYPE_CMOV:
		return follow_move(run)
	case OP_TYPE_LEA:
		return follow_lea(run)
	case OP_TYPE_LOAD:
		if analysis.opt.loads && analysis.iob.is_valid_offset(analysis.iob.io, u64(op.ptr), 0) {
			rz_meta_set(analysis, .Data, u64(op.ptr), 4, "")
		}
	case OP_TYPE_ADD:
		return follow_add(run)
	case OP_TYPE_SUB:
		if op.val > 0 && op.val != max(u64) && op.val < u64(i64(analysis.opt.jmptbl_maxcount)) {
			analysis.cmpval = op.val
		}
	case OP_TYPE_CMP:
		value := op.val if run.is_x86 else u64(op.ptr)
		if value == 0 {
			break
		}
		if value < u64(i64(analysis.opt.jmptbl_maxcount)) {
			analysis.cmpval = value
		}
		block := run.block
		block.cmpval = value
		block.cmpreg = op.reg
		rz_analysis_cond_free(block.cond)
		block.cond = rz_analysis_cond_new_from_op(op)
	case OP_TYPE_ILL:
		return fcn_stop(run, .End)
	case OP_TYPE_TRAP:
		return .Skip if analysis.opt.aftertrap != 0 else fcn_stop(run, .End)
	case OP_TYPE_SWITCH:
		return fcn_follow_switch(run)
	case OP_TYPE_JMP:
		return fcn_follow_jump(run)
	case OP_TYPE_CJMP, OP_TYPE_UCJMP:
		return fcn_follow_conditional_jump(run)
	case OP_TYPE_CALL, OP_TYPE_CCALL:
		return fcn_follow_call(run)
	case OP_TYPE_UCALL:
		return fcn_follow_indirect_call(run)
	case OP_TYPE_UJMP:
		return fcn_follow_indirect_jump(run)
	case OP_TYPE_PUSH:
		run.is_last_push = true
		run.last_push_addr = op.val
		add_pushed_xref(run)
	case OP_TYPE_UPUSH:
		source := op.src[0]
		if op.type & OP_TYPE_REG != 0 &&
		   run.is_last_value_known &&
		   source != nil &&
		   source.reg != nil &&
		   source.reg.name != nil &&
		   util.strcmp(source.reg.name, run.last_register) == 0 {
			run.is_last_push = true
			run.last_push_addr = run.last_value
			add_pushed_xref(run)
		}
	case OP_TYPE_RET:
		return fcn_follow_return(run)
	case OP_TYPE_CRET:
		if analysis.opt.afterjmp != 0 && run.is_hexagon {
			next := op.addr + u64(op.size)
			fcn_add_task(run, next)
			run.block.jump = next
			run.block.fail = max(u64)
			return fcn_stop(run, .Cond)
		}
	}
	return .Proceed
}

@(private = "file")
add_pushed_xref :: proc "contextless" (run: ^Fcn_Run) {
	analysis := run.analysis
	if analysis.iob.is_valid_offset(analysis.iob.io, run.last_push_addr, 1) {
		rz_analysis_xrefs_set(analysis, run.op.addr, run.last_push_addr, .Data)
	}
}

// Stores the value which the instruction gives to the register.
@(private = "file")
remember_value :: proc "contextless" (run: ^Fcn_Run, register: cstring, value: u64) {
	util.free(rawptr(run.last_register))
	run.last_register = util.rz_str_dup(register)
	if run.last_register != nil {
		run.last_value = value
		run.is_last_value_known = true
	}
}

@(private = "file")
follow_move :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, function, op := run.analysis, run.function, &run.op
	run.is_last_value_known = false
	if run.is_arm && util.rz_str_cmp(cstring(util.rz_strbuf_get(&op.esil)), "pc,lr,=", -1) == 0 {
		run.is_last_mov_lr_pc = true
	}
	if fcn_op_sets_bp(op, run.bp, run.stack_register) {
		function.bp_off = -run.sp
	}
	source, destination := op.src[0], op.dst
	if op.type == OP_TYPE_MOV &&
	   destination != nil &&
	   destination.memref == 0 &&
	   destination.reg != nil &&
	   destination.reg.name != nil &&
	   op.val > 0 &&
	   op.val != max(u64) {
		remember_value(run, destination.reg.name, op.val)
	}
	if analysis.opt.jmptbl != 0 && op.scale != 0 && op.ireg != nil {
		run.table_disp = op.disp
		run.table_scale = op.scale
		util.free(rawptr(run.table_base))
		run.table_base = nil
		if source != nil && source.reg != nil {
			run.table_base = util.rz_str_dup(source.reg.name)
		}
	}
	if analysis.opt.hpskip != 0 {
		if step := skip_hotpatch(run, run.start); step != .Proceed {
			return step
		}
	}
	if is_seh_registration(run) {
		rz_analysis_xrefs_set(analysis, op.addr, run.last_push_addr, .Code)
		fcn_add_task(run, run.last_push_addr)
		run.last_push_addr = max(u64)
	}
	return .Proceed
}

// Returns whether `mov fs:[0], reg` installs the exception handler on the stack.
@(private = "file")
is_seh_registration :: proc "contextless" (run: ^Fcn_Run) -> bool {
	analysis, destination := run.analysis, run.op.dst
	return(
		bool(analysis.opt.trycatch) &&
		run.is_x86 &&
		destination != nil &&
		destination.seg != nil &&
		util.rz_str_cmp(destination.seg.name, "fs", -1) == 0 &&
		destination.delta == 0 &&
		destination.memref != 0 &&
		run.last_push_addr != max(u64) &&
		bool(analysis.iob.is_valid_offset(analysis.iob.io, run.last_push_addr, 0)) \
	)
}

@(private = "file")
follow_lea :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, function, op := run.analysis, run.function, &run.op
	run.is_last_value_known = false
	register: cstring
	if op.dst != nil && op.dst.reg != nil {
		register = op.dst.reg.name
	}
	if op.ptr != -1 && !fcn_add_le_addr_pair(analysis, op.addr, u64(op.ptr), op.reg if op.reg != nil else register) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate pair<reg, addr> structure\n")
		return fcn_stop(run, .Error)
	}
	if fcn_op_sets_bp(op, run.bp, run.stack_register) {
		function.bp_off = -run.sp - op.src[0].delta
	}
	if register != nil && op.ptr > 0 {
		remember_value(run, register, u64(op.ptr))
	}
	if analysis.opt.hpskip != 0 {
		if step := skip_hotpatch(run, run.op_addr); step != .Proceed {
			return step
		}
	}
	if analysis.opt.jmptbl != 0 {
		fcn_follow_delta_table(run)
	}
	return .Proceed
}

@(private = "file")
follow_add :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	// add lr, pc, 0
	ADD_LR_PC :: [4]u8{0x00, 0xe0, 0x8f, 0xe2}
	analysis, op := run.analysis, &run.op
	if run.is_arm && analysis.bits == 32 && (^[4]u8)(&run.data)^ == ADD_LR_PC {
		run.has_add_lr_pc = true
	}
	// Zeros are `add [rax], al`, which is valid but not used.
	size := u64(i64(op.size))
	if analysis.opt.ijmp && size + 4 <= len(run.data) && (^[4]u8)(&run.data[size])^ == {} {
		// An overlapped instruction belongs to another block.
		if !run.is_overlapped {
			rz_analysis_block_set_size(run.block, run.block.size - u64(run.op_size))
		}
		op.type = OP_TYPE_RET
		return fcn_stop(run, .End)
	}
	return .Proceed
}

// Updates what is known about the last instruction.
@(private = "file")
remember_op :: proc "contextless" (run: ^Fcn_Run) {
	op := &run.op
	switch op.type {
	case OP_TYPE_MOV, OP_TYPE_CMOV, OP_TYPE_LEA:
	case:
		run.is_last_value_known = false
	}
	if op.type != OP_TYPE_PUSH && op.type != OP_TYPE_RPUSH {
		run.is_last_push = false
	}
	if op.type != OP_TYPE_MOV {
		run.is_last_mov_lr_pc = false
	}
	if !run.tracks_variadic || run.function.is_variadic {
		return
	}
	// The function is variadic if it checks rax before it changes the register.
	register := variadic_register(run.analysis)
	is_destination :=
		op.dst != nil && op.dst.reg != nil && register != nil && op.dst.reg.offset == register.offset
	if op.type != OP_TYPE_CMP && op.type != OP_TYPE_ACMP {
		if is_destination {
			run.tracks_variadic = false
		}
	} else if is_destination && op.src[0] != nil && op.src[0].reg != nil && op.dst.reg == op.src[0].reg {
		run.function.is_variadic = true
	}
}
