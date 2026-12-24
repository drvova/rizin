// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions which end a basic block or call another function. See
// fcn_analysis.odin.
package rz_arch

import "core:c"
import binary "rz:bin/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_xrefs_set :: proc(analysis: ^Analysis, from, to: u64, type: Xref_Type) -> c.bool ---
	rz_analysis_noreturn_at :: proc(analysis: ^Analysis, addr: u64) -> c.bool ---
	rz_analysis_is_prelude :: proc(analysis: ^Analysis, data: [^]u8, size: c.size_t) -> c.bool ---
	rz_analysis_switch_op_free :: proc(switch_op: ^Analysis_Switch_Op) ---
}

@(private = "file")
PRELUDE_SIZE :: 64

// The register for the return address of Hexagon.
@(private = "file")
HEXAGON_RETURN_REGISTER :: 31

// An architecture with packets has more instructions behind a jump.
@(private = "file")
continues_after_packet :: #force_inline proc "contextless" (run: ^Fcn_Run) -> bool {
	return run.analysis.opt.afterjmp != 0 && run.is_hexagon
}

@(private = "file")
next_addr :: #force_inline proc "contextless" (op: ^Analysis_Op) -> u64 {
	return op.addr + u64(i64(op.size))
}

// Adds tasks for the exception handlers of the instruction. Returns whether there is
// one.
@(private = "file")
add_exception_handlers :: proc "contextless" (run: ^Fcn_Run) -> bool {
	bin := &run.analysis.binb
	if !run.analysis.opt.trycatch || bin.get_trycatch == nil || bin.bin == nil {
		return false
	}
	trycatches := bin.get_trycatch(bin.bin)
	if trycatches == nil {
		return false
	}
	is_found := false
	for element in util.pointers(trycatches) {
		trycatch := (^binary.Bin_Trycatch)(element)
		if run.op_addr < trycatch.from || run.op_addr >= trycatch.to || trycatch.handler == 0 {
			continue
		}
		if !run.is_overlapped && !is_found {
			run.block.jump = trycatch.handler
		}
		fcn_add_task(run, trycatch.handler)
		is_found = true
	}
	return is_found
}

// Ends the block after an instruction which does not return.
@(private = "file")
stop_noreturn :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	return fcn_stop(run, .Branch if add_exception_handlers(run) else .End)
}

fcn_follow_switch :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, op := run.analysis, &run.op
	if op.switch_op != nil && op.switch_op.cases != nil {
		for node := op.switch_op.cases.head; node != nil; node = node.next {
			target := (^Analysis_Case_Op)(node.val).jump
			rz_analysis_xrefs_set(analysis, op.addr, target, .Code)
			fcn_add_task(run, target)
		}
	}
	if op.fail != max(u64) {
		rz_analysis_xrefs_set(analysis, op.addr, op.fail, .Code)
		fcn_add_task(run, op.fail)
	}
	if !run.is_overlapped {
		fcn_set_branches(run, max(u64), op.fail)
		// The block keeps the cases.
		rz_analysis_switch_op_free(run.block.switch_op)
		run.block.switch_op = op.switch_op
		op.switch_op = nil
	}
	return fcn_stop(run, .Branch)
}

// Returns whether the address is not in the memory map of the code. Code outside of
// all maps is in a hole of the address space, which every jump leaves.
@(private = "file")
is_leaving_map :: proc "contextless" (analysis: ^Analysis, addr, target: u64) -> bool {
	mapping := analysis.iob.map_get(analysis.iob.io, addr)
	if mapping == nil {
		return true
	}
	interval := mapping.interval
	return target < interval.addr || target >= interval.addr + interval.size
}

@(private = "file")
is_at_prelude :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	data: [PRELUDE_SIZE]u8
	analysis.iob.read_at(analysis.iob.io, addr, raw_data(&data), len(data))
	return bool(rz_analysis_is_prelude(analysis, raw_data(&data), len(data)))
}

// Continues at the target of the jump and behind it.
@(private = "file")
stop_after_packet :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	next := next_addr(&run.op)
	fcn_add_task(run, run.op.jump)
	fcn_add_task(run, next)
	fcn_set_branches(run, run.op.jump, next)
	return fcn_stop(run, .Branch)
}

fcn_follow_jump :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, function, op := run.analysis, run.function, &run.op
	if op.jump == max(u64) {
		return fcn_stop(run, .End)
	}
	item := analysis.flb.get_at(analysis.flb.flag, op.jump, false)
	if item != nil && util.strstr(item.name, "imp.") != nil {
		return fcn_stop(run, .End)
	}
	if util.rz_interrupt_is_breaked(analysis.intr) {
		return fcn_stop(run, .End)
	}
	if analysis.opt.jmpref != 0 {
		rz_analysis_xrefs_set(analysis, op.addr, op.jump, .Code)
	}
	if analysis.opt.jmpabove == 0 && op.jump < function.addr {
		return fcn_stop(run, .End)
	}
	if rz_analysis_noreturn_at(analysis, op.jump) {
		return stop_after_packet(run) if continues_after_packet(run) else stop_noreturn(run)
	}
	if is_leaving_map(analysis, run.start, op.jump) {
		return stop_after_packet(run) if continues_after_packet(run) else fcn_stop(run, .End)
	}

	fcn_set_branches(run, op.jump, max(u64))
	if is_at_prelude(analysis, op.jump) || op.type & OP_TYPE_TAIL != 0 {
		// Most architectures do not set the flag.
		op.type |= OP_TYPE_TAIL
		rz_analysis_xrefs_set(analysis, op.addr, op.jump, .Call)
		// On Hexagon the rest of the packet, a dealloc instruction, belongs to the block.
		return .Proceed if run.is_hexagon else fcn_stop(run, .End)
	}
	fcn_add_task(run, op.jump)
	if analysis.opt.afterjmp != 0 && (run.is_hexagon || (run.is_dalvik && op.cond == .Exception)) {
		fcn_add_task(run, next_addr(op))
		return fcn_stop(run, .Branch)
	}
	return .Stop
}

fcn_follow_conditional_jump :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, op, block := run.analysis, &run.op, run.block
	if op.prefix & OP_PREFIX_HWLOOP_END != 0 {
		if op.jump != 0 {
			rz_analysis_xrefs_set(analysis, op.addr, op.jump, .Code)
		}
		if op.fail != 0 {
			rz_analysis_xrefs_set(analysis, op.addr, op.fail, .Code)
		}
		if analysis.opt.afterjmp != 0 {
			fcn_add_task(run, next_addr(op))
		}
		// The jump of an endloop01 instruction to the inner loop is not added yet.
		fcn_set_branches(run, op.jump, next_addr(op))
		return fcn_stop(run, .Branch)
	}
	if analysis.opt.cjmpref != 0 {
		rz_analysis_xrefs_set(analysis, op.addr, op.jump, .Code)
		if run.is_hexagon {
			rz_analysis_xrefs_set(analysis, op.addr, op.fail, .Code)
		}
	}
	fcn_set_branches(run, op.jump, op.fail)
	if block.cond != nil {
		block.cond.type = op.cond
	}
	if analysis.opt.jmptbl != 0 {
		fcn_follow_conditional_table(run)
	}
	fcn_add_task(run, op.fail)
	fcn_add_task(run, op.jump)
	if continues_after_packet(run) {
		if op.type == OP_TYPE_RCJMP {
			return .Proceed
		}
		fcn_add_task(run, next_addr(op))
		return fcn_stop(run, .Branch)
	}
	if analysis.opt.afterjmp == 0 && op.jump < run.function.addr {
		fcn_set_branches(run, op.jump, max(u64))
		return fcn_stop(run, .End)
	}
	// The next instruction gets its own block, except on Dalvik.
	return .Proceed if run.is_dalvik else .Stop
}

// Adds the reference to the callee, and returns whether the block ends because that
// does not return.
@(private = "file")
is_call_final :: proc "contextless" (run: ^Fcn_Run, target: u64, is_unknown: bool) -> bool {
	analysis := run.analysis
	if !is_unknown && !rz_analysis_noreturn_at(analysis, target) {
		return false
	}
	if callee := rz_analysis_get_function_at(analysis, target); callee != nil {
		callee.is_noreturn = true
	}
	return true
}

// Returns whether the code is a stub for an imported function.
@(private = "file")
is_in_plt :: proc "contextless" (analysis: ^Analysis, addr: u64) -> bool {
	section := analysis.binb.get_vsect_at(analysis.binb.bin, addr)
	if section == nil || section.name == nil {
		return false
	}
	switch string(section.name) {
	case ".MIPS.stubs", ".plt.got", ".plt.sec", ".plt":
		return true
	}
	return false
}

fcn_follow_indirect_call :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	target := u64(run.op.ptr)
	run.last_push_addr = max(u64)
	rz_analysis_xrefs_set(run.analysis, run.op.addr, target, .Call)
	if is_call_final(run, target, is_in_plt(run.analysis, run.op_addr)) {
		return stop_noreturn(run)
	}
	return .Proceed
}

fcn_follow_call :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, op := run.analysis, &run.op
	run.last_push_addr = max(u64)
	rz_analysis_xrefs_set(analysis, op.addr, op.jump, .Call)
	if is_call_final(run, op.jump, false) {
		return stop_noreturn(run)
	}
	helper := analysis.gnu_thumb1_case_uqi_addr
	if helper != 0 && op.jump == helper && analysis.opt.jmptbl != 0 {
		// The table is behind the call.
		params := fcn_table_params(run, next_addr(op), 1)
		rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, run.function, run.block, &params)
		return fcn_stop(run, .Branch)
	}
	return .Proceed
}

@(private = "file")
is_symbol_next :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op) -> bool {
	if !util.precondition(analysis.flb.get_at != nil) {
		return false
	}
	item := analysis.flb.get_at(analysis.flb.flag, next_addr(op), false)
	if item == nil || item.name == nil {
		return false
	}
	return(
		util.strstr(item.name, "imp.") != nil ||
		util.strstr(item.name, "sym.") != nil ||
		util.strstr(item.name, "entry") != nil ||
		util.strstr(item.name, "main") != nil \
	)
}

fcn_follow_indirect_jump :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, op := run.analysis, &run.op
	if run.is_hexagon {
		// A jump to the return address does not have the type of a return.
		is_return := op.analysis_vals[0].plugin_specific == HEXAGON_RETURN_REGISTER
		return fcn_stop(run, .End) if is_return else .Proceed
	}
	if run.is_arm && analysis.bits == 32 {
		if run.is_last_mov_lr_pc {
			return .Proceed
		}
		if run.has_add_lr_pc {
			op.type = OP_TYPE_CALL
			op.fail = op.addr + 4
			return .Proceed
		}
	}
	if analysis.opt.ijmp && is_symbol_next(analysis, op) {
		return fcn_stop(run, .End)
	}
	if analysis.opt.jmptbl != 0 && analysis.lea_jmptbl_ip != op.addr {
		fcn_follow_table(run)
	}
	if analysis.lea_jmptbl_ip == op.addr {
		analysis.lea_jmptbl_ip = max(u64)
	}

	is_end := true
	if analysis.opt.ijmp {
		if analysis.opt.afterjmp != 0 {
			fcn_add_task(run, op.fail)
			fcn_add_task(run, op.jump)
		}
		is_end =
			(analysis.opt.afterjmp != 0 && run.is_overlapped) ||
			bool(rz_analysis_noreturn_at(analysis, op.jump)) ||
			bool(op.eob)
	}
	if !is_end {
		return .Proceed
	}
	return fcn_stop(run, .Nop if op.type == OP_TYPE_RJMP else .End)
}

fcn_follow_return :: proc "contextless" (run: ^Fcn_Run) -> Fcn_Step {
	analysis, op := run.analysis, &run.op
	if op.family == .Priv {
		run.function.type = FCN_TYPE_INT
	}
	if run.is_last_push && bool(analysis.opt.pushret) {
		// The return jumps to the pushed address.
		op.type = OP_TYPE_JMP
		op.jump = run.last_push_addr
		run.block.jump = op.jump
		fcn_add_task(run, op.jump)
		return .Stop
	}
	if op.cond != .Al {
		return .Proceed
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"RET 0x%08llx. overlap=%s %llu %llu\n",
			run.op_addr,
			cstring("true") if run.is_overlapped else cstring("false"),
			run.block.size,
			rz_analysis_function_linear_size(run.function),
		)
	}
	return fcn_stop(run, .End)
}
