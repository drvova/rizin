// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the variables and arguments of functions.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

// How a path used each register for arguments: 0 not at all, 1 as an argument, 2 it was
// overwritten by a call. Two more entries as rz_analysis_extract_rarg() needs them.
@(private = "file")
Register_Use :: [arch.CC_MAXARG + 2]c.int

@(private = "file")
Recovery :: struct {
	core:           ^Core,
	fcn:            ^arch.Analysis_Function,
	arguments_only: bool,
	count:          c.int,
	// Of Register_Use, one for each block on the path and one for the start
	uses:           util.Vector,
}

@(private = "file")
last_use :: proc "contextless" (recovery: ^Recovery) -> ^Register_Use {
	uses := ([^]Register_Use)(recovery.uses.a)[:recovery.uses.len]
	return &uses[len(uses) - 1]
}

@(private = "file")
leave_block :: proc "c" (block: ^arch.Analysis_Block, user: rawptr) -> c.bool {
	recovery := (^Recovery)(user)
	left: Register_Use
	util.rz_vector_pop(&recovery.uses, &left)
	for &use, i in last_use(recovery) {
		if use == 0 && left[i] == 1 {
			use = 1
		}
	}
	return true
}

@(private = "file")
enter_block :: proc "c" (block: ^arch.Analysis_Block, user: rawptr) -> c.bool {
	recovery := (^Recovery)(user)
	core := recovery.core
	if util.rz_interrupt_is_breaked(core.intr) {
		return false
	}
	// leave_block() takes it for each block, also for skipped ones
	inherited := last_use(recovery)^
	util.rz_vector_push(&recovery.uses, &inherited)
	limit := arch.rz_analysis_get_options(core.analysis).bb_max_size
	if block.size < 1 || block.size > u64(limit) {
		return true
	}
	sp := block.sp_entry
	track: arch.Analysis_Sp_Track
	for addr := block.addr; addr < block.addr + block.size; {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		MASK :: arch.OP_MASK_ESIL | arch.OP_MASK_VAL | arch.OP_MASK_HINT
		op := rz_core_analysis_op(core, addr, MASK)
		if op == nil {
			break
		}
		defer arch.rz_analysis_op_free(op)
		recover_from_op(recovery, op, &sp, &track)
		if op.size < 1 {
			break
		}
		addr += u64(op.size)
	}
	return true
}

@(private = "file")
recover_from_op :: proc "contextless" (
	recovery: ^Recovery,
	op: ^arch.Analysis_Op,
	sp: ^arch.Stack_Addr,
	track: ^arch.Analysis_Sp_Track,
) {
	analysis, fcn := recovery.core.analysis, recovery.fcn
	use := last_use(recovery)
	arch.rz_analysis_extract_rarg(analysis, op, fcn, &use[0], &recovery.count)
	if !recovery.arguments_only {
		arch.rz_analysis_extract_vars(analysis, fcn, op, sp^)
		if sp^ != arch.STACK_ADDR_INVALID {
			sp^ = arch.rz_analysis_op_apply_sp_effect_tracked(analysis, op, sp^, track)
		}
	}
	if op.size >= 1 && op.type == arch.OP_TYPE_CALL && fcn.cc != nil {
		for i in 0 ..< max(int(arch.rz_analysis_cc_max_arg(analysis, fcn.cc)), 0) {
			use[i] = 2
		}
	}
}

@(export)
rz_core_recover_vars :: proc "c" (core: ^Core, fcn: ^arch.Analysis_Function, argonly: c.bool) {
	if !util.precondition(core != nil && core.analysis != nil && fcn != nil) {
		return
	}
	if arch.rz_analysis_get_options(core.analysis).bb_max_size < 1 {
		return
	}
	first := arch.rz_analysis_get_block_at(fcn.analysis, fcn.addr)
	if first == nil {
		return
	}
	recovery := Recovery {
		core           = core,
		fcn            = fcn,
		arguments_only = bool(argonly),
	}
	util.rz_vector_init(&recovery.uses, size_of(Register_Use), nil, nil)
	defer util.rz_vector_fini(&recovery.uses)
	start: Register_Use
	util.rz_vector_push(&recovery.uses, &start)
	arch.rz_analysis_block_recurse_depth_first(first, enter_block, leave_block, &recovery)
}
