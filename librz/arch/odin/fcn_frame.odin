// SPDX-FileCopyrightText: 2010-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 alvaro <alvaro.felipe91@gmail.com>
// SPDX-FileCopyrightText: 2010-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The frame pointer of a function. Accesses relative to it are variables on the
// stack, but only if the function does not use the register for something else.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_analysis_op_fini :: proc(op: ^Analysis_Op) -> c.bool ---
	rz_analysis_var_remove_access_at :: proc(var: ^Analysis_Var, addr: u64) ---
	rz_analysis_function_delete_var :: proc(fcn: ^Analysis_Function, var: ^Analysis_Var) ---
}

// Mirrors RZ_REG_NAME_SP and RZ_REG_NAME_BP.
FCN_SP_ROLE :: 1
FCN_BP_ROLE :: 3

// Returns whether additions have a separate destination on the architecture, so that
// one instruction can set the frame pointer to an address on the stack.
fcn_has_separate_destination :: proc "contextless" (analysis: ^Analysis) -> bool {
	return(
		fcn_arch_starts_with(analysis, "arm") ||
		fcn_arch_starts_with(analysis, "riscv") ||
		fcn_arch_starts_with(analysis, "ppc") \
	)
}

@(private = "file")
register_name :: #force_inline proc "contextless" (value: ^Analysis_Value) -> cstring {
	return value.reg.name if value != nil && value.reg != nil else nil
}

// Returns whether the instruction sets the frame pointer to a value which depends on
// the stack pointer. The names of the registers can be nil.
// HOT: called for every instruction on some architectures.
fcn_op_sets_bp :: proc "contextless" (op: ^Analysis_Op, bp, sp: cstring) -> bool {
	target, source := register_name(op.dst), register_name(op.src[0])
	return(
		bp != nil &&
		sp != nil &&
		target != nil &&
		source != nil &&
		op.dst.memref == 0 &&
		util.strcmp(bp, target) == 0 &&
		util.strcmp(sp, source) == 0 \
	)
}

@(private = "file")
can_change_bp :: proc "contextless" (op: ^Analysis_Op, bp: cstring) -> bool {
	is_bp :: proc "contextless" (value: ^Analysis_Value, bp: cstring) -> bool {
		name := register_name(value)
		return name != nil && value.memref == 0 && util.strcmp(name, bp) == 0
	}
	if bp == nil {
		return false
	}
	return is_bp(op.dst, bp) || (op.type == OP_TYPE_XCHG && is_bp(op.src[0], bp))
}

// Returns whether the instruction uses the frame pointer for something else than the
// frame. This does not include its restoration.
@(private = "file")
is_repurposing_bp :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op) -> bool {
	bp := regs.rz_reg_get_name(analysis.reg, FCN_BP_ROLE)
	switch op.type {
	case OP_TYPE_MOV, OP_TYPE_LEA:
		sp := regs.rz_reg_get_name(analysis.reg, FCN_SP_ROLE)
		source := register_name(op.src[0])
		is_from_sp :=
			source != nil &&
			sp != nil &&
			util.strcmp(source, sp) == 0 &&
			(op.type == OP_TYPE_LEA || op.src[0].memref == 0)
		return !is_from_sp && can_change_bp(op, bp)
	case OP_TYPE_ADD, OP_TYPE_SUB:
		if fcn_has_separate_destination(analysis) {
			// An immediate offset to the stack pointer.
			sp := regs.rz_reg_get_name(analysis.reg, FCN_SP_ROLE)
			if fcn_op_sets_bp(op, bp, sp) && op.src[1] != nil && op.src[1].reg == nil {
				return false
			}
		}
		return can_change_bp(op, bp)
	case OP_TYPE_LOAD,
	     OP_TYPE_AND,
	     OP_TYPE_CMOV,
	     OP_TYPE_NOT,
	     OP_TYPE_OR,
	     OP_TYPE_ROL,
	     OP_TYPE_ROR,
	     OP_TYPE_SAL,
	     OP_TYPE_SAR,
	     OP_TYPE_SHR,
	     OP_TYPE_XOR,
	     OP_TYPE_SHL,
	     OP_TYPE_XCHG:
		return can_change_bp(op, bp)
	}
	return false
}

@(private = "file")
is_bp_repurposed :: proc "contextless" (function: ^Analysis_Function) -> bool {
	op: Analysis_Op
	for element in fcn_blocks(function) {
		ops: Block_Ops
		if !block_ops_start(&ops, (^Analysis_Block)(element), OP_MASK_VAL) {
			continue
		}
		defer block_ops_finish(&ops)
		for block_ops_next(&ops, &op) {
			is_repurposed := is_repurposing_bp(function.analysis, &op)
			rz_analysis_op_fini(&op)
			if is_repurposed {
				return true
			}
		}
	}
	return false
}

// Checks whether the function uses the frame pointer for something else. If so, the
// accesses relative to it are removed from the variables on the stack.
@(export)
rz_analysis_function_check_bp_use :: proc "c" (function: ^Analysis_Function) {
	if !util.precondition(function != nil) {
		return
	}
	if is_bp_repurposed(function) {
		function.bp_frame = false
	}
	if function.bp_frame {
		return
	}
	bp := regs.rz_reg_get_name(function.analysis.reg, FCN_BP_ROLE)
	if bp == nil {
		return
	}
	// Backwards, because variables and accesses are removed.
	#reverse for element in util.pointers(&function.vars) {
		var := (^Analysis_Var)(element)
		if var.storage.type != .Stack {
			continue
		}
		is_removed := false
		for i := int(var.accesses.len) - 1; i >= 0; i -= 1 {
			access := &([^]Analysis_Var_Access)(var.accesses.a)[i]
			if util.rz_str_cmp(access.reg, bp, -1) == 0 {
				rz_analysis_var_remove_access_at(var, function.addr + u64(access.offset))
				is_removed = true
			}
		}
		if is_removed && var.accesses.len == 0 {
			rz_analysis_function_delete_var(function, var)
		}
	}
}
