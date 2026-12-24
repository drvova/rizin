// SPDX-FileCopyrightText: 2010-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2010-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Effects of instructions on the stack pointer.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
MAX_TRACKED_STACK_ALLOC :: 0x10000000

// Compilers call __chkstk to allocate at least one page.
@(private = "file")
CHKSTK_MIN_FRAME :: 0x1000

// Mirrors RZ_REG_NAME_SP.
@(private = "file")
REG_ROLE_SP :: 1

// The stack pointer sp after op. rz_analysis_op_describe_sp_effect() describes the
// same effects.
@(export)
rz_analysis_op_apply_sp_effect :: proc "c" (op: ^Analysis_Op, sp: Stack_Addr) -> Stack_Addr {
	if !util.precondition(op != nil) {
		return sp
	}
	#partial switch op.stackop {
	case .Inc:
		return sp - op.stackptr
	case .Reset:
		return 0
	}
	return sp
}

// Returns a string like "-= 8" which the caller frees, or nil if op does not
// change the stack pointer.
@(export)
rz_analysis_op_describe_sp_effect :: proc "c" (op: ^Analysis_Op) -> cstring {
	if !util.precondition(op != nil) {
		return nil
	}
	#partial switch op.stackop {
	case .Inc:
		return util.rz_str_newf("%c= %lld", c.int('-' if op.stackptr > 0 else '+'), abs(op.stackptr))
	case .Reset:
		return util.rz_str_dup(":= 0")
	}
	return nil
}

// Whether both names stand for the same register, given that writing a register
// of 32 bits clears the upper half of the one of 64 bits.
@(private = "file")
is_same_register :: proc "contextless" (a, b: cstring, bits: c.int) -> bool {
	if util.strcmp(a, b) == 0 {
		return true
	}
	x, y := ([^]u8)(a), ([^]u8)(b)
	is_pair := bits == 64 && ((x[0] == 'e' && y[0] == 'r') || (x[0] == 'r' && y[0] == 'e'))
	return is_pair && util.strcmp(cstring(x[1:]), cstring(y[1:])) == 0
}

@(private = "file")
is_accumulator :: proc "contextless" (name: cstring, bits: c.int) -> bool {
	return util.strcmp(name, "eax") == 0 || (bits == 64 && util.strcmp(name, "rax") == 0)
}

@(private = "file")
register_of :: proc "contextless" (value: ^Analysis_Value) -> cstring {
	return value.reg.name if value != nil && value.type == .Reg && value.reg != nil else nil
}

// Same as rz_analysis_op_apply_sp_effect(), but also handles allocations of x86 with
// the size in a register, like `mov eax, 0x2000; call __chkstk; sub rsp, rax`.
// track has the state in the current block, or is nil. op needs its values.
@(export)
rz_analysis_op_apply_sp_effect_tracked :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	sp: Stack_Addr,
	track: ^Analysis_Sp_Track,
) -> Stack_Addr {
	if !util.precondition(analysis != nil && op != nil) {
		return sp
	}
	if op.stackop != .Null {
		if track != nil {
			track.valid = false
		}
		return rz_analysis_op_apply_sp_effect(op, sp)
	}
	if track == nil || !is_x86_32_or_64(analysis) {
		return sp
	}
	sp_register := regs.rz_reg_get_name(analysis.reg, REG_ROLE_SP)
	if sp_register == nil {
		return sp
	}
	tracked := cstring(([^]u8)(&track.reg[0]))
	destination := register_of(op.dst)
	source := register_of(op.src[0])
	is_overwritten :=
		track.valid && destination != nil && is_same_register(tracked, destination, analysis.bits)

	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_SUB:
		if destination == nil || source == nil || util.strcmp(destination, sp_register) != 0 {
			break
		}
		new_sp := sp
		if track.valid && is_same_register(tracked, source, analysis.bits) {
			delta := i64(track.val)
			if sp != STACK_ADDR_INVALID && sp >= min(i64) + delta {
				new_sp -= delta
			}
		}
		track.valid = false
		return new_sp
	case OP_TYPE_MOV:
		if destination == nil {
			break
		}
		if op.src[0] != nil && op.src[0].type == .Imm && op.val > 0 && op.val <= MAX_TRACKED_STACK_ALLOC {
			track.valid = true
			track.after_call = false
			track.val = op.val
			util.rz_str_ncpy(([^]u8)(&track.reg[0]), destination, len(track.reg))
		} else if track.after_call || is_overwritten {
			track.valid = false
		}
		return sp
	case OP_TYPE_CALL:
		is_chkstk :=
			track.valid &&
			!track.after_call &&
			is_accumulator(tracked, analysis.bits) &&
			track.val >= CHKSTK_MIN_FRAME
		if is_chkstk {
			track.after_call = true
		} else {
			track.valid = false
		}
		return sp
	}
	if track.after_call || is_overwritten || rz_analysis_op_is_eob(op) {
		track.valid = false
	}
	return sp
}
