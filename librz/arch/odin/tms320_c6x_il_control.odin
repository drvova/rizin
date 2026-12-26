// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 instructions which transfer control or move registers.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// An address in the 32-bit address space
@(private = "file")
address :: proc "contextless" (value: u64) -> ^il.Pure {
	return il_u32(u64(u32(value)))
}

// Where a branch goes: a register, a control register as in B IRP, or a displacement
// from the address of the fetch packet of the branch (PCE1).
@(private = "file")
branch_target :: proc "contextless" (insn: ^C6x_Instruction, pc: u64) -> ^il.Pure {
	operand := &insn.ops[0]
	#partial switch operand.kind {
	case .Pcrel:
		return address(c6x_branch_target(pc, operand))
	case .Reg:
		return il_varg(c6x_register_name(operand.v.reg))
	case .Ctrlreg:
		return il_varg(operand.v.ctrl)
	}
	util.warn_if_reached()
	return nil
}

// Lift CALLP: write the return address into the link register, then jump. It returns
// to the execute packet after its own (SPRUFE8B, CALLP), which only a view of the
// packet gives.
c6x_lift_call :: proc "contextless" (insn: ^C6x_Instruction, pc, return_address: u64) -> ^il.Effect {
	target := branch_target(insn, pc)
	if target == nil {
		return nil
	}
	if insn.nops < 2 || insn.ops[1].kind != .Reg {
		return il_jmp(target)
	}
	return il_seq(il_setg(c6x_register_name(insn.ops[1].v.reg), address(return_address)), il_jmp(target))
}

// Branch while a counter is not negative. BDEC decrements it as well, only if it
// branches.
@(private = "file")
lift_counted_branch :: proc "contextless" (insn: ^C6x_Instruction, pc: u64) -> ^il.Effect {
	counter := &insn.ops[1]
	if counter.kind != .Reg || insn.ops[0].kind != .Pcrel {
		return nil
	}
	name := c6x_register_name(counter.v.reg)
	taken := il_jmp(address(c6x_branch_target(pc, &insn.ops[0])))
	if insn.id == .Bdec {
		taken = il_seq(il_setg(name, il_sub(il_varg(name), il_u32(1))), taken)
	}
	return il_branch(il_sge(il_varg(name), il_s32(0)), taken, il_nop())
}

// Move between a control register and a general one. It is a plain copy: the side
// effects of status registers are not modelled.
@(private = "file")
lift_control_move :: proc "contextless" (insn: ^C6x_Instruction, pc: u64) -> ^il.Effect {
	name_of :: proc "contextless" (operand: ^C6x_Operand) -> cstring {
		#partial switch operand.kind {
		case .Ctrlreg:
			return operand.v.ctrl
		case .Reg:
			return c6x_register_name(operand.v.reg)
		}
		return nil
	}
	// PCE1 is the address of the fetch packet, no variable of the VM, and read-only
	PCE1 :: "pce1"
	source := name_of(&insn.ops[0])
	destination := name_of(&insn.ops[1])
	if source == nil || destination == nil {
		return nil
	}
	if source == PCE1 {
		return c6x_write_word(&insn.ops[1], address(c6x_packet_base(pc)))
	}
	return destination != PCE1 ? il_setg(destination, il_varg(source)) : nil
}

c6x_lift_control :: proc "contextless" (insn: ^C6x_Instruction, pc: u64) -> ^il.Effect {
	#partial switch insn.id {
	case .Nop, .Idle, .Mfence:
		// for MFENCE: the memory accesses of the VM complete in order
		return il_nop()
	case .B, .Bnop:
		// the transfer alone, the caller places it after the delay slots
		target := branch_target(insn, pc)
		return target != nil ? il_jmp(target) : nil
	case .Callp:
		// without the execute packet, the word after the call is the best guess at
		// where it returns to
		return c6x_lift_call(insn, pc, pc + u64(insn.size))
	case .Bpos, .Bdec:
		return lift_counted_branch(insn, pc)
	case .Addkpc:
		return c6x_write_word(&insn.ops[1], address(c6x_branch_target(pc, &insn.ops[0])))
	case .Dint:
		// TSR.SGIE (bit 1) takes TSR.GIE (bit 0), which is then cleared, in CSR too,
		// where it is the same physical bit
		enabled := il_shiftl0(il_logand(il_varg("tsr"), il_u32(1)), il_u32(1))
		return il_seq(
			il_setg("tsr", il_logor(il_logand(il_varg("tsr"), il_u32(0xfffffffc)), enabled)),
			il_setg("csr", il_logand(il_varg("csr"), il_u32(0xfffffffe))),
		)
	case .Rint:
		// GIE in TSR and CSR takes TSR.SGIE, which is then cleared
		saved := il_logand(il_shiftr0(il_varg("tsr"), il_u32(1)), il_u32(1))
		return il_seq(
			il_setg("csr", il_logor(il_logand(il_varg("csr"), il_u32(0xfffffffe)), il_dup(saved))),
			il_setg("tsr", il_logor(il_logand(il_varg("tsr"), il_u32(0xfffffffc)), saved)),
		)
	case .Mv, .Mvd:
		// the longer latency of MVD is timing, no data flow
		value := c6x_read_word_of(&insn.ops[0])
		return value != nil ? c6x_write_word(&insn.ops[1], value) : nil
	case .Mvk:
		return c6x_write_word(&insn.ops[1], il_s32(insn.ops[0].v.imm.value))
	case .Mvkh:
		// replace the upper half word
		destination := &insn.ops[1]
		high := il_u32(u64(insn.ops[0].v.imm.value & 0xffff) << 16)
		low := il_logand(il_varg(c6x_register_name(destination.v.reg)), il_u32(0xffff))
		return c6x_write_word(destination, il_logor(low, high))
	case .Mvc:
		return lift_control_move(insn, pc)
	}
	return nil
}
