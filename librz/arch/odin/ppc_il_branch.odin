// SPDX-FileCopyrightText: 2022 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the branches of the PowerPC.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
boolean :: #force_inline proc "contextless" (value: bool) -> ^il.Pure {
	return il_true() if value else il_false()
}

// Returns whether a conditional branch is taken. CTR must be decremented before.
@(private = "file")
is_taken :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
	branch := &instruction.raw.detail.ppc.bc
	options, bit := u32(branch.bo), u32(branch.bi)
	tests_cr, tests_ctr := options & PPC_BO_IGNORE_CR == 0, options & PPC_BO_IGNORE_CTR == 0
	is_set_expected := tests_cr && options & PPC_BO_CR_IS_SET != 0
	is_cr_met := il_xor(ppc_il_condition_bit(bit), il_inv(boolean(is_set_expected)))
	if instruction.id == cs.PPC_INS_BCCTR || instruction.id == cs.PPC_INS_BCCTRL {
		return il_and(boolean(tests_cr), is_cr_met)
	}
	is_zero_expected := tests_ctr && options & PPC_BO_CTR_IS_ZERO != 0
	is_ctr_met := il_xor(il_non_zero(il_varg("ctr")), boolean(is_zero_expected))
	return il_and(
		il_ite(boolean(tests_ctr), is_ctr_met, il_true()),
		il_ite(boolean(tests_cr), is_cr_met, il_true()),
	)
}

@(private = "file")
target :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
	// The two lowest bits of a register are ignored
	register_target :: proc "contextless" (instruction: ^Ppc_Instruction, name: cstring) -> ^il.Pure {
		return il_logand(ppc_il_word(instruction, ~u64(3)), il_varg(name))
	}
	switch instruction.id {
	case cs.PPC_INS_BC, cs.PPC_INS_BCL, cs.PPC_INS_BCA, cs.PPC_INS_BCLA:
		// The operands are BO, BI and the target
		return ppc_il_word(instruction, u64(ppc_immediate(instruction, 2)))
	case cs.PPC_INS_BLR, cs.PPC_INS_BLRL, cs.PPC_INS_BCLR, cs.PPC_INS_BCLRL:
		return register_target(instruction, "lr")
	case cs.PPC_INS_BCTR, cs.PPC_INS_BCTRL, cs.PPC_INS_BCCTR, cs.PPC_INS_BCCTRL:
		return register_target(instruction, "ctr")
	}
	return ppc_il_word(instruction, u64(ppc_immediate(instruction, 0)))
}

@(private = "file")
writes_lr :: proc "contextless" (instruction: ^Ppc_Instruction) -> bool {
	detail := instruction.raw.detail
	for register in detail.regs_write[:detail.regs_write_count] {
		if register == cs.PPC_REG_LR {
			return true
		}
	}
	return false
}

ppc_lift_branch :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Effect {
	next :: proc "contextless" (instruction: ^Ppc_Instruction) -> ^il.Pure {
		return il_add(il_varl("CIA"), ppc_il_word(instruction, 4))
	}
	branch := &instruction.raw.detail.ppc.bc
	destination := target(instruction)
	if branch.pred_cr != cs.PPC_PRED_INVALID || branch.pred_ctr != cs.PPC_PRED_INVALID {
		destination = il_ite(is_taken(instruction), destination, next(instruction))
	}
	set_destination := il_setl("NIA", destination)
	set_address := il_setl("CIA", ppc_il_word(instruction, instruction.raw.address))
	set_link := il_setg("lr", next(instruction)) if writes_lr(instruction) else il_empty()
	decrement: ^il.Effect
	if branch.bo & PPC_BO_IGNORE_CTR == 0 {
		decrement = il_setg("ctr", il_sub(il_varg("ctr"), ppc_il_word(instruction, 1)))
	} else {
		decrement = il_empty()
	}
	if instruction.id == cs.PPC_INS_BLRL || instruction.id == cs.PPC_INS_BCLRL {
		// The target is the old value of LR, so it is read before LR is written
		return il_seq(set_address, decrement, set_destination, set_link, il_jmp(il_varl("NIA")))
	}
	return il_seq(set_address, decrement, set_link, set_destination, il_jmp(il_varl("NIA")))
}
