// SPDX-FileCopyrightText: 2026 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: BSD-3-Clause

// The IL of the extension A of RISC-V. The IL runs sequentially without other
// harts, so all instructions are atomic, and the acquire and release bits have
// no meaning. A store-conditional always succeeds: a reservation gets only lost
// in code which provokes it, such as two of them for one load-reserved.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
Operation :: enum {
	Swap,
	Add,
	Xor,
	And,
	Or,
	Minimum,
	Maximum,
	Minimum_Unsigned,
	Maximum_Unsigned,
}

@(private = "file")
lift_load_reserved :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32) -> ^il.Effect {
	operands := lifter.operands
	if bits > lifter.bits || !riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_MEM) {
		return nil
	}
	value := il_loadw(bits, riscv_read_register(lifter, operands[1].mem.base))
	if bits < lifter.bits {
		value = riscv_extend_loaded(lifter, bits, value)
	}
	return riscv_write_register(operands[0].reg, value)
}

@(private = "file")
is_update :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32) -> bool {
	return bits <= lifter.bits && riscv_operands_are(lifter.operands, cs.RISCV_OP_REG, cs.RISCV_OP_MEM, cs.RISCV_OP_REG)
}

@(private = "file")
read_source :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32) -> ^il.Pure {
	value := riscv_read_register(lifter, lifter.operands[2].reg)
	return il_cast(32, il_false(), value) if bits == 32 else value
}

@(private = "file")
lift_store_conditional :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32) -> ^il.Effect {
	if !is_update(lifter, bits) {
		return nil
	}
	address := riscv_read_register(lifter, lifter.operands[1].mem.base)
	return il_seq(
		il_storew(address, read_source(lifter, bits)),
		riscv_write_register(lifter.operands[0].reg, il_un(lifter.bits, 0)),
	)
}

// Replaces a value in memory. The destination gets the old one.
@(private = "file")
lift_modification :: proc "contextless" (lifter: ^Riscv_Lifter, bits: u32, operation: Operation) -> ^il.Effect {
	if !is_update(lifter, bits) {
		return nil
	}
	old_name: cstring = "_v32" if bits == 32 else "_v"
	source_name: cstring = "_r32" if bits == 32 else "_r"
	value := il_varl(source_name)
	if operation != .Swap {
		old := il_varl(old_name)
		#partial switch operation {
		case .Add:
			value = il_add(old, value)
		case .Xor:
			value = il_logxor(old, value)
		case .And:
			value = il_logand(old, value)
		case .Or:
			value = il_logor(old, value)
		case .Minimum:
			value = il_ite(il_slt(old, value), il_dup(old), il_dup(value))
		case .Maximum:
			value = il_ite(il_sgt(old, value), il_dup(old), il_dup(value))
		case .Minimum_Unsigned:
			value = il_ite(il_ult(old, value), il_dup(old), il_dup(value))
		case .Maximum_Unsigned:
			value = il_ite(il_ugt(old, value), il_dup(old), il_dup(value))
		}
	}
	old := il_varl(old_name)
	return il_seq(
		il_setl("_a", riscv_read_register(lifter, lifter.operands[1].mem.base)),
		il_setl(old_name, il_loadw(bits, il_varl("_a"))),
		il_setl(source_name, read_source(lifter, bits)),
		il_storew(il_varl("_a"), value),
		riscv_write_register(lifter.operands[0].reg, il_signed(lifter.bits, old) if bits == 32 else old),
	)
}

// nil if the instruction is none of this extension.
riscv_lift_atomic :: proc "contextless" (lifter: ^Riscv_Lifter) -> ^il.Effect {
	switch lifter.id {
	case cs.RISCV_INS_LR_W,
	     cs.RISCV_INS_LR_W_AQ,
	     cs.RISCV_INS_LR_W_RL,
	     cs.RISCV_INS_LR_W_AQRL:
		return lift_load_reserved(lifter, 32)
	case cs.RISCV_INS_LR_D,
	     cs.RISCV_INS_LR_D_AQ,
	     cs.RISCV_INS_LR_D_RL,
	     cs.RISCV_INS_LR_D_AQRL:
		return lift_load_reserved(lifter, 64)
	case cs.RISCV_INS_SC_W,
	     cs.RISCV_INS_SC_W_AQ,
	     cs.RISCV_INS_SC_W_RL,
	     cs.RISCV_INS_SC_W_AQRL:
		return lift_store_conditional(lifter, 32)
	case cs.RISCV_INS_SC_D,
	     cs.RISCV_INS_SC_D_AQ,
	     cs.RISCV_INS_SC_D_RL,
	     cs.RISCV_INS_SC_D_AQRL:
		return lift_store_conditional(lifter, 64)
	case cs.RISCV_INS_AMOSWAP_W,
	     cs.RISCV_INS_AMOSWAP_W_AQ,
	     cs.RISCV_INS_AMOSWAP_W_RL,
	     cs.RISCV_INS_AMOSWAP_W_AQRL:
		return lift_modification(lifter, 32, .Swap)
	case cs.RISCV_INS_AMOSWAP_D,
	     cs.RISCV_INS_AMOSWAP_D_AQ,
	     cs.RISCV_INS_AMOSWAP_D_RL,
	     cs.RISCV_INS_AMOSWAP_D_AQRL:
		return lift_modification(lifter, 64, .Swap)
	case cs.RISCV_INS_AMOADD_W,
	     cs.RISCV_INS_AMOADD_W_AQ,
	     cs.RISCV_INS_AMOADD_W_RL,
	     cs.RISCV_INS_AMOADD_W_AQRL:
		return lift_modification(lifter, 32, .Add)
	case cs.RISCV_INS_AMOADD_D,
	     cs.RISCV_INS_AMOADD_D_AQ,
	     cs.RISCV_INS_AMOADD_D_RL,
	     cs.RISCV_INS_AMOADD_D_AQRL:
		return lift_modification(lifter, 64, .Add)
	case cs.RISCV_INS_AMOXOR_W,
	     cs.RISCV_INS_AMOXOR_W_AQ,
	     cs.RISCV_INS_AMOXOR_W_RL,
	     cs.RISCV_INS_AMOXOR_W_AQRL:
		return lift_modification(lifter, 32, .Xor)
	case cs.RISCV_INS_AMOXOR_D,
	     cs.RISCV_INS_AMOXOR_D_AQ,
	     cs.RISCV_INS_AMOXOR_D_RL,
	     cs.RISCV_INS_AMOXOR_D_AQRL:
		return lift_modification(lifter, 64, .Xor)
	case cs.RISCV_INS_AMOAND_W,
	     cs.RISCV_INS_AMOAND_W_AQ,
	     cs.RISCV_INS_AMOAND_W_RL,
	     cs.RISCV_INS_AMOAND_W_AQRL:
		return lift_modification(lifter, 32, .And)
	case cs.RISCV_INS_AMOAND_D,
	     cs.RISCV_INS_AMOAND_D_AQ,
	     cs.RISCV_INS_AMOAND_D_RL,
	     cs.RISCV_INS_AMOAND_D_AQRL:
		return lift_modification(lifter, 64, .And)
	case cs.RISCV_INS_AMOOR_W,
	     cs.RISCV_INS_AMOOR_W_AQ,
	     cs.RISCV_INS_AMOOR_W_RL,
	     cs.RISCV_INS_AMOOR_W_AQRL:
		return lift_modification(lifter, 32, .Or)
	case cs.RISCV_INS_AMOOR_D,
	     cs.RISCV_INS_AMOOR_D_AQ,
	     cs.RISCV_INS_AMOOR_D_RL,
	     cs.RISCV_INS_AMOOR_D_AQRL:
		return lift_modification(lifter, 64, .Or)
	case cs.RISCV_INS_AMOMIN_W,
	     cs.RISCV_INS_AMOMIN_W_AQ,
	     cs.RISCV_INS_AMOMIN_W_RL,
	     cs.RISCV_INS_AMOMIN_W_AQRL:
		return lift_modification(lifter, 32, .Minimum)
	case cs.RISCV_INS_AMOMIN_D,
	     cs.RISCV_INS_AMOMIN_D_AQ,
	     cs.RISCV_INS_AMOMIN_D_RL,
	     cs.RISCV_INS_AMOMIN_D_AQRL:
		return lift_modification(lifter, 64, .Minimum)
	case cs.RISCV_INS_AMOMAX_W,
	     cs.RISCV_INS_AMOMAX_W_AQ,
	     cs.RISCV_INS_AMOMAX_W_RL,
	     cs.RISCV_INS_AMOMAX_W_AQRL:
		return lift_modification(lifter, 32, .Maximum)
	case cs.RISCV_INS_AMOMAX_D,
	     cs.RISCV_INS_AMOMAX_D_AQ,
	     cs.RISCV_INS_AMOMAX_D_RL,
	     cs.RISCV_INS_AMOMAX_D_AQRL:
		return lift_modification(lifter, 64, .Maximum)
	case cs.RISCV_INS_AMOMINU_W,
	     cs.RISCV_INS_AMOMINU_W_AQ,
	     cs.RISCV_INS_AMOMINU_W_RL,
	     cs.RISCV_INS_AMOMINU_W_AQRL:
		return lift_modification(lifter, 32, .Minimum_Unsigned)
	case cs.RISCV_INS_AMOMINU_D,
	     cs.RISCV_INS_AMOMINU_D_AQ,
	     cs.RISCV_INS_AMOMINU_D_RL,
	     cs.RISCV_INS_AMOMINU_D_AQRL:
		return lift_modification(lifter, 64, .Minimum_Unsigned)
	case cs.RISCV_INS_AMOMAXU_W,
	     cs.RISCV_INS_AMOMAXU_W_AQ,
	     cs.RISCV_INS_AMOMAXU_W_RL,
	     cs.RISCV_INS_AMOMAXU_W_AQRL:
		return lift_modification(lifter, 32, .Maximum_Unsigned)
	case cs.RISCV_INS_AMOMAXU_D,
	     cs.RISCV_INS_AMOMAXU_D_AQ,
	     cs.RISCV_INS_AMOMAXU_D_RL,
	     cs.RISCV_INS_AMOMAXU_D_AQRL:
		return lift_modification(lifter, 64, .Maximum_Unsigned)
	}
	return nil
}
