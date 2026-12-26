// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of AArch64: the registers, the operands, the dispatcher and the
// configuration of the VM. Ported from isa/arm/arm_il64.c.
//
// The instructions have to be disassembled with CS_OPT_DETAIL_REAL: the operands
// are the ones of the encoding, also if the text and alias_id are an alias.
//
// Not lifted:
// - FEAT_MTE (memory tagging): possible with another memory of 60 bit keys and
//   4 bit values
// - FEAT_PAuth (pointer authentication): AUT*, PAC*, XPAC*. The branches and
//   loads with authentication are lifted as if they had none.
// - Maintenance of caches and of the TLB, address translation: AT, CFP, CPP, DC,
//   DVP, IC, SYS, SYSL, TLBI
// - Exceptions, debugging, barriers and CRC32
// - Everything with vector or floating point registers
// - Most instructions which discard their result in the zero register
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

Armil64_Register :: struct {
	// Name of the IL variable. nil for the zero register and an unknown one.
	name: cstring,
	// Size of the view of the register, 0 if the register is unknown
	bits: u32,
}

// Place of the sp in the names
@(private = "file")
STACK_POINTER :: 31

@(private = "file")
Bound_Registers :: struct {
	general: [STACK_POINTER + 1]cstring,
	flags:   [4]cstring,
	end:     cstring,
}

// All registers which are global IL variables, terminated by nil
@(rodata, private = "file")
bound_registers := Bound_Registers {
	general = {
		"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
		"x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
		"x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
		"x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
	},
	flags = {"nf", "zf", "cf", "vf"},
}

// Capstone has x29 and x30 as fp and lr outside of the range of the others
#assert(cs.AARCH64_REG_X28 - cs.AARCH64_REG_X0 == 28)
#assert(cs.AARCH64_REG_W30 - cs.AARCH64_REG_W0 == 30)

armil64_register_of :: proc "contextless" (reg: cs.aarch64_reg) -> Armil64_Register {
	switch reg {
	case cs.AARCH64_REG_X0 ..= cs.AARCH64_REG_X28:
		return {bound_registers.general[reg - cs.AARCH64_REG_X0], 64}
	case cs.AARCH64_REG_FP:
		return {bound_registers.general[29], 64}
	case cs.AARCH64_REG_LR:
		return {bound_registers.general[30], 64}
	case cs.AARCH64_REG_SP:
		return {bound_registers.general[STACK_POINTER], 64}
	case cs.AARCH64_REG_XZR:
		return {nil, 64}
	case cs.AARCH64_REG_W0 ..= cs.AARCH64_REG_W30:
		return {bound_registers.general[reg - cs.AARCH64_REG_W0], 32}
	case cs.AARCH64_REG_WSP:
		return {bound_registers.general[STACK_POINTER], 32}
	case cs.AARCH64_REG_WZR:
		return {nil, 32}
	}
	return {}
}

armil64_is_zero_register :: proc "contextless" (register: Armil64_Register) -> bool {
	return register.name == nil && register.bits != 0
}

// Returns the 64 bit view of a register.
armil64_full_register :: proc "contextless" (register: Armil64_Register) -> Armil64_Register {
	return {register.name, 64 if register.bits != 0 else 0}
}

armil64_read :: proc "contextless" (register: Armil64_Register) -> ^il.Pure {
	if register.name == nil {
		return il_un(32 if register.bits == 32 else 64, 0)
	}
	value := il_varg(register.name)
	return il_unsigned(32, value) if register.bits == 32 else value
}

// Sets a register. A write to the 32 bit view clears the upper half. Frees the
// value and returns nil if the register is not a variable.
armil64_write :: proc "contextless" (register: Armil64_Register, value: ^il.Pure) -> ^il.Effect {
	if register.name == nil {
		il.rz_il_op_pure_free(value)
		return nil
	}
	return il_setg(register.name, il_unsigned(64, value) if register.bits == 32 else value)
}

// Sets the register in the operand 0.
armil64_write_result :: proc "contextless" (instruction: ^cs.cs_insn, value: ^il.Pure) -> ^il.Effect {
	return armil64_write(armil64_register(instruction, 0), value)
}

// Returns an operand, which has the type AARCH64_OP_INVALID if there are less.
armil64_operand :: proc "contextless" (instruction: ^cs.cs_insn, index: int) -> cs.cs_aarch64_op {
	detail := &instruction.detail.aarch64
	if index >= int(detail.op_count) || index >= len(detail.operands) {
		return {}
	}
	return detail.operands[index]
}

// Returns the register in an operand, or an unknown one if it is something else.
armil64_register :: proc "contextless" (instruction: ^cs.cs_insn, index: int) -> Armil64_Register {
	operand := armil64_operand(instruction, index)
	return armil64_register_of(operand.reg) if operand.type == cs.AARCH64_OP_REG else {}
}

armil64_is_immediate :: proc "contextless" (instruction: ^cs.cs_insn, index: int) -> bool {
	return armil64_operand(instruction, index).type == cs.AARCH64_OP_IMM
}

armil64_immediate :: proc "contextless" (instruction: ^cs.cs_insn, index: int) -> u64 {
	return u64(armil64_operand(instruction, index).imm)
}

// Returns a number with the lowest bits set.
armil64_mask :: proc "contextless" (width: u64) -> u64 {
	return max(u64) if width >= 64 else 1 << width - 1
}

// Changes the size of a value. An existing cast gets the new size instead of a
// second cast.
armil64_resize :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Pure {
	if value.code == .Cast {
		value.op.cast_.length = bits
		return value
	}
	if value.code == .Bitv && util.rz_bv_len(value.op.bitv.value) == bits {
		return value
	}
	return il_unsigned(bits, value)
}

// Applies the extension of an operand to the value of a register which has
// register_bits. The result has the given size.
@(private = "file")
extend :: proc "contextless" (bits: u32, extender: cs.aarch64_extender, value: ^il.Pure, register_bits: u32) -> ^il.Pure {
	source_bits := register_bits
	is_signed := false
	switch extender {
	case cs.AARCH64_EXT_UXTB, cs.AARCH64_EXT_SXTB:
		source_bits = 8
	case cs.AARCH64_EXT_UXTH, cs.AARCH64_EXT_SXTH:
		source_bits = 16
	case cs.AARCH64_EXT_UXTW, cs.AARCH64_EXT_SXTW:
		source_bits = 32
	case cs.AARCH64_EXT_UXTX, cs.AARCH64_EXT_SXTX:
		source_bits = 64
	}
	switch extender {
	case cs.AARCH64_EXT_SXTB, cs.AARCH64_EXT_SXTH, cs.AARCH64_EXT_SXTW, cs.AARCH64_EXT_SXTX:
		is_signed = true
	}
	if bits < source_bits && source_bits <= register_bits {
		// The extended bits are not used
		if value.code == .Cast {
			value.op.cast_.length = bits
			return value
		}
		return il_unsigned(bits, value)
	}
	extended := value if source_bits == register_bits else armil64_resize(source_bits, value)
	if is_signed {
		return il_signed(bits, extended)
	}
	return extended if bits == source_bits else il_unsigned(bits, extended)
}

// Applies the constant shift of an operand to a value with the given size.
@(private = "file")
shift :: proc "contextless" (operand: ^cs.cs_aarch64_op, value: ^il.Pure, bits: u32) -> ^il.Pure {
	distance := operand.shift.value
	if distance == 0 {
		return value
	}
	switch operand.shift.type {
	case cs.AARCH64_SFT_LSL:
		return il_shiftl0(value, il_un(6, u64(distance)))
	case cs.AARCH64_SFT_LSR:
		return il_shiftr0(value, il_un(6, u64(distance)))
	case cs.AARCH64_SFT_ASR:
		return il_shiftra(value, il_un(6, u64(distance)))
	case cs.AARCH64_SFT_ROR:
		right := il_shiftr0(value, il_un(6, u64(distance)))
		return il_logor(right, il_shiftl0(il_dup(value), il_un(6, u64(bits - distance))))
	}
	return value
}

// Adds a constant to an address.
armil64_displace :: proc "contextless" (address: ^il.Pure, displacement: i64) -> ^il.Pure {
	switch {
	case displacement > 0:
		return il_add(address, il_u64(u64(displacement)))
	case displacement < 0:
		return il_sub(address, il_u64(u64(-displacement)))
	}
	return address
}

armil64_is_post_index :: proc "contextless" (instruction: ^cs.cs_insn) -> bool {
	return instruction.detail.writeback && instruction.detail.aarch64.post_index
}

// Returns the value of an operand in the given size: a register with its
// extension and shift, an immediate or the address of a memory operand, which
// always has 64 bits. A register can have its own size (0). Returns nil if the
// operand has no such value.
armil64_value :: proc "contextless" (instruction: ^cs.cs_insn, index: int, bits: u32 = 0) -> ^il.Pure {
	operand := armil64_operand(instruction, index)
	switch operand.type {
	case cs.AARCH64_OP_REG:
		register := armil64_register_of(operand.reg)
		value_bits := bits if bits != 0 else register.bits
		if value_bits == 0 {
			return nil
		}
		value := extend(value_bits, operand.ext, armil64_read(register), register.bits)
		return shift(&operand, value, value_bits)
	case cs.AARCH64_OP_IMM:
		if bits == 0 {
			return nil
		}
		value := u64(operand.imm)
		if operand.shift.type == cs.AARCH64_SFT_LSL {
			value <<= operand.shift.value
		}
		return il_un(bits, value)
	case cs.AARCH64_OP_MEM:
		base := armil64_read(armil64_register_of(operand.mem.base))
		if armil64_is_post_index(instruction) {
			return base
		}
		address := armil64_displace(base, operand.mem.disp)
		if operand.mem.index == cs.AARCH64_REG_INVALID {
			return address
		}
		register := armil64_register_of(operand.mem.index)
		offset := extend(64, operand.ext, armil64_read(register), register.bits)
		return il_add(address, shift(&operand, offset, 64))
	}
	return nil
}

// Returns the values of two operands. Both are nil if one of them has no value.
armil64_values :: proc "contextless" (instruction: ^cs.cs_insn, first, second: int, bits: u32) -> (a, b: ^il.Pure) {
	a = armil64_value(instruction, first, bits)
	b = armil64_value(instruction, second, bits)
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		return nil, nil
	}
	return a, b
}

// Returns whether a condition is true, or nil if it always is.
armil64_condition :: proc "contextless" (code: cs.AArch64CC_CondCode) -> ^il.Pure {
	is_less :: proc "contextless" () -> ^il.Pure {
		return il_xor(il_varg("nf"), il_varg("vf"))
	}
	switch code {
	case cs.AArch64CC_EQ:
		return il_varg("zf")
	case cs.AArch64CC_NE:
		return il_inv(il_varg("zf"))
	case cs.AArch64CC_HS:
		return il_varg("cf")
	case cs.AArch64CC_LO:
		return il_inv(il_varg("cf"))
	case cs.AArch64CC_MI:
		return il_varg("nf")
	case cs.AArch64CC_PL:
		return il_inv(il_varg("nf"))
	case cs.AArch64CC_VS:
		return il_varg("vf")
	case cs.AArch64CC_VC:
		return il_inv(il_varg("vf"))
	case cs.AArch64CC_HI:
		return il_and(il_varg("cf"), il_inv(il_varg("zf")))
	case cs.AArch64CC_LS:
		return il_or(il_inv(il_varg("cf")), il_varg("zf"))
	case cs.AArch64CC_GE:
		return il_inv(is_less())
	case cs.AArch64CC_LT:
		return is_less()
	case cs.AArch64CC_GT:
		return il_inv(il_or(is_less(), il_varg("zf")))
	case cs.AArch64CC_LE:
		return il_or(is_less(), il_varg("zf"))
	}
	return nil
}

// Lifts an instruction. Returns nil if it is not supported. Capstone has ids
// with the name of an alias, for example AARCH64_INS_NEG and AARCH64_INS_SXTB,
// only for vector instructions.
@(export)
rz_arm_cs_64_il :: proc "c" (handle: ^cs.csh, instruction: ^cs.cs_insn) -> ^il.Effect {
	if instruction.detail == nil {
		return nil
	}
	switch instruction.id {
	case cs.AARCH64_INS_HINT, cs.AARCH64_INS_PRFM, cs.AARCH64_INS_PRFUM:
		return il_nop()
	case cs.AARCH64_INS_ADD,
	     cs.AARCH64_INS_ADDS,
	     cs.AARCH64_INS_ADC,
	     cs.AARCH64_INS_ADCS,
	     cs.AARCH64_INS_SUB,
	     cs.AARCH64_INS_SUBS,
	     cs.AARCH64_INS_SBC,
	     cs.AARCH64_INS_SBCS:
		return armil64_lift_addition(instruction)
	case cs.AARCH64_INS_ADR, cs.AARCH64_INS_ADRP:
		return armil64_write_result(instruction, il_u64(armil64_immediate(instruction, 1)))
	case cs.AARCH64_INS_AND,
	     cs.AARCH64_INS_ANDS,
	     cs.AARCH64_INS_BIC,
	     cs.AARCH64_INS_BICS,
	     cs.AARCH64_INS_EOR,
	     cs.AARCH64_INS_EON,
	     cs.AARCH64_INS_ORN,
	     cs.AARCH64_INS_ORR:
		return armil64_lift_logic(instruction)
	case cs.AARCH64_INS_ASR, cs.AARCH64_INS_LSL, cs.AARCH64_INS_LSR, cs.AARCH64_INS_ROR:
		return armil64_lift_variable_shift(instruction)
	case cs.AARCH64_INS_EXTR:
		return armil64_lift_extract(instruction)
	case cs.AARCH64_INS_BFM:
		return armil64_lift_bitfield_insert(instruction)
	case cs.AARCH64_INS_SBFM, cs.AARCH64_INS_UBFM:
		return armil64_lift_bitfield_move(instruction)
	case cs.AARCH64_INS_CLS:
		return armil64_lift_count_sign_bits(instruction)
	case cs.AARCH64_INS_CLZ:
		return armil64_lift_count_zero_bits(instruction)
	case cs.AARCH64_INS_RBIT:
		return armil64_lift_reverse_bits(instruction)
	case cs.AARCH64_INS_REV:
		return armil64_lift_reverse_bytes(instruction, armil64_register(instruction, 0).bits)
	case cs.AARCH64_INS_REV32:
		return armil64_lift_reverse_bytes(instruction, 32)
	case cs.AARCH64_INS_REV16:
		return armil64_lift_reverse_bytes(instruction, 16)
	case cs.AARCH64_INS_MOVZ:
		return armil64_lift_move(instruction)
	case cs.AARCH64_INS_MOVK:
		return armil64_lift_move_keep(instruction)
	case cs.AARCH64_INS_MOVN:
		return armil64_lift_move_not(instruction)
	case cs.AARCH64_INS_MADD, cs.AARCH64_INS_MSUB:
		return armil64_lift_multiply(instruction)
	case cs.AARCH64_INS_SMADDL, cs.AARCH64_INS_SMSUBL, cs.AARCH64_INS_UMADDL, cs.AARCH64_INS_UMSUBL:
		return armil64_lift_multiply_long(instruction)
	case cs.AARCH64_INS_SMULH, cs.AARCH64_INS_UMULH:
		return armil64_lift_multiply_high(instruction)
	case cs.AARCH64_INS_SDIV, cs.AARCH64_INS_UDIV:
		return armil64_lift_division(instruction)
	case cs.AARCH64_INS_CCMP, cs.AARCH64_INS_CCMN:
		return armil64_lift_conditional_compare(instruction)
	case cs.AARCH64_INS_CSINC, cs.AARCH64_INS_CSINV, cs.AARCH64_INS_CSNEG, cs.AARCH64_INS_CSEL:
		return armil64_lift_conditional_select(instruction)
	case cs.AARCH64_INS_CFINV:
		return il_setg("cf", il_inv(il_varg("cf")))
	case cs.AARCH64_INS_RMIF:
		return armil64_lift_rotate_into_flags(instruction)
	case cs.AARCH64_INS_SETF8:
		return armil64_lift_set_flags(instruction, 8)
	case cs.AARCH64_INS_SETF16:
		return armil64_lift_set_flags(instruction, 16)
	case cs.AARCH64_INS_MSR:
		return armil64_lift_write_system_register(instruction)
	case cs.AARCH64_INS_MRS:
		return armil64_lift_read_system_register(instruction)
	case cs.AARCH64_INS_B,
	     cs.AARCH64_INS_BR,
	     cs.AARCH64_INS_BRAA,
	     cs.AARCH64_INS_BRAAZ,
	     cs.AARCH64_INS_BRAB,
	     cs.AARCH64_INS_BRABZ,
	     cs.AARCH64_INS_RET,
	     cs.AARCH64_INS_RETAA,
	     cs.AARCH64_INS_RETAB:
		return armil64_lift_branch(instruction)
	case cs.AARCH64_INS_BL,
	     cs.AARCH64_INS_BLR,
	     cs.AARCH64_INS_BLRAA,
	     cs.AARCH64_INS_BLRAAZ,
	     cs.AARCH64_INS_BLRAB,
	     cs.AARCH64_INS_BLRABZ:
		return armil64_lift_call(instruction)
	case cs.AARCH64_INS_CBZ, cs.AARCH64_INS_CBNZ:
		return armil64_lift_compare_and_branch(instruction)
	case cs.AARCH64_INS_TBZ, cs.AARCH64_INS_TBNZ:
		return armil64_lift_test_and_branch(instruction)
	case cs.AARCH64_INS_SVC:
		return il_goto("svc")
	case cs.AARCH64_INS_HVC:
		return il_goto("hvc")
	}
	return armil64_lift_memory_access(instruction)
}

@(private = "file")
ignore_call :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
}

// Returns the configuration of the VM, which the caller releases with
// rz_analysis_il_config_free(), or nil if there is not enough memory.
@(export)
rz_arm_cs_64_il_config :: proc "c" (big_endian: c.bool) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(64, big_endian, 64)
	if config == nil {
		return nil
	}
	config.reg_bindings = cast([^]cstring)&bound_registers
	for name in ([2]cstring{"svc", "hvc"}) {
		label := il.rz_il_effect_label_new(name, .Syscall)
		if label != nil {
			label.target.hook = rawptr(il.Vm_Hook(ignore_call))
			rz_analysis_il_config_add_label(config, label)
		}
	}
	return config
}
