// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the branches of AArch64 and of the instructions which access the
// flags directly.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// Bit of NZCV which has the flag V. C, Z and N follow.
@(private = "file")
NZCV_POSITION :: 28

// The flags in the order of their bits
@(rodata, private = "file")
flag_names := [4]cstring{"vf", "cf", "zf", "nf"}

armil64_lift_branch :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	target: ^il.Pure
	if instruction.detail.aarch64.op_count == 0 {
		// A return without an operand
		target = armil64_read(armil64_register_of(cs.AARCH64_REG_LR))
	} else {
		target = armil64_value(instruction, 0, 64)
	}
	if target == nil {
		return nil
	}
	condition := armil64_condition(instruction.detail.aarch64.cc)
	if condition == nil {
		return il_jmp(target)
	}
	return il_branch(condition, il_jmp(target), il_nop())
}

armil64_lift_call :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	target := armil64_value(instruction, 0, 64)
	if target == nil {
		return nil
	}
	set_return_address := il_setg("x30", il_u64(instruction.address + 4))
	operand := armil64_operand(instruction, 0)
	if operand.type == cs.AARCH64_OP_REG && operand.reg == cs.AARCH64_REG_LR {
		// The target is read before the return address replaces it
		return il_seq(il_setl("target", target), set_return_address, il_jmp(il_varl("target")))
	}
	return il_seq(set_return_address, il_jmp(target))
}

armil64_lift_compare_and_branch :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	value, target := armil64_value(instruction, 0), armil64_value(instruction, 1, 64)
	if value == nil || target == nil {
		il.rz_il_op_pure_free(value)
		il.rz_il_op_pure_free(target)
		return nil
	}
	condition := il_is_zero(value)
	if instruction.id == cs.AARCH64_INS_CBNZ {
		condition = il_inv(condition)
	}
	return il_branch(condition, il_jmp(target), nil)
}

armil64_lift_test_and_branch :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	if !armil64_is_immediate(instruction, 1) {
		return nil
	}
	value, target := armil64_values(instruction, 0, 2, 64)
	if value == nil {
		return nil
	}
	is_set := il_lsb(il_shiftr0(value, il_un(6, armil64_immediate(instruction, 1))))
	if instruction.id == cs.AARCH64_INS_TBNZ {
		return il_branch(is_set, il_jmp(target), nil)
	}
	return il_branch(is_set, nil, il_jmp(target))
}

// Sets N and Z to the sign of a value and to whether it is zero.
armil64_set_zn :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg("zf", il_is_zero(value)), il_setg("nf", il_msb(il_dup(value))))
}

// Sets N and Z like armil64_set_zn() and clears C and V.
armil64_set_zn00 :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(armil64_set_zn(value), il_setg("cf", il_false()), il_setg("vf", il_false()))
}

// Sets all flags to the constant in the lowest 4 bits.
armil64_set_nzcv :: proc "contextless" (nzcv: u64) -> ^il.Effect {
	flag :: proc "contextless" (nzcv: u64, bit: uint) -> ^il.Effect {
		is_set := nzcv >> bit & 1 != 0
		return il_setg(flag_names[bit], il_true() if is_set else il_false())
	}
	return il_seq(flag(nzcv, 3), flag(nzcv, 2), flag(nzcv, 1), flag(nzcv, 0))
}

@(private = "file")
is_bit_set :: proc "contextless" (value: ^il.Pure, bits: u32, bit: uint) -> ^il.Pure {
	return il_inv(il_is_zero(il_logand(value, il_un(bits, 1 << bit))))
}

// RMIF: sets the selected flags to the lowest bits of the rotated register.
armil64_lift_rotate_into_flags :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	if !armil64_is_immediate(instruction, 1) || !armil64_is_immediate(instruction, 2) {
		return nil
	}
	value := armil64_value(instruction, 0, 64)
	if value == nil {
		return nil
	}
	distance, selected := armil64_immediate(instruction, 1), armil64_immediate(instruction, 2)
	effect: ^il.Effect
	for bit in uint(0) ..< len(flag_names) {
		if selected >> bit & 1 == 0 {
			continue
		}
		source := value if effect == nil else il_dup(value)
		set := il_setg(flag_names[bit], is_bit_set(source, 64, (bit + uint(distance)) % 64))
		effect = set if effect == nil else il_seq(set, effect)
	}
	if effect == nil {
		il.rz_il_op_pure_free(value)
		return il_nop()
	}
	return effect
}

// SETF8 and SETF16: sets N, Z and V for a value with the given size.
armil64_lift_set_flags :: proc "contextless" (instruction: ^cs.cs_insn, bits: u32) -> ^il.Effect {
	register := armil64_register(instruction, 0)
	if register.bits == 0 {
		return nil
	}
	value := armil64_read(armil64_full_register(register))
	sign := il_msb(il_unsigned(bits, il_dup(value)))
	flags := armil64_set_zn(il_unsigned(bits, il_dup(value)))
	return il_seq(il_setg("vf", il_xor(il_msb(il_unsigned(bits + 1, value)), sign)), flags)
}

@(private = "file")
is_nzcv :: proc "contextless" (operand: cs.cs_aarch64_op) -> bool {
	return operand.type == cs.AARCH64_OP_SYSREG && operand.sysop.reg.sysreg == cs.AARCH64_SYSREG_NZCV
}

armil64_lift_write_system_register :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	if !is_nzcv(armil64_operand(instruction, 0)) {
		return nil
	}
	bits := armil64_register(instruction, 1).bits
	if bits == 0 {
		return nil
	}
	value := armil64_value(instruction, 1)
	return il_seq(
		il_setg("nf", is_bit_set(value, bits, NZCV_POSITION + 3)),
		il_setg("zf", is_bit_set(il_dup(value), bits, NZCV_POSITION + 2)),
		il_setg("cf", is_bit_set(il_dup(value), bits, NZCV_POSITION + 1)),
		il_setg("vf", is_bit_set(il_dup(value), bits, NZCV_POSITION)),
	)
}

armil64_lift_read_system_register :: proc "contextless" (instruction: ^cs.cs_insn) -> ^il.Effect {
	register := armil64_register(instruction, 0)
	if register.bits == 0 || !is_nzcv(armil64_operand(instruction, 1)) {
		return nil
	}
	value: ^il.Pure
	for name, bit in flag_names {
		is_set := il_un(register.bits, 1 << uint(NZCV_POSITION + bit))
		flag := il_ite(il_varg(name), is_set, il_un(register.bits, 0))
		value = flag if value == nil else il_logor(flag, value)
	}
	return armil64_write(register, value)
}
