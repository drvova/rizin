// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Registers, operands and flags in the RzIL of the 32 bit ARM. The IL has the
// core registers and D0-D31: S and Q registers are parts and pairs of the
// latter, and the PC is a constant.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

Armil32_Instruction :: struct {
	raw:       ^cs.cs_insn,
	using arm: ^cs.cs_arm,
	thumb:     bool,
	// If it is of the M-profile
	mclass:    bool,
	// What the PC reads as, which is ahead of the instruction
	pc:        u32,
}

@(rodata, private = "file")
CORE_NAMES := [13]cstring{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12"}

@(rodata, private = "file")
DOUBLE_NAMES := [32]cstring {
	"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10",
	"d11", "d12", "d13", "d14", "d15", "d16", "d17", "d18", "d19", "d20", "d21",
	"d22", "d23", "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31",
}

// Registers

armil32_is_single :: #force_inline proc "contextless" (reg: cs.arm_reg) -> bool {
	return reg >= cs.ARM_REG_S0 && reg <= cs.ARM_REG_S31
}

armil32_is_double :: #force_inline proc "contextless" (reg: cs.arm_reg) -> bool {
	return reg >= cs.ARM_REG_D0 && reg <= cs.ARM_REG_D31
}

armil32_is_quad :: #force_inline proc "contextless" (reg: cs.arm_reg) -> bool {
	return reg >= cs.ARM_REG_Q0 && reg <= cs.ARM_REG_Q15
}

armil32_is_core :: proc "contextless" (reg: cs.arm_reg) -> bool {
	return !armil32_is_single(reg) && !armil32_is_double(reg) && !armil32_is_quad(reg)
}

armil32_register_bits :: proc "contextless" (reg: cs.arm_reg) -> u32 {
	return 128 if armil32_is_quad(reg) else 64 if armil32_is_double(reg) else 32
}

// Returns the variable of a register, or nil if the IL has none.
@(private = "file")
variable_name :: proc "contextless" (reg: cs.arm_reg) -> cstring {
	switch reg {
	case cs.ARM_REG_R0 ..= cs.ARM_REG_R12:
		return CORE_NAMES[reg - cs.ARM_REG_R0]
	case cs.ARM_REG_D0 ..= cs.ARM_REG_D31:
		return DOUBLE_NAMES[reg - cs.ARM_REG_D0]
	case cs.ARM_REG_SP:
		return "sp"
	case cs.ARM_REG_LR:
		return "lr"
	}
	return nil
}

// Returns if the IL has a variable of the register, or of the D registers that
// it is a part of or consists of. The PC has none.
armil32_is_writable :: proc "contextless" (reg: cs.arm_reg) -> bool {
	return !armil32_is_core(reg) || variable_name(reg) != nil
}

// Returns the value of a register other than the PC, or nil.
armil32_read_register :: proc "contextless" (reg: cs.arm_reg) -> ^il.Pure {
	if armil32_is_single(reg) {
		index := reg - cs.ARM_REG_S0
		double := il_varg(DOUBLE_NAMES[index / 2])
		return il_unsigned(32, il_shiftr0(double, il_un(7, 32)) if index % 2 == 1 else double)
	}
	if armil32_is_quad(reg) {
		low := (reg - cs.ARM_REG_Q0) * 2
		return il_append(il_varg(DOUBLE_NAMES[low + 1]), il_varg(DOUBLE_NAMES[low]))
	}
	name := variable_name(reg)
	return il_varg(name) if name != nil else nil
}

// Writes a register which armil32_is_writable().
armil32_write_register :: proc "contextless" (reg: cs.arm_reg, value: ^il.Pure) -> ^il.Effect {
	if armil32_is_single(reg) {
		index := reg - cs.ARM_REG_S0
		is_high := index % 2 == 1
		name := DOUBLE_NAMES[index / 2]
		other_half := il_logand(il_varg(name), il_u64(0xffffffff if is_high else 0xffffffff00000000))
		half := il_unsigned(64, value)
		return il_setg(name, il_logor(other_half, il_shiftl0(half, il_un(6, 32)) if is_high else half))
	}
	if armil32_is_quad(reg) {
		low := (reg - cs.ARM_REG_Q0) * 2
		// The value can depend on both halves of the register
		return il_seq(
			il_setl("q", value),
			il_setg(DOUBLE_NAMES[low], il_unsigned(64, il_varl("q"))),
			il_setg(DOUBLE_NAMES[low + 1], il_unsigned(64, il_shiftr0(il_varl("q"), il_un(8, 64)))),
		)
	}
	return il_setg(variable_name(reg), value)
}

// Operands

armil32_new_instruction :: proc "contextless" (raw: ^cs.cs_insn, thumb, mclass: bool) -> Armil32_Instruction {
	return {
		raw = raw,
		arm = &raw.detail.arm,
		thumb = thumb,
		mclass = mclass,
		pc = u32(raw.address) + (4 if thumb else 8),
	}
}

// Returns whether the text of the operands has a part, for what the details of
// Capstone do not have.
armil32_has_text :: proc "contextless" (i: ^Armil32_Instruction, part: string) -> bool {
	text := string(cstring(&i.raw.op_str[0]))
	for start in 0 ..= len(text) - len(part) {
		if text[start:][:len(part)] == part {
			return true
		}
	}
	return false
}

armil32_is_register :: #force_inline proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return i.operands[n].type == cs.ARM_OP_REG
}

// Also returns true for a floating-point number.
armil32_is_immediate :: #force_inline proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return i.operands[n].type == cs.ARM_OP_IMM || i.operands[n].type == cs.ARM_OP_FP
}

armil32_is_memory :: #force_inline proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return i.operands[n].type == cs.ARM_OP_MEM
}

// Returns the register of a register operand.
armil32_register :: #force_inline proc "contextless" (i: ^Armil32_Instruction, n: int) -> cs.arm_reg {
	return cs.arm_reg(i.operands[n].reg)
}

armil32_is_pc :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return armil32_is_register(i, n) && armil32_register(i, n) == cs.ARM_REG_PC
}

// Returns if the operand is a register that can be written, which the PC is not.
armil32_is_target :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> bool {
	return armil32_is_register(i, n) && armil32_is_writable(armil32_register(i, n))
}

armil32_read_any :: proc "contextless" (i: ^Armil32_Instruction, reg: cs.arm_reg) -> ^il.Pure {
	return il_u32(u64(i.pc)) if reg == cs.ARM_REG_PC else armil32_read_register(reg)
}

// Writes the register operand n, which must be armil32_is_target().
armil32_write :: proc "contextless" (i: ^Armil32_Instruction, n: int, value: ^il.Pure) -> ^il.Effect {
	return armil32_write_register(armil32_register(i, n), value)
}

// The PC rounded down to a word, as it is the base of an address.
armil32_aligned_pc :: proc "contextless" (i: ^Armil32_Instruction) -> u32 {
	return i.pc &~ 3
}

// How far to shift
Armil32_Distance :: union {
	// A constant, up to 32
	u32,
	// The low 8 bits of a value, usually of a register
	^il.Pure,
}

@(private = "file")
distance_value :: proc "contextless" (distance: Armil32_Distance) -> ^il.Pure {
	switch d in distance {
	case u32:
		return il_un(5 if d < 32 else 6, u64(d))
	case ^il.Pure:
		return il_unsigned(8, d)
	}
	return nil
}

// Shifts a value and returns the carry of it as well, nil if it stays or if it
// is not wanted. Without a distance the value stays, except for RRX. Owns the
// value and the distance.
armil32_shift :: proc "contextless" (
	value: ^il.Pure,
	type: cs.arm_shifter,
	distance: Armil32_Distance,
	wants_carry: bool,
) -> (
	result, carry: ^il.Pure,
) {
	carry_bit :: proc "contextless" () -> ^il.Pure {
		return il_ite(il_varg("cf"), il_un(1, 1), il_un(1, 0))
	}
	if type == cs.ARM_SFT_RRX {
		carry = il_lsb(il_dup(value)) if wants_carry else nil
		return il_shiftr(il_varg("cf"), value, il_un(5, 1)), carry
	}
	if distance == nil {
		return value, nil
	}
	by: ^il.Pure
	switch type {
	case cs.ARM_SFT_ASR, cs.ARM_SFT_ASR_REG:
		by = distance_value(distance)
		if wants_carry {
			carry = il_lsb(il_shiftra(il_append(il_dup(value), carry_bit()), il_dup(by)))
		}
		return il_shiftra(value, by), carry
	case cs.ARM_SFT_LSL, cs.ARM_SFT_LSL_REG:
		by = distance_value(distance)
		if wants_carry {
			carry = il_msb(il_shiftl0(il_append(carry_bit(), il_dup(value)), il_dup(by)))
		}
		return il_shiftl0(value, by), carry
	case cs.ARM_SFT_LSR, cs.ARM_SFT_LSR_REG:
		by = distance_value(distance)
		if wants_carry {
			carry = il_lsb(il_shiftr0(il_append(il_dup(value), carry_bit()), il_dup(by)))
		}
		return il_shiftr0(value, by), carry
	case cs.ARM_SFT_ROR, cs.ARM_SFT_ROR_REG:
		is_zero: ^il.Pure
		switch d in distance {
		case u32:
			by = distance_value(distance)
			is_zero = il_is_zero(il_dup(by)) if wants_carry else nil
		case ^il.Pure:
			// It rotates by the distance modulo 32, but only one of 0 keeps the carry, not 32, 64, ...
			is_zero = il_is_zero(il_unsigned(8, il_dup(d))) if wants_carry else nil
			by = il_unsigned(5, d)
		}
		if wants_carry {
			carry = il_ite(is_zero, il_varg("cf"), il_msb(il_shiftl0(il_dup(value), il_neg(il_dup(by)))))
		}
		return il_logor(il_shiftr0(value, by), il_shiftl0(il_dup(value), il_neg(il_dup(by)))), carry
	}
	if register, ok := distance.(^il.Pure); ok {
		il.rz_il_op_pure_free(register)
	}
	return value, nil
}

@(private = "file")
is_register_shift :: proc "contextless" (type: cs.arm_shifter) -> bool {
	switch type {
	case cs.ARM_SFT_ASR_REG, cs.ARM_SFT_LSL_REG, cs.ARM_SFT_LSR_REG, cs.ARM_SFT_ROR_REG:
		return true
	}
	return false
}

// Adds the index of a memory operand to an address, which it owns. Returns nil
// for the PC as index, which is unpredictable.
@(private = "file")
add_index :: proc "contextless" (address: ^il.Pure, operand: ^cs.cs_arm_op) -> ^il.Pure {
	if operand.mem.index == cs.ARM_REG_INVALID {
		return address
	}
	index := armil32_read_register(operand.mem.index)
	if index == nil {
		il.rz_il_op_pure_free(address)
		return nil
	}
	index, _ = armil32_shift(index, operand.shift.type, operand.shift.value, false)
	// Capstone does not set subtracted for all addressing modes with a shifted index
	if operand.subtracted || operand.mem.scale == -1 {
		return il_sub(address, index)
	}
	return il_add(address, index)
}

@(private = "file")
displacement :: proc "contextless" (operand: ^cs.cs_arm_op) -> i32 {
	return -operand.mem.disp if operand.subtracted else operand.mem.disp
}

// Returns an immediate operand, and the carry it gives to an instruction that
// sets the flags, nil if the carry stays.
@(private = "file")
immediate_carry :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> (value: u32, carry: Maybe(bool)) {
	value = u32(i.operands[n].imm)
	rotation: u32
	if i.operands[n].shift.type == cs.ARM_SFT_INVALID && n + 1 < int(i.op_count) && armil32_is_immediate(i, n + 1) {
		// Capstone gives "movs r0, 0, 2" its rotation as another operand
		rotation = u32(i.operands[n + 1].imm) & 31
		value = value >> rotation | value << (32 - rotation)
	}
	// The carry is the highest bit if the encoding has a rotation. That is so
	// for a value of more than 8 bits, except for those of Thumb which repeat a
	// byte in both halves.
	is_repeated := i.thumb && value >> 16 == value & 0xffff
	if rotation != 0 || (value > 0xff && !is_repeated) {
		carry = value >> 31 == 1
	}
	return
}

armil32_immediate :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> u32 {
	return u32(i.operands[n].imm)
}

// Returns the value of an operand, with the carry of its shift or rotation, nil
// if the carry stays or is not wanted. The value of a memory operand is its
// address. Returns nil if the IL does not have the operand.
armil32_operand_carry :: proc "contextless" (i: ^Armil32_Instruction, n: int, wants_carry: bool) -> (value, carry: ^il.Pure) {
	operand := &i.operands[n]
	switch operand.type {
	case cs.ARM_OP_REG:
		value = armil32_read_any(i, armil32_register(i, n))
		if value == nil {
			return
		}
		distance: Armil32_Distance = operand.shift.value
		if is_register_shift(operand.shift.type) {
			register := armil32_read_any(i, operand.shift.value)
			distance = register if register != nil else nil
		}
		return armil32_shift(value, operand.shift.type, distance, wants_carry)
	case cs.ARM_OP_IMM:
		number, new_carry := immediate_carry(i, n)
		if is_set, changes := new_carry.?; changes && wants_carry {
			carry = il_true() if is_set else il_false()
		}
		return il_u32(u64(number)), carry
	case cs.ARM_OP_MEM:
		value = armil32_read_any(i, operand.mem.base)
		if value == nil {
			return
		}
		offset := displacement(operand)
		if offset > 0 {
			value = il_add(value, il_u32(u64(offset)))
		} else if offset < 0 {
			value = il_sub(value, il_u32(u64(-offset)))
		}
		return add_index(value, operand), nil
	}
	return nil, nil
}

// Returns the value of an operand like armil32_operand_carry().
armil32_operand :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> ^il.Pure {
	value, _ := armil32_operand_carry(i, n, false)
	return value
}

// Returns the values of count operands from first on, or none of them if the IL
// does not have one.
armil32_operands :: proc "contextless" (i: ^Armil32_Instruction, first: int, $count: int) -> (values: [count]^il.Pure, ok: bool) {
	ok = true
	for &value, n in values {
		value = armil32_operand(i, first + n)
		ok &= value != nil
	}
	if !ok {
		for &value in values {
			il.rz_il_op_pure_free(value)
			value = nil
		}
	}
	return
}

// Returns the two sources of an instruction whose target can also be the first one.
armil32_sources :: proc "contextless" (i: ^Armil32_Instruction) -> (a, b: ^il.Pure, ok: bool) {
	values: [2]^il.Pure
	values, ok = armil32_operands(i, 1 if i.op_count > 2 else 0, 2)
	return values[0], values[1], ok
}

// Returns the address of a load, which aligns the PC as its base, or nil.
armil32_load_address :: proc "contextless" (i: ^Armil32_Instruction, n: int) -> ^il.Pure {
	operand := &i.operands[n]
	if operand.mem.base != cs.ARM_REG_PC {
		return armil32_operand(i, n)
	}
	return add_index(il_u32(u64(armil32_aligned_pc(i) + u32(displacement(operand)))), operand)
}

// Flags and jumps

// Sets Z and N. Owns the value.
armil32_set_zn :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg("zf", il_is_zero(value)), il_setg("nf", il_msb(il_dup(value))))
}

// Returns bit n of a value, which it owns.
armil32_test_bit :: proc "contextless" (value: ^il.Pure, n: uint) -> ^il.Pure {
	return il_inv(il_is_zero(il_logand(value, il_u32(1 << n))))
}

// Sets the flags, GE or both from a value of the CPSR, which it owns.
armil32_set_psr :: proc "contextless" (value: ^il.Pure, fields: Arm_Psr_Fields) -> ^il.Effect {
	flags: ^il.Effect
	if .Flags in fields {
		flags = il_seq(
			il_setg("nf", armil32_test_bit(value, 31)),
			il_setg("zf", armil32_test_bit(il_dup(value), 30)),
			il_setg("cf", armil32_test_bit(il_dup(value), 29)),
			il_setg("vf", armil32_test_bit(il_dup(value), 28)),
			il_setg("qf", armil32_test_bit(il_dup(value), 27)),
		)
	}
	if .Status not_in fields {
		return flags
	}
	source := il_dup(value) if flags != nil else value
	ge := il_setg("gef", il_unsigned(4, il_shiftr0(source, il_un(5, 16))))
	return il_seq(ge, flags) if flags != nil else ge
}

// BXWritePC(): jumps to an address, which it owns. Its bit 0 selects the
// instruction set and is not part of the PC. LoadWritePC() and ALUWritePC() set
// the same PC as of Armv7 and in Thumb. The IL has no instruction set state, so
// it stays as it is.
armil32_jump :: proc "contextless" (address: ^il.Pure) -> ^il.Effect {
	return il_jmp(il_logand(address, il_u32(0xfffffffe)))
}

// Writes the result of a logical operation to the operand 0, which can be the
// PC, and sets the flags if the instruction does. A carry of nil stays. Owns the
// result and the carry.
armil32_write_logical :: proc "contextless" (i: ^Armil32_Instruction, result, carry: ^il.Pure) -> ^il.Effect {
	if armil32_register(i, 0) == cs.ARM_REG_PC {
		if i.update_flags {
			// ALUExceptionReturn()
			il.rz_il_op_pure_free(result)
			il.rz_il_op_pure_free(carry)
			return nil
		}
		return armil32_jump(result)
	}
	write := armil32_write(i, 0, result)
	if !i.update_flags {
		return write
	}
	zn := armil32_set_zn(armil32_read_register(armil32_register(i, 0)))
	if carry == nil {
		return il_seq(write, zn)
	}
	// The carry can depend on the old value of the register and the result on the old carry
	return il_seq(il_setl("cf_tmp", carry), write, il_setg("cf", il_varl("cf_tmp")), zn)
}

// Whether the instruction is a member of a group of Capstone.
@(export)
rz_arm_cs_is_group_member :: proc "c" (instruction: ^cs.cs_insn, group: cs.arm_insn_group) -> bool {
	if !util.precondition(instruction != nil && instruction.detail != nil) {
		return false
	}
	for member in instruction.detail.groups {
		if member == 0 {
			return false
		}
		if u32(member) == group {
			return true
		}
	}
	return false
}
