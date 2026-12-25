// SPDX-FileCopyrightText: 2024 Mostafa Mahmoud <ubermenchun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the MSP430.
//
// PC is no variable of the RzIL: it is read as a constant, and written by a jump.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// The value is the number of the bit in SR.
@(private = "file")
Flag :: enum u8 {
	Carry    = 0,
	Zero     = 1,
	Negative = 2,
	Overflow = 8,
}

@(private = "file")
flag_mask :: #force_inline proc "contextless" (flag: Flag) -> u64 {
	return 1 << u64(flag)
}

@(private = "file")
register :: proc "contextless" (index: u8) -> ^il.Pure {
	return il_varg(MSP430_REGISTERS[index & 0xf])
}

@(private = "file")
set_register :: proc "contextless" (index: u8, value: ^il.Pure) -> ^il.Effect {
	return il_setg(MSP430_REGISTERS[index & 0xf], value)
}

// In bits, of the operands. SXT reads a byte, but writes a word.
@(private = "file")
read_width :: proc "contextless" (instruction: ^Msp430_Instruction) -> u32 {
	return 8 if instruction.is_byte || instruction.operation == .Sxt else 16
}

@(private = "file")
address_of :: proc "contextless" (operand: ^Msp430_Operand, pc: u64) -> ^il.Pure {
	switch operand.mode {
	case .Indexed:
		return il_add(il_u16(u64(operand.value)), register(operand.register))
	case .Symbolic:
		return il_u16(u64(operand.value) + pc + u64(operand.offset))
	case .Absolute:
		return il_u16(u64(operand.value))
	case .Indirect:
		return il_u16(pc + 2) if operand.register == MSP430_PC else register(operand.register)
	case .Autoincrement:
		// Set by msp430_lift(), which has incremented the register already
		return il_varl("autoinc_address")
	case .Register, .Immediate, .Constant:
	}
	util.warn_if_reached()
	return nil
}

@(private = "file")
value_of :: proc "contextless" (instruction: ^Msp430_Instruction, operand: ^Msp430_Operand, pc: u64) -> ^il.Pure {
	width := read_width(instruction)
	#partial switch operand.mode {
	case .Register:
		value := il_u16(pc + 2) if operand.register == MSP430_PC else register(operand.register)
		return value if width == 16 else il_cast(width, il_false(), value)
	case .Immediate, .Constant:
		return il_un(width, u64(operand.value))
	}
	return il_loadw(width, address_of(operand, pc))
}

// This has to be the last effect of an instruction, because it jumps if the
// destination is PC.
@(private = "file")
set_destination :: proc "contextless" (instruction: ^Msp430_Instruction, value: ^il.Pure, pc: u64) -> ^il.Effect {
	destination := &instruction.destination
	#partial switch destination.mode {
	case .Immediate, .Constant:
		// The result of an instruction with one operand is lost
		il.rz_il_op_pure_free(value)
		return il_nop()
	case .Register:
		// The operations on bytes clear the upper one of a register
		word := il_unsigned(16, value) if instruction.is_byte else value
		if destination.register == MSP430_PC {
			return il_jmp(word)
		}
		return set_register(destination.register, word)
	}
	address := address_of(destination, pc)
	return il_store(address, value) if instruction.is_byte else il_storew(address, value)
}

// SR with the flags as zeros.
@(private = "file")
cleared_flags :: proc "contextless" (status: ^il.Pure) -> ^il.Pure {
	return il_logand(status, il_u16(0xfef8))
}

@(private = "file")
flag_bit :: proc "contextless" (flag: Flag, condition: ^il.Pure) -> ^il.Pure {
	bit := il_bool_to_bv(condition, 16)
	return bit if flag == .Carry else il_shiftl0(bit, il_u8(u64(flag)))
}

@(private = "file")
add_flag :: proc "contextless" (status: ^il.Pure, flag: Flag, condition: ^il.Pure) -> ^il.Pure {
	return il_logor(status, flag_bit(flag, condition))
}

@(private = "file")
add_sign_and_zero :: proc "contextless" (status: ^il.Pure, result: cstring) -> ^il.Pure {
	with_zero := add_flag(status, .Zero, il_is_zero(il_varl(result)))
	return add_flag(with_zero, .Negative, il_msb(il_varl(result)))
}

// The carry of the addition of two numbers and a carry is set if both sign bits
// are set, or if one is and the one of the result is not.
@(private = "file")
addition_carry :: proc "contextless" (a, b, result: cstring) -> ^il.Pure {
	both := il_and(il_msb(il_varl(a)), il_msb(il_varl(b)))
	only_a := il_and(il_inv(il_msb(il_varl(result))), il_msb(il_varl(a)))
	only_b := il_and(il_msb(il_varl(b)), il_inv(il_msb(il_varl(result))))
	return il_or(il_or(both, only_a), only_b)
}

// The operands have the same sign, and the result has the other one.
@(private = "file")
addition_overflow :: proc "contextless" (a, b, result: cstring) -> ^il.Pure {
	is_same := il_inv(il_xor(il_msb(il_varl(a)), il_msb(il_varl(b))))
	return il_and(is_same, il_xor(il_msb(il_varl(result)), il_msb(il_varl(a))))
}

@(private = "file")
set_addition_flags :: proc "contextless" (a, b, result: cstring) -> ^il.Effect {
	status := add_sign_and_zero(cleared_flags(register(MSP430_SR)), result)
	status = add_flag(status, .Carry, addition_carry(a, b, result))
	status = add_flag(status, .Overflow, addition_overflow(a, b, result))
	return set_register(MSP430_SR, status)
}

// The carry of the logical operations is the opposite of the zero flag.
@(private = "file")
logical_flags :: proc "contextless" () -> ^il.Pure {
	status := add_sign_and_zero(cleared_flags(register(MSP430_SR)), "result")
	return add_flag(status, .Carry, il_inv(il_is_zero(il_varl("result"))))
}

@(private = "file")
is_carry_clear :: proc "contextless" () -> ^il.Pure {
	return il_is_zero(il_logand(register(MSP430_SR), il_u16(flag_mask(.Carry))))
}

@(private = "file")
lift_call :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	return il_seq(
		// The operand is read before SP changes
		il_setl("target", value_of(instruction, &instruction.destination, pc)),
		set_register(MSP430_SP, il_sub(register(MSP430_SP), il_u16(2))),
		il_storew(register(MSP430_SP), il_add(il_u16(pc), il_u16(u64(instruction.size)))),
		il_jmp(il_varl("target")),
	)
}

// Rotate to the right through the carry flag.
@(private = "file")
lift_rrc :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	status := add_sign_and_zero(cleared_flags(il_varl("old_sr")), "result")
	status = add_flag(status, .Overflow, il_and(il_inv(il_msb(il_varl("operand"))), il_varl("old_carry")))
	status = add_flag(status, .Carry, il_lsb(il_varl("operand")))
	return il_seq(
		il_setl("old_sr", register(MSP430_SR)),
		il_setl("old_carry", il_lsb(il_varl("old_sr"))),
		il_setl("operand", value_of(instruction, &instruction.destination, pc)),
		il_setl("result", il_shiftr(il_varl("old_carry"), il_varl("operand"), il_u8(1))),
		set_register(MSP430_SR, status),
		set_destination(instruction, il_varl("result"), pc),
	)
}

// Exchange the bytes of a word.
@(private = "file")
lift_swpb :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	destination := &instruction.destination
	low, high: ^il.Pure
	#partial switch destination.mode {
	case .Immediate, .Constant:
		// The result is lost
		return il_nop()
	case .Register:
		low = il_cast(8, il_false(), value_of(instruction, destination, pc))
		high = il_cast(8, il_false(), il_shiftr0(value_of(instruction, destination, pc), il_u8(8)))
	case:
		low = il_load(address_of(destination, pc))
		high = il_load(il_add(address_of(destination, pc), il_u16(1)))
	}
	return set_destination(instruction, il_append(low, high), pc)
}

@(private = "file")
lift_push :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	value := value_of(instruction, &instruction.destination, pc)
	return il_seq(
		set_register(MSP430_SP, il_sub(register(MSP430_SP), il_u16(2))),
		il_store(register(MSP430_SP), value) if instruction.is_byte else il_storew(register(MSP430_SP), value),
	)
}

@(private = "file")
lift_pop :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	return il_seq(
		il_setl("source", il_load(register(MSP430_SP)) if instruction.is_byte else il_loadw(16, register(MSP430_SP))),
		set_register(MSP430_SP, il_add(register(MSP430_SP), il_u16(2))),
		set_destination(instruction, il_varl("source"), pc),
	)
}

@(private = "file")
lift_return :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setl("return_address", il_loadw(16, register(MSP430_SP))),
		set_register(MSP430_SP, il_add(register(MSP430_SP), il_u16(2))),
		il_jmp(il_varl("return_address")),
	)
}

// ADD, AND and XOR.
@(private = "file")
lift_operation :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	a, b := il_varl("source"), il_varl("old_destination")
	result: ^il.Pure
	flags: ^il.Effect
	#partial switch instruction.operation {
	case .Add:
		result = il_add(a, b)
		flags = set_addition_flags("source", "old_destination", "result")
	case .And:
		result = il_logand(a, b)
		flags = set_register(MSP430_SR, logical_flags())
	case:
		result = il_logxor(a, b)
		both_negative := il_and(il_msb(il_varl("source")), il_msb(il_varl("old_destination")))
		flags = set_register(MSP430_SR, add_flag(logical_flags(), .Overflow, both_negative))
	}
	return il_seq(
		il_setl("old_destination", value_of(instruction, &instruction.destination, pc)),
		il_setl("source", value_of(instruction, &instruction.source, pc)),
		il_setl("result", result),
		flags,
		set_destination(instruction, il_varl("result"), pc),
	)
}

// SUB and CMP: a - b is a + ~b + 1, whose carry and overflow are the ones of an addition.
@(private = "file")
lift_subtraction :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	one := il_un(read_width(instruction), 1)
	flags := set_addition_flags("op0", "op1", "result")
	if instruction.operation == .Sub {
		flags = il_seq(flags, set_destination(instruction, il_varl("result"), pc))
	}
	return il_seq(
		il_setl("op0", il_lognot(value_of(instruction, &instruction.source, pc))),
		il_setl("op1", value_of(instruction, &instruction.destination, pc)),
		il_setl("result", il_add(il_add(il_varl("op0"), il_varl("op1")), one)),
		flags,
	)
}

// Add 1 or -1 to the destination.
@(private = "file")
lift_step :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	width := read_width(instruction)
	highest: u64 = 1 << (width - 1)
	one := il_un(width, 1)
	negative := il_msb(il_varl("result"))
	cleared := cleared_flags(register(MSP430_SR))
	result, status: ^il.Pure
	overflow: u64
	if instruction.operation == .Inc {
		result = il_add(one, il_varl("old_destination"))
		is_highest := il_eq(il_varl("old_destination"), il_un(width, highest * 2 - 1))
		zero_and_carry := il_ite(is_highest, il_u16(flag_mask(.Zero) | flag_mask(.Carry)), il_u16(0))
		status = il_logor(zero_and_carry, add_flag(cleared, .Negative, negative))
		overflow = highest - 1
	} else {
		result = il_sub(il_varl("old_destination"), one)
		status = il_logor(flag_bit(.Negative, negative), cleared)
		status = add_flag(status, .Carry, il_inv(il_eq(il_varl("old_destination"), il_un(width, 0))))
		status = add_flag(status, .Zero, il_eq(il_varl("old_destination"), il_un(width, 1)))
		overflow = highest
	}
	status = add_flag(status, .Overflow, il_eq(il_varl("old_destination"), il_un(width, overflow)))
	return il_seq(
		il_setl("old_destination", value_of(instruction, &instruction.destination, pc)),
		il_setl("result", result),
		set_register(MSP430_SR, status),
		set_destination(instruction, il_varl("result"), pc),
	)
}

@(private = "file")
lift_test :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	status := il_logor(cleared_flags(register(MSP430_SR)), il_u16(flag_mask(.Carry)))
	return il_seq(
		il_setl("operand", value_of(instruction, &instruction.destination, pc)),
		set_register(MSP430_SR, add_sign_and_zero(status, "operand")),
	)
}

@(private = "file")
lift_inversion :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	status := cleared_flags(register(MSP430_SR))
	status = add_flag(status, .Overflow, il_msb(il_varl("old_destination")))
	status = add_flag(status, .Carry, il_inv(il_is_zero(il_varl("result"))))
	return il_seq(
		il_setl("old_destination", value_of(instruction, &instruction.destination, pc)),
		il_setl("result", il_lognot(il_varl("old_destination"))),
		set_register(MSP430_SR, add_sign_and_zero(status, "result")),
		set_destination(instruction, il_varl("result"), pc),
	)
}

// Add the carry and a constant to the destination: 0 for ADC, -1 for SBC.
@(private = "file")
lift_carry :: proc "contextless" (instruction: ^Msp430_Instruction, constant: u16, pc: u64) -> ^il.Effect {
	width := read_width(instruction)
	sum := il_add(il_varl("source"), il_varl("old_destination"))
	return il_seq(
		il_setl("old_destination", value_of(instruction, &instruction.destination, pc)),
		il_setl("source", il_un(width, u64(constant))),
		il_setl("result", il_add(sum, il_bool_to_bv(il_inv(is_carry_clear()), width))),
		set_addition_flags("source", "old_destination", "result"),
		set_destination(instruction, il_varl("result"), pc),
	)
}

// Add 1 to the decimal digits of the operand from the given one on: the lower
// ones were 9, and become 0.
@(private = "file")
increment_digits :: proc "contextless" (width, digit: u32) -> ^il.Effect {
	if digit * 4 == width {
		return il_setl("result", il_un(width, 0))
	}
	shift := digit * 4
	nine: u64 = 9 << shift
	incremented := il_add(il_varl("operand"), il_un(width, 1 << shift))
	if digit > 0 {
		incremented = il_logand(incremented, il_un(width, 0xffff << shift))
	}
	return il_branch(
		il_eq(il_logand(il_varl("operand"), il_un(width, nine)), il_un(width, nine)),
		increment_digits(width, digit + 1),
		il_setl("result", incremented),
	)
}

// Add the carry to a decimal number. The result is undefined if a digit is
// larger than 9, so each one is either 9 or less than it.
@(private = "file")
lift_dadc :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	status := add_sign_and_zero(cleared_flags(register(MSP430_SR)), "result")
	// The carry is set if all digits overflowed
	status = add_flag(
		status,
		.Carry,
		il_and(il_inv(il_is_zero(il_varl("operand"))), il_is_zero(il_varl("result"))),
	)
	return il_seq(
		il_setl("operand", value_of(instruction, &instruction.destination, pc)),
		il_branch(
			is_carry_clear(),
			il_setl("result", il_varl("operand")),
			increment_digits(read_width(instruction), 0),
		),
		set_register(MSP430_SR, status),
		set_destination(instruction, il_varl("result"), pc),
	)
}

@(private = "file")
lift_jump :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	jump := il_jmp(il_add(il_u16(pc), il_s16(i64(instruction.displacement))))
	if instruction.condition == .Always {
		return jump
	}
	status := register(MSP430_SR)
	switch instruction.condition {
	case .Not_Zero:
		return il_branch(il_is_zero(il_logand(status, il_u16(flag_mask(.Zero)))), jump, il_nop())
	case .Zero:
		return il_branch(il_is_zero(il_logand(status, il_u16(flag_mask(.Zero)))), il_nop(), jump)
	case .No_Carry:
		return il_branch(il_is_zero(il_logand(status, il_u16(flag_mask(.Carry)))), jump, il_nop())
	case .Carry:
		return il_branch(il_is_zero(il_logand(status, il_u16(flag_mask(.Carry)))), il_nop(), jump)
	case .Negative:
		mask := flag_mask(.Negative)
		return il_branch(il_eq(il_logand(status, il_u16(mask)), il_u16(mask)), jump, il_nop())
	case .Greater_Equal, .Less, .Always:
	}
	// The flags are equal
	mask := flag_mask(.Negative) | flag_mask(.Overflow)
	flags := il_logand(status, il_u16(mask))
	is_greater_equal := il_or(il_is_zero(flags), il_eq(il_dup(flags), il_u16(mask)))
	if instruction.condition == .Less {
		return il_branch(is_greater_equal, il_nop(), jump)
	}
	return il_branch(is_greater_equal, jump, il_nop())
}

@(private = "file")
set_status_bit :: proc "contextless" (flag: Flag) -> ^il.Effect {
	return set_register(MSP430_SR, il_logor(register(MSP430_SR), il_u16(flag_mask(flag))))
}

@(private = "file")
clear_status_bit :: proc "contextless" (flag: Flag) -> ^il.Effect {
	return set_register(MSP430_SR, il_logand(register(MSP430_SR), il_u16(~flag_mask(flag))))
}

@(private = "file")
lift_effect :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	source, destination := &instruction.source, &instruction.destination
	switch instruction.operation {
	case .Jump:
		return lift_jump(instruction, pc)
	case .Rrc:
		return lift_rrc(instruction, pc)
	case .Swpb:
		return lift_swpb(instruction, pc)
	case .Sxt:
		return il_seq(
			il_setl("result", il_signed(16, value_of(instruction, destination, pc))),
			set_register(MSP430_SR, logical_flags()),
			set_destination(instruction, il_varl("result"), pc),
		)
	case .Push:
		return lift_push(instruction, pc)
	case .Call:
		return lift_call(instruction, pc)
	case .Mov:
		return set_destination(instruction, value_of(instruction, source, pc), pc)
	case .Add, .And, .Xor:
		return lift_operation(instruction, pc)
	case .Sub, .Cmp:
		return lift_subtraction(instruction, pc)
	case .Bit:
		result := il_logand(value_of(instruction, source, pc), value_of(instruction, destination, pc))
		return il_seq(il_setl("result", result), set_register(MSP430_SR, logical_flags()))
	case .Bic:
		result := il_logand(il_lognot(value_of(instruction, source, pc)), value_of(instruction, destination, pc))
		return set_destination(instruction, result, pc)
	case .Bis:
		result := il_logor(value_of(instruction, source, pc), value_of(instruction, destination, pc))
		return set_destination(instruction, result, pc)
	case .Adc:
		return lift_carry(instruction, 0, pc)
	case .Sbc:
		return lift_carry(instruction, 0xffff, pc)
	case .Br:
		return il_jmp(value_of(instruction, source, pc))
	case .Clr:
		return set_destination(instruction, il_un(read_width(instruction), 0), pc)
	case .Dadc:
		return lift_dadc(instruction, pc)
	case .Inc, .Dec:
		return lift_step(instruction, pc)
	case .Inv:
		return lift_inversion(instruction, pc)
	case .Nop:
		return il_nop()
	case .Pop:
		return lift_pop(instruction, pc)
	case .Ret:
		return lift_return()
	case .Tst:
		return lift_test(instruction, pc)
	case .Setc:
		return set_status_bit(.Carry)
	case .Setn:
		return set_status_bit(.Negative)
	case .Setz:
		return set_status_bit(.Zero)
	case .Clrn:
		return clear_status_bit(.Negative)
	case .Clrz:
		return clear_status_bit(.Zero)
	case .Rra, .Reti, .Addc, .Subc, .Dadd, .Decd, .Dint, .Eint, .Incd, .Rla, .Rlc:
		util.rz_log(#procedure, #file, #line, .Info, nil, "IL instruction not implemented.\n")
	case .Invalid:
		util.warn_if_reached()
	}
	return nil
}

// nil if the lifting of the instruction is not supported.
msp430_lift :: proc "contextless" (instruction: ^Msp430_Instruction, pc: u64) -> ^il.Effect {
	effect := lift_effect(instruction, pc)
	if effect == nil || instruction.operation == .Pop || instruction.operation == .Ret {
		return effect
	}
	index: u8
	switch {
	case instruction.source.mode == .Autoincrement:
		index = instruction.source.register
	case instruction.destination.mode == .Autoincrement:
		index = instruction.destination.register
	case:
		return effect
	}
	// SP is always aligned
	increment: u64 = 1 if instruction.is_byte && index != MSP430_SP else 2
	return il_seq(
		il_setl("autoinc_address", register(index)),
		set_register(index, il_add(register(index), il_u16(increment))),
		effect,
	)
}

msp430_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	return rz_analysis_il_config_new(16, false, 16)
}
