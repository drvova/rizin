// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of MIPS. The instruction in a delay slot is lifted as if it were
// executed after the branch, and traps do nothing.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// In bits.
@(private = "file")
BYTE :: 8
@(private = "file")
HALF :: 16
@(private = "file")
WORD :: 32
@(private = "file")
DOUBLE :: 64

@(private = "file")
LO :: "lo"
@(private = "file")
HI :: "hi"

// The size of the instruction in the delay slot in bytes.
@(private = "file")
DELAY_SLOT :: 4
@(private = "file")
NO_DELAY_SLOT :: 0

// Operands

@(private = "file")
number :: #force_inline proc "contextless" (i: ^Mips_Instruction, value: u64) -> ^il.Pure {
	return il_un(i.gpr_size, value)
}

mips_il_register :: proc "contextless" (i: ^Mips_Instruction, index: int) -> ^il.Pure {
	if mips_is_zero_register(i, index) {
		return il_sn(i.gpr_size, 0)
	}
	return il_varg(mips_register_name(i, index))
}

// The low bits of a register.
@(private = "file")
register_low :: proc "contextless" (i: ^Mips_Instruction, index: int, size: u32) -> ^il.Pure {
	if mips_is_zero_register(i, index) {
		return il_sn(min(size, i.gpr_size), 0)
	}
	value := il_varg(mips_register_name(i, index))
	return il_unsigned(size, value) if size < i.gpr_size else value
}

@(private = "file")
immediate :: #force_inline proc "contextless" (i: ^Mips_Instruction, index: int) -> ^il.Pure {
	return number(i, u64(mips_immediate(i, index)))
}

// Capstone does not extend the sign of some operands.
@(private = "file")
signed_immediate :: #force_inline proc "contextless" (i: ^Mips_Instruction, index: int) -> i64 {
	return i64(i16(mips_immediate(i, index)))
}

// The address of the memory operand, which is always the second one.
@(private = "file")
memory_address :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Pure {
	memory := &mips_operand(i, 1).mem
	base := il_varg(cs.cs_reg_name(i.handle, memory.base))
	return il_add(base, il_sn(i.gpr_size, i64(memory.disp)))
}

// The address given by the offset in the second operand, relative to the address
// of the instruction, which is aligned to size bits.
@(private = "file")
pc_relative :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> u64 {
	return (i.address &~ u64(size / 8 - 1)) + u64(mips_immediate(i, 1))
}

// Results

@(private = "file")
set_register :: proc "contextless" (i: ^Mips_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_setg(mips_register_name(i, 0), value)
}

// The instructions which work on words extend the sign of the result.
@(private = "file")
extend :: proc "contextless" (i: ^Mips_Instruction, value: ^il.Pure, size: u32) -> ^il.Pure {
	return il_signed(i.gpr_size, value) if size < i.gpr_size else value
}

@(private = "file")
set_result :: proc "contextless" (i: ^Mips_Instruction, value: ^il.Pure, size: u32) -> ^il.Effect {
	return set_register(i, extend(i, value, size))
}

@(private = "file")
set_hi_lo :: proc "contextless" (hi, lo: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg(HI, hi), il_setg(LO, lo))
}

// Sets HI and LO to the halves of a value with 2 * size bits.
@(private = "file")
set_hi_lo_halves :: proc "contextless" (i: ^Mips_Instruction, value: ^il.Pure, size: u32) -> ^il.Effect {
	high := il_unsigned(size, il_shiftr0(il_varl("temp"), il_u8(u64(size))))
	low := il_unsigned(size, il_varl("temp"))
	return il_seq(il_setl("temp", value), il_setg(HI, extend(i, high, size)), il_setg(LO, extend(i, low, size)))
}

@(private = "file")
move :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	switch {
	case len(i.operands) < 2:
		return nil
	case mips_is_immediate(i, 1):
		return set_register(i, immediate(i, 1))
	case mips_is_register(i, 1):
		return set_result(i, register_low(i, 1, size), size)
	}
	return nil
}

// Jumps and branches

@(private = "file")
Condition :: enum {
	Equal,
	Not_Equal,
	Greater_Equal,
	Greater,
	Less_Equal,
	Less,
	Greater_Equal_Unsigned,
	Less_Unsigned,
}

// These are true if both operands are the same.
@(private = "file")
REFLEXIVE :: bit_set[Condition]{.Equal, .Greater_Equal, .Less_Equal, .Greater_Equal_Unsigned}

@(private = "file")
compare :: proc "contextless" (condition: Condition, x, y: ^il.Pure) -> ^il.Pure {
	switch condition {
	case .Equal:
		return il_eq(x, y)
	case .Not_Equal:
		return il_ne(x, y)
	case .Greater_Equal:
		return il_sge(x, y)
	case .Greater:
		return il_sgt(x, y)
	case .Less_Equal:
		return il_sle(x, y)
	case .Less:
		return il_slt(x, y)
	case .Greater_Equal_Unsigned:
		return il_uge(x, y)
	case .Less_Unsigned:
		return il_ult(x, y)
	}
	return nil
}

// Compares the first operand with 0.
@(private = "file")
compare_with_zero :: proc "contextless" (i: ^Mips_Instruction, condition: Condition) -> ^il.Pure {
	value := mips_il_register(i, 0)
	#partial switch condition {
	case .Equal:
		return il_is_zero(value)
	case .Not_Equal:
		return il_non_zero(value)
	}
	return compare(condition, value, number(i, 0))
}

@(private = "file")
link_address :: proc "contextless" (i: ^Mips_Instruction, delay_slot: u64) -> ^il.Pure {
	return number(i, i.address + u64(i.size) + delay_slot)
}

@(private = "file")
link :: proc "contextless" (i: ^Mips_Instruction, delay_slot: u64) -> ^il.Effect {
	return il_setg("ra", link_address(i, delay_slot))
}

// Jumps to the last operand.
@(private = "file")
jump :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	last := len(i.operands) - 1
	return il_jmp(immediate(i, last)) if mips_is_immediate(i, last) else nil
}

@(private = "file")
jump_and_link :: proc "contextless" (i: ^Mips_Instruction, delay_slot: u64) -> ^il.Effect {
	target := jump(i)
	return il_seq(link(i, delay_slot), target) if target != nil else nil
}

// Jumps to a target which is computed with the register in the first operand.
@(private = "file")
jump_register_and_link :: proc "contextless" (
	i: ^Mips_Instruction,
	target: ^il.Pure,
	delay_slot: u64,
) -> ^il.Effect {
	switch mips_register(i, 0) {
	case cs.MIPS_REG_RA, cs.MIPS_REG_RA_64, cs.MIPS_REG_RA_NM:
		// The target is read before the link overwrites it.
		return il_seq(il_setl("target", target), link(i, delay_slot), il_jmp(il_varl("target")))
	}
	return il_seq(link(i, delay_slot), il_jmp(target))
}

@(private = "file")
branch_if_zero :: proc "contextless" (i: ^Mips_Instruction, condition: Condition) -> ^il.Effect {
	is_taken_for_zero := condition in REFLEXIVE
	if len(i.operands) == 1 && is_taken_for_zero {
		return jump(i)
	}
	if mips_is_zero_register(i, 0) {
		return il_jmp(immediate(i, 1)) if is_taken_for_zero else il_nop()
	}
	return il_branch(compare_with_zero(i, condition), il_jmp(immediate(i, 1)), il_nop())
}

// The link register is written even if the branch is not taken.
@(private = "file")
branch_if_zero_and_link :: proc "contextless" (
	i: ^Mips_Instruction,
	condition: Condition,
	delay_slot: u64,
) -> ^il.Effect {
	if len(i.operands) < 2 || mips_is_zero_register(i, 0) {
		return jump_and_link(i, delay_slot) if condition in REFLEXIVE else link(i, delay_slot)
	}
	return il_branch(
		compare_with_zero(i, condition),
		il_seq(link(i, delay_slot), il_jmp(immediate(i, 1))),
		link(i, delay_slot),
	)
}

@(private = "file")
branch :: proc "contextless" (i: ^Mips_Instruction, condition: Condition) -> ^il.Effect {
	if len(i.operands) < 3 {
		return branch_if_zero(i, condition)
	}
	comparison := compare(condition, mips_il_register(i, 0), mips_il_register(i, 1))
	return il_branch(comparison, il_jmp(immediate(i, 2)), il_nop())
}

// Whether a value with 64 bits is not a word with an extended sign. The variable
// is freed.
@(private = "file")
is_not_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_ne(il_signed(DOUBLE, il_unsigned(WORD, il_dup(value))), value)
}

// Branches if the signed addition of words overflows.
@(private = "file")
branch_if_overflow :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	left := il_signed(DOUBLE, mips_il_register(i, 0))
	right := il_signed(DOUBLE, mips_il_register(i, 1))
	overflow := is_not_word(il_varlp("sum"))
	if i.gpr_size > WORD {
		// An operand which is not a word is also an overflow.
		overflow = il_or(il_or(is_not_word(il_dup(left)), is_not_word(il_dup(right))), overflow)
	}
	return il_branch(il_let("sum", il_add(left, right), overflow), il_jmp(immediate(i, 2)), il_nop())
}

@(private = "file")
jump_register :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	return il_jmp(mips_il_register(i, 0))
}

@(private = "file")
jump_link_register :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	delay_slot: u64 = NO_DELAY_SLOT if mips_is_compact_jalr(i) else DELAY_SLOT
	if len(i.operands) > 1 {
		target := il_jmp(mips_il_register(i, 1))
		if mips_is_zero_register(i, 0) {
			return target
		}
		return il_seq(set_register(i, link_address(i, delay_slot)), target)
	}
	if i.is_alias && i.alias_id == cs.MIPS_INS_ALIAS_JR {
		return jump_register(i)
	}
	return jump_register_and_link(i, mips_il_register(i, 0), delay_slot)
}

@(private = "file")
jump_indexed_and_link :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	target := mips_il_register(i, 0)
	if len(i.operands) > 1 {
		target = il_add(target, il_sn(i.gpr_size, signed_immediate(i, 1)))
	}
	return jump_register_and_link(i, target, NO_DELAY_SLOT)
}

@(private = "file")
jump_indexed :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	if len(i.operands) < 2 || mips_immediate(i, 1) == 0 {
		return jump_register(i)
	}
	return il_jmp(il_add(mips_il_register(i, 0), il_sn(i.gpr_size, signed_immediate(i, 1))))
}

// Loads and stores

@(private = "file")
load_from :: proc "contextless" (
	i: ^Mips_Instruction,
	address: ^il.Pure,
	size: u32,
	is_signed: bool,
) -> ^il.Effect {
	value := il_loadw(size, address)
	if size < i.gpr_size {
		value = il_signed(i.gpr_size, value) if is_signed else il_unsigned(i.gpr_size, value)
	}
	return set_register(i, value)
}

@(private = "file")
load :: proc "contextless" (i: ^Mips_Instruction, size: u32, is_signed := true) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	return il_nop() if mips_is_zero_register(i, 0) else load_from(i, memory_address(i), size, is_signed)
}

@(private = "file")
load_pc_relative :: proc "contextless" (i: ^Mips_Instruction, size: u32, is_signed := true) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	return load_from(i, number(i, pc_relative(i, size)), size, is_signed)
}

@(private = "file")
store :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	return il_storew(memory_address(i), register_low(i, 0, size)) if size <= i.gpr_size else nil
}

// Addition and subtraction

// These trap on an overflow.
@(private = "file")
add_checked :: proc "contextless" (i: ^Mips_Instruction, size: u32, has_immediate: bool) -> ^il.Effect {
	if len(i.operands) < 3 || (has_immediate && !mips_is_immediate(i, 2)) {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	right := il_un(size, u64(mips_immediate(i, 2))) if has_immediate else register_low(i, 2, size)
	return set_register(i, il_signed(i.gpr_size, il_add(register_low(i, 1, size), right)))
}

@(private = "file")
add_immediate :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	last := len(i.operands) - 1
	if last < 1 || !mips_is_immediate(i, last) {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	if last == 1 && i.is_alias {
		// li
		return move(i, size)
	}
	source := mips_first_source(i)
	sum := il_add(register_low(i, source, size), il_un(size, u64(mips_immediate(i, source + 1))))
	return set_result(i, sum, size)
}

@(private = "file")
add :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	if len(i.operands) < 3 {
		return move(i, size)
	}
	return set_result(i, il_add(register_low(i, 1, size), register_low(i, 2, size)), size)
}

@(private = "file")
subtract :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	// neg and negu have only the subtrahend.
	left := il_un(size, 0) if len(i.operands) < 3 else register_low(i, 1, size)
	return set_result(i, il_sub(left, register_low(i, len(i.operands) - 1, size)), size)
}

// Adds an immediate to the word which starts at the bit shift.
@(private = "file")
add_upper :: proc "contextless" (i: ^Mips_Instruction, shift: u32, size: u32) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value := signed_immediate(i, 2) << shift
	if mips_is_zero_register(i, 1) {
		return set_register(i, il_sn(i.gpr_size, value))
	}
	return set_result(i, il_add(register_low(i, 1, size), il_sn(size, value)), size)
}

@(private = "file")
load_upper :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value := u32(mips_immediate(i, 1))
	// Capstone shifts the operand of nanoMIPS.
	if !mips_has_group(i, cs.MIPS_FEATURE_HASNANOMIPS) {
		value <<= 16
	}
	return set_register(i, il_sn(i.gpr_size, i64(i32(value))))
}

@(private = "file")
add_pc :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	if !mips_is_immediate(i, 1) {
		return nil
	}
	return il_nop() if mips_is_zero_register(i, 0) else set_register(i, number(i, pc_relative(i, WORD)))
}

@(private = "file")
add_upper_pc :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	return set_register(i, il_sn(i.gpr_size, i64(i.address) + mips_immediate(i, 1) << 16))
}

@(private = "file")
add_upper_pc_aligned :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	if !mips_is_immediate(i, 1) {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value := u64(mips_immediate(i, 1))
	if mips_has_group(i, cs.MIPS_FEATURE_HASNANOMIPS) {
		// The operand is the address.
		return set_register(i, number(i, value &~ 0xfff))
	}
	return set_register(i, number(i, (i.address + value << 16) &~ 0xffff))
}

@(private = "file")
add_scaled :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	scaled := il_shiftl0(register_low(i, 1, size), il_u8(u64(mips_immediate(i, 3))))
	return set_result(i, il_add(scaled, register_low(i, 2, size)), size)
}

// Multiplication and division

// The product of two words with 64 bits.
@(private = "file")
multiply_words :: proc "contextless" (i: ^Mips_Instruction, first: int, is_signed: bool) -> ^il.Pure {
	if !is_signed {
		return il_mul(
			il_unsigned(DOUBLE, register_low(i, first, WORD)),
			il_unsigned(DOUBLE, register_low(i, first + 1, WORD)),
		)
	}
	left, right := mips_il_register(i, first), mips_il_register(i, first + 1)
	// Larger registers have words with an extended sign.
	if i.gpr_size == WORD {
		return il_mul(il_signed(DOUBLE, left), il_signed(DOUBLE, right))
	}
	return il_mul(left, right)
}

// The product with 2 * size bits.
@(private = "file")
multiply_operands :: proc "contextless" (
	i: ^Mips_Instruction,
	first: int,
	size: u32,
	is_signed: bool,
) -> ^il.Pure {
	if size == WORD {
		return multiply_words(i, first, is_signed)
	}
	left, right := mips_il_register(i, first), mips_il_register(i, first + 1)
	if is_signed {
		return il_mul(il_signed(2 * size, left), il_signed(2 * size, right))
	}
	return il_mul(il_unsigned(2 * size, left), il_unsigned(2 * size, right))
}

@(private = "file")
Half :: enum {
	Low,
	High,
}

@(private = "file")
multiply :: proc "contextless" (i: ^Mips_Instruction, size: u32, half: Half, is_signed: bool) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	if mips_is_zero_register(i, 1) || mips_is_zero_register(i, 2) {
		return set_register(i, number(i, 0))
	}
	product := multiply_operands(i, 1, size, is_signed)
	if half == .High {
		product = il_shiftr0(product, il_u8(u64(size)))
	}
	return set_result(i, il_unsigned(size, product), size)
}

@(private = "file")
multiply_hi_lo :: proc "contextless" (i: ^Mips_Instruction, size: u32, is_signed: bool) -> ^il.Effect {
	if size > i.gpr_size || (size == WORD && !mips_uses_hi_lo(i)) {
		return nil
	}
	// The first operand of the DSP module is the accumulator.
	first := len(i.operands) - 2
	if mips_is_zero_register(i, first) || mips_is_zero_register(i, first + 1) {
		return set_hi_lo(number(i, 0), number(i, 0))
	}
	return set_hi_lo_halves(i, multiply_operands(i, first, size, is_signed), size)
}

// Adds a product to HI and LO or subtracts it.
@(private = "file")
accumulate :: proc "contextless" (i: ^Mips_Instruction, is_signed, is_subtraction: bool) -> ^il.Effect {
	if !mips_uses_hi_lo(i) {
		return nil
	}
	product := multiply_words(i, len(i.operands) - 2, is_signed)
	high := il_unsigned(DOUBLE, il_varg(HI))
	low := il_varg(LO)
	if i.gpr_size > WORD {
		low = il_unsigned(WORD, low)
	}
	accumulator := il_logor(il_shiftl0(high, il_u8(WORD)), il_unsigned(DOUBLE, low))
	result := il_sub(accumulator, product) if is_subtraction else il_add(accumulator, product)
	return set_hi_lo_halves(i, result, WORD)
}

@(private = "file")
quotient :: proc "contextless" (dividend, divisor: ^il.Pure, is_signed: bool) -> ^il.Pure {
	return il_sdiv(dividend, divisor) if is_signed else il_div(dividend, divisor)
}

// The sign of a remainder is the one of the dividend, but the result of il_smod()
// depends on the sign of the divisor.
@(private = "file")
remainder :: proc "contextless" (dividend, divisor: ^il.Pure, is_signed: bool) -> ^il.Pure {
	if !is_signed {
		return il_mod(dividend, divisor)
	}
	multiple := il_mul(il_sdiv(il_dup(dividend), il_dup(divisor)), divisor)
	return il_sub(dividend, multiple)
}

@(private = "file")
divide :: proc "contextless" (i: ^Mips_Instruction, size: u32, is_signed: bool) -> ^il.Effect {
	if size > i.gpr_size || len(i.operands) < 2 {
		return nil
	}
	// Since the release 6, only the quotient is computed.
	has_target :=
		mips_has_group(i, cs.MIPS_FEATURE_HASMIPS32R6) ||
		mips_has_group(i, cs.MIPS_FEATURE_HASMIPS64R6) ||
		mips_has_group(i, cs.MIPS_FEATURE_HASNANOMIPS)
	if has_target && mips_is_zero_register(i, 0) {
		return il_nop()
	}
	first := len(i.operands) - 2
	dividend, divisor := register_low(i, first, size), register_low(i, first + 1, size)
	if has_target {
		return set_result(i, quotient(dividend, divisor, is_signed), size)
	}
	low := quotient(il_dup(dividend), il_dup(divisor), is_signed)
	high := remainder(dividend, divisor, is_signed)
	return il_seq(il_setg(LO, extend(i, low, size)), il_setg(HI, extend(i, high, size)))
}

@(private = "file")
modulo :: proc "contextless" (i: ^Mips_Instruction, size: u32, is_signed: bool) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	return set_result(i, remainder(register_low(i, 1, size), register_low(i, 2, size), is_signed), size)
}

@(private = "file")
move_from :: proc "contextless" (i: ^Mips_Instruction, name: cstring) -> ^il.Effect {
	if !mips_uses_hi_lo(i) {
		return nil
	}
	return il_nop() if mips_is_zero_register(i, 0) else set_register(i, il_varg(name))
}

@(private = "file")
move_to :: proc "contextless" (i: ^Mips_Instruction, name: cstring) -> ^il.Effect {
	return il_setg(name, mips_il_register(i, 0)) if mips_uses_hi_lo(i) else nil
}

// Logic

@(private = "file")
Logic :: enum {
	And,
	Or,
	Xor,
}

@(private = "file")
combine :: proc "contextless" (operation: Logic, x, y: ^il.Pure) -> ^il.Pure {
	switch operation {
	case .And:
		return il_logand(x, y)
	case .Or:
		return il_logor(x, y)
	case .Xor:
		return il_logxor(x, y)
	}
	return nil
}

@(private = "file")
logic :: proc "contextless" (i: ^Mips_Instruction, operation: Logic) -> ^il.Effect {
	if len(i.operands) < 2 {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	first := mips_first_source(i)
	second := first + 1
	if operation == .Or {
		switch {
		case second == 1 && i.is_alias:
			return move(i, i.gpr_size)
		case mips_is_zero_register(i, first):
			return set_register(i, mips_il_register(i, second))
		case mips_is_zero_register(i, second):
			return set_register(i, mips_il_register(i, first))
		}
	}
	return set_register(i, combine(operation, mips_il_register(i, first), mips_il_register(i, second)))
}

@(private = "file")
logic_immediate :: proc "contextless" (i: ^Mips_Instruction, operation: Logic) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	if operation == .Or {
		if mips_is_zero_register(i, 1) {
			return set_register(i, immediate(i, 2))
		}
		if mips_immediate(i, 2) == 0 {
			return set_register(i, mips_il_register(i, 1))
		}
	}
	return set_register(i, combine(operation, mips_il_register(i, 1), immediate(i, 2)))
}

@(private = "file")
nor :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value := mips_il_register(i, 1)
	if len(i.operands) > 2 {
		value = il_logor(value, mips_il_register(i, 2))
	}
	return set_register(i, il_lognot(value))
}

// Shifts and bit fields

@(private = "file")
Shift :: enum {
	Left,
	Right,
	Right_Arithmetic,
}

@(private = "file")
shift :: proc "contextless" (direction: Shift, value, distance: ^il.Pure) -> ^il.Pure {
	switch direction {
	case .Left:
		return il_shiftl0(value, distance)
	case .Right:
		return il_shiftr0(value, distance)
	case .Right_Arithmetic:
		return il_shiftra(value, distance)
	}
	return nil
}

@(private = "file")
shift_immediate :: proc "contextless" (i: ^Mips_Instruction, direction: Shift, size: u32) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	// Some aliases of sll, such as nop, have no operands.
	if mips_is_zero_register(i, 0) || (direction == .Left && len(i.operands) < 3) {
		return il_nop()
	}
	if mips_immediate(i, 2) == 0 {
		return move(i, size)
	}
	return set_result(i, shift(direction, register_low(i, 1, size), immediate(i, 2)), size)
}

// The distance is 32 more than the operand.
@(private = "file")
shift_double_32 :: proc "contextless" (i: ^Mips_Instruction, direction: Shift) -> ^il.Effect {
	if i.gpr_size < DOUBLE && direction != .Left {
		return nil
	}
	if len(i.operands) < 3 || mips_is_zero_register(i, 0) {
		return il_nop()
	}
	distance := number(i, u64(mips_immediate(i, 2) + 32))
	return set_register(i, shift(direction, mips_il_register(i, 1), distance))
}

// Only the low bits of the register are the distance.
@(private = "file")
variable_distance :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Pure {
	return il_logand(mips_il_register(i, 2), number(i, u64(size - 1)))
}

@(private = "file")
shift_variable :: proc "contextless" (i: ^Mips_Instruction, direction: Shift, size: u32) -> ^il.Effect {
	if (size > i.gpr_size && direction != .Left) || len(i.operands) < 3 {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	return set_result(i, shift(direction, register_low(i, 1, size), variable_distance(i, size)), size)
}

@(private = "file")
rotate :: proc "contextless" (i: ^Mips_Instruction, size: u32, offset: u32 = 0) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	distance := u32(mips_immediate(i, 2)) + offset
	if distance == 0 {
		return move(i, size)
	}
	value := register_low(i, 1, size)
	left := il_shiftl0(il_dup(value), il_u8(u64(size - distance)))
	return set_result(i, il_logor(left, il_shiftr0(value, il_u8(u64(distance)))), size)
}

@(private = "file")
rotate_variable :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value := register_low(i, 1, size)
	distance := variable_distance(i, size)
	left := il_shiftl0(il_dup(value), il_sub(number(i, u64(size)), il_dup(distance)))
	return set_result(i, il_logor(left, il_shiftr0(value, distance)), size)
}

// Takes size bits of two concatenated registers, which start at a byte.
@(private = "file")
align :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if size > i.gpr_size || !mips_is_immediate(i, 3) {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	distance := u32(mips_immediate(i, 3)) * 8
	high := il_shiftl0(register_low(i, 2, size), il_un(size, u64(distance)))
	low := il_shiftr0(register_low(i, 1, size), il_un(size, u64(size - distance)))
	return set_result(i, il_logor(high, low), size)
}

@(private = "file")
extract :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value := register_low(i, 1, size)
	start, length := il_u32(u64(mips_immediate(i, 2))), il_u32(u64(mips_immediate(i, 3)))
	bits := il_extract64(value, start, length) if size == DOUBLE else il_extract32(value, start, length)
	return set_result(i, bits, size)
}

@(private = "file")
insert :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if size > i.gpr_size {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	value, bits := register_low(i, 0, size), register_low(i, 1, size)
	start, length := il_u32(u64(mips_immediate(i, 2))), il_u32(u64(mips_immediate(i, 3)))
	if size == DOUBLE {
		return set_result(i, il_deposit64(value, start, length, bits), size)
	}
	return set_result(i, il_deposit32(value, start, length, bits), size)
}

@(private = "file")
extend_sign :: proc "contextless" (i: ^Mips_Instruction, size: u32) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	return set_result(i, il_unsigned(size, mips_il_register(i, len(i.operands) - 1)), size)
}

// Conditions

@(private = "file")
set_if_less :: proc "contextless" (i: ^Mips_Instruction, is_signed, has_immediate: bool) -> ^il.Effect {
	if len(i.operands) < 2 {
		return nil
	}
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	first := mips_first_source(i)
	left := mips_il_register(i, first)
	right := immediate(i, first + 1) if has_immediate else mips_il_register(i, first + 1)
	is_less := compare(.Less if is_signed else .Less_Unsigned, left, right)
	// MIPS16 has only the sources as operands.
	target := mips_register_name(i, 0) if len(i.operands) > 2 else cstring("t8")
	return il_setg(target, il_bool_to_bv(is_less, i.gpr_size))
}

@(private = "file")
move_if_zero :: proc "contextless" (i: ^Mips_Instruction, expected: bool) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	if mips_is_zero_register(i, 2) {
		return set_register(i, mips_il_register(i, 1)) if expected else il_nop()
	}
	is_zero := il_is_zero(mips_il_register(i, 2))
	result := set_register(i, mips_il_register(i, 1))
	return il_branch(is_zero, result, il_nop()) if expected else il_branch(is_zero, il_nop(), result)
}

@(private = "file")
select_if_zero :: proc "contextless" (i: ^Mips_Instruction, expected: bool) -> ^il.Effect {
	if mips_is_zero_register(i, 0) {
		return il_nop()
	}
	is_zero := il_is_zero(mips_il_register(i, 2))
	value, zero := set_register(i, mips_il_register(i, 1)), set_register(i, number(i, 0))
	return il_branch(is_zero, value, zero) if expected else il_branch(is_zero, zero, value)
}

// Whether the instruction is known, but not lifted yet. The others which have no
// RzIL are rare extensions.
@(private = "file")
is_missing :: proc "contextless" (id: u32) -> bool {
	switch id {
	case cs.MIPS_INS_ABS_D,
	     cs.MIPS_INS_ABS_S,
	     cs.MIPS_INS_ADD_D,
	     cs.MIPS_INS_ADD_PS,
	     cs.MIPS_INS_ADD_S,
	     cs.MIPS_INS_BC1F,
	     cs.MIPS_INS_BC1FL,
	     cs.MIPS_INS_BC1T,
	     cs.MIPS_INS_BC1TL,
	     cs.MIPS_INS_BITSWAP,
	     cs.MIPS_INS_CEIL_L_D,
	     cs.MIPS_INS_CEIL_L_S,
	     cs.MIPS_INS_CEIL_W_D,
	     cs.MIPS_INS_CEIL_W_S,
	     cs.MIPS_INS_CFC1,
	     cs.MIPS_INS_CFC2,
	     cs.MIPS_INS_CLASS_D,
	     cs.MIPS_INS_CLASS_S,
	     cs.MIPS_INS_CLO,
	     cs.MIPS_INS_CLZ,
	     cs.MIPS_INS_CMP_AF_D,
	     cs.MIPS_INS_CMP_AF_S,
	     cs.MIPS_INS_CMP_EQ_D,
	     cs.MIPS_INS_CMP_EQ_PH,
	     cs.MIPS_INS_CMP_EQ_S,
	     cs.MIPS_INS_CMP_LE_D,
	     cs.MIPS_INS_CMP_LE_PH,
	     cs.MIPS_INS_CMP_LE_S,
	     cs.MIPS_INS_CMP_LT_D,
	     cs.MIPS_INS_CMP_LT_PH,
	     cs.MIPS_INS_CMP_LT_S,
	     cs.MIPS_INS_CMP_SAF_D,
	     cs.MIPS_INS_CMP_SAF_S,
	     cs.MIPS_INS_CMP_SEQ_D,
	     cs.MIPS_INS_CMP_SEQ_S,
	     cs.MIPS_INS_CMP_SLE_D,
	     cs.MIPS_INS_CMP_SLE_S,
	     cs.MIPS_INS_CMP_SLT_D,
	     cs.MIPS_INS_CMP_SLT_S,
	     cs.MIPS_INS_CMP_SUEQ_D,
	     cs.MIPS_INS_CMP_SUEQ_S,
	     cs.MIPS_INS_CMP_SULE_D,
	     cs.MIPS_INS_CMP_SULE_S,
	     cs.MIPS_INS_CMP_SULT_D,
	     cs.MIPS_INS_CMP_SULT_S,
	     cs.MIPS_INS_CMP_SUN_D,
	     cs.MIPS_INS_CMP_SUN_S,
	     cs.MIPS_INS_CMP_UEQ_D,
	     cs.MIPS_INS_CMP_UEQ_S,
	     cs.MIPS_INS_CMP_ULE_D,
	     cs.MIPS_INS_CMP_ULE_S,
	     cs.MIPS_INS_CMP_ULT_D,
	     cs.MIPS_INS_CMP_ULT_S,
	     cs.MIPS_INS_CMP_UN_D,
	     cs.MIPS_INS_CMP_UN_S,
	     cs.MIPS_INS_CTC1,
	     cs.MIPS_INS_CTC2,
	     cs.MIPS_INS_CVT_D_L,
	     cs.MIPS_INS_CVT_D_S,
	     cs.MIPS_INS_CVT_D_W,
	     cs.MIPS_INS_CVT_L_D,
	     cs.MIPS_INS_CVT_L_S,
	     cs.MIPS_INS_CVT_PS_S,
	     cs.MIPS_INS_CVT_S_D,
	     cs.MIPS_INS_CVT_S_L,
	     cs.MIPS_INS_CVT_S_PL,
	     cs.MIPS_INS_CVT_S_PU,
	     cs.MIPS_INS_CVT_S_W,
	     cs.MIPS_INS_CVT_W_D,
	     cs.MIPS_INS_CVT_W_S,
	     cs.MIPS_INS_C_EQ_D,
	     cs.MIPS_INS_C_EQ_S,
	     cs.MIPS_INS_C_F_D,
	     cs.MIPS_INS_C_F_S,
	     cs.MIPS_INS_C_LE_D,
	     cs.MIPS_INS_C_LE_S,
	     cs.MIPS_INS_C_LT_D,
	     cs.MIPS_INS_C_LT_S,
	     cs.MIPS_INS_C_NGE_D,
	     cs.MIPS_INS_C_NGE_S,
	     cs.MIPS_INS_C_NGLE_D,
	     cs.MIPS_INS_C_NGLE_S,
	     cs.MIPS_INS_C_NGL_D,
	     cs.MIPS_INS_C_NGL_S,
	     cs.MIPS_INS_C_NGT_D,
	     cs.MIPS_INS_C_NGT_S,
	     cs.MIPS_INS_C_OLE_D,
	     cs.MIPS_INS_C_OLE_S,
	     cs.MIPS_INS_C_OLT_D,
	     cs.MIPS_INS_C_OLT_S,
	     cs.MIPS_INS_C_SEQ_D,
	     cs.MIPS_INS_C_SEQ_S,
	     cs.MIPS_INS_C_SF_D,
	     cs.MIPS_INS_C_SF_S,
	     cs.MIPS_INS_C_UEQ_D,
	     cs.MIPS_INS_C_UEQ_S,
	     cs.MIPS_INS_C_ULE_D,
	     cs.MIPS_INS_C_ULE_S,
	     cs.MIPS_INS_C_ULT_D,
	     cs.MIPS_INS_C_ULT_S,
	     cs.MIPS_INS_C_UN_D,
	     cs.MIPS_INS_C_UN_S,
	     cs.MIPS_INS_DBITSWAP,
	     cs.MIPS_INS_DCLO,
	     cs.MIPS_INS_DCLZ,
	     cs.MIPS_INS_DERET,
	     cs.MIPS_INS_DMFC0,
	     cs.MIPS_INS_DMFC1,
	     cs.MIPS_INS_DMFC2,
	     cs.MIPS_INS_DMTC0,
	     cs.MIPS_INS_DMTC1,
	     cs.MIPS_INS_DMTC2,
	     cs.MIPS_INS_DSBH,
	     cs.MIPS_INS_DSHD,
	     cs.MIPS_INS_ERET,
	     cs.MIPS_INS_ERETNC,
	     cs.MIPS_INS_FLOOR_L_D,
	     cs.MIPS_INS_FLOOR_L_S,
	     cs.MIPS_INS_FLOOR_W_D,
	     cs.MIPS_INS_FLOOR_W_S,
	     cs.MIPS_INS_LDC1,
	     cs.MIPS_INS_LDC2,
	     cs.MIPS_INS_LDC3,
	     cs.MIPS_INS_LDL,
	     cs.MIPS_INS_LDR,
	     cs.MIPS_INS_LL,
	     cs.MIPS_INS_LLD,
	     cs.MIPS_INS_LLE,
	     cs.MIPS_INS_LUXC1,
	     cs.MIPS_INS_LWC1,
	     cs.MIPS_INS_LWC2,
	     cs.MIPS_INS_LWL,
	     cs.MIPS_INS_LWLE,
	     cs.MIPS_INS_LWR,
	     cs.MIPS_INS_LWRE,
	     cs.MIPS_INS_LWXC1,
	     cs.MIPS_INS_MADDF_D,
	     cs.MIPS_INS_MADDF_S,
	     cs.MIPS_INS_MADD_D,
	     cs.MIPS_INS_MADD_Q_H,
	     cs.MIPS_INS_MADD_Q_W,
	     cs.MIPS_INS_MADD_S,
	     cs.MIPS_INS_MAXA_D,
	     cs.MIPS_INS_MAXA_S,
	     cs.MIPS_INS_MAX_D,
	     cs.MIPS_INS_MAX_S,
	     cs.MIPS_INS_MFC0,
	     cs.MIPS_INS_MFC1,
	     cs.MIPS_INS_MFC2,
	     cs.MIPS_INS_MFHC0,
	     cs.MIPS_INS_MFHC1,
	     cs.MIPS_INS_MFHC2,
	     cs.MIPS_INS_MINA_D,
	     cs.MIPS_INS_MINA_S,
	     cs.MIPS_INS_MIN_D,
	     cs.MIPS_INS_MIN_S,
	     cs.MIPS_INS_MOVF,
	     cs.MIPS_INS_MOVF_D,
	     cs.MIPS_INS_MOVF_S,
	     cs.MIPS_INS_MOVT,
	     cs.MIPS_INS_MOVT_D,
	     cs.MIPS_INS_MOVT_S,
	     cs.MIPS_INS_MSUBF_D,
	     cs.MIPS_INS_MSUBF_S,
	     cs.MIPS_INS_MSUB_D,
	     cs.MIPS_INS_MSUB_Q_H,
	     cs.MIPS_INS_MSUB_Q_W,
	     cs.MIPS_INS_MSUB_S,
	     cs.MIPS_INS_MTC0,
	     cs.MIPS_INS_MTC1,
	     cs.MIPS_INS_MTC2,
	     cs.MIPS_INS_MTHC0,
	     cs.MIPS_INS_MTHC1,
	     cs.MIPS_INS_MTHC2,
	     cs.MIPS_INS_NEG_D,
	     cs.MIPS_INS_NEG_S,
	     cs.MIPS_INS_NMADD_D,
	     cs.MIPS_INS_NMADD_S,
	     cs.MIPS_INS_NMSUB_D,
	     cs.MIPS_INS_NMSUB_S,
	     cs.MIPS_INS_PLL_PS,
	     cs.MIPS_INS_PLU_PS,
	     cs.MIPS_INS_PUL_PS,
	     cs.MIPS_INS_PUU_PS,
	     cs.MIPS_INS_RDHWR,
	     cs.MIPS_INS_RDPGPR,
	     cs.MIPS_INS_RECIP_D,
	     cs.MIPS_INS_RECIP_S,
	     cs.MIPS_INS_RINT_D,
	     cs.MIPS_INS_RINT_S,
	     cs.MIPS_INS_ROUND_L_D,
	     cs.MIPS_INS_ROUND_L_S,
	     cs.MIPS_INS_ROUND_W_D,
	     cs.MIPS_INS_ROUND_W_S,
	     cs.MIPS_INS_RSQRT_D,
	     cs.MIPS_INS_RSQRT_S,
	     cs.MIPS_INS_SC,
	     cs.MIPS_INS_SCD,
	     cs.MIPS_INS_SCE,
	     cs.MIPS_INS_SDC1,
	     cs.MIPS_INS_SDC2,
	     cs.MIPS_INS_SDL,
	     cs.MIPS_INS_SDR,
	     cs.MIPS_INS_SDXC1,
	     cs.MIPS_INS_SELEQZ_D,
	     cs.MIPS_INS_SELEQZ_S,
	     cs.MIPS_INS_SELNEZ_D,
	     cs.MIPS_INS_SELNEZ_S,
	     cs.MIPS_INS_SEL_D,
	     cs.MIPS_INS_SEL_S,
	     cs.MIPS_INS_SQRT_D,
	     cs.MIPS_INS_SQRT_S,
	     cs.MIPS_INS_SUB_D,
	     cs.MIPS_INS_SUB_PS,
	     cs.MIPS_INS_SUB_S,
	     cs.MIPS_INS_SUXC1,
	     cs.MIPS_INS_SWC1,
	     cs.MIPS_INS_SWC2,
	     cs.MIPS_INS_SWL,
	     cs.MIPS_INS_SWLE,
	     cs.MIPS_INS_SWR,
	     cs.MIPS_INS_SWRE,
	     cs.MIPS_INS_SWXC1,
	     cs.MIPS_INS_TRUNC_L_D,
	     cs.MIPS_INS_TRUNC_L_S,
	     cs.MIPS_INS_TRUNC_W_D,
	     cs.MIPS_INS_TRUNC_W_S,
	     cs.MIPS_INS_WRPGPR,
	     cs.MIPS_INS_WSBH:
		return true
	}
	return false
}

// Returns nil if an instruction has no RzIL.
mips_il :: proc "contextless" (i: ^Mips_Instruction) -> ^il.Effect {
	switch i.id {
	// Jumps and branches
	case cs.MIPS_INS_J, cs.MIPS_INS_B, cs.MIPS_INS_BC:
		return jump(i)
	case cs.MIPS_INS_JAL, cs.MIPS_INS_JALX, cs.MIPS_INS_BAL:
		return jump_and_link(i, DELAY_SLOT)
	case cs.MIPS_INS_BALC:
		return jump_and_link(i, NO_DELAY_SLOT)
	case cs.MIPS_INS_JR, cs.MIPS_INS_JR_HB:
		return jump_register(i)
	case cs.MIPS_INS_JALR, cs.MIPS_INS_JALR_HB:
		return jump_link_register(i)
	case cs.MIPS_INS_JIC:
		return jump_indexed(i)
	case cs.MIPS_INS_JIALC:
		return jump_indexed_and_link(i)
	case cs.MIPS_INS_BEQ, cs.MIPS_INS_BEQC, cs.MIPS_INS_BEQL, cs.MIPS_INS_BEQZC:
		return branch(i, .Equal)
	case cs.MIPS_INS_BNE, cs.MIPS_INS_BNEC, cs.MIPS_INS_BNEL, cs.MIPS_INS_BNEZC:
		return branch(i, .Not_Equal)
	case cs.MIPS_INS_BGEC, cs.MIPS_INS_BGEZ, cs.MIPS_INS_BGEZC, cs.MIPS_INS_BGEZL:
		return branch(i, .Greater_Equal)
	case cs.MIPS_INS_BGEUC:
		return branch(i, .Greater_Equal_Unsigned)
	case cs.MIPS_INS_BLTC, cs.MIPS_INS_BLTZ, cs.MIPS_INS_BLTZC, cs.MIPS_INS_BLTZL:
		return branch(i, .Less)
	case cs.MIPS_INS_BLTUC:
		return branch(i, .Less_Unsigned)
	case cs.MIPS_INS_BGTZ, cs.MIPS_INS_BGTZC, cs.MIPS_INS_BGTZL:
		return branch(i, .Greater)
	case cs.MIPS_INS_BLEZ, cs.MIPS_INS_BLEZC, cs.MIPS_INS_BLEZL:
		return branch(i, .Less_Equal)
	case cs.MIPS_INS_BEQZALC:
		return branch_if_zero_and_link(i, .Equal, NO_DELAY_SLOT)
	case cs.MIPS_INS_BNEZALC:
		return branch_if_zero_and_link(i, .Not_Equal, NO_DELAY_SLOT)
	case cs.MIPS_INS_BGEZAL, cs.MIPS_INS_BGEZALL:
		return branch_if_zero_and_link(i, .Greater_Equal, DELAY_SLOT)
	case cs.MIPS_INS_BGEZALC:
		return branch_if_zero_and_link(i, .Greater_Equal, NO_DELAY_SLOT)
	case cs.MIPS_INS_BLTZAL, cs.MIPS_INS_BLTZALL:
		return branch_if_zero_and_link(i, .Less, DELAY_SLOT)
	case cs.MIPS_INS_BLTZALC:
		return branch_if_zero_and_link(i, .Less, NO_DELAY_SLOT)
	case cs.MIPS_INS_BGTZALC:
		return branch_if_zero_and_link(i, .Greater, NO_DELAY_SLOT)
	case cs.MIPS_INS_BLEZALC:
		return branch_if_zero_and_link(i, .Less_Equal, NO_DELAY_SLOT)
	case cs.MIPS_INS_BOVC:
		return branch_if_overflow(i)

	// Loads and stores
	case cs.MIPS_INS_LB, cs.MIPS_INS_LBE:
		return load(i, BYTE)
	case cs.MIPS_INS_LBU, cs.MIPS_INS_LBUE:
		return load(i, BYTE, false)
	case cs.MIPS_INS_LH, cs.MIPS_INS_LHE:
		return load(i, HALF)
	case cs.MIPS_INS_LHU, cs.MIPS_INS_LHUE:
		return load(i, HALF, false)
	case cs.MIPS_INS_LW, cs.MIPS_INS_LWE:
		// MIPS16 has an immediate for loads relative to both $pc and $sp.
		return load(i, WORD) if mips_operand(i, 1).type == cs.MIPS_OP_MEM else nil
	case cs.MIPS_INS_LWU:
		return load(i, WORD, false)
	case cs.MIPS_INS_LD:
		return load(i, DOUBLE)
	case cs.MIPS_INS_LWPC:
		return load_pc_relative(i, WORD)
	case cs.MIPS_INS_LWUPC:
		return load_pc_relative(i, WORD, false)
	case cs.MIPS_INS_LDPC:
		return load_pc_relative(i, DOUBLE)
	case cs.MIPS_INS_SB, cs.MIPS_INS_SBE:
		return store(i, BYTE)
	case cs.MIPS_INS_SH, cs.MIPS_INS_SHE:
		return store(i, HALF)
	case cs.MIPS_INS_SW, cs.MIPS_INS_SWE:
		return store(i, WORD)
	case cs.MIPS_INS_SD:
		return store(i, DOUBLE)

	// Addition and subtraction
	case cs.MIPS_INS_ADD:
		return add_checked(i, WORD, false)
	case cs.MIPS_INS_DADD:
		return add_checked(i, i.gpr_size, false)
	case cs.MIPS_INS_ADDI:
		return add_checked(i, WORD, true)
	case cs.MIPS_INS_DADDI:
		return add_checked(i, i.gpr_size, true)
	case cs.MIPS_INS_ADDIU:
		return add_immediate(i, WORD)
	case cs.MIPS_INS_DADDIU:
		return add_immediate(i, i.gpr_size)
	case cs.MIPS_INS_ADDU:
		return add(i, WORD)
	case cs.MIPS_INS_DADDU:
		return add(i, i.gpr_size)
	case cs.MIPS_INS_SUB, cs.MIPS_INS_SUBU:
		return subtract(i, WORD)
	case cs.MIPS_INS_DSUB, cs.MIPS_INS_DSUBU:
		return subtract(i, i.gpr_size)
	case cs.MIPS_INS_AUI:
		return add_upper(i, 16, WORD)
	case cs.MIPS_INS_DAUI:
		return add_upper(i, 16, i.gpr_size)
	case cs.MIPS_INS_DAHI:
		return add_upper(i, 32, i.gpr_size)
	case cs.MIPS_INS_DATI:
		return add_upper(i, 48, i.gpr_size)
	case cs.MIPS_INS_LUI:
		return load_upper(i)
	case cs.MIPS_INS_ADDIUPC:
		return add_pc(i)
	case cs.MIPS_INS_AUIPC:
		return add_upper_pc(i)
	case cs.MIPS_INS_ALUIPC:
		return add_upper_pc_aligned(i)
	case cs.MIPS_INS_LSA:
		return add_scaled(i, WORD)
	case cs.MIPS_INS_DLSA:
		return add_scaled(i, i.gpr_size)

	// Multiplication and division
	case cs.MIPS_INS_MUL:
		return multiply(i, WORD, .Low, true)
	case cs.MIPS_INS_MULU:
		return multiply(i, WORD, .Low, false)
	case cs.MIPS_INS_MUH:
		return multiply(i, WORD, .High, true)
	case cs.MIPS_INS_MUHU:
		return multiply(i, WORD, .High, false)
	case cs.MIPS_INS_DMUL:
		return multiply(i, DOUBLE, .Low, true)
	case cs.MIPS_INS_DMULU:
		return multiply(i, DOUBLE, .Low, false)
	case cs.MIPS_INS_DMUH:
		return multiply(i, DOUBLE, .High, true)
	case cs.MIPS_INS_DMUHU:
		return multiply(i, DOUBLE, .High, false)
	case cs.MIPS_INS_MULT:
		return multiply_hi_lo(i, WORD, true)
	case cs.MIPS_INS_MULTU:
		return multiply_hi_lo(i, WORD, false)
	case cs.MIPS_INS_DMULT:
		return multiply_hi_lo(i, DOUBLE, true)
	case cs.MIPS_INS_DMULTU:
		return multiply_hi_lo(i, DOUBLE, false)
	case cs.MIPS_INS_MADD:
		return accumulate(i, true, false)
	case cs.MIPS_INS_MADDU:
		return accumulate(i, false, false)
	case cs.MIPS_INS_MSUB:
		return accumulate(i, true, true)
	case cs.MIPS_INS_MSUBU:
		return accumulate(i, false, true)
	case cs.MIPS_INS_DIV:
		return divide(i, WORD, true)
	case cs.MIPS_INS_DIVU:
		return divide(i, WORD, false)
	case cs.MIPS_INS_DDIV:
		return divide(i, DOUBLE, true)
	case cs.MIPS_INS_DDIVU:
		return divide(i, DOUBLE, false)
	case cs.MIPS_INS_MOD:
		return modulo(i, WORD, true)
	case cs.MIPS_INS_MODU:
		return modulo(i, WORD, false)
	case cs.MIPS_INS_DMOD:
		return modulo(i, DOUBLE, true)
	case cs.MIPS_INS_DMODU:
		return modulo(i, DOUBLE, false)
	case cs.MIPS_INS_MFHI:
		return move_from(i, HI)
	case cs.MIPS_INS_MFLO:
		return move_from(i, LO)
	case cs.MIPS_INS_MTHI:
		return move_to(i, HI)
	case cs.MIPS_INS_MTLO:
		return move_to(i, LO)

	// Logic
	case cs.MIPS_INS_AND:
		return logic(i, .And)
	case cs.MIPS_INS_OR, cs.MIPS_INS_OR16:
		return logic(i, .Or)
	case cs.MIPS_INS_XOR, cs.MIPS_INS_XOR16:
		return logic(i, .Xor)
	case cs.MIPS_INS_ANDI:
		return logic_immediate(i, .And)
	case cs.MIPS_INS_ORI:
		return logic_immediate(i, .Or)
	case cs.MIPS_INS_XORI:
		return logic_immediate(i, .Xor)
	case cs.MIPS_INS_NOR:
		return nor(i)

	// Shifts and bit fields
	case cs.MIPS_INS_SLL:
		return shift_immediate(i, .Left, WORD)
	case cs.MIPS_INS_SRL:
		return shift_immediate(i, .Right, WORD)
	case cs.MIPS_INS_SRA:
		return shift_immediate(i, .Right_Arithmetic, WORD)
	case cs.MIPS_INS_DSLL:
		return shift_immediate(i, .Left, i.gpr_size)
	case cs.MIPS_INS_DSRL:
		return shift_immediate(i, .Right, DOUBLE)
	case cs.MIPS_INS_DSRA:
		return shift_immediate(i, .Right_Arithmetic, DOUBLE)
	case cs.MIPS_INS_DSLL32:
		return shift_double_32(i, .Left)
	case cs.MIPS_INS_DSRL32:
		return shift_double_32(i, .Right)
	case cs.MIPS_INS_DSRA32:
		return shift_double_32(i, .Right_Arithmetic)
	case cs.MIPS_INS_SLLV:
		return shift_variable(i, .Left, WORD)
	case cs.MIPS_INS_SRLV:
		return shift_variable(i, .Right, WORD)
	case cs.MIPS_INS_SRAV:
		return shift_variable(i, .Right_Arithmetic, WORD)
	case cs.MIPS_INS_DSLLV:
		return shift_variable(i, .Left, DOUBLE)
	case cs.MIPS_INS_DSRLV:
		return shift_variable(i, .Right, DOUBLE)
	case cs.MIPS_INS_DSRAV:
		return shift_variable(i, .Right_Arithmetic, DOUBLE)
	case cs.MIPS_INS_ROTR:
		return rotate(i, WORD)
	case cs.MIPS_INS_DROTR:
		return rotate(i, DOUBLE)
	case cs.MIPS_INS_DROTR32:
		return rotate(i, DOUBLE, 32)
	case cs.MIPS_INS_ROTRV:
		return rotate_variable(i, WORD)
	case cs.MIPS_INS_DROTRV:
		return rotate_variable(i, DOUBLE)
	case cs.MIPS_INS_ALIGN:
		return align(i, WORD)
	case cs.MIPS_INS_DALIGN:
		return align(i, DOUBLE)
	case cs.MIPS_INS_EXT:
		return extract(i, WORD)
	case cs.MIPS_INS_DEXT, cs.MIPS_INS_DEXTM, cs.MIPS_INS_DEXTU:
		return extract(i, DOUBLE)
	case cs.MIPS_INS_INS:
		return insert(i, WORD)
	case cs.MIPS_INS_DINS, cs.MIPS_INS_DINSM, cs.MIPS_INS_DINSU:
		return insert(i, DOUBLE)
	case cs.MIPS_INS_SEB:
		return extend_sign(i, BYTE)
	case cs.MIPS_INS_SEH:
		return extend_sign(i, HALF)

	// Conditions
	case cs.MIPS_INS_SLT:
		return set_if_less(i, true, false)
	case cs.MIPS_INS_SLTI:
		return set_if_less(i, true, true)
	case cs.MIPS_INS_SLTU:
		return set_if_less(i, false, false)
	case cs.MIPS_INS_SLTIU:
		return set_if_less(i, false, true)
	case cs.MIPS_INS_MOVZ:
		return move_if_zero(i, true)
	case cs.MIPS_INS_MOVN:
		return move_if_zero(i, false)
	case cs.MIPS_INS_SELEQZ:
		return select_if_zero(i, true)
	case cs.MIPS_INS_SELNEZ:
		return select_if_zero(i, false)

	// Traps, hints and the system
	case cs.MIPS_INS_BREAK,
	     cs.MIPS_INS_CACHE,
	     cs.MIPS_INS_CACHEE,
	     cs.MIPS_INS_DI,
	     cs.MIPS_INS_DVP,
	     cs.MIPS_INS_EHB,
	     cs.MIPS_INS_EI,
	     cs.MIPS_INS_EVP,
	     cs.MIPS_INS_EVPE,
	     cs.MIPS_INS_NOP,
	     cs.MIPS_INS_PAUSE,
	     cs.MIPS_INS_PREF,
	     cs.MIPS_INS_PREFE,
	     cs.MIPS_INS_PREFX,
	     cs.MIPS_INS_SDBBP,
	     cs.MIPS_INS_SIGRIE,
	     cs.MIPS_INS_SSNOP,
	     cs.MIPS_INS_SYNC,
	     cs.MIPS_INS_SYNCI,
	     cs.MIPS_INS_SYSCALL,
	     cs.MIPS_INS_TEQ,
	     cs.MIPS_INS_TEQI,
	     cs.MIPS_INS_TGE,
	     cs.MIPS_INS_TGEI,
	     cs.MIPS_INS_TGEIU,
	     cs.MIPS_INS_TGEU,
	     cs.MIPS_INS_TLBGINV,
	     cs.MIPS_INS_TLBGINVF,
	     cs.MIPS_INS_TLBINV,
	     cs.MIPS_INS_TLBINVF,
	     cs.MIPS_INS_TLBP,
	     cs.MIPS_INS_TLBR,
	     cs.MIPS_INS_TLBWI,
	     cs.MIPS_INS_TLBWR,
	     cs.MIPS_INS_TLT,
	     cs.MIPS_INS_TLTI,
	     cs.MIPS_INS_TLTIU,
	     cs.MIPS_INS_TLTU,
	     cs.MIPS_INS_TNE,
	     cs.MIPS_INS_TNEI,
	     cs.MIPS_INS_WAIT:
		return il_nop()
	}
	if is_missing(i.id) {
		util.rz_log(#procedure, #file, #line, .Info, nil, "IL instruction not implemented.\n")
		return nil
	}
	return mips_float_il(i)
}
