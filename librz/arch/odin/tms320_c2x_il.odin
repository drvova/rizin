// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL lifter of the TMS320C2x, which the C5x uses for the instructions that
// both have.
//
// The variables are the accumulator, T, the product P, AR0 to AR7, DP, ARP with its
// buffer ARB, the repeat counter and the status bits that instructions use. SP is
// not a register of the hardware: it models the internal stack, which holds word
// addresses, in the data memory. All memory is one space of bytes, so an address of
// a word is multiplied by two where it is used.
//
// The register of an indirect operand is the one that ARP selects at run time. The
// modes with reverse carry do not modify it. An overflow is sticky, and saturates
// the accumulator in the overflow mode.
//
// The repetition of an instruction and the ports are not modelled: IN reads zero.
package rz_arch

import il "rz:il/odin"

@(private = "file")
WORD_BYTES :: 2
@(private = "file")
ADDRESS_BITS :: 24

// How an addition or subtraction changes the carry.
@(private = "file")
Carry_Mode :: enum {
	Assign,
	Accumulate, // an addition can only set it, a subtraction can only clear it
}

// An integer with the size of an address or a status word.
@(private = "file")
word :: proc "contextless" (value: u64) -> ^il.Pure {
	return il_un(16, value & 0xffff)
}

@(private = "file")
to_byte_address :: proc "contextless" (address: ^il.Pure) -> ^il.Pure {
	return il_mul(il_unsigned(ADDRESS_BITS, address), il_un(ADDRESS_BITS, WORD_BYTES))
}

@(private = "file")
low_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_cast(16, il_false(), value)
}

@(private = "file")
high_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return low_word(il_shiftr0(value, il_un(6, 16)))
}

// The auxiliary register that ARP selects.
@(private = "file")
selected_register :: proc "contextless" () -> ^il.Pure {
	value := il_varg(C2X_AUXILIARY_REGISTERS[7])
	#reverse for name, i in C2X_AUXILIARY_REGISTERS[:7] {
		value = il_ite(il_eq(il_varg("arp"), word(u64(i))), il_varg(name), value)
	}
	return value
}

// The word address of a memory operand.
@(private = "file")
memory_address :: proc "contextless" (operand: ^C55_Operand) -> ^il.Pure {
	if operand.amode != .Direct {
		return selected_register()
	}
	page := il_shiftl0(il_logand(il_varg("dp"), word(0x1ff)), word(7))
	return il_logor(page, word(u64(operand.disp) & 0x7f))
}

// The word address of a direct operand, or nil for an indirect one.
c2x_direct_address :: proc "c" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	return memory_address(operand) if operand.amode == .Direct else nil
}

c2x_read_memory :: proc "contextless" (operand: ^C55_Operand) -> ^il.Pure {
	return il_loadw(16, to_byte_address(memory_address(operand)))
}

c2x_write_memory :: proc "contextless" (operand: ^C55_Operand, value: ^il.Pure) -> ^il.Effect {
	return il_storew(to_byte_address(memory_address(operand)), value)
}

// Store a status word. A direct operand is in the page zero.
@(private = "file")
store_status :: proc "contextless" (operand: ^C55_Operand, value: ^il.Pure) -> ^il.Effect {
	address := word(u64(operand.disp) & 0x7f) if operand.amode == .Direct else selected_register()
	return il_storew(to_byte_address(address), value)
}

// Copy the local "m", which was read from the operand, to the next word.
@(private = "file")
move_to_next_word :: proc "contextless" (operand: ^C55_Operand) -> ^il.Effect {
	return il_storew(to_byte_address(il_add(memory_address(operand), word(1))), il_varl("m"))
}

@(private = "file")
read_program :: proc "contextless" (address: u64) -> ^il.Pure {
	return il_loadw(16, to_byte_address(word(address)))
}

// The position of the memory operand. The C2x and the C5x have the operands of some
// instructions in a different order.
@(private = "file")
memory_index :: proc "contextless" (instruction: ^C55_Instruction) -> (index: int, found: bool) {
	for &operand, i in instruction.ops[:instruction.n_ops] {
		if operand.kind == .Mem {
			return i, true
		}
	}
	return 0, false
}

@(private = "file")
memory_operand :: proc "contextless" (instruction: ^C55_Instruction) -> ^C55_Operand {
	index, _ := memory_index(instruction)
	return &instruction.ops[index]
}

@(private = "file")
constant_operand :: proc "contextless" (instruction: ^C55_Instruction) -> u64 {
	for &operand in instruction.ops[:instruction.n_ops] {
		if operand.kind == .Imm {
			return operand.imm
		}
	}
	return 0
}

// The value of an auxiliary register after the modification, or nil if the mode has
// none.
@(private = "file")
modified_register :: proc "contextless" (mode: C55_Address_Mode, name: cstring) -> ^il.Pure {
	#partial switch mode {
	case .Postinc:
		return il_add(il_varg(name), word(1))
	case .Postdec:
		return il_sub(il_varg(name), word(1))
	case .Postadd:
		return il_add(il_varg(name), il_varg("ar0"))
	case .Postsub:
		return il_sub(il_varg(name), il_varg("ar0"))
	}
	return nil
}

// Assign `values` to the registers for which ARP selects them. All of the values
// are the ones before the first assignment, because at most one register changes.
@(private = "file")
set_selected_register :: proc "contextless" (values: [8]^il.Pure) -> ^il.Effect {
	effects: [8]^il.Effect
	for name, i in C2X_AUXILIARY_REGISTERS {
		is_selected := il_eq(il_varg("arp"), word(u64(i)))
		effects[i] = il_setg(name, il_ite(is_selected, values[i], il_varg(name)))
	}
	return il_seq(..effects[:])
}

// Modify the auxiliary register as the memory operand says. Returns nil if there is
// nothing to do.
@(private = "file")
modify_register :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	index, found := memory_index(instruction)
	if !found {
		return nil
	}
	values: [8]^il.Pure
	for name, i in C2X_AUXILIARY_REGISTERS {
		values[i] = modified_register(instruction.ops[index].amode, name)
		if values[i] == nil {
			return nil
		}
	}
	return set_selected_register(values)
}

@(private = "file")
load_arp :: proc "contextless" (value: u64) -> ^il.Effect {
	return il_seq(il_setg("arb", il_varg("arp")), il_setg("arp", word(value & 7)))
}

// Modify the auxiliary register and load ARP. Returns nil if there is nothing to do.
@(private = "file")
modify_addressing :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	index, found := memory_index(instruction)
	if !found {
		return nil
	}
	modify := modify_register(instruction)
	// A shift, a bit code or a constant can stand between the memory operand and the
	// next value of ARP.
	for &operand in instruction.ops[index + 1:instruction.n_ops] {
		if operand.kind == .Reg && operand.reg.cls == .Ar {
			load := load_arp(u64(operand.reg.num))
			return il_seq(modify, load) if modify != nil else load
		}
	}
	return modify
}

@(private = "file")
then_modify :: proc "contextless" (instruction: ^C55_Instruction, effect: ^il.Effect) -> ^il.Effect {
	modify := modify_addressing(instruction)
	return il_seq(effect, modify) if modify != nil else effect
}

// Read the memory operand into the local "m", execute `body` and modify the auxiliary
// register.
@(private = "file")
with_memory :: proc "contextless" (instruction: ^C55_Instruction, body: ^il.Effect) -> ^il.Effect {
	read := il_setl("m", c2x_read_memory(memory_operand(instruction)))
	return then_modify(instruction, il_seq(read, body))
}

@(private = "file")
store_word :: proc "contextless" (instruction: ^C55_Instruction, value: ^il.Pure) -> ^il.Effect {
	return then_modify(instruction, c2x_write_memory(memory_operand(instruction), value))
}

// Read a status word into the local "m" and execute `body`, which can change ARP. The
// register that ARP selects before that is modified, and ARP is not loaded.
@(private = "file")
load_status :: proc "contextless" (instruction: ^C55_Instruction, body: ^il.Effect) -> ^il.Effect {
	read := il_setl("m", c2x_read_memory(memory_operand(instruction)))
	modify := modify_register(instruction)
	return il_seq(read, il_seq(modify, body) if modify != nil else body)
}

// The bit of the local "m"
@(private = "file")
memory_bit :: proc "contextless" (position: u64) -> ^il.Pure {
	return il_lsb(il_shiftr0(il_varl("m"), il_un(4, position)))
}

// Extend the local "m" to 32 bits: with zeros, or with the sign if SXM is set.
@(private = "file")
extended_memory :: proc "contextless" (use_sxm: bool, shift: u64 = 0) -> ^il.Pure {
	value: ^il.Pure
	if use_sxm {
		value = il_ite(il_varg("sxm"), il_signed(32, il_varl("m")), il_unsigned(32, il_varl("m")))
	} else {
		value = il_unsigned(32, il_varl("m"))
	}
	return il_shiftl0(value, il_un(6, shift)) if shift != 0 else value
}

// The memory operand shifted by the lower four bits of T.
@(private = "file")
memory_shifted_by_t :: proc "contextless" () -> ^il.Pure {
	return il_shiftl0(extended_memory(true), il_logand(il_varg("t"), word(0xf)))
}

// The constant in the second word, shifted by the next operand if there is one.
@(private = "file")
long_constant :: proc "contextless" (instruction: ^C55_Instruction, use_sxm: bool) -> ^il.Pure {
	constant := instruction.ops[0].imm & 0xffff
	shift := instruction.ops[1].imm & 0x1f
	value := il_un(32, constant)
	if use_sxm {
		value = il_ite(il_varg("sxm"), il_sn(32, i64(i16(constant))), value)
	}
	return il_shiftl0(value, il_un(6, shift)) if shift != 0 else value
}

// P shifted as PM says.
@(private = "file")
shifted_product :: proc "contextless" () -> ^il.Pure {
	is_mode :: proc "contextless" (mode: u64) -> ^il.Pure {
		return il_eq(il_varg("pm"), il_un(2, mode))
	}
	right := il_shiftr(il_msb(il_varg("p")), il_varg("p"), il_un(6, 6))
	left_4 := il_ite(is_mode(2), il_shiftl0(il_varg("p"), il_un(6, 4)), right)
	left_1 := il_ite(is_mode(1), il_shiftl0(il_varg("p"), il_un(6, 1)), left_4)
	return il_ite(is_mode(0), il_varg("p"), left_1)
}

@(private = "file")
multiply :: proc "contextless" (x, y: ^il.Pure) -> ^il.Effect {
	return il_setg("p", il_mul(il_signed(32, x), il_signed(32, y)))
}

@(private = "file")
multiply_constant :: proc "contextless" (operand: ^C55_Operand) -> ^il.Effect {
	unused := 64 - operand.width
	factor := i64(operand.imm << unused) >> unused
	return il_setg("p", il_mul(il_signed(32, il_varg("t")), il_sn(32, factor)))
}

// Set the local "ovn" to the overflow of the addition or subtraction of the local
// "av" that turned the local "oa" into "na".
@(private = "file")
detect_overflow :: proc "contextless" (is_subtraction: bool) -> ^il.Effect {
	left := il_varl("oa") if is_subtraction else il_varl("na")
	changed := il_logand(il_logxor(left, il_varl("av")), il_logxor(il_varl("oa"), il_varl("na")))
	return il_setl("ovn", il_msb(changed))
}

// Set the accumulator to the local "na", or to the limit on the side of the local
// "oa" if the local "ovn" is set in the overflow mode.
@(private = "file")
set_saturated :: proc "contextless" () -> ^il.Effect {
	limit := il_ite(il_slt(il_varl("oa"), il_sn(32, 0)), il_un(32, 0x80000000), il_un(32, 0x7fffffff))
	return il_setg("acc", il_ite(il_and(il_varg("ovm"), il_varl("ovn")), limit, il_varl("na")))
}

@(private = "file")
accumulate_overflow :: proc "contextless" () -> ^il.Effect {
	return il_setg("ov", il_or(il_varg("ov"), il_varl("ovn")))
}

// Whether the locals "oa" and "na" show that an addition had a carry.
@(private = "file")
has_carry :: proc "contextless" () -> ^il.Pure {
	return il_ult(il_varl("na"), il_varl("oa"))
}

// Whether the locals "oa" and "na" show that a subtraction had no borrow.
@(private = "file")
has_no_borrow :: proc "contextless" () -> ^il.Pure {
	return il_inv(il_ult(il_varl("oa"), il_varl("na")))
}

@(private = "file")
add :: proc "contextless" (value: ^il.Pure, mode := Carry_Mode.Assign) -> ^il.Effect {
	carry := has_carry()
	if mode == .Accumulate {
		carry = il_or(il_varg("c"), carry)
	}
	return il_seq(
		il_setl("oa", il_varg("acc")),
		il_setl("av", value),
		il_setl("na", il_add(il_varl("oa"), il_varl("av"))),
		il_seq(detect_overflow(false), set_saturated()),
		il_seq(il_setg("c", carry), accumulate_overflow()),
	)
}

@(private = "file")
subtract :: proc "contextless" (value: ^il.Pure, mode := Carry_Mode.Assign) -> ^il.Effect {
	carry := has_no_borrow()
	if mode == .Accumulate {
		carry = il_and(il_varg("c"), carry)
	}
	return il_seq(
		il_setl("oa", il_varg("acc")),
		il_setl("av", value),
		il_setl("na", il_sub(il_varl("oa"), il_varl("av"))),
		il_seq(detect_overflow(true), set_saturated()),
		il_seq(il_setg("c", carry), accumulate_overflow()),
	)
}

// ADDC and SUBB, which keep the carry if the accumulator does not change.
@(private = "file")
add_with_carry :: proc "contextless" (is_subtraction: bool) -> ^il.Effect {
	result, carry: ^il.Pure
	if is_subtraction {
		borrow := il_ite(il_varg("c"), il_un(32, 0), il_un(32, 1))
		result = il_sub(il_sub(il_varl("oa"), il_varl("av")), borrow)
		carry = has_no_borrow()
	} else {
		result = il_add(il_add(il_varl("oa"), il_varl("av")), il_bool_to_bv(il_varg("c"), 32))
		carry = has_carry()
	}
	return il_seq(
		il_setl("oa", il_varg("acc")),
		il_setl("av", extended_memory(false)),
		il_setl("na", result),
		detect_overflow(is_subtraction),
		il_seq(set_saturated(), accumulate_overflow()),
		il_setg("c", il_ite(il_eq(il_varl("na"), il_varl("oa")), il_varg("c"), carry)),
	)
}

// SUBC, one step of a division. SXM extends the divisor only on the C2x.
@(private = "file")
divide_step :: proc "contextless" (arch: C55_Architecture) -> ^il.Effect {
	overflow := il_msb(il_logand(il_logxor(il_varl("oa"), il_varl("av")), il_logxor(il_varl("oa"), il_varl("na"))))
	quotient := il_logor(il_shiftl0(il_varl("na"), il_un(6, 1)), il_un(32, 1))
	fits := il_inv(il_ult(il_varl("oa"), il_varl("av")))
	return il_seq(
		il_setl("oa", il_varg("acc")),
		il_setl("av", extended_memory(arch == .C2x, 15)),
		il_setl("na", il_sub(il_varl("oa"), il_varl("av"))),
		il_setg("ov", il_or(il_varg("ov"), overflow)),
		il_setg("c", has_no_borrow()),
		il_setg("acc", il_ite(fits, quotient, il_shiftl0(il_varl("oa"), il_un(6, 1)))),
	)
}

// Negate the accumulator, if `condition` is nil or holds. The smallest number has no
// positive counterpart: it sets OV and saturates in the overflow mode.
@(private = "file")
negate :: proc "contextless" (condition: ^il.Pure) -> ^il.Effect {
	value := il_ite(il_and(il_varg("ovm"), il_varl("min")), il_un(32, 0x7fffffff), il_neg(il_varg("acc")))
	if condition != nil {
		value = il_ite(condition, value, il_varg("acc"))
	}
	return il_seq(
		il_setl("min", il_eq(il_varg("acc"), il_un(32, 0x80000000))),
		il_setg("ov", il_or(il_varg("ov"), il_varl("min"))),
		il_setg("acc", value),
	)
}

// Shift or rotate the accumulator by one bit. The other bit goes to the carry.
@(private = "file")
shift_accumulator :: proc "contextless" (id: C2x_Id) -> ^il.Effect {
	old := il_varl("oa")
	one := il_un(6, 1)
	value, carry: ^il.Pure
	#partial switch id {
	case .Sfl:
		value, carry = il_shiftl0(old, one), il_msb(il_varl("oa"))
	case .Rol:
		value, carry = il_logor(il_shiftl0(old, one), il_bool_to_bv(il_varg("c"), 32)), il_msb(il_varl("oa"))
	case .Ror:
		top := il_ite(il_varg("c"), il_un(32, 0x80000000), il_un(32, 0))
		value, carry = il_logor(il_shiftr0(old, one), top), il_lsb(il_varl("oa"))
	case:
		signed := il_shiftr(il_msb(il_varl("oa")), old, one)
		value = il_ite(il_varg("sxm"), signed, il_shiftr0(il_varl("oa"), il_un(6, 1)))
		carry = il_lsb(il_varl("oa"))
	}
	return il_seq(il_setl("oa", il_varg("acc")), il_setg("acc", value), il_setg("c", carry))
}

// NORM: shift the accumulator and modify the register if its two highest bits are
// equal and it is not zero, else set TC.
@(private = "file")
normalize :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	bit_30 := il_lsb(il_shiftr0(il_varg("acc"), il_un(5, 30)))
	is_unfinished := il_and(il_non_zero(il_varg("acc")), il_inv(il_xor(il_msb(il_varg("acc")), bit_30)))
	step := il_setg("acc", il_shiftl0(il_varg("acc"), il_un(6, 1)))
	if modify := modify_register(instruction); modify != nil {
		step = il_seq(step, modify)
	}
	return il_branch(is_unfinished, il_seq(il_setg("tc", il_false()), step), il_setg("tc", il_true()))
}

// SACL and SACH
@(private = "file")
store_accumulator :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	value := il_varg("acc")
	if shift := instruction.ops[1].imm & 7; shift != 0 {
		value = il_shiftl0(value, il_un(6, shift))
	}
	return store_word(instruction, low_word(value) if C2x_Id(instruction.id) == .Sacl else high_word(value))
}

@(private = "file")
load_auxiliary :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	name := C2X_AUXILIARY_REGISTERS[instruction.ops[0].reg.num & 7]
	if instruction.ops[1].kind == .Imm {
		return il_setg(name, word(instruction.ops[1].imm))
	}
	// The addressing modifies the register before it is loaded.
	load := il_setg(name, il_varl("m"))
	if modify := modify_addressing(instruction); modify != nil {
		load = il_seq(modify, load)
	}
	return il_seq(il_setl("m", c2x_read_memory(&instruction.ops[1])), load)
}

// ADRK and SBRK
@(private = "file")
add_to_selected_register :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	values: [8]^il.Pure
	for name, i in C2X_AUXILIARY_REGISTERS {
		constant := word(instruction.ops[0].imm & 0xff)
		if C2x_Id(instruction.id) == .Adrk {
			values[i] = il_add(il_varg(name), constant)
		} else {
			values[i] = il_sub(il_varg(name), constant)
		}
	}
	return set_selected_register(values)
}

// CMPR: compare the selected register with AR0.
@(private = "file")
compare_registers :: proc "contextless" (mode: u64) -> ^il.Effect {
	x, y := selected_register(), il_varg("ar0")
	result: ^il.Pure
	switch mode & 3 {
	case 0:
		result = il_eq(x, y)
	case 1:
		result = il_ult(x, y)
	case 2:
		result = il_ugt(x, y)
	case 3:
		result = il_inv(il_eq(x, y))
	}
	return il_setg("tc", result)
}

// Call `target`. The stack holds the word address of the next instruction.
@(private = "file")
call :: proc "contextless" (instruction: ^C55_Instruction, address: u64, target: ^il.Pure) -> ^il.Effect {
	next := (address + u64(instruction.size)) / WORD_BYTES
	return il_seq(move_stack(-1), store_on_stack(word(next)), il_jmp(target))
}

@(private = "file")
move_stack :: proc "contextless" (words: int) -> ^il.Effect {
	if words < 0 {
		return il_setg("sp", il_sub(il_varg("sp"), word(u64(-words))))
	}
	return il_setg("sp", il_add(il_varg("sp"), word(u64(words))))
}

@(private = "file")
store_on_stack :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_storew(to_byte_address(il_varg("sp")), value)
}

@(private = "file")
top_of_stack :: proc "contextless" () -> ^il.Pure {
	return il_loadw(16, to_byte_address(il_varg("sp")))
}

@(private = "file")
push :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(move_stack(-1), store_on_stack(value))
}

// The byte address of a branch to the word address in the lower half of the
// accumulator.
@(private = "file")
accumulator_target :: proc "contextless" () -> ^il.Pure {
	return il_mul(low_word(il_varg("acc")), word(WORD_BYTES))
}

@(private = "file")
constant_target :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Pure {
	return word(instruction.ops[0].imm * WORD_BYTES)
}

// A branch or a call modifies the auxiliary register whether it is taken or not. No
// condition but that of BANZ depends on it, so that it comes first: nothing can
// follow a jump.
@(private = "file")
modify_then :: proc "contextless" (instruction: ^C55_Instruction, effect: ^il.Effect) -> ^il.Effect {
	modify := modify_addressing(instruction)
	return il_seq(modify, effect) if modify != nil else effect
}

@(private = "file")
branch_if :: proc "contextless" (instruction: ^C55_Instruction, condition: ^il.Pure) -> ^il.Effect {
	return modify_then(instruction, il_branch(condition, il_jmp(constant_target(instruction)), il_nop()))
}

// BANZ tests the register before it is modified.
@(private = "file")
branch_if_register_not_zero :: proc "contextless" (instruction: ^C55_Instruction) -> ^il.Effect {
	jump := il_jmp(constant_target(instruction))
	modify := modify_addressing(instruction)
	if modify == nil {
		return il_branch(il_non_zero(selected_register()), jump, il_nop())
	}
	return il_seq(
		il_setl("ba", selected_register()),
		modify,
		il_branch(il_non_zero(il_varl("ba")), jump, il_nop()),
	)
}

@(private = "file")
flag_at :: proc "contextless" (name: cstring, mask: u64) -> ^il.Pure {
	return il_ite(il_varg(name), word(mask), word(0))
}

// The bits 13 to 15 of the local "m": ARP in ST0, ARB in ST1
@(private = "file")
pointer_field :: proc "contextless" () -> ^il.Pure {
	return il_logand(il_shiftr0(il_varl("m"), il_un(4, 13)), word(7))
}

// The status words have only the bits that are modelled, the others are zero.
@(private = "file")
status_0 :: proc "contextless" () -> ^il.Pure {
	value := il_shiftl0(il_unsigned(16, il_varg("arp")), il_un(4, 13))
	value = il_logor(value, flag_at("ov", 1 << 12))
	value = il_logor(value, flag_at("ovm", 1 << 11))
	return il_logor(value, il_logand(il_varg("dp"), word(0x1ff)))
}

@(private = "file")
status_1 :: proc "contextless" () -> ^il.Pure {
	value := il_shiftl0(il_unsigned(16, il_varg("arb")), il_un(4, 13))
	value = il_logor(value, flag_at("tc", 1 << 11))
	value = il_logor(value, flag_at("sxm", 1 << 10))
	value = il_logor(value, flag_at("c", 1 << 9))
	value = il_logor(value, word(0x180)) // always set
	return il_logor(value, il_unsigned(16, il_varg("pm")))
}

@(private = "file")
load_status_0 :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setg("arp", pointer_field()),
		il_setg("ov", memory_bit(12)),
		il_setg("ovm", memory_bit(11)),
		il_setg("dp", il_logand(il_varl("m"), word(0x1ff))),
	)
}

@(private = "file")
load_status_1 :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setg("tc", memory_bit(11)),
		il_setg("sxm", memory_bit(10)),
		il_setg("c", memory_bit(9)),
		il_setg("pm", il_cast(2, il_false(), il_varl("m"))),
		il_setg("arp", pointer_field()),
		il_setg("arb", pointer_field()),
	)
}

// Store a status word, without a new value of ARP.
@(private = "file")
save_status :: proc "contextless" (instruction: ^C55_Instruction, value: ^il.Pure) -> ^il.Effect {
	store := store_status(memory_operand(instruction), value)
	modify := modify_register(instruction)
	return il_seq(store, modify) if modify != nil else store
}

// Lift an instruction of the C2x, or one of the C5x with a number of the C2x.
c2x_lift :: proc "c" (instruction: ^C55_Instruction, address: u64) -> ^il.Effect {
	ops := &instruction.ops
	switch id := C2x_Id(instruction.id); id {
	case .Nop, .Cnfd, .Cnfp, .Conf, .Rfsm, .Sfsm, .Rhm, .Shm, .Rtxm, .Stxm, .Fort, .Rxf, .Sxf, .Eint, .Dint, .Idle:
		return il_nop()
	case .Mar, .Out:
		modify := modify_addressing(instruction)
		return modify if modify != nil else il_nop()
	case .Larp:
		return load_arp(ops[0].imm)

	// Modes
	case .Rc:
		return il_setg("c", il_false())
	case .Sc:
		return il_setg("c", il_true())
	case .Rtc:
		return il_setg("tc", il_false())
	case .Stc:
		return il_setg("tc", il_true())
	case .Rovm:
		return il_setg("ovm", il_false())
	case .Sovm:
		return il_setg("ovm", il_true())
	case .Rsxm:
		return il_setg("sxm", il_false())
	case .Ssxm:
		return il_setg("sxm", il_true())
	case .Spm:
		return il_setg("pm", il_un(2, ops[0].imm & 3))

	// Constants
	case .Zac:
		return il_setg("acc", il_un(32, 0))
	case .Lack:
		return il_setg("acc", il_un(32, ops[0].imm & 0xff))
	case .Ldpk:
		return il_setg("dp", word(ops[0].imm & 0x1ff))
	case .Lark:
		return il_setg(C2X_AUXILIARY_REGISTERS[ops[0].reg.num & 7], word(ops[1].imm & 0xff))
	case .Lrlk:
		return il_setg(C2X_AUXILIARY_REGISTERS[ops[0].reg.num & 7], word(ops[1].imm))
	case .Addk:
		return add(il_un(32, ops[0].imm & 0xff))
	case .Subk:
		return subtract(il_un(32, ops[0].imm & 0xff))
	case .Lalk:
		return il_setg("acc", long_constant(instruction, true))
	case .Adlk:
		return add(long_constant(instruction, true))
	case .Sblk:
		return subtract(long_constant(instruction, true))
	case .Andk:
		return il_setg("acc", il_logand(il_varg("acc"), long_constant(instruction, false)))
	case .Ork:
		return il_setg("acc", il_logor(il_varg("acc"), long_constant(instruction, false)))
	case .Xork:
		return il_setg("acc", il_logxor(il_varg("acc"), long_constant(instruction, false)))

	// Accumulator
	case .Abs:
		return il_seq(negate(il_slt(il_varg("acc"), il_sn(32, 0))), il_setg("c", il_false()))
	case .Neg:
		return il_seq(il_setg("c", il_is_zero(il_varg("acc"))), negate(nil))
	case .Cmpl:
		return il_setg("acc", il_lognot(il_varg("acc")))
	case .Sfl, .Sfr, .Rol, .Ror:
		return shift_accumulator(id)
	case .Norm:
		return normalize(instruction)
	case .Pac:
		return il_setg("acc", shifted_product())
	case .Apac:
		return add(shifted_product())
	case .Spac:
		return subtract(shifted_product())
	case .Lac:
		return with_memory(instruction, il_setg("acc", extended_memory(true, ops[1].imm)))
	case .Lact:
		return with_memory(instruction, il_setg("acc", memory_shifted_by_t()))
	case .Zalh:
		return with_memory(instruction, il_setg("acc", extended_memory(false, 16)))
	case .Zals:
		return with_memory(instruction, il_setg("acc", extended_memory(false)))
	case .Zalr:
		return with_memory(instruction, il_setg("acc", il_logor(extended_memory(false, 16), il_un(32, 0x8000))))
	case .Add:
		mode: Carry_Mode = .Accumulate if ops[1].imm == 16 else .Assign
		return with_memory(instruction, add(extended_memory(true, ops[1].imm), mode))
	case .Adds:
		return with_memory(instruction, add(extended_memory(false)))
	case .Addt:
		return with_memory(instruction, add(memory_shifted_by_t()))
	case .Addh:
		return with_memory(instruction, add(extended_memory(false, 16), .Accumulate))
	case .Sub:
		mode: Carry_Mode = .Accumulate if ops[1].imm == 16 else .Assign
		return with_memory(instruction, subtract(extended_memory(true, ops[1].imm), mode))
	case .Subs:
		return with_memory(instruction, subtract(extended_memory(false)))
	case .Subt:
		return with_memory(instruction, subtract(memory_shifted_by_t()))
	case .Subh:
		return with_memory(instruction, subtract(extended_memory(false, 16), .Accumulate))
	case .Addc, .Subb:
		return with_memory(instruction, add_with_carry(id == .Subb))
	case .Subc:
		return with_memory(instruction, divide_step(instruction.arch))
	case .And:
		return with_memory(instruction, il_setg("acc", il_logand(il_varg("acc"), extended_memory(false))))
	case .Or:
		return with_memory(instruction, il_setg("acc", il_logor(il_varg("acc"), extended_memory(false))))
	case .Xor:
		return with_memory(instruction, il_setg("acc", il_logxor(il_varg("acc"), extended_memory(false))))
	case .Sacl, .Sach:
		return store_accumulator(instruction)

	// Multiplier. The instructions that also add the old product do that first.
	case .Lt:
		return with_memory(instruction, il_setg("t", il_varl("m")))
	case .Lta:
		return with_memory(instruction, il_seq(il_setg("t", il_varl("m")), add(shifted_product())))
	case .Ltp:
		return with_memory(instruction, il_seq(il_setg("t", il_varl("m")), il_setg("acc", shifted_product())))
	case .Lts:
		return with_memory(instruction, il_seq(il_setg("t", il_varl("m")), subtract(shifted_product())))
	case .Ltd:
		return with_memory(
			instruction,
			il_seq(il_setg("t", il_varl("m")), move_to_next_word(&ops[0]), add(shifted_product())),
		)
	case .Lph:
		low := il_logand(il_varg("p"), il_un(32, 0xffff))
		return with_memory(instruction, il_setg("p", il_logor(low, extended_memory(false, 16))))
	case .Spl:
		return store_word(instruction, low_word(shifted_product()))
	case .Sph:
		return store_word(instruction, high_word(shifted_product()))
	case .Mpyk:
		return multiply_constant(&ops[0])
	case .Mpy:
		if ops[0].kind == .Imm {
			return multiply_constant(&ops[0])
		}
		return with_memory(instruction, multiply(il_varl("m"), il_varg("t")))
	case .Mpyu:
		product := il_mul(extended_memory(false), il_unsigned(32, il_varg("t")))
		return with_memory(instruction, il_setg("p", product))
	case .Mpya:
		return il_seq(add(shifted_product()), with_memory(instruction, multiply(il_varl("m"), il_varg("t"))))
	case .Mpys:
		return il_seq(subtract(shifted_product()), with_memory(instruction, multiply(il_varl("m"), il_varg("t"))))
	case .Sqra, .Sqrs:
		square := il_seq(il_setg("t", il_varl("m")), multiply(il_varl("m"), il_varl("m")))
		accumulate := add(shifted_product()) if id == .Sqra else subtract(shifted_product())
		return il_seq(accumulate, with_memory(instruction, square))
	case .Mac:
		product := multiply(il_varl("m"), read_program(constant_operand(instruction)))
		body := il_seq(il_setg("t", il_varl("m")), product)
		return il_seq(add(shifted_product()), with_memory(instruction, body))
	case .Macd:
		product := multiply(il_varl("m"), read_program(constant_operand(instruction)))
		move := move_to_next_word(memory_operand(instruction))
		body := il_seq(il_setg("t", il_varl("m")), move, product)
		return il_seq(add(shifted_product()), with_memory(instruction, body))

	// Bits
	case .Bit:
		return with_memory(instruction, il_setg("tc", memory_bit(15 - constant_operand(instruction) & 0xf)))
	case .Bitt:
		position := il_sub(word(15), il_logand(il_varg("t"), word(0xf)))
		return with_memory(instruction, il_setg("tc", il_lsb(il_shiftr0(il_varl("m"), position))))

	// Auxiliary registers
	case .Lar:
		return load_auxiliary(instruction)
	case .Sar:
		return store_word(instruction, il_varg(C2X_AUXILIARY_REGISTERS[ops[0].reg.num & 7]))
	case .Adrk, .Sbrk:
		return add_to_selected_register(instruction)
	case .Cmpr:
		return compare_registers(ops[0].imm)

	// Moves
	case .Dmov:
		return with_memory(instruction, move_to_next_word(&ops[0]))
	case .Tblr:
		return store_word(instruction, il_loadw(16, to_byte_address(low_word(il_varg("acc")))))
	case .Tblw:
		return with_memory(instruction, il_storew(to_byte_address(low_word(il_varg("acc"))), il_varl("m")))
	case .Blkp, .Blkd:
		return store_word(instruction, read_program(ops[0].imm))
	case .In:
		return store_word(instruction, word(0))
	case .Push:
		return push(low_word(il_varg("acc")))
	case .Pop:
		return il_seq(il_setg("acc", il_unsigned(32, top_of_stack())), move_stack(1))
	case .Pshd:
		return with_memory(instruction, push(il_varl("m")))
	case .Popd:
		store := c2x_write_memory(memory_operand(instruction), il_varl("v"))
		return then_modify(instruction, il_seq(il_setl("v", top_of_stack()), move_stack(1), store))

	// Status
	case .Lst:
		return load_status(instruction, load_status_0())
	case .Lst1:
		return load_status(instruction, load_status_1())
	case .Sst:
		return save_status(instruction, status_0())
	case .Sst1:
		return save_status(instruction, status_1())

	// The counter of the C5x has 16 bits, that of the C2x has eight.
	case .Rptk:
		return il_setg("rptc", word(ops[0].imm & 0xff))
	case .Rpt:
		if ops[0].kind == .Imm {
			return il_setg("rptc", word(ops[0].imm))
		}
		count := il_varl("m")
		if instruction.arch == .C2x {
			count = il_logand(count, word(0xff))
		}
		return with_memory(instruction, il_setg("rptc", count))

	// Control flow
	case .B:
		return modify_then(instruction, il_jmp(constant_target(instruction)))
	case .Bacc:
		return il_jmp(accumulator_target())
	case .Call:
		return modify_then(instruction, call(instruction, address, constant_target(instruction)))
	case .Cala:
		return call(instruction, address, accumulator_target())
	case .Ret:
		return il_seq(il_setl("r", top_of_stack()), move_stack(1), il_jmp(il_mul(il_varl("r"), word(WORD_BYTES))))
	case .Trap:
		vector: u64 = 30 if instruction.arch == .C2x else 0x22
		return call(instruction, address, word(vector * WORD_BYTES))
	case .Bz:
		return branch_if(instruction, il_is_zero(il_varg("acc")))
	case .Bnz:
		return branch_if(instruction, il_non_zero(il_varg("acc")))
	case .Bgz:
		return branch_if(instruction, il_sgt(il_varg("acc"), il_sn(32, 0)))
	case .Blz:
		return branch_if(instruction, il_slt(il_varg("acc"), il_sn(32, 0)))
	case .Bgez:
		return branch_if(instruction, il_sge(il_varg("acc"), il_sn(32, 0)))
	case .Blez:
		return branch_if(instruction, il_sle(il_varg("acc"), il_sn(32, 0)))
	case .Bc:
		return branch_if(instruction, il_varg("c"))
	case .Bnc:
		return branch_if(instruction, il_inv(il_varg("c")))
	case .Bbz:
		return branch_if(instruction, il_inv(il_varg("tc")))
	case .Bbnz:
		return branch_if(instruction, il_varg("tc"))
	case .Bv, .Bnv:
		// Both clear OV if it is set.
		jump := il_jmp(constant_target(instruction))
		clear := il_setg("ov", il_false())
		if id == .Bv {
			return modify_then(instruction, il_branch(il_varg("ov"), il_seq(clear, jump), il_nop()))
		}
		return modify_then(instruction, il_branch(il_inv(il_varg("ov")), jump, clear))
	case .Banz:
		return branch_if_register_not_zero(instruction)
	// The other instructions are not lifted.
	case .Invalid, .Ldp, .Bioz:
	}
	return nil
}

// The last element is nil and ends the list.
@(rodata, private = "file")
REGISTERS := [26]cstring {
	0  = "acc",
	1  = "t",
	2  = "p",
	3  = "ar0",
	4  = "ar1",
	5  = "ar2",
	6  = "ar3",
	7  = "ar4",
	8  = "ar5",
	9  = "ar6",
	10 = "ar7",
	11 = "arp",
	12 = "dp",
	13 = "st0",
	14 = "st1",
	15 = "pc",
	16 = "sp",
	17 = "c",
	18 = "ov",
	19 = "tc",
	20 = "ovm",
	21 = "sxm",
	22 = "pm",
	23 = "arb",
	24 = "rptc",
}

// The program counter has 16 bits, so that it only reaches the lower half of the code.
tms320_c2x_il_config :: proc "contextless" () -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(16, true, ADDRESS_BITS)
	if config != nil {
		config.reg_bindings = raw_data(REGISTERS[:])
	}
	return config
}
