// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the V850. The general registers are read as globals, but written
// with set_general(), because r0 is always zero.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// The bits of the PSW which are used here.
@(private = "file")
Status_Flag :: enum u32 {
	Zero               = 0,
	Sign               = 1,
	Overflow           = 2,
	Carry              = 3,
	Saturated          = 4,
	Interrupt_Disabled = 5,
	Exception          = 6,
	Non_Maskable       = 7,
	User_Mode          = 30,
}

@(private = "file")
Flag_Value :: struct {
	flag:  Status_Flag,
	value: ^il.Pure,
}

// The effects of one instruction. pushsp with all registers has the most.
@(private = "file")
Effects :: struct {
	items: [100]^il.Effect,
	count: int,
}

v850_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(32, false, 32)
	config.reg_bindings = v850_registers()
	return config
}

@(private = "file")
add_effects :: proc "contextless" (effects: ^Effects, items: ..^il.Effect) {
	for item in items {
		effects.items[effects.count] = item
		effects.count += 1
	}
}

@(private = "file")
sequence :: proc "contextless" (effects: ^Effects) -> ^il.Effect {
	return il_seq(..effects.items[:effects.count])
}

@(private = "file")
general :: proc "contextless" (index: u8) -> ^il.Pure {
	return il_varg(v850_register(index))
}

@(private = "file")
set_general :: proc "contextless" (index: u8, value: ^il.Pure) -> ^il.Effect {
	if index == V850_ZERO {
		il.rz_il_op_pure_free(value)
		return il_nop()
	}
	return il_setg(v850_register(index), value)
}

@(private = "file")
result :: #force_inline proc "contextless" () -> ^il.Pure {
	return il_varl("result")
}

@(private = "file")
program_counter :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
	return il_u32(u64(instruction.address))
}

@(private = "file")
number :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
	return il_s32(i64(instruction.number))
}

@(private = "file")
signed_part :: proc "contextless" (value: ^il.Pure, bits: u32) -> ^il.Pure {
	return il_sextract32(value, il_u32(0), il_u32(u64(bits)))
}

@(private = "file")
upper_word :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(32, il_shiftr0(value, il_u32(32)))
}

// Whether the second operand of an operation is the number, not a register.
@(private = "file")
has_number :: proc "contextless" (instruction: ^V850_Instruction) -> bool {
	#partial switch instruction.operands {
	case .Number_2, .Number_12, .Number_23, .Condition_Number_23:
		return true
	}
	return false
}

@(private = "file")
number_or_register :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
	return number(instruction) if has_number(instruction) else general(instruction.reg1)
}

// The operands of an operation. The first one is the minuend, except for satsubr
// and subr. Both have to be used.
@(private = "file")
operands :: proc "contextless" (instruction: ^V850_Instruction) -> (first, second: ^il.Pure) {
	first = general(instruction.reg1 if instruction.operands == .Number_12 else instruction.reg2)
	second = number_or_register(instruction)
	return
}

@(private = "file")
flag_is_set :: proc "contextless" (flag: Status_Flag) -> ^il.Pure {
	return il_non_zero(il_logand(il_shiftr0(il_varg("PSW"), il_u32(u64(flag))), il_u32(1)))
}

// Set only the given flags of the PSW, which keeps its other bits.
@(private = "file")
set_flags :: proc "contextless" (values: ..Flag_Value) -> ^il.Effect {
	mask: u32
	bits: ^il.Pure
	for item in values {
		mask |= 1 << u32(item.flag)
		bit := il_shiftl0(il_bool_to_bv(item.value, 32), il_u32(u64(item.flag)))
		bits = il_logor(bits, bit) if bits != nil else bit
	}
	return il_setg("PSW", il_logor(il_logand(il_varg("PSW"), il_u32(u64(~mask))), bits))
}

// Copy Z, S, OV, CY and SAT between the PSW and a register which saves it.
@(private = "file")
copy_flags :: proc "contextless" (destination, source: cstring) -> ^il.Effect {
	kept := il_logand(il_varg(destination), il_u32(0xffffffe0))
	return il_setg(destination, il_logor(kept, il_logand(il_varg(source), il_u32(0x1f))))
}

@(private = "file")
sign_of_result :: proc "contextless" () -> Flag_Value {
	return {.Sign, il_msb(result())}
}

@(private = "file")
zero_of_result :: proc "contextless" () -> Flag_Value {
	return {.Zero, il_is_zero(result())}
}

@(private = "file")
set_logic_flags :: proc "contextless" () -> ^il.Effect {
	return set_flags({.Overflow, il_false()}, sign_of_result(), zero_of_result())
}

@(private = "file")
set_shift_flags :: proc "contextless" (carry: ^il.Pure) -> ^il.Effect {
	return set_flags({.Carry, carry}, {.Overflow, il_false()}, sign_of_result(), zero_of_result())
}

@(private = "file")
is_less :: proc "contextless" () -> ^il.Pure {
	return il_xor(flag_is_set(.Sign), flag_is_set(.Overflow))
}

@(private = "file")
lift_condition :: proc "contextless" (condition: V850_Condition) -> ^il.Pure {
	switch condition {
	case .Overflow:
		return flag_is_set(.Overflow)
	case .No_Overflow:
		return il_inv(flag_is_set(.Overflow))
	case .Lower:
		return flag_is_set(.Carry)
	case .Not_Lower:
		return il_inv(flag_is_set(.Carry))
	case .Equal:
		return flag_is_set(.Zero)
	case .Not_Equal:
		return il_inv(flag_is_set(.Zero))
	case .Not_Higher:
		return il_or(flag_is_set(.Carry), flag_is_set(.Zero))
	case .Higher:
		return il_inv(il_or(flag_is_set(.Carry), flag_is_set(.Zero)))
	case .Negative:
		return flag_is_set(.Sign)
	case .Positive:
		return il_inv(flag_is_set(.Sign))
	case .Less:
		return is_less()
	case .Greater_Equal:
		return il_inv(is_less())
	case .Less_Equal:
		return il_or(is_less(), flag_is_set(.Zero))
	case .Greater:
		return il_inv(il_or(is_less(), flag_is_set(.Zero)))
	case .Saturated:
		return flag_is_set(.Saturated)
	case .Always:
	}
	return il_true()
}

@(private = "file")
lift_logic :: proc "contextless" (instruction: ^V850_Instruction, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("result", value), set_logic_flags(), set_general(instruction.reg2, result()))
}

@(private = "file")
Sum_Option :: enum {
	Subtract,
	Saturate,
}

// Add or subtract the second operand and the carry, which can be nil, and set
// the flags. The local variable "result" holds the value of the instruction then,
// but no register was written, so that the operands are still there.
@(private = "file")
lift_sum :: proc "contextless" (first, second, carry: ^il.Pure, options: bit_set[Sum_Option] = {}) -> ^il.Effect {
	subtract, saturate := .Subtract in options, .Saturate in options
	name: cstring = "_sum" if saturate else "result"

	// There is a borrow if the minuend is less than the subtrahend, and a carry
	// if the sum is less than an operand
	compare :: proc "contextless" (first, second: ^il.Pure, name: cstring, subtract, or_equal: bool) -> ^il.Pure {
		value := il_dup(first) if subtract else il_varl(name)
		limit := il_dup(second if subtract else first)
		return il_ule(value, limit) if or_equal else il_ult(value, limit)
	}
	has_carry := compare(first, second, name, subtract, false)
	if carry != nil {
		has_carry = il_ite(carry, compare(first, second, name, subtract, true), has_carry)
	}

	signs := il_logxor(il_dup(first), il_dup(second) if subtract else il_varl(name))
	signs = il_logand(signs, il_logxor(il_dup(first if subtract else second), il_varl(name)))
	overflow := il_msb(signs)
	bound := il_ite(il_msb(il_dup(first)), il_u32(0x80000000), il_u32(0x7fffffff)) if saturate else nil

	sum := il_sub(first, second) if subtract else il_add(first, second)
	if carry != nil {
		bit := il_bool_to_bv(il_dup(carry), 32)
		sum = il_sub(sum, bit) if subtract else il_add(sum, bit)
	}
	if !saturate {
		return il_seq(
			il_setl(name, sum),
			set_flags({.Carry, has_carry}, {.Overflow, overflow}, sign_of_result(), zero_of_result()),
		)
	}
	return il_seq(
		il_setl(name, sum),
		il_setl("_overflow", overflow),
		il_setl("result", il_ite(il_varl("_overflow"), bound, il_varl(name))),
		set_flags(
			{.Carry, has_carry},
			{.Overflow, il_varl("_overflow")},
			sign_of_result(),
			zero_of_result(),
			// This one stays set until the program clears it
			{.Saturated, il_or(flag_is_set(.Saturated), il_varl("_overflow"))},
		),
	)
}

@(private = "file")
lift_arithmetic :: proc "contextless" (instruction: ^V850_Instruction, options: bit_set[Sum_Option] = {}) -> ^il.Effect {
	first, second := operands(instruction)
	if instruction.opcode == .Subr || instruction.opcode == .Satsubr {
		first, second = second, first
	}
	carry := lift_condition(instruction.condition) if instruction.opcode == .Adf || instruction.opcode == .Sbf else nil
	return il_seq(lift_sum(first, second, carry, options), set_general(v850_destination(instruction), result()))
}

// How far a shift or rotation moves the bits.
@(private = "file")
distance :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
	if has_number(instruction) {
		return number(instruction)
	}
	return il_logand(general(instruction.reg1), il_u32(0x1f))
}

// Shift reg2. CY is the last bit which is shifted out.
@(private = "file")
lift_shift :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	value: ^il.Pure
	#partial switch instruction.opcode {
	case .Shl:
		value = il_shiftl0(general(instruction.reg2), distance(instruction))
	case .Shr:
		value = il_shiftr0(general(instruction.reg2), distance(instruction))
	case:
		value = il_shiftra(general(instruction.reg2), distance(instruction))
	}
	last: ^il.Pure
	if instruction.opcode == .Shl {
		last = il_sub(il_u32(32), distance(instruction))
	} else {
		last = il_sub(distance(instruction), il_u32(1))
	}
	carry := il_and(il_non_zero(distance(instruction)), il_lsb(il_shiftr0(general(instruction.reg2), last)))
	return il_seq(
		il_setl("result", value),
		set_shift_flags(carry),
		set_general(v850_destination(instruction), result()),
	)
}

@(private = "file")
lift_rotation :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	left := il_shiftl0(il_varlp("_expr"), il_varlp("_n"))
	right := il_shiftr0(il_varlp("_expr"), il_sub(il_u32(32), il_varlp("_n")))
	rotated := il_let("_expr", general(instruction.reg2), il_let("_n", distance(instruction), il_logor(left, right)))
	return il_seq(
		il_setl("result", rotated),
		set_shift_flags(il_and(il_lsb(result()), il_non_zero(distance(instruction)))),
		set_general(instruction.reg3, result()),
	)
}

// Jump relative to the instruction.
@(private = "file")
lift_jump :: proc "contextless" (instruction: ^V850_Instruction) -> (set_target, jump: ^il.Effect) {
	target := il_add(program_counter(instruction), number(instruction))
	return il_setl("_pc", target), il_jmp(il_varl("_pc"))
}

@(private = "file")
lift_call :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	next := il_add(program_counter(instruction), il_u32(u64(instruction.size)))
	#partial switch instruction.operands {
	case .Target_1:
		return il_seq(set_general(instruction.reg1, next), lift_jump(instruction))
	case .Target_2:
		return il_seq(set_general(instruction.reg2, next), lift_jump(instruction))
	}
	return il_seq(
		set_general(instruction.reg3, next),
		il_setl("_pc", general(instruction.reg1)),
		il_jmp(il_varl("_pc")),
	)
}

// Test and change one bit of a byte. Z is set if the bit was zero.
@(private = "file")
lift_bit :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	mask, address: ^il.Pure
	if instruction.operands == .Bit_Register {
		mask = il_shiftl0(il_u8(1), il_logand(general(instruction.reg2), il_u32(7)))
		address = general(instruction.reg1)
	} else {
		mask = il_u8(1 << (instruction.reg2 & 7))
		address = il_add(general(instruction.reg1), number(instruction))
	}
	value: ^il.Pure
	#partial switch instruction.opcode {
	case .Set1:
		value = il_logor(il_varl("_val"), il_dup(mask))
	case .Clr1:
		value = il_logand(il_varl("_val"), il_lognot(il_dup(mask)))
	case .Not1:
		value = il_logxor(il_varl("_val"), il_dup(mask))
	}
	effects: Effects
	add_effects(
		&effects,
		il_setl("_adr", address),
		il_setl("_val", il_loadw(8, il_varl("_adr"))),
		set_flags({.Zero, il_is_zero(il_logand(il_varl("_val"), mask))}),
	)
	if value != nil {
		add_effects(&effects, il_storew(il_varl("_adr"), value))
	}
	return sequence(&effects)
}

@(private = "file")
set_address :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	return il_setl("_adr", il_add(general(instruction.reg1), number(instruction)))
}

@(private = "file")
lift_load :: proc "contextless" (instruction: ^V850_Instruction, bits: u32, is_signed := false) -> ^il.Effect {
	value := il_loadw(bits, il_varl("_adr"))
	if bits < 32 {
		value = il_unsigned(32, value)
	}
	if is_signed {
		value = il_let("_v", value, signed_part(il_varlp("_v"), bits))
	}
	return il_seq(set_address(instruction), set_general(instruction.reg2, value))
}

// nil for an odd register, because the pairs start with an even one.
@(private = "file")
lift_load_pair :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	if instruction.reg2 & 1 != 0 {
		return nil
	}
	return il_seq(
		set_address(instruction),
		il_setl("_src_v", il_loadw(64, il_varl("_adr"))),
		set_general(instruction.reg2, il_unsigned(32, il_varl("_src_v"))),
		set_general(instruction.reg2 + 1, upper_word(il_varl("_src_v"))),
	)
}

// nil for an odd register of a pair, as for loads.
@(private = "file")
lift_store :: proc "contextless" (instruction: ^V850_Instruction, bits: u32) -> ^il.Effect {
	if bits == 64 && instruction.reg2 & 1 != 0 {
		return nil
	}
	value := general(instruction.reg2)
	if bits < 32 {
		value = il_unsigned(bits, value)
	} else if bits == 64 {
		value = il_append(general(instruction.reg2 + 1), value)
	}
	return il_seq(set_address(instruction), il_storew(il_varl("_adr"), value))
}

// An exception of the EI level. The target is read after the change of the PSW.
@(private = "file")
lift_exception :: proc "contextless" (instruction: ^V850_Instruction, cause: u32, target: ^il.Effect) -> ^il.Effect {
	return il_seq(
		il_setg("EIPC", il_add(program_counter(instruction), il_u32(u64(instruction.size)))),
		il_setg("EIPSW", il_varg("PSW")),
		il_setg("EIIC", il_u32(u64(cause))),
		set_flags({.User_Mode, il_false()}, {.Exception, il_true()}, {.Interrupt_Disabled, il_true()}),
		target,
	)
}

@(private = "file")
lift_fatal_exception :: proc "contextless" (return_address, cause, handler: u32) -> ^il.Effect {
	return il_seq(
		il_setg("FEPC", il_u32(u64(return_address))),
		il_setg("FEPSW", il_varg("PSW")),
		il_setg("FEIC", il_u32(u64(cause))),
		set_flags(
			{.User_Mode, il_false()},
			{.Non_Maskable, il_true()},
			{.Exception, il_true()},
			{.Interrupt_Disabled, il_true()},
		),
		il_jmp(il_u32(u64(handler))),
	)
}

// The address of a vector above the size of the table is the one of the first.
@(private = "file")
lift_syscall :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	vector := u64(instruction.number)
	is_valid := il_ule(il_u32(vector), il_logand(il_varg("SCCFG"), il_u32(0xff)))
	entry := il_add(il_varg("SCBP"), il_shiftl0(il_u32(vector), il_u32(2)))
	target := il_seq(
		il_setl("_adr", il_ite(is_valid, entry, il_varg("SCBP"))),
		il_jmp(il_add(il_varg("SCBP"), il_loadw(32, il_varl("_adr")))),
	)
	return lift_exception(instruction, 0x8000 + u32(vector), target)
}

// The lower 2 bits of the stack pointer are ignored by accesses.
@(private = "file")
set_stack_address :: proc "contextless" () -> ^il.Effect {
	return il_setl("_adr", il_logand(il_varl("_tmp"), il_u32(0xfffffffc)))
}

@(private = "file")
add_push :: proc "contextless" (effects: ^Effects, register: u8) {
	add_effects(
		effects,
		il_setl("_tmp", il_sub(il_varl("_tmp"), il_u32(4))),
		set_stack_address(),
		il_storew(il_varl("_adr"), general(register)),
	)
}

// The value is skipped if the register is r0.
@(private = "file")
add_pop :: proc "contextless" (effects: ^Effects, register: u8) {
	add_effects(
		effects,
		set_stack_address(),
		set_general(register, il_loadw(32, il_varl("_adr"))),
		il_setl("_tmp", il_add(il_varl("_tmp"), il_u32(4))),
	)
}

@(private = "file")
frame_size :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
	return il_shiftl0(il_u32(u64(instruction.frame)), il_u32(2))
}

@(private = "file")
lift_prepare :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	effects: Effects
	add_effects(&effects, il_setl("_tmp", il_varg("sp")))
	for register in 0 ..< 32 {
		if register in instruction.saved {
			add_push(&effects, u8(register))
		}
	}
	add_effects(&effects, il_setg("sp", il_sub(il_varl("_tmp"), frame_size(instruction))))
	#partial switch instruction.operands {
	case .Prepare_Stack_Pointer:
		add_effects(&effects, il_setg("ep", il_varg("sp")))
	case .Prepare_Number:
		add_effects(&effects, il_setg("ep", number(instruction)))
	}
	return sequence(&effects)
}

@(private = "file")
lift_dispose :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	returns := instruction.reg1 != V850_ZERO
	effects: Effects
	add_effects(&effects, il_setl("_tmp", il_add(il_varg("sp"), frame_size(instruction))))
	for register := 31; register >= 0; register -= 1 {
		if register in instruction.saved {
			add_pop(&effects, u8(register))
		}
	}
	if returns {
		// The register can be sp
		add_effects(&effects, il_setl("_pc", general(instruction.reg1)))
	}
	add_effects(&effects, il_setg("sp", il_varl("_tmp")))
	if returns {
		add_effects(&effects, il_jmp(il_varl("_pc")))
	}
	return sequence(&effects)
}

// Push or pop the registers from reg1 to reg3.
@(private = "file")
lift_range :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	first, last := instruction.reg1, instruction.reg3
	if first > last {
		return il_nop()
	}
	effects: Effects
	add_effects(&effects, il_setl("_tmp", il_varg("sp")))
	for index in 0 ..= last - first {
		if instruction.opcode == .Pushsp {
			add_push(&effects, first + index)
		} else {
			register := last - index
			add_pop(&effects, V850_ZERO if register == V850_STACK_POINTER else register)
		}
	}
	add_effects(&effects, il_setg("sp", il_varl("_tmp")))
	return sequence(&effects)
}

@(private = "file")
lift_bit_field :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	position := u64(instruction.number)
	mask := (u64(1) << instruction.width - 1) << position & 0xffffffff
	kept := il_logand(general(instruction.reg2), il_u32(~mask & 0xffffffff))
	inserted := il_logand(il_shiftl0(general(instruction.reg1), il_u32(position)), il_u32(mask))
	return lift_logic(instruction, il_logor(kept, inserted))
}

// Reorder the bytes or halfwords of reg2. CY is set if one of these parts is
// zero. bsh and hsh only check those of the lower halfword.
@(private = "file")
lift_swap :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	part :: proc "contextless" (instruction: ^V850_Instruction, position, bits: u32) -> ^il.Pure {
		return il_unsigned(bits, il_extract32(general(instruction.reg2), il_u32(u64(position)), il_u32(u64(bits))))
	}
	value: ^il.Pure
	step, end: u32 = 8, 16
	#partial switch instruction.opcode {
	case .Bsh:
		high := il_append(part(instruction, 16, 8), part(instruction, 24, 8))
		value = il_append(high, il_append(part(instruction, 0, 8), part(instruction, 8, 8)))
	case .Bsw:
		high := il_append(part(instruction, 0, 8), part(instruction, 8, 8))
		value = il_append(high, il_append(part(instruction, 16, 8), part(instruction, 24, 8)))
		end = 32
	case .Hsw:
		value = il_append(part(instruction, 0, 16), part(instruction, 16, 16))
		step, end = 16, 32
	case .Hsh:
		value = general(instruction.reg2)
		step = 16
	}
	mask := u32(1) << step - 1
	carry := il_is_zero(il_logand(result(), il_u32(u64(mask))))
	for position := step; position < end; position += step {
		carry = il_or(carry, il_is_zero(il_logand(result(), il_u32(u64(mask << position)))))
	}
	checked := result() if end == 32 else il_logand(result(), il_u32(0xffff))
	return il_seq(
		il_setl("result", value),
		set_flags({.Carry, carry}, {.Overflow, il_false()}, sign_of_result(), {.Zero, il_is_zero(checked)}),
		set_general(instruction.reg3, result()),
	)
}

// Search the first 0 or 1 from the left or right side. The result is its
// position, which starts with 1, or 0 if there is none.
@(private = "file")
lift_search :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	searches_one := instruction.opcode == .Sch1l || instruction.opcode == .Sch1r
	is_other, next: ^il.Pure
	if instruction.opcode == .Sch0l || instruction.opcode == .Sch1l {
		is_other = il_msb(il_varl("_tmp"))
		next = il_shiftl0(il_varl("_tmp"), il_u32(1))
	} else {
		is_other = il_lsb(il_varl("_tmp"))
		next = il_shiftr0(il_varl("_tmp"), il_u32(1))
	}
	if searches_one {
		is_other = il_inv(is_other)
	}
	step := il_seq(il_setl("_i", il_add(il_varl("_i"), il_u32(1))), il_setl("_tmp", next))
	position := il_ite(il_eq(il_varl("_i"), il_u32(32)), il_u32(0), il_add(il_varl("_i"), il_u32(1)))
	return il_seq(
		il_setl("_i", il_u32(0)),
		il_setl("_tmp", general(instruction.reg2)),
		il_repeat(il_and(is_other, il_ult(il_varl("_i"), il_u32(32))), step),
		set_general(instruction.reg3, position),
		set_flags(
			{.Carry, il_eq(il_varl("_i"), il_u32(31))},
			{.Overflow, il_false()},
			{.Sign, il_false()},
			{.Zero, il_eq(il_varl("_i"), il_u32(32))},
		),
	)
}

@(private = "file")
lift_table_call :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	return il_seq(
		il_setg("CTPC", il_add(program_counter(instruction), il_u32(2))),
		copy_flags("CTPSW", "PSW"),
		il_setl("_adr", il_add(il_varg("CTBP"), number(instruction))),
		il_jmp(il_add(il_varg("CTBP"), il_unsigned(32, il_loadw(16, il_varl("_adr"))))),
	)
}

// The offsets of the table are after the instruction, and count halfwords.
@(private = "file")
lift_switch :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	table :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
		return il_add(program_counter(instruction), il_u32(2))
	}
	offset := signed_part(il_unsigned(32, il_loadw(16, il_varl("_adr"))), 16)
	return il_seq(
		il_setl("_adr", il_add(table(instruction), il_shiftl0(general(instruction.reg1), il_u32(1)))),
		il_jmp(il_add(table(instruction), il_shiftl0(offset, il_u32(1)))),
	)
}

// Compare reg2 with the memory, and store reg3 if they are equal.
@(private = "file")
lift_exchange :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	stored := il_ite(il_is_zero(result()), general(instruction.reg3), il_varl("_token"))
	return il_seq(
		il_setl("_adr", general(instruction.reg1)),
		il_setl("_token", il_loadw(32, il_varl("_adr"))),
		lift_sum(general(instruction.reg2), il_varl("_token"), nil, {.Subtract}),
		il_storew(il_varl("_adr"), stored),
		set_general(instruction.reg3, il_varl("_token")),
	)
}

@(private = "file")
lift_loop :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	target := il_sub(program_counter(instruction), number(instruction))
	return il_seq(
		lift_sum(general(instruction.reg1), il_u32(0xffffffff), nil),
		set_general(instruction.reg1, result()),
		il_branch(il_non_zero(result()), il_jmp(target), il_nop()),
	)
}

// Divide reg2. The remainder is stored if there is a third register.
@(private = "file")
lift_division :: proc "contextless" (instruction: ^V850_Instruction, divisor: ^il.Pure, is_signed: bool) -> ^il.Effect {
	overflow := il_is_zero(il_dup(divisor))
	quotient: ^il.Pure
	if is_signed {
		is_lowest := il_eq(general(instruction.reg2), il_u32(0x80000000))
		overflow = il_or(overflow, il_and(is_lowest, il_eq(il_dup(divisor), il_u32(0xffffffff))))
		quotient = il_sdiv(general(instruction.reg2), il_dup(divisor))
	} else {
		quotient = il_div(general(instruction.reg2), il_dup(divisor))
	}
	has_remainder := instruction.operands == .Registers_123
	effects: Effects
	add_effects(&effects, il_setl("result", quotient))
	if has_remainder {
		// il_smod() has the sign of the divisor, but this one the sign of the dividend
		remainder := il_sub(general(instruction.reg2), il_mul(result(), il_dup(divisor)))
		add_effects(&effects, il_setl("_remainder", remainder))
	}
	il.rz_il_op_pure_free(divisor)
	add_effects(
		&effects,
		set_flags({.Overflow, overflow}, sign_of_result(), zero_of_result()),
		set_general(instruction.reg2, result()),
	)
	if has_remainder {
		// If both registers are the same, it holds the remainder
		add_effects(&effects, set_general(instruction.reg3, il_varl("_remainder")))
	}
	return sequence(&effects)
}

@(private = "file")
product_of_registers :: proc "contextless" (instruction: ^V850_Instruction, is_signed: bool) -> ^il.Pure {
	if is_signed {
		return il_mul(il_signed(64, general(instruction.reg2)), il_signed(64, general(instruction.reg1)))
	}
	return il_mul(il_unsigned(64, general(instruction.reg2)), il_unsigned(64, general(instruction.reg1)))
}

@(private = "file")
lift_multiply_accumulate :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	addend := il_append(general(instruction.reg3 + 1), general(instruction.reg3))
	return il_seq(
		il_setl("result", il_add(product_of_registers(instruction, instruction.opcode == .Mac), addend)),
		set_general(instruction.reg4, il_unsigned(32, result())),
		set_general(instruction.reg4 + 1, upper_word(result())),
	)
}

@(private = "file")
lift_unsigned_multiplication :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	product: ^il.Pure
	if has_number(instruction) {
		product = il_mul(il_unsigned(64, general(instruction.reg2)), il_unsigned(64, number(instruction)))
	} else {
		product = product_of_registers(instruction, false)
	}
	return il_seq(
		il_setl("_v", product),
		set_general(instruction.reg2, il_unsigned(32, il_varl("_v"))),
		set_general(instruction.reg3, upper_word(il_varl("_v"))),
	)
}

@(private = "file")
lift_half_multiplication :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	first, second := operands(instruction)
	if !has_number(instruction) {
		second = signed_part(second, 16)
	}
	return set_general(instruction.reg2, il_mul(signed_part(first, 16), second))
}

// nil for a register without a name.
@(private = "file")
lift_system_register :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	is_load := instruction.opcode == .Ldsr
	name := v850_system_register(instruction.reg2 if is_load else instruction.reg1, instruction.reg3)
	if name == nil {
		return nil
	}
	if is_load {
		return il_setg(name, general(instruction.reg1))
	}
	return set_general(instruction.reg2, il_varg(name))
}

@(private = "file")
condition_bit :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Pure {
	return il_bool_to_bv(lift_condition(instruction.condition), 32)
}

// nil for the instructions whose lifting is not supported.
v850_lift :: proc "contextless" (instruction: ^V850_Instruction) -> ^il.Effect {
	#partial switch instruction.opcode {
	case .Mov:
		if instruction.operands == .Hex_Number_1 {
			return set_general(instruction.reg1, number(instruction))
		}
		return set_general(instruction.reg2, number_or_register(instruction))
	case .Movea:
		return set_general(instruction.reg2, il_add(general(instruction.reg1), number(instruction)))
	case .Movhi:
		value := il_u32(u64(u32(instruction.number) << 16))
		return set_general(instruction.reg2, il_add(general(instruction.reg1), value))
	case .Sld_B, .Ld_B:
		return lift_load(instruction, 8, true)
	case .Sld_H, .Ld_H:
		return lift_load(instruction, 16, true)
	case .Sld_Bu, .Ld_Bu:
		return lift_load(instruction, 8)
	case .Sld_Hu, .Ld_Hu:
		return lift_load(instruction, 16)
	case .Sld_W, .Ld_W:
		return lift_load(instruction, 32)
	case .Ld_Dw:
		return lift_load_pair(instruction)
	case .Sst_B, .St_B:
		return lift_store(instruction, 8)
	case .Sst_H, .St_H:
		return lift_store(instruction, 16)
	case .Sst_W, .St_W:
		return lift_store(instruction, 32)
	case .St_Dw:
		return lift_store(instruction, 64)
	// The link bit of ldl.w, stc.w and cll is not modelled
	case .Ldl_W:
		return il_seq(
			il_setl("_adr", general(instruction.reg1)),
			set_general(instruction.reg3, il_loadw(32, il_varl("_adr"))),
		)
	case .Stc_W:
		return il_seq(
			il_setl("_adr", general(instruction.reg1)),
			il_setl("_data", general(instruction.reg3)),
			il_storew(il_varl("_adr"), il_varl("_data")),
		)
	case .Caxi:
		return lift_exchange(instruction)
	case .Not:
		return lift_logic(instruction, il_lognot(general(instruction.reg1)))
	case .Or, .Ori:
		return lift_logic(instruction, il_logor(operands(instruction)))
	case .Xor, .Xori:
		return lift_logic(instruction, il_logxor(operands(instruction)))
	case .And, .Andi:
		return lift_logic(instruction, il_logand(operands(instruction)))
	case .Tst:
		return il_seq(il_setl("result", il_logand(operands(instruction))), set_logic_flags())
	case .Divh:
		return lift_division(instruction, signed_part(general(instruction.reg1), 16), true)
	case .Divhu:
		return lift_division(instruction, il_logand(general(instruction.reg1), il_u32(0xffff)), false)
	case .Div, .Divq:
		return lift_division(instruction, general(instruction.reg1), true)
	case .Divu, .Divqu:
		return lift_division(instruction, general(instruction.reg1), false)
	case .Mulh, .Mulhi:
		return lift_half_multiplication(instruction)
	case .Mulu:
		return lift_unsigned_multiplication(instruction)
	case .Mac, .Macu:
		return lift_multiply_accumulate(instruction)
	case .Cmp:
		first, second := operands(instruction)
		return lift_sum(first, second, nil, {.Subtract})
	case .Add, .Addi, .Adf:
		return lift_arithmetic(instruction)
	case .Sub, .Subr, .Sbf:
		return lift_arithmetic(instruction, {.Subtract})
	case .Satadd:
		return lift_arithmetic(instruction, {.Saturate})
	case .Satsub, .Satsubi, .Satsubr:
		return lift_arithmetic(instruction, {.Subtract, .Saturate})
	case .Shl, .Shr, .Sar:
		return lift_shift(instruction)
	case .Rotl:
		return lift_rotation(instruction)
	case .Bins:
		return lift_bit_field(instruction)
	case .Bsh, .Bsw, .Hsh, .Hsw:
		return lift_swap(instruction)
	case .Sch0l, .Sch0r, .Sch1l, .Sch1r:
		return lift_search(instruction)
	case .Set1, .Clr1, .Not1, .Tst1:
		return lift_bit(instruction)
	case .Cmov:
		first, second := operands(instruction)
		return set_general(instruction.reg3, il_ite(lift_condition(instruction.condition), second, first))
	case .Setf:
		return set_general(instruction.reg2, condition_bit(instruction))
	case .Sasf:
		shifted := il_shiftl0(general(instruction.reg2), il_u32(1))
		return set_general(instruction.reg2, il_logor(shifted, condition_bit(instruction)))
	case .Sxb:
		return set_general(instruction.reg1, signed_part(general(instruction.reg1), 8))
	case .Sxh:
		return set_general(instruction.reg1, signed_part(general(instruction.reg1), 16))
	case .Zxb:
		return set_general(instruction.reg1, il_logand(general(instruction.reg1), il_u32(0xff)))
	case .Zxh:
		return set_general(instruction.reg1, il_logand(general(instruction.reg1), il_u32(0xffff)))
	case .Ldsr, .Stsr:
		return lift_system_register(instruction)
	case .Branch:
		return il_branch(lift_condition(instruction.condition), il_seq(lift_jump(instruction)), il_nop())
	case .Jmp:
		target := general(instruction.reg1)
		if instruction.operands == .Displacement_1 {
			target = il_add(target, number(instruction))
		}
		return il_jmp(il_logand(target, il_u32(0xfffffffe)))
	case .Jr:
		return il_jmp(il_u32(u64(v850_target(instruction))))
	case .Jarl:
		return lift_call(instruction)
	case .Loop:
		return lift_loop(instruction)
	case .Switch:
		return lift_switch(instruction)
	case .Callt:
		return lift_table_call(instruction)
	case .Ctret:
		return il_seq(copy_flags("PSW", "CTPSW"), il_jmp(il_varg("CTPC")))
	case .Syscall:
		return lift_syscall(instruction)
	case .Trap:
		handler: u64 = 0x40 if instruction.number < 0x10 else 0x50
		return lift_exception(instruction, 0x40 + u32(instruction.number), il_jmp(il_u32(handler)))
	case .Fetrap:
		return lift_fatal_exception(instruction.address + 2, 0x30 + u32(instruction.number), 0x30)
	case .Rie:
		return lift_fatal_exception(instruction.address, 0x60, 0x60)
	case .Eiret:
		return il_seq(il_setg("PSW", il_varg("EIPSW")), il_jmp(il_varg("EIPC")))
	case .Feret:
		return il_seq(il_setg("PSW", il_varg("FEPSW")), il_jmp(il_varg("FEPC")))
	case .Di:
		return set_flags({.Interrupt_Disabled, il_true()})
	case .Ei:
		return set_flags({.Interrupt_Disabled, il_false()})
	case .Prepare:
		return lift_prepare(instruction)
	case .Dispose:
		return lift_dispose(instruction)
	case .Pushsp, .Popsp:
		return lift_range(instruction)
	case .Cll, .Halt, .Snooze, .Synce, .Synci, .Syncm, .Syncp, .Nop:
		return il_nop()
	}
	return nil
}
