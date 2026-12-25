// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the SuperH. The delay slots of branches are not taken into
// account.
//
// Reference: SH-4 CPU Core Architecture, STMicroelectronics and Hitachi
package rz_arch

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

// The fields of the status register, which are variables of their own, from the
// lowest bit. They have one bit except for the interrupt mask.
@(private = "file")
Status_Field :: struct {
	name:     cstring,
	position: u64,
}

@(private = "file")
INTERRUPT_MASK_BITS :: 4

@(private = "file")
INTERRUPT_MASK_POSITION :: 4

@(rodata, private = "file")
STATUS_FIELDS := [?]Status_Field {
	{"sr_t", 0},
	{"sr_s", 1},
	{"sr_i", INTERRUPT_MASK_POSITION},
	{"sr_q", 8},
	{"sr_m", 9},
	{"sr_f", 15},
	{"sr_b", 28},
	{"sr_r", 29},
	{"sr_d", 30},
}

@(private = "file")
Lifter :: struct {
	instruction: ^Sh_Instruction,
	pc:          u64,
	// The local variable "_priv" is used. It is true if R0 to R7 are the
	// registers of the bank 1.
	uses_bank:   bool,
}

@(private = "file")
flag_to_word :: proc "contextless" (flag: ^il.Pure) -> ^il.Pure {
	return il_bool_to_bv(flag, 32)
}

@(private = "file")
status_register :: proc "contextless" () -> ^il.Pure {
	value := il_u32(0)
	position: u64
	#reverse for field, i in STATUS_FIELDS {
		if i != len(STATUS_FIELDS) - 1 {
			value = il_shiftl0(value, il_u32(position - field.position))
		}
		position = field.position
		is_mask := field.position == INTERRUPT_MASK_POSITION
		bits := il_unsigned(32, il_varg(field.name)) if is_mask else flag_to_word(il_varg(field.name))
		value = il_logor(bits, value)
	}
	return value
}

@(private = "file")
set_status_register :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	NAME :: "_sreg"
	effect: ^il.Effect
	position: u64
	for field, i in STATUS_FIELDS {
		if i != 0 {
			shift := il_setl(NAME, il_shiftr0(il_varl(NAME), il_u32(field.position - position)))
			effect = il_seq(effect, shift)
		}
		position = field.position
		bits: ^il.Pure
		if field.position == INTERRUPT_MASK_POSITION {
			bits = il_logand(il_un(INTERRUPT_MASK_BITS, 0xf), il_unsigned(INTERRUPT_MASK_BITS, il_varl(NAME)))
		} else {
			bits = il_lsb(il_varl(NAME))
		}
		set := il_setg(field.name, bits)
		effect = set if i == 0 else il_seq(effect, set)
	}
	return il_seq(il_setl(NAME, value), effect)
}

// Executes effect only in the privileged mode.
@(private = "file")
if_privileged :: proc "contextless" (effect: ^il.Effect) -> ^il.Effect {
	return il_branch(il_varg("sr_d"), effect, il_empty())
}

@(private = "file")
is_banked :: proc "contextless" (register: Sh_Register) -> bool {
	return register <= .R7 || register >= .R0b
}

// Returns the variables which register is in if "_priv" is true or false.
@(private = "file")
banked_names :: proc "contextless" (register: Sh_Register) -> (if_bank_1, if_bank_0: cstring) {
	if register >= .R0b {
		return sh_register_names[Sh_Register(u8(register) - u8(Sh_Register.R0b))], sh_register_names[register]
	}
	return sh_register_names[Sh_Register(u8(register) + u8(Sh_Register.R0b))], sh_register_names[register]
}

@(private = "file")
get_register :: proc "contextless" (lifter: ^Lifter, register: Sh_Register) -> ^il.Pure {
	if register == .Sr {
		return status_register()
	}
	if !is_banked(register) {
		return il_varg(sh_register_names[register])
	}
	lifter.uses_bank = true
	if_bank_1, if_bank_0 := banked_names(register)
	return il_ite(il_varl("_priv"), il_varg(if_bank_1), il_varg(if_bank_0))
}

@(private = "file")
set_register :: proc "contextless" (lifter: ^Lifter, register: Sh_Register, value: ^il.Pure) -> ^il.Effect {
	if register == .Sr {
		return set_status_register(value)
	}
	if !is_banked(register) {
		return il_setg(sh_register_names[register], value)
	}
	lifter.uses_bank = true
	if_bank_1, if_bank_0 := banked_names(register)
	return il_seq(
		il_setl("_regv", value),
		il_branch(
			il_varl("_priv"),
			il_setg(if_bank_1, il_varl("_regv")),
			il_setg(if_bank_0, il_varl("_regv")),
		),
	)
}

// nil if the operand is not in the memory and not the target of a branch.
@(private = "file")
address_of :: proc "contextless" (lifter: ^Lifter, operand: Sh_Operand) -> ^il.Pure {
	size := lifter.instruction.definition.size
	displacement :: proc "contextless" (operand: Sh_Operand, size: Sh_Size) -> ^il.Pure {
		return il_mul(il_u32(u64(operand.value)), il_u32(u64(sh_bytes[size])))
	}
	switch operand.mode {
	case .Indirect, .Post_Increment, .Pre_Decrement:
		return get_register(lifter, operand.register)
	case .Displacement, .Gbr_Displacement:
		return il_add(get_register(lifter, operand.register), displacement(operand, size))
	case .Indexed:
		return il_add(get_register(lifter, .R0), get_register(lifter, operand.register))
	case .Gbr_Indexed:
		return il_add(il_varg("gbr"), get_register(lifter, .R0))
	case .Pc_Displacement:
		base := il_u32(lifter.pc)
		if size == .Long {
			base = il_logand(base, il_u32(0xfffffffc))
		}
		return il_add(il_add(base, il_u32(4)), displacement(operand, size))
	case .Branch_8, .Branch_12:
		return il_add(next_pc(lifter), il_shiftl0(il_s32(i64(operand.value)), il_u32(1)))
	case .Branch_Register:
		return il_add(next_pc(lifter), get_register(lifter, operand.register))
	case .None, .Register, .Unsigned_Immediate, .Signed_Immediate:
	}
	return nil
}

// The address after the delay slot
@(private = "file")
next_pc :: proc "contextless" (lifter: ^Lifter) -> ^il.Pure {
	return il_add(il_u32(lifter.pc), il_u32(4))
}

// Adds the bytes of a value to the register, or subtracts them.
@(private = "file")
step :: proc "contextless" (lifter: ^Lifter, operand: Sh_Operand) -> ^il.Effect {
	bytes := il_u32(u64(sh_bytes[lifter.instruction.definition.size]))
	value := get_register(lifter, operand.register)
	return set_register(
		lifter,
		operand.register,
		il_sub(value, bytes) if operand.mode == .Pre_Decrement else il_add(value, bytes),
	)
}

// Returns a value with the size of the instruction. This leaves out the
// increment of a register.
@(private = "file")
get :: proc "contextless" (lifter: ^Lifter, index: int) -> ^il.Pure {
	operand := lifter.instruction.operands[index]
	size := lifter.instruction.definition.size
	bits := 8 * u32(sh_bytes[size])
	#partial switch operand.mode {
	case .Register:
		value := get_register(lifter, operand.register)
		return value if bits == 32 else il_unsigned(bits, value)
	case .Unsigned_Immediate:
		return il_un(bits, u64(operand.value))
	case .Signed_Immediate:
		return il_sn(bits, i64(operand.value))
	}
	return il_loadw(bits, address_of(lifter, operand))
}

// Returns all 32 bits of a register, for any size.
@(private = "file")
get_word :: proc "contextless" (lifter: ^Lifter, index: int) -> ^il.Pure {
	return get_register(lifter, lifter.instruction.operands[index].register)
}

// The value has the size of the instruction, and it is sign extended for a
// register.
@(private = "file")
set :: proc "contextless" (lifter: ^Lifter, index: int, value: ^il.Pure) -> ^il.Effect {
	operand := lifter.instruction.operands[index]
	size := lifter.instruction.definition.size
	if operand.mode == .Register {
		if sh_bytes[size] == 4 {
			return set_register(lifter, operand.register, value)
		}
		return il_seq(
			il_setl("_temp", value),
			il_setl("_sign", il_cast(32, il_msb(il_varl("_temp")), il_varl("_temp"))),
			set_register(lifter, operand.register, il_varl("_sign")),
		)
	}
	store := il_storew(address_of(lifter, operand), value)
	return il_seq(step(lifter, operand), store) if operand.mode == .Pre_Decrement else store
}

@(private = "file")
set_word :: proc "contextless" (lifter: ^Lifter, index: int, value: ^il.Pure) -> ^il.Effect {
	return set_register(lifter, lifter.instruction.operands[index].register, value)
}

@(private = "file")
set_t :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_setg("sr_t", value)
}

@(private = "file")
t_as_word :: proc "contextless" () -> ^il.Pure {
	return flag_to_word(il_varg("sr_t"))
}

// Whether there is a carry in result = x + y or x + y + 1.
@(private = "file")
is_add_carry :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	x_sign, y_sign, no_result := il_msb(x), il_msb(y), il_inv(il_msb(result))
	return il_or(
		il_or(il_and(x_sign, y_sign), il_and(no_result, il_dup(y_sign))),
		il_and(il_dup(x_sign), il_dup(no_result)),
	)
}

// Whether there is a borrow in result = x - y or x - y - 1.
@(private = "file")
is_sub_borrow :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	no_x, y_sign, sign := il_inv(il_msb(x)), il_msb(y), il_msb(result)
	return il_or(
		il_or(il_and(no_x, y_sign), il_and(il_dup(y_sign), sign)),
		il_and(il_dup(sign), il_dup(no_x)),
	)
}

// Whether the signed result = x + y does not fit.
@(private = "file")
is_add_overflow :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	x_sign, y_sign, sign := il_msb(x), il_msb(y), il_msb(result)
	return il_or(
		il_and(il_and(il_inv(sign), x_sign), y_sign),
		il_and(il_and(il_dup(sign), il_inv(il_dup(x_sign))), il_inv(il_dup(y_sign))),
	)
}

// Whether the signed result = x - y does not fit.
@(private = "file")
is_sub_overflow :: proc "contextless" (result, x, y: ^il.Pure) -> ^il.Pure {
	x_sign, y_sign, sign := il_msb(x), il_msb(y), il_msb(result)
	return il_or(
		il_and(il_and(il_inv(sign), x_sign), il_inv(y_sign)),
		il_and(il_and(il_dup(sign), il_inv(il_dup(x_sign))), il_dup(y_sign)),
	)
}

@(private = "file")
lift_move :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	source, destination := lifter.instruction.operands[0], lifter.instruction.operands[1]
	is_same := source.register == destination.register
	if destination.mode == .Pre_Decrement && is_same {
		// The value before the decrement is stored.
		return il_seq(il_setl("src", get(lifter, 0)), set(lifter, 1, il_varl("src")))
	}
	move := set(lifter, 1, get(lifter, 0))
	if source.mode == .Post_Increment && !is_same {
		// Otherwise the loaded value replaces the incremented address.
		return il_seq(move, step(lifter, source))
	}
	return move
}

@(private = "file")
lift_swap :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	if lifter.instruction.definition.size == .Word {
		return set_word(
			lifter,
			1,
			il_logor(il_shiftl0(get_word(lifter, 0), il_u32(16)), il_shiftr0(get_word(lifter, 0), il_u32(16))),
		)
	}
	low := il_logand(il_shiftr0(get_word(lifter, 0), il_u32(8)), il_u32(0xff))
	high := il_shiftl0(il_logand(get_word(lifter, 0), il_u32(0xff)), il_u32(8))
	upper := il_logand(get_word(lifter, 0), il_u32(0xffff0000))
	return set_word(lifter, 1, il_logor(upper, il_logor(high, low)))
}

// CMP/STR: whether any byte of both registers is the same.
@(private = "file")
lift_compare_bytes :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	is_equal :: proc "contextless" () -> ^il.Pure {
		return il_eq(il_logand(il_varl("xor"), il_u32(0xff)), il_u32(0))
	}
	effect := il_seq(il_setl("xor", il_logxor(get(lifter, 0), get(lifter, 1))), il_setl("eq", is_equal()))
	for _ in 0 ..< 3 {
		effect = il_seq(
			effect,
			il_setl("xor", il_shiftr0(il_varl("xor"), il_u32(8))),
			il_setl("eq", il_or(il_varl("eq"), is_equal())),
		)
	}
	return il_seq(effect, set_t(il_varl("eq")))
}

// One step of a division: Rn is shifted to the left with T as its lowest bit, and
// Rm is subtracted from it, or added if Q and M are different.
@(private = "file")
lift_division_step :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	word :: proc "contextless" (name: cstring) -> ^il.Pure {
		return flag_to_word(il_varl(name))
	}
	is_carry :: proc "contextless" () -> ^il.Effect {
		return il_setl("carry", il_ult(il_varl("op2"), il_varl("op1")))
	}
	return il_seq(
		il_setl("q", il_varg("sr_q")),
		il_setl("m", il_varg("sr_m")),
		il_setl("t", il_varg("sr_t")),
		il_setl("op1", get(lifter, 0)),
		il_setl("op2", get(lifter, 1)),
		il_setl("old_q", il_varl("q")),
		il_setl("q", il_non_zero(il_logand(il_varl("op2"), il_u32(0x80000000)))),
		il_setl("op2", il_logor(il_shiftl0(il_varl("op2"), il_u32(1)), word("t"))),
		// The carry or borrow is the bit 32 of the result.
		il_branch(
			il_eq(word("old_q"), word("m")),
			il_seq(is_carry(), il_setl("op2", il_sub(il_varl("op2"), il_varl("op1")))),
			il_seq(il_setl("op2", il_add(il_varl("op2"), il_varl("op1"))), is_carry()),
		),
		il_setl("q", il_xor(il_xor(il_varl("q"), il_varl("m")), il_varl("carry"))),
		il_setl("t", il_non_zero(il_sub(il_u32(1), il_logxor(word("q"), word("m"))))),
		set(lifter, 1, il_varl("op2")),
		il_setg("sr_q", il_varl("q")),
		set_t(il_varl("t")),
	)
}

// Sets MACH and MACL to the local variable with 64 bits.
@(private = "file")
set_mac :: proc "contextless" (name: cstring) -> ^il.Effect {
	return il_seq(
		il_setg("macl", il_unsigned(32, il_varl(name))),
		il_setg("mach", il_unsigned(32, il_shiftr0(il_varl(name), il_u32(32)))),
	)
}

@(private = "file")
lift_wide_product :: proc "contextless" (lifter: ^Lifter, is_signed: bool) -> ^il.Effect {
	extend := il_signed if is_signed else il_unsigned
	return il_seq(
		il_setl("res_wide", il_mul(extend(64, get(lifter, 0)), extend(64, get(lifter, 1)))),
		il_setg("macl", il_unsigned(32, il_logand(il_varl("res_wide"), il_u64(0xffffffff)))),
		il_setg("mach", il_unsigned(32, il_shiftr0(il_varl("res_wide"), il_u32(32)))),
	)
}

// Saturates the local variable "add", which is the sum of "mac" and "mul", to a
// signed number of 48 bits.
@(private = "file")
saturate_to_48_bits :: proc "contextless" () -> ^il.Effect {
	MAX :: 0x00007fffffffffff
	MIN :: 0xffff800000000000
	return il_branch(
		is_add_overflow(il_varl("add"), il_varl("mac"), il_varl("mul")),
		il_setl("add", il_ite(il_msb(il_varl("mac")), il_u64(MIN), il_u64(MAX))),
		il_branch(
			il_sgt(il_varl("add"), il_u64(MAX)),
			il_setl("add", il_u64(MAX)),
			il_branch(il_slt(il_varl("add"), il_u64(MIN)), il_setl("add", il_u64(MIN)), il_empty()),
		),
	)
}

// MAC.W with S: the product is added to MACL only. MACH is set to 1 if the sum
// does not fit, it is kept otherwise.
@(private = "file")
saturate_to_32_bits :: proc "contextless" () -> ^il.Effect {
	limit :: proc "contextless" (value: u64) -> ^il.Effect {
		return il_seq(il_setg("macl", il_u32(value)), il_setg("mach", il_u32(1)))
	}
	return il_seq(
		il_setl("low", il_add(il_varl("mul"), il_signed(64, il_varg("macl")))),
		il_branch(
			il_sgt(il_varl("low"), il_s64(i64(max(i32)))),
			limit(0x7fffffff),
			il_branch(
				il_slt(il_varl("low"), il_s64(i64(min(i32)))),
				limit(0x80000000),
				il_setg("macl", il_unsigned(32, il_varl("low"))),
			),
		),
	)
}

@(private = "file")
lift_multiply_accumulate :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	operands := &lifter.instruction.operands
	// @Rn is read before @Rm. If they are the same register, two consecutive
	// values are read.
	product := il_seq(
		il_setl("rn", get(lifter, 1)),
		step(lifter, operands[1]),
		il_setl("rm", get(lifter, 0)),
		step(lifter, operands[0]),
		il_setl("mul", il_mul(il_signed(64, il_varl("rm")), il_signed(64, il_varl("rn")))),
	)
	mac := il_logor(
		il_shiftl0(il_unsigned(64, il_varg("mach")), il_u32(32)),
		il_unsigned(64, il_varg("macl")),
	)
	sum := il_seq(il_setl("mac", mac), il_setl("add", il_add(il_varl("mul"), il_varl("mac"))))
	if lifter.instruction.definition.size == .Long {
		return il_seq(
			product,
			sum,
			il_branch(il_varg("sr_s"), saturate_to_48_bits(), il_empty()),
			set_mac("add"),
		)
	}
	return il_seq(product, il_branch(il_varg("sr_s"), saturate_to_32_bits(), il_seq(sum, set_mac("add"))))
}

// ROTL, and ROTCL if the bit comes from T
@(private = "file")
lift_rotate_left :: proc "contextless" (lifter: ^Lifter, is_through_t: bool) -> ^il.Effect {
	sign := il_setl("msb_", il_msb(get(lifter, 0)))
	shift := il_setl("shl_", il_shiftl0(get(lifter, 0), il_u32(1)))
	bit := il_varg("sr_t") if is_through_t else il_varl("msb_")
	result := set(lifter, 0, il_ite(bit, il_logor(il_varl("shl_"), il_u32(1)), il_varl("shl_")))
	carry := set_t(il_varl("msb_"))
	return il_seq(sign, shift, result, carry) if is_through_t else il_seq(sign, carry, shift, result)
}

// ROTR, and ROTCR if the bit comes from T
@(private = "file")
lift_rotate_right :: proc "contextless" (lifter: ^Lifter, is_through_t: bool) -> ^il.Effect {
	lowest := il_setl("lsb_", il_lsb(get(lifter, 0)))
	shift := il_setl("shr_", il_shiftr0(get(lifter, 0), il_u32(1)))
	bit := il_varg("sr_t") if is_through_t else il_varl("lsb_")
	result := set(lifter, 0, il_ite(bit, il_logor(il_varl("shr_"), il_u32(0x80000000)), il_varl("shr_")))
	carry := set_t(il_varl("lsb_"))
	return il_seq(lowest, shift, result, carry) if is_through_t else il_seq(lowest, carry, shift, result)
}

// SHAD and SHLD: shift Rn to the left by the lowest 5 bits of Rm, or if Rm is
// negative, to the right by 32 minus these bits.
@(private = "file")
lift_dynamic_shift :: proc "contextless" (lifter: ^Lifter, is_arithmetic: bool) -> ^il.Effect {
	distance := il_neg(il_logor(get(lifter, 0), il_u32(0xffffffe0)))
	value := get(lifter, 1)
	right := il_shiftra(value, distance) if is_arithmetic else il_shiftr0(value, distance)
	return il_seq(
		il_setl("shift_", il_unsigned(5, get(lifter, 0))),
		il_branch(
			il_sge(get(lifter, 0), il_s32(0)),
			set(lifter, 1, il_shiftl0(get(lifter, 1), il_varl("shift_"))),
			set(lifter, 1, right),
		),
	)
}

@(private = "file")
shift_left :: proc "contextless" (lifter: ^Lifter, distance: u64) -> ^il.Effect {
	return set(lifter, 0, il_shiftl0(get(lifter, 0), il_u32(distance)))
}

@(private = "file")
shift_right :: proc "contextless" (lifter: ^Lifter, distance: u64) -> ^il.Effect {
	return set(lifter, 0, il_shiftr0(get(lifter, 0), il_u32(distance)))
}

@(private = "file")
jump :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	return il_jmp(address_of(lifter, lifter.instruction.operands[0]))
}

@(private = "file")
call :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	return il_seq(il_setg("pr", next_pc(lifter)), jump(lifter))
}

@(private = "file")
lift_operation :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	switch lifter.instruction.definition.operation {
	case .Mov:
		return lift_move(lifter)
	case .Move_Control:
		operands := lifter.instruction.operands
		is_gbr := operands[0].register == .Gbr || operands[1].register == .Gbr
		return lift_move(lifter) if is_gbr else if_privileged(lift_move(lifter))
	case .Mova:
		return set(lifter, 1, address_of(lifter, lifter.instruction.operands[0]))
	case .Movt:
		return set(lifter, 0, il_unsigned(32, t_as_word()))
	case .Swap:
		return lift_swap(lifter)
	case .Xtrct:
		return set(
			lifter,
			1,
			il_logor(il_shiftl0(get(lifter, 0), il_u32(16)), il_shiftr0(get(lifter, 1), il_u32(16))),
		)
	case .Extu:
		return set_word(lifter, 1, il_unsigned(32, get(lifter, 0)))
	case .Add:
		return set(lifter, 1, il_add(get(lifter, 0), get(lifter, 1)))
	case .Addc:
		return il_seq(
			il_setl("sum", il_add(il_add(get(lifter, 0), get(lifter, 1)), il_unsigned(32, t_as_word()))),
			set_t(is_add_carry(il_varl("sum"), get(lifter, 0), get(lifter, 1))),
			set(lifter, 1, il_varl("sum")),
		)
	case .Addv:
		return il_seq(
			il_setl("sum", il_add(get(lifter, 0), get(lifter, 1))),
			set_t(is_add_overflow(il_varl("sum"), get(lifter, 0), get(lifter, 1))),
			set(lifter, 1, il_varl("sum")),
		)
	case .Sub:
		return set(lifter, 1, il_sub(get(lifter, 1), get(lifter, 0)))
	case .Subc:
		return il_seq(
			il_setl("dif", il_sub(il_sub(get(lifter, 1), get(lifter, 0)), t_as_word())),
			set_t(is_sub_borrow(il_varl("dif"), get(lifter, 1), get(lifter, 0))),
			set(lifter, 1, il_varl("dif")),
		)
	case .Subv:
		return il_seq(
			il_setl("dif", il_sub(get(lifter, 1), get(lifter, 0))),
			set_t(is_sub_overflow(il_varl("dif"), get(lifter, 1), get(lifter, 0))),
			set(lifter, 1, il_varl("dif")),
		)
	case .Neg:
		return set(lifter, 1, il_sub(il_u32(0), get(lifter, 0)))
	case .Negc:
		return il_seq(
			il_setl("sub", il_sub(il_sub(il_u32(0), get(lifter, 0)), t_as_word())),
			set_t(is_sub_borrow(il_varl("sub"), il_u32(0), get(lifter, 0))),
			set(lifter, 1, il_varl("sub")),
		)
	case .Cmp_Eq:
		return set_t(il_eq(get(lifter, 0), get(lifter, 1)))
	case .Cmp_Hs:
		return set_t(il_uge(get(lifter, 1), get(lifter, 0)))
	case .Cmp_Ge:
		return set_t(il_sge(get(lifter, 1), get(lifter, 0)))
	case .Cmp_Hi:
		return set_t(il_ugt(get(lifter, 1), get(lifter, 0)))
	case .Cmp_Gt:
		return set_t(il_sgt(get(lifter, 1), get(lifter, 0)))
	case .Cmp_Pz:
		return set_t(il_sge(get(lifter, 0), il_s32(0)))
	case .Cmp_Pl:
		return set_t(il_sgt(get(lifter, 0), il_s32(0)))
	case .Cmp_Str:
		return lift_compare_bytes(lifter)
	case .Div1:
		return lift_division_step(lifter)
	case .Div0s:
		return il_seq(
			il_setg("sr_q", il_msb(get(lifter, 1))),
			il_setg("sr_m", il_msb(get(lifter, 0))),
			set_t(il_xor(il_varg("sr_m"), il_varg("sr_q"))),
		)
	case .Div0u:
		return il_seq(il_setg("sr_m", il_false()), il_setg("sr_q", il_false()), set_t(il_false()))
	case .Dmuls:
		return lift_wide_product(lifter, true)
	case .Dmulu:
		return lift_wide_product(lifter, false)
	case .Mac:
		return lift_multiply_accumulate(lifter)
	case .Mul:
		return il_setg("macl", il_mul(get(lifter, 0), get(lifter, 1)))
	case .Muls:
		return il_seq(
			il_setl("rm", get(lifter, 0)),
			il_setl("rn", get(lifter, 1)),
			il_setg("macl", il_mul(il_signed(32, il_varl("rm")), il_signed(32, il_varl("rn")))),
		)
	case .Mulu:
		return il_setg("macl", il_mul(il_unsigned(32, get(lifter, 0)), il_unsigned(32, get(lifter, 1))))
	case .Dt:
		return il_seq(
			set(lifter, 0, il_sub(get(lifter, 0), il_u32(1))),
			set_t(il_is_zero(get(lifter, 0))),
		)
	case .And:
		return set(lifter, 1, il_logand(get(lifter, 0), get(lifter, 1)))
	case .Or:
		return set(lifter, 1, il_logor(get(lifter, 0), get(lifter, 1)))
	case .Xor:
		return set(lifter, 1, il_logxor(get(lifter, 0), get(lifter, 1)))
	case .Not:
		return set(lifter, 1, il_lognot(get(lifter, 0)))
	case .Tst:
		return set_t(il_is_zero(il_logand(get(lifter, 0), get(lifter, 1))))
	case .Tas:
		return il_seq(set_t(il_is_zero(get(lifter, 0))), set(lifter, 0, il_logor(get(lifter, 0), il_u8(0x80))))
	case .Rotl:
		return lift_rotate_left(lifter, false)
	case .Rotcl:
		return lift_rotate_left(lifter, true)
	case .Rotr:
		return lift_rotate_right(lifter, false)
	case .Rotcr:
		return lift_rotate_right(lifter, true)
	case .Shad:
		return lift_dynamic_shift(lifter, true)
	case .Shld:
		return lift_dynamic_shift(lifter, false)
	case .Shll:
		return il_seq(set_t(il_msb(get(lifter, 0))), shift_left(lifter, 1))
	case .Shlr:
		return il_seq(set_t(il_lsb(get(lifter, 0))), shift_right(lifter, 1))
	case .Shar:
		return il_seq(set_t(il_lsb(get(lifter, 0))), set(lifter, 0, il_shiftra(get(lifter, 0), il_u32(1))))
	case .Shll2:
		return shift_left(lifter, 2)
	case .Shll8:
		return shift_left(lifter, 8)
	case .Shll16:
		return shift_left(lifter, 16)
	case .Shlr2:
		return shift_right(lifter, 2)
	case .Shlr8:
		return shift_right(lifter, 8)
	case .Shlr16:
		return shift_right(lifter, 16)
	case .Bf, .Bf_S:
		return il_branch(il_varg("sr_t"), il_nop(), jump(lifter))
	case .Bt, .Bt_S:
		return il_branch(il_varg("sr_t"), jump(lifter), il_nop())
	case .Bra, .Braf, .Jmp:
		return jump(lifter)
	case .Bsr, .Bsrf, .Jsr:
		return call(lifter)
	case .Rts:
		return il_jmp(il_varg("pr"))
	case .Rte:
		return if_privileged(il_seq(set_status_register(il_varg("ssr")), il_jmp(il_varg("spc"))))
	case .Clrmac:
		return il_seq(il_setg("mach", il_u32(0)), il_setg("macl", il_u32(0)))
	case .Clrs:
		return il_setg("sr_s", il_false())
	case .Clrt:
		return set_t(il_false())
	case .Sets:
		return il_setg("sr_s", il_true())
	case .Sett:
		return set_t(il_true())
	case .Nop:
		return il_nop()
	case .Sleep:
		return if_privileged(il_nop())
	case .Trapa, .Unimplemented:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"SuperH: Instruction with opcode 0x%04x is unimplemented\n",
			c.uint(lifter.instruction.opcode),
		)
	}
	return il_empty()
}

sh_lift :: proc "contextless" (instruction: ^Sh_Instruction, pc: u64) -> ^il.Effect {
	lifter := Lifter {
		instruction = instruction,
		pc          = pc,
	}
	effect := lift_operation(&lifter)
	if !lifter.uses_bank {
		return effect
	}
	return il_seq(il_setl("_priv", il_and(il_varg("sr_d"), il_varg("sr_r"))), effect)
}

sh_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	return rz_analysis_il_config_new(32, analysis.big_endian != 0, 32)
}
