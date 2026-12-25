// SPDX-FileCopyrightText: 2025 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the H8/300 family.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
ADDRESS_BITS :: 24

// The bits of CCR.
@(private = "file")
Flag :: enum u8 {
	C,
	V,
	Z,
	N,
	U,
	H,
	Ui,
	I,
}

@(private = "file")
Arithmetic :: enum u8 {
	Add,
	Subtract,
}

@(private = "file")
Binary :: proc "c" (^il.Pure, ^il.Pure) -> ^il.Pure

@(private = "file")
is_extended :: #force_inline proc "contextless" (i: ^H8300_Instruction) -> bool {
	return i.cpu == .H8300h
}

// The bits of a register which holds an address.
@(private = "file")
pointer_bits :: proc "contextless" (i: ^H8300_Instruction) -> u32 {
	return 32 if is_extended(i) else 16
}

// The size of a return address on the stack.
@(private = "file")
return_size :: proc "contextless" (i: ^H8300_Instruction) -> u32 {
	return 4 if is_extended(i) else 2
}

@(private = "file")
constant_address :: proc "contextless" (i: ^H8300_Instruction, address: u64) -> ^il.Pure {
	return il_un(ADDRESS_BITS, h8300_address(i, address))
}

@(private = "file")
as_address :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(ADDRESS_BITS, value)
}

// The register of 16 bits which has the byte.
@(private = "file")
word_of_byte :: proc "contextless" (register: H8300_Register) -> (name: cstring, is_low: bool) {
	number := u8(register) - u8(H8300_Register.R0h)
	return h8300_register_names[H8300_Register(u8(H8300_Register.R0) + number & 7)], number > 7
}

@(private = "file")
halves_of :: proc "contextless" (register: H8300_Register) -> (upper, lower: cstring) {
	number := u8(register) - u8(H8300_Register.Er0)
	return h8300_register_names[H8300_Register(u8(H8300_Register.E0) + number)], h8300_register_names[H8300_Register(u8(H8300_Register.R0) + number)]
}

@(private = "file")
get_register :: proc "contextless" (register: H8300_Register) -> ^il.Pure {
	#partial switch register {
	case .R0h ..= .R7l:
		name, is_low := word_of_byte(register)
		return il_unsigned(8, il_varg(name) if is_low else il_shiftr0(il_varg(name), il_u8(8)))
	case .R0 ..= .E7:
		return il_varg(h8300_register_names[register])
	}
	upper, lower := halves_of(register)
	return il_append(il_varg(upper), il_varg(lower))
}

// The value is used twice for a register of 32 bits, whose upper half is set
// first: it must not depend on that half.
@(private = "file")
set_register :: proc "contextless" (register: H8300_Register, value: ^il.Pure) -> ^il.Effect {
	#partial switch register {
	case .R0h ..= .R7l:
		name, is_low := word_of_byte(register)
		word := il_deposit32(il_unsigned(32, il_varg(name)), il_u32(0 if is_low else 8), il_u32(8), il_unsigned(32, value))
		return il_setg(name, il_unsigned(16, word))
	case .R0 ..= .E7:
		return il_setg(h8300_register_names[register], value)
	}
	upper, lower := halves_of(register)
	upper_value := il_unsigned(16, il_shiftr0(value, il_u8(16)))
	return il_seq(il_setg(upper, upper_value), il_setg(lower, il_unsigned(16, il_dup(value))))
}

@(private = "file")
add_to_pointer :: proc "contextless" (i: ^H8300_Instruction, register: H8300_Register, amount: u64) -> ^il.Effect {
	return set_register(register, il_add(get_register(register), il_un(pointer_bits(i), amount)))
}

@(private = "file")
subtract_from_pointer :: proc "contextless" (i: ^H8300_Instruction, register: H8300_Register, amount: u64) -> ^il.Effect {
	return set_register(register, il_sub(get_register(register), il_un(pointer_bits(i), amount)))
}

// The address of an operand in memory, or the target of a jump.
@(private = "file")
address_of :: proc "contextless" (i: ^H8300_Instruction, operand: ^H8300_Operand) -> ^il.Pure {
	#partial switch operand.kind {
	case .Absolute, .Memory_Indirect:
		return constant_address(i, u64(operand.value))
	case .Relative:
		return constant_address(i, h8300_relative_target(i, operand))
	case .Displacement:
		return as_address(il_add(get_register(operand.register), il_sn(pointer_bits(i), i64(operand.displacement))))
	}
	return as_address(get_register(operand.register))
}

@(private = "file")
is_memory :: proc "contextless" (operand: ^H8300_Operand) -> bool {
	return operand.kind >= .Indirect || operand.kind == .Absolute
}

@(private = "file")
get :: proc "contextless" (i: ^H8300_Instruction, index: int, bits: u32) -> ^il.Pure {
	operand := &i.operands[index]
	#partial switch operand.kind {
	case .Immediate:
		return il_un(bits, u64(operand.value))
	case .Register_8, .Register_16, .Register_32:
		return get_register(operand.register)
	case .Ccr:
		return il_varg("ccr")
	case .Post_Increment:
		if bits == 8 {
			return il_load(address_of(i, operand))
		}
	}
	return il_loadw(bits, address_of(i, operand))
}

// Does not change the register of a pre-decrement.
@(private = "file")
set :: proc "contextless" (i: ^H8300_Instruction, index: int, bits: u32, value: ^il.Pure) -> ^il.Effect {
	operand := &i.operands[index]
	#partial switch operand.kind {
	case .Register_8, .Register_16, .Register_32:
		return set_register(operand.register, value)
	case .Ccr:
		return il_setg("ccr", value)
	case .Pre_Decrement:
		if bits == 8 {
			return il_store(address_of(i, operand), value)
		}
	}
	return il_storew(address_of(i, operand), value)
}

@(private = "file")
flag :: proc "contextless" (bit: Flag) -> ^il.Pure {
	return il_non_zero(il_extract32(il_unsigned(32, il_varg("ccr")), il_u32(u64(bit)), il_u32(1)))
}

@(private = "file")
set_flag :: proc "contextless" (bit: Flag, condition: ^il.Pure) -> ^il.Effect {
	value := il_unsigned(32, il_bool_to_bv(condition, 16))
	return il_setg("ccr", il_unsigned(8, il_deposit32(il_unsigned(32, il_varg("ccr")), il_u32(u64(bit)), il_u32(1), value)))
}

@(private = "file")
set_nz :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Effect {
	return il_seq(set_flag(.N, il_slt(value, il_un(bits, 0))), set_flag(.Z, il_is_zero(il_dup(value))))
}

@(private = "file")
set_nzv :: proc "contextless" (bits: u32, value, overflow: ^il.Pure) -> ^il.Effect {
	return il_seq(set_nz(bits, value), set_flag(.V, overflow))
}

@(private = "file")
set_logic_flags :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Effect {
	return set_nzv(bits, value, il_false())
}

@(private = "file")
combine :: proc "contextless" (operation: Arithmetic, a, b, carry: ^il.Pure) -> ^il.Pure {
	rest := il_add(b, carry)
	return il_add(a, rest) if operation == .Add else il_sub(a, rest)
}

// Set H, N, Z, C and V. ADDX and SUBX only clear Z, to test a value which is
// longer than the operands.
@(private = "file")
set_arithmetic_flags :: proc "contextless" (operation: Arithmetic, a, b, carry: ^il.Pure, bits: u32, is_extension := false) -> ^il.Effect {
	half := u64(1) << (bits - 4)
	low := combine(operation, il_logand(a, il_un(bits, half - 1)), il_logand(b, il_un(bits, half - 1)), il_bool_to_bv(carry, bits))
	half_carry := il_non_zero(il_logand(low, il_un(bits, half)))

	// With twice the bits, so that the carry is the first bit after the result
	double := bits * 2
	wide := combine(
		operation,
		il_unsigned(double, il_dup(a)),
		il_unsigned(double, il_dup(b)),
		il_bool_to_bv(il_dup(carry), double),
	)
	negative := il_non_zero(il_logand(wide, il_un(double, 1 << (bits - 1))))
	zero := il_is_zero(il_unsigned(bits, il_dup(wide)))
	if is_extension {
		zero = il_and(flag(.Z), zero)
	}
	carry_out := il_non_zero(il_logand(il_dup(wide), il_un(double, 1 << bits)))
	signs := il_xor(il_msb(il_dup(a)), il_msb(il_dup(b)))
	if operation == .Add {
		signs = il_inv(signs)
	}
	overflow := il_and(signs, il_xor(il_msb(il_dup(a)), il_dup(negative)))
	return il_seq(
		set_flag(.H, half_carry),
		set_flag(.N, negative),
		set_flag(.Z, zero),
		set_flag(.C, carry_out),
		set_flag(.V, overflow),
	)
}

// The size of the operands, for the instructions which have the same size for all.
@(private = "file")
operand_bits :: proc "contextless" (i: ^H8300_Instruction) -> u32 {
	for &operand in i.operands[:i.operand_count] {
		#partial switch operand.kind {
		case .Register_16:
			return 16
		case .Register_32:
			return 32
		}
	}
	return 8
}

@(private = "file")
lift_move :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	source, target := &i.operands[0], &i.operands[1]
	if is_memory(target) {
		store := set(i, 1, bits, get(i, 0, bits))
		flags := set_logic_flags(bits, get(i, 0, bits))
		if target.kind == .Pre_Decrement {
			return il_seq(subtract_from_pointer(i, target.register, u64(bits / 8)), store, flags)
		}
		return il_seq(store, flags)
	}
	if source.kind == .Immediate {
		return il_seq(set(i, 1, bits, get(i, 0, bits)), set_logic_flags(bits, get(i, 0, bits)))
	}
	load := il_setl("data_value", get(i, 0, bits))
	write := set(i, 1, bits, il_varl("data_value"))
	flags := set_logic_flags(bits, il_varl("data_value"))
	if source.kind == .Post_Increment {
		return il_seq(load, write, add_to_pointer(i, source.register, u64(bits / 8)), flags)
	}
	return il_seq(load, write, flags)
}

@(private = "file")
lift_arithmetic :: proc "contextless" (i: ^H8300_Instruction, operation: Arithmetic) -> ^il.Effect {
	bits := operand_bits(i)
	result: ^il.Pure
	flags: ^il.Effect
	if operation == .Add {
		result = il_add(il_varl("_0"), il_varl("_1"))
		flags = set_arithmetic_flags(.Add, il_varl("_0"), il_varl("_1"), il_false(), bits)
	} else {
		result = il_sub(il_varl("_1"), il_varl("_0"))
		flags = set_arithmetic_flags(.Subtract, il_varl("_1"), il_varl("_0"), il_false(), bits)
	}
	return il_seq(il_setl("_0", get(i, 0, bits)), il_setl("_1", get(i, 1, bits)), set(i, 1, bits, result), flags)
}

// ADDX and SUBX.
@(private = "file")
lift_extended_arithmetic :: proc "contextless" (i: ^H8300_Instruction, operation: Arithmetic) -> ^il.Effect {
	a: cstring = "_0" if operation == .Add else "_1"
	b: cstring = "_1" if operation == .Add else "_0"
	return il_seq(
		il_setl("_c", flag(.C)),
		il_setl("_0", get(i, 0, 8)),
		il_setl("_1", get(i, 1, 8)),
		set(i, 1, 8, combine(operation, il_varl(a), il_varl(b), il_bool_to_bv(il_varl("_c"), 8))),
		set_arithmetic_flags(operation, il_varl(a), il_varl(b), il_varl("_c"), 8, is_extension = true),
	)
}

// INC and DEC, which have no immediate operand for bytes. H and C do not change.
@(private = "file")
lift_step :: proc "contextless" (i: ^H8300_Instruction, operation: Arithmetic) -> ^il.Effect {
	bits := operand_bits(i)
	target := int(i.operand_count) - 1
	amount := il_un(bits, 1) if target == 0 else get(i, 0, bits)
	step: Binary = il.rz_il_op_new_add if operation == .Add else il.rz_il_op_new_sub
	overflow: ^il.Pure
	if bits == 8 {
		overflow = il_eq(il_varl("_prev"), il_u8(0x7f if operation == .Add else 0x80))
	} else {
		before, after := il_msb(il_varl("_prev")), il_msb(il_varl("_res"))
		overflow = il_and(il_inv(before), after) if operation == .Add else il_and(before, il_inv(after))
	}
	return il_seq(
		il_setl("_prev", get(i, target, bits)),
		il_setl("_res", step(get(i, target, bits), amount)),
		set(i, target, bits, il_varl("_res")),
		set_nzv(bits, il_varl("_res"), overflow),
	)
}

@(private = "file")
lift_logic :: proc "contextless" (i: ^H8300_Instruction, operation: Binary) -> ^il.Effect {
	bits := operand_bits(i)
	return il_seq(
		il_setl("_res", operation(get(i, 0, bits), get(i, 1, bits))),
		set(i, 1, bits, il_varl("_res")),
		set_logic_flags(bits, il_varl("_res")),
	)
}

@(private = "file")
lift_negate :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	return il_seq(
		il_setl("_res", il_neg(get(i, 0, bits))),
		set_arithmetic_flags(.Subtract, il_un(bits, 0), get(i, 0, bits), il_false(), bits),
		set(i, 0, bits, il_varl("_res")),
	)
}

@(private = "file")
lift_not :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	return il_seq(
		il_setl("_res", il_lognot(get(i, 0, bits))),
		set_logic_flags(bits, il_varl("_res")),
		set(i, 0, bits, il_varl("_res")),
	)
}

// What DAA or DAS adds for a range of both digits. The state is C and H.
@(private = "file")
Adjustment :: struct {
	state:  u8,
	upper:  [2]u8,
	lower:  [2]u8,
	amount: u8,
}

@(rodata, private = "file")
ADD_ADJUSTMENTS := [?]Adjustment {
	{0b00, {0x0, 0x9}, {0x0, 0x9}, 0x00},
	{0b00, {0x0, 0x8}, {0xa, 0xf}, 0x06},
	{0b00, {0xa, 0xf}, {0x0, 0x9}, 0x60},
	{0b00, {0x9, 0xf}, {0xa, 0xf}, 0x66},
	{0b01, {0x0, 0x9}, {0x0, 0x3}, 0x06},
	{0b01, {0xa, 0xf}, {0x0, 0x3}, 0x66},
	{0b10, {0x0, 0x2}, {0x0, 0x9}, 0x60},
	{0b10, {0x0, 0x2}, {0xa, 0xf}, 0x66},
	{0b11, {0x0, 0x3}, {0x0, 0x3}, 0x66},
}

@(rodata, private = "file")
SUBTRACT_ADJUSTMENTS := [?]Adjustment {
	{0b00, {0x0, 0x9}, {0x0, 0x9}, 0x00},
	{0b01, {0x0, 0x8}, {0x6, 0xf}, 0xfa},
	{0b10, {0x7, 0xf}, {0x0, 0x9}, 0xa0},
	{0b11, {0x6, 0xf}, {0x6, 0xf}, 0x9a},
}

@(private = "file")
is_digit_in :: proc "contextless" (digit: cstring, range: [2]u8) -> ^il.Pure {
	is_not_above := il_ule(il_varl(digit), il_un(4, u64(range[1])))
	if range[0] == 0 {
		return is_not_above
	}
	return il_and(il_uge(il_varl(digit), il_un(4, u64(range[0]))), is_not_above)
}

@(private = "file")
is_adjusted :: proc "contextless" (adjustment: Adjustment) -> ^il.Pure {
	return il_and(is_digit_in("un", adjustment.upper), is_digit_in("ln", adjustment.lower))
}

@(private = "file")
is_state :: proc "contextless" (state: u8) -> ^il.Pure {
	return il_eq(il_varl("ch"), il_un(2, u64(state)))
}

// The results of the other digits are not defined, nothing is added to them.
@(private = "file")
lift_decimal_adjust :: proc "contextless" (i: ^H8300_Instruction, operation: Arithmetic) -> ^il.Effect {
	adjustments := ADD_ADJUSTMENTS[:] if operation == .Add else SUBTRACT_ADJUSTMENTS[:]
	added := il_u8(0)
	#reverse for state in ([?]u8{0b00, 0b01, 0b10, 0b11}) {
		amount := il_u8(0)
		#reverse for adjustment in adjustments {
			if adjustment.state == state {
				amount = il_ite(is_adjusted(adjustment), il_u8(u64(adjustment.amount)), amount)
			}
		}
		added = il_ite(is_state(state), amount, added)
	}
	byte :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Pure {
		return get(i, 0, 8)
	}
	set_upper := il_setl("un", il_unsigned(4, il_shiftr0(byte(i), il_u8(4))))
	set_lower := il_setl("ln", il_unsigned(4, byte(i)))
	set_state := il_setl("ch", il_append(il_bool_to_bv(flag(.C), 1), il_bool_to_bv(flag(.H), 1)))
	set_added := il_setl("added", added)
	set_result := il_setl("result", il_add(byte(i), il_varl("added")))
	write := set(i, 0, 8, il_varl("result"))
	flags := set_nz(8, il_varl("result"))
	if operation == .Subtract {
		return il_seq(set_upper, set_lower, set_state, set_added, set_result, write, flags)
	}
	// The first three rows without 0x60
	has_no_carry := il_or(
		il_and(is_state(0b00), il_or(is_adjusted(ADD_ADJUSTMENTS[0]), is_adjusted(ADD_ADJUSTMENTS[1]))),
		il_and(is_state(0b01), is_adjusted(ADD_ADJUSTMENTS[4])),
	)
	carry := set_flag(.C, il_inv(has_no_carry))
	return il_seq(set_upper, set_lower, set_state, set_added, set_result, write, flags, carry)
}

@(private = "file")
lift_divide_unsigned :: proc "contextless" (i: ^H8300_Instruction, bits: u32) -> ^il.Effect {
	divide :: proc "contextless" (i: ^H8300_Instruction, bits: u32, operation: Binary) -> ^il.Pure {
		return il_unsigned(bits, operation(get(i, 1, bits * 2), il_unsigned(bits * 2, get(i, 0, bits))))
	}
	return il_seq(
		il_setl("quotient", divide(i, bits, il.rz_il_op_new_div)),
		il_setl("remainder", divide(i, bits, il.rz_il_op_new_mod)),
		set_nz(bits, get(i, 0, bits)),
		set(i, 1, bits * 2, il_append(il_varl("remainder"), il_varl("quotient"))),
	)
}

// The remainder has the sign of the dividend. N is the sign of a quotient that is not zero.
@(private = "file")
lift_divide_signed :: proc "contextless" (i: ^H8300_Instruction, bits: u32) -> ^il.Effect {
	remainder := il_sub(il_varl("dividend"), il_mul(il_varl("quotient"), il_varl("divisor")))
	return il_seq(
		il_setl("dividend", get(i, 1, bits * 2)),
		il_setl("divisor", il_signed(bits * 2, get(i, 0, bits))),
		il_setl("quotient", il_sdiv(il_varl("dividend"), il_varl("divisor"))),
		il_setl("remainder", remainder),
		il_seq(
			set_flag(.N, il_xor(il_msb(il_varl("dividend")), il_msb(il_varl("divisor")))),
			set_flag(.Z, il_is_zero(il_varl("divisor"))),
		),
		set(i, 1, bits * 2, il_append(il_unsigned(bits, il_varl("remainder")), il_unsigned(bits, il_varl("quotient")))),
	)
}

@(private = "file")
lift_multiply_unsigned :: proc "contextless" (i: ^H8300_Instruction, bits: u32) -> ^il.Effect {
	factor := il_logand(get(i, 1, bits * 2), il_un(bits * 2, 1 << bits - 1))
	return il_seq(
		il_setl("product", il_mul(il_unsigned(bits * 2, get(i, 0, bits)), factor)),
		set(i, 1, bits * 2, il_varl("product")),
	)
}

@(private = "file")
lift_multiply_signed :: proc "contextless" (i: ^H8300_Instruction, bits: u32) -> ^il.Effect {
	factor := il_signed(bits * 2, il_unsigned(bits, get(i, 1, bits * 2)))
	return il_seq(
		il_setl("product", il_mul(il_signed(bits * 2, get(i, 0, bits)), factor)),
		set(i, 1, bits * 2, il_varl("product")),
		set_nz(bits * 2, il_varl("product")),
	)
}

// The size of the instruction is the one of the counter, it copies bytes.
@(private = "file")
lift_block_move :: proc "contextless" (i: ^H8300_Instruction, bits: u32) -> ^il.Effect {
	counter := H8300_Register.R4l if bits == 8 else H8300_Register.R4
	source := H8300_Register.Er5 if is_extended(i) else H8300_Register.R5
	target := H8300_Register.Er6 if is_extended(i) else H8300_Register.R6
	return il_repeat(
		il_ne(get_register(counter), il_un(bits, 0)),
		il_seq(
			il_setl("data_val", il_load(as_address(get_register(source)))),
			il_store(as_address(get_register(target)), il_varl("data_val")),
			add_to_pointer(i, source, 1),
			add_to_pointer(i, target, 1),
			set_register(counter, il_sub(get_register(counter), il_un(bits, 1))),
		),
	)
}

@(private = "file")
lift_extend_unsigned :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	return il_seq(
		il_setl("val", il_logand(get(i, 0, bits), il_un(bits, 1 << (bits / 2) - 1))),
		set(i, 0, bits, il_varl("val")),
		il_seq(set_flag(.N, il_false()), set_flag(.Z, il_is_zero(il_varl("val"))), set_flag(.V, il_false())),
	)
}

@(private = "file")
lift_extend_signed :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	value := il_sextract32(il_unsigned(32, get(i, 0, bits)), il_u32(0), il_u32(u64(bits / 2)))
	return il_seq(
		il_setl("val", il_unsigned(bits, value)),
		set(i, 0, bits, il_varl("val")),
		set_logic_flags(bits, il_varl("val")),
	)
}

@(private = "file")
Direction :: enum u8 {
	Left,
	Right,
}

// What moves into the free bit of a shift or rotation by one.
@(private = "file")
Fill :: enum u8 {
	Zero,
	Sign,
	Carry,
	// The bit which moves out
	Around,
}

// has_overflow: V is set if the sign changes, otherwise it is cleared.
@(private = "file")
lift_shift :: proc "contextless" (i: ^H8300_Instruction, direction: Direction, fill: Fill, has_overflow := false) -> ^il.Effect {
	moved_out :: proc "contextless" (i: ^H8300_Instruction, bits: u32, direction: Direction) -> ^il.Pure {
		value := get(i, 0, bits)
		return il_msb(value) if direction == .Left else il_lsb(value)
	}
	bits := operand_bits(i)
	result: ^il.Pure
	if fill == .Sign {
		result = il_shiftra(get(i, 0, bits), il_un(bits, 1))
	} else {
		bit: ^il.Pure
		#partial switch fill {
		case .Carry:
			bit = flag(.C)
		case .Around:
			bit = moved_out(i, bits, direction)
		case:
			bit = il_false()
		}
		shift := il_shiftl if direction == .Left else il_shiftr
		result = shift(bit, get(i, 0, bits), il_un(bits, 1))
	}
	overflow := il_xor(il_msb(il_varl("result")), il_msb(get(i, 0, bits))) if has_overflow else il_false()
	return il_seq(
		il_setl("result", result),
		il_seq(set_nzv(bits, il_varl("result"), overflow), set_flag(.C, moved_out(i, bits, direction))),
		set(i, 0, bits, il_varl("result")),
	)
}

// The condition of a branch, nil if it is always taken.
@(private = "file")
condition_of :: proc "contextless" (id: H8300_Id) -> ^il.Pure {
	#partial switch id {
	case .Bhi:
		return il_inv(il_or(flag(.C), flag(.Z)))
	case .Bls:
		return il_or(flag(.C), flag(.Z))
	case .Bcc:
		return il_inv(flag(.C))
	case .Bcs:
		return flag(.C)
	case .Bne:
		return il_inv(flag(.Z))
	case .Beq:
		return flag(.Z)
	case .Bvc:
		return il_inv(flag(.V))
	case .Bvs:
		return flag(.V)
	case .Bpl:
		return il_inv(flag(.N))
	case .Bmi:
		return flag(.N)
	case .Bge:
		return il_inv(il_xor(flag(.N), flag(.V)))
	case .Blt:
		return il_xor(flag(.N), flag(.V))
	case .Bgt:
		return il_inv(il_or(flag(.Z), il_xor(flag(.N), flag(.V))))
	case .Ble:
		return il_or(flag(.Z), il_xor(flag(.N), flag(.V)))
	}
	return nil
}

@(private = "file")
stack_pointer :: proc "contextless" (i: ^H8300_Instruction) -> H8300_Register {
	return .Er7 if is_extended(i) else .R7
}

@(private = "file")
stack_address :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Pure {
	return as_address(get_register(stack_pointer(i)))
}

@(private = "file")
next_pc :: proc "contextless" (i: ^H8300_Instruction) -> u64 {
	return h8300_address(i, i.pc + u64(i.size))
}

@(private = "file")
push_next_pc :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	size := return_size(i)
	return il_seq(subtract_from_pointer(i, stack_pointer(i), u64(size)), il_storew(stack_address(i), il_un(size * 8, next_pc(i))))
}

// The address which is stored in a word, or in the lower 24 bits of a longword
// of the H8/300H.
@(private = "file")
load_pc :: proc "contextless" (i: ^H8300_Instruction, address: ^il.Pure) -> ^il.Pure {
	return as_address(il_loadw(return_size(i) * 8, address))
}

@(private = "file")
jump_target :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Pure {
	target := address_of(i, &i.operands[0])
	return load_pc(i, target) if i.operands[0].kind == .Memory_Indirect else target
}

@(private = "file")
lift_call :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	kind := i.operands[0].kind
	if kind == .Indirect || kind == .Memory_Indirect {
		// The target may be on the stack, or be the stack pointer
		return il_seq(il_setl("target", jump_target(i)), push_next_pc(i), il_jmp(il_varl("target")))
	}
	return il_seq(push_next_pc(i), il_jmp(jump_target(i)))
}

// CCR and PC share a longword on the stack of the H8/300H. The H8/300 has a word
// for each, with CCR in both bytes of its word.
@(private = "file")
lift_trap :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	frame := il_varg("ccr")
	vector := u64(i.operands[0].value * return_size(i))
	if is_extended(i) {
		frame = il_append(frame, il_un(ADDRESS_BITS, next_pc(i)))
		vector += 0x20
	} else {
		frame = il_append(il_append(frame, il_varg("ccr")), il_un(16, next_pc(i)))
		vector += 0x10
	}
	return il_seq(
		subtract_from_pointer(i, stack_pointer(i), 4),
		il_storew(stack_address(i), frame),
		set_flag(.I, il_true()),
		il_jmp(load_pc(i, constant_address(i, vector))),
	)
}

@(private = "file")
lift_return_from_exception :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	pc := il_varl("ccr_pc")
	if !is_extended(i) {
		pc = il_unsigned(16, pc)
	}
	return il_seq(
		il_setl("ccr_pc", il_loadw(32, stack_address(i))),
		add_to_pointer(i, stack_pointer(i), 4),
		il_setg("ccr", il_unsigned(8, il_shiftr0(il_varl("ccr_pc"), il_u8(24)))),
		il_jmp(as_address(pc)),
	)
}

// CCR is at the even address, the other byte is not specified.
@(private = "file")
lift_store_ccr :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	store := set(i, 1, 16, il_append(il_varg("ccr"), il_varg("ccr")))
	target := &i.operands[1]
	return il_seq(subtract_from_pointer(i, target.register, 2), store) if target.kind == .Pre_Decrement else store
}

@(private = "file")
lift_load_ccr :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	load := set(i, 1, 8, get(i, 0, 8))
	source := &i.operands[0]
	return il_seq(load, add_to_pointer(i, source.register, 2)) if source.kind == .Post_Increment else load
}

@(private = "file")
bit_number :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Pure {
	number := get(i, 0, 8)
	return il_unsigned(32, number if i.operands[0].kind == .Immediate else il_logand(number, il_u8(7)))
}

@(private = "file")
extract_bit :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Pure {
	return il_extract32(il_unsigned(32, get(i, 1, 8)), bit_number(i), il_u32(1))
}

// Replace the bit of the second operand by the lowest one of the value.
@(private = "file")
deposit_bit :: proc "contextless" (i: ^H8300_Instruction, value: ^il.Pure) -> ^il.Effect {
	return set(i, 1, 8, il_unsigned(8, il_deposit32(il_unsigned(32, get(i, 1, 8)), bit_number(i), il_u32(1), il_unsigned(32, value))))
}

// Set C to the bit, or to its complement. The operation, if any, combines it
// with the old C.
@(private = "file")
lift_bit_to_carry :: proc "contextless" (i: ^H8300_Instruction, is_inverted: bool, operation: Binary = nil) -> ^il.Effect {
	bit := il_non_zero(extract_bit(i))
	if is_inverted {
		bit = il_inv(bit)
	}
	return set_flag(.C, operation(bit, flag(.C)) if operation != nil else bit)
}

@(private = "file")
lift_pop :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	return il_seq(
		il_setl("val", il_loadw(bits, stack_address(i))),
		set(i, 0, bits, il_varl("val")),
		add_to_pointer(i, stack_pointer(i), u64(bits / 8)),
		set_logic_flags(bits, il_varl("val")),
	)
}

@(private = "file")
lift_push :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	bits := operand_bits(i)
	return il_seq(
		subtract_from_pointer(i, stack_pointer(i), u64(bits / 8)),
		il_storew(stack_address(i), get(i, 0, bits)),
		set_logic_flags(bits, get(i, 0, bits)),
	)
}

h8300_lift :: proc "contextless" (i: ^H8300_Instruction) -> ^il.Effect {
	switch i.id {
	case .Invalid, .Nop, .Sleep, .Brn:
		return il_nop()
	case .Mov_B, .Mov_W, .Mov_L, .Movfpe, .Movtpe:
		return lift_move(i)
	case .Add_B, .Add_W, .Add_L:
		return lift_arithmetic(i, .Add)
	case .Sub_B, .Sub_W, .Sub_L:
		return lift_arithmetic(i, .Subtract)
	case .Cmp_B, .Cmp_W, .Cmp_L:
		bits := operand_bits(i)
		return set_arithmetic_flags(.Subtract, get(i, 1, bits), get(i, 0, bits), il_false(), bits)
	case .Addx:
		return lift_extended_arithmetic(i, .Add)
	case .Subx:
		return lift_extended_arithmetic(i, .Subtract)
	case .Adds:
		bits := operand_bits(i)
		return set(i, 1, bits, il_add(get(i, 0, bits), get(i, 1, bits)))
	case .Subs:
		bits := operand_bits(i)
		return set(i, 1, bits, il_sub(get(i, 1, bits), get(i, 0, bits)))
	case .Inc_B, .Inc_W, .Inc_L:
		return lift_step(i, .Add)
	case .Dec_B, .Dec_W, .Dec_L:
		return lift_step(i, .Subtract)
	case .Neg_B, .Neg_W, .Neg_L:
		return lift_negate(i)
	case .Not_B, .Not_W, .Not_L:
		return lift_not(i)
	case .And_B, .And_W, .And_L:
		return lift_logic(i, il.rz_il_op_new_log_and)
	case .Or_B, .Or_W, .Or_L:
		return lift_logic(i, il.rz_il_op_new_log_or)
	case .Xor_B, .Xor_W, .Xor_L:
		return lift_logic(i, il.rz_il_op_new_log_xor)
	case .Andc:
		return set(i, 1, 8, il_logand(get(i, 0, 8), get(i, 1, 8)))
	case .Orc:
		return set(i, 1, 8, il_logor(get(i, 0, 8), get(i, 1, 8)))
	case .Xorc:
		return set(i, 1, 8, il_logxor(get(i, 0, 8), get(i, 1, 8)))
	case .Stc_B:
		return set(i, 1, 8, get(i, 0, 8))
	case .Stc_W:
		return lift_store_ccr(i)
	case .Ldc_B, .Ldc_W:
		return lift_load_ccr(i)
	case .Daa:
		return lift_decimal_adjust(i, .Add)
	case .Das:
		return lift_decimal_adjust(i, .Subtract)
	case .Shal_B, .Shal_W, .Shal_L:
		return lift_shift(i, .Left, .Zero, has_overflow = true)
	case .Shar_B, .Shar_W, .Shar_L:
		return lift_shift(i, .Right, .Sign)
	case .Shll_B, .Shll_W, .Shll_L:
		return lift_shift(i, .Left, .Zero)
	case .Shlr_B, .Shlr_W, .Shlr_L:
		return lift_shift(i, .Right, .Zero)
	case .Rotl_B, .Rotl_W, .Rotl_L:
		return lift_shift(i, .Left, .Around)
	case .Rotr_B, .Rotr_W, .Rotr_L:
		return lift_shift(i, .Right, .Around)
	case .Rotxl_B, .Rotxl_W, .Rotxl_L:
		return lift_shift(i, .Left, .Carry)
	case .Rotxr_B, .Rotxr_W, .Rotxr_L:
		return lift_shift(i, .Right, .Carry)
	case .Bra, .Jmp:
		return il_jmp(jump_target(i))
	case .Bhi, .Bls, .Bcc, .Bcs, .Bne, .Beq, .Bvc, .Bvs, .Bpl, .Bmi, .Bge, .Blt, .Bgt, .Ble:
		return il_branch(condition_of(i.id), il_jmp(jump_target(i)), il_nop())
	case .Bsr, .Jsr:
		return lift_call(i)
	case .Rts:
		return il_seq(
			il_setl("@sp", load_pc(i, stack_address(i))),
			add_to_pointer(i, stack_pointer(i), u64(return_size(i))),
			il_jmp(il_varl("@sp")),
		)
	case .Rte:
		return lift_return_from_exception(i)
	case .Trapa:
		return lift_trap(i)
	case .Mulxu_B:
		return lift_multiply_unsigned(i, 8)
	case .Mulxu_W:
		return lift_multiply_unsigned(i, 16)
	case .Mulxs_B:
		return lift_multiply_signed(i, 8)
	case .Mulxs_W:
		return lift_multiply_signed(i, 16)
	case .Divxu_B:
		return lift_divide_unsigned(i, 8)
	case .Divxu_W:
		return lift_divide_unsigned(i, 16)
	case .Divxs_B:
		return lift_divide_signed(i, 8)
	case .Divxs_W:
		return lift_divide_signed(i, 16)
	case .Eepmov_B:
		return lift_block_move(i, 8)
	case .Eepmov_W:
		return lift_block_move(i, 16)
	case .Exts_W, .Exts_L:
		return lift_extend_signed(i)
	case .Extu_W, .Extu_L:
		return lift_extend_unsigned(i)
	case .Pop_W, .Pop_L:
		return lift_pop(i)
	case .Push_W, .Push_L:
		return lift_push(i)
	case .Bset:
		return deposit_bit(i, il_u32(1))
	case .Bclr:
		return deposit_bit(i, il_u32(0))
	case .Bnot:
		return deposit_bit(i, il_lognot(il_unsigned(1, extract_bit(i))))
	case .Bst:
		return deposit_bit(i, il_bool_to_bv(flag(.C), 1))
	case .Bist:
		return deposit_bit(i, il_lognot(il_bool_to_bv(flag(.C), 1)))
	case .Btst:
		return set_flag(.Z, il_inv(il_non_zero(extract_bit(i))))
	case .Bld:
		return lift_bit_to_carry(i, false)
	case .Bild:
		return lift_bit_to_carry(i, true)
	case .Bor:
		return lift_bit_to_carry(i, false, il.rz_il_op_new_bool_or)
	case .Bior:
		return lift_bit_to_carry(i, true, il.rz_il_op_new_bool_or)
	case .Bxor:
		return lift_bit_to_carry(i, false, il.rz_il_op_new_bool_xor)
	case .Bixor:
		return lift_bit_to_carry(i, true, il.rz_il_op_new_bool_xor)
	case .Band:
		return lift_bit_to_carry(i, false, il.rz_il_op_new_bool_and)
	case .Biand:
		return lift_bit_to_carry(i, true, il.rz_il_op_new_bool_and)
	}
	return nil
}

// The last element is nil, it ends the list.
@(rodata, private = "file")
BINDINGS := [10]cstring {
	0 = "r0",
	1 = "r1",
	2 = "r2",
	3 = "r3",
	4 = "r4",
	5 = "r5",
	6 = "r6",
	7 = "r7",
	8 = "ccr",
}

@(rodata, private = "file")
EXTENDED_BINDINGS := [18]cstring {
	0  = "r0",
	1  = "r1",
	2  = "r2",
	3  = "r3",
	4  = "r4",
	5  = "r5",
	6  = "r6",
	7  = "r7",
	8  = "e0",
	9  = "e1",
	10 = "e2",
	11 = "e3",
	12 = "e4",
	13 = "e5",
	14 = "e6",
	15 = "e7",
	16 = "ccr",
}

h8300_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(ADDRESS_BITS, rz_analysis_is_big_endian_set(analysis), ADDRESS_BITS)
	if config == nil {
		return nil
	}
	config.reg_bindings = raw_data(EXTENDED_BINDINGS[:]) if h8300_is_extended_cpu(analysis.cpu) else raw_data(BINDINGS[:])
	config.init_state = rz_analysis_il_init_state_new()
	if config.init_state == nil {
		rz_analysis_il_config_free(config)
		return nil
	}
	ccr := il.rz_il_value_new_bitv(util.rz_bv_new_from_ut64(8, 1 << u8(Flag.I)))
	rz_analysis_il_init_state_set_var(config.init_state, "ccr", ccr)
	return config
}
