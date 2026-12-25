// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the CPU of the Game Boy.
//
// A part of its address space shows one of several banks, but the whole ROM is
// analyzed as a flat file in 32 bits. The bank which a jump will find is only known
// when the code runs, so this uses the one of the current instruction. It is 0 if
// the code is emulated in 16 bits.
package rz_arch

import il "rz:il/odin"

// The last one is nil.
@(rodata, private = "file")
BOUND_REGISTERS := [14]cstring {
	0  = "a",
	1  = "b",
	2  = "c",
	3  = "d",
	4  = "e",
	5  = "h",
	6  = "l",
	7  = "sp",
	8  = "Z",
	9  = "N",
	10 = "H",
	11 = "C",
	12 = "ime",
}

gb_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(32, false, 16)
	config.reg_bindings = raw_data(BOUND_REGISTERS[:])
	return config
}

@(private = "file")
Pair :: struct {
	high, low: cstring,
}

@(rodata, private = "file")
PAIRS := #partial [Gb_Operand]Pair {
	.BC    = {"b", "c"},
	.DE    = {"d", "e"},
	.HL    = {"h", "l"},
	.At_BC = {"b", "c"},
	.At_DE = {"d", "e"},
	.At_HL = {"h", "l"},
}

@(private = "file")
read_flags :: proc "contextless" () -> ^il.Pure {
	return il_logor(
		il_ite(il_varg("Z"), il_u8(0x80), il_u8(0)),
		il_logor(
			il_ite(il_varg("N"), il_u8(0x40), il_u8(0)),
			il_logor(il_ite(il_varg("H"), il_u8(0x20), il_u8(0)), il_ite(il_varg("C"), il_u8(0x10), il_u8(0))),
		),
	)
}

@(private = "file")
write_flags :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setg("Z", il_msb(il_unsigned(8, value))),
		il_setg("N", il_msb(il_unsigned(7, il_dup(value)))),
		il_setg("H", il_msb(il_unsigned(6, il_dup(value)))),
		il_setg("C", il_msb(il_unsigned(5, il_dup(value)))),
	)
}

@(private = "file")
read_register :: proc "contextless" (register: Gb_Operand) -> ^il.Pure {
	#partial switch register {
	case .AF:
		return il_append(il_varg("a"), read_flags())
	case .BC, .DE, .HL, .At_BC, .At_DE, .At_HL:
		return il_append(il_varg(PAIRS[register].high), il_varg(PAIRS[register].low))
	case .At_HL_Inc, .At_HL_Dec:
		return read_register(.HL)
	}
	return il_varg(GB_REGISTER_NAMES[register])
}

// The value must have the size of the register.
@(private = "file")
write_register :: proc "contextless" (register: Gb_Operand, value: ^il.Pure) -> ^il.Effect {
	#partial switch register {
	case .AF:
		return il_seq(
			il_setg("a", il_unsigned(8, il_shiftr0(value, il_un(4, 8)))),
			write_flags(il_dup(value)),
		)
	case .BC, .DE, .HL:
		return il_seq(
			il_setg(PAIRS[register].high, il_unsigned(8, il_shiftr0(value, il_un(4, 8)))),
			il_setg(PAIRS[register].low, il_unsigned(8, il_dup(value))),
		)
	}
	return il_setg(GB_REGISTER_NAMES[register], value)
}

@(private = "file")
address_of :: proc "contextless" (instruction: ^Gb_Instruction, operand: Gb_Operand) -> ^il.Pure {
	#partial switch operand {
	case .At_C:
		return il_append(il_u8(0xff), il_varg("c"))
	case .High_Page:
		return il_u16(0xff00 + u64(instruction.number))
	case .At_Word:
		return il_u16(u64(instruction.number))
	}
	return read_register(operand)
}

// Of 8 bits, except for the registers with 16
@(private = "file")
read_operand :: proc "contextless" (instruction: ^Gb_Instruction, operand: Gb_Operand) -> ^il.Pure {
	if operand == .Byte {
		return il_u8(u64(instruction.number))
	}
	if gb_is_memory(operand) {
		return il_load(address_of(instruction, operand))
	}
	return read_register(operand)
}

// The value must have 8 bits.
@(private = "file")
write_operand :: proc "contextless" (instruction: ^Gb_Instruction, operand: Gb_Operand, value: ^il.Pure) -> ^il.Effect {
	if gb_is_memory(operand) {
		return il_store(address_of(instruction, operand), value)
	}
	return write_register(operand, value)
}

// The address in the flat file of a target which was computed
@(private = "file")
flat_address :: proc "contextless" (address: u64, target: ^il.Pure) -> ^il.Pure {
	bank := address >> 16
	if bank == 0 {
		return il_unsigned(32, target)
	}
	is_banked := il_and(il_msb(il_unsigned(15, target)), il_inv(il_msb(il_dup(target))))
	return il_append(il_ite(is_banked, il_u16(bank & 0xffff), il_u16(0)), il_dup(target))
}

// The carry out of the lower carry_bits of a +/- b, both of size bits. With
// carry_in, C is a part of the operation.
@(private = "file")
carry_out :: proc "contextless" (subtract: bool, a, b: ^il.Pure, carry_in: bool, size, carry_bits: u32) -> ^il.Pure {
	a, b, size := a, b, size
	mask := u64(1) << carry_bits - 1
	is_wider := carry_bits >= size
	if is_wider {
		size = carry_bits + 1
		a = il_unsigned(size, a)
		b = il_unsigned(size, b)
	} else {
		a = il_logand(a, il_un(size, mask))
		b = il_logand(b, il_un(size, mask))
	}
	if carry_in {
		b = il_add(b, il_ite(il_varg("C"), il_un(size, 1), il_un(size, 0)))
	}
	result := il_sub(a, b) if subtract else il_add(a, b)
	return il_msb(result) if is_wider else il_ugt(result, il_un(size, mask))
}

// Set Z if the value is zero, and N to a constant.
@(private = "file")
set_zn :: proc "contextless" (value: ^il.Pure, negative: bool) -> (set_z, set_n: ^il.Effect) {
	return il_setg("Z", il_is_zero(value)), il_setg("N", il_true() if negative else il_false())
}

@(private = "file")
add_or_subtract :: proc "contextless" (value: ^il.Pure, subtract, carry_in: bool) -> ^il.Effect {
	addend := il_dup(value)
	if carry_in {
		addend = il_add(addend, il_ite(il_varg("C"), il_u8(1), il_u8(0)))
	}
	result := il_sub(il_varg("a"), addend) if subtract else il_add(il_varg("a"), addend)
	set_z, set_n := set_zn(il_varg("a"), subtract)
	return il_seq(
		il_setg("H", carry_out(subtract, il_varg("a"), value, carry_in, 8, 4)),
		il_setl("CC", carry_out(subtract, il_varg("a"), il_dup(value), carry_in, 8, 8)),
		il_setg("a", result),
		il_setg("C", il_varl("CC")),
		set_z,
		set_n,
	)
}

@(private = "file")
set_logic :: proc "contextless" (result: ^il.Pure, half_carry: bool) -> ^il.Effect {
	set_z, set_n := set_zn(il_varg("a"), false)
	return il_seq(
		il_setg("a", result),
		set_z,
		set_n,
		il_setg("H", il_true() if half_carry else il_false()),
		il_setg("C", il_false()),
	)
}

@(private = "file")
compare :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setg("Z", il_eq(il_varg("a"), value)),
		il_setg("N", il_true()),
		il_setg("H", il_ult(il_unsigned(4, il_varg("a")), il_unsigned(4, il_dup(value)))),
		il_setg("C", il_ult(il_varg("a"), il_dup(value))),
	)
}

@(private = "file")
lift_arithmetic :: proc "contextless" (operation: Gb_Operation, value: ^il.Pure) -> ^il.Effect {
	#partial switch operation {
	case .Add:
		return add_or_subtract(value, false, false)
	case .Adc:
		return add_or_subtract(value, false, true)
	case .Sub:
		return add_or_subtract(value, true, false)
	case .Sbc:
		return add_or_subtract(value, true, true)
	case .And:
		return set_logic(il_logand(il_varg("a"), value), true)
	case .Xor:
		return set_logic(il_logxor(il_varg("a"), value), false)
	case .Or:
		return set_logic(il_logor(il_varg("a"), value), false)
	}
	return compare(value)
}

@(private = "file")
step_pair :: proc "contextless" (register: Gb_Operand, decrement: bool) -> ^il.Effect {
	if register == .SP {
		return il_setg("sp", il_sub(il_varg("sp"), il_u16(1)) if decrement else il_add(il_varg("sp"), il_u16(1)))
	}
	high, low := PAIRS[register].high, PAIRS[register].low
	if decrement {
		borrowed := il_sub(il_varg(high), il_u8(1))
		return il_seq(
			il_setg(high, il_ite(il_is_zero(il_varg(low)), borrowed, il_varg(high))),
			il_setg(low, il_sub(il_varg(low), il_u8(1))),
		)
	}
	return il_seq(
		il_setg(low, il_add(il_varg(low), il_u8(1))),
		il_setg(high, il_ite(il_is_zero(il_varg(low)), il_add(il_varg(high), il_u8(1)), il_varg(high))),
	)
}

@(private = "file")
lift_step :: proc "contextless" (instruction: ^Gb_Instruction) -> ^il.Effect {
	operand := instruction.destination
	decrement := instruction.operation == .Dec
	#partial switch operand {
	case .BC, .DE, .HL, .SP:
		return step_pair(operand, decrement)
	}
	old := read_operand(instruction, operand)
	result := il_sub(old, il_u8(1)) if decrement else il_add(old, il_u8(1))
	in_memory := operand == .At_HL
	current := il_varl("v") if in_memory else read_register(operand)
	half_carry := il_eq(il_unsigned(4, il_dup(current)), il_un(4, 0xf)) if decrement else il_is_zero(il_unsigned(4, il_dup(current)))
	set_z, set_n := set_zn(current, decrement)
	set_h := il_setg("H", half_carry)
	if in_memory {
		return il_seq(il_setl("v", result), write_operand(instruction, operand, il_varl("v")), set_z, set_n, set_h)
	}
	return il_seq(write_register(operand, result), set_z, set_n, set_h)
}

@(private = "file")
add_to_sp :: proc "contextless" (number: u16) -> ^il.Pure {
	addend := i64(i8(number))
	if addend < 0 {
		return il_sub(il_varg("sp"), il_u16(u64(-addend)))
	}
	return il_add(il_varg("sp"), il_u16(u64(addend)))
}

@(private = "file")
lift_load :: proc "contextless" (instruction: ^Gb_Instruction) -> ^il.Effect {
	destination, source := instruction.destination, instruction.source
	number := u64(instruction.number)
	#partial switch source {
	case .Word:
		if destination == .SP {
			return il_setg("sp", il_u16(number))
		}
		pair := &PAIRS[destination]
		return il_seq(il_setg(pair.high, il_u8(number >> 8)), il_setg(pair.low, il_u8(number & 0xff)))
	case .SP:
		return il_storew(address_of(instruction, destination), il_varg("sp"))
	}
	effect := write_operand(instruction, destination, read_operand(instruction, source))
	if destination == .At_HL_Inc || source == .At_HL_Inc {
		return il_seq(effect, step_pair(.HL, false))
	}
	if destination == .At_HL_Dec || source == .At_HL_Dec {
		return il_seq(effect, step_pair(.HL, true))
	}
	return effect
}

@(private = "file")
rotate_accumulator :: proc "contextless" (right: bool) -> ^il.Effect {
	distance := il_un(3, 1)
	rotated := il_shiftr(il_varg("C"), il_varg("a"), distance) if right else il_shiftl(il_varg("C"), il_varg("a"), distance)
	return il_seq(
		il_setg("C", il_lsb(il_varg("a")) if right else il_msb(il_varg("a"))),
		il_setg("a", rotated),
		il_setg("Z", il_false()),
		il_setg("N", il_false()),
		il_setg("H", il_false()),
	)
}

// The fill is the new bit. It is evaluated after C was set to the lost one.
@(private = "file")
lift_shift :: proc "contextless" (instruction: ^Gb_Instruction, operand: Gb_Operand, right: bool, fill: ^il.Pure) -> (set_carry, set_result: ^il.Effect) {
	old := read_operand(instruction, operand)
	value := read_operand(instruction, operand)
	shifted := il_shiftr(fill, value, il_un(3, 1)) if right else il_shiftl(fill, value, il_un(3, 1))
	set_carry = il_setg("C", il_lsb(old) if right else il_msb(old))
	set_result = write_operand(instruction, operand, shifted)
	return
}

@(private = "file")
lift_rotate :: proc "contextless" (instruction: ^Gb_Instruction) -> ^il.Effect {
	operand := instruction.destination
	fill: ^il.Pure
	right, through_carry, keep_zero: bool
	#partial switch instruction.operation {
	case .Rla:
		operand, through_carry, keep_zero = .A, true, true
	case .Rra:
		operand, through_carry, keep_zero, right = .A, true, true, true
	case .Rl:
		through_carry = true
	case .Rr:
		through_carry, right = true, true
	case .Rlc:
		fill = il_varg("C")
	case .Rrc:
		fill, right = il_varg("C"), true
	case .Sla:
		fill = il_false()
	case .Srl:
		fill, right = il_false(), true
	case .Sra:
		fill, right = il_msb(read_operand(instruction, operand)), true
	}
	if through_carry {
		fill = il_varl("CC")
	}
	set_carry, set_result := lift_shift(instruction, operand, right, fill)
	set_z := il_setg("Z", il_false() if keep_zero else il_is_zero(read_operand(instruction, operand)))
	set_n := il_setg("N", il_false())
	set_h := il_setg("H", il_false())
	if through_carry {
		return il_seq(il_setl("CC", il_varg("C")), set_carry, set_result, set_z, set_n, set_h)
	}
	return il_seq(set_carry, set_result, set_z, set_n, set_h)
}

@(private = "file")
lift_swap :: proc "contextless" (instruction: ^Gb_Instruction) -> ^il.Effect {
	operand := instruction.destination
	low := il_unsigned(4, read_operand(instruction, operand))
	high := il_unsigned(4, il_shiftr0(read_operand(instruction, operand), il_un(3, 4)))
	return il_seq(
		write_operand(instruction, operand, il_append(low, high)),
		il_setg("Z", il_is_zero(read_operand(instruction, operand))),
		il_setg("N", il_false()),
		il_setg("H", il_false()),
		il_setg("C", il_false()),
	)
}

@(private = "file")
lift_add_hl :: proc "contextless" (instruction: ^Gb_Instruction) -> ^il.Effect {
	source := instruction.source
	return il_seq(
		il_setg("H", carry_out(false, read_register(.HL), read_register(source), false, 16, 12)),
		il_setg("C", carry_out(false, read_register(.HL), read_register(source), false, 16, 16)),
		write_register(.HL, il_add(read_register(.HL), read_register(source))),
		il_setg("N", il_false()),
	)
}

// The result is computed with one more bit, which is the carry.
@(private = "file")
lift_daa :: proc "contextless" () -> ^il.Effect {
	after_sub := il_let(
		"v1",
		il_ite(
			il_varg("H"),
			il_logand(il_sub(il_varlp("v0"), il_un(9, 0x06)), il_un(9, 0xff)),
			il_varlp("v0"),
		),
		il_ite(il_varg("C"), il_sub(il_varlp("v1"), il_un(9, 0x60)), il_varlp("v1")),
	)
	after_add := il_let(
		"v1",
		il_ite(
			il_or(il_varg("H"), il_ugt(il_logand(il_varlp("v0"), il_un(9, 0xf)), il_un(9, 9))),
			il_add(il_varlp("v0"), il_un(9, 0x06)),
			il_varlp("v0"),
		),
		il_ite(
			il_or(il_varg("C"), il_ugt(il_varlp("v1"), il_un(9, 0x9f))),
			il_add(il_varlp("v1"), il_un(9, 0x60)),
			il_varlp("v1"),
		),
	)
	result := il_let("v0", il_unsigned(9, il_varg("a")), il_ite(il_varg("N"), after_sub, after_add))
	return il_seq(
		il_setl("res", result),
		il_setg("a", il_unsigned(8, il_varl("res"))),
		il_setg("Z", il_is_zero(il_varg("a"))),
		il_setg("H", il_false()),
		il_setg("C", il_or(il_varg("C"), il_msb(il_varl("res")))),
	)
}

@(private = "file")
lift_return :: proc "contextless" (address: u64) -> ^il.Effect {
	return il_seq(
		il_setl("r", il_loadw(16, il_varg("sp"))),
		il_setg("sp", il_add(il_varg("sp"), il_u16(2))),
		il_jmp(flat_address(address, il_varl("r"))),
	)
}

@(private = "file")
lift_call :: proc "contextless" (jump, next: u64) -> ^il.Effect {
	return il_seq(
		il_setg("sp", il_sub(il_varg("sp"), il_u16(2))),
		il_storew(il_varg("sp"), il_u16(next & 0xffff)),
		il_jmp(il_u32(jump)),
	)
}

@(private = "file")
lift_if :: proc "contextless" (condition: Gb_Condition, effect: ^il.Effect) -> ^il.Effect {
	switch condition {
	case .Always:
	case .Z:
		return il_branch(il_varg("Z"), effect, il_nop())
	case .NZ:
		return il_branch(il_varg("Z"), il_nop(), effect)
	case .C:
		return il_branch(il_varg("C"), effect, il_nop())
	case .NC:
		return il_branch(il_varg("C"), il_nop(), effect)
	}
	return effect
}

// The jump is the target of a direct jump or call, in the flat file. Returns nil
// for an invalid instruction.
gb_lift :: proc "contextless" (instruction: ^Gb_Instruction, address, jump: u64) -> ^il.Effect {
	destination, source := instruction.destination, instruction.source
	switch instruction.operation {
	case .Invalid, .Prefix:
		return nil
	case .Nop, .Stop, .Halt:
		// The CPU sleeps until an interrupt after the last two.
		return il_nop()
	case .Di:
		return il_setg("ime", il_false())
	case .Ei:
		return il_setg("ime", il_true())
	case .Ld:
		return lift_load(instruction)
	case .Ld_HL_SP:
		addend := u64(u8(instruction.number))
		return il_seq(
			write_register(.HL, add_to_sp(instruction.number)),
			il_setg("Z", il_false()),
			il_setg("N", il_false()),
			il_setg("H", carry_out(false, il_varg("sp"), il_u16(addend), false, 16, 4)),
			il_setg("C", carry_out(false, il_varg("sp"), il_u16(addend), false, 16, 8)),
		)
	case .Add_SP:
		addend := i64(i8(instruction.number))
		return il_seq(
			il_setg("H", carry_out(false, il_varg("sp"), il_s16(addend), false, 16, 4)),
			il_setg("C", carry_out(false, il_varg("sp"), il_s16(addend), false, 16, 8)),
			il_setg("sp", add_to_sp(instruction.number)),
			il_setg("Z", il_false()),
			il_setg("N", il_false()),
		)
	case .Push:
		return il_seq(
			il_setg("sp", il_sub(il_varg("sp"), il_u16(2))),
			il_storew(il_varg("sp"), read_register(source)),
		)
	case .Pop:
		return il_seq(
			write_register(destination, il_loadw(16, il_varg("sp"))),
			il_setg("sp", il_add(il_varg("sp"), il_u16(2))),
		)
	case .Inc, .Dec:
		return lift_step(instruction)
	case .Add, .Adc, .Sub, .Sbc, .And, .Xor, .Or, .Cp:
		value := read_operand(instruction, source)
		if gb_is_memory(source) {
			return il_seq(il_setl("src", value), lift_arithmetic(instruction.operation, il_varl("src")))
		}
		return lift_arithmetic(instruction.operation, value)
	case .Add_HL:
		return lift_add_hl(instruction)
	case .Rlca:
		return rotate_accumulator(false)
	case .Rrca:
		return rotate_accumulator(true)
	case .Rla, .Rra, .Rlc, .Rrc, .Rl, .Rr, .Sla, .Sra, .Srl:
		return lift_rotate(instruction)
	case .Swap:
		return lift_swap(instruction)
	case .Bit:
		return il_seq(
			il_setg("Z", il_is_zero(il_logand(read_operand(instruction, destination), il_u8(1 << instruction.number)))),
			il_setg("N", il_false()),
			il_setg("H", il_true()),
		)
	case .Res:
		mask := il_u8(0xff &~ (1 << instruction.number))
		return write_operand(instruction, destination, il_logand(read_operand(instruction, destination), mask))
	case .Set:
		mask := il_u8(1 << instruction.number)
		return write_operand(instruction, destination, il_logor(read_operand(instruction, destination), mask))
	case .Daa:
		return lift_daa()
	case .Cpl:
		return il_seq(
			il_setg("a", il_lognot(il_varg("a"))),
			il_setg("N", il_true()),
			il_setg("H", il_true()),
		)
	case .Scf:
		return il_seq(il_setg("C", il_true()), il_setg("H", il_false()), il_setg("N", il_false()))
	case .Ccf:
		return il_seq(il_setg("C", il_inv(il_varg("C"))), il_setg("N", il_false()), il_setg("H", il_false()))
	case .Jp, .Jr:
		if source == .HL {
			return il_jmp(flat_address(address, read_register(.HL)))
		}
		return lift_if(instruction.condition, il_jmp(il_u32(jump)))
	case .Call, .Rst:
		return lift_if(instruction.condition, lift_call(jump, address + u64(instruction.size)))
	case .Ret:
		return lift_if(instruction.condition, lift_return(address))
	case .Reti:
		return il_seq(il_setg("ime", il_true()), lift_return(address))
	}
	return nil
}
