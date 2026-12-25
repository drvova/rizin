// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the 8-bit AVR to RzIL. The program and the data are in the same memory, and
// a return address on the stack is a byte address of 32 bits.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
ADDRESS_BITS :: 32

@(private = "file")
RETURN_ADDRESS_SIZE :: ADDRESS_BITS / 8

@(private = "file")
RESULT :: "RES"

@(private = "file")
WIDE_RESULT :: "IND"

// The list for the IL config. The first 32 are the general purpose registers.
@(private = "file")
REGISTERS := [48]cstring {
	0  = "r0",
	1  = "r1",
	2  = "r2",
	3  = "r3",
	4  = "r4",
	5  = "r5",
	6  = "r6",
	7  = "r7",
	8  = "r8",
	9  = "r9",
	10 = "r10",
	11 = "r11",
	12 = "r12",
	13 = "r13",
	14 = "r14",
	15 = "r15",
	16 = "r16",
	17 = "r17",
	18 = "r18",
	19 = "r19",
	20 = "r20",
	21 = "r21",
	22 = "r22",
	23 = "r23",
	24 = "r24",
	25 = "r25",
	26 = "r26",
	27 = "r27",
	28 = "r28",
	29 = "r29",
	30 = "r30",
	31 = "r31",
	32 = "if",
	33 = "tf",
	34 = "hf",
	35 = "sf",
	36 = "vf",
	37 = "nf",
	38 = "zf",
	39 = "cf",
	40 = "sp",
	41 = "rampx",
	42 = "rampy",
	43 = "rampz",
	44 = "rampd",
	45 = "eind",
	46 = "spmcsr",
	// 47 is nil and ends the list.
}

@(rodata, private = "file")
FLAGS := [Avr_Flag]cstring {
	.Carry      = "cf",
	.Zero       = "zf",
	.Negative   = "nf",
	.Overflow   = "vf",
	.Sign       = "sf",
	.Half_Carry = "hf",
	.Transfer   = "tf",
	.Interrupt  = "if",
}

// The lower register of a pointer
@(rodata, private = "file")
POINTERS := [Avr_Pointer]u8 {
	.None = 0,
	.X    = 26,
	.Y    = 28,
	.Z    = 30,
}

// The registers of the I/O space which are not memory. The names are the ones of the
// CPU profiles.
@(private = "file")
Io_Register :: enum u8 {
	Sreg,
	Spl,
	Sph,
	Rampx,
	Rampy,
	Rampz,
	Rampd,
	Eind,
	Spmcsr,
}

@(rodata, private = "file")
IO_REGISTERS := [Io_Register]cstring {
	.Sreg   = "sreg",
	.Spl    = "spl",
	.Sph    = "sph",
	.Rampx  = "rampx",
	.Rampy  = "rampy",
	.Rampz  = "rampz",
	.Rampd  = "rampd",
	.Eind   = "eind",
	.Spmcsr = "spmcsr",
}

@(private = "file")
Lifter :: struct {
	analysis:    ^Analysis,
	instruction: ^Avr_Instruction,
	// Of the following instruction
	next_pc:     u64,
	// The VM advances linearly. Otherwise next_pc wraps around.
	is_linear:   bool,
	// Behind the skipped instruction
	skip_target: u64,
}

// A register or an immediate
@(private = "file")
Operand :: struct {
	register:  cstring,
	immediate: u8,
}

@(private = "file")
register_name :: #force_inline proc "contextless" (register: u8) -> cstring {
	return REGISTERS[register & 31]
}

@(private = "file")
get :: #force_inline proc "contextless" (register: u8) -> ^il.Pure {
	return il_varg(register_name(register))
}

@(private = "file")
set :: #force_inline proc "contextless" (register: u8, value: ^il.Pure) -> ^il.Effect {
	return il_setg(register_name(register), value)
}

@(private = "file")
value_of :: proc "contextless" (operand: Operand) -> ^il.Pure {
	return il_varg(operand.register) if operand.register != nil else il_u8(u64(operand.immediate))
}

@(private = "file")
address_of :: proc "contextless" (address: u64) -> ^il.Pure {
	return il_un(ADDRESS_BITS, address)
}

@(private = "file")
get_pair :: proc "contextless" (low: u8) -> ^il.Pure {
	return il_append(get(low + 1), get(low))
}

// Stores the local variable, which has 16 bits, in a pair of registers.
@(private = "file")
set_pair :: proc "contextless" (low: u8, local: cstring, update := Avr_Update.None) -> ^il.Effect {
	value :: proc "contextless" (local: cstring, update: Avr_Update) -> ^il.Pure {
		switch update {
		case .None:
		case .Increment:
			return il_add(il_varl(local), il_u16(1))
		case .Decrement:
			return il_sub(il_varl(local), il_u16(1))
		}
		return il_varl(local)
	}
	return il_seq(
		set(low + 1, il_unsigned(8, il_shiftr0(value(local, update), il_u32(8)))),
		set(low, il_unsigned(8, value(local, update))),
	)
}

@(private = "file")
get_flag :: #force_inline proc "contextless" (flag: Avr_Flag) -> ^il.Pure {
	return il_varg(FLAGS[flag])
}

@(private = "file")
set_flag :: #force_inline proc "contextless" (flag: Avr_Flag, value: ^il.Pure) -> ^il.Effect {
	return il_setg(FLAGS[flag], value)
}

@(private = "file")
assign_flag :: proc "contextless" (flag: Avr_Flag, value: bool) -> ^il.Effect {
	return set_flag(flag, il_true() if value else il_false())
}

@(private = "file")
flag_as_bits :: proc "contextless" (flag: Avr_Flag, bits: u8) -> ^il.Pure {
	return il_ite(get_flag(flag), il_u8(u64(bits)), il_u8(0))
}

// S = N ^ V, for signed tests
@(private = "file")
set_sign :: proc "contextless" () -> ^il.Effect {
	return set_flag(.Sign, il_xor(get_flag(.Negative), get_flag(.Overflow)))
}

// V = N ^ C, for N and C after the shift
@(private = "file")
set_shift_overflow :: proc "contextless" () -> ^il.Effect {
	return set_flag(.Overflow, il_xor(get_flag(.Negative), get_flag(.Carry)))
}

@(private = "file")
set_negative :: proc "contextless" (register: u8) -> ^il.Effect {
	return set_flag(.Negative, il_msb(get(register)))
}

@(private = "file")
set_zero :: proc "contextless" (register: u8) -> ^il.Effect {
	return set_flag(.Zero, il_is_zero(get(register)))
}

// The carry, or the borrow, out of each bit of x + y or x - y. The result is in the
// local variable.
@(private = "file")
carries :: proc "contextless" (x, y: Operand, is_subtraction: bool) -> ^il.Pure {
	if is_subtraction {
		return il_logor(
			il_logor(
				il_logand(il_lognot(value_of(x)), value_of(y)),
				il_logand(value_of(y), il_varl(RESULT)),
			),
			il_logand(il_varl(RESULT), il_lognot(value_of(x))),
		)
	}
	return il_logor(
		il_logor(
			il_logand(value_of(x), value_of(y)),
			il_logand(value_of(y), il_lognot(il_varl(RESULT))),
		),
		il_logand(il_lognot(il_varl(RESULT)), value_of(x)),
	)
}

// The highest bit is set if the two's complement overflows.
@(private = "file")
overflow :: proc "contextless" (x, y: Operand, is_subtraction: bool) -> ^il.Pure {
	if is_subtraction {
		return il_logor(
			il_logand(il_logand(value_of(x), il_lognot(value_of(y))), il_lognot(il_varl(RESULT))),
			il_logand(il_logand(il_lognot(value_of(x)), value_of(y)), il_varl(RESULT)),
		)
	}
	return il_logor(
		il_logand(il_logand(value_of(x), value_of(y)), il_lognot(il_varl(RESULT))),
		il_logand(il_logand(il_lognot(value_of(x)), il_lognot(value_of(y))), il_varl(RESULT)),
	)
}

@(private = "file")
set_half_carry :: proc "contextless" (x, y: Operand, is_subtraction: bool) -> ^il.Effect {
	return set_flag(.Half_Carry, il_non_zero(il_logand(carries(x, y, is_subtraction), il_u8(1 << 3))))
}

@(private = "file")
lift_addition :: proc "contextless" (instruction: ^Avr_Instruction, with_carry: bool) -> ^il.Effect {
	x := Operand{register_name(instruction.destination), 0}
	y := Operand{register_name(instruction.source), 0}
	sum := il_add(value_of(x), value_of(y))
	if with_carry {
		sum = il_add(sum, flag_as_bits(.Carry, 1))
	}
	return il_seq(
		il_setl(RESULT, sum),
		set_half_carry(x, y, false),
		set_flag(.Overflow, il_msb(overflow(x, y, false))),
		set_flag(.Negative, il_msb(il_varl(RESULT))),
		set_flag(.Zero, il_is_zero(il_varl(RESULT))),
		set_flag(.Carry, il_msb(carries(x, y, false))),
		set_sign(),
		set(instruction.destination, il_varl(RESULT)),
	)
}

// The result is only stored if it is not a comparison. With the carry, Z stays 0 to
// tell the result of numbers with several bytes.
@(private = "file")
lift_subtraction :: proc "contextless" (
	instruction: ^Avr_Instruction,
	y: Operand,
	with_carry, stores: bool,
) -> ^il.Effect {
	x := Operand{register_name(instruction.destination), 0}
	difference := il_sub(value_of(x), value_of(y))
	is_zero := il_is_zero(il_varl(RESULT))
	if with_carry {
		difference = il_sub(difference, flag_as_bits(.Carry, 1))
		is_zero = il_and(is_zero, get_flag(.Zero))
	}
	effects := [8]^il.Effect {
		il_setl(RESULT, difference),
		set_flag(.Zero, is_zero),
		set_half_carry(x, y, true),
		set_flag(.Overflow, il_msb(overflow(x, y, true))),
		set_flag(.Negative, il_msb(il_varl(RESULT))),
		set_flag(.Carry, il_non_zero(il_logand(carries(x, y, true), il_u8(1 << 7)))),
		set_sign(),
		nil,
	}
	if !stores {
		return il_seq(..effects[:7])
	}
	effects[7] = set(instruction.destination, il_varl(RESULT))
	return il_seq(..effects[:])
}

@(private = "file")
lift_pair_addition :: proc "contextless" (instruction: ^Avr_Instruction, is_subtraction: bool) -> ^il.Effect {
	low := instruction.destination
	immediate := il_u16(u64(instruction.immediate))
	result, overflowed, carry: ^il.Pure
	if is_subtraction {
		result = il_sub(get_pair(low), immediate)
		overflowed = il_and(il_msb(get(low + 1)), il_inv(il_msb(il_varl(WIDE_RESULT))))
		carry = il_and(il_msb(il_varl(WIDE_RESULT)), il_inv(il_msb(get(low + 1))))
	} else {
		result = il_add(get_pair(low), immediate)
		overflowed = il_and(il_inv(il_msb(get(low + 1))), il_msb(il_varl(WIDE_RESULT)))
		carry = il_and(il_inv(il_msb(il_varl(WIDE_RESULT))), il_msb(get(low + 1)))
	}
	return il_seq(
		il_setl(WIDE_RESULT, result),
		set_flag(.Zero, il_is_zero(il_varl(WIDE_RESULT))),
		set_flag(.Overflow, overflowed),
		set_flag(.Negative, il_msb(il_varl(WIDE_RESULT))),
		set_flag(.Carry, carry),
		set_sign(),
		set_pair(low, WIDE_RESULT),
	)
}

@(private = "file")
lift_logic :: proc "contextless" (instruction: ^Avr_Instruction, value: ^il.Pure) -> ^il.Effect {
	register := instruction.destination
	return il_seq(
		set(register, value),
		assign_flag(.Overflow, false),
		set_negative(register),
		set_zero(register),
		set_sign(),
	)
}

@(private = "file")
lift_clear :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	return il_seq(
		set(instruction.destination, il_u8(0)),
		assign_flag(.Sign, false),
		assign_flag(.Overflow, false),
		assign_flag(.Negative, false),
		assign_flag(.Zero, true),
	)
}

@(private = "file")
lift_complement :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	register := instruction.destination
	return il_seq(
		set(register, il_sub(il_u8(0xff), get(register))),
		assign_flag(.Carry, true),
		assign_flag(.Overflow, false),
		set_zero(register),
		set_flag(.Negative, il_non_zero(il_logand(get(register), il_u8(1 << 7)))),
		set_sign(),
	)
}

@(private = "file")
lift_negation :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	register := instruction.destination
	negated := il_ite(
		il_eq(get(register), il_u8(0x80)),
		get(register),
		il_sub(il_u8(0), get(register)),
	)
	return il_seq(
		// The old value, for H
		il_setl(WIDE_RESULT, get(register)),
		set(register, negated),
		set_flag(
			.Half_Carry,
			il_non_zero(il_logand(il_logor(get(register), il_varl(WIDE_RESULT)), il_u8(1 << 3))),
		),
		set_flag(.Overflow, il_eq(get(register), il_u8(0x80))),
		set_negative(register),
		set_flag(.Carry, il_non_zero(get(register))),
		set_zero(register),
		set_sign(),
	)
}

// V is set for the only value which overflows.
@(private = "file")
lift_step :: proc "contextless" (
	instruction: ^Avr_Instruction,
	overflowing: u64,
	value: ^il.Pure,
) -> ^il.Effect {
	register := instruction.destination
	return il_seq(
		set_flag(.Overflow, il_eq(get(register), il_u8(overflowing))),
		set(register, value),
		set_negative(register),
		set_zero(register),
		set_sign(),
	)
}

@(private = "file")
lift_shift_left :: proc "contextless" (instruction: ^Avr_Instruction, with_carry: bool) -> ^il.Effect {
	register := instruction.destination
	value :=
		il_shiftl(il_varl(RESULT), get(register), il_u32(1)) if with_carry else il_add(get(register), get(register))
	shift := il_seq(
		set_flag(.Half_Carry, il_non_zero(il_logand(get(register), il_u8(1 << 3)))),
		set_flag(.Carry, il_msb(get(register))),
		set(register, value),
		set_negative(register),
		set_zero(register),
		set_shift_overflow(),
		set_sign(),
	)
	return il_seq(il_setl(RESULT, get_flag(.Carry)), shift) if with_carry else shift
}

@(private = "file")
lift_shift_right :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	register := instruction.destination
	carry := set_flag(.Carry, il_lsb(get(register)))
	#partial switch instruction.opcode {
	case .Lsr:
		return il_seq(
			carry,
			assign_flag(.Negative, false),
			set(register, il_shiftr0(get(register), il_u32(1))),
			set_zero(register),
			set_shift_overflow(),
			set_sign(),
		)
	case .Ror:
		return il_seq(
			il_setl(RESULT, get_flag(.Carry)),
			carry,
			set(register, il_shiftr(il_varl(RESULT), get(register), il_u32(1))),
			set_negative(register),
			set_zero(register),
			set_shift_overflow(),
			set_sign(),
		)
	}
	// Asr
	return il_seq(
		carry,
		set(register, il_shiftr(il_msb(get(register)), get(register), il_u32(1))),
		set_negative(register),
		set_zero(register),
		set_shift_overflow(),
		set_sign(),
	)
}

@(private = "file")
product :: proc "contextless" (instruction: ^Avr_Instruction, signed_destination, signed_source: bool) -> ^il.Pure {
	extend :: proc "contextless" (register: u8, is_signed: bool) -> ^il.Pure {
		return il_signed(16, get(register)) if is_signed else il_unsigned(16, get(register))
	}
	return il_mul(extend(instruction.destination, signed_destination), extend(instruction.source, signed_source))
}

@(private = "file")
lift_multiplication :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl(RESULT, value),
		set_pair(0, RESULT),
		set_flag(.Zero, il_is_zero(il_varl(RESULT))),
		set_flag(.Carry, il_msb(il_varl(RESULT))),
	)
}

// Rd and Rr are in the format 1.7, with values in [0, 2) or [-1, 1), and the
// result in R1:R0 is in 1.15: (Rd * Rr) << 1.
@(private = "file")
lift_fractional_multiplication :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl(RESULT, value),
		il_setl(WIDE_RESULT, il_shiftl0(il_varl(RESULT), il_u32(1))),
		set_pair(0, WIDE_RESULT),
		set_flag(.Zero, il_is_zero(il_varl(WIDE_RESULT))),
		// The most significant bit before the shift
		set_flag(.Carry, il_msb(il_varl(RESULT))),
	)
}

@(private = "file")
lift_bit_load :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	register := instruction.destination
	bit := u8(1) << instruction.bit
	return set(
		register,
		il_ite(
			get_flag(.Transfer),
			il_logor(get(register), il_u8(u64(bit))),
			il_logand(get(register), il_u8(u64(~bit))),
		),
	)
}

@(private = "file")
lift_swap :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	register := instruction.destination
	return il_seq(
		il_setl(RESULT, get(register)),
		set(
			register,
			il_logor(il_shiftl0(get(register), il_u32(4)), il_shiftr0(il_varl(RESULT), il_u32(4))),
		),
	)
}

@(private = "file")
lift_pair_move :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl(WIDE_RESULT, get_pair(instruction.source)),
		set_pair(instruction.destination, WIDE_RESULT),
	)
}

// Accesses the memory behind the pointer, which is updated afterwards or before.
@(private = "file")
lift_pointer_access :: proc "contextless" (instruction: ^Avr_Instruction, is_store: bool) -> ^il.Effect {
	pointer := POINTERS[instruction.pointer]
	address := get_pair(pointer)
	if instruction.format == .Load_Displaced || instruction.format == .Store_Displaced {
		address = il_add(address, il_u16(u64(instruction.offset)))
	}
	address = il_unsigned(ADDRESS_BITS, address)
	register := instruction.destination
	access := il_storew(address, get(register)) if is_store else set(register, il_loadw(8, address))
	if instruction.update == .None {
		return access
	}
	copy := il_setl(WIDE_RESULT, get_pair(pointer))
	update := set_pair(pointer, WIDE_RESULT, instruction.update)
	if instruction.update == .Decrement {
		return il_seq(copy, update, access)
	}
	return il_seq(access, copy, update)
}

@(private = "file")
lift_extended_program_load :: proc "contextless" (instruction: ^Avr_Instruction) -> ^il.Effect {
	address :: proc "contextless" () -> ^il.Pure {
		return il_unsigned(ADDRESS_BITS, il_append(il_varg("rampz"), get_pair(POINTERS[.Z])))
	}
	byte_of_result :: proc "contextless" (index: u64) -> ^il.Pure {
		return il_unsigned(8, il_shiftr0(il_varl(RESULT), il_u32(index * 8)))
	}
	load := set(instruction.destination, il_loadw(8, address()))
	if instruction.update != .Increment {
		return load
	}
	return il_seq(
		load,
		il_setl(RESULT, il_add(address(), il_u32(1))),
		il_setg("rampz", byte_of_result(2)),
		set(31, byte_of_result(1)),
		set(30, il_unsigned(8, il_varl(RESULT))),
	)
}

// Exchanges the memory behind Z and the register. new_value can use the old value
// of the memory, which is in the local variable, and the register.
@(private = "file")
lift_exchange :: proc "contextless" (instruction: ^Avr_Instruction, new_value: ^il.Pure) -> ^il.Effect {
	address :: proc "contextless" () -> ^il.Pure {
		return il_unsigned(ADDRESS_BITS, get_pair(POINTERS[.Z]))
	}
	return il_seq(
		il_setl(RESULT, il_loadw(8, address())),
		il_storew(address(), new_value),
		// After the store, since the register can be a part of Z
		set(instruction.destination, il_varl(RESULT)),
	)
}

// Returns false for a peripheral register, which lives in the data space.
@(private = "file")
find_io_register :: proc "contextless" (analysis: ^Analysis, port: u8) -> (register: Io_Register, ok: bool) {
	target := analysis.arch_target
	if target == nil || target.profile == nil {
		return
	}
	name := rz_platform_profile_resolve_mmio(target.profile, u64(port))
	if name == nil {
		return
	}
	for candidate, io_register in IO_REGISTERS {
		if util.rz_str_casecmp(name, candidate) == 0 {
			return io_register, true
		}
	}
	return
}

@(private = "file")
io_address :: proc "contextless" (analysis: ^Analysis, port: u8) -> ^il.Pure {
	return address_of(u64(avr_io_address(rz_analysis_get_cpu(analysis), u16(port))))
}

@(private = "file")
read_port :: proc "contextless" (lifter: ^Lifter) -> ^il.Pure {
	port := lifter.instruction.port
	register, ok := find_io_register(lifter.analysis, port)
	if !ok {
		return il_loadw(8, io_address(lifter.analysis, port))
	}
	#partial switch register {
	case .Spl:
		return il_unsigned(8, il_varg("sp"))
	case .Sph:
		return il_unsigned(8, il_shiftr0(il_varg("sp"), il_u32(8)))
	case .Sreg:
		value: ^il.Pure
		#reverse for _, flag in FLAGS {
			bit := flag_as_bits(flag, 1 << u8(flag))
			value = il_logor(value, bit) if value != nil else bit
		}
		return value
	}
	return il_varg(IO_REGISTERS[register])
}

@(private = "file")
write_port :: proc "contextless" (lifter: ^Lifter, value: ^il.Pure) -> ^il.Effect {
	port := lifter.instruction.port
	register, ok := find_io_register(lifter.analysis, port)
	if !ok {
		return il_storew(io_address(lifter.analysis, port), value)
	}
	#partial switch register {
	case .Spl:
		high := il_logand(il_varg("sp"), il_u16(0xff00))
		return il_setg("sp", il_logor(il_unsigned(16, value), high))
	case .Sph:
		low := il_logand(il_varg("sp"), il_u16(0x00ff))
		return il_setg("sp", il_logor(il_shiftl0(il_unsigned(16, value), il_u32(8)), low))
	case .Sreg:
		effects: [len(Avr_Flag) + 1]^il.Effect
		effects[0] = il_setl(RESULT, value)
		for flag in Avr_Flag {
			bit := il_logand(il_varl(RESULT), il_u8(1 << u8(flag)))
			// The interrupt flag is the first one.
			effects[len(Avr_Flag) - int(flag)] = set_flag(flag, il_non_zero(bit))
		}
		return il_seq(..effects[:])
	}
	return il_setg(IO_REGISTERS[register], value)
}

@(private = "file")
lift_port_write :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	instruction := lifter.instruction
	bit := u8(1) << instruction.bit
	value: ^il.Pure
	#partial switch instruction.opcode {
	case .Cbi:
		value = il_logand(il_u8(u64(~bit)), read_port(lifter))
	case .Sbi:
		value = il_logor(il_u8(u64(bit)), read_port(lifter))
	case:
		value = get(instruction.destination)
	}
	return write_port(lifter, value)
}

@(private = "file")
lift_branch :: proc "contextless" (
	lifter: ^Lifter,
	condition: ^il.Pure,
	target: u64,
	is_taken_if_true: bool,
) -> ^il.Effect {
	taken := il_jmp(address_of(target))
	not_taken := il_jmp(address_of(lifter.next_pc)) if !lifter.is_linear else nil
	return il_branch(condition, taken, not_taken) if is_taken_if_true else il_branch(condition, not_taken, taken)
}

// Skips the next instruction if the bit of the value is equal to is_set.
@(private = "file")
lift_bit_skip :: proc "contextless" (lifter: ^Lifter, value: ^il.Pure, is_set: bool) -> ^il.Effect {
	bit := il_u8(1 << lifter.instruction.bit)
	return lift_branch(lifter, il_is_zero(il_logand(bit, value)), lifter.skip_target, !is_set)
}

@(private = "file")
lift_call :: proc "contextless" (lifter: ^Lifter, target: ^il.Pure) -> ^il.Effect {
	address := il_sub(il_unsigned(ADDRESS_BITS, il_varg("sp")), address_of(RETURN_ADDRESS_SIZE - 1))
	return il_seq(
		il_storew(address, address_of(lifter.next_pc)),
		il_setg("sp", il_sub(il_varg("sp"), il_u16(RETURN_ADDRESS_SIZE))),
		il_jmp(target),
	)
}

@(private = "file")
lift_return :: proc "contextless" () -> ^il.Effect {
	// SP is incremented first.
	address := il_sub(il_unsigned(ADDRESS_BITS, il_varg("sp")), address_of(RETURN_ADDRESS_SIZE - 1))
	return il_seq(
		il_setg("sp", il_add(il_varg("sp"), il_u16(RETURN_ADDRESS_SIZE))),
		il_jmp(il_loadw(ADDRESS_BITS, address)),
	)
}

// Z counts words, and is extended with EIND.
@(private = "file")
indirect_target :: proc "contextless" (is_extended: bool) -> ^il.Pure {
	pointer := get_pair(POINTERS[.Z])
	if is_extended {
		pointer = il_append(il_varg("eind"), pointer)
	}
	return il_shiftl0(il_unsigned(ADDRESS_BITS, pointer), il_u32(1))
}

@(private = "file")
lift_push :: proc "contextless" (register: u8) -> ^il.Effect {
	return il_seq(
		il_storew(il_unsigned(ADDRESS_BITS, il_varg("sp")), get(register)),
		il_setg("sp", il_sub(il_varg("sp"), il_u16(1))),
	)
}

@(private = "file")
lift_pop :: proc "contextless" (register: u8) -> ^il.Effect {
	return il_seq(
		il_setg("sp", il_add(il_varg("sp"), il_u16(1))),
		set(register, il_loadw(8, il_unsigned(ADDRESS_BITS, il_varg("sp")))),
	)
}

@(private = "file")
lift_instruction :: proc "contextless" (lifter: ^Lifter) -> ^il.Effect {
	instruction := lifter.instruction
	register := instruction.destination
	source := Operand{register_name(instruction.source), 0}
	immediate := Operand{nil, instruction.immediate}

	#partial switch instruction.format {
	case .Flag:
		return assign_flag(instruction.flag, instruction.is_set)
	case .Branch:
		return lift_branch(lifter, get_flag(instruction.flag), instruction.target, instruction.is_set)
	}

	#partial switch instruction.opcode {
	// The CPU treats BREAK as a NOP when it is not in JTAG mode.
	case .Nop, .Break, .Sleep, .Wdr:
		return il_nop()
	case .Add:
		return lift_addition(instruction, false)
	case .Adc:
		return lift_addition(instruction, true)
	case .Adiw:
		return lift_pair_addition(instruction, false)
	case .Sbiw:
		return lift_pair_addition(instruction, true)
	case .Sub, .Sbc:
		return lift_subtraction(instruction, source, instruction.opcode == .Sbc, true)
	case .Subi, .Sbci:
		return lift_subtraction(instruction, immediate, instruction.opcode == .Sbci, true)
	case .Cp, .Cpc:
		return lift_subtraction(instruction, source, instruction.opcode == .Cpc, false)
	case .Cpi:
		return lift_subtraction(instruction, immediate, false, false)
	case .And, .Tst:
		return lift_logic(instruction, il_logand(get(register), value_of(source)))
	case .Andi:
		return lift_logic(instruction, il_logand(get(register), value_of(immediate)))
	case .Or:
		return lift_logic(instruction, il_logor(get(register), value_of(source)))
	case .Ori:
		return lift_logic(instruction, il_logor(get(register), value_of(immediate)))
	case .Eor:
		return lift_logic(instruction, il_logxor(get(register), value_of(source)))
	case .Clr:
		return lift_clear(instruction)
	case .Com:
		return lift_complement(instruction)
	case .Neg:
		return lift_negation(instruction)
	case .Inc:
		return lift_step(instruction, 0x7f, il_add(get(register), il_u8(1)))
	case .Dec:
		return lift_step(instruction, 0x80, il_sub(get(register), il_u8(1)))
	case .Lsl, .Rol:
		return lift_shift_left(instruction, instruction.opcode == .Rol)
	case .Asr, .Lsr, .Ror:
		return lift_shift_right(instruction)
	case .Mul:
		return lift_multiplication(product(instruction, false, false))
	case .Muls:
		return lift_multiplication(product(instruction, true, true))
	case .Mulsu:
		return lift_multiplication(product(instruction, true, false))
	case .Fmul:
		return lift_fractional_multiplication(product(instruction, false, false))
	case .Fmuls:
		return lift_fractional_multiplication(product(instruction, true, true))
	case .Fmulsu:
		return lift_fractional_multiplication(product(instruction, true, false))
	case .Bld:
		return lift_bit_load(instruction)
	case .Bst:
		bit := il_u8(1 << instruction.bit)
		return set_flag(.Transfer, il_non_zero(il_logand(get(register), bit)))
	case .Swap:
		return lift_swap(instruction)
	case .Mov:
		return set(register, value_of(source))
	case .Movw:
		return lift_pair_move(instruction)
	case .Ldi:
		return set(register, value_of(immediate))
	case .Ser:
		return set(register, il_u8(0xff))
	case .Ld, .Ldd:
		return lift_pointer_access(instruction, false)
	case .St, .Std:
		return lift_pointer_access(instruction, true)
	case .Lds:
		return set(register, il_loadw(8, address_of(u64(instruction.address))))
	case .Sts:
		return il_storew(address_of(u64(instruction.address)), get(register))
	case .Lpm:
		// The form without operands uses Z, too.
		load := instruction^
		load.pointer = .Z
		return lift_pointer_access(&load, false)
	case .Elpm:
		return lift_extended_program_load(instruction)
	case .Xch:
		return lift_exchange(instruction, get(register))
	case .Lac:
		return lift_exchange(instruction, il_logand(il_lognot(get(register)), il_varl(RESULT)))
	case .Las:
		return lift_exchange(instruction, il_logor(get(register), il_varl(RESULT)))
	case .Lat:
		return lift_exchange(instruction, il_logxor(il_varl(RESULT), get(register)))
	case .Push:
		return lift_push(register)
	case .Pop:
		return lift_pop(register)
	case .In:
		return set(register, read_port(lifter))
	case .Out, .Cbi, .Sbi:
		return lift_port_write(lifter)
	case .Sbic, .Sbis:
		return lift_bit_skip(lifter, read_port(lifter), instruction.opcode == .Sbis)
	case .Sbrc, .Sbrs:
		return lift_bit_skip(lifter, get(register), instruction.opcode == .Sbrs)
	case .Cpse:
		return lift_branch(lifter, il_eq(get(register), value_of(source)), lifter.skip_target, true)
	case .Jmp, .Rjmp:
		return il_jmp(address_of(instruction.target))
	case .Ijmp:
		return il_jmp(indirect_target(false))
	case .Eijmp:
		return il_jmp(indirect_target(true))
	case .Call, .Rcall:
		return lift_call(lifter, address_of(instruction.target))
	case .Icall:
		return lift_call(lifter, indirect_target(false))
	case .Eicall:
		return lift_call(lifter, indirect_target(true))
	case .Ret:
		return lift_return()
	case .Reti:
		return il_seq(assign_flag(.Interrupt, true), lift_return())
	}
	// DES, and SPM, which depends on the state of the flash controller
	return nil
}

// The properties of op are set already. Returns nil if the instruction is not lifted.
avr_lift :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	instruction: ^Avr_Instruction,
	next_pc: u64,
) -> ^il.Effect {
	lifter := Lifter {
		analysis    = analysis,
		instruction = instruction,
		next_pc     = next_pc,
		is_linear   = next_pc == op.addr + u64(instruction.size),
		skip_target = op.jump,
	}
	effect := lift_instruction(&lifter)
	if effect != nil && !lifter.is_linear && !rz_analysis_op_nonlinear(i32(op.type)) {
		return il_seq(effect, il_jmp(address_of(next_pc)))
	}
	return effect
}

avr_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(ADDRESS_BITS, analysis.big_endian != 0, ADDRESS_BITS)
	config.reg_bindings = raw_data(REGISTERS[:])
	return config
}
