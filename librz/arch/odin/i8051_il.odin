// SPDX-FileCopyrightText: 2021 Basstorm <basstorm@nyist.edu.cn>
// SPDX-FileCopyrightText: 2022-2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the 8051. The internal RAM and the special function registers
// live in the lowest bytes of the memory. The upper half of the RAM has the same
// addresses as the special function registers, but is only accessible
// indirectly. It is moved out of the way.
//
// Registers that have an address are kept in a variable and in memory.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
UPPER_RAM_OFFSET :: 0x100

// The direct addresses of registers
@(private = "file")
SP :: 0x81
@(private = "file")
DPL :: 0x82
@(private = "file")
DPH :: 0x83
@(private = "file")
PSW :: 0xd0
@(private = "file")
ACC :: 0xe0
@(private = "file")
B :: 0xf0

// The bits of PSW
@(private = "file")
OVERFLOW :: 2
@(private = "file")
AUXILIARY_CARRY :: 6
@(private = "file")
CARRY :: 7
@(private = "file")
PARITY_MASK :: 0x01
@(private = "file")
BANK_MASK :: 0x18

// nil is the end.
@(rodata, private = "file")
BOUND_REGISTERS := [15]cstring {
	0  = "r0",
	1  = "r1",
	2  = "r2",
	3  = "r3",
	4  = "r4",
	5  = "r5",
	6  = "r6",
	7  = "r7",
	8  = "acc",
	9  = "b",
	10 = "dpl",
	11 = "dph",
	12 = "psw",
	13 = "sp",
}

@(private = "file")
Mode :: enum u8 {
	Accumulator,
	Dptr,
	Carry,
	// R0-R7
	Register,
	Direct,
	// Internal RAM by R0 or R1
	Indirect,
	// External RAM by R0 or R1
	External,
	External_Dptr,
	Bit,
	Inverted_Bit,
	Immediate,
}

@(private = "file")
Operand :: struct {
	mode:  Mode,
	value: u8,
}

// nil if there is no variable for the address.
@(private = "file")
get_register_name :: proc "contextless" (address: u8) -> cstring {
	switch address {
	case SP:
		return "sp"
	case DPL:
		return "dpl"
	case DPH:
		return "dph"
	case PSW:
		return "psw"
	case ACC:
		return "acc"
	case B:
		return "b"
	}
	return nil
}

@(private = "file")
bit_is_set :: proc "contextless" (value: ^il.Pure, bit: u8) -> ^il.Pure {
	return il_non_zero(il_logand(value, il_u8(1 << u64(bit))))
}

@(private = "file")
deposit_bit :: proc "contextless" (value: ^il.Pure, bit: u8, state: ^il.Pure) -> ^il.Pure {
	return il_logor(
		il_logand(value, il_lognot(il_shiftl0(il_u8(1), il_u8(u64(bit))))),
		il_shiftl0(state, il_u8(u64(bit))),
	)
}

@(private = "file")
byte_of_bool :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_bool_to_bv(value, 8)
}

@(private = "file")
low_byte :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(8, value)
}

@(private = "file")
high_byte :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(8, il_shiftr0(value, il_u16(8)))
}

@(private = "file")
get_acc :: proc "contextless" () -> ^il.Pure {
	return il_varg("acc")
}

@(private = "file")
get_dptr :: proc "contextless" () -> ^il.Pure {
	return il_append(il_varg("dph"), il_varg("dpl"))
}

@(private = "file")
get_flag :: proc "contextless" (bit: u8) -> ^il.Pure {
	return bit_is_set(il_varg("psw"), bit)
}

// P always follows the accumulator.
@(private = "file")
with_parity :: proc "contextless" (psw: ^il.Pure) -> ^il.Pure {
	nibble := il_logand(il_logxor(get_acc(), il_shiftr0(get_acc(), il_u8(4))), il_u8(0xf))
	parity := il_logand(il_unsigned(8, il_shiftr0(il_u16(0x6996), nibble)), il_u8(PARITY_MASK))
	return il_logor(il_logand(psw, il_u8(0xff &~ PARITY_MASK)), parity)
}

// Set the variable and the memory of a register with an address.
@(private = "file")
set_mapped :: proc "contextless" (address: u8, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("val", value),
		il_setg(get_register_name(address), il_varl("val")),
		il_store(il_u16(u64(address)), il_varl("val")),
	)
}

@(private = "file")
set_flag :: proc "contextless" (bit: u8, value: ^il.Pure) -> ^il.Effect {
	return set_mapped(PSW, deposit_bit(il_varg("psw"), bit, value))
}

@(private = "file")
set_acc :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(set_mapped(ACC, value), set_mapped(PSW, with_parity(il_varg("psw"))))
}

@(private = "file")
set_dptr :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("dptr", value),
		il_setl("dph'", high_byte(il_varl("dptr"))),
		il_setl("dpl'", low_byte(il_varl("dptr"))),
		il_setg("dph", il_varl("dph'")),
		il_setg("dpl", il_varl("dpl'")),
		il_store(il_u16(DPH), il_varl("dph'")),
		il_store(il_u16(DPL), il_varl("dpl'")),
	)
}

// The address of R0 in the selected bank.
@(private = "file")
get_bank :: proc "contextless" () -> ^il.Pure {
	return il_logand(il_varg("psw"), il_u8(BANK_MASK))
}

// The address of a register in the bank of the local variable "bank".
@(private = "file")
banked_address :: proc "contextless" (index: u8) -> ^il.Pure {
	return il_unsigned(16, il_add(il_u8(u64(index)), il_varl("bank")))
}

@(private = "file")
set_register :: proc "contextless" (index: u8, value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("val", value),
		il_setg(BOUND_REGISTERS[index], il_varl("val")),
		il_setl("bank", get_bank()),
		il_store(banked_address(index), il_varl("val")),
	)
}

// Set PSW, and load R0-R7 from memory if this selects another bank.
@(private = "file")
set_psw :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	load: ^il.Effect
	for index := 7; index >= 0; index -= 1 {
		set := il_setg(BOUND_REGISTERS[index], il_load(banked_address(u8(index))))
		load = il_seq(set, load) if load != nil else set
	}
	return il_seq(
		il_setl("old_bank", get_bank()),
		set_mapped(PSW, value),
		il_setl("bank", get_bank()),
		il_branch(il_inv(il_eq(il_varl("bank"), il_varl("old_bank"))), load, il_nop()),
	)
}

// Read the byte with a direct address.
@(private = "file")
get_direct :: proc "contextless" (address: u8) -> ^il.Pure {
	if name := get_register_name(address); name != nil {
		return il_varg(name)
	}
	return il_load(il_u16(u64(address)))
}

@(private = "file")
set_direct :: proc "contextless" (address: u8, value: ^il.Pure) -> ^il.Effect {
	switch address {
	case 0x00 ..= 0x1f:
		// R0-R7 if their bank is the selected one
		return il_seq(
			il_setl("val", value),
			il_store(il_u16(u64(address)), il_varl("val")),
			il_branch(
				il_eq(get_bank(), il_u8(u64(address & BANK_MASK))),
				il_setg(BOUND_REGISTERS[address & 7], il_varl("val")),
				il_nop(),
			),
		)
	case PSW:
		return set_psw(with_parity(value))
	case ACC:
		return set_acc(value)
	case SP, DPL, DPH, B:
		return set_mapped(address, value)
	}
	return il_store(il_u16(u64(address)), value)
}

// Read the internal RAM by an indirect address.
@(private = "file")
get_ram :: proc "contextless" (address: ^il.Pure) -> ^il.Pure {
	return il_let(
		"addr",
		il_unsigned(16, address),
		il_ite(
			il_ugt(il_varlp("addr"), il_u16(0x7f)),
			il_load(il_add(il_varlp("addr"), il_u16(UPPER_RAM_OFFSET))),
			il_load(il_varlp("addr")),
		),
	)
}

// The address can be the one of a register.
@(private = "file")
set_ram :: proc "contextless" (address, value: ^il.Pure) -> ^il.Effect {
	update: ^il.Effect
	for index := 7; index >= 0; index -= 1 {
		name := BOUND_REGISTERS[index]
		is_changed := il_eq(il_varl("addr"), banked_address(u8(index)))
		set := il_setg(name, il_ite(is_changed, il_varl("val"), il_varg(name)))
		update = il_seq(set, update) if update != nil else set
	}
	return il_seq(
		il_setl("addr", il_unsigned(16, address)),
		il_setl("val", value),
		il_setl("bank", get_bank()),
		il_branch(
			il_ugt(il_varl("addr"), il_u16(0x7f)),
			il_store(il_add(il_varl("addr"), il_u16(UPPER_RAM_OFFSET)), il_varl("val")),
			il_store(il_varl("addr"), il_varl("val")),
		),
		il_branch(
			il_eq(il_logand(il_varl("addr"), il_u16(0xfff8)), il_unsigned(16, il_varl("bank"))),
			update,
			il_nop(),
		),
	)
}

// Bits are booleans, DPTR has 16 bits, and everything else 8.
@(private = "file")
get :: proc "contextless" (operand: Operand) -> ^il.Pure {
	switch operand.mode {
	case .Accumulator:
		return get_acc()
	case .Dptr:
		return get_dptr()
	case .Carry:
		return get_flag(CARRY)
	case .Register:
		return il_varg(BOUND_REGISTERS[operand.value])
	case .Direct:
		return get_direct(operand.value)
	case .Indirect:
		return get_ram(il_varg(BOUND_REGISTERS[operand.value]))
	case .External:
		return il_load(il_unsigned(16, il_varg(BOUND_REGISTERS[operand.value])))
	case .External_Dptr:
		return il_load(il_unsigned(16, get_dptr()))
	case .Bit:
		return bit_is_set(get_direct(i8051_bit_byte(operand.value)), operand.value & 7)
	case .Inverted_Bit:
		return il_inv(bit_is_set(get_direct(i8051_bit_byte(operand.value)), operand.value & 7))
	case .Immediate:
		return il_u8(u64(operand.value))
	}
	return nil
}

// The value of a bit is a byte with 0 or 1.
@(private = "file")
set :: proc "contextless" (operand: Operand, value: ^il.Pure) -> ^il.Effect {
	#partial switch operand.mode {
	case .Accumulator:
		return set_acc(value)
	case .Dptr:
		return set_dptr(value)
	case .Carry:
		return set_flag(CARRY, value)
	case .Register:
		return set_register(operand.value, value)
	case .Direct:
		return set_direct(operand.value, value)
	case .Indirect:
		return set_ram(il_varg(BOUND_REGISTERS[operand.value]), value)
	case .External:
		return il_store(il_unsigned(16, il_varg(BOUND_REGISTERS[operand.value])), value)
	case .External_Dptr:
		return il_store(il_unsigned(16, get_dptr()), value)
	case .Bit:
		address := i8051_bit_byte(operand.value)
		return set_direct(address, deposit_bit(get_direct(address), operand.value & 7, value))
	}
	return nil
}

// The operand which the lower half of the first byte selects, from 4 on.
@(private = "file")
selected :: proc "contextless" (code: []u8) -> Operand {
	switch code[0] & 0xf {
	case 0x4:
		return {.Immediate, code[1]}
	case 0x5:
		return {.Direct, code[1]}
	case 0x6, 0x7:
		return {.Indirect, code[0] & 1}
	}
	return {.Register, code[0] & 7}
}

@(private = "file")
external :: proc "contextless" (code: []u8) -> Operand {
	return {.External, code[0] & 1} if code[0] & 2 != 0 else {.External_Dptr, 0}
}

@(private = "file")
add :: proc "contextless" (source: Operand, with_carry: bool) -> ^il.Effect {
	operand := il_varl("arg1")
	if with_carry {
		operand = il_add(operand, byte_of_bool(get_flag(CARRY)))
	}
	carries := il_logor(
		il_logand(get_acc(), il_varl("arg1")),
		il_logand(il_lognot(il_varl("res")), il_logor(get_acc(), il_varl("arg1"))),
	)
	overflow := il_or(
		il_and(il_msb(get_acc()), il_and(il_msb(il_varl("arg1")), il_inv(il_msb(il_varl("res"))))),
		il_and(il_inv(il_msb(get_acc())), il_and(il_inv(il_msb(il_varl("arg1"))), il_msb(il_varl("res")))),
	)
	return il_seq(
		il_setl("arg1", get(source)),
		il_setl("res", il_add(get_acc(), operand)),
		il_setl("carry", carries),
		set_flag(CARRY, byte_of_bool(bit_is_set(il_varl("carry"), 7))),
		set_flag(AUXILIARY_CARRY, byte_of_bool(bit_is_set(il_varl("carry"), 3))),
		set_flag(OVERFLOW, byte_of_bool(overflow)),
		set_acc(il_varl("res")),
	)
}

@(private = "file")
subtract :: proc "contextless" (source: Operand) -> ^il.Effect {
	borrows := il_logor(
		il_logand(il_lognot(get_acc()), il_varl("arg1")),
		il_logand(il_varl("res"), il_logor(il_varl("arg1"), il_lognot(get_acc()))),
	)
	overflow := il_or(
		il_and(il_varl("b6"), il_inv(il_varl("b7"))),
		il_and(il_inv(il_varl("b6")), il_varl("b7")),
	)
	return il_seq(
		il_setl("arg1", get(source)),
		il_setl("res", il_sub(il_sub(get_acc(), il_varl("arg1")), byte_of_bool(get_flag(CARRY)))),
		il_setl("borrow", borrows),
		il_setl("b6", bit_is_set(il_varl("borrow"), 6)),
		il_setl("b7", bit_is_set(il_varl("borrow"), 7)),
		set_flag(CARRY, byte_of_bool(il_varl("b7"))),
		set_flag(AUXILIARY_CARRY, byte_of_bool(bit_is_set(il_varl("borrow"), 3))),
		set_flag(OVERFLOW, byte_of_bool(overflow)),
		set_acc(il_varl("res")),
	)
}

@(private = "file")
multiply :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setl("v", il_mul(il_unsigned(16, get_acc()), il_unsigned(16, il_varg("b")))),
		il_setl("MSB", high_byte(il_varl("v"))),
		set_acc(low_byte(il_varl("v"))),
		set_mapped(B, il_varl("MSB")),
		set_flag(CARRY, il_u8(0)),
		set_flag(OVERFLOW, byte_of_bool(il_non_zero(il_varl("MSB")))),
	)
}

@(private = "file")
divide :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setl("@a", get_acc()),
		il_setl("@b", il_varg("b")),
		set_acc(il_div(il_varl("@a"), il_varl("@b"))),
		set_mapped(B, il_mod(il_varl("@a"), il_varl("@b"))),
		set_flag(CARRY, il_u8(0)),
		set_flag(OVERFLOW, byte_of_bool(il_is_zero(il_varl("@b")))),
	)
}

@(private = "file")
decimal_adjust :: proc "contextless" () -> ^il.Effect {
	low_digit := il_ite(
		il_or(get_flag(AUXILIARY_CARRY), il_ugt(il_logand(get_acc(), il_u8(0xf)), il_u8(9))),
		il_u16(6),
		il_u16(0),
	)
	return il_seq(
		il_setl("sum", il_add(il_unsigned(16, get_acc()), low_digit)),
		il_setl("adjust", il_or(get_flag(CARRY), il_ugt(il_varl("sum"), il_u16(0x9f)))),
		set_flag(CARRY, byte_of_bool(il_varl("adjust"))),
		set_acc(low_byte(il_add(il_varl("sum"), il_ite(il_varl("adjust"), il_u16(0x60), il_u16(0))))),
	)
}

// Increment or decrement the operand.
@(private = "file")
step :: proc "contextless" (operand: Operand, down: bool) -> ^il.Effect {
	one := il_u16(1) if operand.mode == .Dptr else il_u8(1)
	old := il_varl("arg0")
	return il_seq(il_setl("arg0", get(operand)), set(operand, il_sub(old, one) if down else il_add(old, one)))
}

@(private = "file")
Logic :: enum u8 {
	And,
	Or,
	Xor,
}

@(private = "file")
combine :: proc "contextless" (logic: Logic, target, source: Operand) -> ^il.Effect {
	a, b := get(target), get(source)
	value: ^il.Pure
	switch logic {
	case .And:
		value = byte_of_bool(il_and(a, b)) if target.mode == .Carry else il_logand(a, b)
	case .Or:
		value = byte_of_bool(il_or(a, b)) if target.mode == .Carry else il_logor(a, b)
	case .Xor:
		value = il_logxor(a, b)
	}
	return set(target, value)
}

// ORL, ANL and XRL with the operands in the lower half of the first byte.
@(private = "file")
combine_selected :: proc "contextless" (logic: Logic, code: []u8) -> ^il.Effect {
	switch code[0] & 0xf {
	case 0x2:
		return combine(logic, {.Direct, code[1]}, {.Accumulator, 0})
	case 0x3:
		return combine(logic, {.Direct, code[1]}, {.Immediate, code[2]})
	}
	return combine(logic, {.Accumulator, 0}, selected(code))
}

@(private = "file")
move :: proc "contextless" (target, source: Operand) -> ^il.Effect {
	return set(target, get(source))
}

@(private = "file")
load_code :: proc "contextless" (base: ^il.Pure) -> ^il.Effect {
	return set_acc(il_load(il_add(il_unsigned(16, get_acc()), base)))
}

@(private = "file")
exchange :: proc "contextless" (operand: Operand) -> ^il.Effect {
	return il_seq(il_setl("@a", get_acc()), set_acc(get(operand)), set(operand, il_varl("@a")))
}

@(private = "file")
exchange_digits :: proc "contextless" (operand: Operand) -> ^il.Effect {
	return il_seq(
		il_setl("@a", get_acc()),
		il_setl("@b", get(operand)),
		set_acc(il_logor(il_logand(il_varl("@a"), il_u8(0xf0)), il_logand(il_varl("@b"), il_u8(0x0f)))),
		set(operand, il_logor(il_logand(il_varl("@b"), il_u8(0xf0)), il_logand(il_varl("@a"), il_u8(0x0f)))),
	)
}

// Rotate through the carry flag.
@(private = "file")
rotate_carry :: proc "contextless" (new_carry, shifted, inserted: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("cy", byte_of_bool(get_flag(CARRY))),
		set_flag(CARRY, byte_of_bool(il_non_zero(new_carry))),
		set_acc(il_logor(shifted, inserted)),
	)
}

@(private = "file")
push :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(set_mapped(SP, il_add(il_varg("sp"), il_u8(1))), set_ram(il_varg("sp"), value))
}

// SP is decremented first, because it can be the destination.
@(private = "file")
pop :: proc "contextless" (target: Operand) -> ^il.Effect {
	return il_seq(
		il_setl("popped", get_ram(il_varg("sp"))),
		set_mapped(SP, il_sub(il_varg("sp"), il_u8(1))),
		set(target, il_varl("popped")),
	)
}

@(private = "file")
call :: proc "contextless" (return_address: u64, target: ^il.Pure) -> ^il.Effect {
	low := il_unsigned(8, il_logand(il_u16(return_address), il_u16(0xff)))
	high := il_unsigned(8, il_shiftr0(il_u16(return_address), il_u8(8)))
	return il_seq(push(low), push(high), il_jmp(target))
}

@(private = "file")
return_from_call :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setl("pch", get_ram(il_varg("sp"))),
		il_setl("pcl", get_ram(il_sub(il_varg("sp"), il_u8(1)))),
		set_mapped(SP, il_sub(il_varg("sp"), il_u8(2))),
		il_jmp(il_append(il_varl("pch"), il_varl("pcl"))),
	)
}

@(private = "file")
jump_if :: proc "contextless" (condition, target: ^il.Pure) -> ^il.Effect {
	return il_branch(condition, il_jmp(target), il_nop())
}

@(private = "file")
compare_and_jump :: proc "contextless" (code: []u8, target: ^il.Pure) -> ^il.Effect {
	left := Operand{.Accumulator, 0} if code[0] <= 0xb5 else selected(code)
	right := Operand{.Direct if code[0] == 0xb5 else .Immediate, code[1]}
	return il_seq(
		il_setl("arg0", get(left)),
		il_setl("arg1", get(right)),
		set_flag(CARRY, byte_of_bool(il_ult(il_varl("arg0"), il_varl("arg1")))),
		jump_if(il_inv(il_eq(il_varl("arg0"), il_varl("arg1"))), target),
	)
}

@(private = "file")
decrement_and_jump :: proc "contextless" (operand: Operand, target: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("res", il_sub(get(operand), il_u8(1))),
		set(operand, il_varl("res")),
		jump_if(il_non_zero(il_varl("res")), target),
	)
}

// The code has to be complete. nil for the unused opcode.
i8051_lift :: proc "contextless" (code: []u8, address: u64) -> ^il.Effect {
	accumulator := Operand{.Accumulator, 0}
	carry := Operand{.Carry, 0}
	instruction := i8051_find(code[0])
	next := address + u64(instruction.size)
	bit := Operand{.Bit, code[1] if len(code) > 1 else 0}
	target: ^il.Pure
	for operand in i8051_decode(instruction, code, address) {
		#partial switch operand.kind {
		case .Page_Target, .Long_Target, .Relative_Target:
			target = il_u16(operand.value & 0xffff)
		}
	}

	switch code[0] {
	case 0x00:
		return il_nop()
	case 0x01, 0x21, 0x41, 0x61, 0x81, 0xa1, 0xc1, 0xe1, 0x02, 0x80: // ajmp, ljmp, sjmp
		return il_jmp(target)
	case 0x11, 0x31, 0x51, 0x71, 0x91, 0xb1, 0xd1, 0xf1, 0x12: // acall, lcall
		return call(next, target)
	case 0x22, 0x32: // ret, reti
		return return_from_call()
	case 0x10: // jbc
		return il_branch(get(bit), il_seq(set(bit, il_u8(0)), il_jmp(target)), il_nop())
	case 0x20: // jb
		return jump_if(get(bit), target)
	case 0x30: // jnb
		return jump_if(il_inv(get(bit)), target)
	case 0x40: // jc
		return jump_if(get(carry), target)
	case 0x50: // jnc
		return jump_if(il_inv(get(carry)), target)
	case 0x60: // jz
		return jump_if(il_is_zero(get_acc()), target)
	case 0x70: // jnz
		return jump_if(il_non_zero(get_acc()), target)
	case 0x73: // jmp @a+dptr
		return il_jmp(il_add(il_unsigned(16, get_acc()), get_dptr()))
	case 0x03: // rr a
		return set_acc(il_logor(il_shiftr0(get_acc(), il_u8(1)), il_shiftl0(get_acc(), il_u8(7))))
	case 0x13: // rrc a
		return rotate_carry(
			il_logand(get_acc(), il_u8(1)),
			il_shiftr0(get_acc(), il_u8(1)),
			il_shiftl0(il_varl("cy"), il_u8(7)),
		)
	case 0x23: // rl a
		return set_acc(il_logor(il_shiftl0(get_acc(), il_u8(1)), il_shiftr0(get_acc(), il_u8(7))))
	case 0x33: // rlc a
		return rotate_carry(
			il_shiftr0(get_acc(), il_u8(7)),
			il_shiftl0(get_acc(), il_u8(1)),
			il_varl("cy"),
		)
	case 0xc4: // swap a
		return set_acc(il_logor(il_shiftl0(get_acc(), il_u8(4)), il_shiftr0(get_acc(), il_u8(4))))
	case 0x04:
		return step(accumulator, false)
	case 0x14:
		return step(accumulator, true)
	case 0x05 ..= 0x0f:
		return step(selected(code), false)
	case 0x15 ..= 0x1f:
		return step(selected(code), true)
	case 0xa3:
		return step({.Dptr, 0}, false)
	case 0x24 ..= 0x2f:
		return add(selected(code), false)
	case 0x34 ..= 0x3f:
		return add(selected(code), true)
	case 0x94 ..= 0x9f:
		return subtract(selected(code))
	case 0x84:
		return divide()
	case 0xa4:
		return multiply()
	case 0xd4:
		return decimal_adjust()
	case 0x42 ..= 0x4f:
		return combine_selected(.Or, code)
	case 0x52 ..= 0x5f:
		return combine_selected(.And, code)
	case 0x62 ..= 0x6f:
		return combine_selected(.Xor, code)
	case 0x72:
		return combine(.Or, carry, bit)
	case 0x82:
		return combine(.And, carry, bit)
	case 0xa0:
		return combine(.Or, carry, {.Inverted_Bit, code[1]})
	case 0xb0:
		return combine(.And, carry, {.Inverted_Bit, code[1]})
	case 0x74:
		return move(accumulator, {.Immediate, code[1]})
	case 0x75:
		return move({.Direct, code[1]}, {.Immediate, code[2]})
	case 0x76 ..= 0x7f:
		return move(selected(code), {.Immediate, code[1]})
	case 0x83: // movc a, @a+pc
		return load_code(il_u16(next))
	case 0x93: // movc a, @a+dptr
		return load_code(get_dptr())
	case I8051_MOV_DIRECT_DIRECT:
		return move({.Direct, code[2]}, {.Direct, code[1]})
	case 0x86 ..= 0x8f:
		return move({.Direct, code[1]}, selected(code))
	case 0x90: // mov dptr, immediate
		return set_dptr(il_u16(u64(code[1]) << 8 | u64(code[2])))
	case 0x92: // mov bit, c
		return set(bit, byte_of_bool(get(carry)))
	case 0xa2: // mov c, bit
		return set(carry, byte_of_bool(get(bit)))
	case 0xa6 ..= 0xaf:
		return move(selected(code), {.Direct, code[1]})
	case 0xb2:
		return set(bit, byte_of_bool(il_inv(get(bit))))
	case 0xb3:
		return set(carry, byte_of_bool(il_inv(get(carry))))
	case 0xf4: // cpl a
		return set_acc(il_lognot(get_acc()))
	case 0xc2:
		return set(bit, il_u8(0))
	case 0xc3:
		return set(carry, il_u8(0))
	case 0xe4:
		return set_acc(il_u8(0))
	case 0xd2:
		return set(bit, il_u8(1))
	case 0xd3:
		return set(carry, il_u8(1))
	case 0xb4 ..= 0xbf:
		return compare_and_jump(code, target)
	case 0xd5, 0xd8 ..= 0xdf:
		return decrement_and_jump(selected(code), target)
	case 0xc0:
		return push(get_direct(code[1]))
	case 0xd0:
		return pop({.Direct, code[1]})
	case 0xc5 ..= 0xcf:
		return exchange(selected(code))
	case 0xd6, 0xd7:
		return exchange_digits(selected(code))
	case 0xe0, 0xe2, 0xe3:
		return move(accumulator, external(code))
	case 0xf0, 0xf2, 0xf3:
		return move(external(code), accumulator)
	case 0xe5 ..= 0xef:
		return move(accumulator, selected(code))
	case 0xf5 ..= 0xff:
		return move(selected(code), accumulator)
	}
	return nil
}

i8051_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	if !util.precondition(analysis != nil) {
		return nil
	}
	config := rz_analysis_il_config_new(16, analysis.big_endian != 0, 16)
	config.reg_bindings = raw_data(BOUND_REGISTERS[:])
	return config
}
