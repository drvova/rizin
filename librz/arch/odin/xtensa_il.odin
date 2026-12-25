// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts Xtensa to RzIL. The branches, jumps and windows are in
// xtensa_control_il.odin, the floating-point instructions in xtensa_float_il.odin.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The memory with the physical address registers, of which the window shows 16.
@(private = "file")
REGISTER_MEMORY :: 1
@(private = "file")
ADDRESS_BITS :: 32
// PS.WOE = 1
@(private = "file")
INITIAL_PS :: 1 << 18

// SAR has 6 bits, 32 is a valid shift amount.
@(private = "file")
SAR_BITS :: 6

@(private = "file")
Binary :: proc "c" (x, y: ^il.Pure) -> ^il.Pure

// The parts of the special register br, b0 is its lowest bit.
@(rodata, private = "file")
BOOLEAN_REGISTERS := [16]cstring {
	"b0",
	"b1",
	"b2",
	"b3",
	"b4",
	"b5",
	"b6",
	"b7",
	"b8",
	"b9",
	"b10",
	"b11",
	"b12",
	"b13",
	"b14",
	"b15",
}

// The instructions which read and write a user register with its name.
@(private = "file")
User_Register :: struct {
	read:  u32,
	write: u32,
	name:  cstring,
}

@(rodata, private = "file")
USER_REGISTERS := [?]User_Register {
	{cs.XTENSA_INS_RUR_ACCX_0, cs.XTENSA_INS_WUR_ACCX_0, "accx_0"},
	{cs.XTENSA_INS_RUR_ACCX_1, cs.XTENSA_INS_WUR_ACCX_1, "accx_1"},
	{cs.XTENSA_INS_RUR_AE_BITHEAD, cs.XTENSA_INS_WUR_AE_BITHEAD, "bithead"},
	{cs.XTENSA_INS_RUR_AE_BITPTR, cs.XTENSA_INS_WUR_AE_BITPTR, "bitptr"},
	{cs.XTENSA_INS_RUR_AE_BITSUSED, cs.XTENSA_INS_WUR_AE_BITSUSED, "bitsused"},
	{cs.XTENSA_INS_RUR_AE_CBEGIN0, cs.XTENSA_INS_WUR_AE_CBEGIN0, "cbegin0"},
	{cs.XTENSA_INS_RUR_AE_CEND0, cs.XTENSA_INS_WUR_AE_CEND0, "cend0"},
	{cs.XTENSA_INS_RUR_AE_CWRAP, cs.XTENSA_INS_WUR_AE_CWRAP, "cwrap"},
	{cs.XTENSA_INS_RUR_AE_CW_SD_NO, cs.XTENSA_INS_WUR_AE_CW_SD_NO, "cw_sd_no"},
	{cs.XTENSA_INS_RUR_AE_FIRST_TS, cs.XTENSA_INS_WUR_AE_FIRST_TS, "first_ts"},
	{cs.XTENSA_INS_RUR_AE_NEXTOFFSET, cs.XTENSA_INS_WUR_AE_NEXTOFFSET, "nextoffset"},
	{cs.XTENSA_INS_RUR_AE_OVERFLOW, cs.XTENSA_INS_WUR_AE_OVERFLOW, "overflow"},
	{cs.XTENSA_INS_RUR_AE_OVF_SAR, cs.XTENSA_INS_WUR_AE_OVF_SAR, "ovf_sar"},
	{cs.XTENSA_INS_RUR_AE_SAR, cs.XTENSA_INS_WUR_AE_SAR, "sar"},
	{cs.XTENSA_INS_RUR_AE_SEARCHDONE, cs.XTENSA_INS_WUR_AE_SEARCHDONE, "searchdone"},
	{cs.XTENSA_INS_RUR_AE_TABLESIZE, cs.XTENSA_INS_WUR_AE_TABLESIZE, "tablesize"},
	{cs.XTENSA_INS_RUR_AE_TS_FTS_BU_BP, cs.XTENSA_INS_WUR_AE_TS_FTS_BU_BP, "ts_fts_bu_bp"},
	{cs.XTENSA_INS_RUR_FFT_BIT_WIDTH, cs.XTENSA_INS_WUR_FFT_BIT_WIDTH, "fft_bit_width"},
	{cs.XTENSA_INS_RUR_GPIO_OUT, cs.XTENSA_INS_WUR_GPIO_OUT, "gpio_out"},
	{cs.XTENSA_INS_RUR_QACC_H_0, cs.XTENSA_INS_WUR_QACC_H_0, "qacc_h_0"},
	{cs.XTENSA_INS_RUR_QACC_H_1, cs.XTENSA_INS_WUR_QACC_H_1, "qacc_h_1"},
	{cs.XTENSA_INS_RUR_QACC_H_2, cs.XTENSA_INS_WUR_QACC_H_2, "qacc_h_2"},
	{cs.XTENSA_INS_RUR_QACC_H_3, cs.XTENSA_INS_WUR_QACC_H_3, "qacc_h_3"},
	{cs.XTENSA_INS_RUR_QACC_H_4, cs.XTENSA_INS_WUR_QACC_H_4, "qacc_h_4"},
	{cs.XTENSA_INS_RUR_QACC_L_0, cs.XTENSA_INS_WUR_QACC_L_0, "qacc_l_0"},
	{cs.XTENSA_INS_RUR_QACC_L_1, cs.XTENSA_INS_WUR_QACC_L_1, "qacc_l_1"},
	{cs.XTENSA_INS_RUR_QACC_L_2, cs.XTENSA_INS_WUR_QACC_L_2, "qacc_l_2"},
	{cs.XTENSA_INS_RUR_QACC_L_3, cs.XTENSA_INS_WUR_QACC_L_3, "qacc_l_3"},
	{cs.XTENSA_INS_RUR_QACC_L_4, cs.XTENSA_INS_WUR_QACC_L_4, "qacc_l_4"},
	{cs.XTENSA_INS_RUR_SAR_BYTE, cs.XTENSA_INS_WUR_SAR_BYTE, "sar_byte"},
	{cs.XTENSA_INS_RUR_UA_STATE_0, cs.XTENSA_INS_WUR_UA_STATE_0, "ua_state_0"},
	{cs.XTENSA_INS_RUR_UA_STATE_1, cs.XTENSA_INS_WUR_UA_STATE_1, "ua_state_1"},
	{cs.XTENSA_INS_RUR_UA_STATE_2, cs.XTENSA_INS_WUR_UA_STATE_2, "ua_state_2"},
	{cs.XTENSA_INS_RUR_UA_STATE_3, cs.XTENSA_INS_WUR_UA_STATE_3, "ua_state_3"},
}

// The number of an address register a0 to a15, -1 for other registers.
@(private = "file")
address_register :: proc "contextless" (name: cstring) -> int {
	text := string(name)
	if len(text) < 2 || len(text) > 3 || text[0] != 'a' {
		return -1
	}
	number := 0
	for digit in transmute([]u8)text[1:] {
		if digit < '0' || digit > '9' {
			return -1
		}
		number = number * 10 + int(digit - '0')
	}
	return number if number < 16 else -1
}

@(private = "file")
register_address :: proc "contextless" (number: int) -> ^il.Pure {
	window := il_add(il_varg("windowbase"), il_u32(u64(number >> 2)))
	return il_mul(il_u32(4), il_logor(il_u32(u64(number & 3)), il_shiftl0(window, il_u32(2))))
}

@(private = "file")
get_br :: proc "contextless" () -> ^il.Pure {
	br := il_bool_to_bv(il_varg(BOOLEAN_REGISTERS[0]), 32)
	for i in 1 ..< len(BOOLEAN_REGISTERS) {
		br = il_logor(br, il_shiftl0(il_bool_to_bv(il_varg(BOOLEAN_REGISTERS[i]), 32), il_u32(u64(i))))
	}
	return br
}

@(private = "file")
set_br :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	effects: [len(BOOLEAN_REGISTERS) + 1]^il.Effect
	effects[0] = il_setl("br", value)
	for i in 0 ..< len(BOOLEAN_REGISTERS) {
		bit := il_logand(il_varl("br"), il_u32(1 << uint(i)))
		effects[i + 1] = il_setg(BOOLEAN_REGISTERS[i], il_non_zero(bit))
	}
	return il_seq(..effects[:])
}

// The value of a register. The address registers are those of the current window.
xtensa_get :: proc "contextless" (name: cstring) -> ^il.Pure {
	if number := address_register(name); number >= 0 {
		return il_loadwi(REGISTER_MEMORY, 32, register_address(number))
	}
	return get_br() if name == "br" else il_varg(name)
}

xtensa_set :: proc "contextless" (name: cstring, value: ^il.Pure) -> ^il.Effect {
	if number := address_register(name); number >= 0 {
		return il_storewi(REGISTER_MEMORY, register_address(number), value)
	}
	return set_br(value) if name == "br" else il_setg(name, value)
}

// The value of a register operand
xtensa_read :: proc "contextless" (x: ^Xtensa_Instruction, index: u8) -> ^il.Pure {
	return xtensa_get(xtensa_register_name(x, index))
}

xtensa_write :: proc "contextless" (x: ^Xtensa_Instruction, index: u8, value: ^il.Pure) -> ^il.Effect {
	return xtensa_set(xtensa_register_name(x, index), value)
}

xtensa_constant :: proc "contextless" (x: ^Xtensa_Instruction, index: u8) -> ^il.Pure {
	return il_s32(i64(xtensa_immediate(x, index)))
}

xtensa_memory_address :: proc "contextless" (x: ^Xtensa_Instruction, index: u8) -> ^il.Pure {
	base, displacement := xtensa_memory(x, index)
	return il_add(xtensa_get(base), il_s32(i64(displacement)))
}

@(private = "file")
binary :: proc "contextless" (x: ^Xtensa_Instruction, operation: Binary) -> ^il.Effect {
	return xtensa_write(x, 0, operation(xtensa_read(x, 1), xtensa_read(x, 2)))
}

// The first operand is shifted to the left.
@(private = "file")
shifted_binary :: proc "contextless" (x: ^Xtensa_Instruction, operation: Binary, shift: u64) -> ^il.Effect {
	return xtensa_write(x, 0, operation(il_shiftl0(xtensa_read(x, 1), il_u32(shift)), xtensa_read(x, 2)))
}

// The second operand if the comparison of both is true, otherwise the first one
@(private = "file")
select_second :: proc "contextless" (x: ^Xtensa_Instruction, compare: Binary) -> ^il.Effect {
	return xtensa_write(
		x,
		0,
		il_ite(compare(xtensa_read(x, 1), xtensa_read(x, 2)), xtensa_read(x, 2), xtensa_read(x, 1)),
	)
}

@(private = "file")
absolute :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	is_positive := il_sgt(xtensa_read(x, 1), il_s32(0))
	return xtensa_write(x, 0, il_ite(is_positive, xtensa_read(x, 1), il_neg(xtensa_read(x, 1))))
}

// Combines 4 or 8 boolean registers. There is no register with a number which is
// no multiple of the count.
@(private = "file")
reduce_booleans :: proc "contextless" (x: ^Xtensa_Instruction, operation: Binary, count: u32) -> ^il.Effect {
	number := u32(x.bytes[1] & 0xf)
	if number % count != 0 {
		return nil
	}
	result: ^il.Pure
	for start := number; start < number + count; start += 4 {
		names := BOOLEAN_REGISTERS[start:]
		part := operation(il_varg(names[0]), il_varg(names[1]))
		part = operation(part, il_varg(names[2]))
		part = operation(part, il_varg(names[3]))
		result = operation(result, part) if result != nil else part
	}
	return xtensa_write(x, 0, result)
}

// Saturates to the signed numbers with one bit more than the immediate.
@(private = "file")
clamp :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	high := i64(1) << uint(xtensa_immediate(x, 2)) - 1
	low := -high - 1
	return il_seq(
		il_setl("x", xtensa_read(x, 1)),
		xtensa_write(
			x,
			0,
			il_ite(
				il_sgt(il_varl("x"), il_s32(high)),
				il_s32(high),
				il_ite(il_slt(il_varl("x"), il_s32(low)), il_s32(low), il_varl("x")),
			),
		),
	)
}

@(private = "file")
extract_unsigned :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	// The last operand is the number of bits, 1 to 16.
	mask := u64(1) << uint(xtensa_immediate(x, 3)) - 1
	return xtensa_write(x, 0, il_logand(il_shiftr0(xtensa_read(x, 1), xtensa_constant(x, 2)), il_u32(mask)))
}

@(private = "file")
Extension :: proc "c" (length: u32, value: ^il.Pure) -> ^il.Pure

// The upper or lower half of the product with 64 bits
@(private = "file")
multiply_long :: proc "contextless" (x: ^Xtensa_Instruction, extend: Extension, is_high: bool) -> ^il.Effect {
	a := il_setl("ars", extend(64, xtensa_read(x, 1)))
	b := il_setl("art", extend(64, xtensa_read(x, 2)))
	product := il_mul(il_varl("ars"), il_varl("art"))
	if !is_high {
		return il_seq(a, b, xtensa_write(x, 0, il_unsigned(32, product)))
	}
	return il_seq(
		a,
		b,
		il_setl("tp", product),
		xtensa_write(x, 0, il_unsigned(32, il_shiftr0(il_varl("tp"), il_u32(32)))),
	)
}

// Multiplies the lower halves of the operands.
@(private = "file")
multiply_short :: proc "contextless" (
	x: ^Xtensa_Instruction,
	extract: proc "c" (value, start, length: ^il.Pure) -> ^il.Pure,
) -> ^il.Effect {
	return il_seq(
		il_setl("ars", extract(xtensa_read(x, 1), il_u32(0), il_u32(16))),
		il_setl("art", extract(xtensa_read(x, 2), il_u32(0), il_u32(16))),
		xtensa_write(x, 0, il_mul(il_varl("ars"), il_varl("art"))),
	)
}

// The remainder has the sign of the dividend.
@(private = "file")
signed_remainder :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	quotient := il_sdiv(il_varl("ars"), il_varl("art"))
	return il_seq(
		il_setl("ars", xtensa_read(x, 1)),
		il_setl("art", xtensa_read(x, 2)),
		xtensa_write(x, 0, il_sub(il_varl("ars"), il_mul(quotient, il_varl("art")))),
	)
}

// The number of leading zeros of the local variable "ars"
@(private = "file")
leading_zeros :: proc "contextless" () -> ^il.Pure {
	bits :: proc "contextless" (value: ^il.Pure, start, length: u64) -> ^il.Pure {
		return il_extract32(value, il_u32(start), il_u32(length))
	}
	// The part of a value in which the leading one is, `is_upper_zero` tells which.
	half :: proc "contextless" (is_upper_zero, value: cstring, length: u64) -> ^il.Pure {
		return il_ite(
			il_varlp(is_upper_zero),
			bits(il_varlp(value), 0, length),
			bits(il_varlp(value), length, length),
		)
	}
	digit :: proc "contextless" (name: cstring, position: u64) -> ^il.Pure {
		return il_shiftl0(il_bool_to_bv(il_varlp(name), 32), il_u32(position))
	}
	number := il_bool_to_bv(il_varlp("b0"), 32)
	number = il_logor(digit("b1", 1), number)
	number = il_logor(digit("b2", 2), number)
	number = il_logor(digit("b3", 3), number)
	number = il_logor(digit("b4", 4), number)
	last := il_ite(il_varlp("b1"), bits(il_varlp("t1"), 1, 1), bits(il_varlp("t1"), 3, 1))
	number = il_let("b0", il_is_zero(last), number)
	number = il_let("b1", il_is_zero(bits(il_varlp("t1"), 2, 2)), number)
	number = il_let("t1", half("b2", "t2", 4), number)
	number = il_let("b2", il_is_zero(bits(il_varlp("t2"), 4, 4)), number)
	number = il_let("t2", half("b3", "t3", 8), number)
	number = il_let("b3", il_is_zero(bits(il_varlp("t3"), 8, 8)), number)
	first := il_ite(il_varlp("b4"), bits(il_varl("ars"), 0, 16), bits(il_varl("ars"), 16, 16))
	number = il_let("t3", first, number)
	number = il_let("b4", il_is_zero(bits(il_varl("ars"), 16, 16)), number)
	return il_ite(il_is_zero(il_varl("ars")), il_u32(32), number)
}

@(private = "file")
normalization_shift :: proc "contextless" (x: ^Xtensa_Instruction, is_signed: bool) -> ^il.Effect {
	if !is_signed {
		return il_seq(il_setl("ars", xtensa_read(x, 1)), xtensa_write(x, 0, leading_zeros()))
	}
	// The bits which are equal to the sign become leading zeros, and the sign itself
	// is one of them.
	sign := il_shiftra(xtensa_read(x, 1), il_u32(31))
	return il_seq(
		il_setl("ars", il_logxor(xtensa_read(x, 1), sign)),
		xtensa_write(x, 0, il_sub(leading_zeros(), il_u32(1))),
	)
}

@(private = "file")
lift_arithmetic :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_ABS:
		return absolute(x)
	case cs.XTENSA_INS_ADD, cs.XTENSA_INS_ADD_N:
		return binary(x, il_add)
	case cs.XTENSA_INS_ADDI, cs.XTENSA_INS_ADDI_N, cs.XTENSA_INS_ADDMI:
		return xtensa_write(x, 0, il_add(xtensa_read(x, 1), xtensa_constant(x, 2)))
	case cs.XTENSA_INS_ADDX2:
		return shifted_binary(x, il_add, 1)
	case cs.XTENSA_INS_ADDX4:
		return shifted_binary(x, il_add, 2)
	case cs.XTENSA_INS_ADDX8:
		return shifted_binary(x, il_add, 3)
	case cs.XTENSA_INS_SUB:
		return binary(x, il_sub)
	case cs.XTENSA_INS_SUBX2:
		return shifted_binary(x, il_sub, 1)
	case cs.XTENSA_INS_SUBX4:
		return shifted_binary(x, il_sub, 2)
	case cs.XTENSA_INS_SUBX8:
		return shifted_binary(x, il_sub, 3)
	case cs.XTENSA_INS_NEG:
		return xtensa_write(x, 0, il_neg(xtensa_read(x, 1)))
	case cs.XTENSA_INS_AND:
		return binary(x, il_logand)
	case cs.XTENSA_INS_OR:
		return binary(x, il_logor)
	case cs.XTENSA_INS_XOR:
		return binary(x, il_logxor)
	case cs.XTENSA_INS_MAX:
		return select_second(x, il_slt)
	case cs.XTENSA_INS_MAXU:
		return select_second(x, il_ult)
	case cs.XTENSA_INS_MIN:
		return select_second(x, il_sgt)
	case cs.XTENSA_INS_MINU:
		return select_second(x, il_ugt)
	case cs.XTENSA_INS_CLAMPS:
		return clamp(x)
	case cs.XTENSA_INS_EXTUI:
		return extract_unsigned(x)
	case cs.XTENSA_INS_SEXT:
		// The last operand is the position of the sign.
		length := il_u32(u64(xtensa_immediate(x, 2) + 1))
		return xtensa_write(x, 0, il_sextract32(xtensa_read(x, 1), il_u32(0), length))
	case cs.XTENSA_INS_MUL16S:
		return multiply_short(x, il_sextract32)
	case cs.XTENSA_INS_MUL16U:
		return multiply_short(x, il_extract32)
	case cs.XTENSA_INS_MULL:
		return multiply_long(x, il_unsigned, false)
	case cs.XTENSA_INS_MULSH:
		return multiply_long(x, il_signed, true)
	case cs.XTENSA_INS_MULUH:
		return multiply_long(x, il_unsigned, true)
	case cs.XTENSA_INS_QUOS:
		return binary(x, il_sdiv)
	case cs.XTENSA_INS_QUOU:
		return binary(x, il_div)
	case cs.XTENSA_INS_REMS:
		return signed_remainder(x)
	case cs.XTENSA_INS_REMU:
		return binary(x, il_mod)
	case cs.XTENSA_INS_NSA:
		return normalization_shift(x, true)
	case cs.XTENSA_INS_NSAU:
		return normalization_shift(x, false)
	}
	return nil
}

@(private = "file")
lift_boolean :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_ALL4:
		return reduce_booleans(x, il_and, 4)
	case cs.XTENSA_INS_ALL8:
		return reduce_booleans(x, il_and, 8)
	case cs.XTENSA_INS_ANY4:
		return reduce_booleans(x, il_or, 4)
	case cs.XTENSA_INS_ANY8:
		return reduce_booleans(x, il_or, 8)
	case cs.XTENSA_INS_ANDB:
		return binary(x, il_and)
	case cs.XTENSA_INS_ANDBC:
		return xtensa_write(x, 0, il_and(xtensa_read(x, 1), il_inv(xtensa_read(x, 2))))
	case cs.XTENSA_INS_ORB:
		return binary(x, il_or)
	case cs.XTENSA_INS_ORBC:
		return xtensa_write(x, 0, il_or(xtensa_read(x, 1), il_inv(xtensa_read(x, 2))))
	case cs.XTENSA_INS_XORB:
		return binary(x, il_xor)
	}
	return nil
}

@(private = "file")
lift_shift :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	amount_register :: proc "contextless" () -> ^il.Pure {
		return il_extract32(il_varg("sar"), il_u32(0), il_u32(SAR_BITS))
	}
	shift :: proc "contextless" (
		x: ^Xtensa_Instruction,
		amount: ^il.Pure,
		operation: proc "contextless" (value, distance: ^il.Pure) -> ^il.Pure,
	) -> ^il.Effect {
		return il_seq(il_setl("sa", amount), xtensa_write(x, 0, operation(xtensa_read(x, 1), il_varl("sa"))))
	}
	arithmetic :: proc "contextless" (value, distance: ^il.Pure) -> ^il.Pure {
		return il_shiftra(value, distance)
	}
	switch x.id {
	case cs.XTENSA_INS_SLL:
		// SAR is 32 minus the number of bits.
		return shift(x, il_sub(il_u32(32), amount_register()), il_shiftl0)
	case cs.XTENSA_INS_SRL:
		return shift(x, amount_register(), il_shiftr0)
	case cs.XTENSA_INS_SRA:
		return shift(x, amount_register(), arithmetic)
	case cs.XTENSA_INS_SLLI, cs.XTENSA_INS__SLLI:
		return shift(x, xtensa_constant(x, 2), il_shiftl0)
	case cs.XTENSA_INS_SRLI, cs.XTENSA_INS__SRLI:
		return shift(x, xtensa_constant(x, 2), il_shiftr0)
	case cs.XTENSA_INS_SRAI:
		return shift(x, xtensa_constant(x, 2), arithmetic)
	case cs.XTENSA_INS_SRC:
		pair := il_append(xtensa_read(x, 1), xtensa_read(x, 2))
		return il_seq(
			il_setl("sa", amount_register()),
			xtensa_write(x, 0, il_unsigned(32, il_shiftr0(pair, il_varl("sa")))),
		)
	case cs.XTENSA_INS_SSA8L:
		return il_setg("sar", il_shiftl0(il_extract32(xtensa_read(x, 0), il_u32(0), il_u32(2)), il_u32(3)))
	case cs.XTENSA_INS_SSAI:
		return il_setg("sar", xtensa_constant(x, 0))
	case cs.XTENSA_INS_SSL:
		return il_seq(
			il_setl("sa", il_unsigned(5, xtensa_read(x, 0))),
			il_setg("sar", il_sub(il_u32(32), il_unsigned(32, il_varl("sa")))),
		)
	case cs.XTENSA_INS_SSR:
		return il_seq(
			il_setl("sa", il_unsigned(5, xtensa_read(x, 0))),
			il_setg("sar", il_unsigned(32, il_varl("sa"))),
		)
	}
	return nil
}

@(private = "file")
lift_move :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	move_if :: proc "contextless" (x: ^Xtensa_Instruction, condition: ^il.Pure) -> ^il.Effect {
		return il_branch(condition, xtensa_write(x, 0, xtensa_read(x, 1)), il_nop())
	}
	switch x.id {
	case cs.XTENSA_INS_MOV_N, cs.XTENSA_INS_MOV_S:
		return xtensa_write(x, 0, xtensa_read(x, 1))
	case cs.XTENSA_INS_MOVI, cs.XTENSA_INS_MOVI_N, cs.XTENSA_INS__MOVI:
		return xtensa_write(x, 0, xtensa_constant(x, 1))
	case cs.XTENSA_INS_MOVEQZ, cs.XTENSA_INS_MOVEQZ_S:
		return move_if(x, il_eq(xtensa_read(x, 2), il_u32(0)))
	case cs.XTENSA_INS_MOVNEZ, cs.XTENSA_INS_MOVNEZ_S:
		return move_if(x, il_ne(xtensa_read(x, 2), il_u32(0)))
	case cs.XTENSA_INS_MOVGEZ, cs.XTENSA_INS_MOVGEZ_S:
		return move_if(x, il_sge(xtensa_read(x, 2), il_s32(0)))
	case cs.XTENSA_INS_MOVLTZ, cs.XTENSA_INS_MOVLTZ_S:
		return move_if(x, il_slt(xtensa_read(x, 2), il_s32(0)))
	case cs.XTENSA_INS_MOVT, cs.XTENSA_INS_MOVT_S:
		return move_if(x, xtensa_read(x, 2))
	case cs.XTENSA_INS_MOVF, cs.XTENSA_INS_MOVF_S:
		return move_if(x, il_inv(xtensa_read(x, 2)))
	}
	return nil
}

// Loads a half to a local variable of the expression and extends it.
@(private = "file")
load_half :: proc "contextless" (x: ^Xtensa_Instruction, is_signed: bool) -> ^il.Effect {
	value := il_unsigned(32, il_varlp("mem16"))
	if is_signed {
		value = il_sextract32(value, il_u32(0), il_u32(16))
	}
	return xtensa_write(x, 0, il_let("mem16", il_loadw(16, xtensa_memory_address(x, 1)), value))
}

@(private = "file")
store_value :: proc "contextless" (address, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setl("vAddr", address), il_storew(il_varl("vAddr"), value))
}

// Stores only if the memory contains scompare1. The register gets the old value
// in any case.
@(private = "file")
compare_and_swap :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	return il_seq(
		il_setl("vAddr", xtensa_memory_address(x, 1)),
		il_setl("mem", il_loadw(32, il_varl("vAddr"))),
		il_branch(
			il_eq(il_varl("mem"), il_varg("scompare1")),
			il_storew(il_varl("vAddr"), xtensa_read(x, 0)),
			il_nop(),
		),
		xtensa_write(x, 0, il_varl("mem")),
	)
}

@(private = "file")
lift_memory_access :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_L8UI:
		return xtensa_write(x, 0, il_unsigned(32, il_load(xtensa_memory_address(x, 1))))
	case cs.XTENSA_INS_L16SI:
		return load_half(x, true)
	case cs.XTENSA_INS_L16UI:
		return load_half(x, false)
	case cs.XTENSA_INS_L32I, cs.XTENSA_INS_L32I_N, cs.XTENSA_INS__L32I, cs.XTENSA_INS__L32I_N:
		return xtensa_write(x, 0, il_loadw(32, xtensa_memory_address(x, 1)))
	case cs.XTENSA_INS_L32E:
		return xtensa_write(x, 0, il_loadw(32, il_add(xtensa_read(x, 1), xtensa_constant(x, 2))))
	case cs.XTENSA_INS_L32R:
		return xtensa_write(x, 0, il_loadw(32, xtensa_constant(x, 1)))
	case cs.XTENSA_INS_S8I:
		return il_seq(
			il_setl("vAddr", xtensa_memory_address(x, 1)),
			il_store(il_varl("vAddr"), il_unsigned(8, xtensa_read(x, 0))),
		)
	case cs.XTENSA_INS_S16I:
		return store_value(xtensa_memory_address(x, 1), il_unsigned(16, xtensa_read(x, 0)))
	case cs.XTENSA_INS_S32I, cs.XTENSA_INS_S32I_N, cs.XTENSA_INS__S32I, cs.XTENSA_INS__S32I_N:
		return store_value(xtensa_memory_address(x, 1), xtensa_read(x, 0))
	case cs.XTENSA_INS_S32E:
		return store_value(il_add(xtensa_read(x, 1), xtensa_constant(x, 2)), xtensa_read(x, 0))
	case cs.XTENSA_INS_S32C1I:
		return compare_and_swap(x)
	}
	return nil
}

// The product of two halves with 64 bits. Bit 0 of the last byte is set for the
// high half of the first operand, bit 1 for that of the second.
@(private = "file")
halves_product :: proc "contextless" (x: ^Xtensa_Instruction, first, second: u8, extend: Extension) -> ^il.Pure {
	half :: proc "contextless" (x: ^Xtensa_Instruction, index: u8, is_high: bool) -> ^il.Pure {
		value := xtensa_read(x, index)
		return il_unsigned(16, il_extract32(value, il_u32(16), il_u32(16)) if is_high else value)
	}
	a := half(x, first, x.bytes[2] & 1 != 0)
	b := half(x, second, x.bytes[2] & 2 != 0)
	return il_mul(extend(64, a), extend(64, b))
}

// Sets the accumulator, which has 40 bits. acchi has the upper 8 bits, and like
// RSR.ACCHI their sign in the others.
@(private = "file")
set_accumulator :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_seq(
		il_setl("acc", value),
		il_setg("acclo", il_unsigned(32, il_varl("acc"))),
		il_setg("acchi", il_signed(32, il_unsigned(8, il_shiftr0(il_varl("acc"), il_u32(32))))),
	)
}

@(private = "file")
accumulator :: proc "contextless" () -> ^il.Pure {
	return il_append(il_varg("acchi"), il_varg("acclo"))
}

// Loads a word of the MAC16 data and moves the pointer to it.
@(private = "file")
load_and_move :: proc "contextless" (x: ^Xtensa_Instruction, move: Binary) -> ^il.Effect {
	return il_seq(
		il_setl("vAddr", move(xtensa_read(x, 1), il_u32(4))),
		xtensa_write(x, 0, il_loadw(32, il_varl("vAddr"))),
		xtensa_write(x, 1, il_varl("vAddr")),
	)
}

@(private = "file")
lift_multiply_accumulate :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_MUL_AA_LL,
	     cs.XTENSA_INS_MUL_AA_LH,
	     cs.XTENSA_INS_MUL_AA_HL,
	     cs.XTENSA_INS_MUL_AA_HH,
	     cs.XTENSA_INS_MUL_AD_LL,
	     cs.XTENSA_INS_MUL_AD_LH,
	     cs.XTENSA_INS_MUL_AD_HL,
	     cs.XTENSA_INS_MUL_AD_HH,
	     cs.XTENSA_INS_MUL_DA_LL,
	     cs.XTENSA_INS_MUL_DA_LH,
	     cs.XTENSA_INS_MUL_DA_HL,
	     cs.XTENSA_INS_MUL_DA_HH,
	     cs.XTENSA_INS_MUL_DD_LL,
	     cs.XTENSA_INS_MUL_DD_LH,
	     cs.XTENSA_INS_MUL_DD_HL,
	     cs.XTENSA_INS_MUL_DD_HH:
		return set_accumulator(halves_product(x, 0, 1, il_signed))
	case cs.XTENSA_INS_UMUL_AA_HH,
	     cs.XTENSA_INS_UMUL_AA_HL,
	     cs.XTENSA_INS_UMUL_AA_LH,
	     cs.XTENSA_INS_UMUL_AA_LL:
		return set_accumulator(halves_product(x, 0, 1, il_unsigned))
	case cs.XTENSA_INS_MULA_AA_LL,
	     cs.XTENSA_INS_MULA_AA_LH,
	     cs.XTENSA_INS_MULA_AA_HL,
	     cs.XTENSA_INS_MULA_AA_HH,
	     cs.XTENSA_INS_MULA_AD_LL,
	     cs.XTENSA_INS_MULA_AD_LH,
	     cs.XTENSA_INS_MULA_AD_HL,
	     cs.XTENSA_INS_MULA_AD_HH,
	     cs.XTENSA_INS_MULA_DA_LL,
	     cs.XTENSA_INS_MULA_DA_LH,
	     cs.XTENSA_INS_MULA_DA_HL,
	     cs.XTENSA_INS_MULA_DA_HH,
	     cs.XTENSA_INS_MULA_DD_LL,
	     cs.XTENSA_INS_MULA_DD_LH,
	     cs.XTENSA_INS_MULA_DD_HL,
	     cs.XTENSA_INS_MULA_DD_HH:
		return set_accumulator(il_add(accumulator(), halves_product(x, 0, 1, il_signed)))
	case cs.XTENSA_INS_MULS_AA_LL,
	     cs.XTENSA_INS_MULS_AA_LH,
	     cs.XTENSA_INS_MULS_AA_HL,
	     cs.XTENSA_INS_MULS_AA_HH,
	     cs.XTENSA_INS_MULS_AD_LL,
	     cs.XTENSA_INS_MULS_AD_LH,
	     cs.XTENSA_INS_MULS_AD_HL,
	     cs.XTENSA_INS_MULS_AD_HH,
	     cs.XTENSA_INS_MULS_DA_LL,
	     cs.XTENSA_INS_MULS_DA_LH,
	     cs.XTENSA_INS_MULS_DA_HL,
	     cs.XTENSA_INS_MULS_DA_HH,
	     cs.XTENSA_INS_MULS_DD_LL,
	     cs.XTENSA_INS_MULS_DD_LH,
	     cs.XTENSA_INS_MULS_DD_HL,
	     cs.XTENSA_INS_MULS_DD_HH:
		return set_accumulator(il_sub(accumulator(), halves_product(x, 0, 1, il_signed)))
	case cs.XTENSA_INS_MULA_DA_LL_LDDEC,
	     cs.XTENSA_INS_MULA_DA_LH_LDDEC,
	     cs.XTENSA_INS_MULA_DA_HL_LDDEC,
	     cs.XTENSA_INS_MULA_DA_HH_LDDEC,
	     cs.XTENSA_INS_MULA_DD_LL_LDDEC,
	     cs.XTENSA_INS_MULA_DD_LH_LDDEC,
	     cs.XTENSA_INS_MULA_DD_HL_LDDEC,
	     cs.XTENSA_INS_MULA_DD_HH_LDDEC:
		return il_seq(set_accumulator(il_add(accumulator(), halves_product(x, 2, 3, il_signed))), load_and_move(x, il_sub))
	case cs.XTENSA_INS_MULA_DA_LL_LDINC,
	     cs.XTENSA_INS_MULA_DA_LH_LDINC,
	     cs.XTENSA_INS_MULA_DA_HL_LDINC,
	     cs.XTENSA_INS_MULA_DA_HH_LDINC,
	     cs.XTENSA_INS_MULA_DD_LL_LDINC,
	     cs.XTENSA_INS_MULA_DD_LH_LDINC,
	     cs.XTENSA_INS_MULA_DD_HL_LDINC,
	     cs.XTENSA_INS_MULA_DD_HH_LDINC:
		return il_seq(set_accumulator(il_add(accumulator(), halves_product(x, 2, 3, il_signed))), load_and_move(x, il_add))
	case cs.XTENSA_INS_LDDEC:
		return load_and_move(x, il_sub)
	case cs.XTENSA_INS_LDINC:
		return load_and_move(x, il_add)
	}
	return nil
}

@(private = "file")
lift_special_register :: proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
	switch x.id {
	case cs.XTENSA_INS_RSR:
		return xtensa_write(x, 0, xtensa_read(x, 1))
	case cs.XTENSA_INS_WSR:
		// Capstone has no operands for intset.
		return xtensa_write(x, 1, xtensa_read(x, 0)) if x.details.op_count >= 2 else nil
	case cs.XTENSA_INS_XSR:
		return il_seq(
			il_setl("t0", xtensa_read(x, 0)),
			xtensa_write(x, 0, xtensa_read(x, 1)),
			xtensa_write(x, 1, il_varl("t0")),
		)
	case cs.XTENSA_INS_RSIL:
		return il_seq(
			xtensa_write(x, 0, il_varg("ps")),
			xtensa_set_ps(.Interrupt_Level, xtensa_constant(x, 1)),
		)
	case cs.XTENSA_INS_WUR_FCR:
		return il_setg("fcr", xtensa_read(x, 0))
	case cs.XTENSA_INS_WUR_FSR:
		return il_setg("fsr", xtensa_read(x, 0))
	}
	for &register in USER_REGISTERS {
		if x.id == register.read {
			return xtensa_write(x, 0, il_varg(register.name))
		}
		if x.id == register.write {
			return il_setg(register.name, xtensa_read(x, 0))
		}
	}
	return nil
}

// Whether the lifted code does nothing: the instructions for barriers, caches and
// the simulator, and also the approximations for a square root or a reciprocal and
// their adjustments, whose results are not modelled.
@(private = "file")
is_lifted_as_nop :: proc "contextless" (id: u32) -> bool {
	switch id {
	case cs.XTENSA_INS_BREAK,
	     cs.XTENSA_INS_BREAK_N,
	     cs.XTENSA_INS_DSYNC,
	     cs.XTENSA_INS_ESYNC,
	     cs.XTENSA_INS_EXCW,
	     cs.XTENSA_INS_EXTW,
	     cs.XTENSA_INS_ISYNC,
	     cs.XTENSA_INS_MEMW,
	     cs.XTENSA_INS_MKDADJ_S,
	     cs.XTENSA_INS_MKSADJ_S,
	     cs.XTENSA_INS_NOP,
	     cs.XTENSA_INS_RER,
	     cs.XTENSA_INS_MV_QR,
	     cs.XTENSA_INS_RECIP0_S,
	     cs.XTENSA_INS_RSQRT0_S,
	     cs.XTENSA_INS_RSYNC,
	     cs.XTENSA_INS_SIMCALL,
	     cs.XTENSA_INS_SQRT0_S,
	     cs.XTENSA_INS_SYSCALL,
	     cs.XTENSA_INS_WAITI,
	     cs.XTENSA_INS_WDTLB,
	     cs.XTENSA_INS_WER,
	     cs.XTENSA_INS_WITLB:
		return true
	}
	return false
}

// Returns nil if the instruction is not lifted.
xtensa_lift :: proc "contextless" (instruction: ^Xtensa_Instruction) -> ^il.Effect {
	if is_lifted_as_nop(instruction.id) {
		return il_nop()
	}
	lifters := [?]proc "contextless" (x: ^Xtensa_Instruction) -> ^il.Effect {
		lift_memory_access,
		xtensa_lift_branch,
		xtensa_lift_jump,
		lift_move,
		lift_arithmetic,
		lift_shift,
		xtensa_lift_window,
		lift_boolean,
		xtensa_lift_float,
		lift_multiply_accumulate,
		lift_special_register,
	}
	for lift in lifters {
		if effect := lift(instruction); effect != nil {
			return effect
		}
	}
	return nil
}

@(private = "file")
add_register_memory :: proc "c" (vm: ^Analysis_IL_VM, registers: ^regs.Reg) {
	buffer := util.rz_buf_new_sparse(0)
	if buffer == nil {
		return
	}
	memory := il.rz_il_mem_new_owned(buffer, ADDRESS_BITS)
	if memory == nil {
		util.rz_buf_free(buffer)
		return
	}
	il.rz_il_vm_add_mem(vm.vm, REGISTER_MEMORY, memory)
}

xtensa_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(ADDRESS_BITS, bool(analysis.big_endian), ADDRESS_BITS)
	if config == nil {
		return nil
	}
	config.init_state = rz_analysis_il_init_state_new()
	if config.init_state == nil {
		rz_analysis_il_config_free(config)
		return nil
	}
	config.init_state.cb = add_register_memory
	ps := il.rz_il_value_new_bitv(util.rz_bv_new_from_ut64(32, INITIAL_PS))
	rz_analysis_il_init_state_set_var(config.init_state, "ps", ps)
	return config
}
