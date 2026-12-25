// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of bit fields, permutations, counts of bits and cyclic redundancy checks of TriCore.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

tricore_bit_of :: proc "contextless" (x: ^il.Pure, position: u32) -> ^il.Pure {
	return il_unsigned(1, il_shiftr0(x, il_u8(u64(position))))
}

// `ins.t` and `insn.t`: D[a] with bit pos1 replaced by bit pos2 of D[b] or by its complement.
@(private = "file")
lift_insert_bit :: proc "contextless" (l: ^Tricore_Lifter, inverted: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rriri") {
		return nil
	}
	position := tricore_immediate(l, 2) & 31
	others := il_logand(tricore_value(l, 1), il_u32(u64(~(u32(1) << position))))
	bit := tricore_bit_of(tricore_value(l, 3), tricore_immediate(l, 4))
	if inverted {
		bit = il_lognot(bit)
	}
	return tricore_write(l, 0, il_logor(others, il_shiftl0(il_unsigned(TRICORE_WORD_BITS, bit), il_u8(u64(position)))))
}

// The position and the width of a bit field are in one pair of registers, or the
// width is a constant.
@(private = "file")
Field :: struct {
	position:          ^il.Pure,
	width:             ^il.Pure,
	constant_position: Maybe(u32),
	constant_width:    Maybe(u32),
}

// Returns the field which is given by the operands from index on.
@(private = "file")
field_operands :: proc "contextless" (l: ^Tricore_Lifter, index: int) -> Field {
	if len(l.operands) == index + 1 {
		return {
			position = il_unsigned(5, il_varg(tricore_low_name(l, index))),
			width = il_unsigned(5, il_varg(tricore_high_name(l, index))),
		}
	}
	field: Field
	if l.operands[index].type == cs.TRICORE_OP_IMM {
		position := tricore_immediate(l, index) & 31
		field.constant_position = position
		field.position = il_u8(u64(position))
	} else {
		field.position = il_unsigned(5, tricore_value(l, index))
	}
	width := tricore_immediate(l, index + 1) & 31
	field.constant_width = width
	field.width = il_u8(u64(width))
	return field
}

// Returns a mask with the bits of the field. It takes the ownership of the
// position and of the width.
@(private = "file")
field_mask :: proc "contextless" (field: Field) -> ^il.Pure {
	width, has_constant_width := field.constant_width.?
	if !has_constant_width {
		return il_shiftl0(il_sub(il_shiftl0(il_u32(1), field.width), il_u32(1)), field.position)
	}
	il.rz_il_op_pure_free(field.width)
	mask := u32(1) << width - 1
	if position, ok := field.constant_position.?; ok {
		il.rz_il_op_pure_free(field.position)
		return il_u32(u64(mask << position))
	}
	return il_shiftl0(il_u32(u64(mask)), field.position)
}

@(private = "file")
lift_extract :: proc "contextless" (l: ^Tricore_Lifter, is_signed: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rrp") && !tricore_operands_are(l, "rrvi") {
		return nil
	}
	field := field_operands(l, 2)
	x := il_shiftr0(tricore_value(l, 1), field.position)
	width, has_constant_width := field.constant_width.?
	if !has_constant_width {
		x = il_shiftl0(x, il_sub(il_u8(TRICORE_WORD_BITS), il_unsigned(8, field.width)))
		count := il_sub(il_u8(TRICORE_WORD_BITS), il_unsigned(8, il_dup(field.width)))
		return tricore_write(l, 0, il_shiftra(x, count) if is_signed else il_shiftr0(x, count))
	}
	il.rz_il_op_pure_free(field.width)
	if width == 0 {
		il.rz_il_op_pure_free(x)
		return tricore_write(l, 0, il_u32(0))
	}
	return tricore_write(l, 0, tricore_extend(TRICORE_WORD_BITS, is_signed, il_unsigned(width, x)))
}

@(private = "file")
lift_insert :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrvp") && !tricore_operands_are(l, "rrvvi") {
		return nil
	}
	field := field_operands(l, 3)
	x := il_shiftl0(tricore_value(l, 2), il_dup(field.position))
	others := il_logand(tricore_value(l, 1), il_lognot(il_varl("mask")))
	return il_seq(
		il_setl("mask", field_mask(field)),
		tricore_write(l, 0, il_logor(others, il_logand(x, il_varl("mask")))),
	)
}

// `imask`: a mask and a shifted value for `ldmst`.
@(private = "file")
lift_mask :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "pvp") && !tricore_operands_are(l, "pvvi") {
		return nil
	}
	field := field_operands(l, 2)
	x := il_shiftl0(tricore_value(l, 1), il_dup(field.position))
	return tricore_write(l, 0, il_append(field_mask(field), x))
}

// `dextr`: 32 bits out of two registers.
@(private = "file")
lift_extract_double :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrrv") {
		return nil
	}
	is_constant := l.operands[3].type == cs.TRICORE_OP_IMM
	position := il_u8(u64(tricore_immediate(l, 3))) if is_constant else il_unsigned(5, tricore_value(l, 3))
	both := il_append(tricore_value(l, 1), tricore_value(l, 2))
	return tricore_write(l, 0, tricore_high_word(il_shiftl0(both, position)))
}

// Returns the number of the set bits in a word.
@(private = "file")
count_bits :: proc "contextless" (x: ^il.Pure) -> ^il.Pure {
	// The product has the sum of the bytes in its most significant byte.
	return il_shiftr0(il_mul(il_popcount_bytes32(x), il_u32(0x01010101)), il_u8(24))
}

// Returns the number of the leading zeros of a bit vector with 16 or 32 bits.
@(private = "file")
leading_zeros :: proc "contextless" (bits: u32, x: ^il.Pure) -> ^il.Pure {
	smear :: #force_inline proc "contextless" (name: cstring, distance: u64) -> ^il.Pure {
		return il_logor(il_varlp(name), il_shiftr0(il_varlp(name), il_u8(distance)))
	}
	smeared := il_let("s4", smear("s3", 8), smear("s4", 16))
	smeared = il_let("s3", smear("s2", 4), smeared)
	smeared = il_let("s2", smear("s1", 2), smeared)
	smeared = il_let("s1", smear("s0", 1), smeared)
	smeared = il_let("s0", il_unsigned(TRICORE_WORD_BITS, x), smeared)
	return il_sub(il_u32(u64(bits)), count_bits(smeared))
}

@(private = "file")
Leading :: enum {
	Ones,
	// Without the sign itself
	Signs,
	Zeros,
}

@(private = "file")
lift_count_leading :: proc "contextless" (l: ^Tricore_Lifter, what: Leading, bits: u32) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	lanes := Tricore_Lanes {
		count = TRICORE_WORD_BITS / bits,
		bits  = bits,
		wide  = bits,
	}
	result: ^il.Pure
	for i in 0 ..< lanes.count {
		x := tricore_lane_of(&lanes, tricore_value(l, 1), i)
		switch what {
		case .Ones:
			x = leading_zeros(bits, il_lognot(x))
		case .Signs:
			x = il_sub(leading_zeros(bits, il_logxor(x, il_shiftra(il_dup(x), il_u8(1)))), il_u32(1))
		case .Zeros:
			x = leading_zeros(bits, x)
		}
		x = il_unsigned(bits, x)
		result = il_append(x, result) if result != nil else x
	}
	return tricore_write(l, 0, result)
}

@(private = "file")
lift_population_count :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	return tricore_write(l, 0, count_bits(tricore_value(l, 1))) if tricore_operands_are(l, "rr") else nil
}

// The parity of each byte.
@(private = "file")
lift_parity :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	return tricore_write(l, 0, il_logand(il_popcount_bytes32(tricore_value(l, 1)), il_u32(0x01010101)))
}

// `bmerge`: the bits of D[a] at the odd and those of D[b] at the even positions.
@(private = "file")
lift_merge :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	both := il_append(il_unsigned(16, tricore_value(l, 1)), il_unsigned(16, tricore_value(l, 2)))
	return tricore_write(l, 0, il_interleave32(both))
}

// `bsplit`: the bits of even positions in the lower register, the others in the upper one.
@(private = "file")
lift_split :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "pr") {
		return nil
	}
	return il_seq(
		il_setl("split", il_deinterleave32(tricore_value(l, 1))),
		il_setg(tricore_low_name(l, 0), il_logand(il_varl("split"), il_u32(0xffff))),
		il_setg(tricore_high_name(l, 0), il_shiftr0(il_varl("split"), il_u8(16))),
	)
}

// Set in the constant of `shuffle` if the bits of the selected bytes are reversed.
@(private = "file")
SHUFFLE_REVERSE :: 0x100

@(private = "file")
lift_shuffle :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rri") {
		return nil
	}
	control := tricore_immediate(l, 2)
	reverse := control & SHUFFLE_REVERSE != 0
	result: ^il.Pure
	for i in u32(0) ..< TRICORE_WORD_BYTES {
		byte := control >> (i * 2) & 3
		if reverse {
			// Reversing the whole word also reverses the order of the bytes.
			byte = TRICORE_WORD_BYTES - 1 - byte
		}
		x := il_unsigned(8, il_shiftr0(il_varl("bytes"), il_u8(u64(byte * 8))))
		result = il_append(x, result) if result != nil else x
	}
	source := il_bitrev32(tricore_value(l, 1)) if reverse else tricore_value(l, 1)
	return il_seq(il_setl("bytes", source), tricore_write(l, 0, result))
}

@(private = "file")
CRC32_GENERATOR :: 0x04c11db7

@(private = "file")
Crc32_Data :: enum {
	// The lowest byte of D[b]
	Byte,
	// The bytes of D[b], beginning with the most significant one
	Big_Endian,
	Little_Endian,
}

@(private = "file")
lift_crc32 :: proc "contextless" (l: ^Tricore_Lifter, kind: Crc32_Data) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	data := tricore_value(l, 2)
	bits: u64 = TRICORE_WORD_BITS
	switch kind {
	case .Byte:
		data = il_shiftl0(il_shiftr0(il_bitrev32(data), il_u8(24)), il_u8(24))
		bits = 8
	case .Big_Endian:
		data = il_bitrev32(il_bswap32(data))
	case .Little_Endian:
		data = il_bitrev32(data)
	}
	generator := il_ite(il_msb(il_varl("crc")), il_u32(CRC32_GENERATOR), il_u32(0))
	step := il_seq(
		il_setl("crc", il_logxor(il_shiftl0(il_varl("crc"), il_u8(1)), generator)),
		il_setl("bits", il_sub(il_varl("bits"), il_u8(1))),
	)
	return il_seq(
		il_setl("crc", il_logxor(data, il_lognot(il_bitrev32(tricore_value(l, 1))))),
		il_setl("bits", il_u8(bits)),
		il_repeat(il_non_zero(il_varl("bits")), step),
		tricore_write(l, 0, il_lognot(il_bitrev32(il_varl("crc")))),
	)
}

// `crcn`: a CRC of N bits with the generator, the sizes and the bit order in D[a].
@(private = "file")
lift_crcn :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrrr") {
		return nil
	}
	control :: proc "contextless" (l: ^Tricore_Lifter, position, bits: u32) -> ^il.Pure {
		return il_logand(il_shiftr0(tricore_value(l, 2), il_u8(u64(position))), il_u32(u64(1) << bits - 1))
	}
	ones :: proc "contextless" (count: cstring) -> ^il.Pure {
		return il_sub(il_shiftl0(il_u32(1), il_varl(count)), il_u32(1))
	}
	generator := il_logor(il_logand(control(l, 16, 16), il_varl("mask")), il_shiftl0(il_u32(1), il_varl("n")))
	data := il_ite(
		il_non_zero(control(l, 8, 1)),
		il_shiftr0(il_bitrev32(tricore_value(l, 3)), il_sub(il_u32(TRICORE_WORD_BITS), il_varl("bits"))),
		il_logand(tricore_value(l, 3), ones("bits")),
	)
	seed := il_logxor(il_logand(tricore_value(l, 1), il_varl("mask")), il_varl("invert"))
	// The dividend has N + M bits.
	dividend := il_logxor(il_shiftl0(il_varl("data"), il_varl("n")), il_shiftl0(il_varl("seed"), il_varl("bits")))
	top := il_logand(il_shiftr0(il_varl("crc"), il_add(il_varl("n"), il_varl("bits"))), il_u32(1))
	subtrahend := il_ite(il_non_zero(top), il_shiftl0(il_varl("generator"), il_varl("bits")), il_u32(0))
	step := il_seq(
		il_setl("bits", il_sub(il_varl("bits"), il_u32(1))),
		il_setl("crc", il_logxor(il_varl("crc"), subtrahend)),
	)
	return il_seq(
		il_setl("n", il_add(control(l, 12, 4), il_u32(1))),
		il_setl("bits", il_add(control(l, 0, 3), il_u32(1))),
		il_setl("mask", ones("n")),
		il_setl("invert", il_ite(il_non_zero(control(l, 9, 1)), il_varl("mask"), il_u32(0))),
		il_setl("generator", generator),
		il_setl("data", data),
		il_setl("seed", seed),
		il_setl("crc", dividend),
		il_repeat(il_non_zero(il_varl("bits")), step),
		tricore_write(l, 0, il_logxor(il_varl("crc"), il_varl("invert"))),
	)
}

tricore_lift_bits :: proc "contextless" (l: ^Tricore_Lifter) -> (effect: ^il.Effect, is_known: bool) {
	switch l.instruction.id {
	case cs.TRICORE_INS_INS_T:
		effect = lift_insert_bit(l, false)
	case cs.TRICORE_INS_INSN_T:
		effect = lift_insert_bit(l, true)
	case cs.TRICORE_INS_EXTR:
		effect = lift_extract(l, true)
	case cs.TRICORE_INS_EXTR_U:
		effect = lift_extract(l, false)
	case cs.TRICORE_INS_INSERT:
		effect = lift_insert(l)
	case cs.TRICORE_INS_IMASK:
		effect = lift_mask(l)
	case cs.TRICORE_INS_DEXTR:
		effect = lift_extract_double(l)
	case cs.TRICORE_INS_CLO:
		effect = lift_count_leading(l, .Ones, 32)
	case cs.TRICORE_INS_CLO_H:
		effect = lift_count_leading(l, .Ones, 16)
	case cs.TRICORE_INS_CLS:
		effect = lift_count_leading(l, .Signs, 32)
	case cs.TRICORE_INS_CLS_H:
		effect = lift_count_leading(l, .Signs, 16)
	case cs.TRICORE_INS_CLZ:
		effect = lift_count_leading(l, .Zeros, 32)
	case cs.TRICORE_INS_CLZ_H:
		effect = lift_count_leading(l, .Zeros, 16)
	case cs.TRICORE_INS_POPCNT_W:
		effect = lift_population_count(l)
	case cs.TRICORE_INS_PARITY:
		effect = lift_parity(l)
	case cs.TRICORE_INS_BMERGE:
		effect = lift_merge(l)
	case cs.TRICORE_INS_BSPLIT:
		effect = lift_split(l)
	case cs.TRICORE_INS_SHUFFLE:
		effect = lift_shuffle(l)
	case cs.TRICORE_INS_CRC32_B:
		effect = lift_crc32(l, .Byte)
	case cs.TRICORE_INS_CRC32B_W:
		effect = lift_crc32(l, .Big_Endian)
	case cs.TRICORE_INS_CRC32L_W:
		effect = lift_crc32(l, .Little_Endian)
	case cs.TRICORE_INS_CRCN:
		effect = lift_crcn(l)
	case:
		return nil, false
	}
	return effect, true
}
