// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 instructions on the bytes and half words packed into words,
// and of the C66x double-word forms, which do the same to both registers of a pair.
// Lanes are computed at their own width, so that nothing carries into the next one.
package rz_arch

import il "rz:il/odin"

// Combines a lane of src1 and one of src2, both width bits wide.
@(private = "file")
Lane_Operation :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure

@(private = "file")
Compare :: proc "c" (a, b: ^il.Pure) -> ^il.Pure

@(private = "file")
MAX_LANES :: 4

@(private = "file")
add_lanes :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_add(a, b)
}

@(private = "file")
subtract_lanes :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_sub(a, b)
}

@(private = "file")
add_saturating :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return c6x_saturate(il_add(il_signed(32, a), il_signed(32, b)), width)
}

@(private = "file")
subtract_saturating :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return c6x_saturate(il_sub(il_signed(32, a), il_signed(32, b)), width)
}

@(private = "file")
is_equal :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_bool_to_bv(il_eq(a, b), 1)
}

@(private = "file")
is_greater :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_bool_to_bv(il_sgt(a, b), 1)
}

@(private = "file")
is_greater_unsigned :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_bool_to_bv(il_ugt(a, b), 1)
}

@(private = "file")
minimum_signed :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_ite(il_sle(il_dup(a), il_dup(b)), a, b)
}

@(private = "file")
maximum_signed :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_ite(il_sle(il_dup(a), il_dup(b)), b, a)
}

@(private = "file")
minimum_unsigned :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_ite(il_ule(il_dup(a), il_dup(b)), a, b)
}

@(private = "file")
maximum_unsigned :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_ite(il_ule(il_dup(a), il_dup(b)), b, a)
}

// Lane index of the word in a local.
@(private = "file")
lane_of :: proc "contextless" (name: cstring, index, width: u32) -> ^il.Pure {
	return c6x_lane(il_varlp(name), index, width)
}

// Apply an operation to every lane of the words of src1 and src2, or return nil if
// they are no words. Compares give a mask with a bit per lane.
@(private = "file")
combine_words :: proc "contextless" (
	insn: ^C6x_Instruction,
	width: u32,
	operation: Lane_Operation,
) -> ^il.Pure {
	lanes: [MAX_LANES]^il.Pure
	count := 32 / width
	for i in 0 ..< count {
		a, b, ok := c6x_read_words(insn)
		if !ok {
			return nil // which is found at the first lane
		}
		lanes[i] = operation(c6x_lane(a, i, width), c6x_lane(b, i, width), width)
	}
	return c6x_join(..lanes[:count])
}

@(private = "file")
lift_lanes :: proc "contextless" (
	insn: ^C6x_Instruction,
	width: u32,
	operation: Lane_Operation,
) -> ^il.Effect {
	result := combine_words(insn, width, operation)
	return result != nil ? c6x_write_word(&insn.ops[2], result) : nil
}

@(private = "file")
lift_lane_mask :: proc "contextless" (
	insn: ^C6x_Instruction,
	width: u32,
	operation: Lane_Operation,
) -> ^il.Effect {
	mask := combine_words(insn, width, operation)
	return mask != nil ? c6x_write_word(&insn.ops[2], il_unsigned(32, mask)) : nil
}

// The negation, or the absolute value, of a half word with 8000h saturating to 7FFFh.
@(private = "file")
negate_saturating :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_let(
		"_n",
		value,
		il_ite(il_eq(il_varlp("_n"), il_u16(0x8000)), il_u16(0x7fff), il_neg(il_varlp("_n"))),
	)
}

@(private = "file")
absolute_saturating :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	negated := il_ite(il_eq(il_varlp("_h"), il_u16(0x8000)), il_u16(0x7fff), il_neg(il_varlp("_h")))
	return il_let("_h", value, il_ite(il_sge(il_varlp("_h"), il_s16(0)), il_varlp("_h"), negated))
}

// Bits of a word in the local name, at their place in the word
@(private = "file")
byte_at :: proc "contextless" (name: cstring, shift: u64) -> ^il.Pure {
	return il_logand(il_shiftr0(il_varlp(name), il_u32(shift)), il_u32(0xff))
}

// A word of four bytes given with 32 bits each, the most significant one first.
@(private = "file")
merge_bytes :: proc "contextless" (byte3, byte2, byte1, byte0: ^il.Pure) -> ^il.Pure {
	return il_logor(
		il_logor(il_shiftl0(byte3, il_u32(24)), il_shiftl0(byte2, il_u32(16))),
		il_logor(il_shiftl0(byte1, il_u32(8)), byte0),
	)
}

// AVG2: (a + b + 1) >> 1 of the signed half words.
@(private = "file")
average_halves :: proc "contextless" () -> ^il.Pure {
	average :: proc "contextless" (index: u32) -> ^il.Pure {
		sum := il_add(il_signed(32, lane_of("_a", index, 16)), il_signed(32, lane_of("_b", index, 16)))
		return il_logand(il_shiftra(il_add(sum, il_u32(1)), il_u32(1)), il_u32(0xffff))
	}
	return il_logor(il_shiftl0(average(1), il_u32(16)), average(0))
}

// AVGU4: (a + b + 1) >> 1 of the unsigned bytes.
@(private = "file")
average_bytes :: proc "contextless" () -> ^il.Pure {
	average :: proc "contextless" (shift: u64) -> ^il.Pure {
		sum := il_add(il_add(byte_at("_a", shift), byte_at("_b", shift)), il_u32(1))
		return il_shiftl0(il_logand(il_shiftr0(sum, il_u32(1)), il_u32(0xff)), il_u32(shift))
	}
	return il_logor(il_logor(average(24), average(16)), il_logor(average(8), average(0)))
}

// SADDU4: min(a + b, 255) of the unsigned bytes.
@(private = "file")
add_bytes_saturating :: proc "contextless" () -> ^il.Pure {
	saturated :: proc "contextless" (shift: u64) -> ^il.Pure {
		sum := il_add(byte_at("_a", shift), byte_at("_b", shift))
		is_above := il_ugt(sum, il_u32(0xff))
		return il_shiftl0(il_ite(is_above, il_u32(0xff), il_dup(sum)), il_u32(shift))
	}
	return il_logor(il_logor(saturated(24), saturated(16)), il_logor(saturated(8), saturated(0)))
}

// PACKH4 and PACKL4: the high or low byte of each half word.
@(private = "file")
pack_bytes :: proc "contextless" (offset: u64) -> ^il.Pure {
	return merge_bytes(
		byte_at("_q1", 16 + offset),
		byte_at("_q1", offset),
		byte_at("_q2", 16 + offset),
		byte_at("_q2", offset),
	)
}

// SPACKU4: the signed half words clamped to unsigned bytes.
@(private = "file")
pack_saturating :: proc "contextless" () -> ^il.Pure {
	clamped :: proc "contextless" (name: cstring) -> ^il.Pure {
		return il_ite(
			il_slt(il_varlp(name), il_s32(0)),
			il_u32(0),
			il_ite(il_sgt(il_varlp(name), il_s32(0xff)), il_u32(0xff), il_varlp(name)),
		)
	}
	half :: proc "contextless" (name: cstring, index: u32) -> ^il.Pure {
		return il_signed(32, lane_of(name, index, 16))
	}
	result := merge_bytes(clamped("_h3"), clamped("_h2"), clamped("_h1"), clamped("_h0"))
	result = il_let("_h0", half("_b", 0), result)
	result = il_let("_h1", half("_b", 1), result)
	result = il_let("_h2", half("_a", 0), result)
	return il_let("_h3", half("_a", 1), result)
}

// Write a word computed from the words of src1 and src2 in two locals.
@(private = "file")
lift_with_words :: proc "contextless" (
	insn: ^C6x_Instruction,
	result: ^il.Pure,
	first: cstring = "_a",
	second: cstring = "_b",
) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		il.rz_il_op_pure_free(result)
		return nil
	}
	return c6x_write_word(&insn.ops[2], il_let(first, a, il_let(second, b, result)))
}

// RPACK2: the upper half words of src1 and src2 shifted left by one with saturation.
@(private = "file")
lift_rounding_pack :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	high_of_doubled :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
		doubled := c6x_saturate32(il_shiftl0(il_signed(64, value), il_u32(1)))
		return il_logand(il_shiftr0(doubled, il_u32(16)), il_u32(0xffff))
	}
	a, b, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	result := il_logor(il_shiftl0(high_of_doubled(a), il_u32(16)), high_of_doubled(b))
	return c6x_write_word(&insn.ops[2], result)
}

// SADDUS2: the unsigned half words of src1 and the signed ones of src2 added and
// clamped to unsigned half words.
@(private = "file")
lift_mixed_sum :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	clamped :: proc "contextless" (name: cstring, sum: ^il.Pure) -> ^il.Pure {
		upper := il_ite(il_sgt(il_varlp(name), il_s32(0xffff)), il_u32(0xffff), il_varlp(name))
		return il_let(name, sum, il_ite(il_slt(il_varlp(name), il_s32(0)), il_u32(0), upper))
	}
	a0, b0, ok := c6x_read_words(insn)
	if !ok {
		return nil
	}
	a1, b1, _ := c6x_read_words(insn)
	low := clamped("_lo", il_add(il_logand(a0, il_u32(0xffff)), il_signed(32, c6x_lane(b0, 0, 16))))
	high := clamped(
		"_hi",
		il_add(
			il_logand(il_shiftr0(a1, il_u32(16)), il_u32(0xffff)),
			il_signed(32, c6x_lane(b1, 1, 16)),
		),
	)
	return c6x_write_word(&insn.ops[2], il_logor(il_shiftl0(high, il_u32(16)), low))
}

// The half word of src1 above the one of src2, by which half of each.
@(private = "file")
pack_halves :: proc "contextless" (a, b: ^il.Pure, a_half, b_half: u32) -> ^il.Pure {
	return il_append(c6x_lane(a, a_half, 16), c6x_lane(b, b_half, 16))
}

@(private = "file")
lift_pack :: proc "contextless" (insn: ^C6x_Instruction, a_half, b_half: u32) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	return ok ? c6x_write_word(&insn.ops[2], pack_halves(a, b, a_half, b_half)) : nil
}

@(private = "file")
Shift :: enum {
	Left,
	Right,
	Right_Signed,
}

@(private = "file")
shift_by :: proc "contextless" (value, count: ^il.Pure, shift: Shift) -> ^il.Pure {
	switch shift {
	case .Left:
		return il_shiftl0(value, count)
	case .Right:
		return il_shiftr0(value, count)
	case .Right_Signed:
	}
	return il_shiftra(value, count)
}

// Both half words shifted by the five LSBs of the count, where 16 and more leave
// zeros or the sign.
@(private = "file")
shift_halves :: proc "contextless" (value, count: ^il.Pure, shift: Shift) -> ^il.Pure {
	low := shift_by(lane_of("_sv", 0, 16), il_varlp("_sn"), shift)
	high := shift_by(lane_of("_sv", 1, 16), il_varlp("_sn"), shift)
	distance := il_unsigned(16, il_logand(count, il_u32(0x1f)))
	return il_let("_sv", value, il_let("_sn", distance, il_append(high, low)))
}

@(private = "file")
lift_shift_halves :: proc "contextless" (insn: ^C6x_Instruction, shift: Shift) -> ^il.Effect {
	value, count, ok := c6x_read_words(insn)
	return ok ? c6x_write_word(&insn.ops[2], shift_halves(value, count, shift)) : nil
}

// The two or four bits of src2 from the first one widened to masks of half words or
// bytes.
@(private = "file")
expand_bits :: proc "contextless" (value: ^il.Pure, first, width: u32) -> ^il.Pure {
	mask :: proc "contextless" (bit, width: u32) -> ^il.Pure {
		is_set := il_lsb(il_shiftr0(il_varlp("_x"), il_u32(u64(bit))))
		return il_ite(is_set, il_un(width, 1 << width - 1), il_un(width, 0))
	}
	result: ^il.Pure
	if width == 16 {
		result = il_append(mask(first + 1, 16), mask(first, 16))
	} else {
		result = il_append(
			il_append(mask(first + 3, 8), mask(first + 2, 8)),
			il_append(mask(first + 1, 8), mask(first, 8)),
		)
	}
	return il_let("_x", value, result)
}

@(private = "file")
lift_expand :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	value := c6x_read_word_of(&insn.ops[0])
	if value == nil {
		return nil
	}
	mask :: proc "contextless" (bit, mask: u64) -> ^il.Pure {
		selected := bit != 0 ? il_shiftr0(il_varlp("_x"), il_u32(bit)) : il_varlp("_x")
		return il_mul(il_logand(selected, il_u32(1)), il_u32(mask))
	}
	result: ^il.Pure
	if insn.id == .Xpnd2 {
		result = il_logor(il_shiftl0(mask(1, 0xffff), il_u32(16)), mask(0, 0xffff))
	} else {
		result = merge_bytes(mask(3, 0xff), mask(2, 0xff), mask(1, 0xff), mask(0, 0xff))
	}
	return c6x_write_word(&insn.ops[1], il_let("_x", value, result))
}

// UNPKLU4 and UNPKHU4: two bytes of src2 from the first one zero-extended to half
// words.
@(private = "file")
lift_unpack :: proc "contextless" (insn: ^C6x_Instruction, first: u32) -> ^il.Effect {
	low := c6x_read_word_of(&insn.ops[0])
	if low == nil {
		return nil
	}
	high := c6x_read_word_of(&insn.ops[0])
	result := il_append(
		il_unsigned(16, c6x_lane(high, first + 1, 8)),
		il_unsigned(16, c6x_lane(low, first, 8)),
	)
	return c6x_write_word(&insn.ops[1], result)
}

@(private = "file")
lift_absolute_halves :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	low := c6x_read_word_of(&insn.ops[0])
	if low == nil {
		return nil
	}
	high := c6x_read_word_of(&insn.ops[0])
	result := il_append(absolute_saturating(c6x_lane(high, 1, 16)), absolute_saturating(c6x_lane(low, 0, 16)))
	return c6x_write_word(&insn.ops[1], result)
}

@(private = "file")
lift_swap_bytes :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	EVEN_BYTES :: 0x00ff00ff
	value := c6x_read_word_of(&insn.ops[0])
	if value == nil {
		return nil
	}
	result := il_logor(
		il_shiftl0(il_logand(il_varlp("_w4"), il_u32(EVEN_BYTES)), il_u32(8)),
		il_logand(il_shiftr0(il_varlp("_w4"), il_u32(8)), il_u32(EVEN_BYTES)),
	)
	return c6x_write_word(&insn.ops[1], il_let("_w4", value, result))
}

@(private = "file")
difference_of_bytes :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	result := il_ite(
		il_uge(il_varlp("_x"), il_varlp("_y")),
		il_sub(il_varlp("_x"), il_varlp("_y")),
		il_sub(il_varlp("_y"), il_varlp("_x")),
	)
	return il_let("_x", a, il_let("_y", b, result))
}

c6x_lift_packed :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Add2:
		return lift_lanes(insn, 16, add_lanes)
	case .Sub2:
		return lift_lanes(insn, 16, subtract_lanes)
	case .Add4:
		return lift_lanes(insn, 8, add_lanes)
	case .Sub4:
		return lift_lanes(insn, 8, subtract_lanes)
	case .Sadd2:
		return lift_lanes(insn, 16, add_saturating)
	case .Ssub2:
		return lift_lanes(insn, 16, subtract_saturating)
	case .Min2:
		return lift_lanes(insn, 16, minimum_signed)
	case .Max2:
		return lift_lanes(insn, 16, maximum_signed)
	case .Minu4:
		return lift_lanes(insn, 8, minimum_unsigned)
	case .Maxu4:
		return lift_lanes(insn, 8, maximum_unsigned)
	case .Subabs4:
		return lift_lanes(insn, 8, difference_of_bytes)
	case .Cmpeq2:
		return lift_lane_mask(insn, 16, is_equal)
	case .Cmpgt2:
		return lift_lane_mask(insn, 16, is_greater)
	case .Cmpeq4:
		return lift_lane_mask(insn, 8, is_equal)
	case .Cmpgtu4:
		return lift_lane_mask(insn, 8, is_greater_unsigned)
	case .Avg2:
		return lift_with_words(insn, average_halves())
	case .Avgu4:
		return lift_with_words(insn, average_bytes())
	case .Saddu4:
		return lift_with_words(insn, add_bytes_saturating())
	case .Spacku4:
		return lift_with_words(insn, pack_saturating())
	case .Packh4:
		return lift_with_words(insn, pack_bytes(8), "_q1", "_q2")
	case .Packl4:
		return lift_with_words(insn, pack_bytes(0), "_q1", "_q2")
	case .Rpack2:
		return lift_rounding_pack(insn)
	case .Saddus2:
		return lift_mixed_sum(insn)
	case .Pack2:
		return lift_pack(insn, 0, 0)
	case .Packh2:
		return lift_pack(insn, 1, 1)
	case .Packlh2:
		return lift_pack(insn, 0, 1)
	case .Packhl2:
		return lift_pack(insn, 1, 0)
	case .Spack2:
		a, b, ok := c6x_read_words(insn)
		return ok ? c6x_write_word(&insn.ops[2], il_append(c6x_saturate(a, 16), c6x_saturate(b, 16))) : nil
	case .Shl2:
		return lift_shift_halves(insn, .Left)
	case .Shr2:
		return lift_shift_halves(insn, .Right_Signed)
	case .Shru2:
		return lift_shift_halves(insn, .Right)
	case .Unpklu4:
		return lift_unpack(insn, 0)
	case .Unpkhu4:
		return lift_unpack(insn, 2)
	case .Xpnd2, .Xpnd4:
		return lift_expand(insn)
	case .Abs2:
		return lift_absolute_halves(insn)
	case .Swap4:
		return lift_swap_bytes(insn)
	case .Crot90, .Crot270:
		value := c6x_read_word_of(&insn.ops[0])
		return value != nil ? c6x_write_word(&insn.ops[1], rotate_complex(value, insn.id == .Crot90)) : nil
	}
	return nil
}

// Multiply a packed complex number, with the real part in the upper half word, by j
// if by_90, else by -j. The part which is negated saturates.
@(private = "file")
rotate_complex :: proc "contextless" (value: ^il.Pure, by_90: bool) -> ^il.Pure {
	real, imaginary := lane_of("_c", 0, 16), lane_of("_c", 1, 16)
	if by_90 {
		real = negate_saturating(real)
	} else {
		imaginary = negate_saturating(imaginary)
	}
	return il_let("_c", value, il_append(real, imaginary))
}

// Write 64 bits computed from the words of src1 and src2 in the locals _a and _b.
@(private = "file")
lift_dual :: proc "contextless" (insn: ^C6x_Instruction, result: ^il.Pure) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	if !ok {
		il.rz_il_op_pure_free(result)
		return nil
	}
	return c6x_write_pair(&insn.ops[2], il_let("_a", a, il_let("_b", b, result)))
}

@(private = "file")
combine_halves_of :: proc "contextless" (operation: Lane_Operation) -> ^il.Pure {
	low := operation(lane_of("_a", 0, 16), lane_of("_b", 0, 16), 16)
	high := operation(lane_of("_a", 1, 16), lane_of("_b", 1, 16), 16)
	return il_append(high, low)
}

// SHFL3: src2[15:0], src1[15:0] and src1[31:16] interleaved into 48 bits, combined as
// a balanced tree, which keeps the IL shallow.
@(private = "file")
interleave_three :: proc "contextless" () -> ^il.Pure {
	bits: [48]^il.Pure
	for &bit, i in bits {
		index := u64(i / 3)
		name: cstring = "_a"
		switch i % 3 {
		case 0:
			name = "_b"
		case 2:
			index += 16
		}
		selected := il_logand(il_shiftr0(il_unsigned(64, il_varlp(name)), il_u32(index)), il_u64(1))
		bit = il_shiftl0(selected, il_u32(u64(i)))
	}
	for count := len(bits); count > 1; count = (count + 1) / 2 {
		for i in 0 ..< count / 2 {
			bits[i] = il_logor(bits[2 * i], bits[2 * i + 1])
		}
		if count & 1 != 0 {
			bits[count / 2] = bits[count - 1]
		}
	}
	return bits[0]
}

// Apply an operation to each register of the pairs, a word applying to both.
@(private = "file")
lift_both_words :: proc "contextless" (
	insn: ^C6x_Instruction,
	operation: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure,
) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_lanes(insn, u8(i))
		if !ok {
			il.rz_il_op_pure_free(words[0])
			return nil
		}
		word = operation(a, b)
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// Compute the words of the result from those of src1 and src2 in the locals _wa and
// _wb.
@(private = "file")
lift_with_both_words :: proc "contextless" (insn: ^C6x_Instruction, odd, even: ^il.Pure) -> ^il.Effect {
	results := [2]^il.Pure{even, odd}
	for &result, i in results {
		a, b, ok := c6x_read_lanes(insn, u8(i))
		if !ok {
			il.rz_il_op_pure_free(results[0])
			il.rz_il_op_pure_free(results[1])
			return nil
		}
		result = il_let("_wa", a, il_let("_wb", b, result))
	}
	return c6x_write_halves(&insn.ops[2], results[1], results[0])
}

@(private = "file")
lift_double_lanes :: proc "contextless" (
	insn: ^C6x_Instruction,
	width: u32,
	operation: Lane_Operation,
) -> ^il.Effect {
	combine :: proc "contextless" (width: u32, operation: Lane_Operation) -> ^il.Pure {
		lanes: [MAX_LANES]^il.Pure
		count := 32 / width
		for i in 0 ..< count {
			lanes[i] = operation(lane_of("_wa", i, width), lane_of("_wb", i, width), width)
		}
		return c6x_join(..lanes[:count])
	}
	return lift_with_both_words(insn, combine(width, operation), combine(width, operation))
}

@(private = "file")
Packing :: enum {
	Low, // PACK2
	High, // PACKH2
	High_Low, // PACKHL2
	Low_High, // PACKLH2
	Low_Bytes, // PACKL4
	High_Bytes, // PACKH4
	Saturated_Bytes, // SPACKU4
}

@(private = "file")
pack_words :: proc "contextless" (packing: Packing) -> ^il.Pure {
	bytes :: proc "contextless" (upper, lower: u32) -> ^il.Pure {
		return il_append(
			il_append(lane_of("_wa", upper, 8), lane_of("_wa", lower, 8)),
			il_append(lane_of("_wb", upper, 8), lane_of("_wb", lower, 8)),
		)
	}
	// A signed half word clamped to an unsigned byte
	clamped :: proc "contextless" (name: cstring, half: u32) -> ^il.Pure {
		upper := il_ite(il_ugt(il_varlp("_h"), il_u16(0xff)), il_u8(0xff), il_unsigned(8, il_varlp("_h")))
		return il_let("_h", lane_of(name, half, 16), il_ite(il_msb(il_varlp("_h")), il_u8(0), upper))
	}
	switch packing {
	case .Low:
		return pack_halves(il_varlp("_wa"), il_varlp("_wb"), 0, 0)
	case .High:
		return pack_halves(il_varlp("_wa"), il_varlp("_wb"), 1, 1)
	case .High_Low:
		return pack_halves(il_varlp("_wa"), il_varlp("_wb"), 1, 0)
	case .Low_High:
		return pack_halves(il_varlp("_wa"), il_varlp("_wb"), 0, 1)
	case .Low_Bytes:
		return bytes(2, 0)
	case .High_Bytes:
		return bytes(3, 1)
	case .Saturated_Bytes:
	}
	return il_append(
		il_append(clamped("_wa", 1), clamped("_wa", 0)),
		il_append(clamped("_wb", 1), clamped("_wb", 0)),
	)
}

@(private = "file")
lift_double_pack :: proc "contextless" (insn: ^C6x_Instruction, odd, even: Packing) -> ^il.Effect {
	return lift_with_both_words(insn, pack_words(odd), pack_words(even))
}

@(private = "file")
average :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	sum := il_add(il_add(il_signed(32, a), il_signed(32, b)), il_u32(1))
	return il_unsigned(width, il_shiftra(sum, il_u32(1)))
}

@(private = "file")
average_truncating :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_unsigned(width, il_shiftra(il_add(il_signed(32, a), il_signed(32, b)), il_u32(1)))
}

@(private = "file")
average_unsigned :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	sum := il_add(il_add(il_unsigned(16, a), il_unsigned(16, b)), il_u16(1))
	return il_unsigned(width, il_shiftr0(sum, il_u32(1)))
}

@(private = "file")
average_unsigned_truncating :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	return il_unsigned(width, il_shiftr0(il_add(il_unsigned(16, a), il_unsigned(16, b)), il_u32(1)))
}

// The lane of src1 if the compare holds, else the one of src2.
@(private = "file")
select_lane :: proc "contextless" (a, b: ^il.Pure, compare: Compare) -> ^il.Pure {
	selected := il_ite(compare(il_varlp("_lx"), il_varlp("_ly")), il_varlp("_lx"), il_varlp("_ly"))
	return il_let("_lx", a, il_let("_ly", b, selected))
}

// The lane of src2, negated if the one of src1 is negative.
@(private = "file")
apply_sign :: proc "contextless" (a, b: ^il.Pure, width: u32) -> ^il.Pure {
	result := il_ite(il_msb(il_varlp("_lx")), negate_saturating(il_varlp("_ly")), il_varlp("_ly"))
	return il_let("_lx", a, il_let("_ly", b, result))
}

// Both registers of src2 shifted by the count of src1.
@(private = "file")
lift_double_shift :: proc "contextless" (insn: ^C6x_Instruction, shift: Shift, is_halves: bool) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		value := c6x_read_half_pair(&insn.ops[0], u8(i))
		count := c6x_read_word_of(&insn.ops[1])
		if value == nil || count == nil {
			il.rz_il_op_pure_free(value)
			il.rz_il_op_pure_free(count)
			il.rz_il_op_pure_free(words[0])
			return nil
		}
		if is_halves {
			word = shift_halves(value, count, shift)
			continue
		}
		if insn.ops[1].kind == .Reg {
			// the six LSBs of a register count
			count = il_logand(count, il_u32(0x3f))
		}
		word = shift_by(value, count, shift)
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// A compare of the lanes of two pairs into a mask, those of the even registers in its
// low bits.
@(private = "file")
lift_double_compare :: proc "contextless" (
	insn: ^C6x_Instruction,
	width: u32,
	operation: Lane_Operation,
) -> ^il.Effect {
	lanes: [2 * MAX_LANES]^il.Pure
	per_word := 32 / width
	for i in 0 ..< 2 * per_word {
		a, b, ok := c6x_read_half_pairs(insn, u8(i / per_word))
		if !ok {
			return nil // which is found at the first lane
		}
		lane := i % per_word
		lanes[i] = operation(c6x_lane(a, lane, width), c6x_lane(b, lane, width), width)
	}
	return c6x_write_word(&insn.ops[2], il_unsigned(32, c6x_join(..lanes[:2 * per_word])))
}

// Write a pair computed from the word of src2, given to widen once for each register.
@(private = "file")
lift_widening :: proc "contextless" (
	insn: ^C6x_Instruction,
	widen: proc "contextless" (value: ^il.Pure, id: C6x_Instruction_Id, is_odd: bool) -> ^il.Pure,
) -> ^il.Effect {
	even := c6x_read_word_of(&insn.ops[0])
	if even == nil {
		return nil
	}
	odd := c6x_read_word_of(&insn.ops[0])
	return c6x_write_halves(&insn.ops[1], widen(odd, insn.id, true), widen(even, insn.id, false))
}

@(private = "file")
widen_bytes :: proc "contextless" (value: ^il.Pure, id: C6x_Instruction_Id, is_odd: bool) -> ^il.Pure {
	first := u32(is_odd ? 2 : 0)
	high := il_unsigned(16, lane_of("_u", first + 1, 8))
	low := il_unsigned(16, lane_of("_u", first, 8))
	return il_let("_u", value, il_append(high, low))
}

@(private = "file")
widen_half :: proc "contextless" (value: ^il.Pure, id: C6x_Instruction_Id, is_odd: bool) -> ^il.Pure {
	return c6x_extend(32, c6x_lane(value, u32(is_odd), 16), id == .Unpkh2)
}

@(private = "file")
widen_bits :: proc "contextless" (value: ^il.Pure, id: C6x_Instruction_Id, is_odd: bool) -> ^il.Pure {
	if id == .Dxpnd2 {
		return expand_bits(value, is_odd ? 2 : 0, 16)
	}
	return expand_bits(value, is_odd ? 4 : 0, 8)
}

@(private = "file")
add_words :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return il_add(a, b)
}

@(private = "file")
subtract_words :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return il_sub(a, b)
}

@(private = "file")
add_words_saturating :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return c6x_saturate32(il_add(il_signed(64, a), il_signed(64, b)))
}

@(private = "file")
subtract_words_saturating :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return c6x_saturate32(il_sub(il_signed(64, a), il_signed(64, b)))
}

// The forms with a result in a register pair.
c6x_lift_double_word :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	case .Addsub:
		sum := il_add(il_varlp("_a"), il_varlp("_b"))
		return lift_dual(insn, il_append(sum, il_sub(il_varlp("_a"), il_varlp("_b"))))
	case .Saddsub:
		sum := add_words_saturating(il_varlp("_a"), il_varlp("_b"))
		difference := subtract_words_saturating(il_varlp("_a"), il_varlp("_b"))
		return lift_dual(insn, il_append(sum, difference))
	case .Addsub2:
		return lift_dual(insn, il_append(combine_halves_of(add_lanes), combine_halves_of(subtract_lanes)))
	case .Saddsub2:
		return lift_dual(insn, il_append(combine_halves_of(add_saturating), combine_halves_of(subtract_saturating)))
	case .Dmv, .Dmvd:
		// the longer latency of DMVD is timing, no data flow
		return c6x_write_halves(&insn.ops[2], c6x_read_word_of(&insn.ops[0]), c6x_read_word_of(&insn.ops[1]))
	case .Dpack2, .Dpackx2:
		a0, b0, ok := c6x_read_words(insn)
		if !ok {
			return nil
		}
		a1, b1, _ := c6x_read_words(insn)
		if insn.id == .Dpack2 {
			return c6x_write_halves(&insn.ops[2], pack_halves(a1, b1, 1, 1), pack_halves(a0, b0, 0, 0))
		}
		return c6x_write_halves(&insn.ops[2], pack_halves(b1, a1, 0, 1), pack_halves(a0, b0, 0, 1))
	case .Shfl3:
		return lift_dual(insn, interleave_three())
	case .Dadd:
		return lift_both_words(insn, add_words)
	case .Dsub:
		return lift_both_words(insn, subtract_words)
	case .Dsadd:
		return lift_both_words(insn, add_words_saturating)
	case .Dssub:
		return lift_both_words(insn, subtract_words_saturating)
	case .Dadd2:
		return lift_double_lanes(insn, 16, add_lanes)
	case .Dsub2:
		return lift_double_lanes(insn, 16, subtract_lanes)
	case .Dsadd2:
		return lift_double_lanes(insn, 16, add_saturating)
	case .Dssub2:
		return lift_double_lanes(insn, 16, subtract_saturating)
	case .Dapys2:
		return lift_double_lanes(insn, 16, apply_sign)
	case .Dmax2:
		return lift_double_lanes(insn, 16, proc "contextless" (a, b: ^il.Pure, _: u32) -> ^il.Pure {
			return select_lane(a, b, il_sge)
		})
	case .Dmin2:
		return lift_double_lanes(insn, 16, proc "contextless" (a, b: ^il.Pure, _: u32) -> ^il.Pure {
			return select_lane(a, b, il_sle)
		})
	case .Dmaxu4:
		return lift_double_lanes(insn, 8, proc "contextless" (a, b: ^il.Pure, _: u32) -> ^il.Pure {
			return select_lane(a, b, il_uge)
		})
	case .Dminu4:
		return lift_double_lanes(insn, 8, proc "contextless" (a, b: ^il.Pure, _: u32) -> ^il.Pure {
			return select_lane(a, b, il_ule)
		})
	case .Davg2:
		return lift_double_lanes(insn, 16, average)
	case .Davgnr2:
		return lift_double_lanes(insn, 16, average_truncating)
	case .Davgu4:
		return lift_double_lanes(insn, 8, average_unsigned)
	case .Davgnru4:
		return lift_double_lanes(insn, 8, average_unsigned_truncating)
	case .Dpackl2:
		return lift_double_pack(insn, .Low, .Low)
	case .Dpackh2:
		return lift_double_pack(insn, .High, .High)
	case .Dpackhl2:
		return lift_double_pack(insn, .High_Low, .High_Low)
	case .Dpacklh2:
		return lift_double_pack(insn, .Low_High, .Low_High)
	case .Dpackh4:
		return lift_double_pack(insn, .High_Bytes, .High_Bytes)
	case .Dpackl4:
		return lift_double_pack(insn, .Low_Bytes, .Low_Bytes)
	case .Dpacklh4:
		return lift_double_pack(insn, .High_Bytes, .Low_Bytes)
	case .Dspacku4:
		return lift_double_pack(insn, .Saturated_Bytes, .Saturated_Bytes)
	case .Dshl:
		return lift_double_shift(insn, .Left, is_halves = false)
	case .Dshr:
		return lift_double_shift(insn, .Right_Signed, is_halves = false)
	case .Dshru:
		return lift_double_shift(insn, .Right, is_halves = false)
	case .Dshl2:
		return lift_double_shift(insn, .Left, is_halves = true)
	case .Dshr2:
		return lift_double_shift(insn, .Right_Signed, is_halves = true)
	case .Dshru2:
		return lift_double_shift(insn, .Right, is_halves = true)
	case .Dcmpeq2:
		return lift_double_compare(insn, 16, is_equal)
	case .Dcmpgt2:
		return lift_double_compare(insn, 16, is_greater)
	case .Dcmpeq4:
		return lift_double_compare(insn, 8, is_equal)
	case .Dcmpgtu4:
		return lift_double_compare(insn, 8, is_greater_unsigned)
	case .Dcrot90, .Dcrot270:
		even := c6x_read_half_pair(&insn.ops[0], 0)
		if even == nil {
			return nil
		}
		by_90 := insn.id == .Dcrot90
		odd := rotate_complex(c6x_read_half_pair(&insn.ops[0], 1), by_90)
		return c6x_write_halves(&insn.ops[1], odd, rotate_complex(even, by_90))
	case .Unpkbu4:
		return lift_widening(insn, widen_bytes)
	case .Unpkh2, .Unpkhu2:
		return lift_widening(insn, widen_half)
	case .Dxpnd2, .Dxpnd4:
		return lift_widening(insn, widen_bits)
	}
	return nil
}
