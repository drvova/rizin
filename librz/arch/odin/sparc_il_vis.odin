// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the visual instruction set (VIS) of SPARC, whose instructions mostly work
// on the partitions of the float registers.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
Binary_Operation :: proc "c" (a, b: ^il.Pure) -> ^il.Pure

@(private = "file")
Shift_Operation :: proc "c" (fill, value, distance: ^il.Pure) -> ^il.Pure

// Shifts a local variable right by a constant distance.
@(private = "file")
shifted_right :: #force_inline proc "contextless" (name: cstring, distance: u32) -> ^il.Pure {
	return il_shiftr0(il_varl(name), il_u8(u64(distance)))
}

// The product of a local variable of 8 bits and a constant.
@(private = "file")
scaled :: #force_inline proc "contextless" (name: cstring, factor: u64) -> ^il.Pure {
	return il_mul(il_varl(name), il_u8(factor))
}

// The same with the constant as the first operand.
@(private = "file")
scaled_reversed :: #force_inline proc "contextless" (factor: u64, name: cstring) -> ^il.Pure {
	return il_mul(il_u8(factor), il_varl(name))
}

// Adds a value to the local variable res, which has the same width.
@(private = "file")
insert :: #force_inline proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	return il_setl("res", il_logor(il_varl("res"), value))
}

// Executes the steps while the local variable of 8 bits is less than count. The last
// step increments it.
@(private = "file")
loop :: #force_inline proc "contextless" (name: cstring, count: u64, steps: ..^il.Effect) -> ^il.Effect {
	return il_repeat(il_ult(il_varl(name), il_u8(count)), il_seq(..steps))
}

// Sets a local variable to the bits of a float operand.
@(private = "file")
set_from_float :: proc "contextless" (l: ^Sparc_Lifter, name: cstring, operand: u8, width: u32) -> ^il.Effect {
	return il_setl(name, il_f2bv(sparc_float_operand(l, operand, width)))
}

// Writes a local variable to the float registers of an operand.
@(private = "file")
write_float :: proc "contextless" (l: ^Sparc_Lifter, operand: u8, name: cstring, width: u32) -> ^il.Effect {
	return sparc_set_float_bits(l, l.operands[operand].reg, il_varl(name), width)
}

sparc_lift_expand :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	source := il_unsigned(64, il_f2bv(sparc_float_operand(l, 0, 32)))
	result := il_seq(il_setl("res", il_u64(0)), il_setl("rs2", source))
	for i in u32(0) ..< 4 {
		byte_value := il_logand(shifted_right("rs2", 8 * i), il_u64(0xff))
		result = il_seq(result, insert(il_shiftl0(byte_value, il_u8(u64(16 * i + 4)))))
	}
	return il_seq(result, write_float(l, 1, "res", 64))
}

sparc_lift_merge :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	result := il_seq(
		il_setl("res", il_u64(0)),
		il_setl("rs1", il_unsigned(64, il_f2bv(sparc_float_operand(l, 0, 32)))),
		il_setl("rs2", il_unsigned(64, il_f2bv(sparc_float_operand(l, 1, 32)))),
	)
	for i in u32(0) ..< 4 {
		upper := il_shiftl0(il_logand(shifted_right("rs1", 8 * i), il_u64(0xff)), il_u8(u64(16 * i + 8)))
		lower := il_shiftl0(il_logand(shifted_right("rs2", 8 * i), il_u64(0xff)), il_u8(u64(16 * i)))
		merged := il_setl("res", il_logor(il_logor(il_varl("res"), upper), lower))
		result = il_seq(result, merged)
	}
	return il_seq(result, write_float(l, 2, "res", 64))
}

// Rounds the 24 bit product of a partition to its upper 16 bits.
@(private = "file")
rounded_product :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return il_unsigned(64, il_shiftra(il_add(il_mul(a, b), il_u32(0x80)), il_u8(8)))
}

// Multiplies the four bytes of the first operand with the four partitions of the
// second one.
sparc_lift_multiply_8x16 :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	result := il_seq(
		il_setl("res", il_u64(0)),
		set_from_float(l, "rs1", 0, 32),
		set_from_float(l, "rs2", 1, 64),
	)
	for i in u32(0) ..< 4 {
		a := il_unsigned(32, il_unsigned(8, shifted_right("rs1", 8 * i)))
		b := il_signed(32, il_signed(16, shifted_right("rs2", 16 * i)))
		deposit := il_deposit64(il_varl("res"), il_u8(u64(16 * i)), il_u32(16), il_varl("m"))
		result = il_seq(result, il_setl("m", rounded_product(a, b)), il_setl("res", deposit))
	}
	return il_seq(result, write_float(l, 2, "res", 64))
}

// FMUL8x16AU and FMUL8x16AL multiply with the upper or the lower half of the second
// operand.
sparc_lift_multiply_8x16_half :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	half := il_f2bv(sparc_float_operand(l, 1, 32))
	if l.id == cs.SPARC_INS_FMUL8X16AU {
		half = il_shiftr0(half, il_u8(16))
	}
	a := il_logand(il_u32(0xff), il_shiftr0(il_varl("rs1"), scaled_reversed(8, "i")))
	return il_seq(
		il_setl("i", il_u8(0)),
		il_setl("res", il_u64(0)),
		il_setl("rs1", il_unsigned(32, il_f2bv(sparc_float_operand(l, 0, 32)))),
		il_setl("rs2", il_signed(32, il_signed(16, half))),
		loop(
			"i",
			4,
			il_setl("m", rounded_product(a, il_varl("rs2"))),
			il_setl("res", il_deposit64(il_varl("res"), scaled_reversed(16, "i"), il_u32(16), il_varl("m"))),
			sparc_increment("i"),
		),
		write_float(l, 2, "res", 64),
	)
}

// The upper byte (SU) or the lower byte (UL) of the partitions is multiplied with the
// partitions of the second operand. FMULD8 keeps the products with 32 bits.
sparc_lift_multiply_byte :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	partition := il_signed(32, il_signed(16, il_shiftr0(il_varl("rs2"), scaled_reversed(16, "i"))))
	upper :: proc "contextless" () -> ^il.Pure {
		distance := il_add(il_u8(8), scaled_reversed(16, "i"))
		return il_signed(32, il_signed(8, il_shiftr0(il_varl("rs1"), distance)))
	}
	lower :: proc "contextless" (width: u32) -> ^il.Pure {
		return il_logand(il_un(width, 0xff), il_shiftr0(il_varl("rs1"), scaled_reversed(16, "i")))
	}
	product: ^il.Pure
	source_width: u32 = 64
	switch l.id {
	case cs.SPARC_INS_FMUL8SUX16:
		product = rounded_product(upper(), partition)
	case cs.SPARC_INS_FMUL8ULX16:
		full := il_signed(32, il_mul(il_unsigned(32, lower(64)), partition))
		product = il_unsigned(64, il_shiftra(il_add(full, il_u32(0x8000)), il_u8(16)))
	case cs.SPARC_INS_FMULD8SUX16:
		product = il_shiftl0(il_mul(upper(), partition), il_u8(8))
		source_width = 32
	case cs.SPARC_INS_FMULD8ULX16:
		product = il_mul(lower(32), partition)
		source_width = 32
	}
	deposit: ^il.Pure
	if source_width == 64 {
		deposit = il_deposit64(il_varl("res"), scaled_reversed(16, "i"), il_u32(16), il_varl("m"))
	} else {
		deposit = il_deposit64(il_varl("res"), scaled_reversed(32, "i"), il_u32(32), il_unsigned(64, il_varl("m")))
	}
	return il_seq(
		il_setl("i", il_u8(0)),
		il_setl("res", il_u64(0)),
		set_from_float(l, "rs1", 0, source_width),
		set_from_float(l, "rs2", 1, source_width),
		loop("i", u64(source_width / 16), il_setl("m", product), il_setl("res", deposit), sparc_increment("i")),
		write_float(l, 2, "res", 64),
	)
}

// FPADD and FPSUB.
sparc_lift_partitioned_add :: proc "contextless" (l: ^Sparc_Lifter, width, part_width: u32) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	calculate: Binary_Operation = il_add
	switch l.id {
	case cs.SPARC_INS_FPSUB16, cs.SPARC_INS_FPSUB16S, cs.SPARC_INS_FPSUB32, cs.SPARC_INS_FPSUB32S:
		calculate = il_sub
	}
	result := il_seq(
		il_setl("res", il_un(width, 0)),
		set_from_float(l, "rs1", 0, width),
		set_from_float(l, "rs2", 1, width),
	)
	for distance: u32 = 0; distance < width; distance += part_width {
		sum := calculate(shifted_right("rs1", distance), shifted_right("rs2", distance))
		part := il_unsigned(width, il_unsigned(part_width, sum))
		result = il_seq(result, insert(il_shiftl0(part, il_u8(u64(distance)))))
	}
	return il_seq(result, write_float(l, 2, "res", width))
}

// The partitioned compares set a bit of an integer register for each partition.
sparc_lift_partitioned_compare :: proc "contextless" (
	l: ^Sparc_Lifter,
	compare: Binary_Operation,
	part_width: u32,
) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	result := il_setl("res", sparc_constant(l, 0))
	for i in 0 ..< 64 / part_width {
		left := il_unsigned(part_width, shifted_right("left", i * part_width))
		right := il_unsigned(part_width, shifted_right("right", i * part_width))
		bit := il_ite(compare(left, right), sparc_constant(l, 1 << i), sparc_constant(l, 0))
		result = il_seq(result, insert(bit))
	}
	return il_seq(
		set_from_float(l, "left", 0, 64),
		set_from_float(l, "right", 1, 64),
		result,
		sparc_set_operand(l, 2, il_varl("res")),
	)
}

// FSLL, FSRL, FSRA and FSLAS.
sparc_lift_partitioned_shift :: proc "contextless" (l: ^Sparc_Lifter, part_width: u32) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	distance_width: u32 = 4 if part_width == 16 else 5
	smallest := u64(1) << (part_width - 1)
	result := il_seq(
		il_seq(
			il_setl("res", il_u64(0)),
			set_from_float(l, "rs1", 0, 64),
			set_from_float(l, "rs2", 1, 64),
		),
		il_setl("sat_min", il_un(part_width, smallest)),
		il_setl("sat_max", il_un(part_width, smallest - 1)),
	)
	for i in 0 ..< 64 / part_width {
		part := il_unsigned(part_width, shifted_right("rs1", i * part_width))
		distance := il_unsigned(distance_width, shifted_right("rs2", i * part_width))
		shifted: ^il.Pure
		switch l.id {
		case cs.SPARC_INS_FSLL16, cs.SPARC_INS_FSLL32:
			shifted = il_shiftl0(part, distance)
		case cs.SPARC_INS_FSRL16, cs.SPARC_INS_FSRL32:
			shifted = il_shiftr0(part, distance)
		case cs.SPARC_INS_FSRA16, cs.SPARC_INS_FSRA32:
			shifted = il_shiftra(part, distance)
		case:
			// The value is saturated if it doesn't fit into the partition.
			low := il_signed(2 * part_width, il_unsigned(part_width, il_varl("shft_res")))
			limit := il_ite(il_msb(il_varl("part")), il_varl("sat_min"), il_varl("sat_max"))
			fits := il_eq(il_varl("shft_res"), low)
			result = il_seq(
				result,
				il_setl("part", il_signed(2 * part_width, part)),
				il_setl("shft_res", il_shiftl0(il_varl("part"), distance)),
				il_setl("new_part", il_ite(fits, il_unsigned(part_width, il_varl("shft_res")), limit)),
			)
			shifted = il_varl("new_part")
		}
		result = il_seq(result, insert(il_shiftl0(il_unsigned(64, shifted), il_u8(u64(i * part_width)))))
	}
	return il_seq(result, write_float(l, 2, "res", 64))
}

// The local variable shft_amt gets the index of the partition with an edge. Then the
// mask for the edge is a constant which is shifted by it.
@(private = "file")
set_edge_mask :: proc "contextless" (l: ^Sparc_Lifter, is_left: bool, part_width: u32, is_little: bool) -> ^il.Effect {
	count := 64 / part_width
	index_bit: u64 = 0 if count == 8 else (1 if count == 4 else 2)
	address_name: cstring = "rs1" if is_left else "rs2"
	index := il_logand(sparc_constant(l, 7 &~ (1 << index_bit - 1)), il_varl(address_name))
	if index_bit != 0 {
		index = il_shiftr0(index, il_u8(index_bit))
	}
	mask := u64(1) << count - 1
	if !is_left {
		mask = 1 if is_little else 1 << (count - 1)
	}
	shift: Shift_Operation = il_shiftl if is_little else il_shiftr
	fill := il_false() if is_left else il_true()
	shifted := shift(fill, il_un(count, mask), il_varl("shft_amt"))
	return il_seq(
		il_seq(il_setl(address_name, sparc_operand(l, 0 if is_left else 1)), il_setl("shft_amt", index)),
		il_setl("lmask" if is_left else "rmask", sparc_unsigned(l, shifted)),
	)
}

// The EDGE instructions return which partitions between two addresses have to be
// written.
sparc_lift_edge :: proc "contextless" (l: ^Sparc_Lifter, part_width: u32) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	is_little, sets_flags: bool
	switch l.id {
	case cs.SPARC_INS_EDGE8L, cs.SPARC_INS_EDGE16L, cs.SPARC_INS_EDGE32L:
		is_little, sets_flags = true, true
	case cs.SPARC_INS_EDGE8LN, cs.SPARC_INS_EDGE16LN, cs.SPARC_INS_EDGE32LN:
		is_little = true
	case cs.SPARC_INS_EDGE8, cs.SPARC_INS_EDGE16, cs.SPARC_INS_EDGE32:
		sets_flags = true
	}
	is_same_block := il_eq(shifted_right("rs1", 3), shifted_right("rs2", 3))
	edge := il_seq(
		set_edge_mask(l, true, part_width, is_little),
		set_edge_mask(l, false, part_width, is_little),
		il_branch(
			is_same_block,
			sparc_set_operand(l, 2, il_logand(il_varl("rmask"), il_varl("lmask"))),
			sparc_set_operand(l, 2, il_varl("lmask")),
		),
	)
	if !sets_flags {
		return edge
	}
	return il_seq(edge, sparc_operation_with_flags(.Sub, il_varl("rs1"), il_varl("rs2")))
}

// ALIGNADDR and ALIGNADDRL.
sparc_lift_align_address :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	ALIGNED: u64 : 0xfffffffffffffff8
	offset := il_logand(il_varl("addr"), il_u64(7))
	if l.id == cs.SPARC_INS_ALIGNADDRL {
		offset = il_logand(il_neg(offset), il_u64(7))
	}
	return il_seq(
		il_setl("addr", sparc_to_64(l, il_add(sparc_operand(l, 0), sparc_operand(l, 1)))),
		il_setg("gsr", il_logor(il_logand(il_varg("gsr"), il_u64(ALIGNED)), offset)),
		sparc_set_operand(l, 2, sparc_from_64(l, il_logand(il_varl("addr"), il_u64(ALIGNED)))),
	)
}

// Appends the bits of the two float operands.
@(private = "file")
set_from_two_floats :: proc "contextless" (l: ^Sparc_Lifter, name: cstring) -> ^il.Effect {
	upper := il_f2bv(sparc_float_operand(l, 0, 64))
	lower := il_f2bv(sparc_float_operand(l, 1, 64))
	return il_setl(name, il_append(upper, lower))
}

sparc_lift_align_data :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	skipped := il_unsigned(8, il_unsigned(3, il_varg("gsr")))
	distance := il_mul(il_sub(il_u8(8), skipped), il_u8(8))
	data := il_unsigned(64, il_shiftr0(il_varl("data"), distance))
	return il_seq(set_from_two_floats(l, "data"), sparc_set_float_bits(l, l.operands[2].reg, data, 64))
}

// PDIST adds the differences of the bytes to the destination. PDISTN writes them to
// an integer register.
sparc_lift_pixel_distance :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	byte_of :: proc "contextless" (name: cstring) -> ^il.Pure {
		return il_logand(il_u64(0xff), il_shiftr0(il_varl(name), scaled_reversed(8, "c")))
	}
	is_accumulating := l.id == cs.SPARC_INS_PDIST
	set_result: ^il.Effect
	if is_accumulating {
		set_result = write_float(l, 2, "dst", 64)
	} else {
		set_result = sparc_set_operand(l, 2, sparc_from_64(l, il_varl("dst")))
	}
	distance := il_ite(il_slt(il_varl("sub"), il_u64(0)), il_neg(il_varl("sub")), il_varl("sub"))
	return il_seq(
		set_from_float(l, "dst", 2, 64) if is_accumulating else il_setl("dst", il_u64(0)),
		il_setl("c", il_u8(0)),
		set_from_float(l, "rs1", 0, 64),
		set_from_float(l, "rs2", 1, 64),
		loop(
			"c",
			8,
			il_setl("sub", il_sub(byte_of("rs1"), byte_of("rs2"))),
			il_setl("dst", il_add(il_varl("dst"), distance)),
			sparc_increment("c"),
		),
		set_result,
	)
}

// Sets the mask for BSHUFFLE, the upper half of the GSR.
sparc_lift_set_byte_mask :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	rest := il_logand(il_varg("gsr"), il_u64(0xffffffff))
	return il_seq(
		il_setl("res", sparc_to_64(l, il_add(sparc_operand(l, 0), sparc_operand(l, 1)))),
		sparc_set_operand(l, 2, sparc_from_64(l, il_varl("res"))),
		il_setg("gsr", il_logor(rest, il_shiftl0(il_varl("res"), il_u8(32)))),
	)
}

// The bytes are counted from the most significant one.
sparc_lift_shuffle :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	index := il_logand(il_u64(0xf), il_shiftr0(il_varl("mask"), il_sub(il_u8(28), scaled("i", 4))))
	source := il_shiftr0(il_varl("src"), il_sub(il_u8(120), scaled("src_byte_idx", 8)))
	position := il_sub(il_u8(56), scaled("i", 8))
	deposit := il_deposit64(il_varl("dst"), position, il_u32(8), il_unsigned(64, il_varl("src_byte")))
	return il_seq(
		il_setl("dst", il_u64(0)),
		il_setl("mask", il_shiftr0(il_varg("gsr"), il_u8(32))),
		il_setl("i", il_u8(0)),
		set_from_two_floats(l, "src"),
		loop(
			"i",
			8,
			il_setl("src_byte_idx", il_unsigned(8, index)),
			il_setl("src_byte", il_unsigned(8, source)),
			il_setl("dst", deposit),
			sparc_increment("i"),
		),
		write_float(l, 2, "dst", 64),
	)
}

// FMEAN16 and FCHKSM16 combine the four partitions of the operands.
@(private = "file")
combine_partitions :: proc "contextless" (
	l: ^Sparc_Lifter,
	extend: proc "c" (bits: u32, value: ^il.Pure) -> ^il.Pure,
	result: cstring,
	combine: ^il.Effect,
) -> ^il.Effect {
	set_operands := il_seq(
		il_setl("op1", extend(16, il_shiftr0(il_varl("rs1"), scaled("c", 16)))),
		il_setl("op2", extend(16, il_shiftr0(il_varl("rs2"), scaled("c", 16)))),
	)
	write_partition := insert(il_shiftl0(il_unsigned(64, il_varl(result)), scaled("c", 16)))
	return il_seq(
		il_setl("res", il_u64(0)),
		il_setl("c", il_u8(0)),
		set_from_float(l, "rs1", 0, 64),
		set_from_float(l, "rs2", 1, 64),
		loop("c", 4, set_operands, combine, write_partition, sparc_increment("c")),
		write_float(l, 2, "res", 64),
	)
}

sparc_lift_mean :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	sum := il_add(il_signed(17, il_varl("op1")), il_signed(17, il_varl("op2")))
	mean := il_unsigned(16, il_shiftr0(il_add(sum, il_un(17, 1)), il_u8(1)))
	return combine_partitions(l, il_signed, "part_res", il_setl("part_res", mean))
}

// The carry of the ones' complement sum is added again.
sparc_lift_checksum :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	sum := il_add(il_unsigned(17, il_varl("op1")), il_unsigned(17, il_varl("op2")))
	with_carry := il_unsigned(16, il_add(il_varl("interm_sum"), il_un(17, 1)))
	without_carry := il_unsigned(16, il_varl("interm_sum"))
	combine := il_seq(
		il_setl("interm_sum", sum),
		il_setl("sum", il_ite(il_msb(il_varl("interm_sum")), with_carry, without_carry)),
	)
	return combine_partitions(l, il_unsigned, "sum", combine)
}

// The scale factor in the GSR.
@(private = "file")
set_scale :: proc "contextless" (width: u32) -> ^il.Effect {
	return il_setl("scale", il_unsigned(8, il_unsigned(width, il_shiftr0(il_varg("gsr"), il_u8(3)))))
}

// Replaces a local variable by the nearest value between two limits.
@(private = "file")
clip :: proc "contextless" (
	name: cstring,
	smallest, largest: i64,
	width: u32,
	is_greater: Binary_Operation,
) -> ^il.Pure {
	upper := il_ite(is_greater(il_varl(name), il_sn(width, largest)), il_sn(width, largest), il_varl(name))
	return il_ite(il_slt(il_varl(name), il_sn(width, smallest)), il_sn(width, smallest), upper)
}

// Sets the local variable part to a partition of the second operand.
@(private = "file")
set_part :: proc "contextless" (width: u32) -> ^il.Effect {
	return il_setl("part", il_signed(width, il_shiftr0(il_varl("rs2"), scaled("c", u64(width)))))
}

// Scales the local variable part, with twice its width.
@(private = "file")
scaled_part :: proc "contextless" (width: u32, fraction: u64) -> ^il.Pure {
	return il_shiftra(il_shiftl0(il_signed(2 * width, il_varl("part")), il_varl("scale")), il_u8(fraction))
}

sparc_lift_pack_16 :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	clipped := il_logand(clip("scaled_part", 0, 255, 32, il_sgt), il_u32(0xff))
	return il_seq(
		il_setl("res", il_u32(0)),
		il_setl("c", il_u8(0)),
		// FPACK16 ignores the upper bit of the scale factor.
		set_scale(4),
		set_from_float(l, "rs2", 0, 64),
		loop(
			"c",
			4,
			set_part(16),
			il_setl("scaled_part", scaled_part(16, 7)),
			il_setl("truncated", clipped),
			il_setl("res", il_deposit32(il_varl("res"), scaled("c", 8), il_u32(8), il_varl("truncated"))),
			sparc_increment("c"),
		),
		write_float(l, 1, "res", 32),
	)
}

sparc_lift_pack_32 :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	clipped := il_logand(clip("scaled_part", 0, 255, 64, il_ugt), il_u64(0xff))
	shifted := il_extract64(il_varl("rs1"), scaled("c", 32), il_u32(24))
	insert_shifted := il_deposit64(il_varl("res"), il_add(scaled("c", 32), il_u8(8)), il_u32(24), shifted)
	return il_seq(
		il_setl("res", il_u64(0)),
		il_setl("c", il_u8(0)),
		set_scale(5),
		set_from_float(l, "rs1", 0, 64),
		set_from_float(l, "rs2", 1, 64),
		loop(
			"c",
			2,
			set_part(32),
			il_setl("scaled_part", scaled_part(32, 23)),
			il_setl("truncated", clipped),
			il_setl("res", il_deposit64(il_varl("res"), scaled("c", 32), il_u32(8), il_varl("truncated"))),
			il_setl("res", insert_shifted),
			sparc_increment("c"),
		),
		write_float(l, 2, "res", 64),
	)
}

sparc_lift_pack_fix :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	if l.op_count < 2 {
		return nil
	}
	clipped := il_logand(clip("scaled_signed_part", i64(min(i16)), i64(max(i16)), 64, il_sgt), il_u64(0xffff))
	return il_seq(
		il_setl("res", il_u32(0)),
		il_setl("c", il_u8(0)),
		set_scale(5),
		set_from_float(l, "rs2", 0, 64),
		loop(
			"c",
			2,
			set_part(32),
			il_setl("scaled_signed_part", scaled_part(32, 16)),
			il_setl("truncated", il_unsigned(32, clipped)),
			il_setl("res", il_deposit32(il_varl("res"), scaled("c", 16), il_u32(16), il_varl("truncated"))),
			sparc_increment("c"),
		),
		write_float(l, 1, "res", 32),
	)
}

// A field of a fixed point coordinate and its place in the blocked address.
@(private = "file")
Coordinate_Field :: struct {
	target, source, width: u8,
}

@(rodata, private = "file")
COORDINATE_FIELDS := [?]Coordinate_Field {
	// The lower bits of the integer parts of X, Y and Z
	{0, 11, 2},
	{2, 33, 2},
	{4, 55, 1},
	// The middle bits
	{5, 13, 4},
	{9, 35, 4},
	{13, 56, 4},
}

// ARRAY8, ARRAY16 and ARRAY32 convert three-dimensional coordinates to an address.
sparc_lift_array :: proc "contextless" (l: ^Sparc_Lifter, shift: u64) -> ^il.Effect {
	if l.op_count < 3 {
		return nil
	}
	copy_field :: proc "contextless" (target, source, width: ^il.Pure) -> ^il.Effect {
		field := il_extract64(il_varl("src"), source, il_dup(width))
		return il_setl("res", il_deposit64(il_varl("res"), target, width, field))
	}
	// The size n of the array decides how many upper bits of X and Y exist.
	copy_upper :: proc "contextless" (target: ^il.Pure, source: u64) -> ^il.Effect {
		field := il_extract64(il_varl("src"), il_u8(source), il_varlp("len"))
		value := il_deposit64(il_varl("res"), target, il_varlp("len"), field)
		return il_setl("res", il_let("len", il_unsigned(32, il_varl("n")), value))
	}
	steps: [len(COORDINATE_FIELDS) + 3]^il.Effect
	for field, i in COORDINATE_FIELDS {
		steps[i] = copy_field(il_u8(u64(field.target)), il_u8(u64(field.source)), il_u32(u64(field.width)))
	}
	upper_steps := steps[len(COORDINATE_FIELDS):]
	upper_steps[0] = copy_field(il_add(il_u8(17), scaled_reversed(2, "n")), il_u8(60), il_u32(4))
	upper_steps[1] = il_branch(
		il_is_zero(il_varl("n")),
		il_empty(),
		il_seq(copy_upper(il_u8(17), 17), copy_upper(il_add(il_u8(17), il_varl("n")), 39)),
	)
	upper_steps[2] = il_setl("res", il_shiftl0(il_varl("res"), il_varl("shft")))
	return il_seq(
		il_setl("res", il_u64(0)),
		il_setl("src", sparc_to_64(l, sparc_operand(l, 0))),
		il_setl("n", il_unsigned(8, sparc_operand(l, 1))),
		il_setl("shft", il_u8(shift)),
		il_seq(..steps[:]),
		sparc_set_operand(l, 2, sparc_from_64(l, il_varl("res"))),
	)
}

// CMASK sets the mask for BSHUFFLE from the result of a partitioned compare. A
// partition is taken from the first operand of BSHUFFLE if its bit is set, otherwise
// from the second one.
sparc_lift_compare_mask :: proc "contextless" (l: ^Sparc_Lifter, count: u32) -> ^il.Effect {
	if l.op_count < 1 {
		return nil
	}
	// Bytes of a partition, each one has an index of 4 bits in the mask
	size := 8 / count
	result := il_seq(il_setl("rs2", sparc_operand(l, 0)), il_setl("mask", il_u32(0)))
	for i in 0 ..< count {
		indexes: [2]u64
		for byte_index in 8 - (i + 1) * size ..< 8 - i * size {
			indexes[0] = indexes[0] << 4 | u64(byte_index + 8)
			indexes[1] = indexes[1] << 4 | u64(byte_index)
		}
		selected := il_ite(sparc_bit(i, il_varl("rs2")), il_u32(indexes[1]), il_u32(indexes[0]))
		part := il_shiftl0(selected, il_u8(u64(i * size * 4)))
		result = il_seq(result, il_setl("mask", il_logor(il_varl("mask"), part)))
	}
	return il_seq(
		result,
		il_setg("gsr", il_logand(il_varg("gsr"), il_u64(0xffffffff))),
		il_setg("gsr", il_logor(il_varg("gsr"), il_append(il_varl("mask"), il_u32(0)))),
	)
}
