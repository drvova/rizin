// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of additions, comparisons, logical operations, shifts and moves of TriCore.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(private = "file")
MAX_LANES :: 4

// Local variables with the exact results of the lanes.
@(rodata, private = "file")
LANE_NAMES := [MAX_LANES]cstring{"r0", "r1", "r2", "r3"}

// The packed bytes, half-words or words of a result, or the whole result.
Tricore_Lanes :: struct {
	count:       u32,
	bits:        u32,
	// Bits of the local variables, enough for the exact result
	wide:        u32,
	// The range of the lanes is that of signed numbers
	is_signed:   bool,
	// Limit the result to the range
	saturate:    bool,
	// Keep only the upper half of each lane
	round:       bool,
	// The overflow flag is cleared
	no_overflow: bool,
}

@(private = "file")
word_lane :: proc "contextless" (is_signed, saturate: bool) -> Tricore_Lanes {
	return {
		count = 1,
		bits = TRICORE_WORD_BITS,
		wide = TRICORE_DOUBLE_WORD_BITS,
		is_signed = is_signed,
		saturate = saturate,
	}
}

@(private = "file")
packed_lanes :: proc "contextless" (bits, wide: u32, is_signed: bool) -> Tricore_Lanes {
	return {count = TRICORE_WORD_BITS / bits, bits = bits, wide = wide, is_signed = is_signed}
}

// Returns a lane of a word or double word, which is extended.
tricore_lane_of :: proc "contextless" (lanes: ^Tricore_Lanes, x: ^il.Pure, index: u32) -> ^il.Pure {
	if lanes.count == 1 {
		return tricore_extend(lanes.wide, lanes.is_signed, x)
	}
	shifted := il_shiftr0(x, il_u8(u64(index * lanes.bits))) if index != 0 else x
	return tricore_extend(lanes.wide, lanes.is_signed, il_unsigned(lanes.bits, shifted))
}

tricore_set_lane :: proc "contextless" (index: u32, x: ^il.Pure) -> ^il.Effect {
	return il_setl(LANE_NAMES[index], x)
}

@(private = "file")
lane_low :: proc "contextless" (lanes: ^Tricore_Lanes, index: u32) -> ^il.Pure {
	return il_unsigned(lanes.bits, il_varl(LANE_NAMES[index]))
}

@(private = "file")
lane_saturated :: proc "contextless" (lanes: ^Tricore_Lanes, index: u32) -> ^il.Pure {
	all := max(u64) >> (64 - lanes.bits)
	highest := all >> 1 if lanes.is_signed else all
	lowest := highest + 1 if lanes.is_signed else 0
	limit :: #force_inline proc "contextless" (lanes: ^Tricore_Lanes, x: u64) -> ^il.Pure {
		return tricore_extend(lanes.wide, lanes.is_signed, il_un(lanes.bits, x))
	}
	return il_ite(
		il_sgt(il_varl(LANE_NAMES[index]), limit(lanes, highest)),
		il_un(lanes.bits, highest),
		il_ite(
			il_slt(il_varl(LANE_NAMES[index]), limit(lanes, lowest)),
			il_un(lanes.bits, lowest),
			lane_low(lanes, index),
		),
	)
}

// Returns the results of the lanes in one bit vector.
tricore_join_lanes :: proc "contextless" (lanes: ^Tricore_Lanes) -> ^il.Pure {
	result: ^il.Pure
	for i in 0 ..< lanes.count {
		x := lane_saturated(lanes, i) if lanes.saturate else lane_low(lanes, i)
		if lanes.round {
			x = il_unsigned(lanes.bits / 2, il_shiftr0(x, il_u8(u64(lanes.bits / 2))))
		}
		result = il_append(x, result) if result != nil else x
	}
	return result
}

// Sets the status flags from the local variables with the results of the lanes.
tricore_set_lanes_status :: proc "contextless" (lanes: ^Tricore_Lanes, carry: ^il.Pure) -> ^il.Effect {
	overflow, advanced: ^il.Pure
	for i in 0 ..< lanes.count {
		if !lanes.no_overflow {
			wrapped := tricore_extend(lanes.wide, lanes.is_signed, lane_low(lanes, i))
			x := il_ne(il_varl(LANE_NAMES[i]), wrapped)
			overflow = il_or(overflow, x) if overflow != nil else x
		}
		x := il_msb(il_logxor(lane_low(lanes, i), il_shiftl0(lane_low(lanes, i), il_u8(1))))
		advanced = il_or(advanced, x) if advanced != nil else x
	}
	return tricore_set_status(carry, overflow, advanced)
}

// Sets the status flags and the first operand from the local variables with the
// results of the lanes.
tricore_finish_lanes :: proc "contextless" (
	l: ^Tricore_Lifter,
	lanes: ^Tricore_Lanes,
	carry: ^il.Pure = nil,
) -> ^il.Effect {
	return il_seq(tricore_set_lanes_status(lanes, carry), tricore_write(l, 0, tricore_join_lanes(lanes)))
}

@(private = "file")
Operation :: enum {
	Add,
	Subtract,
	Reverse_Subtract,
	// Uses only the second value
	Absolute,
	Absolute_Difference,
	Minimum,
	Maximum,
}

// Returns the exact result of an operation with two extended values.
@(private = "file")
calculate :: proc "contextless" (operation: Operation, a, b: ^il.Pure) -> ^il.Pure {
	switch operation {
	case .Add:
		return il_add(a, b)
	case .Subtract:
		return il_sub(a, b)
	case .Reverse_Subtract:
		return il_sub(b, a)
	case .Absolute:
		il.rz_il_op_pure_free(a)
		return il_ite(il_msb(b), il_neg(il_dup(b)), il_dup(b))
	case .Absolute_Difference:
		return il_ite(il_sgt(a, b), il_sub(il_dup(a), il_dup(b)), il_sub(il_dup(b), il_dup(a)))
	case .Minimum:
		return il_ite(il_slt(a, b), il_dup(a), il_dup(b))
	case .Maximum:
		return il_ite(il_sgt(a, b), il_dup(a), il_dup(b))
	}
	return nil
}

// Whether the operands are c, a, b or a, b, of which b can be a constant.
@(private = "file")
has_two_sources :: proc "contextless" (l: ^Tricore_Lifter) -> bool {
	return tricore_operands_are(l, "rrv") || tricore_operands_are(l, "rv")
}

// Returns the index of the first source. It is the destination too if the
// instruction has only two operands.
@(private = "file")
first_source :: proc "contextless" (l: ^Tricore_Lifter) -> int {
	return 1 if len(l.operands) == 3 else 0
}

@(private = "file")
lift_lanes :: proc "contextless" (l: ^Tricore_Lifter, operation: Operation, lanes: Tricore_Lanes) -> ^il.Effect {
	if !has_two_sources(l) {
		return nil
	}
	lanes := lanes
	effect: ^il.Effect
	for i in 0 ..< lanes.count {
		a := tricore_lane_of(&lanes, tricore_value(l, first_source(l)), i)
		b := tricore_lane_of(&lanes, tricore_value(l, first_source(l) + 1), i)
		effect = tricore_then(effect, tricore_set_lane(i, calculate(operation, a, b)))
	}
	return tricore_then(effect, tricore_finish_lanes(l, &lanes))
}

@(private = "file")
lift_word :: proc "contextless" (l: ^Tricore_Lifter, operation: Operation, is_signed, saturate: bool) -> ^il.Effect {
	return lift_lanes(l, operation, word_lane(is_signed, saturate))
}

@(private = "file")
lift_packed :: proc "contextless" (
	l: ^Tricore_Lifter,
	operation: Operation,
	bits: u32,
	is_signed, saturate: bool,
) -> ^il.Effect {
	lanes := packed_lanes(bits, bits * 2, is_signed)
	lanes.saturate = saturate
	return lift_lanes(l, operation, lanes)
}

// `rsub` with one register.
@(private = "file")
lift_negate :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "r") {
		return nil
	}
	lanes := word_lane(true, false)
	return il_seq(
		tricore_set_lane(0, il_neg(tricore_lane_of(&lanes, tricore_value(l, 0), 0))),
		tricore_finish_lanes(l, &lanes),
	)
}

// An addition which sets the carry. A subtraction adds the complement of the second value.
@(private = "file")
lift_add_with_carry :: proc "contextless" (l: ^Tricore_Lifter, subtract, use_carry: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rrv") {
		return nil
	}
	lanes := word_lane(true, false)
	b := il_lognot(tricore_value(l, 2)) if subtract else tricore_value(l, 2)
	sum := il_add(il_unsigned(lanes.wide, tricore_value(l, 1)), il_unsigned(lanes.wide, il_dup(b)))
	result := il_add(il_signed(lanes.wide, tricore_value(l, 1)), il_signed(lanes.wide, b))
	carry_in: ^il.Effect
	if use_carry {
		carry_in = il_setl("carry", il_bool_to_bv(tricore_any_bit("PSW", TRICORE_PSW_CARRY), TRICORE_DOUBLE_WORD_BITS))
		sum = il_add(sum, il_varl("carry"))
		result = il_add(result, il_varl("carry"))
	} else if subtract {
		sum = il_add(sum, il_u64(1))
		result = il_add(result, il_u64(1))
	}
	carry_out := il_non_zero(tricore_high_word(il_varl("sum")))
	return tricore_then(
		carry_in,
		il_seq(il_setl("sum", sum), tricore_set_lane(0, result), tricore_finish_lanes(l, &lanes, carry_out)),
	)
}

// `cadd`, `caddn`, `csub` and `csubn`. The flags only change if the condition is true.
@(private = "file")
lift_conditional :: proc "contextless" (l: ^Tricore_Lifter, operation: Operation, negated: bool) -> ^il.Effect {
	a, b: int
	if tricore_operands_are(l, "rrrv") {
		a, b = 2, 3
	} else if tricore_operands_are(l, "rri") {
		a, b = 0, 2
	} else {
		return nil
	}
	lanes := word_lane(true, false)
	x := calculate(
		operation,
		tricore_lane_of(&lanes, tricore_value(l, a), 0),
		tricore_lane_of(&lanes, tricore_value(l, b), 0),
	)
	yes := il_seq(tricore_set_lane(0, x), tricore_finish_lanes(l, &lanes))
	no := tricore_write(l, 0, tricore_value(l, a)) if a != 0 else il_nop()
	if negated {
		yes, no = no, yes
	}
	return il_branch(il_non_zero(tricore_value(l, 1)), yes, no)
}

// Minimum and maximum, which do not change the flags.
@(private = "file")
lift_extremum :: proc "contextless" (
	l: ^Tricore_Lifter,
	operation: Operation,
	bits: u32,
	is_signed: bool,
) -> ^il.Effect {
	if !has_two_sources(l) {
		return nil
	}
	lanes := packed_lanes(bits, bits * 2, is_signed)
	result: ^il.Pure
	for i in 0 ..< lanes.count {
		a := tricore_lane_of(&lanes, tricore_value(l, first_source(l)), i)
		b := tricore_lane_of(&lanes, tricore_source(l, first_source(l) + 1, is_signed), i)
		x := il_unsigned(bits, calculate(operation, a, b))
		result = il_append(x, result) if result != nil else x
	}
	return tricore_write(l, 0, result)
}

// Arithmetic with addresses, which does not change the flags.
@(private = "file")
lift_address :: proc "contextless" (l: ^Tricore_Lifter, operation: Operation) -> ^il.Effect {
	if !has_two_sources(l) {
		return nil
	}
	a := tricore_value(l, first_source(l))
	b := tricore_value(l, first_source(l) + 1)
	return tricore_write(l, 0, calculate(operation, a, b))
}

Tricore_Comparison :: enum {
	Equal,
	Not_Equal,
	Less,
	Greater_Equal,
	Less_Unsigned,
	Greater_Equal_Unsigned,
	Greater,
	Less_Equal,
}

tricore_compare :: proc "contextless" (comparison: Tricore_Comparison, a, b: ^il.Pure) -> ^il.Pure {
	switch comparison {
	case .Equal:
		return il_eq(a, b)
	case .Not_Equal:
		return il_ne(a, b)
	case .Less:
		return il_slt(a, b)
	case .Greater_Equal:
		return il_sge(a, b)
	case .Less_Unsigned:
		return il_ult(a, b)
	case .Greater_Equal_Unsigned:
		return il_uge(a, b)
	case .Greater:
		return il_sgt(a, b)
	case .Less_Equal:
		return il_sle(a, b)
	}
	return nil
}

// A constant is only extended with zeros if it is compared with an unsigned number.
tricore_compare_operands :: proc "contextless" (
	l: ^Tricore_Lifter,
	comparison: Tricore_Comparison,
	a, b: int,
) -> ^il.Pure {
	is_signed := comparison != .Less_Unsigned && comparison != .Greater_Equal_Unsigned
	return tricore_compare(comparison, tricore_value(l, a), tricore_source(l, b, is_signed))
}

// How the result of a comparison or of a logical operation with two bits is
// combined with the old destination.
@(private = "file")
Accumulation :: enum {
	None,
	And,
	Or,
	Xor,
	Shift,
}

@(private = "file")
accumulate :: proc "contextless" (l: ^Tricore_Lifter, how: Accumulation, x: ^il.Pure) -> ^il.Effect {
	result: ^il.Pure
	switch how {
	case .None:
		result = tricore_bool_word(x)
	case .And:
		result = il_logand(tricore_value(l, 0), il_ite(x, il_u32(0xffffffff), il_u32(0xfffffffe)))
	case .Or:
		result = il_logor(tricore_value(l, 0), tricore_bool_word(x))
	case .Xor:
		result = il_logxor(tricore_value(l, 0), tricore_bool_word(x))
	case .Shift:
		result = il_logor(il_shiftl0(tricore_value(l, 0), il_u8(1)), tricore_bool_word(x))
	}
	return tricore_write(l, 0, result)
}

@(private = "file")
lift_comparison :: proc "contextless" (
	l: ^Tricore_Lifter,
	comparison: Tricore_Comparison,
	how: Accumulation,
) -> ^il.Effect {
	if !tricore_operands_are(l, "rrv") {
		return nil
	}
	return accumulate(l, how, tricore_compare_operands(l, comparison, 1, 2))
}

@(private = "file")
lift_zero_comparison :: proc "contextless" (l: ^Tricore_Lifter, negated: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") {
		return nil
	}
	x := tricore_value(l, 1)
	return accumulate(l, .None, il_non_zero(x) if negated else il_is_zero(x))
}

// Compares each lane. The result has all bits of a lane set if it is true.
@(private = "file")
lift_packed_comparison :: proc "contextless" (
	l: ^Tricore_Lifter,
	comparison: Tricore_Comparison,
	bits: u32,
) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	lanes := packed_lanes(bits, bits, false)
	result: ^il.Pure
	for i in 0 ..< lanes.count {
		a := tricore_lane_of(&lanes, tricore_value(l, 1), i)
		b := tricore_lane_of(&lanes, tricore_value(l, 2), i)
		all := u64(max(u32) >> (TRICORE_WORD_BITS - bits))
		x := il_ite(tricore_compare(comparison, a, b), il_un(bits, all), il_un(bits, 0))
		result = il_append(x, result) if result != nil else x
	}
	return tricore_write(l, 0, result)
}

@(private = "file")
lift_any_equal :: proc "contextless" (l: ^Tricore_Lifter, bits: u32) -> ^il.Effect {
	if !tricore_operands_are(l, "rrv") {
		return nil
	}
	lanes := packed_lanes(bits, bits, false)
	result: ^il.Pure
	for i in 0 ..< lanes.count {
		x := il_eq(tricore_lane_of(&lanes, tricore_value(l, 1), i), tricore_lane_of(&lanes, tricore_value(l, 2), i))
		result = il_or(result, x) if result != nil else x
	}
	return accumulate(l, .None, result)
}

// `sat.b`, `sat.bu`, `sat.h` and `sat.hu`.
@(private = "file")
lift_saturation :: proc "contextless" (l: ^Tricore_Lifter, bits: u32, is_signed: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rr") && !tricore_operands_are(l, "r") {
		return nil
	}
	source := len(l.operands) - 1
	all := u64(1) << bits - 1
	if !is_signed {
		x := il_ite(il_ugt(tricore_value(l, source), il_u32(all)), il_u32(all), tricore_value(l, source))
		return tricore_write(l, 0, x)
	}
	highest := i64(all >> 1)
	lowest := -highest - 1
	above := il_sgt(tricore_value(l, source), il_s32(highest))
	below := il_slt(tricore_value(l, source), il_s32(lowest))
	return tricore_write(l, 0, il_ite(above, il_s32(highest), il_ite(below, il_s32(lowest), tricore_value(l, source))))
}

@(private = "file")
Logic :: enum {
	And,
	Andn,
	Nand,
	Nor,
	Or,
	Orn,
	Xnor,
	Xor,
}

@(private = "file")
combine :: proc "contextless" (logic: Logic, a, b: ^il.Pure) -> ^il.Pure {
	switch logic {
	case .And:
		return il_logand(a, b)
	case .Andn:
		return il_logand(a, il_lognot(b))
	case .Nand:
		return il_lognot(il_logand(a, b))
	case .Nor:
		return il_lognot(il_logor(a, b))
	case .Or:
		return il_logor(a, b)
	case .Orn:
		return il_logor(a, il_lognot(b))
	case .Xnor:
		return il_lognot(il_logxor(a, b))
	case .Xor:
		return il_logxor(a, b)
	}
	return nil
}

@(private = "file")
lift_logic :: proc "contextless" (l: ^Tricore_Lifter, logic: Logic) -> ^il.Effect {
	if !has_two_sources(l) {
		return nil
	}
	a := tricore_value(l, first_source(l))
	b := tricore_source(l, first_source(l) + 1, false)
	return tricore_write(l, 0, combine(logic, a, b))
}

// An operation with bit pos1 of D[a] and bit pos2 of D[b].
@(private = "file")
lift_bit_logic :: proc "contextless" (l: ^Tricore_Lifter, logic: Logic, how: Accumulation) -> ^il.Effect {
	if !tricore_operands_are(l, "rriri") {
		return nil
	}
	a := tricore_bit_of(tricore_value(l, 1), tricore_immediate(l, 2))
	b := tricore_bit_of(tricore_value(l, 3), tricore_immediate(l, 4))
	return accumulate(l, how, il_non_zero(combine(logic, a, b)))
}

@(private = "file")
lift_not :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	return tricore_write(l, 0, il_lognot(tricore_value(l, 0))) if tricore_operands_are(l, "r") else nil
}

@(private = "file")
Shift :: struct {
	// Bits of a lane
	bits:       u32,
	// A shift to the right copies the sign
	arithmetic: bool,
	// Set the overflow flags
	flags:      bool,
	// Set the carry from the bits which are shifted out
	carry:      bool,
	// Limit the result to the range of signed numbers
	saturate:   bool,
}

// Returns the exact result of a shift to the left, or to the right if the count is
// negative. x is a lane which is extended to twice its size.
@(private = "file")
shift_lane :: proc "contextless" (shift: Shift, x: ^il.Pure, count: i32, is_constant: bool) -> ^il.Pure {
	x := x
	distance: ^il.Pure
	if !is_constant {
		x = il_shiftl0(x, il_u8(u64(shift.bits)))
		distance = il_sub(il_u8(u64(shift.bits)), il_varl("count"))
	} else if count >= 0 {
		return il_shiftl0(x, il_u8(u64(count)))
	} else {
		distance = il_u8(u64(-count))
	}
	return il_shiftra(x, distance) if shift.arithmetic else il_shiftr0(x, distance)
}

// Whether one of the bits which are shifted out of a word is set.
@(private = "file")
shifted_out :: proc "contextless" (x: ^il.Pure, count: i32, is_constant: bool) -> ^il.Pure {
	if !is_constant {
		lost := il_sub(il_shiftl0(il_u32(1), il_neg(il_varl("count"))), il_u32(1))
		return il_ite(
			il_msb(il_varl("count")),
			il_non_zero(il_logand(x, lost)),
			il_non_zero(
				tricore_high_word(il_shiftl0(il_unsigned(TRICORE_DOUBLE_WORD_BITS, il_dup(x)), il_varl("count"))),
			),
		)
	}
	if count > 0 {
		return il_non_zero(il_shiftr0(x, il_u8(u64(TRICORE_WORD_BITS - count))))
	}
	return il_non_zero(il_logand(x, il_u32(u64(1) << u32(-count) - 1)))
}

@(private = "file")
lift_shift :: proc "contextless" (l: ^Tricore_Lifter, shift: Shift) -> ^il.Effect {
	if !has_two_sources(l) {
		return nil
	}
	a := first_source(l)
	b := a + 1
	is_constant := l.operands[b].type == cs.TRICORE_OP_IMM
	// The count has one bit more than needed for the positions in a lane.
	count_bits: u32 = 6 if shift.bits == TRICORE_WORD_BITS else 5
	effect: ^il.Effect
	count: i32
	if is_constant {
		unused := TRICORE_WORD_BITS - count_bits
		count = i32(tricore_immediate(l, b) << unused) >> unused
	} else {
		effect = il_setl("count", il_signed(8, il_unsigned(count_bits, tricore_value(l, b))))
	}
	lanes := packed_lanes(shift.bits, shift.bits * 2, shift.arithmetic)
	lanes.saturate = shift.saturate
	for i in 0 ..< lanes.count {
		x := shift_lane(shift, tricore_lane_of(&lanes, tricore_value(l, a), i), count, is_constant)
		effect = tricore_then(effect, tricore_set_lane(i, x))
	}
	if !shift.flags {
		return tricore_then(effect, tricore_write(l, 0, tricore_join_lanes(&lanes)))
	}
	carry := shifted_out(tricore_value(l, a), count, is_constant) if shift.carry else nil
	return tricore_then(effect, tricore_finish_lanes(l, &lanes, carry))
}

@(private = "file")
lift_move :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if tricore_operands_are(l, "rv") {
		return tricore_write(l, 0, tricore_value(l, 1))
	}
	if tricore_operands_are(l, "pv") {
		return tricore_write(l, 0, il_signed(TRICORE_DOUBLE_WORD_BITS, tricore_value(l, 1)))
	}
	if tricore_operands_are(l, "prr") {
		return tricore_write(l, 0, il_append(tricore_value(l, 1), tricore_value(l, 2)))
	}
	return nil
}

// `movh` and `movh.a`.
@(private = "file")
lift_move_high :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "ri") {
		return nil
	}
	return tricore_write(l, 0, il_u32(u64(tricore_immediate(l, 1) << 16)))
}

// `addih`, which sets the flags, and `addih.a`.
@(private = "file")
lift_add_high :: proc "contextless" (l: ^Tricore_Lifter, is_address: bool) -> ^il.Effect {
	if !tricore_operands_are(l, "rri") {
		return nil
	}
	constant := il_u32(u64(tricore_immediate(l, 2) << 16))
	if is_address {
		return tricore_write(l, 0, il_add(tricore_value(l, 1), constant))
	}
	lanes := word_lane(true, false)
	sum := il_add(tricore_lane_of(&lanes, tricore_value(l, 1), 0), il_signed(lanes.wide, constant))
	return il_seq(tricore_set_lane(0, sum), tricore_finish_lanes(l, &lanes))
}

// `sel`, `seln`, `cmov` and `cmovn`.
@(private = "file")
lift_selection :: proc "contextless" (l: ^Tricore_Lifter, negated: bool) -> ^il.Effect {
	yes, no: int
	if tricore_operands_are(l, "rrrv") {
		yes, no = 2, 3
	} else if tricore_operands_are(l, "rrv") {
		yes, no = 2, 0
	} else {
		return nil
	}
	if negated {
		yes, no = no, yes
	}
	return tricore_write(l, 0, il_ite(il_non_zero(tricore_value(l, 1)), tricore_value(l, yes), tricore_value(l, no)))
}

@(private = "file")
lift_add_scaled :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrri") {
		return nil
	}
	index := tricore_value(l, 2)
	if scale := tricore_immediate(l, 3); scale != 0 {
		index = il_shiftl0(index, il_u8(u64(scale)))
	}
	return tricore_write(l, 0, il_add(tricore_value(l, 1), index))
}

// `addsc.at`: the address of the word with the bit D[a].
@(private = "file")
lift_add_scaled_bit :: proc "contextless" (l: ^Tricore_Lifter) -> ^il.Effect {
	if !tricore_operands_are(l, "rrr") {
		return nil
	}
	address := il_add(tricore_value(l, 1), il_shiftra(tricore_value(l, 2), il_u8(3)))
	return tricore_write(l, 0, il_logand(address, il_u32(0xfffffffc)))
}

tricore_lift_arithmetic :: proc "contextless" (l: ^Tricore_Lifter) -> (effect: ^il.Effect, is_known: bool) {
	switch l.instruction.id {
	case cs.TRICORE_INS_ADD, cs.TRICORE_INS_ADDI:
		effect = lift_word(l, .Add, true, false)
	case cs.TRICORE_INS_ADDS:
		effect = lift_word(l, .Add, true, true)
	case cs.TRICORE_INS_ADDS_U:
		effect = lift_word(l, .Add, false, true)
	case cs.TRICORE_INS_ADD_B:
		effect = lift_packed(l, .Add, 8, true, false)
	case cs.TRICORE_INS_ADD_H:
		effect = lift_packed(l, .Add, 16, true, false)
	case cs.TRICORE_INS_ADDS_H:
		effect = lift_packed(l, .Add, 16, true, true)
	case cs.TRICORE_INS_ADDS_HU:
		effect = lift_packed(l, .Add, 16, false, true)
	case cs.TRICORE_INS_SUB:
		effect = lift_word(l, .Subtract, true, false)
	case cs.TRICORE_INS_SUBS:
		effect = lift_word(l, .Subtract, true, true)
	case cs.TRICORE_INS_SUBS_U:
		effect = lift_word(l, .Subtract, false, true)
	case cs.TRICORE_INS_SUB_B:
		effect = lift_packed(l, .Subtract, 8, true, false)
	case cs.TRICORE_INS_SUB_H:
		effect = lift_packed(l, .Subtract, 16, true, false)
	case cs.TRICORE_INS_SUBS_H:
		effect = lift_packed(l, .Subtract, 16, true, true)
	case cs.TRICORE_INS_SUBS_HU:
		effect = lift_packed(l, .Subtract, 16, false, true)
	case cs.TRICORE_INS_ABSDIF:
		effect = lift_word(l, .Absolute_Difference, true, false)
	case cs.TRICORE_INS_ABSDIFS:
		effect = lift_word(l, .Absolute_Difference, true, true)
	case cs.TRICORE_INS_ABSDIF_B:
		effect = lift_packed(l, .Absolute_Difference, 8, true, false)
	case cs.TRICORE_INS_ABSDIF_H:
		effect = lift_packed(l, .Absolute_Difference, 16, true, false)
	case cs.TRICORE_INS_ABSDIFS_B:
		effect = lift_packed(l, .Absolute_Difference, 8, true, true)
	case cs.TRICORE_INS_ABSDIFS_H:
		effect = lift_packed(l, .Absolute_Difference, 16, true, true)
	case cs.TRICORE_INS_ABS:
		effect = lift_word(l, .Absolute, true, false)
	case cs.TRICORE_INS_ABSS:
		effect = lift_word(l, .Absolute, true, true)
	case cs.TRICORE_INS_ABS_B:
		effect = lift_packed(l, .Absolute, 8, true, false)
	case cs.TRICORE_INS_ABS_H:
		effect = lift_packed(l, .Absolute, 16, true, false)
	case cs.TRICORE_INS_ABSS_B:
		effect = lift_packed(l, .Absolute, 8, true, true)
	case cs.TRICORE_INS_ABSS_H:
		effect = lift_packed(l, .Absolute, 16, true, true)
	case cs.TRICORE_INS_RSUB:
		effect = lift_negate(l) if len(l.operands) == 1 else lift_word(l, .Reverse_Subtract, true, false)
	case cs.TRICORE_INS_RSUBS:
		effect = lift_word(l, .Reverse_Subtract, true, true)
	case cs.TRICORE_INS_RSUBS_U:
		effect = lift_word(l, .Reverse_Subtract, false, true)
	case cs.TRICORE_INS_ADDX:
		effect = lift_add_with_carry(l, false, false)
	case cs.TRICORE_INS_ADDC:
		effect = lift_add_with_carry(l, false, true)
	case cs.TRICORE_INS_SUBX:
		effect = lift_add_with_carry(l, true, false)
	case cs.TRICORE_INS_SUBC:
		effect = lift_add_with_carry(l, true, true)
	case cs.TRICORE_INS_ADDIH:
		effect = lift_add_high(l, false)
	case cs.TRICORE_INS_ADDIH_A:
		effect = lift_add_high(l, true)
	case cs.TRICORE_INS_CADD:
		effect = lift_conditional(l, .Add, false)
	case cs.TRICORE_INS_CADDN:
		effect = lift_conditional(l, .Add, true)
	case cs.TRICORE_INS_CSUB:
		effect = lift_conditional(l, .Subtract, false)
	case cs.TRICORE_INS_CSUBN:
		effect = lift_conditional(l, .Subtract, true)
	case cs.TRICORE_INS_ADD_A:
		effect = lift_address(l, .Add)
	case cs.TRICORE_INS_SUB_A:
		effect = lift_address(l, .Subtract)
	case cs.TRICORE_INS_ADDSC_A:
		effect = lift_add_scaled(l)
	case cs.TRICORE_INS_ADDSC_AT:
		effect = lift_add_scaled_bit(l)
	case cs.TRICORE_INS_MAX:
		effect = lift_extremum(l, .Maximum, 32, true)
	case cs.TRICORE_INS_MAX_U:
		effect = lift_extremum(l, .Maximum, 32, false)
	case cs.TRICORE_INS_MAX_B:
		effect = lift_extremum(l, .Maximum, 8, true)
	case cs.TRICORE_INS_MAX_BU:
		effect = lift_extremum(l, .Maximum, 8, false)
	case cs.TRICORE_INS_MAX_H:
		effect = lift_extremum(l, .Maximum, 16, true)
	case cs.TRICORE_INS_MAX_HU:
		effect = lift_extremum(l, .Maximum, 16, false)
	case cs.TRICORE_INS_MIN:
		effect = lift_extremum(l, .Minimum, 32, true)
	case cs.TRICORE_INS_MIN_U:
		effect = lift_extremum(l, .Minimum, 32, false)
	case cs.TRICORE_INS_MIN_B:
		effect = lift_extremum(l, .Minimum, 8, true)
	case cs.TRICORE_INS_MIN_BU:
		effect = lift_extremum(l, .Minimum, 8, false)
	case cs.TRICORE_INS_MIN_H:
		effect = lift_extremum(l, .Minimum, 16, true)
	case cs.TRICORE_INS_MIN_HU:
		effect = lift_extremum(l, .Minimum, 16, false)
	case cs.TRICORE_INS_SAT_B:
		effect = lift_saturation(l, 8, true)
	case cs.TRICORE_INS_SAT_BU:
		effect = lift_saturation(l, 8, false)
	case cs.TRICORE_INS_SAT_H:
		effect = lift_saturation(l, 16, true)
	case cs.TRICORE_INS_SAT_HU:
		effect = lift_saturation(l, 16, false)
	case cs.TRICORE_INS_EQ, cs.TRICORE_INS_EQ_A:
		effect = lift_comparison(l, .Equal, .None)
	case cs.TRICORE_INS_NE, cs.TRICORE_INS_NE_A:
		effect = lift_comparison(l, .Not_Equal, .None)
	case cs.TRICORE_INS_LT:
		effect = lift_comparison(l, .Less, .None)
	case cs.TRICORE_INS_LT_U, cs.TRICORE_INS_LT_A:
		effect = lift_comparison(l, .Less_Unsigned, .None)
	case cs.TRICORE_INS_GE:
		effect = lift_comparison(l, .Greater_Equal, .None)
	case cs.TRICORE_INS_GE_U, cs.TRICORE_INS_GE_A:
		effect = lift_comparison(l, .Greater_Equal_Unsigned, .None)
	case cs.TRICORE_INS_EQZ_A:
		effect = lift_zero_comparison(l, false)
	case cs.TRICORE_INS_NEZ_A:
		effect = lift_zero_comparison(l, true)
	case cs.TRICORE_INS_AND_EQ:
		effect = lift_comparison(l, .Equal, .And)
	case cs.TRICORE_INS_AND_NE:
		effect = lift_comparison(l, .Not_Equal, .And)
	case cs.TRICORE_INS_AND_LT:
		effect = lift_comparison(l, .Less, .And)
	case cs.TRICORE_INS_AND_LT_U:
		effect = lift_comparison(l, .Less_Unsigned, .And)
	case cs.TRICORE_INS_AND_GE:
		effect = lift_comparison(l, .Greater_Equal, .And)
	case cs.TRICORE_INS_AND_GE_U:
		effect = lift_comparison(l, .Greater_Equal_Unsigned, .And)
	case cs.TRICORE_INS_OR_EQ:
		effect = lift_comparison(l, .Equal, .Or)
	case cs.TRICORE_INS_OR_NE:
		effect = lift_comparison(l, .Not_Equal, .Or)
	case cs.TRICORE_INS_OR_LT:
		effect = lift_comparison(l, .Less, .Or)
	case cs.TRICORE_INS_OR_LT_U:
		effect = lift_comparison(l, .Less_Unsigned, .Or)
	case cs.TRICORE_INS_OR_GE:
		effect = lift_comparison(l, .Greater_Equal, .Or)
	case cs.TRICORE_INS_OR_GE_U:
		effect = lift_comparison(l, .Greater_Equal_Unsigned, .Or)
	case cs.TRICORE_INS_XOR_EQ:
		effect = lift_comparison(l, .Equal, .Xor)
	case cs.TRICORE_INS_XOR_NE:
		effect = lift_comparison(l, .Not_Equal, .Xor)
	case cs.TRICORE_INS_XOR_LT:
		effect = lift_comparison(l, .Less, .Xor)
	case cs.TRICORE_INS_XOR_LT_U:
		effect = lift_comparison(l, .Less_Unsigned, .Xor)
	case cs.TRICORE_INS_XOR_GE:
		effect = lift_comparison(l, .Greater_Equal, .Xor)
	case cs.TRICORE_INS_XOR_GE_U:
		effect = lift_comparison(l, .Greater_Equal_Unsigned, .Xor)
	case cs.TRICORE_INS_SH_EQ:
		effect = lift_comparison(l, .Equal, .Shift)
	case cs.TRICORE_INS_SH_NE:
		effect = lift_comparison(l, .Not_Equal, .Shift)
	case cs.TRICORE_INS_SH_LT:
		effect = lift_comparison(l, .Less, .Shift)
	case cs.TRICORE_INS_SH_LT_U:
		effect = lift_comparison(l, .Less_Unsigned, .Shift)
	case cs.TRICORE_INS_SH_GE:
		effect = lift_comparison(l, .Greater_Equal, .Shift)
	case cs.TRICORE_INS_SH_GE_U:
		effect = lift_comparison(l, .Greater_Equal_Unsigned, .Shift)
	case cs.TRICORE_INS_EQ_B:
		effect = lift_packed_comparison(l, .Equal, 8)
	case cs.TRICORE_INS_EQ_H:
		effect = lift_packed_comparison(l, .Equal, 16)
	case cs.TRICORE_INS_EQ_W:
		effect = lift_packed_comparison(l, .Equal, 32)
	case cs.TRICORE_INS_LT_B:
		effect = lift_packed_comparison(l, .Less, 8)
	case cs.TRICORE_INS_LT_BU:
		effect = lift_packed_comparison(l, .Less_Unsigned, 8)
	case cs.TRICORE_INS_LT_H:
		effect = lift_packed_comparison(l, .Less, 16)
	case cs.TRICORE_INS_LT_HU:
		effect = lift_packed_comparison(l, .Less_Unsigned, 16)
	case cs.TRICORE_INS_LT_W:
		effect = lift_packed_comparison(l, .Less, 32)
	case cs.TRICORE_INS_LT_WU:
		effect = lift_packed_comparison(l, .Less_Unsigned, 32)
	case cs.TRICORE_INS_EQANY_B:
		effect = lift_any_equal(l, 8)
	case cs.TRICORE_INS_EQANY_H:
		effect = lift_any_equal(l, 16)
	case cs.TRICORE_INS_AND:
		effect = lift_logic(l, .And)
	case cs.TRICORE_INS_ANDN:
		effect = lift_logic(l, .Andn)
	case cs.TRICORE_INS_NAND:
		effect = lift_logic(l, .Nand)
	case cs.TRICORE_INS_NOR:
		effect = lift_logic(l, .Nor)
	case cs.TRICORE_INS_OR:
		effect = lift_logic(l, .Or)
	case cs.TRICORE_INS_ORN:
		effect = lift_logic(l, .Orn)
	case cs.TRICORE_INS_XNOR:
		effect = lift_logic(l, .Xnor)
	case cs.TRICORE_INS_XOR:
		effect = lift_logic(l, .Xor)
	case cs.TRICORE_INS_NOT:
		effect = lift_not(l)
	case cs.TRICORE_INS_AND_T:
		effect = lift_bit_logic(l, .And, .None)
	case cs.TRICORE_INS_ANDN_T:
		effect = lift_bit_logic(l, .Andn, .None)
	case cs.TRICORE_INS_NAND_T:
		effect = lift_bit_logic(l, .Nand, .None)
	case cs.TRICORE_INS_NOR_T:
		effect = lift_bit_logic(l, .Nor, .None)
	case cs.TRICORE_INS_OR_T:
		effect = lift_bit_logic(l, .Or, .None)
	case cs.TRICORE_INS_ORN_T:
		effect = lift_bit_logic(l, .Orn, .None)
	case cs.TRICORE_INS_XNOR_T:
		effect = lift_bit_logic(l, .Xnor, .None)
	case cs.TRICORE_INS_XOR_T:
		effect = lift_bit_logic(l, .Xor, .None)
	case cs.TRICORE_INS_AND_AND_T:
		effect = lift_bit_logic(l, .And, .And)
	case cs.TRICORE_INS_AND_ANDN_T:
		effect = lift_bit_logic(l, .Andn, .And)
	case cs.TRICORE_INS_AND_NOR_T:
		effect = lift_bit_logic(l, .Nor, .And)
	case cs.TRICORE_INS_AND_OR_T:
		effect = lift_bit_logic(l, .Or, .And)
	case cs.TRICORE_INS_OR_AND_T:
		effect = lift_bit_logic(l, .And, .Or)
	case cs.TRICORE_INS_OR_ANDN_T:
		effect = lift_bit_logic(l, .Andn, .Or)
	case cs.TRICORE_INS_OR_NOR_T:
		effect = lift_bit_logic(l, .Nor, .Or)
	case cs.TRICORE_INS_OR_OR_T:
		effect = lift_bit_logic(l, .Or, .Or)
	case cs.TRICORE_INS_SH_AND_T:
		effect = lift_bit_logic(l, .And, .Shift)
	case cs.TRICORE_INS_SH_ANDN_T:
		effect = lift_bit_logic(l, .Andn, .Shift)
	case cs.TRICORE_INS_SH_NAND_T:
		effect = lift_bit_logic(l, .Nand, .Shift)
	case cs.TRICORE_INS_SH_NOR_T:
		effect = lift_bit_logic(l, .Nor, .Shift)
	case cs.TRICORE_INS_SH_OR_T:
		effect = lift_bit_logic(l, .Or, .Shift)
	case cs.TRICORE_INS_SH_ORN_T:
		effect = lift_bit_logic(l, .Orn, .Shift)
	case cs.TRICORE_INS_SH_XNOR_T:
		effect = lift_bit_logic(l, .Xnor, .Shift)
	case cs.TRICORE_INS_SH_XOR_T:
		effect = lift_bit_logic(l, .Xor, .Shift)
	case cs.TRICORE_INS_SH:
		effect = lift_shift(l, {bits = 32})
	case cs.TRICORE_INS_SH_H:
		effect = lift_shift(l, {bits = 16})
	case cs.TRICORE_INS_SHA:
		effect = lift_shift(l, {bits = 32, arithmetic = true, flags = true, carry = true})
	case cs.TRICORE_INS_SHA_H:
		effect = lift_shift(l, {bits = 16, arithmetic = true})
	case cs.TRICORE_INS_SHAS:
		effect = lift_shift(l, {bits = 32, arithmetic = true, flags = true, saturate = true})
	case cs.TRICORE_INS_MOV, cs.TRICORE_INS_MOV_A, cs.TRICORE_INS_MOV_AA, cs.TRICORE_INS_MOV_D, cs.TRICORE_INS_MOV_U:
		effect = lift_move(l)
	case cs.TRICORE_INS_MOVH, cs.TRICORE_INS_MOVH_A:
		effect = lift_move_high(l)
	case cs.TRICORE_INS_CMOV, cs.TRICORE_INS_SEL, cs.TRICORE_INS_SEL_A:
		effect = lift_selection(l, false)
	case cs.TRICORE_INS_CMOVN, cs.TRICORE_INS_SELN, cs.TRICORE_INS_SELN_A:
		effect = lift_selection(l, true)
	case:
		return nil, false
	}
	return effect, true
}
