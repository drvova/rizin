// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the 32 bit ARM: saturation, and arithmetic on the halves and bytes
// of the core registers
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

@(rodata, private = "file")
SUM_NAMES := [4]cstring{"res0", "res1", "res2", "res3"}

@(rodata, private = "file")
SATURATED_BYTE_NAMES := [4]cstring{"rb0", "rb1", "rb2", "rb3"}

// Saturation

// The numbers of a range, which are a value and a limit as bit patterns
@(private = "file")
Range :: struct {
	is_signed: bool,
	bits:      u32,
}

// Sets a local variable of the bits of the range to a signed value of
// value_bits, saturated to the range. Owns the value.
@(private = "file")
saturate_signed :: proc "contextless" (name: cstring, range: Range, value: ^il.Pure, value_bits: u32, sets_q: bool) -> ^il.Effect {
	highest: i64 = 1 << (range.bits - 1) - 1 if range.is_signed else 1 << range.bits - 1
	lowest: i64 = -highest - 1 if range.is_signed else 0
	// usat to 0 bits always gives 0, but a bitvector has at least one
	bits := max(range.bits, 1)
	set_limit :: proc "contextless" (name: cstring, bits: u32, limit: i64, sets_q: bool) -> ^il.Effect {
		set := il_setl(name, il_sn(bits, limit))
		return il_seq(set, il_setg("qf", il_true())) if sets_q else set
	}
	return il_seq(
		il_setl("er", value),
		il_branch(
			il_sgt(il_varl("er"), il_sn(value_bits, highest)),
			set_limit(name, bits, highest, sets_q),
			il_branch(
				il_slt(il_varl("er"), il_sn(value_bits, lowest)),
				set_limit(name, bits, lowest, sets_q),
				il_setl(name, il_unsigned(bits, il_varl("er"))),
			),
		),
	)
}

// Sets a local variable of the given bits to a sum or a difference of unsigned
// numbers, which has one bit more, saturated. Owns the value.
@(private = "file")
saturate_unsigned :: proc "contextless" (name: cstring, bits: u32, value: ^il.Pure, is_difference: bool) -> ^il.Effect {
	highest: u64 = 1 << bits - 1
	return il_seq(
		il_setl("er", value),
		il_branch(
			il_ugt(il_varl("er"), il_un(bits + 1, highest)),
			il_setl(name, il_un(bits, 0 if is_difference else highest)),
			il_setl(name, il_unsigned(bits, il_varl("er"))),
		),
	)
}

// ssat, usat
armil32_lift_saturate :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !armil32_is_immediate(i, 1) {
		return nil
	}
	source := armil32_operand(i, 2)
	if source == nil {
		return nil
	}
	is_signed := i.raw.id == cs.ARM_INS_SSAT
	extend := il_signed if is_signed else il_unsigned
	return il_seq(
		saturate_signed("r", {is_signed, armil32_immediate(i, 1)}, source, 32, true),
		armil32_write(i, 0, extend(32, il_varl("r"))),
	)
}

// ssat16, usat16
armil32_lift_saturate_halves :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) || !armil32_is_immediate(i, 1) {
		return nil
	}
	source := armil32_operand(i, 2)
	if source == nil {
		return nil
	}
	is_signed := i.raw.id == cs.ARM_INS_SSAT16
	extend := il_signed if is_signed else il_unsigned
	range := Range{is_signed, armil32_immediate(i, 1)}
	return il_seq(
		saturate_signed("rl", range, il_unsigned(16, source), 16, true),
		saturate_signed("rh", range, armil32_high_half(il_dup(source)), 16, true),
		armil32_write(i, 0, il_append(extend(16, il_varl("rh")), extend(16, il_varl("rl")))),
	)
}

// qadd, qsub, and qdadd, qdsub, which double the second source before
armil32_lift_qadd :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	WORD :: Range{true, 32}
	a, b := values[0], values[1]
	double: ^il.Effect
	if i.raw.id == cs.ARM_INS_QDADD || i.raw.id == cs.ARM_INS_QDSUB {
		b = il_signed(33, b)
		double = saturate_signed("dbl", WORD, il_add(b, il_dup(b)), 33, true)
		b = il_varl("dbl")
	}
	combine := il_sub if i.raw.id == cs.ARM_INS_QSUB || i.raw.id == cs.ARM_INS_QDSUB else il_add
	sum := il_seq(
		saturate_signed("r", WORD, combine(il_signed(33, a), il_signed(33, b)), 33, true),
		armil32_write(i, 0, il_varl("r")),
	)
	return il_seq(double, sum) if double != nil else sum
}

// Parallel addition and subtraction

// How an instruction handles the elements of its sources
@(private = "file")
Parallel :: struct {
	is_signed:     bool,
	// Which of the sums of the elements 0, 2 and 1, 3 are differences
	low_subtracts:  bool,
	high_subtracts: bool,
	// If the halves of the second source are exchanged
	exchanges:     bool,
	halves:        bool,
}

@(private = "file")
parallel_of :: proc "contextless" (id: u32) -> (p: Parallel) {
	switch id {
	case cs.ARM_INS_QADD16, cs.ARM_INS_QADD8, cs.ARM_INS_QSUB16, cs.ARM_INS_QSUB8, cs.ARM_INS_QASX, cs.ARM_INS_QSAX,
	     cs.ARM_INS_SADD16, cs.ARM_INS_SADD8, cs.ARM_INS_SSUB16, cs.ARM_INS_SSUB8, cs.ARM_INS_SASX, cs.ARM_INS_SSAX,
	     cs.ARM_INS_SHADD16, cs.ARM_INS_SHADD8, cs.ARM_INS_SHSUB16, cs.ARM_INS_SHSUB8, cs.ARM_INS_SHASX, cs.ARM_INS_SHSAX:
		p.is_signed = true
	}
	switch id {
	case cs.ARM_INS_SHADD16, cs.ARM_INS_SHADD8, cs.ARM_INS_SHSUB16, cs.ARM_INS_SHSUB8, cs.ARM_INS_SHASX, cs.ARM_INS_SHSAX,
	     cs.ARM_INS_UHADD16, cs.ARM_INS_UHADD8, cs.ARM_INS_UHSUB16, cs.ARM_INS_UHSUB8, cs.ARM_INS_UHASX, cs.ARM_INS_UHSAX:
		p.halves = true
	}
	switch id {
	case cs.ARM_INS_QSUB16, cs.ARM_INS_UQSUB16, cs.ARM_INS_SSUB16, cs.ARM_INS_USUB16, cs.ARM_INS_SHSUB16, cs.ARM_INS_UHSUB16,
	     cs.ARM_INS_QSUB8, cs.ARM_INS_UQSUB8, cs.ARM_INS_SSUB8, cs.ARM_INS_USUB8, cs.ARM_INS_SHSUB8, cs.ARM_INS_UHSUB8:
		p.low_subtracts, p.high_subtracts = true, true
	case cs.ARM_INS_QASX, cs.ARM_INS_UQASX, cs.ARM_INS_SASX, cs.ARM_INS_UASX, cs.ARM_INS_SHASX, cs.ARM_INS_UHASX:
		p.low_subtracts, p.exchanges = true, true
	case cs.ARM_INS_QSAX, cs.ARM_INS_UQSAX, cs.ARM_INS_SSAX, cs.ARM_INS_USAX, cs.ARM_INS_SHSAX, cs.ARM_INS_UHSAX:
		p.high_subtracts, p.exchanges = true, true
	}
	return
}

@(private = "file")
subtracts :: proc "contextless" (p: Parallel, element: u32) -> bool {
	return p.high_subtracts if element % 2 == 1 else p.low_subtracts
}

// Returns the exact sums or differences of the elements of two registers, which
// have one bit more. Owns the registers.
@(private = "file")
parallel_sums :: proc "contextless" (p: Parallel, $count: u32, a, b: ^il.Pure) -> (sums: [count]^il.Pure) {
	BITS :: 32 / count
	element :: proc "contextless" (p: Parallel, word: ^il.Pure, n: u32) -> ^il.Pure {
		value := il_unsigned(BITS, il_shiftr0(word, il_un(5, u64(n * BITS))) if n != 0 else word)
		return il_signed(BITS + 1, value) if p.is_signed else il_unsigned(BITS + 1, value)
	}
	for &sum, n in sums {
		b_element := u32(n) ~ 1 if p.exchanges else u32(n)
		x := element(p, il_dup(a), u32(n))
		y := element(p, il_dup(b), b_element)
		sum = il_sub(x, y) if subtracts(p, u32(n)) else il_add(x, y)
	}
	il.rz_il_op_pure_free(a)
	il.rz_il_op_pure_free(b)
	return
}

// Reads the sources of a parallel instruction, and returns their sums.
@(private = "file")
lift_sums :: proc "contextless" (i: ^Armil32_Instruction, p: Parallel, $count: u32) -> (sums: [count]^il.Pure, ok: bool) {
	if !armil32_is_target(i, 0) {
		return {}, false
	}
	values := armil32_operands(i, 1, 2) or_return
	return parallel_sums(p, count, values[0], values[1]), true
}

// Returns the elements in order, the first one lowest.
@(private = "file")
pack :: proc "contextless" (elements: [$N]^il.Pure) -> ^il.Pure {
	when N == 4 {
		return il_append(il_append(elements[3], elements[2]), il_append(elements[1], elements[0]))
	} else {
		return il_append(elements[1], elements[0])
	}
}

@(private = "file")
saturate_sum :: proc "contextless" (p: Parallel, name: cstring, bits, n: u32, sum: ^il.Pure) -> ^il.Effect {
	if p.is_signed {
		return saturate_signed(name, {true, bits}, sum, bits + 1, false)
	}
	return saturate_unsigned(name, bits, sum, subtracts(p, n))
}

// qadd16, qsub16, qasx, qsax, uqadd16, uqsub16, uqasx, uqsax
armil32_lift_saturating_halves :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	p := parallel_of(i.raw.id)
	sums, ok := lift_sums(i, p, 2)
	if !ok {
		return nil
	}
	return il_seq(
		saturate_sum(p, "rl", 16, 0, sums[0]),
		saturate_sum(p, "rh", 16, 1, sums[1]),
		armil32_write(i, 0, il_append(il_varl("rh"), il_varl("rl"))),
	)
}

// qadd8, qsub8, uqadd8, uqsub8
armil32_lift_saturating_bytes :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	p := parallel_of(i.raw.id)
	sums, ok := lift_sums(i, p, 4)
	if !ok {
		return nil
	}
	effects: [5]^il.Effect
	bytes: [4]^il.Pure
	for sum, n in sums {
		effects[n] = saturate_sum(p, SATURATED_BYTE_NAMES[n], 8, u32(n), sum)
		bytes[n] = il_varl(SATURATED_BYTE_NAMES[n])
	}
	effects[4] = armil32_write(i, 0, pack(bytes))
	return il_seq(..effects[:])
}

// Writes the low bits of the sums, or half of the sums. Then it does not set GE.
@(private = "file")
write_sums :: proc "contextless" (i: ^Armil32_Instruction, $count: u32) -> ^il.Effect {
	BITS :: 32 / count
	GE_BITS :: 4 / count
	DISTANCE_BITS :: 4 when count == 2 else 3
	p := parallel_of(i.raw.id)
	sums, ok := lift_sums(i, p, count)
	if !ok {
		return nil
	}
	elements, ge: [count]^il.Pure
	effects: [count + 2]^il.Effect
	for sum, n in sums {
		name := SUM_NAMES[n]
		effects[n] = il_setl(name, sum)
		element := il_varl(name)
		if p.halves {
			element = il_shiftra(element, il_un(DISTANCE_BITS, 1))
		} else {
			// GE is the carry of a sum of unsigned numbers, otherwise whether the result is not negative
			SET :: 1 << GE_BITS - 1
			is_carry := !p.is_signed && !subtracts(p, u32(n))
			ge[n] = il_ite(
				il_msb(il_varl(name)),
				il_un(GE_BITS, SET if is_carry else 0),
				il_un(GE_BITS, 0 if is_carry else SET),
			)
		}
		elements[n] = il_unsigned(BITS, element)
	}
	write := armil32_write(i, 0, pack(elements))
	if p.halves {
		effects[count] = write
		return il_seq(..effects[:count + 1])
	}
	effects[count] = il_setg("gef", pack(ge))
	effects[count + 1] = write
	return il_seq(..effects[:])
}

// sadd16, ssub16, sasx, ssax, uadd16, usub16, uasx, usax, and shadd16, ..., uhsax
armil32_lift_parallel_halves :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	return write_sums(i, 2)
}

// sadd8, ssub8, uadd8, usub8, shadd8, shsub8, uhadd8, uhsub8
armil32_lift_parallel_bytes :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	return write_sums(i, 4)
}

// usad8, and usada8, which adds a register
armil32_lift_usad8 :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_target(i, 0) {
		return nil
	}
	values, ok := armil32_operands(i, 1, 2)
	if !ok {
		return nil
	}
	defer for value in values {
		il.rz_il_op_pure_free(value)
	}
	accumulator: ^il.Pure
	if i.raw.id == cs.ARM_INS_USADA8 {
		accumulator = armil32_operand(i, 3)
		if accumulator == nil {
			return nil
		}
	}
	difference :: proc "contextless" (values: [2]^il.Pure, n: u32) -> ^il.Pure {
		a := il_unsigned(32, armil32_byte(il_dup(values[0]), n))
		b := il_unsigned(32, armil32_byte(il_dup(values[1]), n))
		absolute := il_ite(
			il_ule(il_varlp("a"), il_varlp("b")),
			il_sub(il_varlp("b"), il_varlp("a")),
			il_sub(il_varlp("a"), il_varlp("b")),
		)
		return il_let("a", a, il_let("b", b, absolute))
	}
	sum := il_add(difference(values, 2), difference(values, 3))
	sum = il_add(difference(values, 0), il_add(difference(values, 1), sum))
	return armil32_write(i, 0, il_add(accumulator, sum) if accumulator != nil else sum)
}
