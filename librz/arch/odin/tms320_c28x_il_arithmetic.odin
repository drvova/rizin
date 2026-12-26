// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the arithmetic, comparisons, shifts and products of the TMS320C28x.
package rz_arch

import il "rz:il/odin"

// Extends a 16-bit value to 32 bits, with its sign if SXM is set. It needs the
// value twice.
c28x_extend_by_sxm :: proc "contextless" (value, copy: ^il.Pure) -> ^il.Pure {
	return il_ite(il_varg("sxm"), il_signed(32, value), il_unsigned(32, copy))
}

// T, the high half of XT.
@(private = "file")
read_t :: proc "contextless" () -> ^il.Pure {
	return c28x_high_half(il_varg("xt"))
}

@(private = "file")
set_t :: proc "contextless" (value: ^il.Pure) -> ^il.Effect {
	low := il_logand(il_varg("xt"), il_un(32, 0xffff))
	return il_setg("xt", il_logor(low, il_shiftl0(il_unsigned(32, value), il_un(6, 16))))
}

// The bits of T which count a shift.
@(private = "file")
shift_count_of_t :: proc "contextless" (bits: u32, mask: u64) -> ^il.Pure {
	return il_unsigned(bits, il_logand(read_t(), il_un(16, mask)))
}

// Shifts a source by the constant or by T, if the instruction has such an operand.
c28x_shift_source :: proc "contextless" (instruction: ^C28x_Instruction, value: ^il.Pure) -> ^il.Pure {
	for &operand, i in instruction.ops[:instruction.nops] {
		if operand.kind == .Shift && operand.imm != 0 {
			return il_shiftl0(value, il_un(6, u64(operand.imm)))
		}
		if i == 2 && c28x_is_register(&operand, .T) {
			return il_shiftl0(value, shift_count_of_t(6, 0xf))
		}
	}
	return value
}

// The names of the locals of an addition or subtraction.
@(private = "file")
Terms :: struct {
	left, right, result: cstring,
}

// Whether the signed result overflows. The locals of the terms are set.
@(private = "file")
overflows :: proc "contextless" (terms: Terms, is_sub: bool) -> ^il.Pure {
	signs := il_logxor(il_varl(terms.left if is_sub else terms.result), il_varl(terms.right))
	return il_msb(il_logand(signs, il_logxor(il_varl(terms.left), il_varl(terms.result))))
}

@(private = "file")
Accumulation :: struct {
	is_sub:     bool,
	// C is another addend, or its inverse is subtracted.
	with_carry: bool,
	// Leaves ACC alone and sets the local "rs" instead.
	to_local:   bool,
}

// Adds a value to ACC or subtracts it, with the flags of SPRU430F "Flags and
// Modes": V is sticky, OVC counts the overflows only while OVM is clear, and with
// OVM set the result saturates at the limit of its original sign.
@(private = "file")
accumulate :: proc "contextless" (value: ^il.Pure, how: Accumulation) -> ^il.Effect {
	is_sub := how.is_sub
	add_or_sub := il_sub if is_sub else il_add
	sum, carry: ^il.Pure
	wide_sum: ^il.Effect
	if how.with_carry {
		// Bit 32 of the wide sum is the carry or the borrow.
		carry_in := il_ite(il_inv(il_varg("c")) if is_sub else il_varg("c"), il_un(33, 1), il_un(33, 0))
		partial := add_or_sub(il_unsigned(33, il_varl("oa")), il_unsigned(33, il_varl("av")))
		wide_sum = il_setl("w", add_or_sub(partial, carry_in))
		sum = il_unsigned(32, il_varl("w"))
		carry = il_inv(il_msb(il_varl("w"))) if is_sub else il_msb(il_varl("w"))
	} else {
		sum = add_or_sub(il_varl("oa"), il_varl("av"))
		carry = il_inv(il_ult(il_varl("oa"), il_varl("av"))) if is_sub else il_ult(il_varl("na"), il_varl("oa"))
	}
	set_sum := il_setl("na", sum)
	limit := il_ite(il_msb(il_varl("oa")), il_un(32, 0x80000000), il_un(32, 0x7fffffff))
	result := il_ite(il_and(il_varg("ovm"), il_varl("ovf")), limit, il_varl("na"))
	// The result of an overflow to a positive number is negative, which counts up.
	counted := il_ite(
		il_msb(il_varl("na")),
		il_add(il_varg("ovc"), il_un(6, 1)),
		il_sub(il_varg("ovc"), il_un(6, 1)),
	)
	return il_seq(
		il_setl("oa", il_varg("acc")),
		il_setl("av", value),
		set_sum if wide_sum == nil else il_seq(wide_sum, set_sum),
		il_setl("ovf", overflows({"oa", "av", "na"}, is_sub)),
		il_setl("rs", result) if how.to_local else il_setg("acc", result),
		il_seq(il_setg("v", il_or(il_varg("v"), il_varl("ovf"))), il_setg("c", carry)),
		il_setg("ovc", il_ite(il_and(il_varl("ovf"), il_inv(il_varg("ovm"))), counted, il_varg("ovc"))),
		c28x_set_nz("rs") if how.to_local else c28x_set_nz_of("acc"),
	)
}

// Adds to a 32-bit register like ADDUL or subtracts like SUBUL: OVC counts the
// unsigned carries or borrows for any OVM, and nothing saturates (SPRU430F "ADDUL").
@(private = "file")
accumulate_unsigned :: proc "contextless" (register: cstring, value: ^il.Pure, is_sub: bool) -> ^il.Effect {
	add_or_sub := il_sub if is_sub else il_add
	carry := il_ult(il_varl("uo"), il_varl("uv")) if is_sub else il_ult(il_varl("un"), il_varl("uo"))
	counted := il_ite(il_varl("cy"), add_or_sub(il_varg("ovc"), il_un(6, 1)), il_varg("ovc"))
	return il_seq(
		il_setl("uo", il_varg(register)),
		il_setl("uv", value),
		il_setl("un", add_or_sub(il_varl("uo"), il_varl("uv"))),
		il_setl("cy", carry),
		il_setg(register, il_varl("un")),
		il_setg("c", il_inv(il_varl("cy")) if is_sub else il_varl("cy")),
		il_seq(il_setg("v", il_or(il_varg("v"), overflows({"uo", "uv", "un"}, is_sub))), il_setg("ovc", counted)),
		c28x_set_nz("un"),
	)
}

// The 16-bit operation of an instruction with AX or a location as its target: sets
// "res" and the flags from the locals "a16" and "b16". ADD loc16,#16bitSigned is
// the one which does not keep a set V.
@(private = "file")
operate16 :: proc "contextless" (id: C28x_Instruction_Id, is_v_sticky: bool) -> ^il.Effect {
	left, right := il_varl("a16"), il_varl("b16")
	result, carry, overflow: ^il.Pure
	#partial switch id {
	case .Add, .Addb:
		result = il_add(left, right)
		carry = il_ult(il_varl("res"), il_varl("a16"))
		signs := il_logxor(il_varl("res"), il_varl("a16"))
		overflow = il_msb(il_logand(signs, il_logxor(il_varl("res"), il_varl("b16"))))
	case .And:
		result = il_logand(left, right)
	case .Or:
		result = il_logor(left, right)
	case .Xor:
		result = il_logxor(left, right)
	case:
		result = il_sub(left, right)
		carry = il_inv(il_ult(il_varl("a16"), il_varl("b16")))
		overflow = overflows({"a16", "b16", "res"}, true)
	}
	effect := il_seq(il_setl("res", result), c28x_set_nz("res"))
	if carry == nil {
		return effect
	}
	return il_seq(effect, il_setg("c", carry), il_setg("v", il_or(il_varg("v"), overflow) if is_v_sticky else overflow))
}

// ADD, SUB, AND, OR and XOR with a 16-bit target.
@(private = "file")
lift_operation16 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	#partial switch instruction.id {
	case .Add, .Sub, .And, .Or, .Xor:
	case:
		return nil
	}
	if instruction.nops < 2 {
		return nil
	}
	target, source := &instruction.ops[0], &instruction.ops[1]
	if target.kind == .Reg && c28x_is_ax(target) {
		left, right: ^il.Pure
		if instruction.nops == 3 && instruction.ops[2].kind == .Imm {
			// AND AX,loc16,#16bit
			left, right = il_varl(C28X_VALUE), il_un(16, u64(instruction.ops[2].imm) & 0xffff)
		} else {
			left, right = c28x_read16(target), il_varl(C28X_VALUE)
		}
		body := il_seq(
			il_setl("a16", left),
			il_setl("b16", right),
			il_seq(operate16(instruction.id, true), c28x_write16(target, il_varl("res"))),
		)
		return c28x_with_source(source, 16, body)
	}
	is_constant := source.kind == .Imm
	if !is_constant && !(source.kind == .Reg && c28x_is_ax(source)) {
		return nil
	}
	body := il_seq(
		il_setl("a16", il_varl(C28X_VALUE)),
		il_setl("b16", il_un(16, u64(source.imm) & 0xffff) if is_constant else c28x_read16(source)),
		operate16(instruction.id, !is_constant),
	)
	return c28x_modify16(target, body)
}

c28x_lift_addb_subb :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || source.kind != .Imm {
		return nil
	}
	is_sub := instruction.id == .Subb
	add_or_sub := il_sub if is_sub else il_add
	constant := u64(source.imm)
	if c28x_is_register(target, .Acc) {
		return accumulate(il_un(32, constant), {is_sub = is_sub})
	}
	// SP and XARn are pointers, whose changes set no flags.
	if name := c28x_register32(target); name != nil {
		return il_setg(name, add_or_sub(il_varg(name), il_un(32, constant)))
	}
	if !c28x_has_register16(target) {
		return nil
	}
	if target.kind == .Reg && c28x_is_ax(target) {
		return il_seq(
			il_setl("a16", c28x_read16(target)),
			il_setl("b16", il_un(16, constant)),
			operate16(instruction.id, true),
			c28x_write16(target, il_varl("res")),
		)
	}
	return c28x_write16(target, add_or_sub(c28x_read16(target), il_un(16, constant)))
}

// The forms ACC,P << PM of ADDL, SUBL, MOVL and CMPL.
c28x_is_shifted_product_form :: proc "contextless" (instruction: ^C28x_Instruction) -> bool {
	ops := &instruction.ops
	return(
		instruction.nops == 3 &&
		c28x_is_register(&ops[0], .Acc) &&
		c28x_is_register(&ops[1], .P) &&
		c28x_is_register(&ops[2], .Pm) \
	)
}

// The local "pv" after the product shifter (SPRU430F table 2-3): PM = 0 shifts left
// by one, 1 not at all, and 2 to 7 shift right by PM - 1. With AMODE set, 5 shifts
// left by four.
c28x_shifted_product :: proc "contextless" () -> ^il.Pure {
	right := il_shiftra(il_varl("pv"), il_sub(il_unsigned(8, il_varg("pm")), il_un(8, 1)))
	is_left4 := il_and(il_eq(il_varg("pm"), il_un(3, 5)), il_varg("amode"))
	shifted := il_ite(is_left4, il_shiftl0(il_varl("pv"), il_un(8, 4)), right)
	shifted = il_ite(il_eq(il_varg("pm"), il_un(3, 1)), il_varl("pv"), shifted)
	return il_ite(il_is_zero(il_varg("pm")), il_shiftl0(il_varl("pv"), il_un(8, 1)), shifted)
}

// ACC = P << PM
c28x_load_shifted_product :: proc "contextless" () -> ^il.Effect {
	return il_seq(il_setl("pv", il_varg("p")), il_setg("acc", c28x_shifted_product()), c28x_set_nz_of("acc"))
}

@(private = "file")
accumulate_shifted_product :: proc "contextless" (is_sub: bool) -> ^il.Effect {
	return il_seq(il_setl("pv", il_varg("p")), accumulate(c28x_shifted_product(), {is_sub = is_sub}))
}

c28x_lift_add_sub :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	is_sub := instruction.id == .Sub || instruction.id == .Subl
	if c28x_is_shifted_product_form(instruction) {
		return accumulate_shifted_product(is_sub)
	}
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops < 2 || !c28x_is_register(target, .Acc) {
		return lift_operation16(instruction)
	}
	#partial switch source.kind {
	case .Mem:
		if source.wide {
			return c28x_with_source(source, 32, accumulate(il_varl(C28X_VALUE), {is_sub = is_sub}))
		}
		value := c28x_shift_source(instruction, c28x_extend_by_sxm(il_varl(C28X_VALUE), il_varl(C28X_VALUE)))
		body := accumulate(value, {is_sub = is_sub})
		if instruction.nops == 3 && instruction.ops[2].kind == .Shift && instruction.ops[2].imm == 16 {
			// With a shift by 16 an addition can only set C and a subtraction only clear it.
			combine := il_and if is_sub else il_or
			carry := combine(il_varl("oc"), il_varg("c"))
			body = il_seq(il_setl("oc", il_varg("c")), body, il_setg("c", carry))
		}
		return c28x_with_source(source, 16, body)
	case .Imm:
		if instruction.nops == 2 {
			return accumulate(il_un(32, u64(source.imm)), {is_sub = is_sub})
		}
		constant := il_un(16, u64(source.imm) & 0xffff)
		value := c28x_shift_source(instruction, c28x_extend_by_sxm(constant, il_dup(constant)))
		return accumulate(value, {is_sub = is_sub})
	}
	return nil
}

c28x_lift_add_sub_unsigned :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 2 || !c28x_is_register(&instruction.ops[0], .Acc) {
		return nil
	}
	id := instruction.id
	is_wide := id == .Addcl || id == .Subbl
	value := il_varl(C28X_VALUE) if is_wide else il_unsigned(32, il_varl(C28X_VALUE))
	body := accumulate(
		value,
		{is_sub = id == .Subu || id == .Sbbu || id == .Subbl, with_carry = id != .Addu && id != .Subu},
	)
	return c28x_with_source(&instruction.ops[1], 32 if is_wide else 16, body)
}

c28x_lift_addul_subul :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := c28x_register32(&instruction.ops[0])
	if instruction.nops != 2 || target == nil {
		return nil
	}
	body := accumulate_unsigned(target, il_varl(C28X_VALUE), instruction.id == .Subul)
	return c28x_with_source(&instruction.ops[1], 32, body)
}

// SUBR loc16,AX and SUBRL loc32,ACC: the location becomes the register minus
// itself. The text of SPRU430F about the flags of SUBRL names ACC, copied from
// SUBL. They follow the stored value like those of SUBR.
c28x_lift_reverse_sub :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 {
		return nil
	}
	if instruction.id == .Subr {
		if !c28x_has_register16(source) {
			return nil
		}
		body := il_seq(
			il_setl("a16", c28x_read16(source)),
			il_setl("b16", il_varl(C28X_VALUE)),
			operate16(.Sub, true),
		)
		return c28x_modify16(target, body)
	}
	how := Accumulation{is_sub = true, to_local = true}
	if c28x_is_memory(target) {
		load, store := il_setl(C28X_VALUE, c28x_load(32)), c28x_store(32, il_varl("rs"))
		return c28x_access(target, il_seq(load, accumulate(il_varl(C28X_VALUE), how), store))
	}
	name := c28x_register32(target)
	if name == nil {
		return nil
	}
	return il_seq(
		il_setl(C28X_VALUE, il_varg(name)),
		accumulate(il_varl(C28X_VALUE), how),
		il_setg(name, il_varl("rs")),
	)
}

// SUBCU and SUBCUL, one step of an unsigned division. SPRU430F prints temp > 0 as
// the test of SUBCU, but its division only works with temp >= 0 like SUBCUL.
c28x_lift_divide_step :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 2 {
		return nil
	}
	is_wide := instruction.id == .Subcul
	doubled := il_shiftl0(il_unsigned(33, il_varg("acc")), il_un(6, 1))
	divisor := il_unsigned(33, il_varl(C28X_VALUE))
	trial: ^il.Pure
	take, skip: ^il.Effect
	if is_wide {
		// ACC:P is one value, whose bit 31 enters the difference.
		trial = il_sub(il_add(doubled, il_unsigned(33, il_shiftr0(il_varg("p"), il_un(6, 31)))), divisor)
		take = il_seq(
			il_setg("acc", il_unsigned(32, il_varl("tq"))),
			il_setg("p", il_add(il_shiftl0(il_varg("p"), il_un(6, 1)), il_un(32, 1))),
		)
		carry := il_shiftr0(il_varg("p"), il_un(6, 31))
		skip = il_seq(
			il_setg("acc", il_logor(il_shiftl0(il_varg("acc"), il_un(6, 1)), carry)),
			il_setg("p", il_shiftl0(il_varg("p"), il_un(6, 1))),
		)
	} else {
		trial = il_sub(doubled, il_shiftl0(divisor, il_un(6, 16)))
		take = il_setg("acc", il_add(il_unsigned(32, il_varl("tq")), il_un(32, 1)))
		skip = il_setg("acc", il_shiftl0(il_varg("acc"), il_un(6, 1)))
	}
	body := il_seq(
		il_setl("tq", trial),
		il_setg("c", il_inv(il_msb(il_varl("tq")))),
		il_branch(il_msb(il_varl("tq")), skip, take),
		c28x_set_nz_of("acc"),
	)
	return c28x_with_source(&instruction.ops[1], 32 if is_wide else 16, body)
}

c28x_lift_inc_dec :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 1 {
		return nil
	}
	is_inc := instruction.id == .Inc
	add_or_sub := il_add if is_inc else il_sub
	body := il_seq(
		il_setl("res", add_or_sub(il_varl(C28X_VALUE), il_un(16, 1))),
		il_setg("n", il_msb(il_varl("res"))),
		il_setg("z", il_is_zero(il_varl("res"))),
		il_setg("c", il_is_zero(il_varl("res")) if is_inc else il_inv(il_is_zero(il_varl(C28X_VALUE)))),
		il_setg("v", il_or(il_varg("v"), il_eq(il_varl(C28X_VALUE), il_un(16, 0x7fff if is_inc else 0x8000)))),
	)
	return c28x_modify16(&instruction.ops[0], body)
}

// AND, OR or XOR of ACC and the value.
@(private = "file")
logic_acc :: proc "contextless" (id: C28x_Instruction_Id, value: ^il.Pure) -> ^il.Effect {
	combine := il_logand if id == .And else il_logor if id == .Or else il_logxor
	return il_seq(
		il_setl("na", combine(il_varg("acc"), value)),
		il_setg("acc", il_varl("na")),
		c28x_set_nz("na"),
	)
}

c28x_lift_logic :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops < 2 {
		return nil
	}
	if c28x_is_register(target, .Acc) && source.kind == .Mem {
		value := il_varl(C28X_VALUE)
		if !source.wide {
			value = c28x_shift_source(instruction, il_unsigned(32, value))
		}
		return c28x_with_source(source, 32 if source.wide else 16, logic_acc(instruction.id, value))
	}
	if source.kind == .Imm {
		constant := il_un(16, u64(source.imm) & 0xffff)
		if c28x_is_register(target, .Acc) && instruction.nops == 3 {
			return logic_acc(instruction.id, c28x_shift_source(instruction, il_unsigned(32, constant)))
		}
		if (c28x_is_register(target, .Ier) || c28x_is_register(target, .Ifr)) && instruction.id != .Xor {
			name: cstring = "ier" if target.reg == .Ier else "ifr"
			combine := il_logand if instruction.id == .And else il_logor
			return il_setg(name, combine(il_varg(name), constant))
		}
		il.rz_il_op_pure_free(constant)
	}
	return lift_operation16(instruction)
}

c28x_lift_logic_byte :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || source.kind != .Imm || !c28x_has_register16(target) {
		return nil
	}
	combine := il_logand if instruction.id == .Andb else il_logor if instruction.id == .Orb else il_logxor
	result := combine(c28x_read16(target), il_un(16, u64(source.imm) & 0xff))
	return il_seq(c28x_write16(target, result), c28x_set_nz16(target))
}

c28x_lift_not :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	switch {
	case instruction.nops != 1:
		return nil
	case c28x_is_register(target, .Acc):
		return il_seq(il_setg("acc", il_lognot(il_varg("acc"))), c28x_set_nz_of("acc"))
	case !c28x_has_register16(target):
		return nil
	}
	return il_seq(c28x_write16(target, il_lognot(c28x_read16(target))), c28x_set_nz16(target))
}

// Whether the local "oa" is the number which has no positive counterpart.
@(private = "file")
is_lowest32 :: proc "contextless" () -> ^il.Pure {
	return il_eq(il_varl("oa"), il_un(32, 0x80000000))
}

// The lowest number stays as it is, or saturates with OVM, instead of `result`.
@(private = "file")
unless_lowest32 :: proc "contextless" (result: ^il.Pure) -> ^il.Pure {
	saturated := il_ite(il_varg("ovm"), il_un(32, 0x7fffffff), il_un(32, 0x80000000))
	return il_ite(is_lowest32(), saturated, result)
}

// NEG, and NEGTC, which negates ACC only if TC is set.
c28x_lift_neg :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops != 1 {
		return nil
	}
	if c28x_is_register(target, .Acc) {
		negated := unless_lowest32(il_neg(il_varl("oa")))
		return il_seq(
			il_setl("oa", il_varg("acc")),
			il_setl("do", il_varg("tc") if instruction.id == .Negtc else il_true()),
			il_setg("acc", il_ite(il_varl("do"), negated, il_varl("oa"))),
			il_seq(
				il_setg("v", il_or(il_varg("v"), il_and(il_varl("do"), is_lowest32()))),
				il_setg("c", il_ite(il_varl("do"), il_is_zero(il_varl("oa")), il_varg("c"))),
			),
			c28x_set_nz_of("acc"),
		)
	}
	if instruction.id != .Neg || !c28x_has_register16(target) {
		return nil
	}
	// AX does not saturate.
	negated := il_ite(il_eq(il_varl("ov"), il_un(16, 0x8000)), il_varl("ov"), il_neg(il_varl("ov")))
	return il_seq(
		il_setl("ov", c28x_read16(target)),
		c28x_write16(target, negated),
		il_setg("v", il_or(il_varg("v"), il_eq(il_varl("ov"), il_un(16, 0x8000)))),
		il_setg("c", il_is_zero(il_varl("ov"))),
		c28x_set_nz16(target),
	)
}

// NEG64 ACC:P
c28x_lift_neg64 :: proc "contextless" () -> ^il.Effect {
	LOWEST :: 0x8000000000000000
	saturated := il_ite(il_varg("ovm"), il_un(64, LOWEST - 1), il_un(64, LOWEST))
	is_lowest := il_eq(il_varl("s64"), il_un(64, LOWEST))
	was_lowest := il_eq(il_varl("s64"), il_un(64, LOWEST))
	return il_seq(
		il_setl("s64", il_append(il_varg("acc"), il_varg("p"))),
		il_setl("r64", il_ite(is_lowest, saturated, il_neg(il_varl("s64")))),
		il_setg("acc", il_unsigned(32, il_shiftr0(il_varl("r64"), il_un(7, 32)))),
		il_setg("p", il_unsigned(32, il_varl("r64"))),
		il_seq(il_setg("v", il_or(il_varg("v"), was_lowest)), il_setg("c", il_is_zero(il_varl("r64")))),
		c28x_set_nz("r64"),
	)
}

// ABS, and ABSTC, which also toggles TC for a negative ACC.
c28x_lift_abs :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	absolute := unless_lowest32(il_ite(il_msb(il_varl("oa")), il_neg(il_varl("oa")), il_varl("oa")))
	is_toggled := instruction.id == .Abstc
	toggle := il_setg("tc", il_xor(il_varg("tc"), il_msb(il_varl("oa")))) if is_toggled else il_nop()
	return il_seq(
		il_setl("oa", il_varg("acc")),
		toggle,
		il_setg("acc", absolute),
		il_setg("v", il_or(il_varg("v"), is_lowest32())),
		il_setg("c", il_false()),
		c28x_set_nz_of("acc"),
	)
}

// The value of a register if the local "o" is zero, or the limit of the sign of it.
@(private = "file")
saturate_by_ovc :: proc "contextless" (register: cstring, lowest, highest: u64) -> ^il.Effect {
	limit := il_ite(il_msb(il_varl("o")), il_un(32, lowest), il_un(32, highest))
	return il_setg(register, il_ite(il_is_zero(il_varl("o")), il_varg(register), limit))
}

// SAT ACC and SAT64 ACC:P saturate by the sign of OVC and clear it. V then tells
// whether OVC was not zero.
c28x_lift_sat :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	effect := saturate_by_ovc("acc", 0x80000000, 0x7fffffff)
	if instruction.id == .Sat64 {
		effect = il_seq(
			effect,
			saturate_by_ovc("p", 0, 0xffffffff),
			il_setg("n", il_msb(il_varg("acc"))),
			il_setg("z", il_and(il_is_zero(il_varg("acc")), il_is_zero(il_varg("p")))),
		)
	} else {
		effect = il_seq(effect, c28x_set_nz_of("acc"))
	}
	return il_seq(
		il_setl("o", il_varg("ovc")),
		effect,
		il_setg("v", il_inv(il_is_zero(il_varl("o")))),
		il_setg("ovc", il_un(6, 0)),
		il_setg("c", il_false()),
	)
}

c28x_lift_sxtb :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops != 1 || !c28x_has_register16(target) {
		return nil
	}
	extended := il_signed(16, il_unsigned(8, c28x_read16(target)))
	return il_seq(c28x_write16(target, extended), c28x_set_nz16(target))
}

c28x_lift_flip :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops != 1 || !c28x_has_register16(target) {
		return nil
	}
	return il_seq(
		il_setl("fx", c28x_read16(target)),
		c28x_write16(target, c28x_reverse16("fx")),
		c28x_set_nz16(target),
	)
}

// CSB: T becomes the number of sign bits of ACC minus one, and TC the sign. ACC XOR
// its sign has zeros in the place of the sign bits, so the highest set bit counts.
c28x_lift_csb :: proc "contextless" () -> ^il.Effect {
	count := il_un(16, 31)
	for bit in u64(0) ..< 31 {
		is_set := il_inv(il_is_zero(il_logand(il_varl("cx"), il_un(32, 1 << bit))))
		count = il_ite(is_set, il_un(16, 30 - bit), count)
	}
	return il_seq(
		il_setl("cx", il_logxor(il_varg("acc"), il_shiftra(il_varg("acc"), il_un(6, 31)))),
		set_t(count),
		il_setg("tc", il_msb(il_varg("acc"))),
		c28x_set_nz_of("acc"),
	)
}

// NORM: if ACC is not zero and its bits 31 and 30 are equal, ACC shifts left, TC is
// cleared and the pointer moves, without an access. Otherwise TC is set.
c28x_lift_norm :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	pointer := &instruction.ops[1]
	if instruction.nops != 2 || pointer.kind != .Mem {
		return nil
	}
	move: ^il.Effect
	if pointer.mode == .Xar_Mod_Inc || pointer.mode == .Xar_Mod_Dec {
		add_or_sub := il_add if pointer.mode == .Xar_Mod_Inc else il_sub
		xar := C28X_XAR_NAMES[pointer.arn & 7]
		move = il_setg(xar, add_or_sub(il_varg(xar), il_un(32, 1)))
	} else if move = c28x_update_arp_pointer(pointer); move == nil {
		move = il_nop()
	}
	bit30 := il_msb(il_shiftl0(il_varg("acc"), il_un(6, 1)))
	are_equal := il_inv(il_xor(il_msb(il_varg("acc")), bit30))
	shift := il_seq(
		il_setg("acc", il_shiftl0(il_varg("acc"), il_un(6, 1))),
		il_setg("tc", il_false()),
		move,
	)
	return il_seq(
		il_setl("nm", il_and(il_inv(il_is_zero(il_varg("acc"))), are_equal)),
		il_branch(il_varl("nm"), shift, il_setg("tc", il_true())),
		c28x_set_nz_of("acc"),
	)
}

// N, Z and C of the comparison of two locals. N tells which value is lower, not the
// sign of the truncated difference (SPRU430F table 2-8).
@(private = "file")
set_comparison :: proc "contextless" (left, right: cstring) -> ^il.Effect {
	return il_seq(
		il_setg("n", il_slt(il_varl(left), il_varl(right))),
		il_setg("z", il_eq(il_varl(left), il_varl(right))),
		il_setg("c", il_inv(il_ult(il_varl(left), il_varl(right)))),
	)
}

c28x_lift_cmp :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if c28x_is_shifted_product_form(instruction) {
		return il_seq(
			il_setl("pv", il_varg("p")),
			il_setl("cl", il_varg("acc")),
			il_setl("cr", c28x_shifted_product()),
			set_comparison("cl", "cr"),
		)
	}
	left, right := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || left.kind != .Reg {
		return nil
	}
	bits: u32 = 32 if instruction.id == .Cmpl else 16
	value: ^il.Pure
	if bits == 16 {
		value = c28x_read16(left)
	} else if name := c28x_register32(left); name != nil {
		value = il_varg(name)
	}
	if value == nil {
		return nil
	}
	if right.kind == .Imm {
		constant := il_un(bits, u64(right.imm))
		return il_seq(il_setl("cl", value), il_setl("cr", constant), set_comparison("cl", "cr"))
	}
	return c28x_with_source(right, bits, il_seq(il_setl("cl", value), set_comparison("cl", C28X_VALUE)))
}

c28x_lift_cmpb :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	left, right := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || right.kind != .Imm || !c28x_has_register16(left) {
		return nil
	}
	return il_seq(
		il_setl("cl", c28x_read16(left)),
		il_setl("cr", il_un(16, u64(right.imm) & 0xff)),
		set_comparison("cl", "cr"),
	)
}

// CMP64 compares ACC:P with zero. A set V means that the operation before
// overflowed, so the sign is inverted. SPRU430F's test for Z names 0x8000 0000 0000
// 0000, its description names zero.
c28x_lift_cmp64 :: proc "contextless" () -> ^il.Effect {
	return il_seq(
		il_setg("n", il_xor(il_varg("v"), il_msb(il_varg("acc")))),
		il_setg("z", il_and(il_is_zero(il_varg("acc")), il_is_zero(il_varg("p")))),
		il_setg("v", il_false()),
	)
}

// CMPR compares the low half of the register of ARP with AR0. SPRU430F prints the
// same test for 1 and 2; these are the ones of the C2xLP.
c28x_lift_cmpr :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	number := &instruction.ops[0]
	if instruction.nops != 1 || number.kind != .Imm {
		return nil
	}
	test: ^il.Pure
	switch number.imm & 3 {
	case 0:
		test = il_eq(il_varl("ca"), il_varl("c0"))
	case 1:
		test = il_ult(il_varl("ca"), il_varl("c0"))
	case 2:
		test = il_ult(il_varl("c0"), il_varl("ca"))
	case 3:
		test = il_inv(il_eq(il_varl("ca"), il_varl("c0")))
	}
	return il_seq(
		il_setl("ca", il_unsigned(16, c28x_arp_register())),
		il_setl("c0", il_unsigned(16, il_varg("xar0"))),
		il_setg("tc", test),
	)
}

c28x_lift_tbit :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	location, bit := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_memory(location) || bit.kind != .Imm {
		return nil
	}
	tested := il_lsb(il_shiftr0(il_varl(C28X_VALUE), il_un(5, u64(bit.imm) & 0xf)))
	return c28x_with_source(location, 16, il_setg("tc", tested))
}

c28x_lift_tset_tclr :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	location, bit := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 || bit.kind != .Imm {
		return nil
	}
	mask := u64(1) << (u64(bit.imm) & 0xf)
	result: ^il.Pure
	if instruction.id == .Tset {
		result = il_logor(il_varl(C28X_VALUE), il_un(16, mask))
	} else {
		result = il_logand(il_varl(C28X_VALUE), il_un(16, ~mask & 0xffff))
	}
	body := il_seq(
		il_setg("tc", il_inv(il_is_zero(il_logand(il_varl(C28X_VALUE), il_un(16, mask))))),
		il_setl("res", result),
	)
	if location.mode == .Reg && c28x_is_ax(location) {
		body = il_seq(body, c28x_set_nz("res"))
	}
	return c28x_modify16(location, body)
}

// MAX, MIN, MAXL and MINL, all signed. N and Z describe the comparison, V is set if
// the value is replaced, and the 32-bit forms set C from the borrow (SPRU430F "MAX
// AX,loc16", "MAXL ACC,loc32").
c28x_lift_max_min :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops != 2 {
		return nil
	}
	is_wide := instruction.id == .Maxl || instruction.id == .Minl
	is_max := instruction.id == .Max || instruction.id == .Maxl
	old: ^il.Pure
	write: ^il.Effect
	if is_wide && c28x_is_register(target, .Acc) {
		old, write = il_varg("acc"), il_setg("acc", il_varl(C28X_VALUE))
	} else if !is_wide && c28x_has_register16(target) {
		old, write = c28x_read16(target), c28x_write16(target, il_varl(C28X_VALUE))
	} else {
		return nil
	}
	flags := il_seq(
		il_setg("n", il_slt(il_varl("mo"), il_varl(C28X_VALUE))),
		il_setg("z", il_eq(il_varl("mo"), il_varl(C28X_VALUE))),
		il_setg("v", il_or(il_varg("v"), il_varl("rp"))),
	)
	if is_wide {
		flags = il_seq(flags, il_setg("c", il_inv(il_ult(il_varl("mo"), il_varl(C28X_VALUE)))))
	}
	lower: cstring = "mo" if is_max else C28X_VALUE
	higher: cstring = C28X_VALUE if is_max else "mo"
	body := il_seq(
		il_setl("mo", old),
		il_setl("rp", il_slt(il_varl(lower), il_varl(higher))),
		flags,
		il_branch(il_varl("rp"), write, il_nop()),
	)
	return c28x_with_source(&instruction.ops[1], 32 if is_wide else 16, body)
}

// MAXCUL and MINCUL P,loc32 do the low half of a 64-bit MAXL or MINL, whose N and Z
// still tell the result for the high halves. Only if those were equal are the low
// ones compared, and only then a replacement sets V (SPRU430F "MAXCUL P,loc32").
c28x_lift_maxcul_mincul :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 2 {
		return nil
	}
	is_replaced_above, beats: ^il.Pure
	if instruction.id == .Maxcul {
		is_replaced_above = il_varg("n")
		beats = il_ult(il_varg("p"), il_varl(C28X_VALUE))
	} else {
		is_replaced_above = il_inv(il_varg("n"))
		beats = il_ult(il_varl(C28X_VALUE), il_varg("p"))
	}
	body := il_seq(
		il_setl("mh", il_and(is_replaced_above, il_inv(il_varg("z")))),
		il_setl("ml", il_and(il_and(il_inv(il_varg("n")), il_varg("z")), beats)),
		il_setg("v", il_or(il_varg("v"), il_varl("ml"))),
		il_branch(il_or(il_varl("mh"), il_varl("ml")), il_setg("p", il_varl(C28X_VALUE)), il_nop()),
	)
	return c28x_with_source(&instruction.ops[1], 32, body)
}

// LSL, LSR and ASR of a register by a constant from 1 to 16. C becomes the last bit
// shifted out.
@(private = "file")
shift_by_constant :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	name := c28x_register32(target)
	if name == nil && !c28x_has_register16(target) || target.reg == .Sp || target.reg == .Dp {
		return nil
	}
	is_right := instruction.id != .Lsl
	shift :: proc "contextless" (id: C28x_Instruction_Id, value: ^il.Pure, count: u64) -> ^il.Pure {
		#partial switch id {
		case .Asr:
			return il_shiftra(value, il_un(6, count))
		case .Lsr:
			return il_shiftr0(value, il_un(6, count))
		}
		return il_shiftl0(value, il_un(6, count))
	}
	count := u64(instruction.ops[1].imm)
	bits: u64 = 16 if name == nil else 32
	last_out := il_lsb(il_shiftr0(il_varl("sv"), il_un(6, count - 1 if is_right else bits - count)))
	if name != nil {
		return il_seq(
			il_setl("sv", il_varg(name)),
			il_setg("c", last_out),
			il_setg(name, shift(instruction.id, il_varg(name), count)),
			c28x_set_nz_of(name),
		)
	}
	return il_seq(
		il_setl("sv", c28x_read16(target)),
		il_setg("c", last_out),
		c28x_write16(target, shift(instruction.id, il_varl("sv"), count)),
		c28x_set_nz16(target),
	)
}

@(private = "file")
Shift :: enum {
	Left,
	Right_Logic,
	Right_Arithmetic,
	// With the sign if SXM is set.
	Right_By_Sxm,
}

// Shifts the local "sv" by the local "sc" to "sr". C becomes the last bit shifted
// out, or false if the count is zero.
@(private = "file")
shift_by_local :: proc "contextless" (bits: u32, shift: Shift) -> ^il.Effect {
	result: ^il.Pure
	switch shift {
	case .Left:
		result = il_shiftl0(il_varl("sv"), il_varl("sc"))
	case .Right_Logic:
		result = il_shiftr0(il_varl("sv"), il_varl("sc"))
	case .Right_Arithmetic, .Right_By_Sxm:
		result = il_ite(
			il_true() if shift == .Right_Arithmetic else il_varg("sxm"),
			il_shiftra(il_varl("sv"), il_varl("sc")),
			il_shiftr0(il_varl("sv"), il_varl("sc")),
		)
	}
	position: ^il.Pure
	if shift == .Left {
		position = il_sub(il_un(bits, u64(bits)), il_varl("sc"))
	} else {
		position = il_sub(il_varl("sc"), il_un(bits, 1))
	}
	last_out := il_lsb(il_shiftr0(il_varl("sv"), position))
	return il_seq(
		il_setl("sr", result),
		il_setg("c", il_ite(il_is_zero(il_varl("sc")), il_false(), last_out)),
	)
}

@(private = "file")
shift_acc_by_local :: proc "contextless" (count: ^il.Pure, shift: Shift) -> ^il.Effect {
	return il_seq(
		il_setl("sv", il_varg("acc")),
		il_setl("sc", count),
		shift_by_local(32, shift),
		il_setg("acc", il_varl("sr")),
		c28x_set_nz_of("acc"),
	)
}

c28x_lift_shift :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target, count := &instruction.ops[0], &instruction.ops[1]
	if instruction.nops != 2 {
		return nil
	}
	if target.kind == .Reg && count.kind == .Shift && count.imm != 0 {
		return shift_by_constant(instruction)
	}
	if instruction.id != .Lsl || !c28x_is_register(count, .T) {
		return nil
	}
	if c28x_is_register(target, .Acc) {
		return shift_acc_by_local(shift_count_of_t(32, 0xf), .Left)
	}
	if !c28x_has_register16(target) {
		return nil
	}
	return il_seq(
		il_setl("sv", c28x_read16(target)),
		il_setl("sc", shift_count_of_t(16, 0xf)),
		shift_by_local(16, .Left),
		c28x_write16(target, il_varl("sr")),
		c28x_set_nz16(target),
	)
}

// LSLL, LSRL and ASRL ACC,T, and SFR ACC,T and ACC,#n.
c28x_lift_shift_acc :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[1]
	if instruction.nops != 2 || !c28x_is_register(&instruction.ops[0], .Acc) {
		return nil
	}
	is_sfr := instruction.id == .Sfr
	count: ^il.Pure
	if is_sfr && source.kind == .Shift {
		count = il_un(32, u64(source.imm) & 0x1f)
	} else if c28x_is_register(source, .T) {
		count = shift_count_of_t(32, 0xf if is_sfr else 0x1f)
	} else {
		return nil
	}
	shift: Shift
	#partial switch instruction.id {
	case .Lsll:
		shift = .Left
	case .Lsrl:
		shift = .Right_Logic
	case .Asrl:
		shift = .Right_Arithmetic
	case:
		shift = .Right_By_Sxm
	}
	return shift_acc_by_local(count, shift)
}

// LSL64, LSR64 and ASR64 ACC:P by a constant or by T.
c28x_lift_shift64 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[1]
	if instruction.nops != 2 {
		return nil
	}
	count: ^il.Pure
	if source.kind == .Shift {
		count = il_un(64, u64(source.imm) & 0x3f)
	} else if c28x_is_register(source, .T) {
		count = shift_count_of_t(64, 0x3f)
	} else {
		return nil
	}
	shift: Shift = .Left if instruction.id == .Lsl64 else .Right_Logic if instruction.id == .Lsr64 else .Right_Arithmetic
	return il_seq(
		il_setl("sv", il_append(il_varg("acc"), il_varg("p"))),
		il_setl("sc", count),
		shift_by_local(64, shift),
		il_setg("acc", il_unsigned(32, il_shiftr0(il_varl("sr"), il_un(7, 32)))),
		il_setg("p", il_unsigned(32, il_varl("sr"))),
		c28x_set_nz("sr"),
	)
}

// ROL and ROR rotate ACC through C.
c28x_lift_rotate :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	is_left := instruction.id == .Rol
	shift := il_shiftl0 if is_left else il_shiftr0
	shifted := shift(il_varl("sv"), il_un(5, 1))
	bit_in := il_ite(il_varg("c"), il_un(32, 1 if is_left else 0x80000000), il_un(32, 0))
	return il_seq(
		il_setl("sv", il_varg("acc")),
		il_setg("acc", il_logor(shifted, bit_in)),
		il_setg("c", il_msb(il_varl("sv")) if is_left else il_lsb(il_varl("sv"))),
		c28x_set_nz_of("acc"),
	)
}

// Writes a product to ACC, with N and Z, or to P.
@(private = "file")
set_product :: proc "contextless" (target: ^C28x_Operand, value: ^il.Pure) -> ^il.Effect {
	if c28x_is_register(target, .Acc) {
		return il_seq(il_setg("acc", value), c28x_set_nz_of("acc"))
	}
	return il_setg("p", value)
}

// MPY, MPYU and MPYXU into P or ACC. MPYA and MPYS first add or subtract the product
// before. MPYU is unsigned, and MPYXU takes T with its sign and the location without.
//
// With a constant, MPYA and MPY into ACC also load T. MPY P,loc16,#16bit does not.
c28x_lift_mpy :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 3 {
		return nil
	}
	target := &instruction.ops[0]
	id := instruction.id
	is_sum := id == .Mpya || id == .Mpys
	source: ^C28x_Operand
	body: ^il.Effect
	if c28x_is_register(&instruction.ops[1], .T) {
		source = &instruction.ops[2]
		extend_t := il_unsigned if id == .Mpyu else il_signed
		extend_source := il_unsigned if id == .Mpyu || id == .Mpyxu else il_signed
		body = set_product(target, il_mul(extend_t(32, read_t()), extend_source(32, il_varl(C28X_VALUE))))
	} else if instruction.ops[2].kind == .Imm {
		source = &instruction.ops[1]
		constant := il_signed(32, il_un(16, u64(instruction.ops[2].imm) & 0xffff))
		body = set_product(target, il_mul(il_signed(32, il_varl(C28X_VALUE)), constant))
		if is_sum || c28x_is_register(target, .Acc) {
			body = il_seq(set_t(il_varl(C28X_VALUE)), body)
		}
	} else {
		return nil
	}
	if is_sum {
		body = il_seq(accumulate_shifted_product(id == .Mpys), body)
	}
	return c28x_with_source(source, 16, body)
}

// MPYB multiplies T, which is signed, with an unsigned constant.
c28x_lift_mpyb :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	constant := &instruction.ops[2]
	if instruction.nops != 3 || constant.kind != .Imm {
		return nil
	}
	return set_product(&instruction.ops[0], il_mul(il_signed(32, read_t()), il_un(32, u64(constant.imm) & 0xff)))
}

// SQRA and SQRS accumulate P << PM, load T and square it.
c28x_lift_sqr :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	if instruction.nops != 1 {
		return nil
	}
	square := il_mul(il_signed(32, il_varl(C28X_VALUE)), il_signed(32, il_varl(C28X_VALUE)))
	body := il_seq(
		accumulate_shifted_product(instruction.id == .Sqrs),
		set_t(il_varl(C28X_VALUE)),
		il_setg("p", square),
	)
	return c28x_with_source(&instruction.ops[0], 16, body)
}

// MOVA, MOVS and MOVP T,loc16 add P << PM to ACC, subtract it or copy it, and load T.
// MOVAD also copies the loaded word to the next address like DMOV.
c28x_lift_accumulate_load_t :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	source := &instruction.ops[1]
	is_delay := instruction.id == .Movad
	if instruction.nops != 2 || is_delay && !c28x_is_memory(source) {
		return nil
	}
	product: ^il.Effect
	if instruction.id == .Movp {
		product = c28x_load_shifted_product()
	} else {
		product = accumulate_shifted_product(instruction.id == .Movs)
	}
	body := il_seq(product, set_t(il_varl(C28X_VALUE)))
	if !is_delay {
		return c28x_with_source(source, 16, body)
	}
	load := il_setl(C28X_VALUE, c28x_load(16))
	return c28x_access(source, il_seq(load, body, il_storew(c28x_address_above(1, 16), il_varl(C28X_VALUE))))
}

// What a multiplication of 32 bits does with ACC before P takes the new product.
@(private = "file")
Sum :: enum u8 {
	None,
	Add_Unsigned,
	Sub_Unsigned,
	Add_Shifted,
	Sub_Shifted,
}

@(private = "file")
Multiplication32 :: struct {
	// Keeps the high word of the product.
	is_high:          bool,
	is_xt_signed:     bool,
	is_source_signed: bool,
	sum:              Sum,
}

// SPRU430F "IMPYL" to "QMPYSL".
@(private = "file")
multiplication32 :: proc "contextless" (id: C28x_Instruction_Id) -> Multiplication32 {
	#partial switch id {
	case .Impyl:
		return {false, true, true, .None}
	case .Impyxul:
		return {false, true, false, .None}
	case .Impyal:
		return {false, true, true, .Add_Unsigned}
	case .Impysl:
		return {false, true, true, .Sub_Unsigned}
	case .Qmpyul:
		return {true, false, false, .None}
	case .Qmpyxul:
		return {true, true, false, .None}
	case .Qmpyal:
		return {true, true, true, .Add_Shifted}
	case .Qmpysl:
		return {true, true, true, .Sub_Shifted}
	}
	return {true, true, true, .None} // QMPYL
}

// XT times a location of 32 bits. The low word for P is a window of the product,
// which PM selects (SPRU430F "IMPYL P,XT,loc32"). ACC and the high word take the
// product as it is.
c28x_lift_mpy32 :: proc "contextless" (instruction: ^C28x_Instruction) -> ^il.Effect {
	target := &instruction.ops[0]
	if instruction.nops != 3 {
		return nil
	}
	how := multiplication32(instruction.id)
	extend_xt := il_signed if how.is_xt_signed else il_unsigned
	extend_source := il_signed if how.is_source_signed else il_unsigned
	product := il_setl("pr", il_mul(extend_xt(64, il_varg("xt")), extend_source(64, il_varl(C28X_VALUE))))
	word: ^il.Pure
	if how.is_high {
		word = il_shiftr0(il_varl("pr"), il_un(8, 32))
	} else {
		product = il_seq(product, il_setl("pv", il_varl("pr")))
		word = il_varl("pr") if c28x_is_register(target, .Acc) else c28x_shifted_product()
	}
	sum: ^il.Effect
	switch how.sum {
	case .None:
		sum = il_nop()
	case .Add_Unsigned, .Sub_Unsigned:
		sum = accumulate_unsigned("acc", il_varg("p"), how.sum == .Sub_Unsigned)
	case .Add_Shifted, .Sub_Shifted:
		sum = accumulate_shifted_product(how.sum == .Sub_Shifted)
	}
	body := il_seq(sum, product, set_product(target, il_unsigned(32, word)))
	return c28x_with_source(&instruction.ops[2], 32, body)
}
