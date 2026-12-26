// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the multiplications of the C5000 families and of the parallel
// operations with them.
package rz_arch

import il "rz:il/odin"

@(private = "file")
T3 :: C55_Register {
	cls = .T,
	num = 3,
}

// One multiplication, which can be added to an accumulator.
@(private = "file")
Product :: struct {
	// The factors, the accumulator that takes part if there are four operands,
	// and the destination. A square has only one factor.
	operands:        []C55_Operand,
	// .Mac or .Mas, any other one is a plain multiplication
	operation:       C55_Lift_Op,
	round:           bool,
	// Shift the accumulator to the right by 16 before
	shift16:         bool,
	square:          bool,
	// Copy the first factor from the memory to T3
	side_load:       bool,
	// The caller updates the address registers
	without_updates: bool,
}

// An accumulator as a whole.
c55_accumulator :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand) -> (accumulator: C55_Variable, ok: bool) {
	if operand.kind != .Reg {
		return
	}
	accumulator, ok = c55_variable(family, operand.reg)
	return accumulator, ok && accumulator.width == 40
}

// A factor with 40 bits: a word of the memory, a register with 16 bits or the
// high word of an accumulator. The memory operand has the extended pointer.
@(private = "file")
factor :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand) -> ^il.Pure {
	if operand.kind == .Mem {
		word := c55_read(family, operand)
		return c55_extend(40, word, operand.uns) if word != nil else nil
	}
	variable, ok := c55_variable(family, operand.reg)
	switch {
	case ok && variable.width == 16:
		return c55_extend(40, c55_get(variable), operand.uns)
	case ok && variable.width == 40:
		return c55_multiplicand(variable)
	}
	return nil
}

@(private = "file")
is_factor :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Mem || operand.kind == .Reg && operand.reg.sub == .None && c55_is_unshifted(operand)
}

@(private = "file")
shift16_left :: proc "contextless" (value: ^il.Pure) -> ^il.Pure {
	return il_shiftl0(value, il_u8(16))
}

@(private = "file")
lift_product :: proc "contextless" (family: ^C55_Family, product: Product) -> ^il.Effect {
	operands := product.operands
	count := len(operands)
	if count < 2 || count > 4 {
		return nil
	}
	destination := &operands[count - 1]
	first := &operands[0]
	second, source: ^C55_Operand
	if product.square {
		second = first
		source = &operands[1] if count == 3 else destination
	} else {
		second = &operands[1]
		source = &operands[2] if count == 4 else destination
	}
	if destination.reg.sub != .None || source.reg.sub != .None || !is_factor(first) || !is_factor(second) {
		return nil
	}
	result := c55_accumulator(family, destination) or_else {}
	accumulator := c55_accumulator(family, source) or_else {}
	if result.name == nil || accumulator.name == nil {
		return nil
	}
	first_pointer := c55_with_extended_pointer(first^)
	second_pointer := c55_with_extended_pointer(second^)
	left := factor(family, &first_pointer)
	right := factor(family, &second_pointer)
	if left == nil || right == nil {
		il.rz_il_op_pure_free(left)
		il.rz_il_op_pure_free(right)
		return nil
	}
	value := il_mul(left, right)
	if product.operation == .Mac || product.operation == .Mas {
		sum := c55_get(accumulator)
		if product.shift16 {
			sum = il_shiftr(il_msb(il_dup(sum)), sum, il_un(6, 16))
		}
		value = il_add(sum, value) if product.operation == .Mac else il_sub(sum, value)
	}
	effect := c55_set(result, c55_rounded(value) if product.round else value)
	// T3 can be a factor, it is written last.
	side: C55_Variable
	if product.side_load && first.kind == .Mem {
		side = c55_variable(family, T3) or_else {}
	}
	if side.name != nil {
		effect = il_seq(effect, c55_set(side, c55_read(family, &first_pointer)))
	}
	if product.without_updates {
		return effect
	}
	if side.name != nil {
		effect = c55_with_update_after(family, effect, &first_pointer, T3)
	} else {
		effect = c55_with_updates(family, effect, &first_pointer)
	}
	if second != first && second != destination {
		effect = c55_with_updates(family, effect, &second_pointer)
	}
	return effect
}

// Multiplications in registers or the memory: mpy, mac, mas and the squares.
c55_lift_multiply :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	product := Product {
		operation = instruction.lop,
		round     = instruction.round,
		shift16   = instruction.shift16,
		square    = instruction.square,
		side_load = instruction.side_load,
	}
	if instruction.n_ops >= 1 && instruction.ops[0].kind == .Imm {
		return nil
	}
	if instruction.n_ops == 1 {
		// The accumulator is both factors and the destination.
		both := [2]C55_Operand{instruction.ops[0], instruction.ops[0]}
		product.operands = both[:]
		return lift_product(family, product)
	}
	operands := instruction.ops
	if instruction.uns_all {
		operands[0].uns = true
		operands[1].uns = true
	}
	product.operands = operands[:instruction.n_ops]
	return lift_product(family, product)
}

// Two parallel multiplications with a common coefficient. The operands of the
// first one are the slots 0 to 2, those of the second one 3 to 5. The first one
// can be an `amar`, which only updates its address register. Both read their
// operands before the registers change, and the register of the coefficient
// changes once.
c55_lift_dual :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	effect := lift_product(
		family,
		{operands = instruction.ops[3:6], operation = instruction.lop2, round = instruction.round, shift16 = instruction.shift2, without_updates = true},
	)
	if effect == nil {
		return nil
	}
	if !instruction.amar1 {
		first := lift_product(
			family,
			{operands = instruction.ops[0:3], operation = instruction.lop, round = instruction.round, shift16 = instruction.shift1, without_updates = true},
		)
		if first == nil {
			il.rz_il_op_effect_free(effect)
			return nil
		}
		effect = il_seq(first, effect)
	}
	x := c55_with_extended_pointer(instruction.ops[0])
	y := c55_with_extended_pointer(instruction.ops[3])
	coefficient := c55_with_extended_pointer(instruction.ops[4])
	return c55_with_updates(family, effect, &x, &y, &coefficient)
}

// The multiplications of filters, whose second part computes the other
// accumulator from the memory:
//   firsadd, firssub Xmem, Ymem, Cmem, ACx, ACy
//     ACy += ACx(32-16) * Cmem :: ACx = (Xmem << 16) +- (Ymem << 16)
//   sqdst, abdst Xmem, Ymem, ACx, ACy
//     ACy += ACx(32-16) ** 2 or its absolute value :: ACx = (Xmem << 16) - (Ymem << 16)
//   lms Xmem, Ymem, ACx, ACy
//     ACy += Xmem * Ymem :: ACx = rounded(ACx + (Xmem << 16))
c55_lift_filter :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	is_fir := instruction.lop == .Firsadd || instruction.lop == .Firssub
	count := 5 if is_fir else 4
	if int(instruction.n_ops) != count {
		return nil
	}
	ac_x := c55_accumulator(family, &instruction.ops[count - 2]) or_else {}
	ac_y := c55_accumulator(family, &instruction.ops[count - 1]) or_else {}
	if ac_x.name == nil || ac_y.name == nil {
		return nil
	}
	pointers: [3]C55_Operand
	values: [3]^il.Pure
	for index in 0 ..< count - 2 {
		pointers[index] = c55_with_extended_pointer(instruction.ops[index])
		values[index] = factor(family, &pointers[index])
		if values[index] == nil {
			for value in values[:index] {
				il.rz_il_op_pure_free(value)
			}
			return nil
		}
	}
	x, y := values[0], values[1]
	effect: ^il.Effect
	#partial switch instruction.lop {
	case .Firsadd, .Firssub:
		product := il_mul(c55_multiplicand(ac_x), values[2])
		sum := c55_combine(.Add if instruction.lop == .Firsadd else .Sub, shift16_left(x), shift16_left(y))
		effect = il_seq(c55_set(ac_y, il_add(c55_get(ac_y), product)), c55_set(ac_x, sum))
	case .Sqdst, .Abdst:
		high := c55_multiplicand(ac_x)
		term: ^il.Pure
		if instruction.lop == .Sqdst {
			term = il_mul(high, il_dup(high))
		} else {
			term = il_ite(il_sle(high, il_un(40, 0)), il_sub(il_un(40, 0), il_dup(high)), il_dup(high))
		}
		difference := il_sub(shift16_left(x), shift16_left(y))
		effect = il_seq(c55_set(ac_y, il_add(c55_get(ac_y), term)), c55_set(ac_x, difference))
	case .Lms:
		// Both accumulators can be the same one.
		sum := c55_rounded(il_add(il_varl("lms_acx"), shift16_left(il_dup(x))))
		effect = il_seq(il_setl("lms_acx", c55_get(ac_x)), c55_set(ac_y, il_add(c55_get(ac_y), il_mul(x, y))))
		effect = il_seq(effect, c55_set(ac_x, sum))
	}
	return c55_with_updates(family, effect, &pointers[0], &pointers[1], &pointers[2])
}

// mac, mas or mpy Xmem, Tx, ACx :: mov Ymem << #16, ACy
c55_lift_multiply_and_load :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	if instruction.n_ops != 5 {
		return nil
	}
	destination, ok := c55_accumulator(family, &instruction.ops[4])
	if !ok {
		return nil
	}
	y := c55_with_extended_pointer(instruction.ops[3])
	loaded := factor(family, &y)
	if loaded == nil {
		return nil
	}
	product := lift_product(
		family,
		{operands = instruction.ops[0:3], operation = instruction.lop, round = instruction.round, side_load = instruction.side_load, without_updates = true},
	)
	if product == nil {
		il.rz_il_op_pure_free(loaded)
		return nil
	}
	effect := il_seq(product, c55_set(destination, shift16_left(loaded)))
	x := c55_with_extended_pointer(instruction.ops[0])
	return c55_with_updates(family, effect, &x, &y)
}

// mpyk #K, ACx, ACy and mack Tx, #K, ACx, ACy
c55_lift_multiply_constant :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	is_accumulating := instruction.lop == .Mack
	count := 4 if is_accumulating else 3
	if int(instruction.n_ops) < count {
		return nil
	}
	operands := instruction.ops[:count]
	source, destination := &operands[count - 2], &operands[count - 1]
	constant := &operands[count - 3]
	if source.reg.cls != .Ac || destination.reg.cls != .Ac {
		return nil
	}
	if is_accumulating && operands[0].reg.cls != .T || !is_accumulating && c55_is_half(source.reg) {
		return nil
	}
	source_variable := c55_variable(family, source.reg) or_else {}
	result := c55_variable(family, destination.reg) or_else {}
	if source_variable.name == nil || result.name == nil {
		return nil
	}
	// The constant has its sign in the highest bit of its field.
	extended := u64(i64(i8(constant.imm))) if constant.width == 8 else u64(i64(i16(constant.imm)))
	value: ^il.Pure
	if is_accumulating {
		coefficient, ok := c55_variable(family, operands[0].reg)
		if !ok {
			return nil
		}
		product := il_mul(il_signed(40, c55_get(coefficient)), il_un(40, extended))
		value = il_add(c55_get(source_variable), product)
	} else {
		value = il_mul(il_un(40, extended), c55_multiplicand(source_variable))
	}
	return c55_set(result, c55_rounded(value) if instruction.round else value)
}
