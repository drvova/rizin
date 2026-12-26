// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the arithmetic and bitwise instructions of the C5000 families.
package rz_arch

import il "rz:il/odin"

@(private = "file")
is_register :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Reg
}

@(private = "file")
is_whole :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Reg && operand.reg.sub == .None
}

@(private = "file")
is_half :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Reg && c55_is_half(operand.reg)
}

// The memory word with the given number of bits. The cell has the extended
// pointer. nil if the addressing mode is not lifted.
@(private = "file")
read_cell :: proc "contextless" (family: ^C55_Family, cell: ^C55_Operand, width: u32, is_unsigned: bool) -> ^il.Pure {
	if !c55_is_common_mode(cell.amode) {
		return nil
	}
	value := c55_read(family, cell)
	return c55_resize(value, c55_access_width(cell), width, is_unsigned) if value != nil else nil
}

// add and sub with dbl(Lmem):
//   ACy = ACx +- dbl(Lmem), or ACy = dbl(Lmem) - ACx if the memory is the second
//   operand of `sub`
@(private = "file")
lift_with_long :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary, position: int) -> ^il.Effect {
	memory, source, destination := &instruction.ops[position], &instruction.ops[1 - position], &instruction.ops[2]
	if !is_whole(source) || !is_whole(destination) || !c55_is_plain_memory(memory) {
		return nil
	}
	result := c55_variable(family, destination.reg) or_else {}
	if result.name == nil || c55_register_width(family, source.reg) == 0 {
		return nil
	}
	cell := c55_with_extended_pointer(memory^)
	long := read_cell(family, &cell, result.width, cell.uns)
	if long == nil {
		return nil
	}
	other := c55_register_value(family, source.reg, result.width, false)
	value := il_sub(long, other) if position == 1 else c55_combine(operation, other, long)
	return c55_with_updates(family, c55_set(result, value), &cell)
}

// add Smem, [src,] dst
@(private = "file")
lift_add_memory :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	source, destination := &instruction.ops[1], &instruction.ops[instruction.n_ops - 1]
	if !is_whole(source) && !is_half(source) || !is_whole(destination) {
		return nil
	}
	result := c55_variable(family, destination.reg) or_else {}
	if result.name == nil || c55_register_width(family, source.reg) == 0 {
		return nil
	}
	cell := c55_with_extended_pointer(instruction.ops[0])
	word := read_cell(family, &cell, result.width, cell.uns)
	if word == nil {
		return nil
	}
	augend := il_signed(result.width, c55_read(family, source)) if is_half(source) else c55_register_value(family, source.reg, result.width, false)
	return c55_with_update_after(family, c55_set(result, il_add(augend, word)), &cell, destination.reg)
}

// The memory operand and the lower 16 bits of a register, written to a word of
// an accumulator: ACy.l = ACx.l & Smem, or ACy.l = Smem - ACx.l.
@(private = "file")
lift_half_with_memory :: proc "contextless" (family: ^C55_Family, memory, source, destination: ^C55_Operand, operation: C55_Binary) -> ^il.Effect {
	if c55_register_width(family, source.reg) == 0 {
		return nil
	}
	cell := c55_with_extended_pointer(memory^)
	word := read_cell(family, &cell, 16, true)
	if word == nil {
		return nil
	}
	other := c55_read_word(family, source)
	effect: ^il.Effect
	if c55_is_bitwise(operation) {
		effect = c55_write(family, destination, c55_combine(operation, other, word))
	} else {
		effect = c55_write_arithmetic_half(family, destination, c55_combine(operation, word, other))
	}
	return c55_with_updates(family, effect, &cell) if effect != nil else nil
}

// add and sub of a constant or a word of an accumulator, written to such a word:
//   dst +-= #K or src, dst = src +- #K, dst = src1 +- src2
@(private = "file")
lift_half_arithmetic :: proc "contextless" (family: ^C55_Family, operands: []C55_Operand, operation: C55_Binary) -> ^il.Effect {
	destination := &operands[len(operands) - 1]
	left, right: ^il.Pure
	#partial switch operands[0].kind {
	case .Imm:
		source := &operands[1]
		if operands[0].addr || operands[0].sh_left || operands[0].shamt != 0 || !is_half(source) {
			return nil
		}
		left, right = c55_read(family, source), il_u16(operands[0].imm & 0xffff)
	case .Reg:
		if !is_half(&operands[0]) || !c55_is_unshifted(&operands[0]) || !is_half(&operands[1]) {
			return nil
		}
		if len(operands) == 2 {
			left, right = c55_read(family, destination), c55_read(family, &operands[0])
		} else {
			left, right = c55_read(family, &operands[0]), c55_read(family, &operands[1])
		}
	}
	if left == nil || right == nil {
		il.rz_il_op_pure_free(left)
		il.rz_il_op_pure_free(right)
		return nil
	}
	return c55_write_arithmetic_half(family, destination, c55_combine(operation, left, right))
}

// Smem op= #K
@(private = "file")
lift_memory_update :: proc "contextless" (family: ^C55_Family, memory: ^C55_Operand, constant: u64, operation: C55_Binary) -> ^il.Effect {
	cell := c55_with_extended_pointer(memory^)
	width := c55_access_width(&cell)
	present := c55_read(family, &cell)
	if present == nil {
		return nil
	}
	value := il_un(width, constant) if !c55_is_bitwise(operation) else c55_resize(il_u16(constant & 0xffff), 16, width, true)
	return c55_with_updates(family, c55_write(family, &cell, c55_combine(operation, present, value)), &cell)
}

// add and sub
c55_lift_arithmetic :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	if instruction.n_ops < 2 {
		return nil
	}
	operands := instruction.ops[:instruction.n_ops]
	count := len(operands)
	source, destination := &operands[0], &operands[1]
	if count == 3 {
		position := 0 if source.kind == .Mem && source.dbl else 1
		is_long := operands[position].kind == .Mem && operands[position].dbl
		if is_long && (position == 0 || operation == .Sub) {
			return lift_with_long(family, instruction, operation, position)
		}
		if operation == .Sub && is_half(source) && c55_is_plain_memory(destination) && is_half(&operands[2]) {
			return lift_half_with_memory(family, destination, source, &operands[2], .Sub)
		}
	}
	if operation == .Add && count <= 3 && c55_is_plain_memory(source) {
		return lift_add_memory(family, instruction)
	}
	if count <= 3 && is_half(&operands[count - 1]) {
		return lift_half_arithmetic(family, operands, operation)
	}
	#partial switch source.kind {
	case .Imm:
		if source.addr || !c55_is_unshifted(source) {
			return nil
		}
		if count == 2 && c55_is_plain_memory(destination) {
			return lift_memory_update(family, destination, source.imm, operation) if c55_is_common_mode(destination.amode) else nil
		}
		variable := c55_variable(family, destination.reg) or_else {}
		if source.imm_signed || !is_whole(destination) || variable.name == nil {
			return nil
		}
		// The constant of aadd #K8, sp has a sign.
		constant := u64(i64(i8(source.imm))) if destination.reg.cls == .Sp else source.imm
		return c55_set(variable, c55_combine(operation, c55_get(variable), il_un(variable.width, constant)))
	case .Reg:
		from := c55_variable(family, source.reg) or_else {}
		to := c55_variable(family, destination.reg) or_else {}
		if !is_whole(source) || !is_whole(destination) || !c55_is_unshifted(source) {
			return nil
		}
		if from.name == nil || to.name == nil || to.width < from.width {
			return nil
		}
		return c55_set(to, c55_combine(operation, c55_get(to), c55_register_value(family, source.reg, to.width, false)))
	}
	return nil
}

// btst, btstset, btstclr, btstnot #k4, Smem, TCx: test a bit of the memory and
// change it.
@(private = "file")
lift_memory_bit :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, flag: u32) -> ^il.Effect {
	cell := c55_with_extended_pointer(instruction.ops[1])
	width := u32(32) if cell.dbl else 16
	bit := instruction.ops[0].imm
	if bit >= u64(width) {
		return nil
	}
	cell.access = type_of(cell.access)(width)
	word := c55_read(family, &cell)
	if word == nil {
		return nil
	}
	effect := c55_set_flag(flag, il_lsb(il_shiftr0(word, il_un(6, bit))))
	mask := u64(1) << bit
	changed: ^il.Pure
	#partial switch C55x_Id(instruction.id) {
	case .Btstset:
		changed = il_logor(c55_read(family, &cell), il_un(width, mask))
	case .Btstclr:
		changed = il_logand(c55_read(family, &cell), il_un(width, ~mask & (1 << width - 1)))
	case .Btstnot:
		changed = il_logxor(c55_read(family, &cell), il_un(width, mask))
	}
	if changed != nil {
		effect = il_seq(effect, c55_write(family, &cell, changed))
	}
	return c55_with_updates(family, effect, &cell)
}

// btst @#k, src, TCx
@(private = "file")
lift_register_bit :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	value := c55_read(family, &instruction.ops[1])
	if value == nil {
		return nil
	}
	bit := il_lsb(il_shiftr0(value, il_un(6, instruction.ops[0].imm & 0x3f)))
	return c55_set_flag(status_flag(&instruction.ops[2]), bit)
}

// TC1 or TC2 for the flag operand of an instruction which writes one of them.
@(private = "file")
status_flag :: proc "contextless" (operand: ^C55_Operand) -> u32 {
	return C55_TC2 if operand.cond_flag & 1 != 0 else C55_TC1
}

// and, or and xor. Narrower values are extended with zeros.
c55_lift_bitwise :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	if instruction.n_ops < 2 {
		return nil
	}
	operands := &instruction.ops
	count := instruction.n_ops
	source, destination := &operands[0], &operands[1]
	if operation == .And && count >= 3 && source.kind == .Imm && source.is_bit && is_register(destination) {
		if operands[2].kind == .Cond && operands[2].cond_is_flag {
			return lift_register_bit(family, instruction)
		}
	}
	if count == 3 && c55_is_plain_memory(source) && is_register(destination) && is_register(&operands[2]) {
		result := &operands[2]
		if is_half(result) {
			return lift_half_with_memory(family, source, destination, result, operation)
		}
		if result.reg.sub == .None {
			return lift_memory_to_register(family, source, destination, result, operation)
		}
	}
	if source.kind == .Imm && destination.kind == .Mem {
		is_modified := destination.shamt != 0 || destination.sh_mem_reg_set || destination.mem_round
		if is_modified || destination.byte_sel == 1 || destination.byte_sel == 2 || !c55_is_constant_store_mode(destination.amode) {
			return nil
		}
		if count >= 3 {
			if flag, ok := c55_test_flag(&operands[2]); ok {
				return lift_memory_bit(family, instruction, flag)
			}
		}
		return lift_memory_update(family, destination, source.imm, operation)
	}
	if !is_register(source) || !is_register(destination) || !c55_is_unshifted(source) {
		return nil
	}
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil {
		return nil
	}
	if !is_half(source) && !is_half(destination) && from.width == to.width {
		if !is_whole(source) || !is_whole(destination) {
			return nil
		}
		return c55_set(to, c55_combine(operation, c55_get(to), c55_get(from)))
	}
	// Combine the lower words, the higher bits of the destination stay.
	other := c55_read_word(family, source)
	value := c55_combine(operation, c55_read_word(family, destination), other)
	if to.width <= 16 {
		return c55_set(to, value)
	}
	if destination.reg.sub == .Hi {
		return c55_set_high_word(to, value)
	}
	low := destination^
	low.reg.sub = .Lo
	return c55_write(family, &low, value)
}

// and, or, xor Smem, src, dst
@(private = "file")
lift_memory_to_register :: proc "contextless" (family: ^C55_Family, memory, source, destination: ^C55_Operand, operation: C55_Binary) -> ^il.Effect {
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil || !c55_is_common_mode(memory.amode) {
		return nil
	}
	cell := c55_with_extended_pointer(memory^)
	word := c55_read(family, &cell)
	if word == nil {
		return nil
	}
	word = il_unsigned(to.width, word)
	other: ^il.Pure
	if source.reg.sub == .None && from.width == to.width {
		other = c55_get(from)
	} else {
		other = il_unsigned(to.width, c55_read_word(family, source))
	}
	return c55_with_update_after(family, c55_set(to, c55_combine(operation, other, word)), &cell, destination.reg)
}

// not src, dst
c55_lift_not :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	source, destination := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || !is_register(source) || !is_register(destination) || !c55_is_unshifted(source) {
		return nil
	}
	to := c55_variable(family, destination.reg) or_else {}
	from := c55_variable(family, source.reg) or_else {}
	if to.name == nil || from.name == nil {
		return nil
	}
	if is_half(destination) {
		return c55_write(family, destination, il_lognot(c55_read_word(family, source)))
	}
	if !is_whole(destination) {
		return nil
	}
	if to.width == 16 {
		return c55_set(to, il_lognot(c55_read_word(family, source)))
	}
	return c55_set(to, il_lognot(c55_get(from))) if is_whole(source) && from.width == to.width else nil
}

// and, or, xor Smem, [src,] dst for registers with the same width.
c55_lift_with_memory :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	if instruction.n_ops < 2 {
		return nil
	}
	destination := &instruction.ops[instruction.n_ops - 1]
	source := &instruction.ops[1] if instruction.n_ops >= 3 else destination
	if instruction.ops[0].kind != .Mem || !is_whole(source) || !is_whole(destination) {
		return nil
	}
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil || from.width != to.width {
		return nil
	}
	cell := c55_with_extended_pointer(instruction.ops[0])
	word := c55_read(family, &cell)
	if word == nil {
		return nil
	}
	if from.width >= 40 {
		word = il_unsigned(from.width, word)
	}
	return c55_with_update_after(family, c55_set(to, c55_combine(operation, c55_get(from), word)), &cell, destination.reg)
}

// add and sub Xmem, Ymem, ACx: ACx = (Xmem << 16) +- (Ymem << 16)
c55_lift_dual_memory :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	operands := &instruction.ops
	if instruction.n_ops < 3 || operands[0].kind != .Mem || operands[1].kind != .Mem || !is_whole(&operands[2]) || operands[2].reg.cls != .Ac {
		return nil
	}
	destination, ok := c55_variable(family, operands[2].reg)
	if !ok {
		return nil
	}
	x := c55_with_extended_pointer(operands[0])
	y := c55_with_extended_pointer(operands[1])
	first, second := c55_read(family, &x), c55_read(family, &y)
	if first == nil || second == nil {
		il.rz_il_op_pure_free(first)
		il.rz_il_op_pure_free(second)
		return nil
	}
	shifted :: proc "contextless" (word: ^il.Pure) -> ^il.Pure {
		return il_shiftl0(il_signed(40, word), il_u8(16))
	}
	return c55_with_updates(family, c55_set(destination, c55_combine(operation, shifted(first), shifted(second))), &x, &y)
}

// The operations of the address unit with a register or a constant: amov, aadd,
// asub, and the forms of the data unit that work the same way.
c55_lift_address_unit :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	source, destination := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || !is_register(destination) {
		return nil
	}
	to, ok := c55_variable(family, destination.reg)
	if !ok {
		return nil
	}
	operation, is_binary := c55_binary_operation(instruction.lop)
	value: ^il.Pure
	#partial switch source.kind {
	case .Imm:
		if source.imm >> to.width != 0 {
			return nil
		}
		constant := source.imm
		if destination.reg.cls == .Sp {
			constant = u64(i64(i8(constant)))
		} else if destination.reg.cls == .Ac && source.width == 16 {
			constant = u64(i64(i16(constant)))
		}
		value = il_un(to.width, constant)
	case .Reg:
		is_signed := is_binary && !c55_is_bitwise(operation) && source.reg.cls != .Xar
		value = c55_register_value(family, source.reg, to.width, !is_signed)
	}
	if value == nil {
		return nil
	}
	return c55_set(to, c55_combine(operation, c55_get(to), value) if is_binary else value)
}

// rptadd and rptsub CSR, src: only the change of CSR, the repetition of the next
// instruction is not modelled.
c55_lift_repeat_count :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	destination, source := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || !is_register(destination) {
		return nil
	}
	to, ok := c55_variable(family, destination.reg)
	if !ok {
		return nil
	}
	value: ^il.Pure
	#partial switch source.kind {
	case .Imm:
		value = il_un(to.width, source.imm) if source.imm >> to.width == 0 else nil
	case .Reg:
		value = c55_register_value(family, {cls = source.reg.cls, num = source.reg.num}, to.width, true)
	}
	if value == nil {
		return nil
	}
	return c55_set(to, c55_combine(.Add if instruction.lop == .Rptadd else .Sub, c55_get(to), value))
}

// cmp, cmpand and cmpor src RELOP dst, [TCx,] TCy
c55_lift_compare :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	is_combined := instruction.lop != .Cmp
	count := 3 if is_combined else 2
	comparison, result := &instruction.ops[0], &instruction.ops[count - 1]
	if int(instruction.n_ops) < count || comparison.kind != .Cond || !comparison.cmp_to_reg || result.kind != .Cond || !result.cond_is_flag {
		return nil
	}
	input := &instruction.ops[1]
	if is_combined && (input.kind != .Cond || !input.cond_is_flag) {
		return nil
	}
	value := c55_compare_registers(family, comparison, instruction.uns_all)
	if value == nil {
		return nil
	}
	if is_combined {
		is_set := il_inv(il_is_zero(il_logand(il_varg("st0_55"), il_u16(1 << status_flag(input)))))
		if input.cond_flag >= 20 {
			is_set = il_inv(is_set)
		}
		value = il_and(value, is_set) if instruction.lop == .Cmpand else il_or(value, is_set)
	}
	return c55_set_flag(status_flag(result), value)
}

@(private = "file")
less :: proc "contextless" (a, b: ^il.Pure) -> ^il.Pure {
	return il_and(il_sle(a, b), il_inv(il_eq(il_dup(a), il_dup(b))))
}

// neg, max, min, abs, round, sat, addv [src,] dst for registers with the same
// width, neg also for the words of accumulators.
c55_lift_unary :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	if instruction.n_ops < 1 {
		return nil
	}
	source := &instruction.ops[0]
	destination := &instruction.ops[1 if instruction.n_ops >= 2 else 0]
	if instruction.lop == .Neg && is_half(source) && is_half(destination) {
		word := c55_read(family, source)
		return c55_write(family, destination, il_sub(il_u16(0), word)) if word != nil else nil
	}
	if !is_whole(source) || !is_whole(destination) || !c55_is_unshifted(source) {
		return nil
	}
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil || from.width != to.width {
		return nil
	}
	zero :: proc "contextless" (variable: C55_Variable) -> ^il.Pure {
		return il_un(variable.width, 0)
	}
	#partial switch instruction.lop {
	case .Neg:
		return c55_set(to, il_sub(zero(to), c55_get(from)))
	case .Max:
		return c55_set(to, il_ite(il_inv(il_sle(c55_get(from), c55_get(to))), c55_get(from), c55_get(to)))
	case .Min:
		return c55_set(to, il_ite(less(c55_get(from), c55_get(to)), c55_get(from), c55_get(to)))
	case .Abs:
		return c55_set(to, il_ite(less(c55_get(from), zero(to)), il_sub(zero(to), c55_get(from)), c55_get(from)))
	case .Round:
		return c55_set(to, il_logand(il_add(c55_get(from), il_un(to.width, 0x8000)), il_un(to.width, 0xffffff0000)))
	case .Sat:
		return lift_saturate(from, to, instruction.round) if to.width == 40 else nil
	case .Addv:
		if to.width != 40 {
			return nil
		}
		high := c55_multiplicand(from)
		sum := il_add(c55_get(to), il_ite(il_msb(high), il_sub(zero(to), il_dup(high)), il_dup(high)))
		return c55_set(to, c55_rounded(sum) if C55x_Id(instruction.id) == .Addrv else sum)
	}
	return nil
}

// Limit an accumulator to 32 signed bits.
@(private = "file")
lift_saturate :: proc "contextless" (from, to: C55_Variable, is_rounded: bool) -> ^il.Effect {
	highest, lowest := u64(0x7fffffff), u64(0xff80000000)
	value := c55_rounded(c55_get(from)) if is_rounded else c55_get(from)
	limited := il_ite(less(il_varl("value"), il_un(40, lowest)), il_un(40, lowest), il_varl("value"))
	is_above := il_inv(il_sle(il_varl("value"), il_un(40, highest)))
	return il_seq(il_setl("value", value), c55_set(to, il_ite(is_above, il_un(40, highest), limited)))
}

// bclr and bset for a named bit of ST0_55. The operand is the register with the
// number of the first name plus the position of the bit.
c55_lift_status_bit :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	FIRST_NAME :: 192
	// The bits below are the data page, they are not lifted.
	LOWEST_FLAG :: 9
	name, status := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || !is_register(name) || !is_register(status) || name.reg.cls != .Special {
		return nil
	}
	if name.reg.num < FIRST_NAME + LOWEST_FLAG || name.reg.num > FIRST_NAME + 15 {
		return nil
	}
	variable, ok := c55_variable(family, status.reg)
	if !ok {
		return nil
	}
	mask := u64(1) << (name.reg.num - FIRST_NAME)
	all := u64(1) << variable.width - 1
	set := il_logor(c55_get(variable), il_un(variable.width, mask & all))
	cleared := il_logand(c55_get(variable), il_un(variable.width, ~mask & all))
	return c55_set(variable, il_ite(il_true() if instruction.lop == .Stbitset else il_false(), set, cleared))
}

// bclr, bset and bnot for a bit of a register. The number counts from the lowest
// bit of the selected part, the one of a status register has four bits.
c55_lift_bit :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	number, register := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || number.kind != .Imm || !is_register(register) {
		return nil
	}
	variable, ok := c55_variable(family, register.reg)
	if !ok {
		return nil
	}
	bit := u32(number.imm & 0xf)
	if number.is_bit {
		bit = u32(number.imm)
		#partial switch register.reg.sub {
		case .Hi:
			bit += 16
		case .Guard:
			bit += 32
		}
	}
	if bit >= variable.width {
		return nil
	}
	mask := u64(1) << bit
	value := c55_get(variable)
	#partial switch instruction.lop {
	case .Bitclr:
		value = il_logand(value, il_un(variable.width, ~mask & (1 << variable.width - 1)))
	case .Bitset:
		value = il_logor(value, il_un(variable.width, mask))
	case:
		value = il_logxor(value, il_un(variable.width, mask))
	}
	return c55_set(variable, value)
}
