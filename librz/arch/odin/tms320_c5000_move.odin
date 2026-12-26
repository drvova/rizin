// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the instructions of the C5000 families which move data: between
// registers and the memory, and to and from the stack.
package rz_arch

import il "rz:il/odin"

// The addressing modes for constants which are written to the memory.
c55_is_constant_store_mode :: proc "contextless" (mode: C55_Address_Mode) -> bool {
	return mode != .Abs16 && c55_is_common_mode(mode)
}

@(private = "file")
is_selected_byte :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.byte_sel == 1 || operand.byte_sel == 2
}

// Whether the memory operand is a word, or a byte with byte().
@(private = "file")
is_unmodified :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.shamt == 0 && !operand.sh_mem_reg_set && !operand.mem_round && !is_selected_byte(operand)
}

// The memory operand with its extended pointer, and one byte wide for byte().
@(private = "file")
memory_cell :: proc "contextless" (operand: ^C55_Operand) -> C55_Operand {
	cell := c55_with_extended_pointer(operand^)
	if cell.byte_sel == 3 {
		cell.access = 8
	}
	return cell
}

// Insert 16 bits into the high word of an accumulator.
c55_set_high_word :: proc "contextless" (variable: C55_Variable, word: ^il.Pure) -> ^il.Effect {
	kept := il_logand(c55_get(variable), il_un(variable.width, 0xff0000ffff))
	return c55_set(variable, il_logor(kept, il_shiftl0(il_unsigned(variable.width, word), il_un(6, 16))))
}

@(private = "file")
lift_load :: proc "contextless" (family: ^C55_Family, memory, register: ^C55_Operand) -> ^il.Effect {
	variable, ok := c55_variable(family, register.reg)
	if !ok || !is_unmodified(memory) || !c55_is_common_mode(memory.amode) {
		return nil
	}
	cell := memory_cell(memory)
	value := c55_read(family, &cell)
	if value == nil {
		return nil
	}
	width := 16 if c55_is_half(register.reg) else variable.width
	effect := c55_write(family, register, c55_resize(value, c55_access_width(&cell), width, cell.uns))
	return c55_with_update_after(family, effect, &cell, register.reg) if effect != nil else nil
}

@(private = "file")
lift_store :: proc "contextless" (family: ^C55_Family, register, memory: ^C55_Operand) -> ^il.Effect {
	if !is_unmodified(memory) || !c55_is_common_mode(memory.amode) {
		return nil
	}
	value := c55_read(family, register)
	if value == nil {
		return nil
	}
	cell := memory_cell(memory)
	value = c55_resize(value, c55_register_width(family, register.reg), c55_access_width(&cell), true)
	effect := c55_write(family, &cell, value)
	return c55_with_updates(family, effect, &cell) if effect != nil else nil
}

// mov Smem << #sh, ACx
@(private = "file")
lift_shifted_load :: proc "contextless" (family: ^C55_Family, memory, register: ^C55_Operand) -> ^il.Effect {
	variable, ok := c55_variable(family, register.reg)
	if !ok || variable.width < 24 || !c55_is_common_mode(memory.amode) {
		return nil
	}
	cell := c55_with_extended_pointer(memory^)
	value := c55_read(family, &cell)
	if value == nil {
		return nil
	}
	shifted := il_shiftl0(c55_extend(variable.width, value, memory.uns), il_u8(u64(memory.shamt)))
	return c55_with_updates(family, c55_set(variable, shifted), &cell)
}

@(private = "file")
lift_copy :: proc "contextless" (family: ^C55_Family, source, destination: ^C55_Operand) -> ^il.Effect {
	is_byte := source.byte_sel == 3
	if !is_unmodified(source) || !is_unmodified(destination) || is_byte != (destination.byte_sel == 3) {
		return nil
	}
	if !c55_is_common_mode(source.amode) || !c55_is_common_mode(destination.amode) {
		return nil
	}
	from, to := memory_cell(source), memory_cell(destination)
	value := c55_read(family, &from)
	effect := c55_write(family, &to, value) if value != nil else nil
	return c55_with_updates(family, effect, &from, &to) if effect != nil else nil
}

// mov Xmem, Ymem, both can be dbl().
c55_lift_dual_move :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	if instruction.n_ops < 2 || instruction.ops[0].kind != .Mem || instruction.ops[1].kind != .Mem {
		return nil
	}
	from := c55_with_extended_pointer(instruction.ops[0])
	to := c55_with_extended_pointer(instruction.ops[1])
	value := c55_read(family, &from)
	effect := c55_write(family, &to, value) if value != nil else nil
	return c55_with_updates(family, effect, &from, &to) if effect != nil else nil
}

// mov #K, Smem. K8 has a sign.
@(private = "file")
lift_constant_store :: proc "contextless" (family: ^C55_Family, constant, memory: ^C55_Operand) -> ^il.Effect {
	if !is_unmodified(memory) || !c55_is_constant_store_mode(memory.amode) {
		return nil
	}
	cell := c55_with_extended_pointer(memory^)
	address := c55_address(family, &cell)
	if address == nil {
		return nil
	}
	value := u64(i64(i8(constant.imm))) if constant.width == 8 else constant.imm & 0xffff
	stored := c55_resize(il_u16(value), 16, c55_access_width(&cell), true)
	return c55_with_updates(family, il_storew(address, stored), &cell)
}

// mov #K, dst
@(private = "file")
lift_constant :: proc "contextless" (family: ^C55_Family, constant, destination: ^C55_Operand) -> ^il.Effect {
	variable, ok := c55_variable(family, destination.reg)
	if !ok || constant.addr {
		return nil
	}
	is_shifted := constant.sh_left || constant.shamt != 0
	if c55_is_half(destination.reg) {
		if is_shifted {
			return nil
		}
		word := il_u16(constant.imm & 0xffff)
		if destination.reg.sub == .Hi && !constant.neg_imm {
			return c55_set_high_word(variable, word)
		}
		return c55_write(family, destination, word)
	}
	if destination.reg.sub != .None || constant.neg_imm && is_shifted || constant.sh_left && constant.shamt_hex {
		return nil
	}
	value := constant.imm
	if constant.sh_left && constant.shamt != 0 {
		if constant.width > 0 && constant.width < 64 {
			value = u64(c55_sign_extend(value, u32(constant.width)))
		}
		value <<= u8(constant.shamt)
	}
	return c55_set(variable, il_un(variable.width, value))
}

// mov src, dst for registers and words of accumulators. Data has a sign, the
// extended address registers have none.
@(private = "file")
lift_register_move :: proc "contextless" (family: ^C55_Family, source, destination: ^C55_Operand) -> ^il.Effect {
	variable, ok := c55_variable(family, destination.reg)
	if !ok || !c55_is_unshifted(source) {
		return nil
	}
	if c55_is_half(destination.reg) {
		word := c55_read_word(family, source)
		if word == nil {
			return nil
		}
		if destination.reg.sub == .Hi && source.reg.sub == .None {
			return c55_set_high_word(variable, word)
		}
		return c55_write(family, destination, word)
	}
	if destination.reg.sub != .None || source.reg.sub == .Guard || c55_is_half(source.reg) && variable.width < 16 {
		return nil
	}
	value := c55_register_value(family, source.reg, variable.width, source.reg.cls == .Xar)
	return c55_set(variable, value) if value != nil else nil
}

@(private = "file")
is_register_alias :: proc "contextless" (operand: ^C55_Operand) -> bool {
	return operand.kind == .Mem && operand.amode == .Mmr && operand.shamt == 0 && !operand.mem_round
}

// mov src, mmap(@reg) and mov mmap(@reg), dst: the memory is the register.
@(private = "file")
lift_alias_move :: proc "contextless" (family: ^C55_Family, source, destination: ^C55_Operand) -> ^il.Effect {
	to_width := c55_register_width(family, destination.reg)
	from_width := c55_register_width(family, source.reg)
	if to_width == 0 || from_width == 0 {
		return nil
	}
	from := C55_Operand {
		kind = .Reg,
		reg  = source.reg,
	}
	to := C55_Operand {
		kind = .Reg,
		reg  = destination.reg,
	}
	return c55_write(family, &to, c55_resize(c55_read(family, &from), from_width, to_width, true))
}

c55_lift_move :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	if instruction.n_ops < 2 {
		return nil
	}
	source, destination := &instruction.ops[0], &instruction.ops[1]
	#partial switch destination.kind {
	case .Reg:
		#partial switch source.kind {
		case .Mem:
			if is_register_alias(source) {
				return lift_alias_move(family, source, destination)
			}
			is_shifted := source.shamt != 0 && source.sh_left && !source.sh_by_reg && !source.sh_mem_reg_set
			if destination.reg.sub == .None && is_shifted && !source.mem_round && !is_selected_byte(source) {
				return lift_shifted_load(family, source, destination)
			}
			return lift_load(family, source, destination)
		case .Imm:
			return lift_constant(family, source, destination)
		case .Reg:
			return lift_register_move(family, source, destination)
		}
	case .Mem:
		#partial switch source.kind {
		case .Mem:
			return lift_copy(family, source, destination)
		case .Imm:
			return lift_constant_store(family, source, destination)
		case .Reg:
			if is_register_alias(destination) {
				return lift_alias_move(family, source, destination)
			}
			return lift_store(family, source, destination)
		}
	}
	return nil
}

// amov #K, dst. A constant which does not fit into the register is not lifted.
c55_lift_address_constant :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	constant, destination := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || constant.kind != .Imm || destination.kind != .Reg {
		return nil
	}
	variable, ok := c55_variable(family, destination.reg)
	if !ok || constant.imm >> variable.width != 0 {
		return nil
	}
	return c55_set(variable, il_un(variable.width, constant.imm))
}

// amar: only the updates of the address registers, there is no access. amar
// Smem, XARx stores the address.
c55_lift_address :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	operands := instruction.ops[:instruction.n_ops]
	if len(operands) == 2 && operands[0].kind == .Mem && operands[1].kind == .Reg {
		memory := c55_with_extended_pointer(operands[0])
		destination, ok := c55_variable(family, operands[1].reg)
		if !ok || operands[1].reg.sub != .None || memory.amode != .Indexed && memory.amode != .Const_Idx {
			return nil
		}
		pointer := c55_variable(family, memory.reg) or_else {}
		if pointer.name == nil {
			return nil
		}
		address := il_add(il_unsigned(24, c55_get(pointer)), il_sn(24, i64(memory.disp)))
		return c55_set(destination, il_unsigned(destination.width, address))
	}
	for &operand in operands {
		// The direct mode was never lifted, the reverse carry is not modelled.
		if operand.kind == .Mem && (operand.amode == .Direct || operand.amode == .Bitrev || operand.amode == .Bitrev_Sub) {
			return nil
		}
	}
	effect: ^il.Effect
	for &operand in operands {
		if operand.kind != .Mem {
			continue
		}
		memory := c55_with_extended_pointer(operand)
		update := c55_post_effect(family, &memory)
		if update != nil {
			effect = il_seq(effect, update) if effect != nil else update
		}
	}
	return effect if effect != nil else il_nop()
}

// swap: exchange one, two or four registers with the ones that follow each of
// the operands.
c55_lift_swap :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	first, second := &instruction.ops[0], &instruction.ops[1]
	if instruction.n_ops < 2 || first.kind != .Reg || second.kind != .Reg {
		return nil
	}
	count := 4 if instruction.quad else 2 if instruction.both else 1
	pairs: [4][2]C55_Variable
	for &pair, index in pairs[:count] {
		pair[0] = c55_variable(family, {cls = first.reg.cls, num = first.reg.num + u8(index)}) or_else {}
		pair[1] = c55_variable(family, {cls = second.reg.cls, num = second.reg.num + u8(index)}) or_else {}
		if pair[0].name == nil || pair[1].name == nil {
			return nil
		}
	}
	combine :: proc "contextless" (a, b: C55_Variable) -> ^il.Effect {
		return c55_set(a, il_logxor(c55_get(a), c55_get(b)))
	}
	effects: [12]^il.Effect
	for pair, index in pairs[:count] {
		effects[index * 3] = combine(pair[0], pair[1])
		effects[index * 3 + 1] = combine(pair[1], pair[0])
		effects[index * 3 + 2] = combine(pair[0], pair[1])
	}
	return il_seq(..effects[:count * 3])
}

// The byte address of the top of the stack. SP counts words.
@(private = "file")
stack_address :: proc "contextless" () -> ^il.Pure {
	return il_mul(il_unsigned(24, il_varg("sp")), il_un(24, 2))
}

@(private = "file")
push :: proc "contextless" (words: u64, value: ^il.Pure) -> ^il.Effect {
	return il_seq(il_setg("sp", il_sub(il_varg("sp"), il_u16(words))), il_storew(stack_address(), value))
}

@(private = "file")
pop :: proc "contextless" (words: u64, load: ^il.Effect) -> ^il.Effect {
	return il_seq(load, il_setg("sp", il_add(il_varg("sp"), il_u16(words))))
}

@(private = "file")
lift_stack_register :: proc "contextless" (family: ^C55_Family, operand: ^C55_Operand, is_push: bool) -> ^il.Effect {
	if operand.kind != .Reg && (operand.kind != .Mem || operand.amode != .Mmr) {
		return nil
	}
	variable, ok := c55_variable(family, operand.reg)
	if !ok {
		return nil
	}
	part := C55_Operand {
		kind = .Reg,
		reg  = operand.reg,
	}
	if family.arch == .C55x && variable.width == 40 && !operand.dbl && part.reg.sub == .None {
		// The C55x moves ACx(15-0) without dbl().
		part.reg.sub = .Lo
	}
	switch {
	case part.reg.sub != .None:
		if operand.dbl {
			return nil
		}
		if is_push {
			return push(1, il_unsigned(16, c55_read(family, &part)))
		}
		return pop(1, c55_write(family, &part, il_loadw(16, stack_address())))
	case variable.width == 40 || operand.dbl:
		if is_push {
			return push(2, il_unsigned(32, c55_get(variable)))
		}
		value := il_unsigned(variable.width, il_loadw(32, stack_address()))
		if variable.width == 40 {
			// The guard bits stay.
			value = il_logor(il_logand(c55_get(variable), il_un(40, 0xff00000000)), value)
		}
		return pop(2, c55_set(variable, value))
	case variable.width == 16:
		return push(1, c55_get(variable)) if is_push else pop(1, c55_set(variable, il_loadw(16, stack_address())))
	}
	return nil
}

// psh and pop with one or two registers. The first one of two has the lower
// address: it is pushed last. pshboth and popboth are not lifted.
c55_lift_stack :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, is_push: bool) -> ^il.Effect {
	count := min(int(instruction.n_ops), 2)
	if count == 0 || instruction.both && count < 2 {
		return nil
	}
	effect: ^il.Effect
	for index in 0 ..< count {
		step := lift_stack_register(family, &instruction.ops[count - 1 - index if is_push else index], is_push)
		if step == nil {
			il.rz_il_op_effect_free(effect)
			return nil
		}
		effect = il_seq(effect, step) if effect != nil else step
	}
	return effect
}

// The return address is on the top of the stack, the call leaves it there.
c55_return_effect :: proc "contextless" () -> ^il.Effect {
	return il_seq(il_setl("ret_addr", il_loadw(24, stack_address())), il_setg("sp", il_add(il_varg("sp"), il_u16(2))), il_jmp(il_varl("ret_addr")))
}
