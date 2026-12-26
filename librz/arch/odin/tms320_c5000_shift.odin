// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the shifts and rotations of the C5000 families, and of the
// operations with a shifted or a constant operand.
package rz_arch

import il "rz:il/odin"

// The operation on both operands, for the ones that shift the second one first
// or have a constant.
c55_binary_operation :: proc "contextless" (operation: C55_Lift_Op) -> (binary: C55_Binary, ok: bool) {
	#partial switch operation {
	case .Addshl, .Addk, .Areg_Add, .Dualadd:
		return .Add, true
	case .Subshl, .Subk, .Areg_Sub, .Dualsub:
		return .Sub, true
	case .Andshl, .Andk, .Areg_And, .Andmem:
		return .And, true
	case .Orshl, .Ork, .Areg_Or, .Ormem:
		return .Or, true
	case .Xorshl, .Xork, .Areg_Xor, .Xormem:
		return .Xor, true
	}
	return
}

// The two variables, which must have the same width.
@(private = "file")
equal_variables :: proc "contextless" (family: ^C55_Family, a, b: ^C55_Operand) -> (first, second: C55_Variable, ok: bool) {
	first = c55_variable(family, a.reg) or_return
	second = c55_variable(family, b.reg) or_return
	return first, second, first.width == second.width
}

// sftl and sfts ACx, Tx or #SHIFTW [, ACy]. sfts fills with the sign when it
// shifts to the right. Words of accumulators can only be combined with words.
c55_lift_shift :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	if instruction.n_ops < 2 {
		return nil
	}
	source := &instruction.ops[0]
	count := &instruction.ops[1]
	destination := &instruction.ops[2 if instruction.n_ops >= 3 else 0]
	if source.kind != .Reg || destination.kind != .Reg || c55_is_half(source.reg) != c55_is_half(destination.reg) {
		return nil
	}
	if !c55_is_half(source.reg) {
		if _, _, ok := equal_variables(family, source, destination); !ok {
			return nil
		}
	}
	whole_or_word :: proc "contextless" (operand: ^C55_Operand) -> C55_Operand {
		result := operand^
		if !c55_is_half(operand.reg) {
			result.reg.sub = .None
		}
		return result
	}
	from, to := whole_or_word(source), whole_or_word(destination)
	is_arithmetic := instruction.lop == .Sfts
	value := c55_read(family, &from)
	#partial switch count.kind {
	case .Reg:
		if c55_register_width(family, count.reg) != 0 {
			fill := il_msb(il_dup(value)) if is_arithmetic else il_false()
			return c55_write(family, &to, c55_shift_by_register(family, value, fill, count.reg))
		}
	case .Imm:
		width := u32(count.width) if count.width != 0 else 6
		distance := c55_sign_extend(count.imm, width)
		if distance != 0 {
			value = c55_shift_by_constant(value, distance, width, is_arithmetic)
		}
		return c55_write(family, &to, value)
	}
	il.rz_il_op_pure_free(value)
	return nil
}

c55_sign_extend :: proc "contextless" (value: u64, width: u32) -> i64 {
	return i64(value << (64 - width)) >> (64 - width)
}

// mov #K16 << #sh, ACx
c55_lift_shifted_constant :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	constant := &instruction.ops[0]
	destination := &instruction.ops[1]
	if destination.kind != .Reg {
		return nil
	}
	variable, ok := c55_variable(family, destination.reg)
	if !ok {
		return nil
	}
	value := (u64(c55_sign_extend(constant.imm, 16)) & 0xffffffffff) << (u8(constant.shamt) & 0x3f)
	return c55_set(variable, il_un(variable.width, value & (1 << variable.width - 1)))
}

// add, sub, and, or, xor #K16 << #sh, ACx, ACy. Only the constant of the
// arithmetic ones has a sign.
@(private = "file")
lift_with_shifted_constant :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	constant, source, destination := &instruction.ops[0], &instruction.ops[1], &instruction.ops[2]
	if source.kind != .Reg || destination.kind != .Reg {
		return nil
	}
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil {
		return nil
	}
	value := u64(u16(constant.imm))
	if !c55_is_bitwise(operation) && value & 0x8000 != 0 {
		value |= 0xffffff0000
	}
	shifted := il_shiftl0(il_un(to.width, value), il_u8(u64(u8(constant.shamt))))
	return c55_set(to, c55_combine(operation, c55_get(from), shifted))
}

// add, sub, and, or, xor ACx << Tx or #SHIFTW [, ACy]. The bitwise ones are not
// lifted if both accumulators are the same.
@(private = "file")
lift_with_shifted_register :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	is_bitwise := c55_is_bitwise(operation)
	if instruction.n_ops < 2 || is_bitwise && instruction.n_ops < 3 {
		return nil
	}
	source, count := &instruction.ops[0], &instruction.ops[1]
	destination := &instruction.ops[2 if instruction.n_ops >= 3 else 0]
	if source.kind != .Reg || destination.kind != .Reg || (count.kind != .Imm && count.kind != .Reg) {
		return nil
	}
	distance := c55_sign_extend(count.imm, 6)
	if c55_is_half(source.reg) || c55_is_half(destination.reg) {
		if !c55_is_half(source.reg) || !c55_is_half(destination.reg) || count.kind != .Imm {
			return nil
		}
		shifted := c55_shift_by_constant(c55_read(family, source), distance, 8, false)
		value := c55_combine(operation, c55_read(family, destination), shifted)
		return c55_write(family, destination, value) if is_bitwise else c55_write_arithmetic_half(family, destination, value)
	}
	from, to, ok := equal_variables(family, source, destination)
	if !ok {
		return nil
	}
	shifted: ^il.Pure
	if count.kind == .Imm {
		shifted = c55_shift_by_constant(c55_get(from), distance, 8, !is_bitwise)
	} else {
		fill := il_false() if is_bitwise else il_msb(c55_get(from))
		shifted = c55_shift_by_register(family, c55_get(from), fill, count.reg)
	}
	return c55_set(to, c55_combine(operation, c55_get(to), shifted)) if shifted != nil else nil
}

c55_lift_with_shift :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	if instruction.n_ops >= 3 && instruction.ops[0].kind == .Imm {
		return lift_with_shifted_constant(family, instruction, operation)
	}
	return lift_with_shifted_register(family, instruction, operation)
}

// add, sub, and, or, xor #K16, src, dst. The arithmetic ones extend the sign of
// a narrower source and of the constant, the bitwise ones extend with zeros.
c55_lift_with_constant :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, operation: C55_Binary) -> ^il.Effect {
	if instruction.n_ops < 3 || instruction.ops[0].kind != .Imm {
		return nil
	}
	source, destination := &instruction.ops[1], &instruction.ops[2]
	if source.kind != .Reg || destination.kind != .Reg {
		return nil
	}
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil {
		return nil
	}
	constant := instruction.ops[0].imm & 0xffff
	is_bitwise := c55_is_bitwise(operation)
	source_is_half, destination_is_half := c55_is_half(source.reg), c55_is_half(destination.reg)
	if source_is_half || destination_is_half {
		if !is_bitwise {
			if !destination_is_half {
				return nil
			}
			value := c55_combine(operation, c55_read_word(family, source), il_u16(constant))
			return c55_write_arithmetic_half(family, destination, value)
		}
		value := c55_combine(operation, c55_read_word(family, source), il_u16(constant))
		if destination_is_half || to.width == 16 {
			return c55_write(family, destination, value)
		}
		return c55_set(to, il_unsigned(to.width, value))
	}
	if !is_bitwise {
		constant = u64(i64(i16(constant)))
	}
	value := c55_register_value(family, source.reg, to.width, is_bitwise || source.reg.cls == .Xar)
	return c55_set(to, c55_combine(operation, value, il_un(to.width, constant)))
}

// rol BitOut, ACx, BitIn, ACy and ror BitIn, ACx, BitOut, ACy: rotate by one
// through bits of ST0_55.
c55_lift_rotate :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	if instruction.n_ops < 4 {
		return nil
	}
	source, destination := &instruction.ops[1], &instruction.ops[3]
	if source.reg.cls != .Ac || destination.reg.cls != .Ac {
		return nil
	}
	from := c55_variable(family, source.reg) or_else {}
	to := c55_variable(family, destination.reg) or_else {}
	if from.name == nil || to.name == nil {
		return nil
	}
	flag :: proc "contextless" (operand: ^C55_Operand) -> u32 {
		return C55_CARRY if operand.cond_flag == 6 else C55_TC2
	}
	bit_in, bit_out := flag(&instruction.ops[0]), flag(&instruction.ops[2])
	if instruction.lop == .Rol {
		bit_in, bit_out = bit_out, bit_in
	}
	moved_in := il_unsigned(40, il_logand(il_shiftr0(il_varg("st0_55"), il_u8(u64(bit_in))), il_u16(1)))
	rotated, moved_out: ^il.Pure
	if instruction.lop == .Rol {
		rotated = il_logor(il_shiftl0(c55_get(from), il_un(6, 1)), moved_in)
		moved_out = il_msb(c55_get(from))
	} else {
		rotated = il_logor(il_shiftr0(c55_get(from), il_un(6, 1)), il_shiftl0(moved_in, il_un(6, 39)))
		moved_out = il_lsb(c55_get(from))
	}
	// The source can be the destination.
	return il_seq(il_setl("rotated", rotated), c55_set_flag(bit_out, moved_out), c55_set(to, il_varl("rotated")))
}
