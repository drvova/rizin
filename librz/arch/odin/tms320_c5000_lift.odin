// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of an instruction of the C5000 families: parallel pairs, transfers of
// the control, and the choice of the procedure for all the others.
package rz_arch

import il "rz:il/odin"

@(private = "file")
transfers_control :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> bool {
	switch c55_effective_type(family, instruction) {
	case OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_CJMP, OP_TYPE_CALL, OP_TYPE_UCALL, OP_TYPE_CCALL, OP_TYPE_RET, OP_TYPE_CRET:
		return true
	}
	return false
}

// The value of the first condition of the instruction, nil if there is none or
// if it is not modelled.
@(private = "file")
predicate :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Pure {
	for &operand in instruction.ops[:instruction.n_ops] {
		if operand.kind == .Cond {
			return c55_condition(family, &operand, instruction.uns_all)
		}
	}
	return nil
}

// Both halves one after the other. That they read their operands at the same
// time is not modelled.
@(private = "file")
lift_pair :: proc "contextless" (family: ^C55_Family, pair: ^C55_Instruction, pc: u64) -> ^il.Effect {
	first, second, ok := c55_decode_pair(family, pair)
	if !ok {
		return nil
	}
	if first.xcc_guard || second.xcc_guard {
		// xccpart is the condition of the other half. xcc is the one of the next
		// instruction.
		guard, body := &first, &second
		if !first.xcc_guard {
			guard, body = body, guard
		}
		effect := c55_lift(family, body, pc)
		if effect == nil {
			return nil
		}
		condition := predicate(family, guard)
		if condition == nil {
			il.rz_il_op_effect_free(effect)
			return nil
		}
		return il_branch(condition, effect, il_nop())
	}
	early, late := &first, &second
	if transfers_control(family, early) {
		// The transfer ends the pair, also if it is written first.
		if transfers_control(family, late) {
			return nil
		}
		early, late = late, early
	}
	effect := c55_lift(family, early, pc)
	last := c55_lift(family, late, pc)
	if effect == nil || last == nil {
		il.rz_il_op_effect_free(effect)
		il.rz_il_op_effect_free(last)
		return nil
	}
	return il_seq(effect, last)
}

// The instructions whose row in the table names the operation.
@(private = "file")
lift_named :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction) -> ^il.Effect {
	operation, _ := c55_binary_operation(instruction.lop)
	#partial switch instruction.lop {
	case .Sftl, .Sfts:
		return c55_lift_shift(family, instruction)
	case .Movshl:
		return c55_lift_shifted_constant(family, instruction) if instruction.n_ops >= 2 && instruction.ops[0].kind == .Imm else nil
	case .Addshl, .Subshl, .Andshl, .Orshl, .Xorshl:
		return c55_lift_with_shift(family, instruction, operation)
	case .Addk, .Subk, .Andk, .Ork, .Xork:
		return c55_lift_with_constant(family, instruction, operation)
	case .Stbitclr, .Stbitset:
		return c55_lift_status_bit(family, instruction)
	case .Bitclr, .Bitset, .Bitnot:
		return c55_lift_bit(family, instruction)
	case .Amov:
		return c55_lift_address_constant(family, instruction)
	case .Nop:
		return il_nop()
	case .Opaque:
		return nil
	case .Areg_Mov, .Areg_Add, .Areg_Sub, .Areg_And, .Areg_Or, .Areg_Xor:
		return c55_lift_address_unit(family, instruction)
	case .Rptadd, .Rptsub:
		return c55_lift_repeat_count(family, instruction)
	case .Cmp, .Cmpand, .Cmpor:
		return c55_lift_compare(family, instruction)
	case .Rol, .Ror:
		return c55_lift_rotate(family, instruction)
	case .Mpyk, .Mack:
		return c55_lift_multiply_constant(family, instruction)
	case .Andmem, .Ormem, .Xormem:
		return c55_lift_with_memory(family, instruction, operation)
	case .Movmem:
		return c55_lift_dual_move(family, instruction)
	case .Dualadd, .Dualsub:
		return c55_lift_dual_memory(family, instruction, operation)
	}
	return c55_lift_unary(family, instruction)
}

// The instructions for which the type of the operation is enough.
@(private = "file")
lift_by_type :: proc "contextless" (family: ^C55_Family, instruction: ^C55_Instruction, pc: u64) -> ^il.Effect {
	switch type := c55_effective_type(family, instruction); type {
	case OP_TYPE_NOP, OP_TYPE_REP:
		// The repetition of the next instruction is not modelled.
		return il_nop()
	case OP_TYPE_LEA:
		return c55_lift_address(family, instruction)
	case OP_TYPE_MOV:
		return c55_lift_move(family, instruction)
	case OP_TYPE_XCHG:
		return c55_lift_swap(family, instruction)
	case OP_TYPE_ADD:
		return c55_lift_arithmetic(family, instruction, .Add)
	case OP_TYPE_SUB:
		return c55_lift_arithmetic(family, instruction, .Sub)
	case OP_TYPE_AND:
		return c55_lift_bitwise(family, instruction, .And)
	case OP_TYPE_OR:
		return c55_lift_bitwise(family, instruction, .Or)
	case OP_TYPE_XOR:
		return c55_lift_bitwise(family, instruction, .Xor)
	case OP_TYPE_NOT:
		return c55_lift_not(family, instruction)
	case OP_TYPE_PUSH, OP_TYPE_POP:
		return c55_lift_stack(family, instruction, type == OP_TYPE_PUSH)
	case OP_TYPE_JMP, OP_TYPE_CALL:
		// The return address of a call is only in the analysed operation.
		return jump_to_target(instruction, pc)
	case OP_TYPE_UJMP, OP_TYPE_UCALL:
		if instruction.n_ops < 1 || instruction.ops[0].kind != .Reg {
			return nil
		}
		info := c55_register_info(family, instruction.ops[0].reg)
		return il_jmp(il_unsigned(24, il_varg(info.il_var))) if info != nil && info.il_var != nil else nil
	case OP_TYPE_CJMP, OP_TYPE_CCALL:
		condition := predicate(family, instruction)
		return il_branch(condition, jump_to_target(instruction, pc), il_nop()) if condition != nil else nil
	case OP_TYPE_RET:
		return c55_return_effect()
	case OP_TYPE_CRET:
		condition := predicate(family, instruction)
		return il_branch(condition, c55_return_effect(), il_nop()) if condition != nil else nil
	case OP_TYPE_MUL:
		return c55_lift_multiply(family, instruction)
	}
	return nil
}

@(private = "file")
jump_to_target :: proc "contextless" (instruction: ^C55_Instruction, pc: u64) -> ^il.Effect {
	return il_jmp(il_un(24, c55_branch_target(instruction, pc) & 0xffffff))
}

// The effect of an instruction, which the caller owns. nil if it is not lifted.
@(export)
c55_lift :: proc "c" (family: ^C55_Family, instruction: ^C55_Instruction, pc: u64) -> ^il.Effect {
	if family == nil || instruction == nil {
		return nil
	}
	if instruction.parallel_pair {
		return lift_pair(family, instruction, pc)
	}
	if family.lift != nil {
		if effect := family.lift(instruction, pc); effect != nil {
			return effect
		}
	}
	if instruction.dual {
		return c55_lift_dual(family, instruction)
	}
	#partial switch instruction.lop {
	case .Firsadd, .Firssub, .Sqdst, .Abdst, .Lms:
		return c55_lift_filter(family, instruction)
	}
	if instruction.mac_mov {
		return c55_lift_multiply_and_load(family, instruction)
	}
	#partial switch instruction.lop {
	case .None, .Mac, .Mas:
		return lift_by_type(family, instruction, pc)
	}
	return lift_named(family, instruction)
}
