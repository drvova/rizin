// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What the instructions of ARM and Thumb do
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"

@(private = "file")
has_group :: proc "contextless" (insn: ^Arm_Instruction, group: u32) -> bool {
	return cs.cs_insn_group(insn.handle, insn.raw, group)
}

@(private = "file")
find_family :: proc "contextless" (insn: ^Arm_Instruction) -> Analysis_Op_Family {
	switch {
	case has_group(insn, cs.ARM_FEATURE_HASAES), has_group(insn, cs.ARM_FEATURE_HASCRC):
		return .Crypto
	case has_group(insn, cs.ARM_GRP_PRIVILEGE):
		return .Priv
	case has_group(insn, cs.ARM_FEATURE_HASVIRTUALIZATION):
		return .Virt
	case has_group(insn, cs.ARM_FEATURE_HASNEON):
		return .Mmx
	case has_group(insn, cs.ARM_FEATURE_HASFPARMV8):
		return .Fpu
	case has_group(insn, cs.ARM_FEATURE_HASDSP):
		return .Mmx
	}
	return .Cpu
}

@(private = "file")
is_alias :: proc "contextless" (insn: ^Arm_Instruction, aliases: ..u64) -> bool {
	if insn.is_alias {
		for alias in aliases {
			if insn.alias_id == alias {
				return true
			}
		}
	}
	return false
}

@(private = "file")
is_stack_pointer :: proc "contextless" (insn: ^Arm_Instruction, index: int) -> bool {
	return arm_is_register(insn, index) && arm_register(insn, index) == cs.ARM_REG_SP
}

@(private = "file")
register_name :: proc "contextless" (insn: ^Arm_Instruction, reg: cs.arm_reg) -> cstring {
	name := cs.cs_reg_name(insn.handle, reg)
	return name if name != nil else "(null)"
}

// What the pc is for the addresses in an instruction
@(private = "file")
aligned_pc :: proc "contextless" (insn: ^Arm_Instruction, is_thumb: bool) -> u64 {
	return insn.address &~ 3 + (4 if is_thumb else 8)
}

// The memory operand, which follows the registers that are stored or loaded
@(private = "file")
memory_operand :: proc "contextless" (insn: ^Arm_Instruction) -> ^cs.cs_arm_op {
	for index in 1 ..< int(insn.op_count) {
		if arm_is_memory(insn, index) {
			return &insn.operands[index]
		}
	}
	return arm_operand(insn, 1)
}

// ADD and SUB can change the stack pointer. The amount is 0 if it is not known.
@(private = "file")
set_stack_change :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, is_positive: bool) {
	if !is_stack_pointer(insn, 0) {
		return
	}
	amount: i64
	if arm_is_immediate(insn, 1) {
		amount = i64(arm_immediate(insn, 1))
	} else if arm_is_immediate(insn, 2) && is_stack_pointer(insn, 1) {
		amount = i64(arm_immediate(insn, 2))
	}
	op.stackop = .Inc
	op.stackptr = amount if is_positive else -amount
	op.val = u64(op.stackptr)
}

// ADD and ADC, which are branches if they change the pc
@(private = "file")
analyze_add :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, is_thumb: bool) {
	if arm_register(insn, 0) != cs.ARM_REG_PC {
		op.type = OP_TYPE_ADD
		return
	}
	op.type = OP_TYPE_UJMP
	if arm_register(insn, 1) == cs.ARM_REG_PC && insn.cc != cs.ARMCC_AL {
		// It is considered as the start of a jump table, which comes after it.
		op.type = OP_TYPE_UCJMP
		op.fail = op.addr + u64(op.size)
		op.refptr = 4
		op.reg = register_name(insn, cs.ARM_REG_PC)
		op.ptr = i64(aligned_pc(insn, is_thumb))
		if arm_is_immediate(insn, 2) {
			op.jump = u64(op.ptr + arm_operand(insn, 2).imm)
		}
	}
}

@(private = "file")
push :: proc "contextless" (op: ^Analysis_Op, register_count: u8) {
	op.type = OP_TYPE_PUSH
	op.stackop = .Inc
	op.stackptr = 4 * i64(register_count)
}

@(private = "file")
pop :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, register_count: u8) {
	op.type = OP_TYPE_POP
	op.stackop = .Dec
	op.stackptr = -4 * i64(register_count)
	if rz_arm_cs_is_group_member(insn.raw, cs.ARM_GRP_RET) {
		op.eob = true
		op.type = OP_TYPE_RET
	}
}

// LDM and POP, which return if they load the pc
@(private = "file")
analyze_load_multiple :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction) {
	if insn.id == cs.ARM_INS_POP {
		pop(op, insn, insn.op_count)
	}
	if is_alias(insn, cs.ARM_INS_ALIAS_POP, cs.ARM_INS_ALIAS_POPW, cs.ARM_INS_ALIAS_VPOP) {
		pop(op, insn, insn.op_count - 1)
		return
	}
	if insn.id != cs.ARM_INS_POP {
		op.type = OP_TYPE_LOAD
	}
	op.cycles = 2
	for index in 0 ..< int(insn.op_count) {
		if arm_is_register(insn, index) && arm_register(insn, index) == cs.ARM_REG_PC {
			op.type = OP_TYPE_RET if insn.cc == cs.ARMCC_AL else OP_TYPE_CRET
		}
	}
}

@(private = "file")
analyze_store_multiple :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction) {
	switch {
	case is_alias(insn, cs.ARM_INS_ALIAS_PUSH, cs.ARM_INS_ALIAS_PUSHW, cs.ARM_INS_ALIAS_VPUSH):
		push(op, insn.op_count - 1)
	case insn.id == cs.ARM_INS_PUSH:
		push(op, insn.op_count)
	case:
		op.type = OP_TYPE_STORE
	}
}

@(private = "file")
analyze_store :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction) {
	op.cycles = 4
	if is_alias(insn, cs.ARM_INS_ALIAS_PUSH, cs.ARM_INS_ALIAS_PUSHW) {
		push(op, insn.op_count - 1)
		return
	}
	op.type = OP_TYPE_STORE
	memory := memory_operand(insn)
	if memory.type == cs.ARM_OP_MEM && memory.mem.base == cs.ARM_REG_FP {
		op.stackop = .Set
		op.stackptr = 0
		op.ptr = i64(-arm_displacement(memory))
	}
}

@(private = "file")
analyze_load :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, is_thumb: bool) {
	op.cycles = 4
	if is_alias(insn, cs.ARM_INS_ALIAS_POP, cs.ARM_INS_ALIAS_POPW) {
		pop(op, insn, insn.op_count - 1)
		return
	}
	memory := memory_operand(insn)
	displacement := arm_displacement(memory)
	if memory.mem.scale != -1 {
		op.scale = u64(memory.mem.scale) << memory.shift.value
	}
	op.ireg = cs.cs_reg_name(insn.handle, memory.mem.base)
	op.disp = u64(displacement)
	is_branch := arm_register(insn, 0) == cs.ARM_REG_PC
	is_conditional := insn.cc != cs.ARMCC_AL
	op.type = OP_TYPE_LOAD
	if is_branch {
		op.type = OP_TYPE_UCJMP if is_conditional else OP_TYPE_UJMP
	}
	switch insn.id {
	case cs.ARM_INS_LDRB:
		op.ptrsize = 1
	case cs.ARM_INS_LDRH, cs.ARM_INS_LDRHT:
		op.ptrsize = 2
	}
	if memory.type != cs.ARM_OP_MEM {
		return
	}
	switch memory.mem.base {
	case cs.ARM_REG_FP:
		op.stackop = .Get
		op.stackptr = 0
		op.ptr = i64(-displacement)
	case cs.ARM_REG_PC:
		op.ptr = i64(aligned_pc(insn, is_thumb)) + i64(displacement)
		op.refptr = 4
		if is_branch && is_conditional {
			op.fail = op.addr + u64(op.size)
			op.jump = u64(op.ptr)
			op.ireg = register_name(insn, memory.mem.index)
		}
	}
}

@(private = "file")
branch :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, type: u32, target: int) {
	op.cycles = 4
	op.type = type
	op.jump = u64(arm_immediate(insn, target))
	op.fail = op.addr + u64(op.size)
}

@(private = "file")
analyze_bx :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, is_thumb: bool) {
	target := arm_register(insn, 0)
	op.cycles = 4
	op.reg = cs.cs_reg_name(insn.handle, target)
	op.type = OP_TYPE_RJMP
	switch target {
	case cs.ARM_REG_LR:
		op.type = OP_TYPE_RET
	case cs.ARM_REG_IP:
	case cs.ARM_REG_PC:
		op.jump = aligned_pc(insn, is_thumb)
		op.hint.new_bits = 32
	case:
		op.eob = true
	}
}

// TBB and TBH, whose table has entries of some bytes
@(private = "file")
branch_by_table :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, size: c.int) {
	op.type = OP_TYPE_UJMP
	op.cycles = 2
	op.ptrsize = size
	op.ireg = register_name(insn, arm_operand(insn, 0).mem.index)
}

@(private = "file")
set_type_and_cycles :: proc "contextless" (op: ^Analysis_Op, type: u32, cycles: c.int) {
	op.type = type
	op.cycles = cycles
}

// An extension, which reads some bytes of a register
@(private = "file")
extend :: proc "contextless" (op: ^Analysis_Op, type: u32, size: c.int) {
	op.type = type
	op.ptr = 0
	op.ptrsize = size
}

arm_analyze_instruction :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, bits: c.int) {
	is_thumb := bits == 16
	op.cond = arm_condition(insn.cc).type
	op.cycles = 1
	op.family = find_family(insn)
	switch insn.id {
	case cs.ARM_INS_TBH:
		branch_by_table(op, insn, 2)
	case cs.ARM_INS_TBB:
		branch_by_table(op, insn, 1)
	case cs.ARM_INS_PLD:
		op.type = OP_TYPE_LEA
		address := arm_operand(insn, 0)
		if address.type == cs.ARM_OP_MEM && address.mem.base == cs.ARM_REG_PC {
			op.ptr = i64(aligned_pc(insn, is_thumb)) + i64(arm_displacement(address))
		}
	case cs.ARM_INS_IT:
		op.cycles = 2
	case cs.ARM_INS_BKPT, cs.ARM_INS_UDF:
		set_type_and_cycles(op, OP_TYPE_TRAP, 4)
	case cs.ARM_INS_TRAP:
		set_type_and_cycles(op, OP_TYPE_TRAP, 2)
	case cs.ARM_INS_HINT:
		if is_alias(insn, cs.ARM_INS_ALIAS_NOP) {
			op.type = OP_TYPE_NOP
		}
	case cs.ARM_INS_POP,
	     cs.ARM_INS_FLDMDBX,
	     cs.ARM_INS_FLDMIAX,
	     cs.ARM_INS_LDMDA,
	     cs.ARM_INS_LDMDB,
	     cs.ARM_INS_LDMIB,
	     cs.ARM_INS_LDM:
		analyze_load_multiple(op, insn)
	case cs.ARM_INS_SUB:
		set_stack_change(op, insn, true)
		op.type = OP_TYPE_SUB
	case cs.ARM_INS_SUBW, cs.ARM_INS_SSUB8, cs.ARM_INS_SSUB16:
		op.type = OP_TYPE_SUB
	case cs.ARM_INS_ADD:
		set_stack_change(op, insn, false)
		analyze_add(op, insn, is_thumb)
	case cs.ARM_INS_ADC:
		analyze_add(op, insn, is_thumb)
	case cs.ARM_INS_ADDW, cs.ARM_INS_SADD8, cs.ARM_INS_SADD16:
		op.type = OP_TYPE_ADD
	case cs.ARM_INS_SDIV, cs.ARM_INS_UDIV:
		set_type_and_cycles(op, OP_TYPE_DIV, 4)
	case cs.ARM_INS_VDIV:
		op.type = OP_TYPE_DIV
	case cs.ARM_INS_MUL, cs.ARM_INS_SMULL, cs.ARM_INS_UMULL:
		set_type_and_cycles(op, OP_TYPE_MUL, 4)
	case cs.ARM_INS_VMUL:
		op.type = OP_TYPE_MUL
	case cs.ARM_INS_MOV:
		if arm_register(insn, 0) == cs.ARM_REG_PC {
			op.type = OP_TYPE_RET if arm_register(insn, 1) == cs.ARM_REG_LR else OP_TYPE_UJMP
			break
		}
		op.type = OP_TYPE_MOV
		if arm_is_immediate(insn, 1) {
			op.val = u64(arm_immediate(insn, 1))
		}
	case cs.ARM_INS_MOVT,
	     cs.ARM_INS_MOVS,
	     cs.ARM_INS_MOVW,
	     cs.ARM_INS_VMOVL,
	     cs.ARM_INS_VMOVN,
	     cs.ARM_INS_VQMOVUN,
	     cs.ARM_INS_VQMOVN,
	     cs.ARM_INS_SBFX,
	     cs.ARM_INS_UBFX,
	     cs.ARM_INS_BIC,
	     cs.ARM_INS_BFI,
	     cs.ARM_INS_SXTB,
	     cs.ARM_INS_SXTH:
		op.type = OP_TYPE_MOV
	case cs.ARM_INS_VMOV:
		set_type_and_cycles(op, OP_TYPE_MOV, 2)
		op.family = .Fpu
	case cs.ARM_INS_SVC:
		op.type = OP_TYPE_SWI
		op.val = u64(arm_immediate(insn, 0))
	case cs.ARM_INS_ROR, cs.ARM_INS_RRX:
		op.type = OP_TYPE_ROR
	case cs.ARM_INS_AND:
		op.type = OP_TYPE_AND
	case cs.ARM_INS_ORR, cs.ARM_INS_ORN:
		op.type = OP_TYPE_OR
	case cs.ARM_INS_EOR:
		op.type = OP_TYPE_XOR
	case cs.ARM_INS_CMP, cs.ARM_INS_CMN, cs.ARM_INS_TST:
		op.type = OP_TYPE_CMP
		if arm_is_immediate(insn, 1) {
			op.ptr = i64(arm_immediate(insn, 1))
		}
		op.reg = register_name(insn, arm_register(insn, 0))
	case cs.ARM_INS_VCMP:
		op.type = OP_TYPE_CMP
	case cs.ARM_INS_LSL:
		op.type = OP_TYPE_SHL
	case cs.ARM_INS_LSR:
		op.type = OP_TYPE_SHR
	case cs.ARM_INS_ASR:
		op.type = OP_TYPE_SAR
	case cs.ARM_INS_PUSH, cs.ARM_INS_STM, cs.ARM_INS_STMDA, cs.ARM_INS_STMDB:
		analyze_store_multiple(op, insn)
	case cs.ARM_INS_STREX, cs.ARM_INS_STREXB, cs.ARM_INS_STREXD, cs.ARM_INS_STREXH:
		op.family = .Thread
		analyze_store(op, insn)
	case cs.ARM_INS_STR,
	     cs.ARM_INS_STRB,
	     cs.ARM_INS_STRD,
	     cs.ARM_INS_STRBT,
	     cs.ARM_INS_STRH,
	     cs.ARM_INS_STRHT,
	     cs.ARM_INS_STRT:
		analyze_store(op, insn)
	case cs.ARM_INS_LDREX, cs.ARM_INS_LDREXB, cs.ARM_INS_LDREXD, cs.ARM_INS_LDREXH:
		op.family = .Thread
		analyze_load(op, insn, is_thumb)
	case cs.ARM_INS_LDR,
	     cs.ARM_INS_LDRD,
	     cs.ARM_INS_LDRB,
	     cs.ARM_INS_LDRBT,
	     cs.ARM_INS_LDRH,
	     cs.ARM_INS_LDRHT,
	     cs.ARM_INS_LDRSB,
	     cs.ARM_INS_LDRSBT,
	     cs.ARM_INS_LDRSH,
	     cs.ARM_INS_LDRSHT,
	     cs.ARM_INS_LDRT:
		analyze_load(op, insn, is_thumb)
	case cs.ARM_INS_MRS, cs.ARM_INS_MSR, cs.ARM_INS_CPS:
		op.type = OP_TYPE_MOV
		op.family = .Priv
	case cs.ARM_INS_BLX:
		if arm_is_register(insn, 0) {
			set_type_and_cycles(op, OP_TYPE_RCALL, 4)
			op.reg = cs.cs_reg_name(insn.handle, arm_register(insn, 0))
		} else {
			// It always changes the instruction set.
			branch(op, insn, OP_TYPE_CALL, 0)
			op.hint.new_bits = 16 if bits == 32 else 32
		}
	case cs.ARM_INS_BL:
		branch(op, insn, OP_TYPE_CALL, 0)
		op.hint.new_bits = bits
	case cs.ARM_INS_CBZ, cs.ARM_INS_CBNZ:
		branch(op, insn, OP_TYPE_CJMP, 1)
		if op.jump == op.fail {
			op.type = OP_TYPE_JMP
			op.fail = max(u64)
		}
	case cs.ARM_INS_B:
		type: u32 = OP_TYPE_CJMP
		switch insn.cc {
		case cs.ARMCC_UNDEF:
			type = OP_TYPE_ILL
		case cs.ARMCC_AL:
			type = OP_TYPE_JMP
		}
		branch(op, insn, type, 0)
		if type == OP_TYPE_JMP {
			op.fail = max(u64)
		}
		op.hint.new_bits = bits
	case cs.ARM_INS_BX, cs.ARM_INS_BXJ:
		analyze_bx(op, insn, is_thumb)
	case cs.ARM_INS_ADR:
		set_type_and_cycles(op, OP_TYPE_LEA, 2)
		op.ptr = i64(i32(arm_immediate(insn, 1))) + i64(op.addr &~ 3 + 4)
		op.refptr = 1
	case cs.ARM_INS_UXTAB, cs.ARM_INS_UXTAB16:
		extend(op, OP_TYPE_ADD, 1)
	case cs.ARM_INS_UXTAH:
		extend(op, OP_TYPE_ADD, 2)
	case cs.ARM_INS_UXTB, cs.ARM_INS_UXTB16:
		extend(op, OP_TYPE_CAST, 1)
	case cs.ARM_INS_UXTH:
		extend(op, OP_TYPE_CAST, 2)
	case:
		arm_log_unhandled(op, insn.raw, false)
	}
}
