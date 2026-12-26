// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What the instructions of AArch64 do
package rz_arch

import cs "rz:arch/odin/capstone"

@(private = "file")
find_family :: proc "contextless" (insn: ^Arm64_Instruction) -> Analysis_Op_Family {
	has :: proc "contextless" (insn: ^Arm64_Instruction, group: u32) -> bool {
		return cs.cs_insn_group(insn.handle, insn.raw, group)
	}
	switch {
	case has(insn, cs.AARCH64_FEATURE_HASAES), has(insn, cs.AARCH64_FEATURE_HASCRC):
		return .Crypto
	case has(insn, cs.AARCH64_GRP_PRIVILEGE):
		return .Priv
	case has(insn, cs.AARCH64_FEATURE_HASNEON):
		return .Mmx
	case has(insn, cs.AARCH64_FEATURE_HASMTE):
		return .Security
	case has(insn, cs.AARCH64_FEATURE_HASFPARMV8):
		return .Fpu
	}
	return .Cpu
}

// Whether a hint signs or authenticates a pointer
@(private = "file")
is_pointer_authentication :: proc "contextless" (insn: ^Arm64_Instruction) -> bool {
	switch insn.alias_id {
	case cs.AARCH64_INS_ALIAS_PACIA1716,
	     cs.AARCH64_INS_ALIAS_PACIASP,
	     cs.AARCH64_INS_ALIAS_PACIAZ,
	     cs.AARCH64_INS_ALIAS_PACIB1716,
	     cs.AARCH64_INS_ALIAS_PACIBSP,
	     cs.AARCH64_INS_ALIAS_PACIBZ,
	     cs.AARCH64_INS_ALIAS_AUTIA1716,
	     cs.AARCH64_INS_ALIAS_AUTIASP,
	     cs.AARCH64_INS_ALIAS_AUTIAZ,
	     cs.AARCH64_INS_ALIAS_AUTIB1716,
	     cs.AARCH64_INS_ALIAS_AUTIBSP,
	     cs.AARCH64_INS_ALIAS_AUTIBZ,
	     cs.AARCH64_INS_ALIAS_XPACLRI:
		return true
	}
	return false
}

@(private = "file")
is_alias :: proc "contextless" (insn: ^Arm64_Instruction, alias: u64) -> bool {
	return insn.is_alias && insn.alias_id == alias
}

@(private = "file")
is_stack_pointer :: proc "contextless" (insn: ^Arm64_Instruction, index: int) -> bool {
	return arm64_is_register(insn, index) && arm64_register(insn, index) == cs.AARCH64_REG_SP
}

// The size in bytes of what a literal load reads, from its destination register
@(private = "file")
literal_size :: proc "contextless" (insn: ^Arm64_Instruction) -> i32 {
	if insn.id == cs.AARCH64_INS_LDRSW {
		return 4
	}
	switch reg := arm64_register(insn, 0); reg {
	case cs.AARCH64_REG_Q0 ..= cs.AARCH64_REG_Q31:
		return 16
	case cs.AARCH64_REG_X0 ..= cs.AARCH64_REG_X28,
	     cs.AARCH64_REG_X29,
	     cs.AARCH64_REG_X30,
	     cs.AARCH64_REG_XZR,
	     cs.AARCH64_REG_D0 ..= cs.AARCH64_REG_D31:
		return 8
	}
	return 4
}

// ADD and SUB can change the stack pointer. The amount is 0 if it is not known.
@(private = "file")
analyze_sum :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction, type: u32) {
	op.type = type
	op.cycles = 1
	if is_stack_pointer(insn, 0) {
		amount: i64
		if arm64_is_immediate(insn, 1) {
			amount = arm64_immediate(insn, 1)
		} else if arm64_is_immediate(insn, 2) && is_stack_pointer(insn, 1) {
			amount = arm64_immediate(insn, 2)
		}
		op.stackop = .Inc
		op.stackptr = amount if type == OP_TYPE_SUB else -amount
		op.val = u64(op.stackptr)
	} else if type == OP_TYPE_ADD {
		set_value(op, insn, 2)
	}
}

// Sets the value to an operand if that is an immediate.
@(private = "file")
set_value :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction, index: int) {
	if arm64_is_immediate(insn, index) {
		op.val = u64(arm64_immediate(insn, index))
	}
}

// A pre-indexed or post-indexed access can push to the stack or pop from it.
@(private = "file")
set_stack_change :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction) {
	if !insn.detail.writeback {
		return
	}
	for index in ([2]int{2, 1}) {
		if memory := arm64_operand(insn, index).mem; memory.base == cs.AARCH64_REG_SP {
			op.stackop = .Inc
			op.stackptr = -memory.disp
			return
		}
	}
}

@(private = "file")
analyze_load :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction) {
	op.type = OP_TYPE_LOAD
	set_stack_change(op, insn)
	source := arm64_operand(insn, 1)
	switch {
	case source.type == cs.AARCH64_OP_IMM:
		op.type = OP_TYPE_LEA
		op.ptr = source.imm
		op.refptr = 8
	case source.type != cs.AARCH64_OP_MEM:
		return
	case source.mem.base == cs.AARCH64_REG_X29:
		op.stackop = .Get
		op.stackptr = 0
		op.ptr = source.mem.disp
	case source.mem.base == cs.AARCH64_REG_INVALID:
		// A literal, whose address Capstone gives as the displacement: with a base
		// register, the displacement is no address.
		op.ptr = source.mem.disp
		op.refptr = literal_size(insn)
	}
}

// A conditional branch to the address in an operand
@(private = "file")
branch_if :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction, target: int) {
	op.type = OP_TYPE_CJMP
	op.jump = u64(arm64_immediate(insn, target))
	op.fail = op.addr + u64(op.size)
}

// An extension, which reads some bytes of a register
@(private = "file")
extend :: proc "contextless" (op: ^Analysis_Op, type: u32, size: i32) {
	op.type = type
	op.ptr = 0
	op.ptrsize = size
}

@(private = "file")
set_type_and_cycles :: proc "contextless" (op: ^Analysis_Op, type: u32, cycles: i32) {
	op.type = type
	op.cycles = cycles
}

@(private = "file")
set_type_and_family :: proc "contextless" (op: ^Analysis_Op, type: u32, family: Analysis_Op_Family) {
	op.type = type
	op.family = family
}

arm64_analyze_instruction :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm64_Instruction) {
	op.family = find_family(insn)
	op.cond = arm_condition(insn.cc).type
	#partial switch op.cond {
	case .Ge, .Gt, .Le, .Lt:
		op.sign = true
	}
	switch insn.id {
	case cs.AARCH64_INS_PACDA,
	     cs.AARCH64_INS_PACDB,
	     cs.AARCH64_INS_PACDZA,
	     cs.AARCH64_INS_PACDZB,
	     cs.AARCH64_INS_PACGA,
	     cs.AARCH64_INS_PACIA,
	     cs.AARCH64_INS_PACIB,
	     cs.AARCH64_INS_PACIZA,
	     cs.AARCH64_INS_PACIZB,
	     cs.AARCH64_INS_AUTDA,
	     cs.AARCH64_INS_AUTDB,
	     cs.AARCH64_INS_AUTDZA,
	     cs.AARCH64_INS_AUTDZB,
	     cs.AARCH64_INS_AUTIA,
	     cs.AARCH64_INS_AUTIB,
	     cs.AARCH64_INS_AUTIZA,
	     cs.AARCH64_INS_AUTIZB,
	     cs.AARCH64_INS_XPACD,
	     cs.AARCH64_INS_XPACI:
		set_type_and_family(op, OP_TYPE_CMP, .Security)
	case cs.AARCH64_INS_SVC:
		op.type = OP_TYPE_SWI
		op.val = u64(arm64_immediate(insn, 0))
	case cs.AARCH64_INS_ADRP, cs.AARCH64_INS_ADR:
		op.type = OP_TYPE_LEA
		op.ptr = arm64_immediate(insn, 1)
	case cs.AARCH64_INS_HINT:
		if is_pointer_authentication(insn) {
			set_type_and_family(op, OP_TYPE_CMP, .Security)
		} else {
			set_type_and_cycles(op, OP_TYPE_NOP, 1)
		}
	case cs.AARCH64_INS_SUB:
		analyze_sum(op, insn, OP_TYPE_SUB)
	case cs.AARCH64_INS_MSUB:
		op.type = OP_TYPE_SUB
	case cs.AARCH64_INS_FDIV, cs.AARCH64_INS_SDIV, cs.AARCH64_INS_UDIV:
		set_type_and_cycles(op, OP_TYPE_DIV, 4)
	case cs.AARCH64_INS_MUL, cs.AARCH64_INS_SMULL, cs.AARCH64_INS_FMUL, cs.AARCH64_INS_UMULL:
		set_type_and_cycles(op, OP_TYPE_MUL, 4)
	case cs.AARCH64_INS_ADD:
		analyze_sum(op, insn, OP_TYPE_ADD)
	case cs.AARCH64_INS_ADC,
	     cs.AARCH64_INS_UMADDL,
	     cs.AARCH64_INS_SMADDL,
	     cs.AARCH64_INS_FMADD,
	     cs.AARCH64_INS_MADD:
		op.type = OP_TYPE_ADD
	case cs.AARCH64_INS_CSEL, cs.AARCH64_INS_FCSEL:
		op.type = OP_TYPE_CMOV
	case cs.AARCH64_INS_MOV:
		if arm64_register(insn, 0) == cs.AARCH64_REG_SP {
			op.stackop = .Reset
			op.stackptr = 0
		}
		set_value(op, insn, 1)
		set_type_and_cycles(op, OP_TYPE_MOV, 1)
	case cs.AARCH64_INS_MOVI,
	     cs.AARCH64_INS_MOVK,
	     cs.AARCH64_INS_MOVN,
	     cs.AARCH64_INS_SMOV,
	     cs.AARCH64_INS_UMOV,
	     cs.AARCH64_INS_FMOV,
	     cs.AARCH64_INS_UBFM,
	     cs.AARCH64_INS_BIC,
	     cs.AARCH64_INS_DUP,
	     cs.AARCH64_INS_XTN,
	     cs.AARCH64_INS_XTN2,
	     cs.AARCH64_INS_REV64,
	     cs.AARCH64_INS_EXT,
	     cs.AARCH64_INS_INS,
	     cs.AARCH64_INS_IRG:
		op.type = OP_TYPE_MOV
	case cs.AARCH64_INS_MRS, cs.AARCH64_INS_MSR:
		set_type_and_family(op, OP_TYPE_MOV, .Priv)
	case cs.AARCH64_INS_MOVZ:
		extend(op, OP_TYPE_MOV, 8)
		op.val = u64(arm64_immediate(insn, 1))
	case cs.AARCH64_INS_UXTB, cs.AARCH64_INS_SXTB:
		extend(op, OP_TYPE_CAST, 1)
	case cs.AARCH64_INS_UXTH, cs.AARCH64_INS_SXTH:
		extend(op, OP_TYPE_MOV, 2)
	case cs.AARCH64_INS_UXTW, cs.AARCH64_INS_SXTW:
		extend(op, OP_TYPE_MOV, 4)
	case cs.AARCH64_INS_BRK, cs.AARCH64_INS_HLT:
		op.type = OP_TYPE_TRAP
	case cs.AARCH64_INS_DMB, cs.AARCH64_INS_DSB, cs.AARCH64_INS_ISB:
		set_type_and_family(op, OP_TYPE_SYNC, .Thread)
	case cs.AARCH64_INS_LSL:
		set_type_and_cycles(op, OP_TYPE_SHL, 1)
	case cs.AARCH64_INS_SHL, cs.AARCH64_INS_USHLL:
		op.type = OP_TYPE_SHL
	case cs.AARCH64_INS_LSR:
		set_type_and_cycles(op, OP_TYPE_SHR, 1)
	case cs.AARCH64_INS_ASR:
		set_type_and_cycles(op, OP_TYPE_SAR, 1)
	case cs.AARCH64_INS_ROR:
		set_type_and_cycles(op, OP_TYPE_ROR, 1)
	case cs.AARCH64_INS_NEG:
		op.type = OP_TYPE_NOT
	case cs.AARCH64_INS_FCMP, cs.AARCH64_INS_CCMP, cs.AARCH64_INS_CCMN:
		op.type = OP_TYPE_CMP
		set_value(op, insn, 1)
	case cs.AARCH64_INS_ADDS:
		op.type = OP_TYPE_CMP if is_alias(insn, cs.AARCH64_INS_ALIAS_CMN) else OP_TYPE_ADD
		set_value(op, insn, 2)
	case cs.AARCH64_INS_SUBS:
		op.type = OP_TYPE_CMP if is_alias(insn, cs.AARCH64_INS_ALIAS_CMP) else OP_TYPE_SUB
		set_value(op, insn, 2)
	case cs.AARCH64_INS_ANDS:
		op.type = OP_TYPE_CMP if is_alias(insn, cs.AARCH64_INS_ALIAS_TST) else OP_TYPE_AND
		set_value(op, insn, 2)
	case cs.AARCH64_INS_ADDG:
		op.type = OP_TYPE_ADD
		set_value(op, insn, 1)
	case cs.AARCH64_INS_SUBG:
		op.type = OP_TYPE_SUB
		set_value(op, insn, 1)
	case cs.AARCH64_INS_AND:
		op.type = OP_TYPE_AND
	case cs.AARCH64_INS_ORR, cs.AARCH64_INS_ORN:
		op.type = OP_TYPE_OR
		set_value(op, insn, 2)
	case cs.AARCH64_INS_EOR, cs.AARCH64_INS_EON:
		op.type = OP_TYPE_XOR
	case cs.AARCH64_INS_STRB,
	     cs.AARCH64_INS_STRH,
	     cs.AARCH64_INS_STURB,
	     cs.AARCH64_INS_STURH,
	     cs.AARCH64_INS_STUR,
	     cs.AARCH64_INS_STR,
	     cs.AARCH64_INS_STP,
	     cs.AARCH64_INS_STNP,
	     cs.AARCH64_INS_STXR,
	     cs.AARCH64_INS_STXRH,
	     cs.AARCH64_INS_STLXR,
	     cs.AARCH64_INS_STLXRH,
	     cs.AARCH64_INS_STXRB:
		op.type = OP_TYPE_STORE
		set_stack_change(op, insn)
	case cs.AARCH64_INS_LDUR,
	     cs.AARCH64_INS_LDURB,
	     cs.AARCH64_INS_LDURH,
	     cs.AARCH64_INS_LDR,
	     cs.AARCH64_INS_LDP,
	     cs.AARCH64_INS_LDNP,
	     cs.AARCH64_INS_LDRH,
	     cs.AARCH64_INS_LDRB:
		analyze_load(op, insn)
	case cs.AARCH64_INS_LDPSW,
	     cs.AARCH64_INS_LDRSW,
	     cs.AARCH64_INS_LDRSH,
	     cs.AARCH64_INS_LDRSB,
	     cs.AARCH64_INS_LDURSW,
	     cs.AARCH64_INS_LDURSH,
	     cs.AARCH64_INS_LDURSB:
		analyze_load(op, insn)
		op.sign = true
	case cs.AARCH64_INS_BLRAA, cs.AARCH64_INS_BLRAAZ, cs.AARCH64_INS_BLRAB, cs.AARCH64_INS_BLRABZ:
		set_type_and_family(op, OP_TYPE_RCALL, .Security)
	case cs.AARCH64_INS_BRAA, cs.AARCH64_INS_BRAAZ, cs.AARCH64_INS_BRAB, cs.AARCH64_INS_BRABZ:
		set_type_and_family(op, OP_TYPE_RJMP, .Security)
	case cs.AARCH64_INS_LDRAA, cs.AARCH64_INS_LDRAB:
		set_type_and_family(op, OP_TYPE_LOAD, .Security)
	case cs.AARCH64_INS_RETAA, cs.AARCH64_INS_RETAB, cs.AARCH64_INS_ERETAA, cs.AARCH64_INS_ERETAB:
		set_type_and_family(op, OP_TYPE_RET, .Security)
	case cs.AARCH64_INS_ERET:
		set_type_and_family(op, OP_TYPE_RET, .Priv)
	case cs.AARCH64_INS_RET:
		op.type = OP_TYPE_RET
	case cs.AARCH64_INS_BL:
		op.type = OP_TYPE_CALL
		op.jump = u64(arm64_immediate(insn, 0))
		op.fail = op.addr + 4
	case cs.AARCH64_INS_BLR:
		op.type = OP_TYPE_RCALL
		op.reg = cs.cs_reg_name(insn.handle, arm64_register(insn, 0))
		op.fail = op.addr + 4
	case cs.AARCH64_INS_CBZ, cs.AARCH64_INS_CBNZ:
		branch_if(op, insn, 1)
	case cs.AARCH64_INS_TBZ, cs.AARCH64_INS_TBNZ:
		branch_if(op, insn, 2)
	case cs.AARCH64_INS_BR:
		op.type = OP_TYPE_RJMP
		op.reg = cs.cs_reg_name(insn.handle, arm64_register(insn, 0))
		op.eob = true
	case cs.AARCH64_INS_B:
		if arm_condition(insn.cc).name != nil {
			branch_if(op, insn, 0)
		} else {
			op.type = OP_TYPE_JMP
			op.jump = u64(arm64_immediate(insn, 0))
		}
	case cs.AARCH64_INS_UDF:
		op.type = OP_TYPE_ILL
	case:
		arm_log_unhandled(op, insn.raw, true)
	}
}
