// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the IBM System/390 and z/Architecture.
// Instruction set: http://www.tachyonsoft.com/inst390m.htm
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// struct s390_regs of linux/arch/s390/include/uapi/asm/ptrace.h
@(private = "file")
REGISTER_PROFILE_64 :: "=PC	pswa\n" +
	"=SP	r15\n" +
	"=A0	r2\n" +
	"gpr	pswm	.64	0	0\n" +
	"gpr	pswa	.64	8	0\n" +
	"gpr	r0	.64	16	0\n" +
	"gpr	r1	.64	24	0\n" +
	"gpr	r2	.64	32	0\n" +
	"gpr	r3	.64	40	0\n" +
	"gpr	r4	.64	48	0\n" +
	"gpr	r5	.64	56	0\n" +
	"gpr	r6	.64	64	0\n" +
	"gpr	r7	.64	72	0\n" +
	"gpr	r8	.64	80	0\n" +
	"gpr	r9	.64	88	0\n" +
	"gpr	r10	.64	96	0\n" +
	"gpr	r11	.64	104	0\n" +
	"gpr	r12	.64	112	0\n" +
	"gpr	r13	.64	120	0\n" +
	"gpr	r14	.64	128	0\n" +
	"gpr	r15	.64	136	0\n" +
	"gpr	acr0	.32	144	0\n" +
	"gpr	acr1	.32	148	0\n" +
	"gpr	acr2	.32	152	0\n" +
	"gpr	acr3	.32	156	0\n" +
	"gpr	acr4	.32	160	0\n" +
	"gpr	acr5	.32	164	0\n" +
	"gpr	acr6	.32	168	0\n" +
	"gpr	acr7	.32	172	0\n" +
	"gpr	acr8	.32	176	0\n" +
	"gpr	acr9	.32	180	0\n" +
	"gpr	acr10	.32	184	0\n" +
	"gpr	acr11	.32	188	0\n" +
	"gpr	acr12	.32	192	0\n" +
	"gpr	acr13	.32	196	0\n" +
	"gpr	acr14	.32	200	0\n" +
	"gpr	acr15	.32	204	0\n" +
	"gpr	orig_r2	.64	208	0\n"

// struct s390_compat_regs of linux/arch/s390/kernel/compat_linux.h
@(private = "file")
REGISTER_PROFILE_32 :: "=PC	pswa\n" +
	"=SP	r15\n" +
	"=A0	r2\n" +
	"gpr	pswm	.32	0	0\n" +
	"gpr	pswa	.32	4	0\n" +
	"gpr	r0	.32	8	0\n" +
	"gpr	r1	.32	12	0\n" +
	"gpr	r2	.32	16	0\n" +
	"gpr	r3	.32	20	0\n" +
	"gpr	r4	.32	24	0\n" +
	"gpr	r5	.32	28	0\n" +
	"gpr	r6	.32	32	0\n" +
	"gpr	r7	.32	36	0\n" +
	"gpr	r8	.32	40	0\n" +
	"gpr	r9	.32	44	0\n" +
	"gpr	r10	.32	48	0\n" +
	"gpr	r11	.32	52	0\n" +
	"gpr	r12	.32	56	0\n" +
	"gpr	r13	.32	60	0\n" +
	"gpr	r14	.32	64	0\n" +
	"gpr	r15	.32	68	0\n" +
	"gpr	acr0	.32	72	0\n" +
	"gpr	acr1	.32	76	0\n" +
	"gpr	acr2	.32	80	0\n" +
	"gpr	acr3	.32	84	0\n" +
	"gpr	acr4	.32	88	0\n" +
	"gpr	acr5	.32	92	0\n" +
	"gpr	acr6	.32	96	0\n" +
	"gpr	acr7	.32	100	0\n" +
	"gpr	acr8	.32	104	0\n" +
	"gpr	acr9	.32	108	0\n" +
	"gpr	acr10	.32	112	0\n" +
	"gpr	acr11	.32	116	0\n" +
	"gpr	acr12	.32	120	0\n" +
	"gpr	acr13	.32	124	0\n" +
	"gpr	acr14	.32	128	0\n" +
	"gpr	acr15	.32	132	0\n" +
	"gpr	orig_r2	.32	136	0\n"

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	if instruction.detail == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.systemz
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.SYSTEMZ_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.SYSTEMZ_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case cs.SYSTEMZ_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.SYSTEMZ_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, u32(op.mem.base)))
			}
			util.rz_structured_data_map_add_signed(operand, "disp", op.mem.disp)
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

// The operand with the target of a branch, which is always the last one, or nil
@(private = "file")
target_operand :: proc "contextless" (instruction: ^cs.cs_insn) -> ^cs.cs_systemz_op {
	if instruction.detail == nil || instruction.detail.systemz.op_count == 0 {
		return nil
	}
	details := &instruction.detail.systemz
	return &details.operands[details.op_count - 1]
}

@(private = "file")
set_relative_branch :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn, type: u32) {
	op.type = type
	target := target_operand(instruction)
	if target != nil && target.type == cs.SYSTEMZ_OP_IMM {
		op.jump = u64(target.imm)
	}
	if type != OP_TYPE_JMP {
		op.fail = instruction.address + u64(instruction.size)
	}
}

// The first operand is a mask of the values of the condition code for which the
// branch is taken.
@(private = "file")
set_masked_branch :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	mask: i64
	if instruction.detail != nil && instruction.detail.systemz.op_count > 1 {
		mask = instruction.detail.systemz.operands[0].imm
	}
	switch mask {
	case 0:
		op.type = OP_TYPE_NOP
	case 0b1111:
		set_relative_branch(op, instruction, OP_TYPE_JMP)
	case:
		set_relative_branch(op, instruction, OP_TYPE_CJMP)
	}
}

// The target is in a register. Register 0 stands for no branch, Capstone reports it
// as an immediate.
@(private = "file")
set_register_branch :: proc "contextless" (
	op: ^Analysis_Op,
	instruction: ^cs.cs_insn,
	type: u32,
	type_without_branch: u32,
) {
	target := target_operand(instruction)
	if target == nil || target.type != cs.SYSTEMZ_OP_REG {
		op.type = type_without_branch
		return
	}
	op.type = type
	if type != OP_TYPE_RJMP {
		op.fail = instruction.address + u64(instruction.size)
	}
}

@(private = "file")
set_type :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	switch instruction.id {
	case cs.SYSTEMZ_INS_BRAS, cs.SYSTEMZ_INS_BRASL:
		set_relative_branch(op, instruction, OP_TYPE_CALL)
	case cs.SYSTEMZ_INS_BASR:
		// Without a branch, it loads the address of the next instruction.
		set_register_branch(op, instruction, OP_TYPE_RCALL, OP_TYPE_LEA)
	case cs.SYSTEMZ_INS_BR:
		set_register_branch(op, instruction, OP_TYPE_RJMP, OP_TYPE_NOP)
	case cs.SYSTEMZ_INS_BER,
	     cs.SYSTEMZ_INS_BHR,
	     cs.SYSTEMZ_INS_BHER,
	     cs.SYSTEMZ_INS_BLR,
	     cs.SYSTEMZ_INS_BLER,
	     cs.SYSTEMZ_INS_BLHR,
	     cs.SYSTEMZ_INS_BNER,
	     cs.SYSTEMZ_INS_BNHR,
	     cs.SYSTEMZ_INS_BNHER,
	     cs.SYSTEMZ_INS_BNLR,
	     cs.SYSTEMZ_INS_BNLER,
	     cs.SYSTEMZ_INS_BNLHR,
	     cs.SYSTEMZ_INS_BNOR,
	     cs.SYSTEMZ_INS_BOR:
		set_register_branch(op, instruction, OP_TYPE_UCJMP, OP_TYPE_NOP)
	case cs.SYSTEMZ_INS_BRC, cs.SYSTEMZ_INS_BRCL:
		set_masked_branch(op, instruction)
	case cs.SYSTEMZ_INS_BRCT,
	     cs.SYSTEMZ_INS_BRCTG,
	     cs.SYSTEMZ_INS_JE,
	     cs.SYSTEMZ_INS_JH,
	     cs.SYSTEMZ_INS_JHE,
	     cs.SYSTEMZ_INS_JL,
	     cs.SYSTEMZ_INS_JLE,
	     cs.SYSTEMZ_INS_JLH,
	     cs.SYSTEMZ_INS_JNE,
	     cs.SYSTEMZ_INS_JNH,
	     cs.SYSTEMZ_INS_JNHE,
	     cs.SYSTEMZ_INS_JNL,
	     cs.SYSTEMZ_INS_JNLE,
	     cs.SYSTEMZ_INS_JNLH,
	     cs.SYSTEMZ_INS_JNO,
	     cs.SYSTEMZ_INS_JO,
	     cs.SYSTEMZ_INS_J_G_L_E,
	     cs.SYSTEMZ_INS_J_G_L_H,
	     cs.SYSTEMZ_INS_J_G_L_HE,
	     cs.SYSTEMZ_INS_J_G_L_L,
	     cs.SYSTEMZ_INS_J_G_L_LE,
	     cs.SYSTEMZ_INS_J_G_L_LH,
	     cs.SYSTEMZ_INS_J_G_L_NE,
	     cs.SYSTEMZ_INS_J_G_L_NH,
	     cs.SYSTEMZ_INS_J_G_L_NHE,
	     cs.SYSTEMZ_INS_J_G_L_NL,
	     cs.SYSTEMZ_INS_J_G_L_NLE,
	     cs.SYSTEMZ_INS_J_G_L_NLH,
	     cs.SYSTEMZ_INS_J_G_L_NO,
	     cs.SYSTEMZ_INS_J_G_L_O:
		set_relative_branch(op, instruction, OP_TYPE_CJMP)
	case cs.SYSTEMZ_INS_J, cs.SYSTEMZ_INS_J_G_LU_:
		set_relative_branch(op, instruction, OP_TYPE_JMP)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	op.size = 0
	if !capstone_open(state, cs.CS_ARCH_SYSTEMZ, cs.CS_MODE_BIG_ENDIAN, false) {
		// capstone_open() does not keep the reason.
		handle: cs.csh
		reason := cs.cs_strerror(cs.cs_open(cs.CS_ARCH_SYSTEMZ, cs.CS_MODE_BIG_ENDIAN, &handle))
		cs.cs_close(&handle)
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to initialize Capstone: '%s'\n", reason)
		return -1
	}
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		return -1
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	return op.size
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	state: Capstone
	if !capstone_open(&state, cs.CS_ARCH_SYSTEMZ, cs.CS_MODE_BIG_ENDIAN, true) {
		return op.size
	}
	defer cs.cs_close(&state.handle)
	instruction := capstone_disassemble_one(&state, data, length, addr)
	if instruction == nil {
		op.type = OP_TYPE_ILL
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, instruction)
	}
	op.size = c.int(instruction.size)
	set_type(op, instruction)
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align:
		return 2
	case .Max_Op_Size:
		return 6
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE_64 if analysis.bits == 64 else REGISTER_PROFILE_32)
}

@(export)
rz_asm_plugin_sysz: Asm_Plugin = {
	name        = "sysz",
	desc        = "IBM SystemZ (S/390) Capstone-based disassembler",
	license     = "BSD",
	arch        = "sysz",
	bits        = 32 | 64,
	endian      = SYSTEM_ENDIAN_BIG,
	init        = capstone_init,
	fini        = capstone_fini,
	disassemble = disassemble,
	mnemonics   = capstone_mnemonics,
}

@(export)
rz_analysis_plugin_sysz: Analysis_Plugin = {
	name            = "sysz",
	desc            = "Capstone SystemZ microanalysis",
	license         = "BSD",
	arch            = "sysz",
	bits            = 32 | 64,
	op              = analyze,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
}
