// SPDX-FileCopyrightText: 2024-2026 moste00 <ubermenchun@gmail.com>
// SPDX-FileCopyrightText: 2013-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: BSD-3-Clause

// The analysis of RISC-V instructions, and the registers.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
PROFILE_32 :: `=PC	pc
=SP	sp
=LR	ra
=BP	s0
=A0	a0
=A1	a1
=A2	a2
=A3	a3
=A4	a4
=A5	a5
=A6	a6
=A7	a7
gpr	pc	.32	0	0
gpr	ra	.32	4	0
gpr	sp	.32	8	0
gpr	gp	.32	12	0
gpr	tp	.32	16	0
gpr	t0	.32	20	0
gpr	t1	.32	24	0
gpr	t2	.32	28	0
gpr	s0	.32	32	0
gpr	s1	.32	36	0
gpr	a0	.32	40	0
gpr	a1	.32	44	0
gpr	a2	.32	48	0
gpr	a3	.32	52	0
gpr	a4	.32	56	0
gpr	a5	.32	60	0
gpr	a6	.32	64	0
gpr	a7	.32	68	0
gpr	s2	.32	72	0
gpr	s3	.32	76	0
gpr	s4	.32	80	0
gpr	s5	.32	84	0
gpr	s6	.32	88	0
gpr	s7	.32	92	0
gpr	s8	.32	96	0
gpr	s9	.32	100	0
gpr	s10	.32	104	0
gpr	s11	.32	108	0
gpr	t3	.32	112	0
gpr	t4	.32	116	0
gpr	t5	.32	120	0
gpr	t6	.32	124	0
gpr	ft0	.64	128	0
gpr	ft1	.64	136	0
gpr	ft2	.64	144	0
gpr	ft3	.64	152	0
gpr	ft4	.64	160	0
gpr	ft5	.64	168	0
gpr	ft6	.64	176	0
gpr	ft7	.64	184	0
gpr	fs0	.64	192	0
gpr	fs1	.64	200	0
gpr	fa0	.64	208	0
gpr	fa1	.64	216	0
gpr	fa2	.64	224	0
gpr	fa3	.64	232	0
gpr	fa4	.64	240	0
gpr	fa5	.64	248	0
gpr	fa6	.64	256	0
gpr	fa7	.64	264	0
gpr	fs2	.64	272	0
gpr	fs3	.64	280	0
gpr	fs4	.64	288	0
gpr	fs5	.64	296	0
gpr	fs6	.64	304	0
gpr	fs7	.64	312	0
gpr	fs8	.64	320	0
gpr	fs9	.64	328	0
gpr	fs10	.64	336	0
gpr	fs11	.64	344	0
gpr	ft8	.64	352	0
gpr	ft9	.64	360	0
gpr	ft10	.64	368	0
gpr	ft11	.64	376	0
gpr	fcsr	.32	384	0
gpr	vl	.32	388	0
gpr	vtype	.32	392	0
flg	nx	.1	384.0	0
flg	uf	.1	384.1	0
flg	of	.1	384.2	0
flg	dz	.1	384.3	0
flg	nv	.1	384.4	0
flg	frm	.3	384.5	0
gpr    v0   .512 4096   0
gpr    v1   .512 4160   0
gpr    v2   .512 4224   0
gpr    v3   .512 4288   0
gpr    v4   .512 4352   0
gpr    v5   .512 4416   0
gpr    v6   .512 4480   0
gpr    v7   .512 4544   0
gpr    v8   .512 4608   0
gpr    v9   .512 4672   0
gpr    v10  .512 4736   0
gpr    v11  .512 4800   0
gpr    v12  .512 4864   0
gpr    v13  .512 4928   0
gpr    v14  .512 4992   0
gpr    v15  .512 5056   0
gpr    v16  .512 5120   0
gpr    v17  .512 5184   0
gpr    v18  .512 5248   0
gpr    v19  .512 5312   0
gpr    v20  .512 5376   0
gpr    v21  .512 5440   0
gpr    v22  .512 5504   0
gpr    v23  .512 5568   0
gpr    v24  .512 5632   0
gpr    v25  .512 5696   0
gpr    v26  .512 5760   0
gpr    v27  .512 5824   0
gpr    v28  .512 5888   0
gpr    v29  .512 5952   0
gpr    v30  .512 6016   0
gpr    v31  .512 6080   0
`

@(private = "file")
PROFILE_64 :: `=PC	pc
=SP	sp
=LR	ra
=BP	s0
=A0	a0
=A1	a1
=A2	a2
=A3	a3
=A4	a4
=A5	a5
=A6	a6
=A7	a7
gpr	pc	.64	0	0
gpr	ra	.64	8	0
gpr	sp	.64	16	0
gpr	gp	.64	24	0
gpr	tp	.64	32	0
gpr	t0	.64	40	0
gpr	t1	.64	48	0
gpr	t2	.64	56	0
gpr	s0	.64	64	0
gpr	s1	.64	72	0
gpr	a0	.64	80	0
gpr	a1	.64	88	0
gpr	a2	.64	96	0
gpr	a3	.64	104	0
gpr	a4	.64	112	0
gpr	a5	.64	120	0
gpr	a6	.64	128	0
gpr	a7	.64	136	0
gpr	s2	.64	144	0
gpr	s3	.64	152	0
gpr	s4	.64	160	0
gpr	s5	.64	168	0
gpr	s6	.64	176	0
gpr	s7	.64	184	0
gpr	s8	.64	192	0
gpr	s9	.64	200	0
gpr	s10	.64	208	0
gpr	s11	.64	216	0
gpr	t3	.64	224	0
gpr	t4	.64	232	0
gpr	t5	.64	240	0
gpr	t6	.64	248	0
gpr	ft0	.64	256	0
gpr	ft1	.64	264	0
gpr	ft2	.64	272	0
gpr	ft3	.64	280	0
gpr	ft4	.64	288	0
gpr	ft5	.64	296	0
gpr	ft6	.64	304	0
gpr	ft7	.64	312	0
gpr	fs0	.64	320	0
gpr	fs1	.64	328	0
gpr	fa0	.64	336	0
gpr	fa1	.64	344	0
gpr	fa2	.64	352	0
gpr	fa3	.64	360	0
gpr	fa4	.64	368	0
gpr	fa5	.64	376	0
gpr	fa6	.64	384	0
gpr	fa7	.64	392	0
gpr	fs2	.64	400	0
gpr	fs3	.64	408	0
gpr	fs4	.64	416	0
gpr	fs5	.64	424	0
gpr	fs6	.64	432	0
gpr	fs7	.64	440	0
gpr	fs8	.64	448	0
gpr	fs9	.64	456	0
gpr	fs10	.64	464	0
gpr	fs11	.64	472	0
gpr	ft8	.64	480	0
gpr	ft9	.64	488	0
gpr	ft10	.64	496	0
gpr	ft11	.64	504	0
gpr	fcsr	.32	512	0
gpr	vl	.64	520	0
gpr	vtype	.64	528	0
gpr    v0   .512 1024   0
gpr    v1   .512 1088   0
gpr    v2   .512 1152   0
gpr    v3   .512 1216   0
gpr    v4   .512 1280   0
gpr    v5   .512 1344   0
gpr    v6   .512 1408   0
gpr    v7   .512 1472   0
gpr    v8   .512 1536   0
gpr    v9   .512 1600   0
gpr    v10  .512 1664   0
gpr    v11  .512 1728   0
gpr    v12  .512 1792   0
gpr    v13  .512 1856   0
gpr    v14  .512 1920   0
gpr    v15  .512 1984   0
gpr    v16  .512 2048   0
gpr    v17  .512 2112   0
gpr    v18  .512 2176   0
gpr    v19  .512 2240   0
gpr    v20  .512 2304   0
gpr    v21  .512 2368   0
gpr    v22  .512 2432   0
gpr    v23  .512 2496   0
gpr    v24  .512 2560   0
gpr    v25  .512 2624   0
gpr    v26  .512 2688   0
gpr    v27  .512 2752   0
gpr    v28  .512 2816   0
gpr    v29  .512 2880   0
gpr    v30  .512 2944   0
gpr    v31  .512 3008   0
flg	nx	.1	512.0	0
flg	uf	.1	512.1	0
flg	of	.1	512.2	0
flg	dz	.1	512.3	0
flg	nv	.1	512.4	0
flg	frm	.3	512.5	0
`

// The operands of an instruction, none without details.
riscv_operands :: proc "contextless" (instruction: ^cs.cs_insn) -> []cs.cs_riscv_op {
	if instruction.detail == nil {
		return nil
	}
	details := &instruction.detail.riscv
	return details.operands[:details.op_count]
}

// Whether the first operands have these types.
riscv_operands_are :: proc "contextless" (operands: []cs.cs_riscv_op, operand_types: ..cs.riscv_op_type) -> bool {
	if len(operands) < len(operand_types) {
		return false
	}
	for type, i in operand_types {
		if operands[i].type != type {
			return false
		}
	}
	return true
}

@(private = "file")
is_in_group :: proc "contextless" (instruction: ^cs.cs_insn, group: u8) -> bool {
	details := instruction.detail
	if details == nil {
		return false
	}
	for member in details.groups[:details.groups_count] {
		if member == group {
			return true
		}
	}
	return false
}

@(private = "file")
has_operand :: #force_inline proc "contextless" (operands: []cs.cs_riscv_op, index: int, type: cs.riscv_op_type) -> bool {
	return index < len(operands) && operands[index].type == type
}

// Addresses wrap around at the end of the address space.
@(private = "file")
wrap_address :: proc "contextless" (analysis: ^Analysis, address: u64) -> u64 {
	return address if analysis.bits == 64 else u64(u32(address))
}

// The address in an operand, or the largest signed one if there is none.
@(private = "file")
immediate_target :: proc "contextless" (operands: []cs.cs_riscv_op, index: int) -> u64 {
	return u64(operands[index].imm) if has_operand(operands, index, cs.RISCV_OP_IMM) else u64(max(i64))
}

// Sets the type and the targets of the instructions whose type depends on their
// operands, and the targets of all jumps.
@(private = "file")
set_flow :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	operands := riscv_operands(instruction)
	switch instruction.id {
	case cs.RISCV_INS_C_JALR:
		op.fail = max(u64)
	case cs.RISCV_INS_C_JR:
		op.type = OP_TYPE_RET if is_in_group(instruction, cs.RISCV_GRP_RET) else OP_TYPE_RJMP
		op.fail = max(u64)
	case cs.RISCV_INS_C_J, cs.RISCV_INS_C_JAL:
		op.jump = wrap_address(analysis, immediate_target(operands, 1))
		op.fail = max(u64)
	case cs.RISCV_INS_JAL:
		op.type = OP_TYPE_CALL if is_in_group(instruction, cs.RISCV_GRP_CALL) else OP_TYPE_JMP
		op.jump = wrap_address(analysis, immediate_target(operands, 1))
		op.fail = max(u64)
	case cs.RISCV_INS_JALR:
		if is_in_group(instruction, cs.RISCV_GRP_RET) {
			op.type = OP_TYPE_RET
			return
		}
		is_call := is_in_group(instruction, cs.RISCV_GRP_CALL)
		op.fail = max(u64)
		if !has_operand(operands, 1, cs.RISCV_OP_REG) || operands[1].reg != cs.RISCV_REG_X0 {
			op.type = OP_TYPE_RCALL if is_call else OP_TYPE_RJMP
			return
		}
		op.type = OP_TYPE_CALL if is_call else OP_TYPE_JMP
		op.jump = wrap_address(analysis, immediate_target(operands, 2) &~ 1)
	case cs.RISCV_INS_BEQ,
	     cs.RISCV_INS_BNE,
	     cs.RISCV_INS_BLT,
	     cs.RISCV_INS_BGE,
	     cs.RISCV_INS_BLTU,
	     cs.RISCV_INS_BGEU,
	     cs.RISCV_INS_C_BEQZ,
	     cs.RISCV_INS_C_BNEZ:
		op.jump = wrap_address(analysis, immediate_target(operands, 2))
		op.fail = wrap_address(analysis, op.addr + u64(op.size))
	}
}

// Sets the immediate which can be the address of a string or a character.
@(private = "file")
set_value :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	if is_in_group(instruction, cs.RISCV_GRP_JUMP) ||
	   is_in_group(instruction, cs.RISCV_GRP_CALL) ||
	   is_in_group(instruction, cs.RISCV_GRP_BRANCH_RELATIVE) {
		return
	}
	operands := riscv_operands(instruction)
	switch instruction.id {
	case cs.RISCV_INS_VSETVLI, cs.RISCV_INS_VSETIVLI:
		// The immediate consists of bit fields
	case cs.RISCV_INS_LUI, cs.RISCV_INS_C_LUI, cs.RISCV_INS_AUIPC:
		if has_operand(operands, 1, cs.RISCV_OP_IMM) {
			// The immediate has 20 bits, and RV64 extends the sign of the 32 bits
			value := u32(operands[1].imm) << 12
			op.val = u64(i64(i32(value))) if analysis.bits == 64 else u64(value)
		}
	case:
		index := 1 if instruction.id == cs.RISCV_INS_LI else 2
		if has_operand(operands, index, cs.RISCV_OP_IMM) && operands[index].imm != max(i64) {
			op.val = u64(operands[index].imm)
		}
	}
}

@(private = "file")
set_stack_effect :: proc "contextless" (op: ^Analysis_Op, operands: []cs.cs_riscv_op) {
	op.stackop = .Nop
	if !has_operand(operands, 0, cs.RISCV_OP_REG) || operands[0].reg != cs.RISCV_REG_X2 {
		return
	}
	accesses_stack := has_operand(operands, 1, cs.RISCV_OP_MEM) && operands[1].mem.base == cs.RISCV_REG_X2
	switch op.type {
	case OP_TYPE_ADD:
		if riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG, cs.RISCV_OP_IMM) &&
		   operands[1].reg == cs.RISCV_REG_X2 {
			op.stackop = .Inc
			op.stackptr = -operands[2].imm
		}
	case OP_TYPE_SUB:
		if has_operand(operands, 2, cs.RISCV_OP_IMM) {
			op.stackop = .Dec
			op.stackptr = operands[2].imm
		}
	case OP_TYPE_LOAD:
		if accesses_stack {
			op.stackop = .Get
			op.stackptr = i64(op.refptr)
		}
	case OP_TYPE_STORE:
		if accesses_stack {
			op.stackop = .Set
			op.stackptr = i64(op.refptr)
		}
	}
}

@(private = "file")
set_register_names :: proc "contextless" (op: ^Analysis_Op, handle: cs.csh, operands: []cs.cs_riscv_op) {
	if has_operand(operands, 0, cs.RISCV_OP_REG) {
		op.reg = cs.cs_reg_name(handle, operands[0].reg)
	}
	for &operand in operands {
		if operand.type == cs.RISCV_OP_MEM {
			op.ireg = cs.cs_reg_name(handle, operand.mem.base)
			op.disp = u64(operand.mem.disp)
			break
		}
	}
}

@(private = "file")
set_data_type :: proc "contextless" (op: ^Analysis_Op) {
	if op.family == .Fpu {
		op.datatype = .Float
		return
	}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD, OP_TYPE_STORE:
		switch op.refptr {
		case 2:
			op.datatype = .Int16
		case 4:
			op.datatype = .Int32
		case 8:
			op.datatype = .Int64
		}
	}
}

@(private = "file")
set_direction :: proc "contextless" (op: ^Analysis_Op) {
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD:
		op.direction = OP_DIR_READ
	case OP_TYPE_STORE:
		op.direction = OP_DIR_WRITE
	case OP_TYPE_LEA:
		op.direction = OP_DIR_REF
	case OP_TYPE_CALL, OP_TYPE_JMP, OP_TYPE_UJMP, OP_TYPE_UCALL:
		op.direction = OP_DIR_EXEC
	}
}

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	if instruction.detail == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	list := util.rz_structured_data_map_add_array(opex, "operands")
	for &operand in riscv_operands(instruction) {
		item := util.rz_structured_data_array_add_map(list)
		switch operand.type {
		case cs.RISCV_OP_REG:
			name := cs.cs_reg_name(handle, operand.reg)
			util.rz_structured_data_map_add_string(item, "type", "reg")
			util.rz_structured_data_map_add_string(item, "value", name if name != nil else "<unknown>")
		case cs.RISCV_OP_IMM:
			util.rz_structured_data_map_add_string(item, "type", "imm")
			util.rz_structured_data_map_add_signed(item, "value", operand.imm)
		case cs.RISCV_OP_MEM:
			util.rz_structured_data_map_add_string(item, "type", "mem")
			if operand.mem.base != cs.RISCV_REG_INVALID {
				util.rz_structured_data_map_add_string(item, "base", cs.cs_reg_name(handle, operand.mem.base))
			}
			util.rz_structured_data_map_add_signed(item, "disp", operand.mem.disp)
		case:
			util.rz_structured_data_map_add_string(item, "type", "invalid")
		}
	}
	return root
}

// nil if the register is not in the profile, such as zero.
@(private = "file")
find_register :: proc "contextless" (analysis: ^Analysis, handle: cs.csh, id: u32) -> ^regs.Item {
	name := cs.cs_reg_name(handle, id)
	if analysis.reg == nil || util.str_is_empty(name) {
		return nil
	}
	return regs.rz_reg_get(analysis.reg, name, c.int(regs.Register_Type.Gpr))
}

// Sets the destination and the sources of a computation: operand 0 is a
// register, the others are registers or immediates.
@(private = "file")
set_computation_values :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	handle: cs.csh,
	operands: []cs.cs_riscv_op,
) {
	op.dst = rz_analysis_value_new()
	op.dst.reg = find_register(analysis, handle, operands[0].reg)
	for &operand, i in operands[1:] {
		value := rz_analysis_value_new()
		if operand.type == cs.RISCV_OP_REG {
			value.reg = find_register(analysis, handle, operand.reg)
		} else {
			value.imm = operand.imm
		}
		op.src[i] = value
	}
}

// Sets the values of a load or store of the register in operand 0.
@(private = "file")
set_transfer_values :: proc "contextless" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	handle: cs.csh,
	operands: []cs.cs_riscv_op,
	is_load: bool,
) {
	memory := operands[1].mem
	register := rz_analysis_value_new()
	register.type = .Reg
	register.reg = find_register(analysis, handle, operands[0].reg)
	address := rz_analysis_value_new()
	address.type = .Mem
	if memory.base != cs.RISCV_REG_INVALID {
		address.reg = find_register(analysis, handle, memory.base)
	}
	address.delta = memory.disp
	address.memref = op.refptr
	op.dst, op.src[0] = address, register
	if is_load {
		op.dst, op.src[0] = register, address
	}
}

@(private = "file")
set_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, handle: cs.csh, instruction: ^cs.cs_insn) {
	operands := riscv_operands(instruction)
	has_registers := riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_REG)
	has_two_sources :=
		has_registers &&
		(has_operand(operands, 2, cs.RISCV_OP_REG) || has_operand(operands, 2, cs.RISCV_OP_IMM))
	switch type := op.type & OP_TYPE_MASK; type {
	case OP_TYPE_LOAD, OP_TYPE_STORE:
		if riscv_operands_are(operands, cs.RISCV_OP_REG, cs.RISCV_OP_MEM) {
			set_transfer_values(analysis, op, handle, operands, type == OP_TYPE_LOAD)
		}
	case OP_TYPE_SHL,
	     OP_TYPE_SHR,
	     OP_TYPE_SAR,
	     OP_TYPE_XOR,
	     OP_TYPE_SUB,
	     OP_TYPE_AND,
	     OP_TYPE_ADD,
	     OP_TYPE_OR,
	     OP_TYPE_MOV:
		if has_two_sources {
			set_computation_values(analysis, op, handle, operands[:3])
		}
	case OP_TYPE_DIV:
		if has_registers {
			is_binary := has_operand(operands, 2, cs.RISCV_OP_REG)
			set_computation_values(analysis, op, handle, operands[:3 if is_binary else 2])
		} else {
			util.rz_log(#procedure, #file, #line, .Error, nil, "riscv: unknown div opcode at 0x%08llx\n", op.addr)
		}
	case OP_TYPE_CMP:
		if has_two_sources && (instruction.id == cs.RISCV_INS_SLTI || instruction.id == cs.RISCV_INS_SLTIU) {
			set_computation_values(analysis, op, handle, operands[:3])
		}
	}
}

riscv_analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	state := cast(^Capstone)analysis.plugin_data
	mode := riscv_mode(analysis.bits, rz_analysis_get_cpu(analysis))
	op.addr = addr
	if length < 2 {
		return -1
	}
	op.size = 4
	if !capstone_open(state, cs.CS_ARCH_RISCV, mode, true) {
		return -1
	}
	// The operands of the compressed instructions are those of the full ones
	cs.cs_option(state.handle, cs.CS_OPT_DETAIL, cs.CS_OPT_ON | cs.CS_OPT_DETAIL_UNCOMPRESSED_REAL)
	instruction := capstone_disassemble_one(state, data, length, addr)
	if instruction == nil {
		return -1
	}
	defer cs.cs_free(instruction, 1)
	op.id = c.int(instruction.id)
	op.size = c.int(instruction.size)
	known := riscv_instruction(instruction.id)
	op.type = known.type
	op.family = known.family
	op.cond = known.condition
	op.refptr = c.int(known.access)
	op.sign = c.bool(known.is_signed)
	op.eob = c.bool(known.ends_block)
	set_flow(analysis, op, instruction)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(instruction)
	}
	operands := riscv_operands(instruction)
	set_value(analysis, op, instruction)
	set_register_names(op, state.handle, operands)
	set_data_type(op)
	set_stack_effect(op, operands)
	set_direction(op)
	if mask & OP_MASK_IL != 0 {
		op.il_op = riscv_lift(analysis, instruction, addr)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, instruction)
	}
	if mask & OP_MASK_VAL != 0 {
		set_values(analysis, op, state.handle, instruction)
	}
	return op.size
}

riscv_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	switch analysis.bits {
	case 32:
		return util.rz_str_dup(PROFILE_32)
	case 64:
		return util.rz_str_dup(PROFILE_64)
	}
	return nil
}

riscv_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return 2
	case .Max_Op_Size:
		return 6
	case .Data_Align:
		return 4
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}
