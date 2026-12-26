// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// What decoded C6000 instructions tell the analysis on their own, and their
// operands as structured data.
package rz_arch

import util "rz:util/odin"

// The write-back of the base register and the direction of the offset; the offset
// itself is reported separately as "index" or "disp".
@(private = "file")
mode_name :: proc "contextless" (mode: C6x_Address_Mode) -> cstring {
	#partial switch mode {
	case .Neg_Cst, .Neg_Reg:
		return "neg-offset"
	case .Predec_Cst, .Predec_Reg:
		return "pre-dec"
	case .Preinc_Cst, .Preinc_Reg:
		return "pre-inc"
	case .Postdec_Cst, .Postdec_Reg:
		return "post-dec"
	case .Postinc_Cst, .Postinc_Reg:
		return "post-inc"
	}
	return "pos-offset"
}

@(private = "file")
add_register :: proc "contextless" (operand: ^util.Structured_Data, type, key: cstring, register: ^C6x_Operand) {
	if type != nil {
		util.rz_structured_data_map_add_string(operand, "type", type)
	}
	name := c6x_reg_operand_str(register)
	util.rz_structured_data_map_add_string(operand, key, name)
	util.free(rawptr(name))
}

@(private = "file")
add_memory_register :: proc "contextless" (operand: ^util.Structured_Data, key: cstring, side: C6x_Side, number: u8) {
	register := C6x_Operand {
		kind = .Reg,
	}
	register.v.reg = {
		side = side,
		num  = number,
	}
	add_register(operand, nil, key, &register)
}

@(private = "file")
add_operand :: proc "contextless" (operand: ^util.Structured_Data, op: ^C6x_Operand) {
	switch op.kind {
	case .Reg:
		add_register(operand, "reg", "value", op)
	case .Regpair:
		add_register(operand, "regpair", "value", op)
	case .Regquad:
		add_register(operand, "regquad", "value", op)
	case .Unitmask:
		// The unit list reads as the assembler spells it, as in the mnemonic.
		units: util.String_Buffer
		util.rz_strbuf_init(&units)
		c6x_add_unit_list(&units, op.v.units)
		util.rz_structured_data_map_add_string(operand, "type", "units")
		util.rz_structured_data_map_add_string(operand, "value", cstring(util.rz_strbuf_get(&units)))
		util.rz_strbuf_fini(&units)
	case .Ctrlreg:
		util.rz_structured_data_map_add_string(operand, "type", "ctrl")
		util.rz_structured_data_map_add_string(operand, "value", op.v.ctrl != nil ? op.v.ctrl : "?")
	case .Imm, .Pcrel:
		util.rz_structured_data_map_add_string(operand, "type", "imm")
		util.rz_structured_data_map_add_signed(operand, "value", op.v.imm.value)
	case .Mem:
		memory := &op.v.mem
		util.rz_structured_data_map_add_string(operand, "type", "mem")
		add_memory_register(operand, "base", memory.base_side, memory.base)
		if c6x_is_register_offset(memory.mode) {
			add_memory_register(operand, "index", memory.base_side, memory.off_reg)
		} else {
			// The constant is reported as encoded; "scaled" says whether the hardware
			// multiplies it by the access size (bracket syntax).
			util.rz_structured_data_map_add_signed(operand, "disp", i64(memory.off_cst))
		}
		util.rz_structured_data_map_add_boolean(operand, "scaled", memory.scaled)
		util.rz_structured_data_map_add_string(operand, "mode", mode_name(memory.mode))
	case .None:
		util.warn_if_reached()
		util.rz_structured_data_map_add_string(operand, "type", "invalid")
	}
}

// The operands of an instruction plus the issue properties that Analysis_Op
// cannot express: the functional unit and side, the cross-path bit, and the
// predicate register with its test sense. Whether it continues an execute packet is
// left out: it depends on the word before, and the disassembly has it as "||".
// The caller owns the result.
@(export)
c6x_opex :: proc "c" (insn: ^C6x_Instruction) -> ^util.Structured_Data {
	if !util.precondition(insn != nil) {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	if bit := c6x_unit_bit(insn); bit != max(u8) {
		util.rz_structured_data_map_add_string(opex, "unit", c6x_unit_name(bit))
	}
	if insn.cross {
		util.rz_structured_data_map_add_boolean(opex, "cross", true)
	}
	if predicate := c6x_pred_reg_name(insn.creg); predicate != nil {
		util.rz_structured_data_map_add_string(opex, "cond_reg", predicate)
		util.rz_structured_data_map_add_boolean(opex, "cond_zero", insn.z)
	}
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	for &op in insn.ops[:insn.nops] {
		add_operand(util.rz_structured_data_array_add_map(operands), &op)
	}
	return root
}

@(private = "file")
is_register :: proc "contextless" (operand: ^C6x_Operand, side: C6x_Side, number: u8) -> bool {
	return operand.kind == .Reg && operand.v.reg.side == side && operand.v.reg.num == number
}

// Treat an ADD or SUB of a constant that writes the stack pointer, B15 in the C6000
// EABI, as an adjustment of the frame.
@(private = "file")
fill_stack_operation :: proc "contextless" (insn: ^C6x_Instruction, op: ^Analysis_Op) {
	if insn.nops < 2 || !is_register(&insn.ops[insn.nops - 1], .B, 15) {
		return
	}
	// ADDK of two operands works on its destination
	reads_stack_pointer := insn.nops == 2
	delta: Maybe(i64)
	for &operand in insn.ops[:insn.nops - 1] {
		if operand.kind == .Imm {
			delta = operand.v.imm.value
		} else if is_register(&operand, .B, 15) {
			reads_stack_pointer = true
		}
	}
	if value, ok := delta.?; ok && reads_stack_pointer {
		op.stackop = .Inc
		op.stackptr = u32(insn.op_type) == OP_TYPE_SUB ? -value : value
	}
}

// The target of a branch whose displacement is relative to the base of its fetch packet
c6x_branch_target :: proc "contextless" (addr: u64, operand: ^C6x_Operand) -> u64 {
	return c6x_packet_base(addr) + u64(operand.v.imm.value)
}

// Fill in what the instruction alone tells: the type, the size and the targets. A
// predicated instruction is conditional, which turns a branch into a CJMP.
@(export)
c6x_fill_analysis :: proc "c" (architecture: ^C6x_Architecture, insn: ^C6x_Instruction, addr: u64, op: ^Analysis_Op) {
	if !util.precondition(architecture != nil && insn != nil && op != nil) {
		return
	}
	next := addr + u64(insn.size)
	op.id = i32(insn.id)
	op.size = i32(insn.size)
	op.type = u32(insn.op_type)
	op.family = insn.is_fp ? .Fpu : .Cpu
	// The sense z is meaningful only with a predicate register: creg == 0 with z set
	// is an opcode bit (CALLP, the complex operations of C66x), not a predicate.
	is_conditional := insn.creg != 0
	for &operand in insn.ops[:insn.nops] {
		if operand.kind == .Imm {
			op.val = u64(operand.v.imm.value)
			break
		}
	}
	first := &insn.ops[0]
	is_direct := insn.nops > 0 && first.kind == .Pcrel
	// A branch has five delay slots; the transfer is not immediate.
	switch u32(insn.op_type) {
	case OP_TYPE_ADD, OP_TYPE_SUB:
		fill_stack_operation(insn, op)
	case OP_TYPE_JMP:
		if is_direct {
			op.jump = c6x_branch_target(addr, first)
		}
		if is_conditional {
			op.type = OP_TYPE_CJMP
			op.fail = next
		}
		op.delay = 5
		return
	case OP_TYPE_CALL:
		// The five delay slots of CALLP are filled by hardware, which inserts an
		// implied NOP 5, so unlike B the transfer needs no delay, and the callee
		// returns to the execute packet after this one.
		if is_direct {
			op.jump = c6x_branch_target(addr, first)
		}
		return
	case OP_TYPE_RJMP:
		// B3 is the return address in the C6000 ABI, so B B3 is a return.
		if insn.nops > 0 && is_register(first, .B, 3) {
			op.type = is_conditional ? OP_TYPE_CRET : OP_TYPE_RET
		} else if is_conditional {
			op.type = OP_TYPE_RCJMP
			op.fail = next
		}
		op.delay = 5
		return
	case OP_TYPE_CJMP:
		// BDEC and BPOS are taken on a register test, so they are always two-way.
		if is_direct {
			op.jump = c6x_branch_target(addr, first)
			op.fail = next
		}
		op.delay = 5
		return
	}
	if is_conditional && u32(insn.op_type) != OP_TYPE_NOP {
		op.cond = .Al // predicated, but not a branch
	}
}
