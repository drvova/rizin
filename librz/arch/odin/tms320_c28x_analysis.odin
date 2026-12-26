// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The data of the analysis for the instructions of the TMS320C28x.
package rz_arch

import util "rz:util/odin"

// The first operand which is an address in the program memory, already absolute.
@(private = "file")
find_target :: proc "contextless" (instruction: ^C28x_Instruction) -> (target: u64, ok: bool) {
	for &operand in instruction.ops[:instruction.nops] {
		if operand.kind == .Pcrel || operand.kind == .Pma {
			return u64(operand.imm), true
		}
	}
	return
}

// The type of an instruction whose condition always holds.
@(private = "file")
unconditional_type :: proc "contextless" (type: u32, has_target: bool) -> u32 {
	switch type {
	case OP_TYPE_CJMP:
		return OP_TYPE_JMP if has_target else type
	case OP_TYPE_CCALL:
		return OP_TYPE_CALL
	case OP_TYPE_CRET:
		return OP_TYPE_RET
	}
	return type
}

// The distance in bytes by which an instruction moves the stack pointer upwards,
// if it is a push or pop or ADDB SP and SUBB SP, which open and close a frame.
@(private = "file")
stack_change :: proc "contextless" (instruction: ^C28x_Instruction, type: u32) -> (change: i64, ok: bool) {
	switch type {
	case OP_TYPE_PUSH:
		return C28X_WORD_BYTES, true
	case OP_TYPE_POP:
		return -C28X_WORD_BYTES, true
	case OP_TYPE_ADD, OP_TYPE_SUB:
		target, words := &instruction.ops[0], &instruction.ops[1]
		if instruction.nops != 2 || target.kind != .Reg || target.reg != .Sp || words.kind != .Imm {
			return
		}
		return words.imm * (C28X_WORD_BYTES if type == OP_TYPE_ADD else -C28X_WORD_BYTES), true
	}
	return
}

@(export)
c28x_fill_analysis :: proc "c" (instruction: ^C28x_Instruction, address: u64, op: ^Analysis_Op) {
	if !util.precondition(instruction != nil && op != nil) {
		return
	}
	op.size = i32(instruction.size)
	op.type = u32(instruction.op_type)
	op.addr = address
	op.cond = .Al
	switch op.type {
	case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_CALL:
		if target, ok := find_target(instruction); ok {
			op.jump = target
		}
	}
	if op.type == OP_TYPE_CJMP {
		op.fail = address + u64(instruction.size)
	}
	if instruction.cond == C28X_CONDITION_UNC {
		type := unconditional_type(op.type, op.jump != 0)
		if type == OP_TYPE_JMP && op.type == OP_TYPE_CJMP {
			op.fail = max(u64)
		}
		op.type = type
	}
	if change, ok := stack_change(instruction, op.type); ok {
		op.stackop = .Inc
		op.stackptr = change
	}
}

@(rodata, private = "file")
OPERAND_KIND_NAMES := [C28x_Operand_Kind]cstring {
	.None = "invalid",
	.Reg_Low = "reg_low",
	.Reg = "reg",
	.Mem = "mem",
	.Imm = "imm",
	.Shift = "shift",
	.Cond = "cond",
	.Pcrel = "pcrel",
	.Pma = "pma",
	.Pma_Ind = "pma_ind",
	.Pma_Dp = "pma_dp",
	.Dma = "dma",
	.Port = "port",
	.Mode = "mode",
	.Intr = "intr",
	.Fcond = "fcond",
	.Fflags = "fflags",
	.Fsetflg = "fsetflg",
	.Fzero = "fzero",
	.Par = "par",
	.Reg_High = "reg_high",
	.Vsmpair = "vsm_pair",
	.Vshl = "vshl",
	.Vshr = "vshr",
	.Immdec = "imm_dec",
	.Immcolon = "imm_colon",
}

@(rodata, private = "file")
ADDRESS_MODE_NAMES := [C28x_Address_Mode]cstring {
	.None = "none",
	.Dp = "dp",
	.Sp = "sp",
	.Sp_Postinc = "sp_postinc",
	.Sp_Predec = "sp_predec",
	.Xar_None = "xar",
	.Xar_Postinc = "xar_postinc",
	.Xar_Postdec = "xar_postdec",
	.Xar_Mod_Inc = "xar_mod_inc",
	.Xar_Mod_Dec = "xar_mod_dec",
	.Xar_Predec = "xar_predec",
	.Xar_Ar0 = "xar_ar0",
	.Xar_Ar1 = "xar_ar1",
	.Xar_Imm = "xar_imm",
	.Arp = "arp",
	.Arp_Postinc = "arp_postinc",
	.Arp_Postdec = "arp_postdec",
	.Arp_Idx_Inc = "arp_idx_inc",
	.Arp_Idx_Dec = "arp_idx_dec",
	.Arp_Br_Inc = "arp_br_inc",
	.Arp_Br_Dec = "arp_br_dec",
	.Arp_Set = "arp_set",
	.Circ = "circular",
	.Reg = "reg",
}

@(private = "file")
add_operand :: proc "contextless" (operands: ^util.Structured_Data, operand: ^C28x_Operand) {
	entry := util.rz_structured_data_array_add_map(operands)
	if entry == nil {
		return
	}
	register := C28X_REGISTER_NAMES[operand.reg]
	util.rz_structured_data_map_add_string(entry, "type", OPERAND_KIND_NAMES[operand.kind])
	#partial switch operand.kind {
	case .Reg:
		util.rz_structured_data_map_add_string(entry, "value", register)
		if operand.byte_sel != 0 {
			util.rz_structured_data_map_add_string(entry, "part", "lsb" if operand.byte_sel == 1 else "msb")
		}
	case .Reg_Low, .Reg_High:
		util.rz_structured_data_map_add_string(entry, "value", register)
		util.rz_structured_data_map_add_string(entry, "part", "low" if operand.kind == .Reg_Low else "high")
	case .Mem:
		util.rz_structured_data_map_add_string(entry, "mode", ADDRESS_MODE_NAMES[operand.mode])
		util.rz_structured_data_map_add_boolean(entry, "wide", operand.wide)
		if operand.mode == .Reg {
			util.rz_structured_data_map_add_string(entry, "reg", register)
		} else {
			util.rz_structured_data_map_add_unsigned(entry, "arn", u64(operand.arn), false)
			util.rz_structured_data_map_add_unsigned(entry, "disp", u64(operand.off), false)
		}
	case .Cond:
		util.rz_structured_data_map_add_string(entry, "value", C28X_CONDITION_NAMES[operand.imm & 0xf])
	case .Fcond:
		util.rz_structured_data_map_add_string(entry, "value", C28X_FPU_CONDITION_NAMES[operand.imm & 0xf])
	case .Par:
		util.rz_structured_data_map_add_string(entry, "value", C28X_MNEMONICS[C28x_Instruction_Id(operand.imm)])
	case .Fsetflg:
		util.rz_structured_data_map_add_unsigned(entry, "mask", u64(operand.mask), true)
		util.rz_structured_data_map_add_unsigned(entry, "value", u64(operand.imm), true)
	case .Pcrel, .Pma, .Dma, .Port:
		util.rz_structured_data_map_add_unsigned(entry, "value", u64(operand.imm), true)
	case:
		util.rz_structured_data_map_add_signed(entry, "value", operand.imm)
	}
}

@(export)
c28x_opex :: proc "c" (instruction: ^C28x_Instruction) -> ^util.Structured_Data {
	if !util.precondition(instruction != nil) {
		return nil
	}
	root := util.rz_structured_data_new_map()
	if root == nil {
		return nil
	}
	opex := util.rz_structured_data_map_add_map(root, "opex")
	if opex == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	util.rz_structured_data_map_add_string(opex, "mnemonic", instruction.mnemonic)
	if instruction.cond != C28X_CONDITION_UNC {
		util.rz_structured_data_map_add_string(opex, "cond", C28X_CONDITION_NAMES[instruction.cond & 0xf])
	}
	if instruction.repeatable {
		util.rz_structured_data_map_add_boolean(opex, "repeatable", true)
	}
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	if operands == nil {
		util.rz_structured_data_free(root)
		return nil
	}
	for &operand in instruction.ops[:instruction.nops] {
		add_operand(operands, &operand)
	}
	return root
}
