// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The operands of an instruction as structured data
package rz_arch

import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
add_register :: proc "contextless" (handle: cs.csh, operand: ^util.Structured_Data, reg: cs.m68k_reg) {
	util.rz_structured_data_map_add_string(operand, "type", "reg")
	util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, reg))
}

@(private = "file")
add_bitfield :: proc "contextless" (handle: cs.csh, operand: ^util.Structured_Data, op: ^cs.cs_m68k_op) {
	util.rz_structured_data_map_add_signed(operand, "bitfield", i64(op.mem.bitfield))
	util.rz_structured_data_map_add_signed(operand, "width", i64(op.mem.width))
	util.rz_structured_data_map_add_signed(operand, "offset", i64(op.mem.offset))
	if op.mem.bitfield == 0 {
		return
	}
	if reg, ok := m68k_bitfield_register(op.mem.offset); ok {
		util.rz_structured_data_map_add_string(operand, "offset_reg", cs.cs_reg_name(handle, reg))
	}
	if reg, ok := m68k_bitfield_register(op.mem.width); ok {
		util.rz_structured_data_map_add_string(operand, "width_reg", cs.cs_reg_name(handle, reg))
	}
}

@(private = "file")
add_memory :: proc "contextless" (
	handle: cs.csh,
	insn: ^cs.cs_insn,
	operand: ^util.Structured_Data,
	op: ^cs.cs_m68k_op,
) {
	mem := &op.mem
	util.rz_structured_data_map_add_string(operand, "type", "mem")
	util.rz_structured_data_map_add_unsigned(operand, "address_mode", u64(op.address_mode), false)
	if reg := m68k_op_base_reg(op); reg != cs.M68K_REG_INVALID {
		util.rz_structured_data_map_add_string(operand, "base_reg", cs.cs_reg_name(handle, reg))
	}
	if m68k_address_mode_is_pc_relative(op.address_mode) {
		util.rz_structured_data_map_add_unsigned(operand, "pc_offset", u64(mem.pc_offset), false)
	}
	if address, ok := m68k_pc_address(insn, op); ok && mem.index_reg == cs.M68K_REG_INVALID {
		util.rz_structured_data_map_add_unsigned(operand, "address", u64(address), false)
	}
	if m68k_op_is_absolute_mem(op) {
		util.rz_structured_data_map_add_unsigned(operand, "address", m68k_op_absolute_mem_address(op), false)
	}
	if mem.index_reg != cs.M68K_REG_INVALID {
		util.rz_structured_data_map_add_string(operand, "index_reg", cs.cs_reg_name(handle, mem.index_reg))
	}
	if mem.in_base_reg != cs.M68K_REG_INVALID {
		util.rz_structured_data_map_add_string(operand, "in_base_reg", cs.cs_reg_name(handle, mem.in_base_reg))
	}
	util.rz_structured_data_map_add_signed(operand, "in_disp", i64(mem.in_disp))
	util.rz_structured_data_map_add_signed(operand, "out_disp", i64(mem.out_disp))
	util.rz_structured_data_map_add_signed(operand, "disp", i64(mem.disp))
	util.rz_structured_data_map_add_signed(operand, "scale", i64(mem.scale))
	add_bitfield(handle, operand, op)
	util.rz_structured_data_map_add_signed(operand, "index_size", i64(mem.index_size))
	util.rz_structured_data_map_add_signed(operand, "in_disp_size", i64(mem.in_disp_size))
	util.rz_structured_data_map_add_signed(operand, "out_disp_size", i64(mem.out_disp_size))
	util.rz_structured_data_map_add_signed(operand, "disp_size", i64(mem.disp_size))
}

@(private = "file")
add_operand :: proc "contextless" (
	handle: cs.csh,
	insn: ^cs.cs_insn,
	operand: ^util.Structured_Data,
	op: ^cs.cs_m68k_op,
) {
	if op.flags != cs.M68K_OP_FLAG_NONE {
		util.rz_structured_data_map_add_unsigned(operand, "flags", u64(op.flags), false)
	}
	is_pack := insn.id == cs.M68K_INS_PACK || insn.id == cs.M68K_INS_UNPK
	if is_pack && m68k_op_is_predec_areg(op) {
		// Capstone describes this operand in memory as a register.
		add_memory(handle, insn, operand, op)
		return
	}
	switch op.type {
	case cs.M68K_OP_REG:
		if op.reg == cs.M68K_REG_INVALID {
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
			return
		}
		add_register(handle, operand, op.reg)
		if op.mem.bitfield != 0 {
			add_bitfield(handle, operand, op)
		}
	case cs.M68K_OP_REG_PAIR:
		util.rz_structured_data_map_add_string(operand, "type", "reg_pair")
		util.rz_structured_data_map_add_string(operand, "reg_0", cs.cs_reg_name(handle, op.reg_pair.reg_0))
		util.rz_structured_data_map_add_string(operand, "reg_1", cs.cs_reg_name(handle, op.reg_pair.reg_1))
	case cs.M68K_OP_IMM:
		util.rz_structured_data_map_add_string(operand, "type", "imm")
		util.rz_structured_data_map_add_signed(operand, "value", i64(op.imm))
	case cs.M68K_OP_FP_SINGLE:
		util.rz_structured_data_map_add_string(operand, "type", "fp_single")
		util.rz_structured_data_map_add_float(operand, "value", op.simm)
	case cs.M68K_OP_FP_DOUBLE:
		util.rz_structured_data_map_add_string(operand, "type", "fp_double")
		util.rz_structured_data_map_add_double(operand, "value", op.dimm)
	case cs.M68K_OP_FP_EXTENDED:
		util.rz_structured_data_map_add_string(operand, "type", "fp_extended")
		util.rz_structured_data_map_add_unsigned(operand, "sign_exp", u64(op.fp_extended.sign_exp), true)
		util.rz_structured_data_map_add_unsigned(operand, "reserved", u64(op.fp_extended.reserved), true)
		util.rz_structured_data_map_add_unsigned(operand, "significand", op.fp_extended.significand, true)
	case cs.M68K_OP_FP_PACKED:
		util.rz_structured_data_map_add_string(operand, "type", "fp_packed")
		util.rz_structured_data_map_add_unsigned(operand, "header", u64(op.fp_packed.header), true)
		util.rz_structured_data_map_add_unsigned(operand, "fraction", op.fp_packed.fraction, true)
	case cs.M68K_OP_REG_BITS:
		util.rz_structured_data_map_add_string(operand, "type", "reg_bits")
		util.rz_structured_data_map_add_unsigned(operand, "value", u64(op.register_bits), true)
	case cs.M68K_OP_BR_DISP:
		util.rz_structured_data_map_add_string(operand, "type", "br_disp")
		util.rz_structured_data_map_add_signed(operand, "disp", i64(op.br_disp.disp))
		util.rz_structured_data_map_add_unsigned(operand, "disp_size", u64(op.br_disp.disp_size), false)
	case cs.M68K_OP_SHIFT:
		util.rz_structured_data_map_add_string(operand, "type", "shift")
	case cs.M68K_OP_MEM:
		add_memory(handle, insn, operand, op)
	case:
		util.rz_structured_data_map_add_string(operand, "type", "invalid")
	}
}

// The caller owns the result.
m68k_operands_data :: proc "contextless" (handle: cs.csh, insn: ^cs.cs_insn) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	detail := &insn.detail.m68k
	for &op in detail.operands[:detail.op_count] {
		add_operand(handle, insn, util.rz_structured_data_array_add_map(operands), &op)
	}
	if m68k_fpu_insn_needs_hidden_dst(insn) {
		operand := util.rz_structured_data_array_add_map(operands)
		add_register(handle, operand, m68k_fpu_insn_extension_dst_reg(insn))
	}
	return root
}
