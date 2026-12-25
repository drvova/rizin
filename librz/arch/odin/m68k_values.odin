// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The values which an instruction reads and writes
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
REG_TYPE_ANY :: -1

@(private = "file")
READ_WRITE :: ACC_R | ACC_W

@(private = "file")
Values :: struct {
	analysis: ^Analysis,
	op:       ^Analysis_Op,
	handle:   cs.csh,
	insn:     ^cs.cs_insn,
	detail:   ^cs.cs_m68k,
}

// The bytes of an operand in memory by the size of the instruction. 0 if unknown.
m68k_op_memref :: proc "contextless" (detail: ^cs.cs_m68k) -> c.int {
	switch detail.op_size.type {
	case cs.M68K_SIZE_TYPE_CPU:
		switch detail.op_size.cpu_size {
		case cs.M68K_CPU_SIZE_BYTE:
			return 1
		case cs.M68K_CPU_SIZE_WORD:
			return 2
		case cs.M68K_CPU_SIZE_LONG:
			return 4
		}
	case cs.M68K_SIZE_TYPE_FPU:
		switch detail.op_size.fpu_size {
		case cs.M68K_FPU_SIZE_SINGLE:
			return 4
		case cs.M68K_FPU_SIZE_DOUBLE:
			return 8
		case cs.M68K_FPU_SIZE_EXTENDED, cs.M68K_FPU_SIZE_PACKED:
			return 12
		}
	}
	return 0
}

// The bytes which the instruction accesses through an operand. 0 if unknown.
m68k_operand_memref :: proc "contextless" (insn: ^cs.cs_insn, operand: ^cs.cs_m68k_op) -> c.int {
	switch insn.id {
	case cs.M68K_INS_BTST, cs.M68K_INS_BCHG, cs.M68K_INS_BCLR, cs.M68K_INS_BSET:
		return 1
	case cs.M68K_INS_ROXL, cs.M68K_INS_ROXR:
		return 2
	}
	if operand.mem.bitfield != 0 {
		// A field in memory can span five bytes.
		_, has_offset_reg := m68k_bitfield_register(operand.mem.offset)
		_, has_width_reg := m68k_bitfield_register(operand.mem.width)
		if has_offset_reg || has_width_reg {
			return 0
		}
		width := c.int(operand.mem.width) if operand.mem.width != 0 else 32
		return (c.int(operand.mem.offset % 8) + width + 7) / 8
	}
	size := m68k_op_memref(&insn.detail.m68k)
	// These read a lower and an upper bound.
	return size * 2 if insn.id == cs.M68K_INS_CHK2 || insn.id == cs.M68K_INS_CMP2 else size
}

// The distance from the address of an operand to the first byte of its bit field
m68k_bitfield_byte_offset :: proc "contextless" (operand: ^cs.cs_m68k_op) -> u32 {
	_, is_reg := m68k_bitfield_register(operand.mem.offset)
	return u32(operand.mem.offset / 8) if operand.mem.bitfield != 0 && !is_reg else 0
}

@(private = "file")
find_register :: proc "contextless" (v: ^Values, reg: cs.m68k_reg) -> ^regs.Item {
	if reg == cs.M68K_REG_INVALID {
		return nil
	}
	name := cs.cs_reg_name(v.handle, reg)
	return nil if util.str_is_empty(name) else regs.rz_reg_get(v.analysis.reg, name, REG_TYPE_ANY)
}

@(private = "file")
set_memory :: proc "contextless" (v: ^Values, value: ^Analysis_Value, operand: ^cs.cs_m68k_op) {
	mem := &operand.mem
	value.type = .Mem
	value.memref = m68k_operand_memref(v.insn, operand)
	value.reg = find_register(v, m68k_op_base_reg(operand))
	if value.reg == nil {
		value.reg = find_register(v, mem.in_base_reg)
	}
	value.regdelta = find_register(v, mem.index_reg)
	value.mul = u64(mem.scale)
	value.delta = i64(mem.disp) + i64(mem.in_disp) + i64(mem.out_disp)
	if address, ok := m68k_pc_address(v.insn, operand); ok {
		value.reg = nil
		value.absolute = c.int(mem.index_reg == cs.M68K_REG_INVALID)
		value.base = u64(address)
		value.delta = 0
	} else if m68k_op_is_absolute_mem(operand) {
		value.absolute = 1
		value.base = m68k_op_absolute_mem_address(operand)
		value.delta = 0
	}
	if value.absolute != 0 {
		value.base = u64(u32(value.base) + m68k_bitfield_byte_offset(operand))
	} else {
		value.delta += i64(m68k_bitfield_byte_offset(operand))
	}
}

// Returns nil if the operand has no value.
@(private = "file")
new_value :: proc "contextless" (v: ^Values, operand: ^cs.cs_m68k_op, access: c.uint) -> ^Analysis_Value {
	switch operand.type {
	case cs.M68K_OP_REG:
		return new_register(v, operand.reg, access)
	case cs.M68K_OP_REG_PAIR:
		return new_register(v, operand.reg_pair.reg_0, access)
	case cs.M68K_OP_IMM:
		return new_immediate(i64(operand.imm), access)
	case cs.M68K_OP_BR_DISP:
		return new_immediate(i64(operand.br_disp.disp), access)
	case cs.M68K_OP_MEM:
		value := rz_analysis_value_new()
		if value != nil {
			value.access = access
			set_memory(v, value, operand)
		}
		return value
	}
	return nil
}

@(private = "file")
new_register :: proc "contextless" (v: ^Values, reg: cs.m68k_reg, access: c.uint) -> ^Analysis_Value {
	item := find_register(v, reg)
	if item == nil {
		return nil
	}
	value := rz_analysis_value_new()
	if value != nil {
		value.access = access
		value.type = .Reg
		value.reg = item
	}
	return value
}

@(private = "file")
new_immediate :: proc "contextless" (number: i64, access: c.uint) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.access = access
		value.type = .Imm
		value.imm = number
	}
	return value
}

@(private = "file")
note_memref :: proc "contextless" (op: ^Analysis_Op, value: ^Analysis_Value) {
	if value.type == .Mem && value.memref > 0 {
		op.refptr = value.memref
	}
}

// Takes the ownership of value, which may be nil. It is dropped if op is full.
@(private = "file")
add_src :: proc "contextless" (v: ^Values, value: ^Analysis_Value) {
	if value == nil {
		return
	}
	for &src in v.op.src {
		if src == nil {
			src = value
			note_memref(v.op, value)
			return
		}
	}
	util.free(value)
}

// Takes the ownership of value. nil keeps the old destination.
@(private = "file")
set_dst :: proc "contextless" (v: ^Values, value: ^Analysis_Value) {
	if value == nil {
		return
	}
	util.free(v.op.dst)
	v.op.dst = value
	note_memref(v.op, value)
}

@(private = "file")
add_src_register :: proc "contextless" (v: ^Values, reg: cs.m68k_reg) {
	add_src(v, new_register(v, reg, ACC_R))
}

@(private = "file")
set_dst_register :: proc "contextless" (v: ^Values, reg: cs.m68k_reg, access: c.uint = ACC_W) {
	set_dst(v, new_register(v, reg, access))
}

@(private = "file")
add_src_operand :: proc "contextless" (v: ^Values, index: int) {
	if index < int(v.detail.op_count) {
		add_src(v, new_value(v, &v.detail.operands[index], ACC_R))
	}
}

@(private = "file")
set_dst_operand :: proc "contextless" (v: ^Values, index: int, access: c.uint = ACC_W) {
	if index < int(v.detail.op_count) {
		set_dst(v, new_value(v, &v.detail.operands[index], access))
	}
}

@(private = "file")
add_all_srcs :: proc "contextless" (v: ^Values) {
	for index in 0 ..< int(v.detail.op_count) {
		add_src_operand(v, index)
	}
}

// Sources are followed by the destination.
@(private = "file")
fill_srcs_before_dst :: proc "contextless" (v: ^Values, dst_access: c.uint = ACC_W) {
	count := int(v.detail.op_count)
	if m68k_is_packed_store(v.detail) && v.detail.operands[1].type == cs.M68K_OP_MEM {
		add_src_operand(v, 0)
		add_src_operand(v, 2)
		set_dst_operand(v, 1)
		return
	}
	for index in 0 ..< count - 1 {
		add_src_operand(v, index)
	}
	if count > 0 {
		set_dst_operand(v, count - 1, dst_access)
	}
}

// The first operand is changed.
@(private = "file")
fill_unary :: proc "contextless" (v: ^Values) {
	set_dst_operand(v, 0, READ_WRITE)
	if v.op.dst == nil {
		return
	}
	src := rz_analysis_value_copy(v.op.dst)
	if src != nil {
		src.access = ACC_R
		add_src(v, src)
	}
}

@(private = "file")
fill_fpu_hidden_dst :: proc "contextless" (v: ^Values) {
	add_all_srcs(v)
	reg := m68k_fpu_insn_extension_dst_reg(v.insn)
	switch v.op.type & OP_TYPE_MASK {
	case OP_TYPE_CMP:
		add_src_register(v, reg)
	case OP_TYPE_ADD, OP_TYPE_SUB, OP_TYPE_MUL, OP_TYPE_DIV, OP_TYPE_MOD:
		set_dst_register(v, reg, READ_WRITE)
	case:
		set_dst_register(v, reg)
	}
}

// The destination is the one of the sine.
@(private = "file")
fill_fpu_sincos :: proc "contextless" (v: ^Values) {
	add_src_operand(v, 0)
	switch {
	case v.detail.op_count > 1 && v.detail.operands[1].type == cs.M68K_OP_REG_PAIR:
		set_dst_register(v, v.detail.operands[1].reg_pair.reg_1)
	case v.detail.op_count > 2:
		set_dst_operand(v, 2)
	case:
		set_dst_register(v, m68k_fpu_insn_extension_dst_reg(v.insn))
	}
}

@(private = "file")
fill_bitfield :: proc "contextless" (v: ^Values) {
	index := 1 if v.insn.id == cs.M68K_INS_BFINS else 0
	if index >= int(v.detail.op_count) {
		return
	}
	switch v.insn.id {
	case cs.M68K_INS_BFTST:
		add_src_operand(v, 0)
	case cs.M68K_INS_BFCHG, cs.M68K_INS_BFCLR, cs.M68K_INS_BFSET:
		fill_unary(v)
	case cs.M68K_INS_BFINS:
		fill_srcs_before_dst(v, READ_WRITE)
	case:
		fill_srcs_before_dst(v)
	}
	field := &v.detail.operands[index].mem
	if reg, ok := m68k_bitfield_register(field.offset); ok {
		add_src_register(v, reg)
	}
	if reg, ok := m68k_bitfield_register(field.width); ok {
		add_src_register(v, reg)
	}
}

// CAS2 has two conditional destinations in memory. src and dst have the first
// compared register, update and destination. The access list has both of each.
@(private = "file")
fill_cas2 :: proc "contextless" (v: ^Values) {
	pairs := v.detail.operands[:v.detail.op_count]
	if len(pairs) != 3 ||
	   !m68k_op_is_data_reg_pair(&pairs[0]) ||
	   !m68k_op_is_data_reg_pair(&pairs[1]) ||
	   !m68k_op_is_gpr_reg_pair(&pairs[2]) {
		return
	}
	v.op.access = util.rz_list_newf(util.free)
	if v.op.access == nil {
		return
	}
	UPDATE :: 1
	DESTINATION :: 2
	for &pair, role in pairs {
		access: c.uint = ACC_R if role == UPDATE else READ_WRITE
		for reg, index in ([2]cs.m68k_reg{pair.reg_pair.reg_0, pair.reg_pair.reg_1}) {
			value := new_register(v, reg, access)
			if value == nil {
				return
			}
			util.rz_list_append(v.op.access, value)
			if role == DESTINATION {
				value.type = .Mem
				value.memref = m68k_op_memref(v.detail)
			}
			switch {
			case index != 0:
			case role == DESTINATION:
				set_dst(v, rz_analysis_value_copy(value))
			case:
				add_src(v, rz_analysis_value_copy(value))
			}
		}
	}
}

// Capstone describes predecremented operands in memory as address registers.
@(private = "file")
new_pack_value :: proc "contextless" (
	v: ^Values,
	operand: ^cs.cs_m68k_op,
	size: c.int,
	access: c.uint,
) -> ^Analysis_Value {
	value := new_value(v, operand, access)
	if value != nil && m68k_op_is_predec_areg(operand) {
		value.type = .Mem
		value.memref = size
		value.delta = -i64(size) * (2 if operand.reg == cs.M68K_REG_A7 else 1)
	}
	return value
}

@(private = "file")
fill_pack :: proc "contextless" (v: ^Values) {
	if v.detail.op_count < 2 {
		return
	}
	src_size, dst_size: c.int = 2, 1
	if v.insn.id == cs.M68K_INS_UNPK {
		src_size, dst_size = 1, 2
	}
	src := new_pack_value(v, &v.detail.operands[0], src_size, ACC_R)
	dst := new_pack_value(v, &v.detail.operands[1], dst_size, ACC_W)
	if src != nil && dst != nil && src.type == .Mem && src.reg == dst.reg {
		dst.delta += src.delta
	}
	add_src(v, src)
	// Capstone can omit an adjustment of 0.
	add_src_operand(v, 2)
	set_dst(v, dst)
}

// Fills the sources, the destination and the access list of op.
m68k_fill_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, handle: cs.csh, insn: ^cs.cs_insn) {
	values := Values {
		analysis = analysis,
		op       = op,
		handle   = handle,
		insn     = insn,
		detail   = &insn.detail.m68k,
	}
	v := &values
	switch insn.id {
	case cs.M68K_INS_BFCHG,
	     cs.M68K_INS_BFCLR,
	     cs.M68K_INS_BFEXTS,
	     cs.M68K_INS_BFEXTU,
	     cs.M68K_INS_BFFFO,
	     cs.M68K_INS_BFINS,
	     cs.M68K_INS_BFSET,
	     cs.M68K_INS_BFTST:
		fill_bitfield(v)
	case cs.M68K_INS_CAS:
		fill_srcs_before_dst(v, READ_WRITE)
		if op.src[0] != nil {
			// The compared register gets the value in memory if they differ.
			op.src[0].access |= ACC_W
		}
	case cs.M68K_INS_CAS2:
		fill_cas2(v)
	case cs.M68K_INS_PACK, cs.M68K_INS_UNPK:
		fill_pack(v)
	case cs.M68K_INS_ROXL, cs.M68K_INS_ROXR:
		if v.detail.op_count == 1 {
			fill_unary(v)
		} else {
			fill_srcs_before_dst(v, READ_WRITE)
		}
		add_src_register(v, cs.M68K_REG_CCR)
	case cs.M68K_INS_LPSTOP, cs.M68K_INS_STOP:
		add_src_operand(v, 0)
		set_dst_register(v, cs.M68K_REG_SR)
	case cs.M68K_INS_PLPAR, cs.M68K_INS_PLPAW:
		if v.detail.op_count > 0 {
			reg := m68k_op_base_reg(&v.detail.operands[0])
			add_src_register(v, reg)
			set_dst_register(v, reg, READ_WRITE)
		}
	case cs.M68K_INS_PTESTR, cs.M68K_INS_PTESTW:
		add_all_srcs(v)
		set_dst_register(v, cs.M68K_REG_MMUSR)
	case cs.M68K_INS_CLR:
		if v.detail.op_count > 0 {
			set_dst_operand(v, 0)
			add_src(v, new_immediate(0, ACC_R))
		}
	case cs.M68K_INS_NEG,
	     cs.M68K_INS_NEGX,
	     cs.M68K_INS_NOT,
	     cs.M68K_INS_SWAP,
	     cs.M68K_INS_EXT,
	     cs.M68K_INS_EXTB,
	     cs.M68K_INS_BITREV,
	     cs.M68K_INS_BYTEREV,
	     cs.M68K_INS_FF1,
	     cs.M68K_INS_SATS:
		fill_unary(v)
	case cs.M68K_INS_STRLDSR:
		if v.detail.op_count > 0 {
			add_src_operand(v, 0)
			add_src_register(v, cs.M68K_REG_SR)
			set_dst_register(v, cs.M68K_REG_SR)
		}
	case cs.M68K_INS_CP0LD, cs.M68K_INS_CP1LD, cs.M68K_INS_FRESTORE:
		add_src_operand(v, 0)
	case cs.M68K_INS_CP0ST, cs.M68K_INS_CP1ST:
		set_dst_operand(v, 1)
	case cs.M68K_INS_FSAVE:
		set_dst_operand(v, 0)
	case cs.M68K_INS_CALLM:
		if v.detail.op_count > 1 {
			add_src_operand(v, 0)
			add_src_operand(v, 1)
		}
	case cs.M68K_INS_ST ..= cs.M68K_INS_SLE:
		if v.detail.op_count > 0 {
			add_src_register(v, cs.M68K_REG_SR)
			set_dst_operand(v, 0)
		}
	case cs.M68K_INS_FSINCOS:
		fill_fpu_sincos(v)
	case:
		switch {
		case m68k_fpu_insn_needs_hidden_dst(insn):
			fill_fpu_hidden_dst(v)
		case m68k_fpu_insn_has_data_dst(insn.id) && m68k_fpu_insn_single_op_is_complete(insn):
			fill_unary(v)
		case:
			fill_by_type(v)
		}
	}
}

@(private = "file")
fill_by_type :: proc "contextless" (v: ^Values) {
	switch v.op.type & OP_TYPE_MASK {
	case OP_TYPE_LOAD, OP_TYPE_MOV, OP_TYPE_STORE, OP_TYPE_CAST:
		fill_srcs_before_dst(v)
	case OP_TYPE_LEA:
		if v.detail.op_count > 1 {
			add_src_operand(v, 0)
			set_dst_operand(v, int(v.detail.op_count) - 1)
		} else {
			add_all_srcs(v)
		}
	case OP_TYPE_ADD,
	     OP_TYPE_SUB,
	     OP_TYPE_MUL,
	     OP_TYPE_DIV,
	     OP_TYPE_MOD,
	     OP_TYPE_SHL,
	     OP_TYPE_SHR,
	     OP_TYPE_SAR,
	     OP_TYPE_OR,
	     OP_TYPE_AND,
	     OP_TYPE_XOR,
	     OP_TYPE_XCHG,
	     OP_TYPE_ROR,
	     OP_TYPE_ROL,
	     OP_TYPE_ABS,
	     OP_TYPE_BCNT,
	     OP_TYPE_REV:
		fill_srcs_before_dst(v, READ_WRITE)
	case OP_TYPE_ACMP, OP_TYPE_CMP, OP_TYPE_SYNC, OP_TYPE_TRAP:
		add_all_srcs(v)
	case OP_TYPE_UJMP, OP_TYPE_UCALL:
		add_src_operand(v, 0)
	}
}
