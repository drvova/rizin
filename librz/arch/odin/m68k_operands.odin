// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Properties of the operands which Capstone decodes
package rz_arch

import "core:c"
import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// All d and a registers in the order of their numbers in register lists
@(rodata)
M68K_GENERAL_REGISTERS := [16]cs.m68k_reg {
	cs.M68K_REG_D0, cs.M68K_REG_D1, cs.M68K_REG_D2, cs.M68K_REG_D3,
	cs.M68K_REG_D4, cs.M68K_REG_D5, cs.M68K_REG_D6, cs.M68K_REG_D7,
	cs.M68K_REG_A0, cs.M68K_REG_A1, cs.M68K_REG_A2, cs.M68K_REG_A3,
	cs.M68K_REG_A4, cs.M68K_REG_A5, cs.M68K_REG_A6, cs.M68K_REG_A7,
}

// The data register with the offset or width of a bit field. ok is false if the
// instruction has the number itself.
m68k_bitfield_register :: proc "contextless" (encoded: u8) -> (reg: cs.m68k_reg, ok: bool) {
	return cs.M68K_REG_D0 + u32(encoded & 7), encoded & cs.M68K_BF_REG_FLAG != 0
}

M68K_MIN_OP_SIZE :: 2
M68K_MAX_OP_SIZE :: 22

@(private = "file")
M68K_EA_MASK :: 0x003f
@(private = "file")
M68K_EA_DISP_AN :: 0x0028
@(private = "file")
M68K_EA_INDEX_AN :: 0x0030
@(private = "file")
M68K_EA_ABS_WORD :: 0x0038
@(private = "file")
M68K_EA_ABS_LONG :: 0x0039
@(private = "file")
M68K_EA_PC_DISP :: 0x003a
@(private = "file")
M68K_EA_INDEX_PC :: 0x003b
@(private = "file")
M68K_EA_IMMEDIATE :: 0x003c
@(private = "file")
M68K_SYSTEM_GROUP :: 0x4e40
// Bits 10:8 in the high byte
@(private = "file")
M68K_BRIEF_UNUSED_HI :: 0x07
@(private = "file")
M68K_MOVE_DST_MODE :: 0x01c0
@(private = "file")
M68K_MOVE_DST_INDEX :: 0x0180
@(private = "file")
M68K_SIZE_MASK :: 0x00c0
@(private = "file")
M68K_SIZE_LONG :: 0x0080
@(private = "file")
M68K_MOVEM_MASK_BIT :: 0x0080
@(private = "file")
M68K_BITFIELD_MASK :: 0xf8c0
@(private = "file")
M68K_BITFIELD_OPCODE :: 0xe8c0
@(private = "file")
M68K_CPGEN_MASK :: 0xf1c0
@(private = "file")
M68K_CPGEN_OPCODE :: 0xf000

@(private = "file")
Cpu_Mode :: struct {
	name: cstring,
	mode: cs.cs_mode,
}

// The first name which is part of the name of a CPU counts.
@(rodata, private = "file")
CPU_MODES := [?]Cpu_Mode {
	{"cpu32", cs.CS_MODE_M68K_CPU32},
	{"cfv1", cs.CS_MODE_M68K_CFV1},
	{"cfv2", cs.CS_MODE_M68K_CFV2},
	{"cfv3", cs.CS_MODE_M68K_CFV3},
	{"cfv4e", cs.CS_MODE_M68K_CFV4E},
	{"cfv4", cs.CS_MODE_M68K_CFV4},
	{"cfv5", cs.CS_MODE_M68K_CFV5},
	{"coldfire", cs.CS_MODE_M68K_COLDFIRE},
	{"68000", cs.CS_MODE_M68K_000},
	{"68010", cs.CS_MODE_M68K_010},
	{"68020", cs.CS_MODE_M68K_020},
	{"68030", cs.CS_MODE_M68K_030},
	{"68040", cs.CS_MODE_M68K_040},
	{"68060", cs.CS_MODE_M68K_060},
}

m68k_cs_mode :: proc "contextless" (cpu: cstring) -> cs.cs_mode {
	if cpu != nil {
		for &entry in CPU_MODES {
			if util.rz_str_casestr(cpu, entry.name) != nil {
				return entry.mode
			}
		}
	}
	return cs.CS_MODE_M68K_040
}

m68k_reg_is_dreg :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return reg >= cs.M68K_REG_D0 && reg <= cs.M68K_REG_D7
}

m68k_reg_is_areg :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return reg >= cs.M68K_REG_A0 && reg <= cs.M68K_REG_A7
}

@(private = "file")
m68k_reg_is_gpr :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return m68k_reg_is_dreg(reg) || m68k_reg_is_areg(reg)
}

@(private = "file")
m68k_reg_is_control :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return reg >= cs.M68K_REG_SFC && reg <= cs.M68K_REG_SRP
}

m68k_op_is_control_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_control(op.reg)
}

m68k_mode_is_coldfire :: proc "contextless" (mode: cs.cs_mode) -> bool {
	// CS_MODE_M68K_CFV3 is the same as CS_MODE_M68K_CFV2.
	switch mode {
	case cs.CS_MODE_M68K_CFV1,
	     cs.CS_MODE_M68K_CFV2,
	     cs.CS_MODE_M68K_CFV4,
	     cs.CS_MODE_M68K_CFV4E,
	     cs.CS_MODE_M68K_CFV5,
	     cs.CS_MODE_M68K_COLDFIRE:
		return true
	}
	return false
}

// The CPUs from the 68020 on, but not those derived from it
m68k_mode_is_68020_or_later :: proc "contextless" (mode: cs.cs_mode) -> bool {
	switch mode {
	case cs.CS_MODE_M68K_020, cs.CS_MODE_M68K_030, cs.CS_MODE_M68K_040, cs.CS_MODE_M68K_060:
		return true
	}
	return false
}

m68k_mode_has_emac :: proc "contextless" (mode: cs.cs_mode) -> bool {
	return mode == cs.CS_MODE_M68K_CFV4E || mode == cs.CS_MODE_M68K_CFV5
}

m68k_control_reg_implemented :: proc "contextless" (mode: cs.cs_mode, reg: cs.m68k_reg) -> bool {
	if m68k_mode_is_coldfire(mode) {
		return reg == cs.M68K_REG_CACR || reg == cs.M68K_REG_VBR
	}
	switch reg {
	case cs.M68K_REG_SFC ..= cs.M68K_REG_VBR:
		return mode != cs.CS_MODE_M68K_000
	case cs.M68K_REG_CACR:
		return m68k_mode_is_68020_or_later(mode)
	case cs.M68K_REG_CAAR:
		return mode == cs.CS_MODE_M68K_020 || mode == cs.CS_MODE_M68K_030
	case cs.M68K_REG_MSP, cs.M68K_REG_ISP:
		return mode == cs.CS_MODE_M68K_020 || mode == cs.CS_MODE_M68K_030 || mode == cs.CS_MODE_M68K_040
	case cs.M68K_REG_TC ..= cs.M68K_REG_DTT1, cs.M68K_REG_URP, cs.M68K_REG_SRP:
		return mode == cs.CS_MODE_M68K_040 || mode == cs.CS_MODE_M68K_060
	case cs.M68K_REG_MMUSR:
		return mode == cs.CS_MODE_M68K_040
	}
	return false
}

m68k_reg_name_is_mmu_root_pointer :: proc "contextless" (name: cstring) -> bool {
	return name == "srp" || name == "crp"
}

m68k_reg_is_fpu :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return reg >= cs.M68K_REG_FP0 && reg <= cs.M68K_REG_FP7
}

m68k_op_is_fpu_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_fpu(op.reg)
}

@(private = "file")
m68k_reg_is_fpu_control :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return reg == cs.M68K_REG_FPCR || reg == cs.M68K_REG_FPSR || reg == cs.M68K_REG_FPIAR
}

@(private = "file")
m68k_reg_is_acc :: proc "contextless" (reg: cs.m68k_reg) -> bool {
	return reg == cs.M68K_REG_ACC || (reg >= cs.M68K_REG_ACC0 && reg <= cs.M68K_REG_ACC3)
}

m68k_op_is_predec_areg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.address_mode == cs.M68K_AM_REGI_ADDR_PRE_DEC && m68k_reg_is_areg(op.reg)
}

m68k_op_is_data_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_dreg(op.reg)
}

m68k_op_is_addr_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_areg(op.reg)
}

m68k_op_is_gpr :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_gpr(op.reg)
}

m68k_op_is_status_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && (op.reg == cs.M68K_REG_CCR || op.reg == cs.M68K_REG_SR)
}

m68k_op_is_acc_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_acc(op.reg)
}

m68k_op_is_fpu_control_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG && m68k_reg_is_fpu_control(op.reg)
}

m68k_insn_uses_fpu_operand :: proc "contextless" (detail: ^cs.cs_m68k) -> bool {
	for &op in detail.operands[:detail.op_count] {
		switch op.type {
		case cs.M68K_OP_FP_SINGLE, cs.M68K_OP_FP_DOUBLE, cs.M68K_OP_FP_EXTENDED, cs.M68K_OP_FP_PACKED:
			return true
		case cs.M68K_OP_REG:
			if m68k_reg_is_fpu(op.reg) {
				return true
			}
		case cs.M68K_OP_REG_PAIR:
			if m68k_reg_is_fpu(op.reg_pair.reg_0) && m68k_reg_is_fpu(op.reg_pair.reg_1) {
				return true
			}
		}
	}
	return false
}

// Whether it is PBcc of the MC68851, which has the coprocessor number 0.
m68k_insn_is_pmmu_branch :: proc "contextless" (insn: ^cs.cs_insn) -> bool {
	return insn.id != cs.M68K_INS_INVALID &&
		insn.size >= M68K_MIN_OP_SIZE &&
		insn.bytes[0] == 0xf0 &&
		insn.bytes[1] & 0xb0 == 0x80
}

m68k_detail_op_bits :: proc "contextless" (detail: ^cs.cs_m68k, fallback_bits: u32) -> u32 {
	if detail.op_size.type == cs.M68K_SIZE_TYPE_CPU {
		switch detail.op_size.cpu_size {
		case cs.M68K_CPU_SIZE_BYTE:
			return 8
		case cs.M68K_CPU_SIZE_WORD:
			return 16
		case cs.M68K_CPU_SIZE_LONG:
			return 32
		}
	}
	if detail.op_size.type == cs.M68K_SIZE_TYPE_FPU {
		switch detail.op_size.fpu_size {
		case cs.M68K_FPU_SIZE_SINGLE:
			return 32
		case cs.M68K_FPU_SIZE_DOUBLE:
			return 64
		case cs.M68K_FPU_SIZE_EXTENDED, cs.M68K_FPU_SIZE_PACKED:
			return 80
		}
	}
	return fallback_bits
}

m68k_bits_access_bytes :: proc "contextless" (bits: u32) -> u32 {
	return max(1, bits / 8)
}

m68k_reg_stack_access_bytes :: proc "contextless" (mode: cs.cs_mode, reg: cs.m68k_reg, bits: u32) -> u32 {
	bytes := m68k_bits_access_bytes(bits)
	// A7 is 32 bits; this is the address-register delta, not its width. A
	// byte-sized predecrement/postincrement adjusts A7 by 2 bytes to preserve
	// stack word alignment on classic M680x0. ColdFire treats A7 like every
	// other address register and adjusts it by one for byte operands (CFPRM).
	return 2 if reg == cs.M68K_REG_A7 && bytes == 1 && !m68k_mode_is_coldfire(mode) else bytes
}

// The base register. Capstone puts it into reg, which shares its memory with
// the immediate, if the operand has no displacement and no index.
m68k_op_base_reg :: proc "contextless" (op: ^cs.cs_m68k_op) -> cs.m68k_reg {
	switch op.address_mode {
	case cs.M68K_AM_REGI_ADDR, cs.M68K_AM_REGI_ADDR_POST_INC, cs.M68K_AM_REGI_ADDR_PRE_DEC:
		if op.mem.base_reg == cs.M68K_REG_INVALID && m68k_reg_is_areg(op.reg) {
			return op.reg
		}
	}
	return op.mem.base_reg
}

m68k_op_absolute_address :: proc "contextless" (op: ^cs.cs_m68k_op, short_addr: bool) -> u32 {
	return u32(i32(i16(op.mem.address))) if short_addr else u32(op.mem.address)
}

m68k_op_is_mem_addr :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	switch op.address_mode {
	case cs.M68K_AM_REGI_ADDR ..= cs.M68K_AM_ABSOLUTE_DATA_LONG:
		return true
	case:
		return op.type == cs.M68K_OP_MEM
	}
}

// Locates the first EA extension word from the opcode (M68000PRM, ch. 4).
//
// A PC-relative EA is a source. Its extension follows the opcode and any
// immediate, mask or command word. Matching a displacement in the byte stream
// is ambiguous, e.g. MOVEM can have identical mask and displacement words.
@(private = "file")
m68k_first_ea_offset :: proc "contextless" (opcode: u16) -> u32 {
	switch opcode >> 8 {
	case 0x00, 0x02, 0x04, 0x06, 0x0a, 0x0c:
		// ORI, ANDI, SUBI, ADDI, EORI, CMPI, CMP2, CHK2 and CALLM
		return 6 if opcode & M68K_SIZE_MASK == M68K_SIZE_LONG else 4
	case 0x08, 0x0e, 0x4c:
		// Static bit number, MOVES, long multiplication and division, MOVEM from memory
		return 4
	case 0x48:
		// MOVEM to memory, but not PEA
		return 4 if opcode & M68K_MOVEM_MASK_BIT != 0 else 2
	case:
		// Bit field and coprocessor general instructions carry a command word.
		if opcode & M68K_BITFIELD_MASK == M68K_BITFIELD_OPCODE || opcode & M68K_CPGEN_MASK == M68K_CPGEN_OPCODE {
			return 4
		}
		return 2
	}
}

// The size of the extension of the source of MOVE on a 68000 or 68010.
@(private = "file")
m68k_brief_move_source_bytes :: proc "contextless" (opcode: u16) -> u32 {
	ea := opcode & M68K_EA_MASK
	if ea == M68K_EA_IMMEDIATE {
		// MOVE.L has a long immediate.
		return 4 if opcode >> 12 == 2 else 2
	}
	if ea == M68K_EA_ABS_LONG {
		return 4
	}
	// Modes 0 to 4 use no extension. Mode 5 starts at (d16,An).
	return 0 if ea < M68K_EA_DISP_AN else 2
}

@(private = "file")
m68k_is_an_index :: proc "contextless" (ea: u16) -> bool {
	return ea >= M68K_EA_INDEX_AN && ea < M68K_EA_ABS_WORD
}

// Masks the unused bits in 68000/68010 brief index words (M68000PRM 2.4).
// Capstone otherwise reads bit 8 as a full-format marker and bits 10:9 as a scale.
// MOVE is the only instruction that can have a second indexed EA.
@(private = "file")
m68k_normalize_brief_indexes :: proc "contextless" (bytes: []u8) {
	opcode := endian.unchecked_get_u16be(bytes)
	switch opcode >> 12 {
	case 0x6, 0x7, 0xa, 0xf:
		// Branches, MOVEQ, line A and line F have no such EA.
		return
	}
	// STOP, RTD and MOVEC use the low six bits as part of their opcode.
	if opcode &~ M68K_EA_MASK == M68K_SYSTEM_GROUP {
		return
	}
	mask_index_word :: proc "contextless" (bytes: []u8, offset: u32) {
		if int(offset) + 2 <= len(bytes) {
			bytes[offset] &~= M68K_BRIEF_UNUSED_HI
		}
	}
	ea := opcode & M68K_EA_MASK
	if m68k_is_an_index(ea) || ea == M68K_EA_INDEX_PC {
		mask_index_word(bytes, m68k_first_ea_offset(opcode))
	}
	switch opcode >> 12 {
	case 1 ..= 3:
		if opcode & M68K_MOVE_DST_MODE == M68K_MOVE_DST_INDEX {
			mask_index_word(bytes, 2 + m68k_brief_move_source_bytes(opcode))
		}
	}
}

// Decodes one instruction of at least M68K_MIN_OP_SIZE bytes. The caller frees
// it with cs_free(insn, 1). A branch of the MMU coprocessor needs a 68020.
m68k_disassemble_one :: proc "contextless" (
	state: ^Capstone,
	data: [^]u8,
	length: c.int,
	addr: u64,
) -> ^cs.cs_insn {
	insn: ^cs.cs_insn
	if state.mode == cs.CS_MODE_M68K_000 || state.mode == cs.CS_MODE_M68K_010 {
		normalized: [M68K_MAX_OP_SIZE]u8
		size := copy(normalized[:], data[:length])
		m68k_normalize_brief_indexes(normalized[:size])
		insn = capstone_disassemble_one(state, raw_data(normalized[:]), c.int(size), addr)
	} else {
		insn = capstone_disassemble_one(state, data, length, addr)
	}
	if insn != nil && state.mode != cs.CS_MODE_M68K_020 && m68k_insn_is_pmmu_branch(insn) {
		cs.cs_free(insn, 1)
		return nil
	}
	return insn
}

// The PC contribution to an effective address (M68000PRM 2.2.11 to 2.2.15).
// The base is the address of the first EA extension word, or zero for ZPC.
// Branch displacements follow a separate Capstone convention.
m68k_pc_relative_base :: proc "contextless" (insn: ^cs.cs_insn, op: ^cs.cs_m68k_op) -> u32 {
	return u32(insn.address + u64(op.mem.pc_offset)) if op.mem.pc_offset != 0 else 0
}

m68k_op_absolute_mem_address :: proc "contextless" (operand: ^cs.cs_m68k_op) -> u64 {
	if operand.type != cs.M68K_OP_MEM {
		return 0
	}
	// M68000PRM 2.2.16: an absolute short address is sign-extended to 32 bits.
	if operand.address_mode == cs.M68K_AM_ABSOLUTE_DATA_SHORT {
		return u64(m68k_op_absolute_address(operand, true))
	}
	// A full-format EA with both base and index suppressed consists solely
	// of the signed base displacement (M68000PRM, section 2.2.8).
	if operand.address_mode == cs.M68K_AM_AREGI_INDEX_BASE_DISP {
		return u64(u32(operand.mem.in_disp))
	}

	return operand.mem.address
}

m68k_op_is_absolute_mem :: proc "contextless" (operand: ^cs.cs_m68k_op) -> bool {
	if operand.type != cs.M68K_OP_MEM {
		return false
	}
	switch operand.address_mode {
	case cs.M68K_AM_ABSOLUTE_DATA_SHORT, cs.M68K_AM_ABSOLUTE_DATA_LONG:
		return true
	case cs.M68K_AM_MEMI_PRE_INDEX, cs.M68K_AM_MEMI_POST_INDEX:
		return false
	}
	return !m68k_address_mode_is_pc_relative(operand.address_mode) &&
		m68k_op_base_reg(operand) == cs.M68K_REG_INVALID &&
		operand.mem.index_reg == cs.M68K_REG_INVALID &&
		operand.mem.in_base_reg == cs.M68K_REG_INVALID
}

m68k_insn_cache_requires_address :: proc "contextless" (insn_id: u32) -> bool {
	switch insn_id {
	case cs.M68K_INS_CINVL, cs.M68K_INS_CINVP, cs.M68K_INS_CPUSHL, cs.M68K_INS_CPUSHP, cs.M68K_INS_INTOUCH:
		return true
	}
	return false
}

m68k_op_is_data_reg_pair :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_REG_PAIR && m68k_reg_is_dreg(op.reg_pair.reg_0) && m68k_reg_is_dreg(op.reg_pair.reg_1)
}

m68k_op_is_gpr_reg_pair :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	if op.type != cs.M68K_OP_REG_PAIR {
		return false
	}
	return m68k_reg_is_gpr(op.reg_pair.reg_0) && m68k_reg_is_gpr(op.reg_pair.reg_1)
}

m68k_tbl_insn_is_signed :: proc "contextless" (insn: cs.m68k_insn) -> bool {
	return insn == cs.M68K_INS_TBLS || insn == cs.M68K_INS_TBLSN
}

m68k_tbl_insn_is_unrounded :: proc "contextless" (insn: cs.m68k_insn) -> bool {
	return insn == cs.M68K_INS_TBLSN || insn == cs.M68K_INS_TBLUN
}

// The word after the opcode. ok is false if the instruction has none.
m68k_insn_extension_word :: proc "contextless" (insn: ^cs.cs_insn) -> (extension: u16, ok: bool) {
	if insn.size < 4 {
		return 0, false
	}
	return endian.unchecked_get_u16be(insn.bytes[2:4]), true
}

m68k_fpu_insn_extension_dst_reg :: proc "contextless" (insn: ^cs.cs_insn) -> cs.m68k_reg {
	extension, ok := m68k_insn_extension_word(insn)
	return cs.M68K_REG_FP0 + u32(extension >> 7 & 7) if ok else cs.M68K_REG_INVALID
}

// Capstone merges some FPU read-modify-write instructions to one operand
// when source and destination are the same (for example "frem fp0"). The
// destination remains in the extension word. dst gets it as a second operand.
@(private = "file")
m68k_fpu_insn_hidden_dst_op :: proc "contextless" (insn: ^cs.cs_insn, dst: ^cs.cs_m68k_op) -> bool {
	reg := m68k_fpu_insn_extension_dst_reg(insn)
	if !m68k_reg_is_fpu(reg) {
		return false
	}
	dst^ = {}
	dst.type = cs.M68K_OP_REG
	dst.reg = reg
	return true
}

m68k_fpu_insn_second_op_or_hidden_dst :: proc "contextless" (
	insn: ^cs.cs_insn,
	hidden_dst: ^cs.cs_m68k_op,
) -> ^cs.cs_m68k_op {
	detail := &insn.detail.m68k
	if detail.op_count > 1 {
		return &detail.operands[1]
	}
	return hidden_dst if m68k_fpu_insn_hidden_dst_op(insn, hidden_dst) else nil
}

m68k_fpu_insn_unary_dst_op :: proc "contextless" (
	insn: ^cs.cs_insn,
	src, hidden_dst: ^cs.cs_m68k_op,
) -> ^cs.cs_m68k_op {
	detail := &insn.detail.m68k
	if detail.op_count > 1 {
		return &detail.operands[1]
	}
	if m68k_op_is_fpu_reg(src) {
		reg := m68k_fpu_insn_extension_dst_reg(insn)
		if m68k_reg_is_fpu(reg) && reg != src.reg && m68k_fpu_insn_hidden_dst_op(insn, hidden_dst) {
			return hidden_dst
		}
		return src
	}
	return hidden_dst if m68k_fpu_insn_hidden_dst_op(insn, hidden_dst) else nil
}

m68k_fpu_insn_has_data_dst :: proc "contextless" (insn_id: u32) -> bool {
	switch insn_id {
	case cs.M68K_INS_FABS ..= cs.M68K_INS_FATANH,
	     cs.M68K_INS_FCMP ..= cs.M68K_INS_FCOSH,
	     cs.M68K_INS_FDIV ..= cs.M68K_INS_FMOD,
	     cs.M68K_INS_FMOVECR,
	     cs.M68K_INS_FMUL ..= cs.M68K_INS_FDNEG,
	     cs.M68K_INS_FREM,
	     cs.M68K_INS_FSCALE ..= cs.M68K_INS_FSIN,
	     cs.M68K_INS_FSINH ..= cs.M68K_INS_FDSQRT,
	     cs.M68K_INS_FSUB ..= cs.M68K_INS_FTENTOX,
	     cs.M68K_INS_FTWOTOX:
		return true
	}
	return false
}

m68k_fpu_insn_single_op_is_complete :: proc "contextless" (insn: ^cs.cs_insn) -> bool {
	if insn.detail.m68k.op_count != 1 {
		return false
	}
	operand := &insn.detail.m68k.operands[0]
	if !m68k_op_is_fpu_reg(operand) {
		return false
	}
	switch insn.id {
	case cs.M68K_INS_FABS ..= cs.M68K_INS_FACOS,
	     cs.M68K_INS_FASIN ..= cs.M68K_INS_FATANH,
	     cs.M68K_INS_FCOS,
	     cs.M68K_INS_FCOSH,
	     cs.M68K_INS_FETOX ..= cs.M68K_INS_FLOGNP1,
	     cs.M68K_INS_FNEG ..= cs.M68K_INS_FDNEG,
	     cs.M68K_INS_FSIN,
	     cs.M68K_INS_FSINH ..= cs.M68K_INS_FDSQRT,
	     cs.M68K_INS_FTAN ..= cs.M68K_INS_FTENTOX,
	     cs.M68K_INS_FTST,
	     cs.M68K_INS_FTWOTOX:
		return m68k_fpu_insn_extension_dst_reg(insn) == operand.reg
	}
	return false
}

m68k_fpu_insn_needs_hidden_dst :: proc "contextless" (insn: ^cs.cs_insn) -> bool {
	if insn.detail.m68k.op_count != 1 || !m68k_fpu_insn_has_data_dst(insn.id) {
		return false
	}
	if m68k_fpu_insn_single_op_is_complete(insn) {
		return false
	}
	return m68k_reg_is_fpu(m68k_fpu_insn_extension_dst_reg(insn))
}

m68k_fpu_size_is_extended :: proc "contextless" (detail: ^cs.cs_m68k) -> bool {
	return detail.op_size.type == cs.M68K_SIZE_TYPE_FPU && detail.op_size.fpu_size == cs.M68K_FPU_SIZE_EXTENDED
}

m68k_fpu_size_is_packed :: proc "contextless" (detail: ^cs.cs_m68k) -> bool {
	return detail.op_size.type == cs.M68K_SIZE_TYPE_FPU && detail.op_size.fpu_size == cs.M68K_FPU_SIZE_PACKED
}

m68k_op_detail_is_invalid :: proc "contextless" (op: ^cs.cs_m68k_op) -> bool {
	return op.type == cs.M68K_OP_INVALID ||
		(op.type == cs.M68K_OP_REG && op.reg == cs.M68K_REG_INVALID) ||
		(op.type == cs.M68K_OP_MEM && op.address_mode == cs.M68K_AM_NONE)
}

m68k_fpu_op_is_illegal_read :: proc "contextless" (detail: ^cs.cs_m68k, op: ^cs.cs_m68k_op) -> bool {
	if m68k_op_is_fpu_reg(op) {
		return false
	}
	// Capstone produced no usable operand data; there is nothing to read.
	if m68k_op_detail_is_invalid(op) {
		return true
	}
	// Only single-precision real operands fit in a data register.
	if detail.op_size.type == cs.M68K_SIZE_TYPE_FPU && m68k_op_is_gpr(op) {
		return !m68k_reg_is_dreg(op.reg) || detail.op_size.fpu_size != cs.M68K_FPU_SIZE_SINGLE
	}
	// FP immediates use dedicated M68K_OP_FP_* types; an integer immediate
	// cannot encode an FPU-sized value.
	if detail.op_size.type == cs.M68K_SIZE_TYPE_FPU && op.type == cs.M68K_OP_IMM {
		return true
	}
	// An immediate cannot encode an 80-bit extended precision value.
	if op.type == cs.M68K_OP_IMM && m68k_detail_op_bits(detail, 80) == 80 {
		return true
	}
	return false
}

m68k_address_mode_is_pc_relative :: proc "contextless" (mode: cs.m68k_address_mode) -> bool {
	switch mode {
	case cs.M68K_AM_PCI_DISP ..= cs.M68K_AM_PC_MEMI_PRE_INDEX:
		return true
	}
	return false
}

m68k_fpu_op_is_illegal_write :: proc "contextless" (detail: ^cs.cs_m68k, op: ^cs.cs_m68k_op) -> bool {
	if m68k_op_is_fpu_reg(op) {
		return false
	}
	if m68k_op_detail_is_invalid(op) {
		return true
	}
	// PC-relative addressing is never alterable and cannot be a destination.
	if m68k_address_mode_is_pc_relative(op.address_mode) {
		return true
	}
	if m68k_op_is_data_reg(op) {
		return detail.op_size.type == cs.M68K_SIZE_TYPE_FPU && detail.op_size.fpu_size != cs.M68K_FPU_SIZE_SINGLE
	}
	return !m68k_op_is_mem_addr(op)
}
