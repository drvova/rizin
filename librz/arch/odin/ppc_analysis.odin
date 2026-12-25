// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the PowerPC. The variable length encoding has a decoder of its
// own, all other instructions come from Capstone.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import regs "rz:reg/odin"
import search "rz:search/odin"
import util "rz:util/odin"

@(private = "file")
State :: struct {
	using capstone: Capstone,
	// The registers which the values of the last operation point to
	registers:      [4]regs.Item,
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(State))
	return user^ != nil
}

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, details: ^cs.cs_ppc) -> ^util.Structured_Data {
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.PPC_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.PPC_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", op.imm)
		case cs.PPC_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.PPC_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, op.mem.base))
			}
			util.rz_structured_data_map_add_signed(operand, "disp", i64(op.mem.disp))
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

@(private = "file")
analyze_vle :: proc "contextless" (op: ^Analysis_Op, addr: u64, code: []u8, mask: c.uint) -> bool {
	instruction := ppc_vle_decode(code) or_return
	op.size = c.int(instruction.size)
	op.type = instruction.type
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = util.rz_str_dup(instruction.name)
	}
	next := addr + u64(instruction.size)
	// The distance is the last operand of the branches
	target: u64
	if instruction.operands.count > 0 {
		target = u64(u32(addr) + instruction.operands.items[instruction.operands.count - 1].value)
	}
	switch op.type {
	case OP_TYPE_CALL:
		op.jump = target
		op.fail = next
	case OP_TYPE_CCALL:
		op.eob = true
		op.jump = target
		op.fail = next
	case OP_TYPE_CJMP:
		op.cond = instruction.cond
		op.eob = true
		op.jump = target
		op.fail = next
	case OP_TYPE_JMP:
		op.jump = target
	case OP_TYPE_RCALL, OP_TYPE_RET:
		op.eob = true
	}
	return true
}

// Sets the type and the targets of a branch with the field BO.
@(private = "file")
analyze_branch :: proc "contextless" (op: ^Analysis_Op, instruction: ^Ppc_Instruction, next: u64) {
	// Capstone can report blr and bctrl as bclr and bcctrl, so only BO tells
	// whether the branch is conditional.
	options := ppc_branch_options(instruction)
	is_conditional := options & PPC_BO_IGNORE_CR == 0 || options & PPC_BO_IGNORE_CTR == 0
	links := false
	switch instruction.id {
	case cs.PPC_INS_B, cs.PPC_INS_BA:
		is_conditional = false
		op.type = OP_TYPE_JMP
		op.jump = u64(ppc_immediate(instruction, 0))
	case cs.PPC_INS_BC, cs.PPC_INS_BCA:
		op.type = OP_TYPE_CJMP if is_conditional else OP_TYPE_JMP
		op.jump = u64(ppc_immediate(instruction, 2))
	case cs.PPC_INS_BCL, cs.PPC_INS_BCLA:
		links = true
		op.jump = u64(ppc_immediate(instruction, 2))
		if is_conditional {
			op.type = OP_TYPE_CCALL
		} else if op.jump != next {
			// A link to the next instruction only reads the program counter
			op.type = OP_TYPE_CALL
		}
	case cs.PPC_INS_BLR, cs.PPC_INS_BLRL:
		links = instruction.id == cs.PPC_INS_BLRL
		is_conditional = false
		op.type = OP_TYPE_RET
	case cs.PPC_INS_BCLR, cs.PPC_INS_BCLRL:
		links = instruction.id == cs.PPC_INS_BCLRL
		op.type = OP_TYPE_CRET if is_conditional else OP_TYPE_RET
	case cs.PPC_INS_BCCTR:
		op.type = OP_TYPE_UCJMP if is_conditional else OP_TYPE_UJMP
	case cs.PPC_INS_BCCTRL:
		links = true
		op.type = OP_TYPE_CCALL if is_conditional else OP_TYPE_UCALL
	}
	if is_conditional || links {
		op.fail = next
	}
}

@(private = "file")
analyze_instruction :: proc "contextless" (op: ^Analysis_Op, instruction: ^Ppc_Instruction, next: u64) {
	switch instruction.id {
	case cs.PPC_INS_CMPB,
	     cs.PPC_INS_CMPD,
	     cs.PPC_INS_CMPDI,
	     cs.PPC_INS_CMPLD,
	     cs.PPC_INS_CMPLDI,
	     cs.PPC_INS_CMPLW,
	     cs.PPC_INS_CMPLWI,
	     cs.PPC_INS_CMPW,
	     cs.PPC_INS_CMPWI:
		op.type = OP_TYPE_CMP
		op.sign = true
	case cs.PPC_INS_MFLR,
	     cs.PPC_INS_MTLR,
	     cs.PPC_INS_MFCTR,
	     cs.PPC_INS_MTCTR,
	     cs.PPC_INS_MFMSR,
	     cs.PPC_INS_MTMSR,
	     cs.PPC_INS_MTMSRD,
	     cs.PPC_INS_MFSPR,
	     cs.PPC_INS_MTSPR,
	     cs.PPC_INS_CRXOR,
	     cs.PPC_INS_CRNOR:
		op.type = OP_TYPE_MOV
	case cs.PPC_INS_LI:
		op.type = OP_TYPE_MOV
		op.val = u64(ppc_immediate(instruction, 1))
	case cs.PPC_INS_LIS:
		op.type = OP_TYPE_MOV
		op.val = u64(ppc_immediate(instruction, 1)) << 16
	case cs.PPC_INS_EXTSB, cs.PPC_INS_EXTSH, cs.PPC_INS_EXTSW:
		op.type = OP_TYPE_MOV
		op.sign = true
	case cs.PPC_INS_SYNC,
	     cs.PPC_INS_ISYNC,
	     cs.PPC_INS_TLBSYNC,
	     cs.PPC_INS_SLBIA,
	     cs.PPC_INS_SLBIE,
	     cs.PPC_INS_SLBMFEE,
	     cs.PPC_INS_SLBMTE,
	     cs.PPC_INS_EIEIO,
	     cs.PPC_INS_NOP:
		op.type = OP_TYPE_NOP
	case cs.PPC_INS_STB,
	     cs.PPC_INS_STBU,
	     cs.PPC_INS_STH,
	     cs.PPC_INS_STHU,
	     cs.PPC_INS_STW,
	     cs.PPC_INS_STWUX,
	     cs.PPC_INS_STWX,
	     cs.PPC_INS_STWCX,
	     cs.PPC_INS_STWBRX,
	     cs.PPC_INS_STD,
	     cs.PPC_INS_STDU,
	     cs.PPC_INS_DCBZ:
		op.type = OP_TYPE_STORE
	case cs.PPC_INS_STWU:
		op.type = OP_TYPE_STORE
		memory := ppc_operand(instruction, 1).mem
		if cs.cs_reg_name(instruction.handle, memory.base) == "r1" {
			op.stackop = .Inc
			op.stackptr = -i64(memory.disp)
		}
	case cs.PPC_INS_LBZ,
	     cs.PPC_INS_LBZCIX,
	     cs.PPC_INS_LBZU,
	     cs.PPC_INS_LBZUX,
	     cs.PPC_INS_LBZX,
	     cs.PPC_INS_LD,
	     cs.PPC_INS_LDARX,
	     cs.PPC_INS_LDBRX,
	     cs.PPC_INS_LDCIX,
	     cs.PPC_INS_LDU,
	     cs.PPC_INS_LDUX,
	     cs.PPC_INS_LDX,
	     cs.PPC_INS_LFD,
	     cs.PPC_INS_LFDU,
	     cs.PPC_INS_LFDUX,
	     cs.PPC_INS_LFDX,
	     cs.PPC_INS_LFIWAX,
	     cs.PPC_INS_LFIWZX,
	     cs.PPC_INS_LFS,
	     cs.PPC_INS_LFSU,
	     cs.PPC_INS_LFSUX,
	     cs.PPC_INS_LFSX,
	     cs.PPC_INS_LHA,
	     cs.PPC_INS_LHAU,
	     cs.PPC_INS_LHAUX,
	     cs.PPC_INS_LHAX,
	     cs.PPC_INS_LHBRX,
	     cs.PPC_INS_LHZ,
	     cs.PPC_INS_LHZU,
	     cs.PPC_INS_LWA,
	     cs.PPC_INS_LWARX,
	     cs.PPC_INS_LWAUX,
	     cs.PPC_INS_LWAX,
	     cs.PPC_INS_LWBRX,
	     cs.PPC_INS_LWZ,
	     cs.PPC_INS_LWZCIX,
	     cs.PPC_INS_LWZU,
	     cs.PPC_INS_LWZUX,
	     cs.PPC_INS_LWZX:
		op.type = OP_TYPE_LOAD
	case cs.PPC_INS_SLW, cs.PPC_INS_SLWI:
		op.type = OP_TYPE_SHL
	case cs.PPC_INS_SRW, cs.PPC_INS_SRWI:
		op.type = OP_TYPE_SHR
	case cs.PPC_INS_RLWINM, cs.PPC_INS_RLDCL, cs.PPC_INS_RLDICL, cs.PPC_INS_RLDCR, cs.PPC_INS_RLDICR:
		op.type = OP_TYPE_ROL
	case cs.PPC_INS_MULLW, cs.PPC_INS_MULLD:
		op.type = OP_TYPE_MUL
	case cs.PPC_INS_MULLI:
		op.type = OP_TYPE_MUL
		op.sign = true
	case cs.PPC_INS_SUBF, cs.PPC_INS_SUBFIC, cs.PPC_INS_SUBFZE:
		op.type = OP_TYPE_SUB
	case cs.PPC_INS_ADDC, cs.PPC_INS_ADDIC, cs.PPC_INS_ADDE, cs.PPC_INS_ADDME, cs.PPC_INS_ADDZE:
		op.type = OP_TYPE_ADD
	case cs.PPC_INS_ADD:
		op.type = OP_TYPE_ADD
		op.sign = true
	case cs.PPC_INS_ADDI:
		op.type = OP_TYPE_ADD
		op.sign = true
		op.val = u64(i64(i16(ppc_immediate(instruction, 2))))
	case cs.PPC_INS_ADDIS:
		op.type = OP_TYPE_ADD
		if instruction.alias == cs.PPC_INS_ALIAS_LIS {
			op.type = OP_TYPE_MOV
			op.val = u64(ppc_immediate(instruction, 2)) << 16
		}
	case cs.PPC_INS_DIVD, cs.PPC_INS_DIVW:
		op.type = OP_TYPE_DIV
		op.sign = true
	case cs.PPC_INS_DIVDU, cs.PPC_INS_DIVWU:
		op.type = OP_TYPE_DIV
	case cs.PPC_INS_AND, cs.PPC_INS_ANDI, cs.PPC_INS_ANDIS, cs.PPC_INS_NAND:
		op.type = OP_TYPE_AND
	case cs.PPC_INS_OR, cs.PPC_INS_ORI, cs.PPC_INS_ORIS:
		op.type = OP_TYPE_OR
	case cs.PPC_INS_XOR, cs.PPC_INS_XORI, cs.PPC_INS_XORIS:
		op.type = OP_TYPE_XOR
	case cs.PPC_INS_NOR:
		op.type = OP_TYPE_NOR
	case cs.PPC_INS_SC:
		op.type = OP_TYPE_SWI
	case cs.PPC_INS_TRAP:
		op.type = OP_TYPE_TRAP
		op.sign = true
	case cs.PPC_INS_BL, cs.PPC_INS_BLA:
		op.type = OP_TYPE_CALL
		op.jump = u64(ppc_immediate(instruction, 0))
		op.fail = next
	case cs.PPC_INS_BCTR:
		op.type = OP_TYPE_UJMP
	case cs.PPC_INS_BCTRL:
		op.type = OP_TYPE_UCALL
		op.fail = next
	case cs.PPC_INS_B,
	     cs.PPC_INS_BC,
	     cs.PPC_INS_BA,
	     cs.PPC_INS_BCA,
	     cs.PPC_INS_BCL,
	     cs.PPC_INS_BCLA,
	     cs.PPC_INS_BLR,
	     cs.PPC_INS_BLRL,
	     cs.PPC_INS_BCLR,
	     cs.PPC_INS_BCLRL,
	     cs.PPC_INS_BCCTR,
	     cs.PPC_INS_BCCTRL:
		analyze_branch(op, instruction, next)
	}
}

// Sets a value to an operand. Its register is the operand or the base of the
// address.
@(private = "file")
set_value :: proc "contextless" (state: ^State, value: ^Analysis_Value, instruction: ^Ppc_Instruction, index: int) {
	register := &state.registers[index]
	operand := ppc_operand(instruction, index)
	switch operand.type {
	case cs.PPC_OP_REG:
		register.name = cs.cs_reg_name(instruction.handle, operand.reg)
	case cs.PPC_OP_MEM:
		if operand.mem.base != cs.PPC_REG_INVALID {
			register.name = cs.cs_reg_name(instruction.handle, operand.mem.base)
		}
		value.delta = i64(operand.mem.disp)
	case cs.PPC_OP_IMM:
		value.imm = operand.imm
	}
	value.reg = register
}

@(private = "file")
set_values :: proc "contextless" (state: ^State, op: ^Analysis_Op, instruction: ^Ppc_Instruction) {
	for &source in op.src[:3] {
		source = rz_analysis_value_new()
	}
	op.dst = rz_analysis_value_new()
	state.registers = {}
	switch op.type & OP_TYPE_MASK {
	case OP_TYPE_MOV,
	     OP_TYPE_CMP,
	     OP_TYPE_ADD,
	     OP_TYPE_SUB,
	     OP_TYPE_MUL,
	     OP_TYPE_DIV,
	     OP_TYPE_SHR,
	     OP_TYPE_SHL,
	     OP_TYPE_OR,
	     OP_TYPE_AND,
	     OP_TYPE_XOR,
	     OP_TYPE_NOR,
	     OP_TYPE_LOAD,
	     OP_TYPE_ROL:
		set_value(state, op.dst, instruction, 0)
		for source, i in op.src[:3] {
			set_value(state, source, instruction, i + 1)
		}
	case OP_TYPE_STORE:
		set_value(state, op.dst, instruction, 1)
		set_value(state, op.src[0], instruction, 0)
	}
}

// Capstone gives the operands of the alias, unless it is asked for the ones of
// the real instruction.
@(private = "file")
open :: proc "contextless" (state: ^State, mode: cs.cs_mode) -> bool {
	is_new := state.handle == 0 || state.mode != mode
	capstone_open(&state.capstone, cs.CS_ARCH_PPC, mode, true) or_return
	if is_new {
		cs.cs_option(state.handle, cs.CS_OPT_DETAIL, cs.CS_OPT_DETAIL_REAL)
	}
	return true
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
	state := cast(^State)analysis.plugin_data
	cpu := rz_analysis_get_cpu(analysis)
	if ppc_is_vle(cpu) {
		// The extension is only big endian
		if analysis.big_endian == 0 {
			return -1
		}
		if analyze_vle(op, addr, data[:max(length, 0)], mask) {
			return op.size
		}
	}
	if !open(state, ppc_capstone_mode(analysis.bits, analysis.big_endian != 0, cpu)) {
		return -1
	}
	op.size = 4
	raw := capstone_disassemble_one(&state.capstone, data, length, addr)
	if raw == nil {
		op.type = OP_TYPE_ILL
		op.il_op = il_empty()
		return op.size
	}
	defer cs.cs_free(raw, 1)
	instruction := ppc_instruction(state.handle, raw, analysis.big_endian != 0, analysis.bits == 64)
	op.size = c.int(raw.size)
	op.id = c.int(raw.id)
	analyze_instruction(op, &instruction, addr + u64(raw.size))
	op.il_op = ppc_lift(&instruction)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = util.rz_str_dup(cstring(&raw.mnemonic[0]))
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, &raw.detail.ppc)
	}
	if mask & OP_MASK_ESIL != 0 {
		ppc_set_esil(op, &instruction)
	}
	if mask & OP_MASK_VAL != 0 {
		set_values(state, op, &instruction)
	}
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	is_vle := analysis != nil && ppc_is_vle(rz_analysis_get_cpu(analysis))
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return 2 if is_vle else 4
	case .Max_Op_Size:
		return 4
	case .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

// mflr r0
@(private = "file")
PRELUDE :: "\x7c\x08\x02\xa6"

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	keywords := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	if keywords != nil {
		prelude := transmute([]u8)string(PRELUDE)
		keyword := search.rz_search_keyword_new(raw_data(prelude), c.int(len(prelude)), nil, 0, nil)
		util.rz_list_append(keywords, keyword)
	}
	return keywords
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return ppc_new_register_profile(analysis.bits == 64)
}

@(private = "file")
il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	bits: u32 = 64 if analysis.bits == 64 else 32
	return rz_analysis_il_config_new(bits, analysis.big_endian != 0, bits)
}

@(export)
rz_analysis_plugin_ppc_cs: Analysis_Plugin = {
	name            = "ppc",
	desc            = "Capstone PowerPC analysis",
	license         = "BSD",
	esil            = 1,
	arch            = "ppc",
	bits            = 32 | 64,
	archinfo        = get_architecture_info,
	preludes        = get_preludes,
	op              = analyze,
	init            = init,
	fini            = capstone_fini,
	get_reg_profile = get_register_profile,
	il_config       = il_config,
}
