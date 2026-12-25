// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the XMOS XCore.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC	pc\n" +
	"=SP	sp\n" +
	"=BP	r10\n" +
	"=LR	lr\n" +
	"=SR	sr\n" +
	"=SN	r0\n" +
	"=R0	r0\n" +
	"=A0	r0\n" +
	"=A1	r1\n" +
	"=A2	r2\n" +
	"=A3	r3\n" +
	"gpr	r0   .32 0 0\n" +
	"gpr	r1   .32 4 0\n" +
	"gpr	r2   .32 8 0\n" +
	"gpr	r3   .32 12 0\n" +
	"gpr	r4   .32 16 0\n" +
	"gpr	r5   .32 20 0\n" +
	"gpr	r6   .32 24 0\n" +
	"gpr	r7   .32 28 0\n" +
	"gpr	r8   .32 32 0\n" +
	"gpr	r9   .32 36 0\n" +
	"gpr	r10  .32 40 0\n" +
	"gpr	r11  .32 44 0\n" +
	"gpr	cp   .32 48 0\n" +
	"gpr	dp   .32 52 0\n" +
	"gpr	sp   .32 56 0\n" +
	"gpr	lr   .32 60 0\n" +
	"gpr	pc   .32 64 0\n" +
	"gpr	sr   .32 68 0\n" +
	"gpr	spc  .32 72 0\n" +
	"gpr	ssr  .32 76 0\n" +
	"gpr	et   .32 80 0\n" +
	"gpr	ed   .32 84 0\n" +
	"gpr	sed  .32 88 0\n" +
	"gpr	kep  .32 92 0\n" +
	"gpr	ksp  .32 96 0\n" +
	"gpr	id   .32 100 0\n"

@(private = "file")
operands_data :: proc "contextless" (handle: cs.csh, instruction: ^cs.cs_insn) -> ^util.Structured_Data {
	if instruction.detail == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.xcore
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		switch op.type {
		case cs.XCORE_OP_REG:
			util.rz_structured_data_map_add_string(operand, "type", "reg")
			util.rz_structured_data_map_add_string(operand, "value", cs.cs_reg_name(handle, op.reg))
		case cs.XCORE_OP_IMM:
			util.rz_structured_data_map_add_string(operand, "type", "imm")
			util.rz_structured_data_map_add_signed(operand, "value", i64(op.imm))
		case cs.XCORE_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "type", "mem")
			if op.mem.base != cs.XCORE_REG_INVALID {
				util.rz_structured_data_map_add_string(operand, "base", cs.cs_reg_name(handle, u32(op.mem.base)))
			}
			util.rz_structured_data_map_add_signed(operand, "disp", i64(op.mem.disp))
		case:
			util.rz_structured_data_map_add_string(operand, "type", "invalid")
		}
	}
	return root
}

// The immediate of the last operand, 0 if it is something else
@(private = "file")
last_immediate :: proc "contextless" (instruction: ^cs.cs_insn) -> i64 {
	if instruction.detail == nil || instruction.detail.xcore.op_count == 0 {
		return 0
	}
	details := &instruction.detail.xcore
	op := &details.operands[details.op_count - 1]
	return i64(op.imm) if op.type == cs.XCORE_OP_IMM else 0
}

// Relative addresses count units of 16 bits from the next instruction, also in the long encodings.
// The address space has 32 bits.
@(private = "file")
relative_target :: proc "contextless" (instruction: ^cs.cs_insn) -> u64 {
	target := instruction.address + u64(instruction.size) + u64(last_immediate(instruction) * 2)
	return u64(u32(target))
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	op.size = 4
	mode: cs.cs_mode = cs.CS_MODE_BIG_ENDIAN if a.big_endian != 0 else cs.CS_MODE_LITTLE_ENDIAN
	if !capstone_open(state, cs.CS_ARCH_XCORE, mode, false) {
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
	return 4
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, addr: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	state := cast(^Capstone)analysis.plugin_data
	if !capstone_open(state, cs.CS_ARCH_XCORE, cs.CS_MODE_BIG_ENDIAN, true) {
		return -1
	}
	instruction := capstone_disassemble_one(state, data, length, addr)
	if instruction == nil {
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return -1
	}
	defer cs.cs_free(instruction, 1)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(instruction)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = operands_data(state.handle, instruction)
	}
	op.size = c.int(instruction.size)
	op.id = c.int(instruction.id)
	next := addr + u64(instruction.size)
	switch instruction.id {
	case cs.XCORE_INS_BAU:
		op.type = OP_TYPE_RJMP
	case cs.XCORE_INS_BLA:
		op.type = OP_TYPE_RCALL
		op.fail = next
	case cs.XCORE_INS_BLAT:
		op.type = OP_TYPE_MEM | OP_TYPE_UCALL
		op.fail = next
	case cs.XCORE_INS_BL:
		op.type = OP_TYPE_CALL
		op.jump = relative_target(instruction)
		op.fail = next
	case cs.XCORE_INS_BF, cs.XCORE_INS_BT:
		op.type = OP_TYPE_CJMP
		op.jump = relative_target(instruction)
		op.fail = next
	case cs.XCORE_INS_BU:
		op.type = OP_TYPE_JMP
		op.jump = relative_target(instruction)
	case cs.XCORE_INS_BRU:
		op.type = OP_TYPE_RJMP
	case cs.XCORE_INS_DCALL:
		op.type = OP_TYPE_UCALL
	case cs.XCORE_INS_DRET, cs.XCORE_INS_KRET, cs.XCORE_INS_RETSP:
		op.type = OP_TYPE_RET
	case cs.XCORE_INS_ECALLF, cs.XCORE_INS_ECALLT:
		op.type = OP_TYPE_UCCALL
		op.fail = next
	case cs.XCORE_INS_EQ, cs.XCORE_INS_LSS, cs.XCORE_INS_LSU:
		op.type = OP_TYPE_CMP
	case cs.XCORE_INS_KCALL:
		op.type = OP_TYPE_RCALL
	case cs.XCORE_INS_LD16S,
	     cs.XCORE_INS_LD8U,
	     cs.XCORE_INS_LDA16,
	     cs.XCORE_INS_LDAW,
	     cs.XCORE_INS_LDW,
	     cs.XCORE_INS_ST16,
	     cs.XCORE_INS_ST8,
	     cs.XCORE_INS_STW:
		op.type = OP_TYPE_MEM | OP_TYPE_MOV
	case cs.XCORE_INS_LDAP:
		op.type = OP_TYPE_MOV
		op.val = relative_target(instruction)
		op.ptr = i64(op.val)
	case cs.XCORE_INS_LDC:
		op.type = OP_TYPE_MOV
		op.val = u64(last_immediate(instruction))
	}
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return 2
	case .Max_Op_Size:
		return 4
	case .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(export)
rz_asm_plugin_xcore_cs: Asm_Plugin = {
	name        = "xcore",
	desc        = "XCore Capstone-based disassembler",
	license     = "BSD",
	author      = "pancake",
	arch        = "xcore",
	cpus        = "",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	init        = capstone_init,
	fini        = capstone_fini,
	disassemble = disassemble,
	mnemonics   = capstone_mnemonics,
}

@(export)
rz_analysis_plugin_xcore_cs: Analysis_Plugin = {
	name            = "xcore",
	desc            = "Capstone XCORE analysis",
	license         = "BSD",
	arch            = "xcore",
	bits            = 32,
	op              = analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
}
