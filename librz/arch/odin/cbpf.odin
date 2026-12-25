// SPDX-FileCopyrightText: 2026 Jagath-P <jagathp0210@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for classic BPF.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// A is the accumulator, X the index register, and M0 to M15 are the scratch memory.
@(private = "file")
REGISTER_PROFILE :: "=PC    pc\n" +
	"=SP    sp\n" +
	"=R0    A\n" +
	"=A0    A\n" +
	"gpr    A    .32  0   0\n" +
	"gpr    X    .32  4   0\n" +
	"gpr    pc   .32  8   0\n" +
	"gpr    sp   .32  12  0\n" +
	"gpr    M0   .32  16  0\n" +
	"gpr    M1   .32  20  0\n" +
	"gpr    M2   .32  24  0\n" +
	"gpr    M3   .32  28  0\n" +
	"gpr    M4   .32  32  0\n" +
	"gpr    M5   .32  36  0\n" +
	"gpr    M6   .32  40  0\n" +
	"gpr    M7   .32  44  0\n" +
	"gpr    M8   .32  48  0\n" +
	"gpr    M9   .32  52  0\n" +
	"gpr    M10  .32  56  0\n" +
	"gpr    M11  .32  60  0\n" +
	"gpr    M12  .32  64  0\n" +
	"gpr    M13  .32  68  0\n" +
	"gpr    M14  .32  72  0\n" +
	"gpr    M15  .32  76  0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	return bpf_disassemble(a, op, data, length, cs.CS_MODE_BPF_CLASSIC)
}

// Capstone uses the names LDW, LDXW, STW and STXW also for classic BPF.
@(rodata, private = "file")
OPERATION_TYPES := [cs.BPF_INS_ENDING]u32 {
	cs.BPF_INS_ADD = OP_TYPE_ADD,
	cs.BPF_INS_SUB = OP_TYPE_SUB,
	cs.BPF_INS_MUL = OP_TYPE_MUL,
	cs.BPF_INS_DIV ..= cs.BPF_INS_SDIV = OP_TYPE_DIV,
	cs.BPF_INS_OR = OP_TYPE_OR,
	cs.BPF_INS_AND = OP_TYPE_AND,
	cs.BPF_INS_LSH = OP_TYPE_SHL,
	cs.BPF_INS_RSH = OP_TYPE_SHR,
	cs.BPF_INS_NEG = OP_TYPE_UNK,
	cs.BPF_INS_MOD = OP_TYPE_MOD,
	cs.BPF_INS_XOR = OP_TYPE_XOR,
	cs.BPF_INS_LDW ..= cs.BPF_INS_LDB = OP_TYPE_LOAD,
	cs.BPF_INS_LDXW = OP_TYPE_LOAD,
	cs.BPF_INS_STW = OP_TYPE_STORE,
	cs.BPF_INS_STXW = OP_TYPE_STORE,
	cs.BPF_INS_JA = OP_TYPE_JMP,
	cs.BPF_INS_JEQ ..= cs.BPF_INS_JSET = OP_TYPE_CJMP,
	cs.BPF_INS_RET = OP_TYPE_RET,
	cs.BPF_INS_TAX ..= cs.BPF_INS_TXA = OP_TYPE_MOV,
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
	state := cast(^Capstone)analysis.plugin_data
	op.size = BPF_INSTRUCTION_SIZE
	if !capstone_open(state, cs.CS_ARCH_BPF, bpf_mode(cs.CS_MODE_BPF_CLASSIC, analysis.big_endian != 0), true) {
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
	op.size = c.int(instruction.size)
	op.id = c.int(instruction.id)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(instruction)
	}
	if mask & OP_MASK_OPEX != 0 {
		op.opex = bpf_operands_data(state.handle, instruction, is_classic = true)
	}
	op.type = OPERATION_TYPES[instruction.id] if instruction.id < len(OPERATION_TYPES) else OP_TYPE_NULL
	if instruction.detail == nil {
		return op.size
	}
	details := &instruction.detail.bpf
	// The offsets are unsigned.
	target :: proc "contextless" (addr: u64, operand: cs.cs_bpf_op) -> u64 {
		return addr + (u64(operand.off) + 1) * BPF_INSTRUCTION_SIZE
	}
	switch {
	case op.type == OP_TYPE_JMP && details.op_count >= 1:
		op.jump = target(addr, details.operands[0])
	case op.type == OP_TYPE_CJMP && details.op_count >= 3:
		op.jump = target(addr, details.operands[1])
		op.fail = target(addr, details.operands[2])
	}
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align:
		return BPF_INSTRUCTION_SIZE
	case .Data_Align:
		return 1
	case .Can_Use_Pointers:
		return 0
	}
	return -1
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(export)
rz_asm_plugin_cbpf_cs: Asm_Plugin = {
	name        = "cbpf",
	license     = "LGPL3",
	desc        = "cBPF disassembler",
	author      = "Jagath-P",
	arch        = "cbpf",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_BIG | SYSTEM_ENDIAN_LITTLE,
	init        = capstone_init,
	fini        = capstone_fini,
	disassemble = disassemble,
	mnemonics   = capstone_mnemonics,
}

@(export)
rz_analysis_plugin_cbpf_cs: Analysis_Plugin = {
	name            = "cbpf",
	desc            = "Classic BPF analysis plugin",
	license         = "LGPL3",
	arch            = "cbpf",
	bits            = 32,
	op              = analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
}
