// SPDX-FileCopyrightText: 2026 Jagath-P <jagathp0210@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for eBPF, and what it shares with the one for classic BPF.
// https://www.kernel.org/doc/html/latest/bpf/standardization/instruction-set.html
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// Offsets of jumps count units of this size, from the next instruction.
BPF_INSTRUCTION_SIZE :: 8

@(private = "file")
REGISTER_PROFILE :: "=PC pc\n" +
	"=SP R10\n" +
	"=R0 R0\n" +
	"=A0 R1\n" +
	"=A1 R2\n" +
	"=A2 R3\n" +
	"=A3 R4\n" +
	"=A4 R5\n" +
	"gpr    pc   .64  0   0\n" +
	"gpr    R0   .64  8   0\n" +
	"gpr    R1   .64  16  0\n" +
	"gpr    R2   .64  24  0\n" +
	"gpr    R3   .64  32  0\n" +
	"gpr    R4   .64  40  0\n" +
	"gpr    R5   .64  48  0\n" +
	"gpr    R6   .64  56  0\n" +
	"gpr    R7   .64  64  0\n" +
	"gpr    R8   .64  72  0\n" +
	"gpr    R9   .64  80  0\n" +
	"gpr    R10  .64  88  0\n"

bpf_mode :: proc "contextless" (dialect: cs.cs_mode, is_big_endian: bool) -> cs.cs_mode {
	return dialect | (cs.CS_MODE_BIG_ENDIAN if is_big_endian else cs.CS_MODE_LITTLE_ENDIAN)
}

// The operands as structured data. Values of classic BPF are never shown as signed.
bpf_operands_data :: proc "contextless" (
	handle: cs.csh,
	instruction: ^cs.cs_insn,
	is_classic: bool,
) -> ^util.Structured_Data {
	add_number :: proc "contextless" (operand: ^util.Structured_Data, key: cstring, is_signed: bool, value: i64, raw: u64) {
		if is_signed {
			util.rz_structured_data_map_add_signed(operand, key, value)
		} else {
			util.rz_structured_data_map_add_unsigned(operand, key, raw, true)
		}
	}
	register_name :: proc "contextless" (handle: cs.csh, register: u32) -> cstring {
		name := cs.cs_reg_name(handle, register)
		return name if name != nil else "unknown"
	}
	if instruction.detail == nil {
		return nil
	}
	root := util.rz_structured_data_new_map()
	opex := util.rz_structured_data_map_add_map(root, "opex")
	operands := util.rz_structured_data_map_add_array(opex, "operands")
	details := &instruction.detail.bpf
	for &op in details.operands[:details.op_count] {
		operand := util.rz_structured_data_array_add_map(operands)
		is_signed := bool(op.is_signed) && !is_classic
		type: cstring = "invalid"
		switch op.type {
		case cs.BPF_OP_REG:
			type = "reg"
		case cs.BPF_OP_IMM:
			type = "imm"
		case cs.BPF_OP_OFF:
			type = "off"
		case cs.BPF_OP_MEM:
			type = "mem"
		case cs.BPF_OP_MMEM:
			type = "mmem"
		case cs.BPF_OP_MSH:
			type = "msh"
		case cs.BPF_OP_EXT:
			type = "ext"
		}
		util.rz_structured_data_map_add_string(operand, "type", type)
		switch op.type {
		case cs.BPF_OP_REG:
			util.rz_structured_data_map_add_string(operand, "value", register_name(handle, u32(op.reg)))
		case cs.BPF_OP_IMM:
			// Capstone does not extend the sign of immediates with 32 bits.
			is_wide := op.imm >> 32 != 0
			add_number(operand, "value", is_signed, i64(op.imm) if is_wide else i64(i32(op.imm)), op.imm)
		case cs.BPF_OP_OFF:
			add_number(operand, "value", is_signed, i64(i16(op.off)), u64(op.off))
		case cs.BPF_OP_MEM:
			util.rz_structured_data_map_add_string(operand, "base", register_name(handle, u32(op.mem.base)))
			displacement := i64(i16(op.mem.disp))
			if op.is_pkt && !is_classic {
				util.rz_structured_data_map_add_boolean(operand, "is_packet", true)
				displacement = i64(i32(op.mem.disp))
			}
			add_number(operand, "disp", is_signed, displacement, u64(op.mem.disp))
		case cs.BPF_OP_MMEM:
			util.rz_structured_data_map_add_unsigned(operand, "value", u64(op.mmem), true)
		case cs.BPF_OP_MSH:
			util.rz_structured_data_map_add_unsigned(operand, "value", u64(op.msh), true)
		case cs.BPF_OP_EXT:
			util.rz_structured_data_map_add_unsigned(operand, "value", u64(op.ext), true)
		}
	}
	return root
}

// The `disassemble` of both plugins
bpf_disassemble :: proc "contextless" (
	a: ^Asm,
	op: ^Asm_Op,
	data: [^]u8,
	length: c.int,
	dialect: cs.cs_mode,
) -> c.int {
	state := cast(^Capstone)a.plugin_data
	op.size = BPF_INSTRUCTION_SIZE
	if !capstone_open(state, cs.CS_ARCH_BPF, bpf_mode(dialect, a.big_endian != 0), false) {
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
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	return bpf_disassemble(a, op, data, length, cs.CS_MODE_BPF_EXTENDED)
}

@(rodata, private = "file")
OPERATION_TYPES := [cs.BPF_INS_ENDING]u32 {
	cs.BPF_INS_INVALID = OP_TYPE_UNK,
	cs.BPF_INS_ADD = OP_TYPE_ADD,
	cs.BPF_INS_SUB = OP_TYPE_SUB,
	cs.BPF_INS_MUL = OP_TYPE_MUL,
	cs.BPF_INS_DIV ..= cs.BPF_INS_SDIV = OP_TYPE_DIV,
	cs.BPF_INS_OR = OP_TYPE_OR,
	cs.BPF_INS_AND = OP_TYPE_AND,
	cs.BPF_INS_LSH = OP_TYPE_SHL,
	cs.BPF_INS_RSH = OP_TYPE_SHR,
	cs.BPF_INS_NEG = OP_TYPE_UNK,
	cs.BPF_INS_MOD ..= cs.BPF_INS_SMOD = OP_TYPE_MOD,
	cs.BPF_INS_XOR = OP_TYPE_XOR,
	cs.BPF_INS_MOV ..= cs.BPF_INS_MOVSH = OP_TYPE_MOV,
	cs.BPF_INS_ARSH = OP_TYPE_SAR,
	cs.BPF_INS_ADD64 = OP_TYPE_ADD,
	cs.BPF_INS_SUB64 = OP_TYPE_SUB,
	cs.BPF_INS_MUL64 = OP_TYPE_MUL,
	cs.BPF_INS_DIV64 ..= cs.BPF_INS_SDIV64 = OP_TYPE_DIV,
	cs.BPF_INS_OR64 = OP_TYPE_OR,
	cs.BPF_INS_AND64 = OP_TYPE_AND,
	cs.BPF_INS_LSH64 = OP_TYPE_SHL,
	cs.BPF_INS_RSH64 = OP_TYPE_SHR,
	cs.BPF_INS_NEG64 = OP_TYPE_UNK,
	cs.BPF_INS_MOD64 ..= cs.BPF_INS_SMOD64 = OP_TYPE_MOD,
	cs.BPF_INS_XOR64 = OP_TYPE_XOR,
	cs.BPF_INS_MOV64 ..= cs.BPF_INS_MOVSW64 = OP_TYPE_MOV,
	cs.BPF_INS_ARSH64 = OP_TYPE_SAR,
	// Swap the bytes of a register
	cs.BPF_INS_LE16 ..= cs.BPF_INS_BSWAP64 = OP_TYPE_MOV,
	cs.BPF_INS_LDW ..= cs.BPF_INS_LDINDB = OP_TYPE_LOAD,
	cs.BPF_INS_STW ..= cs.BPF_INS_XADDDW = OP_TYPE_STORE,
	cs.BPF_INS_JA = OP_TYPE_JMP,
	cs.BPF_INS_JEQ ..= cs.BPF_INS_JSGE = OP_TYPE_CJMP,
	cs.BPF_INS_CALL = OP_TYPE_CALL,
	cs.BPF_INS_CALLX = OP_TYPE_RCALL,
	cs.BPF_INS_EXIT = OP_TYPE_RET,
	cs.BPF_INS_JLT ..= cs.BPF_INS_JSLE = OP_TYPE_CJMP,
	cs.BPF_INS_JAL = OP_TYPE_JMP,
	cs.BPF_INS_JEQ32 ..= cs.BPF_INS_JSLE32 = OP_TYPE_CJMP,
	cs.BPF_INS_RET = OP_TYPE_UNK,
	cs.BPF_INS_AADD ..= cs.BPF_INS_AFXOR64 = OP_TYPE_STORE,
	cs.BPF_INS_TAX ..= cs.BPF_INS_TXA = OP_TYPE_UNK,
}

// The number of bytes which a load reads
@(rodata, private = "file")
LOAD_SIZES := [cs.BPF_INS_ENDING]u8 {
	cs.BPF_INS_LDW = 4,
	cs.BPF_INS_LDH = 2,
	cs.BPF_INS_LDB = 1,
	cs.BPF_INS_LDDW = 8,
	cs.BPF_INS_LDXW = 4,
	cs.BPF_INS_LDXH = 2,
	cs.BPF_INS_LDXB = 1,
	cs.BPF_INS_LDXDW = 8,
}

@(private = "file")
is_signed_operation :: proc "contextless" (id: u32) -> bool {
	switch id {
	case cs.BPF_INS_SDIV,
	     cs.BPF_INS_SDIV64,
	     cs.BPF_INS_SMOD,
	     cs.BPF_INS_SMOD64,
	     cs.BPF_INS_MOVSB,
	     cs.BPF_INS_MOVSH,
	     cs.BPF_INS_MOVSB64,
	     cs.BPF_INS_MOVSH64,
	     cs.BPF_INS_MOVSW64,
	     cs.BPF_INS_JSGT,
	     cs.BPF_INS_JSGE,
	     cs.BPF_INS_JSLT,
	     cs.BPF_INS_JSLE,
	     cs.BPF_INS_JSGT32,
	     cs.BPF_INS_JSGE32,
	     cs.BPF_INS_JSLT32,
	     cs.BPF_INS_JSLE32:
		return true
	}
	return false
}

// The target of a jump, which is its last operand
@(private = "file")
jump_target :: proc "contextless" (instruction: ^cs.cs_insn, type: u32) -> (target: u64, ok: bool) {
	index := 2 if type == OP_TYPE_CJMP else 0
	if instruction.detail == nil || int(instruction.detail.bpf.op_count) <= index {
		return 0, false
	}
	op := &instruction.detail.bpf.operands[index]
	offset := i64(i32(op.imm)) if instruction.id == cs.BPF_INS_JAL else i64(i16(op.off))
	return instruction.address + BPF_INSTRUCTION_SIZE + u64(offset * BPF_INSTRUCTION_SIZE), true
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
	if !capstone_open(state, cs.CS_ARCH_BPF, bpf_mode(cs.CS_MODE_BPF_EXTENDED, analysis.big_endian != 0), true) {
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
		op.opex = bpf_operands_data(state.handle, instruction, is_classic = false)
	}
	op.nopcode = 1
	op.type = OPERATION_TYPES[instruction.id] if instruction.id < len(OPERATION_TYPES) else OP_TYPE_UNK
	op.sign = is_signed_operation(instruction.id)
	switch op.type {
	case OP_TYPE_LOAD:
		op.direction = OP_DIR_READ
		op.refptr = c.int(LOAD_SIZES[instruction.id])
	case OP_TYPE_STORE:
		// Not set for the atomic operations, which read as well
		if instruction.id <= cs.BPF_INS_XADDDW {
			op.direction = OP_DIR_WRITE
		}
	case OP_TYPE_JMP, OP_TYPE_CJMP:
		target, ok := jump_target(instruction, op.type)
		if !ok {
			op.type = OP_TYPE_ILL
			break
		}
		op.jump = target
		if op.type == OP_TYPE_CJMP {
			op.fail = addr + BPF_INSTRUCTION_SIZE
		}
	}
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return BPF_INSTRUCTION_SIZE
	case .Max_Op_Size:
		return 2 * BPF_INSTRUCTION_SIZE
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
rz_asm_plugin_bpf_cs: Asm_Plugin = {
	name        = "bpf",
	author      = "Jagath-P",
	license     = "LGPL3",
	desc        = "eBPF disassembler",
	arch        = "bpf",
	bits        = 64,
	endian      = SYSTEM_ENDIAN_BIG | SYSTEM_ENDIAN_LITTLE,
	init        = capstone_init,
	fini        = capstone_fini,
	disassemble = disassemble,
	mnemonics   = capstone_mnemonics,
}

@(export)
rz_analysis_plugin_bpf_cs: Analysis_Plugin = {
	name            = "bpf",
	desc            = "Capstone eBPF analyzer",
	author          = "Jagath-P",
	license         = "LGPL3",
	arch            = "bpf",
	bits            = 64,
	op              = analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
}
