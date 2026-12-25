// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Motorola 6800 and the 8 and 16-bit families which come from it.
package rz_arch

import "core:c"
import "core:c/libc"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC    pc\n" +
	"=SP    sp\n" +
	"=A0    a0\n" +
	"=A1    a1\n" +
	"gpr	pc	.16	0	0\n" +
	"gpr	sp	.16	2	0\n" +
	"gpr	a0	.16	4	0\n" +
	"gpr	a1	.16	6	0\n"

@(private = "file")
Cpu_Mode :: struct {
	name:        cstring,
	ignore_case: bool,
	mode:        cs.cs_mode,
}

// The first name which is a part of the name of the CPU decides.
@(rodata, private = "file")
CPU_MODES := [?]Cpu_Mode {
	{"6800", false, cs.CS_MODE_M680X_6800},
	{"6802", false, cs.CS_MODE_M680X_6800},
	{"6808", false, cs.CS_MODE_M680X_6800},
	{"6801", false, cs.CS_MODE_M680X_6801},
	{"6803", false, cs.CS_MODE_M680X_6801},
	{"6805", false, cs.CS_MODE_M680X_6805},
	{"68hc08", true, cs.CS_MODE_M680X_6808},
	{"6809", false, cs.CS_MODE_M680X_6809},
	{"6811", false, cs.CS_MODE_M680X_6811},
	{"cpu12", true, cs.CS_MODE_M680X_CPU12},
	{"6301", false, cs.CS_MODE_M680X_6301},
	{"6309", false, cs.CS_MODE_M680X_6309},
	{"hcs08", true, cs.CS_MODE_M680X_HCS08},
	{"rs08", true, cs.CS_MODE_M680X_RS08},
	{"hcs12x", true, cs.CS_MODE_M680X_HCS12X},
}

@(private = "file")
mode_of_cpu :: proc "contextless" (cpu: cstring) -> cs.cs_mode {
	if cpu != nil {
		for entry in CPU_MODES {
			found := util.rz_str_casestr(cpu, entry.name) if entry.ignore_case else cstring(libc.strstr(cpu, entry.name))
			if found != nil {
				return entry.mode
			}
		}
	}
	return cs.CS_MODE_M680X_6800
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	op.size = 0
	if !capstone_open(state, cs.CS_ARCH_M680X, mode_of_cpu(a.cpu), false) {
		return -1
	}
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		return 0
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	return op.size
}

// OP_TYPE_NULL is not listed.
@(rodata, private = "file")
OPERATION_TYPES := [cs.M680X_INS_ENDING]u32 {
	cs.M680X_INS_INVLD = OP_TYPE_ILL,
	cs.M680X_INS_ABA ..= cs.M680X_INS_ADEY = OP_TYPE_ADD,
	cs.M680X_INS_AIM = OP_TYPE_AND,
	cs.M680X_INS_AIS ..= cs.M680X_INS_AIX = OP_TYPE_ADD,
	cs.M680X_INS_AND ..= cs.M680X_INS_ANDR = OP_TYPE_AND,
	cs.M680X_INS_ASL ..= cs.M680X_INS_ASLY = OP_TYPE_SHL,
	cs.M680X_INS_ASR ..= cs.M680X_INS_ASRY = OP_TYPE_SAR,
	cs.M680X_INS_BAND = OP_TYPE_AND,
	cs.M680X_INS_BCC = OP_TYPE_CJMP,
	cs.M680X_INS_BCLR = OP_TYPE_AND,
	cs.M680X_INS_BCS = OP_TYPE_CJMP,
	cs.M680X_INS_BEOR = OP_TYPE_XOR,
	cs.M680X_INS_BEQ ..= cs.M680X_INS_BGE = OP_TYPE_CJMP,
	cs.M680X_INS_BGND = OP_TYPE_TRAP,
	cs.M680X_INS_BGT ..= cs.M680X_INS_BHI = OP_TYPE_CJMP,
	cs.M680X_INS_BIAND = OP_TYPE_AND,
	cs.M680X_INS_BIEOR = OP_TYPE_XOR,
	cs.M680X_INS_BIH ..= cs.M680X_INS_BIL = OP_TYPE_CJMP,
	cs.M680X_INS_BIOR = OP_TYPE_OR,
	cs.M680X_INS_BIT ..= cs.M680X_INS_BITY = OP_TYPE_CMP,
	cs.M680X_INS_BLE ..= cs.M680X_INS_BNE = OP_TYPE_CJMP,
	cs.M680X_INS_BOR = OP_TYPE_OR,
	cs.M680X_INS_BPL ..= cs.M680X_INS_BRSET = OP_TYPE_CJMP,
	cs.M680X_INS_BRA = OP_TYPE_JMP,
	cs.M680X_INS_BRN = OP_TYPE_NOP,
	cs.M680X_INS_BSET = OP_TYPE_OR,
	cs.M680X_INS_BSR = OP_TYPE_CALL,
	cs.M680X_INS_BTAS = OP_TYPE_OR,
	cs.M680X_INS_BVC ..= cs.M680X_INS_BVS = OP_TYPE_CJMP,
	cs.M680X_INS_CALL = OP_TYPE_CALL,
	cs.M680X_INS_CBA = OP_TYPE_CMP,
	cs.M680X_INS_CBEQ ..= cs.M680X_INS_CBEQX = OP_TYPE_CJMP,
	cs.M680X_INS_CLR ..= cs.M680X_INS_CLRY = OP_TYPE_MOV,
	cs.M680X_INS_CMP ..= cs.M680X_INS_CMPY = OP_TYPE_CMP,
	cs.M680X_INS_COM ..= cs.M680X_INS_COMY = OP_TYPE_NOT,
	cs.M680X_INS_CPD ..= cs.M680X_INS_CPY = OP_TYPE_CMP,
	cs.M680X_INS_DBEQ ..= cs.M680X_INS_DBNZX = OP_TYPE_CJMP,
	cs.M680X_INS_DEC ..= cs.M680X_INS_DEY = OP_TYPE_SUB,
	cs.M680X_INS_DIV ..= cs.M680X_INS_EDIVS = OP_TYPE_DIV,
	cs.M680X_INS_EIM = OP_TYPE_XOR,
	cs.M680X_INS_EMACS = OP_TYPE_MUL,
	cs.M680X_INS_EMAXD ..= cs.M680X_INS_EMINM = OP_TYPE_CMP,
	cs.M680X_INS_EMUL ..= cs.M680X_INS_EMULS = OP_TYPE_MUL,
	cs.M680X_INS_EOR ..= cs.M680X_INS_EORY = OP_TYPE_XOR,
	cs.M680X_INS_ETBL = OP_TYPE_LOAD,
	cs.M680X_INS_EXG = OP_TYPE_XCHG,
	cs.M680X_INS_FDIV = OP_TYPE_DIV,
	cs.M680X_INS_GLDAA ..= cs.M680X_INS_GLDY = OP_TYPE_LOAD,
	cs.M680X_INS_GSTAA ..= cs.M680X_INS_GSTY = OP_TYPE_STORE,
	cs.M680X_INS_IBEQ ..= cs.M680X_INS_IBNE = OP_TYPE_CJMP,
	cs.M680X_INS_IDIV ..= cs.M680X_INS_IDIVS = OP_TYPE_DIV,
	cs.M680X_INS_ILLGL = OP_TYPE_ILL,
	cs.M680X_INS_INC ..= cs.M680X_INS_INY = OP_TYPE_ADD,
	cs.M680X_INS_JMP = OP_TYPE_JMP,
	cs.M680X_INS_JSR = OP_TYPE_CALL,
	cs.M680X_INS_LBCC ..= cs.M680X_INS_LBPL = OP_TYPE_CJMP,
	cs.M680X_INS_LBRA = OP_TYPE_JMP,
	cs.M680X_INS_LBRN = OP_TYPE_NOP,
	cs.M680X_INS_LBSR = OP_TYPE_CALL,
	cs.M680X_INS_LBVC ..= cs.M680X_INS_LBVS = OP_TYPE_CJMP,
	cs.M680X_INS_LDA ..= cs.M680X_INS_LEAY = OP_TYPE_LOAD,
	cs.M680X_INS_LSL ..= cs.M680X_INS_LSLX = OP_TYPE_SHL,
	cs.M680X_INS_LSR ..= cs.M680X_INS_LSRY = OP_TYPE_SHR,
	cs.M680X_INS_MAXA ..= cs.M680X_INS_MAXM = OP_TYPE_CMP,
	cs.M680X_INS_MINA ..= cs.M680X_INS_MINM = OP_TYPE_CMP,
	cs.M680X_INS_MOV ..= cs.M680X_INS_MOVW = OP_TYPE_MOV,
	cs.M680X_INS_MUL ..= cs.M680X_INS_MULD = OP_TYPE_MUL,
	cs.M680X_INS_NEG ..= cs.M680X_INS_NEGY = OP_TYPE_NOT,
	cs.M680X_INS_NOP = OP_TYPE_NOP,
	cs.M680X_INS_OIM ..= cs.M680X_INS_ORY = OP_TYPE_OR,
	cs.M680X_INS_PSHA ..= cs.M680X_INS_PSHY = OP_TYPE_PUSH,
	cs.M680X_INS_PULA ..= cs.M680X_INS_PULY = OP_TYPE_POP,
	cs.M680X_INS_REV ..= cs.M680X_INS_REVW = OP_TYPE_REV,
	cs.M680X_INS_ROL ..= cs.M680X_INS_ROLY = OP_TYPE_ROL,
	cs.M680X_INS_ROR ..= cs.M680X_INS_RORY = OP_TYPE_ROR,
	cs.M680X_INS_RSP = OP_TYPE_MOV,
	cs.M680X_INS_RTC ..= cs.M680X_INS_RTS = OP_TYPE_RET,
	cs.M680X_INS_SBA ..= cs.M680X_INS_SBEY = OP_TYPE_SUB,
	cs.M680X_INS_SEX ..= cs.M680X_INS_SEXW = OP_TYPE_CAST,
	cs.M680X_INS_SHA = OP_TYPE_SHR,
	cs.M680X_INS_SLA = OP_TYPE_SHL,
	cs.M680X_INS_STA ..= cs.M680X_INS_STF = OP_TYPE_STORE,
	cs.M680X_INS_STHX ..= cs.M680X_INS_STY = OP_TYPE_STORE,
	cs.M680X_INS_SUB ..= cs.M680X_INS_SUBY = OP_TYPE_SUB,
	cs.M680X_INS_SWI ..= cs.M680X_INS_SWI3 = OP_TYPE_TRAP,
	cs.M680X_INS_SYNC = OP_TYPE_NOP,
	cs.M680X_INS_SYS = OP_TYPE_TRAP,
	cs.M680X_INS_TAB ..= cs.M680X_INS_TBA = OP_TYPE_MOV,
	cs.M680X_INS_TBEQ = OP_TYPE_CJMP,
	cs.M680X_INS_TBL = OP_TYPE_LOAD,
	cs.M680X_INS_TBNE = OP_TYPE_CJMP,
	cs.M680X_INS_TEST = OP_TYPE_CMP,
	cs.M680X_INS_TFM ..= cs.M680X_INS_TFR = OP_TYPE_MOV,
	cs.M680X_INS_TIM = OP_TYPE_CMP,
	cs.M680X_INS_TPA = OP_TYPE_MOV,
	cs.M680X_INS_TRAP = OP_TYPE_TRAP,
	cs.M680X_INS_TST ..= cs.M680X_INS_TSTY = OP_TYPE_CMP,
	cs.M680X_INS_TSX ..= cs.M680X_INS_TYS = OP_TYPE_MOV,
	cs.M680X_INS_XGDX ..= cs.M680X_INS_XGDY = OP_TYPE_XCHG,
}

@(private = "file")
set_target :: proc "contextless" (op: ^Analysis_Op, instruction: ^cs.cs_insn) {
	details := &instruction.detail.m680x
	switch instruction.id {
	case cs.M680X_INS_JMP, cs.M680X_INS_CALL, cs.M680X_INS_JSR:
		// Other operands are addresses which are not known.
		if details.op_count > 0 {
			target := &details.operands[0]
			switch {
			case target.type == cs.M680X_OP_EXTENDED && !target.ext.indirect:
				op.jump = u64(target.ext.address)
			case target.type == cs.M680X_OP_DIRECT:
				op.jump = u64(target.direct_addr)
			}
		}
		return
	}
	next := instruction.address + u64(instruction.size)
	for &operand in details.operands[:details.op_count] {
		if operand.type == cs.M680X_OP_RELATIVE {
			op.jump = next + u64(i64(operand.rel.offset))
			break
		}
	}
	if op.type != OP_TYPE_JMP {
		op.fail = next
	}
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
	op.size = 4
	if !capstone_open(state, cs.CS_ARCH_M680X, mode_of_cpu(rz_analysis_get_cpu(analysis)), true) {
		return -1
	}
	instruction := capstone_disassemble_one(state, data, length, addr)
	defer if instruction != nil {
		cs.cs_free(instruction, 1)
	}
	is_erased := length > 0 && data[0] == 0xff && (length == 1 || data[1] == 0xff)
	if instruction == nil || is_erased {
		op.type = OP_TYPE_ILL
		op.size = 2
		return -1
	}
	op.id = c.int(instruction.id)
	op.size = c.int(instruction.size)
	op.type = OPERATION_TYPES[instruction.id] if instruction.id < len(OPERATION_TYPES) else OP_TYPE_NULL
	switch op.type {
	case OP_TYPE_JMP, OP_TYPE_CJMP, OP_TYPE_CALL:
		if instruction.detail != nil {
			set_target(op, instruction)
		}
	}
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"6800", "Motorola 6800: 8-bit microprocessor launched in 1974"},
	{"6801", "Motorola 6801: Enhanced version of the 6800 with additional features like on-chip RAM and timers."},
	{"6802", "Motorola 6802: Enhanced version of the 6800 with 128 bytes of on-chip RAM and internal clock"},
	{"6803", "Motorola 6803: Version of 6801 without internal ROM"},
	{"6805", "Motorola 68HC05: 8-bit microcontroller"},
	{"6808", "Motorola 6808: Variant of the 6800 microprocessor"},
	{"68HC08", "Motorola 68HC08: 8-bit microcontroller (abbreviated as HC08)"},
	{"6809", "Motorola 6809: Advanced 8-bit microprocessor"},
	{"6811", "Motorola 68HC11: 8-bit microcontroller (also abbreviated as 6811 or HC11)"},
	{"cpu12", "Motorola 68HC12: 16-bit microcontroller (also abbreviated as 6812 or HC12)"},
	{"6301", "Hitachi 6301: 8-bit microcontroller, CMOS version of 6800"},
	{"6309", "Hitachi 6309: CMOS version of 6809"},
	{"hcs08", "Freescale HCS08: 8-bit microcontroller family"},
	{"RS08", "Freescale RS08: Reduced-resource version of HCS08"},
	{"HCS12X", "Freescale HCS12X: 16-bit microcontroller (upwards compatible with cpu12)"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(export)
rz_asm_plugin_m680x_cs: Asm_Plugin = {
	name         = "m680x",
	cpus         = "6800,6801,6802,6803,6805,6808,68HC08,6809,6811,cpu12,6301,6309,hcs08,rs08,hcs12x",
	desc         = "Motorola 680X Capstone-based disassembler",
	license      = "BSD",
	arch         = "m680x",
	bits         = 8 | 32,
	endian       = SYSTEM_ENDIAN_LITTLE,
	init         = capstone_init,
	fini         = capstone_fini,
	disassemble  = disassemble,
	mnemonics    = capstone_mnemonics,
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_m680x_cs: Analysis_Plugin = {
	name            = "m680x",
	desc            = "Capstone M680X analysis plugin",
	license         = "BSD",
	arch            = "m680x",
	bits            = 16 | 32,
	op              = analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	get_reg_profile = get_register_profile,
}
