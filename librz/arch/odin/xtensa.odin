// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Tensilica Xtensa. The analysis is in xtensa_analysis.odin.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"

// An instruction and what is needed for the names of its registers.
Xtensa_Instruction :: struct {
	handle:  cs.csh,
	id:      u32,
	size:    u16,
	address: u64,
	bytes:   []u8,
	details: ^cs.cs_xtensa,
}

@(private = "file")
Cpu_Mode :: struct {
	name: cstring,
	mode: cs.cs_mode,
}

// The first one is the default.
@(rodata, private = "file")
CPU_MODES := [?]Cpu_Mode {
	{"esp32", cs.CS_MODE_XTENSA_ESP32},
	{"esp32s2", cs.CS_MODE_XTENSA_ESP32S2},
	{"esp32s3", cs.CS_MODE_XTENSA_ESP32S3},
	{"esp8266", cs.CS_MODE_XTENSA_ESP8266},
}

@(private = "file")
Cpu_Description :: struct {
	name:        cstring,
	description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"esp32", "Xtensa microcontroller with Wi-Fi and Bluetooth capabilities"},
	{"esp32s2", "Xtensa microcontroller with Wi-Fi and USB OTG support"},
	{"esp32s3", "Xtensa microcontroller with Wi-Fi, USB OTG support, and HIFI3"},
	{"esp8266", "Xtensa microcontroller with Wi-Fi support"},
	{},
}

// Makes sure that the disassembler is open for the CPU, which is esp32 if it is
// unknown. Capstone refuses the big endian mode.
xtensa_open :: proc "contextless" (state: ^Capstone, cpu: cstring, big_endian: bool) -> bool {
	if state == nil {
		return false
	}
	mode := CPU_MODES[0].mode
	if cpu != nil {
		for &known in CPU_MODES {
			if cpu == known.name {
				mode = known.mode
				break
			}
		}
	}
	if big_endian {
		mode |= cs.CS_MODE_BIG_ENDIAN
	}
	return capstone_open(state, cs.CS_ARCH_XTENSA, mode, true)
}

// The number of the register is 0, which has no name, for other operands.
xtensa_register :: #force_inline proc "contextless" (instruction: ^Xtensa_Instruction, index: u8) -> u8 {
	operand := &instruction.details.operands[index]
	return operand.reg if index < instruction.details.op_count && operand.type == cs.XTENSA_OP_REG else 0
}

xtensa_register_name :: #force_inline proc "contextless" (instruction: ^Xtensa_Instruction, index: u8) -> cstring {
	return cs.cs_reg_name(instruction.handle, u32(xtensa_register(instruction, index)))
}

// The immediate number or the address of a literal, 0 for other operands.
xtensa_immediate :: #force_inline proc "contextless" (instruction: ^Xtensa_Instruction, index: u8) -> i32 {
	operand := &instruction.details.operands[index]
	if index < instruction.details.op_count {
		switch operand.type {
		case cs.XTENSA_OP_IMM, cs.XTENSA_OP_L32R:
			return operand.imm
		}
	}
	return 0
}

// The base register has no name for operands which are not in the memory.
xtensa_memory :: #force_inline proc "contextless" (instruction: ^Xtensa_Instruction, index: u8) -> (base: cstring, displacement: i32) {
	operand := &instruction.details.operands[index]
	if index < instruction.details.op_count && operand.type == cs.XTENSA_OP_MEM {
		return cs.cs_reg_name(instruction.handle, u32(operand.mem.base)), operand.mem.disp
	}
	return nil, 0
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	instruction: ^cs.cs_insn
	if xtensa_open(state, a.cpu, a.big_endian != 0) {
		instruction = capstone_disassemble_one(state, data, length, a.pc)
	}
	if instruction == nil {
		rz_asm_op_set_asm(op, "illegal")
		return -1
	}
	defer cs.cs_free(instruction, 1)
	capstone_print(&op.buf_asm, instruction)
	op.size = c.int(instruction.size)
	return op.size
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(export)
rz_asm_plugin_xtensa_cs: Asm_Plugin = {
	name         = "xtensa",
	license      = "LGPL3",
	desc         = "Tensilica Xtensa Capstone-based disassembler",
	author       = "billow",
	arch         = "xtensa",
	cpus         = "esp32,esp32s2,esp32s3,esp8266",
	bits         = 32,
	endian       = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	disassemble  = disassemble,
	init         = capstone_init,
	fini         = capstone_fini,
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_xtensa_cs: Analysis_Plugin = {
	name            = "xtensa",
	desc            = "Capstone Xtensa analysis plugin",
	author          = "billow",
	license         = "LGPL3",
	arch            = "xtensa",
	bits            = 8,
	op              = xtensa_analyze,
	esil            = 1,
	il_config       = xtensa_il_config,
	archinfo        = xtensa_archinfo,
	get_reg_profile = xtensa_register_profile,
	init            = capstone_init,
	fini            = capstone_fini,
}
