// SPDX-FileCopyrightText: 2014-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler for SPARC.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

SPARC_INSTRUCTION_SIZE :: 4

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// a nil cstring would need an initializer at startup.
@(private = "file")
cpu_descriptions := [?]Cpu_Description{{"v9", "SPARC V9: 64-bit RISC architecture specification"}, {}}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return ([^]cstring)(&cpu_descriptions)
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	op.size = SPARC_INSTRUCTION_SIZE
	mode: cs.cs_mode = cs.CS_MODE_BIG_ENDIAN if a.big_endian != 0 else cs.CS_MODE_LITTLE_ENDIAN
	if !util.str_is_empty(a.cpu) {
		if a.cpu == "v9" {
			mode |= cs.CS_MODE_V9
		}
		mode |= cs.CS_MODE_64 if a.bits == 64 else cs.CS_MODE_32
	}
	if !capstone_open(state, cs.CS_ARCH_SPARC, mode, false) {
		return -1
	}
	// There are no little endian instructions.
	instruction := capstone_disassemble_one(state, data, length, a.pc) if a.big_endian != 0 else nil
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		return -1
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	util.rz_str_replace_char(([^]u8)(rz_asm_op_get_asm(op)), '%', 0)
	return SPARC_INSTRUCTION_SIZE
}

@(export)
rz_asm_plugin_sparc_cs: Asm_Plugin = {
	name         = "sparc",
	desc         = "Sun SPARC Capstone-based disassembler",
	license      = "BSD",
	arch         = "sparc",
	cpus         = "v9,v8",
	bits         = 32 | 64,
	endian       = SYSTEM_ENDIAN_BIG | SYSTEM_ENDIAN_LITTLE,
	init         = capstone_init,
	fini         = capstone_fini,
	disassemble  = disassemble,
	mnemonics    = capstone_mnemonics,
	get_cpu_desc = describe_cpus,
}
