// SPDX-FileCopyrightText: 2024-2026 moste00 <ubermenchun@gmail.com>
// SPDX-FileCopyrightText: 2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: BSD-3-Clause

// The disassembler of RISC-V, and the plugins.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	mode := riscv_mode(a.bits, a.cpu, a.features)
	op.size = 4
	if !capstone_open(state, cs.CS_ARCH_RISCV, mode, false) {
		return op.size
	}
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		op.size = 2
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	// Some versions of Capstone mark registers with '$'
	util.rz_str_replace_char(([^]u8)(rz_asm_op_get_asm(op)), '$', 0)
	return op.size
}

// Sets breakpoint to ebreak or c.ebreak, whichever has the size of original.
@(private = "file")
place_breakpoint :: proc "c" (a: ^Asm, addr: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	EBREAK :: 0x00100073
	C_EBREAK :: 0x9002
	is_big_endian := a.big_endian != 0
	switch original.size {
	case 2:
		bytes := transmute([2]u8)u16be(C_EBREAK) if is_big_endian else transmute([2]u8)u16le(C_EBREAK)
		rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	case 4:
		bytes := transmute([4]u8)u32be(EBREAK) if is_big_endian else transmute([4]u8)u32le(EBREAK)
		rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Can't set breakpoint at 0x%llx : bad size (%ld bytes) of the instruction there, " +
			"RISC-V instructions are expected to either be 2 or 4 bytes\n",
			addr,
			original.buf.length,
		)
		return false
	}
	return true
}

@(export)
rz_asm_plugin_riscv_cs: Asm_Plugin = {
	name          = "riscv",
	desc          = "RISC-V Capstone-based disassembler",
	license       = "BSD",
	arch          = "riscv",
	cpus          = RISCV_CPUS,
	features      = RISCV_FEATURES,
	bits          = 32 | 64,
	endian        = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	init          = capstone_init,
	fini          = capstone_fini,
	disassemble   = disassemble,
	mnemonics     = capstone_mnemonics,
	sw_breakpoint = place_breakpoint,
}

@(export)
rz_analysis_plugin_riscv_cs: Analysis_Plugin = {
	name            = "riscv",
	desc            = "Capstone RISCV analyzer",
	license         = "BSD",
	arch            = "riscv",
	bits            = 32 | 64,
	op              = riscv_analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = riscv_architecture_info,
	get_reg_profile = riscv_register_profile,
	il_config       = riscv_il_config,
}
