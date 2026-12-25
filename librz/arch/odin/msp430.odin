// SPDX-FileCopyrightText: 2014-2015 fedor.sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the TI MSP430.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC pc\n" +
	"=SP sp\n" +
	"=A0 r4\n" +
	"=A1 r5\n" +
	"gpr pc  .16  0     0\n" +
	"gpr sp  .16  2     0\n" +
	"gpr sr  .16  4     0\n" +
	"gpr cg  .16  6     0\n" +
	"gpr r4  .16  8     0\n" +
	"gpr r5  .16  10    0\n" +
	"gpr r6  .16  12    0\n" +
	"gpr r7  .16  14    0\n" +
	"gpr r8  .16  16    0\n" +
	"gpr r9  .16  18    0\n" +
	"gpr r10 .16  20    0\n" +
	"gpr r11 .16  22    0\n" +
	"gpr r12 .16  24    0\n" +
	"gpr r13 .16  26    0\n" +
	"gpr r14 .16  28    0\n" +
	"gpr r15 .16  30    0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction, ok := msp430_decode(data[:max(length, 0)])
	if !ok {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		op.size = -1
		return -1
	}
	msp430_print(&op.buf_asm, &instruction)
	op.size = instruction.size
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(export)
rz_asm_plugin_msp430: Asm_Plugin = {
	name        = "msp430",
	arch        = "msp430",
	license     = "LGPL3",
	bits        = 16,
	desc        = "Texas Instruments MSP430 disassembler",
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_msp430: Analysis_Plugin = {
	name            = "msp430",
	desc            = "TI MSP430 code analysis plugin",
	license         = "LGPL3",
	arch            = "msp430",
	bits            = 16,
	op              = msp430_analyze,
	get_reg_profile = get_register_profile,
	il_config       = msp430_il_config,
}
