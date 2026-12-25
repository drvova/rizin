// SPDX-FileCopyrightText: 2026 godcodehunter
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for MIL-STD-1750A.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC	ic\n" +
	"=SP	r15\n" +
	"=BP	r14\n" +
	"=A0	r0\n" +
	"=A1	r1\n" +
	"=A2	r2\n" +
	"=A3	r3\n" +
	"=R0	r0\n" +
	"gpr	r0	.16	0	0\n" +
	"gpr	r1	.16	2	0\n" +
	"gpr	r2	.16	4	0\n" +
	"gpr	r3	.16	6	0\n" +
	"gpr	r4	.16	8	0\n" +
	"gpr	r5	.16	10	0\n" +
	"gpr	r6	.16	12	0\n" +
	"gpr	r7	.16	14	0\n" +
	"gpr	r8	.16	16	0\n" +
	"gpr	r9	.16	18	0\n" +
	"gpr	r10	.16	20	0\n" +
	"gpr	r11	.16	22	0\n" +
	"gpr	r12	.16	24	0\n" +
	"gpr	r13	.16	26	0\n" +
	"gpr	r14	.16	28	0\n" +
	"gpr	r15	.16	30	0\n" +
	"gpr	ic	.16	32	  0\n" +
	"gpr	sw	.16	34	  0\n" +
	"gpr	cf	.1	34.0  0\n" +
	"gpr	pf	.1	34.1  0\n" +
	"gpr	zf	.1	34.2  0\n" +
	"gpr	nf	.1	34.3  0\n" +
	"gpr	ft	.16	36	  0\n" +
	"gpr	mk	.16	38	  0\n" +
	"gpr	pi	.16	40	  0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction, ok := milstd1750_decode(data[:max(length, 0)])
	if !ok {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		return -1
	}
	milstd1750_print(&op.buf_asm, &instruction)
	op.size = instruction.size
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Max_Op_Size:
		return 4
	case .Min_Op_Size, .Text_Align, .Data_Align:
		return 2
	}
	return -1
}

@(private = "file")
get_address_bits :: proc "c" (analysis: ^Analysis, bits: c.int) -> c.int {
	return 16 if bits == 8 else -1
}

@(export)
rz_asm_plugin_milstd1750: Asm_Plugin = {
	name        = "milstd1750",
	arch        = "milstd1750",
	license     = "MIT",
	bits        = 8,
	desc        = "MIL-STD 1750 ISA disassembler",
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_milstd1750: Analysis_Plugin = {
	name            = "milstd1750",
	desc            = "MIL-STD 1750 ISA analysis plugin",
	license         = "MIT",
	arch            = "milstd1750",
	bits            = 8 | 16,
	op              = milstd1750_analyze,
	archinfo        = get_info,
	address_bits    = get_address_bits,
	get_reg_profile = get_register_profile,
}
