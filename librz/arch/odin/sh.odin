// SPDX-FileCopyrightText: 2010-2011 eloi <limited-entropy.com>
// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the SuperH-3 and SuperH-4.
package rz_arch

import "core:c"
import util "rz:util/odin"

// There are no registers of the FPU.
@(private = "file")
REGISTER_PROFILE :: "=PC	pc\n" +
	"=SN	r0\n" +
	"=SP	r15\n" +
	"=BP	r14\n" +
	"=A0	r4\n" +
	"=A1	r5\n" +
	"=A2	r6\n" +
	"=A3	r7\n" +
	"=R0	r0\n" +
	"gpr	r0		.32	0		0\n" +
	"gpr	r1		.32	4		0\n" +
	"gpr	r2		.32	8		0\n" +
	"gpr	r3		.32	12		0\n" +
	"gpr	r4		.32	16		0\n" +
	"gpr	r5		.32	20		0\n" +
	"gpr	r6		.32	24		0\n" +
	"gpr	r7		.32	28		0\n" +
	"gpr	r0b		.32	32		0\n" +
	"gpr	r1b		.32	36		0\n" +
	"gpr	r2b		.32	40		0\n" +
	"gpr	r3b		.32	44		0\n" +
	"gpr	r4b		.32	48		0\n" +
	"gpr	r5b		.32	52		0\n" +
	"gpr	r6b		.32	56		0\n" +
	"gpr	r7b		.32	60		0\n" +
	"gpr	r8		.32	64		0\n" +
	"gpr	r9		.32	68		0\n" +
	"gpr	r10		.32	72		0\n" +
	"gpr	r11		.32	76		0\n" +
	"gpr	r12		.32	80		0\n" +
	"gpr	r13		.32	84		0\n" +
	"gpr	r14		.32	88		0\n" +
	"gpr	r15		.32	92		0\n" +
	"gpr	pc		.32	96		0\n" +
	"gpr	sr		.32	100		0\n" +
	"gpr	sr_t	.1	100.0	0\n" +
	"gpr	sr_s	.1	100.1	0\n" +
	"gpr	sr_i	.4	100.4	0\n" +
	"gpr	sr_q	.1	101.0	0\n" +
	"gpr	sr_m	.1	101.1	0\n" +
	"gpr	sr_f	.1	101.7	0\n" +
	"gpr	sr_b	.1	103.4	0\n" +
	"gpr	sr_r	.1	103.5	0\n" +
	"gpr	sr_d	.1	103.6	0\n" +
	"gpr	gbr		.32	104		0\n" +
	"gpr	ssr		.32	108		0\n" +
	"gpr	spc		.32	112		0\n" +
	"gpr	sgr		.32	116		0\n" +
	"gpr	dbr		.32	120		0\n" +
	"gpr	vbr		.32	124		0\n" +
	"gpr	mach	.32	128		0\n" +
	"gpr	macl	.32	132		0\n" +
	"gpr	pr		.32	136		0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < SH_INSTRUCTION_SIZE {
		return -1
	}
	op.size = SH_INSTRUCTION_SIZE
	instruction, ok := sh_decode(sh_read_opcode(data, a.big_endian != 0), sh_cpu_by_name(a.cpu))
	if ok {
		sh_print(&op.buf_asm, &instruction, a.pc)
	} else {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
	}
	return op.size
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	opcode, ok := sh_assemble(text, a.pc, sh_cpu_by_name(a.cpu))
	if !ok {
		return -1
	}
	high, low := u8(opcode >> 8), u8(opcode)
	bytes := [SH_INSTRUCTION_SIZE]u8{high, low} if a.big_endian != 0 else {low, high}
	util.rz_strbuf_setbin(&op.buf, raw_data(bytes[:]), len(bytes))
	return SH_INSTRUCTION_SIZE
}

// trapa #0x20
@(private = "file")
set_breakpoint :: proc "c" (a: ^Asm, address: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	bytes := [SH_INSTRUCTION_SIZE]u8{0xc3, 0x20} if a.big_endian != 0 else {0x20, 0xc3}
	rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	return true
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align, .Data_Align:
		return SH_INSTRUCTION_SIZE
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_sh: Asm_Plugin = {
	name          = "sh",
	arch          = "sh",
	author        = "DMaroo",
	license       = "LGPL3",
	bits          = 32,
	endian        = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	cpus          = "sh4,sh3",
	desc          = "Hitachi/Renesas SuperH-4/SuperH-3 disassembler",
	disassemble   = disassemble,
	assemble      = assemble,
	sw_breakpoint = set_breakpoint,
}

@(export)
rz_analysis_plugin_sh: Analysis_Plugin = {
	name            = "sh",
	desc            = "SH-4/SH-3 code analysis plugin",
	license         = "LGPL3",
	arch            = "sh",
	archinfo        = get_info,
	bits            = 32,
	op              = sh_analyze,
	get_reg_profile = get_register_profile,
	esil            = 1,
	il_config       = sh_il_config,
}
