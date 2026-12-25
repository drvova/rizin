// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2015 danielps
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the NEC V810.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC	pc\n" +
	"=SP	r3\n" +
	"=A0	r0\n" +
	"=ZF	z\n" +
	"=SF	s\n" +
	"=OF	ov\n" +
	"=CF	cy\n" +
	"gpr	r0	.32	0   0\n" +
	"gpr	r1	.32	4   0\n" +
	"gpr	r2	.32	8   0\n" +
	"gpr	r3	.32	12  0\n" +
	"gpr	r4	.32	16  0\n" +
	"gpr	r5	.32	20  0\n" +
	"gpr	r6	.32	24  0\n" +
	"gpr	r7	.32	28  0\n" +
	"gpr	r8	.32	32  0\n" +
	"gpr	r9	.32	36  0\n" +
	"gpr	r10	.32	40  0\n" +
	"gpr	r11	.32	44  0\n" +
	"gpr	r12	.32	48  0\n" +
	"gpr	r13	.32	52  0\n" +
	"gpr	r14	.32	56  0\n" +
	"gpr	r15	.32	60  0\n" +
	"gpr	r16	.32	64  0\n" +
	"gpr	r17	.32	68  0\n" +
	"gpr	r18	.32	72  0\n" +
	"gpr	r19	.32	76  0\n" +
	"gpr	r20	.32	80  0\n" +
	"gpr	r21	.32	84  0\n" +
	"gpr	r22	.32	88  0\n" +
	"gpr	r23	.32	92  0\n" +
	"gpr	r24	.32	96  0\n" +
	"gpr	r25	.32	100 0\n" +
	"gpr	r26	.32	104 0\n" +
	"gpr	r27	.32	108 0\n" +
	"gpr	r28	.32	112 0\n" +
	"gpr	r29	.32	116 0\n" +
	"gpr	r30	.32	120 0\n" +
	"gpr	r31	.32	124 0\n" +
	"gpr	pc	.32	128 0\n" +
	"gpr	EIPC	.32	132	0\n" +
	"gpr	EIPSW	.32	136	0\n" +
	"gpr	FEPC	.32	140	0\n" +
	"gpr	FEPSW	.32	144	0\n" +
	"gpr	ECR	.32	148	0\n" +
	"gpr	PSW	.32	152	0\n" +
	"gpr	PIR	.32	156	0\n" +
	"gpr	TKCW	.32	160	0\n" +
	"gpr	Reserved_8	.32	164	0\n" +
	"gpr	Reserved_9	.32	168	0\n" +
	"gpr	Reserved_10	.32	172	0\n" +
	"gpr	Reserved_11	.32	176	0\n" +
	"gpr	Reserved_12	.32	180	0\n" +
	"gpr	Reserved_13	.32	184	0\n" +
	"gpr	Reserved_14	.32	188	0\n" +
	"gpr	Reserved_15	.32	192	0\n" +
	"gpr	Reserved_16	.32	196	0\n" +
	"gpr	Reserved_17	.32	200	0\n" +
	"gpr	Reserved_18	.32	204	0\n" +
	"gpr	Reserved_19	.32	208	0\n" +
	"gpr	Reserved_20	.32	212	0\n" +
	"gpr	Reserved_21	.32	216	0\n" +
	"gpr	Reserved_22	.32	220	0\n" +
	"gpr	Reserved_23	.32	224	0\n" +
	"gpr	CHCW	.32	228	0\n" +
	"gpr	ADTRE	.32	232	0\n" +
	"gpr	Reserved_26	.32	236	0\n" +
	"gpr	Reserved_27	.32	240	0\n" +
	"gpr	Reserved_28	.32	244	0\n" +
	"gpr	Reserved_29	.32	248	0\n" +
	"gpr	Reserved_30	.32	252	0\n" +
	"gpr	Reserved_31	.32	256	0\n" +
	"gpr	np  .1 152.15 0\n" +
	"gpr	ep  .1 152.14 0\n" +
	"gpr	ae  .1 152.13 0\n" +
	"gpr	id  .1 152.12 0\n" +
	"flg	cy  .1 152.3 0\n" +
	"flg	ov  .1 152.2 0\n" +
	"flg	s   .1 152.1 0\n" +
	"flg	z   .1 152.0 0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < 2 {
		return -1
	}
	instruction, ok := v810_decode(data[:length])
	if !ok {
		op.size = -1
		return -1
	}
	v810_print(&op.buf_asm, &instruction)
	op.size = instruction.size
	return op.size
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(export)
rz_asm_plugin_v810: Asm_Plugin = {
	name        = "v810",
	arch        = "v810",
	author      = "pancake",
	license     = "LGPL3",
	bits        = 32,
	desc        = "NEC V810 disassembler",
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_v810: Analysis_Plugin = {
	name            = "v810",
	desc            = "V810 code analysis plugin",
	license         = "LGPL3",
	arch            = "v810",
	bits            = 32,
	esil            = 1,
	op              = v810_analyze,
	get_reg_profile = get_register_profile,
	il_config       = v810_il_config,
}
