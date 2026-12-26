// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for CRIS from Axis Communications. The disassembler is under the
// GPL.
package rz_arch_gnu

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_PROFILE :: "=PC	pc\n" +
	"=SP	r14\n" +
	"=BP	srp\n" +
	"=A0	r0\n" +
	"=A1	r1\n" +
	"=A2	r2\n" +
	"=A3	r3\n" +
	"gpr	sp	.32	56	0\n" +
	"gpr	acr	.32	60	0\n" +
	"gpr	pc	.32	64	0\n" +
	"gpr	srp	.32	68	0\n" +
	"gpr	r0	.32	0	0\n" +
	"gpr	r1	.32	4	0\n" +
	"gpr	r2	.32	8	0\n" +
	"gpr	r3	.32	12	0\n" +
	"gpr	r4	.32	16	0\n" +
	"gpr	r5	.32	20	0\n" +
	"gpr	r6	.32	24	0\n" +
	"gpr	r7	.32	28	0\n" +
	"gpr	r8	.32	32	0\n" +
	"gpr	r9	.32	36	0\n" +
	"gpr	r10	.32	40	0\n" +
	"gpr	r11	.32	44	0\n" +
	"gpr	r12	.32	48	0\n" +
	"gpr	r13	.32	52	0\n" +
	"gpr	r14	.32	56	0\n" +
	"gpr	r15	.32	60	0\n"

@(private = "file")
get_register_profile :: proc "c" (_: ^arch.Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
disassemble :: proc "c" (a: ^arch.Asm, op: ^arch.Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < 2 {
		return -1
	}
	printer := (^Cris_Printer)(a.plugin_data)
	has_dollars := a.syntax == c.int(arch.Asm_Syntax.Att)
	op.size = cris_print(printer, &op.buf_asm, u32(a.pc), data[:length], cris_family(a.cpu), has_dollars)
	if op.size == -1 {
		util.rz_strbuf_set(&op.buf_asm, "(data)")
	}
	return op.size
}

@(private = "file")
asm_init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Cris_Printer))
	return user^ != nil
}

@(private = "file")
asm_fini :: proc "c" (user: rawptr) -> c.bool {
	if user != nil {
		cris_cache_fini(&(^Cris_Printer)(user).cache)
		util.free(user)
	}
	return true
}

@(private = "file")
analysis_init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Cris_Cache))
	return user^ != nil
}

@(private = "file")
analysis_fini :: proc "c" (user: rawptr) -> c.bool {
	if user != nil {
		cris_cache_fini((^Cris_Cache)(user))
		util.free(user)
	}
	return true
}

@(export)
rz_asm_plugin_cris_gnu: arch.Asm_Plugin = {
	name        = "cris",
	arch        = "cris",
	cpus        = "v0,v10,v32",
	license     = "GPL3",
	author      = "pancake",
	bits        = 32,
	endian      = arch.SYSTEM_ENDIAN_LITTLE,
	desc        = "Axis Communications 32-bit embedded processor disassembler",
	disassemble = disassemble,
	init        = asm_init,
	fini        = asm_fini,
}

@(export)
rz_analysis_plugin_cris_gnu: arch.Analysis_Plugin = {
	name            = "cris",
	desc            = "Axis Communications 32-bit embedded processor",
	license         = "LGPL3",
	arch            = "cris",
	get_reg_profile = get_register_profile,
	bits            = 32,
	init            = analysis_init,
	fini            = analysis_fini,
	op              = cris_analyze,
}
