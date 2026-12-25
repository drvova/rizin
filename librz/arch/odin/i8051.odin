// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2013-2019 dkreuter <dkreuter@gmail.com>
// SPDX-FileCopyrightText: 2013-2019 astuder <github@adrianstuder.com>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Intel 8051.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The registers that start with an underscore are the addresses at which the
// memories of the 8051 are emulated. They are initialized for asm.cpu, but can
// be changed with the command ar:
//
//	_code   program memory
//	_idata  internal data memory
//	_sfr    special function registers
//	_xdata  external data memory
//	_pdata  the page of _xdata which MOVX @Ri accesses
@(private = "file")
REGISTER_PROFILE :: "=PC	pc\n" +
	"=SP	sp\n" +
	"=A0	r0\n" +
	"=A1	r1\n" +
	"gpr	r0	.8	0	0\n" +
	"gpr	r1	.8	1	0\n" +
	"gpr	r2	.8	2	0\n" +
	"gpr	r3	.8	3	0\n" +
	"gpr	r4	.8	4	0\n" +
	"gpr	r5	.8	5	0\n" +
	"gpr	r6	.8	6	0\n" +
	"gpr	r7	.8	7	0\n" +
	"gpr	acc	.8	8	0\n" +
	"gpr	a	.8	8	0\n" +
	"gpr	b	.8	9	0\n" +
	"gpr	dptr	.16	10	0\n" +
	"gpr	dpl	.8	10	0\n" +
	"gpr	dph	.8	11	0\n" +
	"flg	psw	.8	12	0\n" +
	"flg	p	.1	.96	0\n" +
	"flg	z	.1	.97	0\n" +
	"flg	ov	.1	.98	0\n" +
	"flg	s0	.1	.99	0\n" +
	"flg	s1	.1	.100	0\n" +
	"flg	n	.1	.101	0\n" +
	"flg	ac	.1	.102	0\n" +
	"flg	cy	.1	.103	0\n" +
	"flg	c	.1	.103	0\n" +
	"gpr	sp	.8	13	0\n" +
	"gpr	pc	.16	15	0\n" +
	"gpr	_code	.32	20 0\n" +
	"gpr	_idata	.32 24 0\n" +
	"gpr	_sfr	.32	28 0\n" +
	"gpr	_xdata	.32 32 0\n" +
	"gpr	_pdata	.32	36 0\n"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = 0
	if length < 1 {
		return 0
	}
	code := data[:length]
	instruction := i8051_find(code[0])
	if instruction.size == 0 {
		return 0
	}
	if len(code) < int(instruction.size) {
		util.rz_strbuf_set(&op.buf_asm, I8051_TRUNCATED)
		return 0
	}
	buffer: [I8051_TEXT_SIZE]u8
	util.rz_strbuf_set(&op.buf_asm, i8051_print(&buffer, instruction, code, a.pc))
	op.size = c.int(instruction.size)
	return op.size
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, source: cstring) -> c.int {
	if op == nil || source == nil {
		return 0
	}
	util.rz_strbuf_set(&op.buf_asm, source)
	code, size := i8051_assemble(string(source), u16(a.pc))
	if size > 0 {
		util.rz_strbuf_setbin(&op.buf, raw_data(code[:]), c.size_t(size))
	}
	return c.int(size)
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := i8051_new_state()
	if state == nil {
		return false
	}
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	libc.free(user)
	return true
}

@(export)
rz_asm_plugin_8051: Asm_Plugin = {
	name        = "8051",
	arch        = "8051",
	license     = "PD",
	bits        = 8,
	endian      = SYSTEM_ENDIAN_NONE,
	desc        = "Intel 8051 disassembler",
	disassemble = disassemble,
	assemble    = assemble,
	// The first one is the default.
	cpus        = "8051-generic,8051-shared-code-xdata",
}

@(export)
rz_analysis_plugin_8051: Analysis_Plugin = {
	name            = "8051",
	desc            = "8051 CPU code analysis plugin",
	license         = "LGPL3",
	arch            = "8051",
	bits            = 8 | 16,
	esil            = 1,
	init            = init,
	fini            = fini,
	op              = i8051_analyze,
	get_reg_profile = get_register_profile,
	esil_init       = i8051_esil_init,
	esil_fini       = i8051_esil_fini,
	il_config       = i8051_il_config,
}
