// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugins for the Motorola 68000 family and the ColdFire
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// The offsets of the general registers follow the registers of Linux in ELF core
// files: struct user_regs_struct in
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/arch/m68k/include/asm/user.h
@(private = "file")
REGISTER_PROFILE :: "=PC    pc\n" +
	"=SP    a7\n" +
	"=BP    a6\n" +
	"=A0    a0\n" +
	"=A1    a1\n" +
	"=A2    a2\n" +
	"=A3    a3\n" +
	"gpr	d0		.32	56	0\n" +
	"gpr	d1		.32	0	0\n" +
	"gpr	d2		.32	4	0\n" +
	"gpr	d3		.32	8	0\n" +
	"gpr	d4		.32	12	0\n" +
	"gpr	d5		.32	16	0\n" +
	"gpr	d6		.32	20	0\n" +
	"gpr	d7		.32	24	0\n" +
	"gpr	a0		.32	28	0\n" +
	"gpr	a1		.32	32	0\n" +
	"gpr	a2 		.32	36	0\n" +
	"gpr	a3 		.32	40	0\n" +
	"gpr	a4 		.32	44	0\n" +
	"gpr	a5		.32	48	0\n" +
	"gpr	a6 		.32	52	0\n" +
	"gpr	a7 		.32	60	0\n" +
	"gpr	pc 		.32	72	0\n" +
	// subset of the SR, available from any mode
	"gpr	ccr 	.8	71	0\n" +
	"gpr	fpcr	.32	112	0\n" +
	"gpr	fpsr	.32	116	0\n" +
	"gpr	fpiar	.32	120	0\n" +
	// only available for read and write access during supervisor mode
	"gpr	sr 		.16	70	0\n" +
	// source function code register
	"gpr	sfc 	.32	124	0\n" +
	// destination function code register
	"gpr	dfc		.32	128	0\n" +
	// vector base register, this is a Address pointer
	"gpr	vbr		.32	132	0\n" +
	// cache control register, implementation specific
	"gpr	cacr	.32	136	0\n" +
	// cache address register, 68020, 68EC020, 68030 and 68EC030 only.
	"gpr	caar	.32	140	0\n" +
	// master stack pointer, this is an shadow register of A7 supervisor mode, SR bits 0xD && 0xC are set
	"gpr	msp		.32	144	0\n" +
	// interrupt stack pointer, this is an shadow register of A7  supervisor mode, SR bit 0xD is set, 0xC is not.
	"gpr	isp		.32	148	0\n" +
	"gpr	tc		.32	152	0\n" +
	// in 68EC040 this is IACR0
	"gpr	itt0	.32	156	0\n" +
	// in 68EC040 this is IACR1
	"gpr	itt1	.32	160	0\n" +
	// in 68EC040 this is DACR0
	"gpr	dtt0	.32	164	0\n" +
	// in 68EC040 this is DACR1
	"gpr	dtt1	.32	168	0\n" +
	"gpr	mmusr	.32	172	0\n" +
	"gpr	urp		.32	176	0\n" +
	"gpr	srp		.64	180	0\n" +
	"gpr	tt0		.32	188	0\n" +
	"gpr	tt1		.32	192	0\n" +
	"gpr	crp		.64	196	0\n" +
	"gpr	acc		.32	204	0\n" +
	"gpr	acc0	.32	208	0\n" +
	"gpr	acc1	.32	212	0\n" +
	"gpr	acc2	.32	216	0\n" +
	"gpr	acc3	.32	220	0\n" +
	"gpr	accext01	.32	224	0\n" +
	"gpr	accext23	.32	228	0\n" +
	"gpr	macsr	.32	232	0\n" +
	"gpr	mask	.32	236	0\n" +
	// user stack point this is an shadow register of A7 user mode, SR bit 0xD is 0
	"gpr	usp		.32	240	0\n" +
	// FPU data register 0, 80-bit extended precision
	"fpu	fp0		.80	244	0\n" +
	// FPU data register 1, 80-bit extended precision
	"fpu	fp1		.80	254	0\n" +
	// FPU data register 2, 80-bit extended precision
	"fpu	fp2		.80	264	0\n" +
	// FPU data register 3, 80-bit extended precision
	"fpu	fp3		.80	274	0\n" +
	// FPU data register 4, 80-bit extended precision
	"fpu	fp4		.80	284	0\n" +
	// FPU data register 5, 80-bit extended precision
	"fpu	fp5		.80	294	0\n" +
	// FPU data register 6, 80-bit extended precision
	"fpu	fp6		.80	304	0\n" +
	// FPU data register 7, 80-bit extended precision
	"fpu	fp7		.80	314	0\n" +
	"gpr	cp_external_data	.32	324	0\n" +
	"gpr	fpu_state	.32	328	0\n" +
	"gpr	fpu_excp_frame	.96	332	0\n"

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"68000", "Motorola 68000: 16/32-bit CISC microprocessor"},
	{"68010", "Motorola 68010: 16/32-bit microprocessors. Successor to Motoroloa 68000"},
	{"68020", "Motorola 68020: 32-bit microprocessor with added instructions and additional addressing modes"},
	{"68030", "Motorola 68030: Enhanced 32-bit microprocessor with integrated MMU"},
	{"68040", "Motorola 68040: High-performance 32-bit microprocessor with integrated FPU"},
	{"68060", "Motorola 68060: 32-bit microprocessor, highest performer in m68k series"},
	{"cpu32", "Motorola CPU32: 32-bit embedded-controller CPU core based on the 68020"},
	{"coldfire", "Motorola ColdFire: 32-bit embedded-controller family based on the 68000 ISA"},
	{"cfv1", "Motorola ColdFire V1 core"},
	{"cfv2", "Motorola ColdFire V2 core"},
	{"cfv3", "Motorola ColdFire V3 core"},
	{"cfv4", "Motorola ColdFire V4 core"},
	{"cfv4e", "Motorola ColdFire V4e core with enhanced MAC and FPU features"},
	{"cfv5", "Motorola ColdFire V5 core"},
	{},
}

// Hexadecimal numbers have the prefix 0x instead of $, and immediates no #.
@(private = "file")
print_instruction :: proc "contextless" (op: ^Asm_Op, insn: ^cs.cs_insn) {
	// Each character of the operands can become two.
	text: [size_of(insn.mnemonic) + 2 * size_of(insn.op_str) + 1]u8
	length := 0
	for character in insn.mnemonic {
		if character == 0 {
			break
		}
		text[length] = character
		length += 1
	}
	for character, index in insn.op_str {
		if character == 0 {
			break
		}
		if index == 0 {
			text[length] = ' '
			length += 1
		}
		switch character {
		case '#':
		case '$':
			text[length] = '0'
			text[length + 1] = 'x'
			length += 2
		case:
			text[length] = character
			length += 1
		}
	}
	rz_asm_op_set_asm(op, cstring(&text[0]))
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	op.size = -1
	mode := m68k_cs_mode(a.cpu)
	if length < M68K_MIN_OP_SIZE || !capstone_open(state, cs.CS_ARCH_M68K, mode, false) {
		return op.size
	}
	insn := m68k_disassemble_one(state, data, length, a.pc)
	op.size = c.int(insn.size) if insn != nil else M68K_MIN_OP_SIZE
	if insn == nil || insn.id == cs.M68K_INS_INVALID {
		rz_asm_op_set_asm(op, "invalid")
	} else {
		print_instruction(op, insn)
	}
	if insn != nil {
		cs.cs_free(insn, 1)
	}
	return op.size
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return cast([^]cstring)raw_data(cpu_descriptions[:])
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size:
		return M68K_MIN_OP_SIZE
	case .Max_Op_Size:
		return M68K_MAX_OP_SIZE
	case .Text_Align:
		return 2
	case .Data_Align, .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_m68k_cs: Asm_Plugin = {
	name         = "m68k",
	desc         = "Motorola 68K Capstone-based disassembler",
	cpus         = "68000,68010,68020,68030,68040,68060,cpu32,coldfire,cfv1,cfv2,cfv3,cfv4,cfv4e,cfv5",
	license      = "BSD",
	arch         = "m68k",
	bits         = 32,
	endian       = SYSTEM_ENDIAN_BIG,
	init         = capstone_init,
	fini         = capstone_fini,
	disassemble  = disassemble,
	mnemonics    = capstone_mnemonics,
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_m68k_cs: Analysis_Plugin = {
	name            = "m68k",
	desc            = "Capstone M68K analyzer",
	license         = "BSD",
	arch            = "m68k",
	bits            = 32,
	op              = m68k_analyze,
	init            = capstone_init,
	fini            = capstone_fini,
	archinfo        = get_architecture_info,
	get_reg_profile = get_register_profile,
	il_config       = m68k_il_config,
}
