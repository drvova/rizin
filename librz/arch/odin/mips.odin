// SPDX-FileCopyrightText: 2013-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for MIPS, microMIPS and nanoMIPS.
//
// MIPS64 is a superset of all other instruction sets of MIPS, except for the
// compressed ones, and MIPS32 is its 32-bit subset.
//
//	| MIPS ISA | bits   | CPUs                                          |
//	| MIPS 1   | 32-bit | r2000, r3000                                  |
//	| MIPS 2   | 32-bit | r6000                                         |
//	| MIPS 3   | 64-bit | r4000, r4400, r4600, r4700                    |
//	| MIPS 4   | 64-bit | r5000, rm5000, rm7000, r8000, r9000 to r16000 |
//	| MIPS 5   | 64-bit | none                                          |
//	| MIPS32   | 32-bit | AMD Alchemy, 4kc, 4km, release 2 to 6         |
//	| MIPS64   | 64-bit | Broadcom SiByte SB1, 5kc, release 2 to 6      |
package rz_arch

import "core:c"
import "core:c/libc"
import cs "rz:arch/odin/capstone"
import search "rz:search/odin"
import util "rz:util/odin"

// The first one is the default.
@(private = "file")
CPUS :: "mips32,mips1,mips2,mips32r2,mips32r3,mips32r5,mips32r6,mips3,mips4,mips5,mips64r2,mips64r3,mips64r5,mips64r6," +
	"octeon,octeonp,nanomips,nms1,i7200,micromips,micro32r3,micro32r6," +
	"r2300,r2600,r2800,r2000a,r2000,r3000a,r3000,r6000," +
	"r4000,r4400,r4600,r4700,r5000,rm5000,rm7000,r8000,r9000,r10000,r12000,r14000,r16000," +
	"+noptr64,+nofloat,+gpr32,+gpr64"

@(private = "file")
Cpu :: struct {
	name:     cstring,
	mode:     cs.cs_mode,
	// In bits
	gpr_size: u32,
}

// The instruction sets, which can be combined and have features, as in
// "mips32r2+nofloat".
@(rodata, private = "file")
instruction_sets := [?]Cpu {
	{"micromips", cs.CS_MODE_MICRO, 64},
	{"mips1", cs.CS_MODE_MIPS1, 32},
	{"mips2", cs.CS_MODE_MIPS2, 32},
	{"mips16", cs.CS_MODE_MIPS16, 32},
	// The generic mips32 has also the instructions of mips3.
	{"mips32", cs.CS_MODE_MIPS32 | cs.CS_MODE_MIPS3, 32},
	{"mips32r2", cs.CS_MODE_MIPS32R2, 32},
	{"mips32r3", cs.CS_MODE_MIPS32R3, 32},
	{"mips32r5", cs.CS_MODE_MIPS32R5, 32},
	{"mips32r6", cs.CS_MODE_MIPS32R6, 32},
	{"mips3", cs.CS_MODE_MIPS3, 64},
	{"mips4", cs.CS_MODE_MIPS4, 64},
	{"mips5", cs.CS_MODE_MIPS5, 64},
	{"mips64", cs.CS_MODE_MIPS64, 64},
	{"mips64r2", cs.CS_MODE_MIPS64R2, 64},
	{"mips64r3", cs.CS_MODE_MIPS64R3, 64},
	{"mips64r5", cs.CS_MODE_MIPS64R5, 64},
	{"mips64r6", cs.CS_MODE_MIPS64R6, 64},
	{"octeon", cs.CS_MODE_OCTEON, 64},
	{"octeonp", cs.CS_MODE_OCTEONP, 64},
	{"nanomips", cs.CS_MODE_NANOMIPS, 32},
	{"nms1", cs.CS_MODE_NMS1, 32},
	{"i7200", cs.CS_MODE_I7200, 32},
}

// These have no features.
@(rodata, private = "file")
processors := [?]Cpu {
	{"micro32r3", cs.CS_MODE_MICRO32R3, 32},
	{"micro32r6", cs.CS_MODE_MICRO32R6, 32},
	{"r2300", cs.CS_MODE_MIPS1, 32},
	{"r2600", cs.CS_MODE_MIPS1, 32},
	{"r2800", cs.CS_MODE_MIPS1, 32},
	{"r2000a", cs.CS_MODE_MIPS1, 32},
	{"r2000", cs.CS_MODE_MIPS1, 32},
	{"r3000a", cs.CS_MODE_MIPS1, 32},
	{"r3000", cs.CS_MODE_MIPS1, 32},
	{"r6000", cs.CS_MODE_MIPS2, 32},
	{"r4000", cs.CS_MODE_MIPS3, 64},
	{"r4400", cs.CS_MODE_MIPS3, 64},
	{"r4600", cs.CS_MODE_MIPS3, 64},
	{"r4700", cs.CS_MODE_MIPS3, 64},
	{"r5000", cs.CS_MODE_MIPS4, 64},
	{"rm5000", cs.CS_MODE_MIPS4, 64},
	{"rm7000", cs.CS_MODE_MIPS4, 64},
	{"r8000", cs.CS_MODE_MIPS4, 64},
	{"r9000", cs.CS_MODE_MIPS4, 64},
	{"r10000", cs.CS_MODE_MIPS4, 64},
	{"r12000", cs.CS_MODE_MIPS4, 64},
	{"r14000", cs.CS_MODE_MIPS4, 64},
	{"r16000", cs.CS_MODE_MIPS4, 64},
}

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// The last element ends the list for get_cpu_desc.
@(rodata, private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"mips3", "MIPS III architecture."},
	{"mips1", "MIPS I architecture"},
	{"mips2", "MIPS II architecture"},
	{"mips32r2", "MIPS32 Release 2 architecture"},
	{"mips32r3", "MIPS32 Release 3 architecture"},
	{"mips32r5", "MIPS32 Release 5 architecture"},
	{"mips32r6", "MIPS32 Release 6 architecture"},
	{"mips4", "MIPS IV architecture"},
	{"mips5", "MIPS V architecture"},
	{"mips64r2", "MIPS64 Release 2 architecture"},
	{"mips64r3", "MIPS64 Release 3 architecture"},
	{"mips64r5", "MIPS64 Release 5 architecture"},
	{"mips64r6", "MIPS64 Release 6 architecture"},
	{"octeon", "OCTEON architecture (also known as cnMIPS)"},
	{"octeonp", "OCTEON+ architecture (also known as cnMIPS+)"},
	{"nanomips", "nanoMIPS architecture"},
	{"nms1", "nanoMIPS Release 1 architecture"},
	{"i7200", "nanoMIPS i7200 architecture"},
	{"micromips", "microMIPS architecture"},
	{"micro32r3", "microMIPS32 Release 3 architecture"},
	{"micro32r6", "microMIPS32 Release 6 architecture"},
	{"r2300", "R2300 MIPS cpu"},
	{"r2600", "R2600 MIPS cpu"},
	{"r2800", "R2800 MIPS cpu"},
	{"r2000a", "R2000A MIPS cpu"},
	{"r2000", "R2000 MIPS cpu"},
	{"r3000a", "R3000A MIPS cpu"},
	{"r3000", "R3000 MIPS cpu"},
	{"r10000", "R10000 MIPS cpu"},
	{"noptr64", "Special MIPS configuration to disable support for 64-bit pointers"},
	{"nofloat", "Special MIPS configuration to disable support for floating-points"},
	{},
}

@(private = "file")
REGISTER_PROFILE_32 :: "=PC    pc\n" +
	"=SP    sp\n" +
	"=BP    fp\n" +
	"=SN    v0\n" +
	"=A0    a0\n" +
	"=A1    a1\n" +
	"=A2    a2\n" +
	"=A3    a3\n" +
	"=R0    v0\n" +
	"=R1    v1\n" +
	"gpr	zero      .32	?	0\n" +
	"gpr	at        .32	4	0\n" +
	"gpr	v0        .32	8	0\n" +
	"gpr	v1        .32	12	0\n" +
	"gpr	a0        .32	16	0\n" +
	"gpr	a1        .32	20	0\n" +
	"gpr	a2        .32	24	0\n" +
	"gpr	a3        .32	28	0\n" +
	"gpr	t0        .32	32	0\n" +
	"gpr	t1        .32	36	0\n" +
	"gpr	t2        .32	40	0\n" +
	"gpr	t3        .32	44	0\n" +
	"gpr	t4        .32	48	0\n" +
	"gpr	t5        .32	52	0\n" +
	"gpr	t6        .32	56	0\n" +
	"gpr	t7        .32	60	0\n" +
	"gpr	s0        .32	64	0\n" +
	"gpr	s1        .32	68	0\n" +
	"gpr	s2        .32	72	0\n" +
	"gpr	s3        .32	76	0\n" +
	"gpr	s4        .32	80	0\n" +
	"gpr	s5        .32	84	0\n" +
	"gpr	s6        .32	88	0\n" +
	"gpr	s7        .32	92	0\n" +
	"gpr	t8        .32	96	0\n" +
	"gpr	t9        .32	100	0\n" +
	"gpr	k0        .32	104	0\n" +
	"gpr	k1        .32	108	0\n" +
	"gpr	gp        .32	112	0\n" +
	"gpr	sp        .32	116	0\n" +
	"gpr	fp        .32	120	0\n" +
	"gpr	ra        .32	124	0\n" +
	"gpr	lo        .32	128	0\n" +
	"gpr	hi        .32	132	0\n" +
	"gpr	pc        .32	136	0\n" +
	"gpr	badvaddr  .32	140	0\n" +
	"gpr	status    .32	144	0\n" +
	"gpr	cause     .32	148	0\n" +
	"fpu	f0        .32	152	0\n" +
	"fpu	f1        .32	156	0\n" +
	"fpu	f2        .32	160	0\n" +
	"fpu	f3        .32	164	0\n" +
	"fpu	f4        .32	168	0\n" +
	"fpu	f5        .32	172	0\n" +
	"fpu	f6        .32	176	0\n" +
	"fpu	f7        .32	180	0\n" +
	"fpu	f8        .32	184	0\n" +
	"fpu	f9        .32	188	0\n" +
	"fpu	f10       .32	192	0\n" +
	"fpu	f11       .32	196	0\n" +
	"fpu	f12       .32	200	0\n" +
	"fpu	f13       .32	204	0\n" +
	"fpu	f14       .32	208	0\n" +
	"fpu	f15       .32	212	0\n" +
	"fpu	f16       .32	216	0\n" +
	"fpu	f17       .32	220	0\n" +
	"fpu	f18       .32	224	0\n" +
	"fpu	f19       .32	228	0\n" +
	"fpu	f20       .32	232	0\n" +
	"fpu	f21       .32	236	0\n" +
	"fpu	f22       .32	240	0\n" +
	"fpu	f23       .32	244	0\n" +
	"fpu	f24       .32	248	0\n" +
	"fpu	f25       .32	252	0\n" +
	"fpu	f26       .32	256	0\n" +
	"fpu	f27       .32	260	0\n" +
	"fpu	f28       .32	264	0\n" +
	"fpu	f29       .32	268	0\n" +
	"fpu	f30       .32	272	0\n" +
	"fpu	f31       .32	276	0\n" +
	"fpu	fcsr      .32	280	0\n" +
	"fpu	fir       .32	284	0\n" +
	"fpu	restart   .32	288	0\n" +
	"gpr	t         .32	292	0\n"

@(private = "file")
REGISTER_PROFILE_64 :: "=PC    pc\n" +
	"=SP    sp\n" +
	"=BP    fp\n" +
	"=A0    a0\n" +
	"=A1    a1\n" +
	"=A2    a2\n" +
	"=A3    a3\n" +
	"=SN    v0\n" +
	"=R0    v0\n" +
	"=R1    v1\n" +
	"gpr	zero      .64	?	0\n" +
	"gpr	at        .64	8	0\n" +
	"gpr	v0        .64	16	0\n" +
	"gpr	v1        .64	24	0\n" +
	"gpr	a0        .64	32	0\n" +
	"gpr	a1        .64	40	0\n" +
	"gpr	a2        .64	48	0\n" +
	"gpr	a3        .64	56	0\n" +
	"gpr	t0        .64	64	0\n" +
	"gpr	t1        .64	72	0\n" +
	"gpr	t2        .64	80	0\n" +
	"gpr	t3        .64	88	0\n" +
	"gpr	t4        .64	96	0\n" +
	"gpr	t5        .64	104	0\n" +
	"gpr	t6        .64	112	0\n" +
	"gpr	t7        .64	120	0\n" +
	"gpr	s0        .64	128	0\n" +
	"gpr	s1        .64	136	0\n" +
	"gpr	s2        .64	144	0\n" +
	"gpr	s3        .64	152	0\n" +
	"gpr	s4        .64	160	0\n" +
	"gpr	s5        .64	168	0\n" +
	"gpr	s6        .64	176	0\n" +
	"gpr	s7        .64	184	0\n" +
	"gpr	t8        .64	192	0\n" +
	"gpr	t9        .64	200	0\n" +
	"gpr	k0        .64	208	0\n" +
	"gpr	k1        .64	216	0\n" +
	"gpr	gp        .64	224	0\n" +
	"gpr	sp        .64	232	0\n" +
	"gpr	fp        .64	240	0\n" +
	"gpr	ra        .64	248	0\n" +
	"gpr	lo        .64	256	0\n" +
	"gpr	hi        .64	264	0\n" +
	"gpr	pc        .64	272	0\n" +
	"gpr	badvaddr  .64	280	0\n" +
	"gpr	status    .64	288	0\n" +
	"gpr	cause     .64	296	0\n" +
	"fpu	f0        .64	304	0\n" +
	"fpu	f1        .64	312	0\n" +
	"fpu	f2        .64	320	0\n" +
	"fpu	f3        .64	328	0\n" +
	"fpu	f4        .64	336	0\n" +
	"fpu	f5        .64	344	0\n" +
	"fpu	f6        .64	352	0\n" +
	"fpu	f7        .64	360	0\n" +
	"fpu	f8        .64	368	0\n" +
	"fpu	f9        .64	376	0\n" +
	"fpu	f10       .64	384	0\n" +
	"fpu	f11       .64	392	0\n" +
	"fpu	f12       .64	400	0\n" +
	"fpu	f13       .64	408	0\n" +
	"fpu	f14       .64	416	0\n" +
	"fpu	f15       .64	424	0\n" +
	"fpu	f16       .64	432	0\n" +
	"fpu	f17       .64	440	0\n" +
	"fpu	f18       .64	448	0\n" +
	"fpu	f19       .64	456	0\n" +
	"fpu	f20       .64	464	0\n" +
	"fpu	f21       .64	472	0\n" +
	"fpu	f22       .64	480	0\n" +
	"fpu	f23       .64	488	0\n" +
	"fpu	f24       .64	496	0\n" +
	"fpu	f25       .64	504	0\n" +
	"fpu	f26       .64	512	0\n" +
	"fpu	f27       .64	520	0\n" +
	"fpu	f28       .64	528	0\n" +
	"fpu	f29       .64	536	0\n" +
	"fpu	f30       .64	544	0\n" +
	"fpu	f31       .64	552	0\n" +
	"fpu	fcsr      .32	560	0\n" +
	"fpu	fir       .32	564	0\n" +
	"fpu	restart   .64	568	0\n" +
	"gpr	t         .64	576	0\n"

// nanoMIPS passes 8 arguments in registers.
@(private = "file")
REGISTER_PROFILE_NANOMIPS :: REGISTER_PROFILE_32 +
	"=A4    a4\n" +
	"=A5    a5\n" +
	"=A6    a6\n" +
	"=A7    a7\n" +
	"gpr	a4        .32	296	0\n" +
	"gpr	a5        .32	300	0\n" +
	"gpr	a6        .32	304	0\n" +
	"gpr	a7        .32	308	0\n"

// An instruction of Capstone, its operands and the settings to lift it.
Mips_Instruction :: struct {
	using raw:  ^cs.cs_insn,
	handle:     cs.csh,
	operands:   []cs.cs_mips_op,
	// Of the general registers, in bits
	gpr_size:   u32,
	big_endian: bool,
}

@(rodata, private = "file")
no_operand := cs.cs_mips_op {
	type = cs.MIPS_OP_INVALID,
}

mips_instruction :: proc "contextless" (
	raw: ^cs.cs_insn,
	handle: cs.csh,
	gpr_size: u32,
	big_endian: bool,
) -> (
	instruction: Mips_Instruction,
) {
	instruction = {raw, handle, nil, gpr_size, big_endian}
	if raw.detail != nil {
		instruction.operands = raw.detail.mips.operands[:raw.detail.mips.op_count]
	}
	return
}

// The operands which Capstone does not give have the type cs.MIPS_OP_INVALID,
// the register 0 and the value 0.
mips_operand :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> ^cs.cs_mips_op {
	return &instruction.operands[index] if index >= 0 && index < len(instruction.operands) else &no_operand
}

mips_is_register :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> bool {
	return mips_operand(instruction, index).type == cs.MIPS_OP_REG
}

mips_is_immediate :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> bool {
	return mips_operand(instruction, index).type == cs.MIPS_OP_IMM
}

mips_register :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> cs.mips_reg {
	return mips_operand(instruction, index).reg
}

mips_immediate :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> i64 {
	return mips_operand(instruction, index).imm
}

mips_register_name :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> cstring {
	return cs.cs_reg_name(instruction.handle, mips_register(instruction, index))
}

mips_is_zero_register :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, index: int) -> bool {
	switch mips_register(instruction, index) {
	case cs.MIPS_REG_ZERO, cs.MIPS_REG_ZERO_64, cs.MIPS_REG_ZERO_NM:
		return true
	}
	return false
}

mips_has_group :: #force_inline proc "contextless" (instruction: ^Mips_Instruction, group: u32) -> bool {
	return cs.cs_insn_group(instruction.handle, instruction.raw, group)
}

// Tells whether the operand 1 is a memory operand, whose displacement is the id of an index register (nanoMIPS).
mips_is_indexed_memory :: proc "contextless" (instruction: ^Mips_Instruction) -> bool {
	switch instruction.id {
	case cs.MIPS_INS_LBUX, cs.MIPS_INS_LHX, cs.MIPS_INS_LWX:
		return mips_operand(instruction, 1).type == cs.MIPS_OP_MEM
	}
	return false
}

// microMIPS replaced the 16-bit JALR with the compact JALRC in the release 6.
mips_is_compact_jalr :: proc "contextless" (instruction: ^Mips_Instruction) -> bool {
	return instruction.size == 2 && mips_has_group(instruction, cs.MIPS_FEATURE_HASMIPS32R6)
}

// The first source of the instructions which have forms with 2 operands. In
// these, the destination is also the first source.
mips_first_source :: #force_inline proc "contextless" (instruction: ^Mips_Instruction) -> int {
	return 1 if len(instruction.operands) > 2 else 0
}

// Whether HI and LO are used and none of the additional accumulators of the DSP
// module.
mips_uses_hi_lo :: proc "contextless" (instruction: ^Mips_Instruction) -> bool {
	for &operand in instruction.operands {
		if operand.type != cs.MIPS_OP_REG {
			continue
		}
		switch operand.reg {
		case cs.MIPS_REG_AC1,
		     cs.MIPS_REG_AC2,
		     cs.MIPS_REG_AC3,
		     cs.MIPS_REG_HI1,
		     cs.MIPS_REG_HI2,
		     cs.MIPS_REG_HI3,
		     cs.MIPS_REG_LO1,
		     cs.MIPS_REG_LO2,
		     cs.MIPS_REG_LO3:
			return false
		}
	}
	return true
}

@(private = "file")
has_feature :: proc "contextless" (cpu, feature: cstring) -> bool {
	return !util.str_is_empty(cpu) && libc.strstr(cpu, feature) != nil
}

// Whether text has the name in front of a space, a feature or its end.
@(private = "file")
has_cpu_name :: proc "contextless" (text, name: cstring) -> bool {
	found := ([^]u8)(libc.strstr(text, name))
	if found == nil {
		return false
	}
	end := found[len(name)]
	return end == 0 || end == ' ' || end == '+'
}

// The mode of Capstone and the size of the general registers.
mips_mode :: proc "contextless" (
	cpu: cstring,
	bits: c.int,
	big_endian: bool,
) -> (
	mode: cs.cs_mode,
	gpr_size: u32,
	ok: bool,
) {
	base: cs.cs_mode = cs.CS_MODE_BIG_ENDIAN if big_endian else cs.CS_MODE_LITTLE_ENDIAN
	if bits > 16 && !has_feature(cpu, "+noptr64") {
		base |= cs.CS_MODE_MIPS_PTR64
	}
	if has_feature(cpu, "+nofloat") {
		base |= cs.CS_MODE_MIPS_NOFLOAT
	}
	find :: proc "contextless" (cpus: []Cpu, name: cstring) -> ^Cpu {
		for &entry in cpus {
			if entry.name == name {
				return &entry
			}
		}
		return nil
	}
	if !util.str_is_empty(cpu) {
		if entry := find(instruction_sets[:], cpu); entry != nil {
			return base | entry.mode, entry.gpr_size, true
		}
		if entry := find(processors[:], cpu); entry != nil {
			return base | entry.mode, entry.gpr_size, true
		}
		for &entry in instruction_sets {
			if has_cpu_name(cpu, entry.name) {
				mode |= entry.mode
				gpr_size = max(gpr_size, entry.gpr_size)
			}
		}
	}
	// Also the 16-bit instruction sets have 32-bit registers.
	gpr_size = max(gpr_size, u32(max(bits, 32)))
	if has_feature(cpu, "+gpr32") {
		gpr_size = 32
	} else if has_feature(cpu, "+gpr64") {
		gpr_size = 64
	}
	if mode == 0 {
		switch bits {
		case 64:
			mode = cs.CS_MODE_MIPS64
		case 32:
			mode = cs.CS_MODE_MIPS2
		case 16:
			mode = cs.CS_MODE_MIPS16
		case:
			return 0, 0, false
		}
	}
	return base | mode, gpr_size, true
}

mips_analysis_mode :: proc "contextless" (analysis: ^Analysis) -> (mode: cs.cs_mode, gpr_size: u32, ok: bool) {
	return mips_mode(rz_analysis_get_cpu(analysis), analysis.bits, analysis.big_endian != 0)
}

@(private = "file")
is_nanomips :: proc "contextless" (analysis: ^Analysis) -> bool {
	return(
		rz_analysis_is_cpu(analysis, "nanomips") ||
		rz_analysis_is_cpu(analysis, "nms1") ||
		rz_analysis_is_cpu(analysis, "i7200") \
	)
}

@(private = "file")
is_micromips :: proc "contextless" (analysis: ^Analysis) -> bool {
	return(
		rz_analysis_is_cpu(analysis, "micromips") ||
		rz_analysis_is_cpu(analysis, "micro32r3") ||
		rz_analysis_is_cpu(analysis, "micro32r6") \
	)
}

// The size of the smallest instruction in bytes.
mips_minimal_size :: proc "contextless" (analysis: ^Analysis) -> c.int {
	is_short := rz_analysis_is_cpu(analysis, "mips16") || is_micromips(analysis) || is_nanomips(analysis)
	return 2 if is_short else 4
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if op == nil {
		return 0
	}
	state := cast(^Capstone)a.plugin_data
	mode, _, ok := mips_mode(a.cpu, a.bits, a.big_endian != 0)
	if !ok {
		rz_asm_op_set_asm(op, "invalid")
		return -1
	}
	op^ = {}
	op.size = 4
	is_open := state.handle != 0 && state.mode == mode
	if !capstone_open(state, cs.CS_ARCH_MIPS, mode, false) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "failed to open capstone\n")
		return op.size
	}
	if !is_open {
		cs.cs_option(state.handle, cs.CS_OPT_SYNTAX, cs.CS_OPT_SYNTAX_NO_DOLLAR)
	}
	syntax: uintptr = cs.CS_OPT_SYNTAX_NOREGNAME if a.syntax == c.int(Asm_Syntax.Regnum) else cs.CS_OPT_SYNTAX_DEFAULT
	cs.cs_option(state.handle, cs.CS_OPT_SYNTAX, syntax)
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		if mode & (cs.CS_MODE_MICRO | cs.CS_MODE_NANOMIPS | cs.CS_MODE_MIPS16) != 0 {
			op.size = 2
		}
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	return op.size
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	return mips_assemble(text, a.pc, &op.buf, a.big_endian != 0)
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return ([^]cstring)(&cpu_descriptions)
}

// break
@(private = "file")
get_breakpoint :: proc "c" (a: ^Asm, addr: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	bytes := [4]u8{0, 0, 0, 0x0d} if a.big_endian != 0 else [4]u8{0x0d, 0, 0, 0}
	rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	return true
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	_, gpr_size, ok := mips_analysis_mode(analysis)
	if !ok {
		return nil
	}
	if gpr_size == 64 {
		return util.rz_str_dup(REGISTER_PROFILE_64)
	}
	return util.rz_str_dup(REGISTER_PROFILE_NANOMIPS if gpr_size == 32 && is_nanomips(analysis) else REGISTER_PROFILE_32)
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align:
		return mips_minimal_size(analysis)
	case .Max_Op_Size:
		return 6 if is_nanomips(analysis) else 4
	case .Data_Align:
		return 4
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
Prelude :: struct {
	bytes, mask: string,
}

@(private = "file")
Endian :: enum {
	Little,
	Big,
}

// move zero, ra; bal
// lui gp, imm; addiu gp, gp, imm; addu gp, gp, t9
@(rodata, private = "file")
mips_starts := [Endian][2]Prelude {
	.Little = {
		{"\x21\x00\xe0\x03\x00\x00\x11\x04", "\xff\xff\xff\xff\x00\x00\xff\xff"},
		{
			"\x00\x00\x1c\x3c\x00\x00\x9c\x27\x21\xe0\x99\x03",
			"\x00\xff\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff",
		},
	},
	.Big = {
		{"\x03\xe0\x00\x21\x04\x11\x00\x00", "\xff\xff\xff\xff\xff\xff\x00\x00"},
		{
			"\x3c\x1c\x00\x00\x27\x9c\x00\x00\x03\x99\xe0\x21",
			"\xff\xff\xff\x00\xff\xff\x00\x00\xff\xff\xff\xff",
		},
	},
}

// addiu sp, sp, imm; sw fp, imm(sp); move fp, sp
@(rodata, private = "file")
mips32_frame := [Endian][1]Prelude {
	.Little = {
		{
			"\x00\x00\xbd\x27\x0c\x00\xbe\xaf\x25\xf0\xa0\x03",
			"\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff",
		},
	},
	.Big = {
		{
			"\x27\xbd\x00\x00\xaf\xbe\x00\x0c\x03\xa0\xf0\x25",
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff",
		},
	},
}

// The same with sd
@(rodata, private = "file")
mips64_frame := [Endian][1]Prelude {
	.Little = {
		{
			"\x00\x00\xbd\x27\x00\x00\xbe\xff\x25\xf0\xa0\x03",
			"\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff\xff\xff",
		},
	},
	.Big = {
		{
			"\x27\xbd\x00\x00\xff\xbe\x00\x00\x03\xa0\xf0\x25",
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff",
		},
	},
}

// lui gp, imm; addiu gp, gp, imm; addu gp, gp, t9
@(rodata, private = "file")
micromips_starts := [Endian][1]Prelude {
	.Little = {
		{
			"\xbc\x41\x00\x00\x9c\x33\x00\x00\x3c\x03\x50\xe1",
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff",
		},
	},
	.Big = {
		{
			"\x41\xbc\x00\x00\x33\x9c\x00\x00\x03\x3c\xe1\x50",
			"\xff\xff\x00\x00\xff\xff\x00\x00\xff\xff\xff\xff",
		},
	},
}

// save imm, ra, gp
// save imm, fp, ra; addiu fp, sp, imm
@(rodata, private = "file")
nanomips_starts := [Endian][2]Prelude {
	.Little = {
		{"\xe2\x83\x04\x30", "\xff\xff\x07\xf0"},
		{"\x02\x1c\xdd\x83\x00\x80", "\x0f\xff\xff\xff\x00\xf0"},
	},
	.Big = {
		{"\x83\xe2\x30\x04", "\xff\xff\xf0\x07"},
		{"\x1c\x02\x83\xdd\x80\x00", "\xff\x0f\xff\xff\xf0\x00"},
	},
}

@(private = "file")
get_preludes :: proc "c" (analysis: ^Analysis) -> ^util.List {
	list := util.rz_list_newf(auto_cast search.rz_search_keyword_free)
	add :: proc "contextless" (list: ^util.List, preludes: []Prelude) {
		for prelude in preludes {
			length := c.int(len(prelude.bytes))
			util.rz_list_append(
				list,
				search.rz_search_keyword_new(raw_data(prelude.bytes), length, raw_data(prelude.mask), length, nil),
			)
		}
	}
	endian: Endian = .Big if analysis.big_endian != 0 else .Little
	if is_nanomips(analysis) {
		add(list, nanomips_starts[endian][:])
	} else if is_micromips(analysis) {
		add(list, micromips_starts[endian][:])
	} else {
		add(list, mips_starts[endian][:])
		add(list, mips32_frame[endian][:] if analysis.bits == 32 else mips64_frame[endian][:])
	}
	return list
}

@(export)
rz_asm_plugin_mips_cs: Asm_Plugin = {
	name          = "mips",
	desc          = "MIPS Capstone-based disassembler",
	license       = "BSD",
	arch          = "mips",
	cpus          = CPUS,
	bits          = 16 | 32 | 64,
	endian        = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	init          = capstone_init,
	fini          = capstone_fini,
	disassemble   = disassemble,
	mnemonics     = capstone_mnemonics,
	assemble      = assemble,
	get_cpu_desc  = describe_cpus,
	sw_breakpoint = get_breakpoint,
}

@(export)
rz_analysis_plugin_mips_cs: Analysis_Plugin = {
	name            = "mips",
	desc            = "Capstone MIPS analyzer",
	license         = "LGPL3",
	esil            = 1,
	arch            = "mips",
	get_reg_profile = get_register_profile,
	archinfo        = get_architecture_info,
	preludes        = get_preludes,
	bits            = 16 | 32 | 64,
	op              = mips_analyze,
	init            = mips_analysis_init,
	fini            = mips_analysis_fini,
	il_config       = mips_il_config,
}
