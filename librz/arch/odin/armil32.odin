// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts the instructions of the 32 bit ARM, in ARM and in Thumb, to RzIL
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"

// The registers of the RzIL VM, and nil as the end of the list
@(rodata, private = "file")
REGISTERS := [56]cstring {
	0  = "lr",
	1  = "sp",
	2  = "qf",
	3  = "vf",
	4  = "cf",
	5  = "zf",
	6  = "nf",
	7  = "gef",
	8  = "fpscr",
	9  = "spsr",
	10 = "r0",
	11 = "r1",
	12 = "r2",
	13 = "r3",
	14 = "r4",
	15 = "r5",
	16 = "r6",
	17 = "r7",
	18 = "r8",
	19 = "r9",
	20 = "r10",
	21 = "r11",
	22 = "r12",
	23 = "d0",
	24 = "d1",
	25 = "d2",
	26 = "d3",
	27 = "d4",
	28 = "d5",
	29 = "d6",
	30 = "d7",
	31 = "d8",
	32 = "d9",
	33 = "d10",
	34 = "d11",
	35 = "d12",
	36 = "d13",
	37 = "d14",
	38 = "d15",
	39 = "d16",
	40 = "d17",
	41 = "d18",
	42 = "d19",
	43 = "d20",
	44 = "d21",
	45 = "d22",
	46 = "d23",
	47 = "d24",
	48 = "d25",
	49 = "d26",
	50 = "d27",
	51 = "d28",
	52 = "d29",
	53 = "d30",
	54 = "d31",
}

// The ones of the M-profile, which has no SPSR but special registers
@(rodata, private = "file")
M_PROFILE_REGISTERS := [64]cstring {
	0  = "lr",
	1  = "sp",
	2  = "qf",
	3  = "vf",
	4  = "cf",
	5  = "zf",
	6  = "nf",
	7  = "gef",
	8  = "fpscr",
	9  = "r0",
	10 = "r1",
	11 = "r2",
	12 = "r3",
	13 = "r4",
	14 = "r5",
	15 = "r6",
	16 = "r7",
	17 = "r8",
	18 = "r9",
	19 = "r10",
	20 = "r11",
	21 = "r12",
	22 = "d0",
	23 = "d1",
	24 = "d2",
	25 = "d3",
	26 = "d4",
	27 = "d5",
	28 = "d6",
	29 = "d7",
	30 = "d8",
	31 = "d9",
	32 = "d10",
	33 = "d11",
	34 = "d12",
	35 = "d13",
	36 = "d14",
	37 = "d15",
	38 = "d16",
	39 = "d17",
	40 = "d18",
	41 = "d19",
	42 = "d20",
	43 = "d21",
	44 = "d22",
	45 = "d23",
	46 = "d24",
	47 = "d25",
	48 = "d26",
	49 = "d27",
	50 = "d28",
	51 = "d29",
	52 = "d30",
	53 = "d31",
	54 = "msp",
	55 = "psp",
	56 = "msplim",
	57 = "psplim",
	58 = "ipsr",
	59 = "primask",
	60 = "basepri",
	61 = "faultmask",
	62 = "control",
}

// The system calls, which have no effect in the VM
@(rodata, private = "file")
LABELS := [?]cstring{"svc", "hvc"}

@(private = "file")
ignore_label :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
}

// Returns nil if there is not enough memory.
@(export)
rz_arm_cs_32_il_config :: proc "c" (big_endian, mclass: c.bool) -> ^Analysis_IL_Config {
	config := rz_analysis_il_config_new(32, big_endian, 32)
	if config == nil {
		return nil
	}
	config.reg_bindings = raw_data(M_PROFILE_REGISTERS[:]) if mclass else raw_data(REGISTERS[:])
	for name in LABELS {
		label := il.rz_il_effect_label_new(name, .Syscall)
		if label == nil {
			rz_analysis_il_config_free(config)
			return nil
		}
		label.target.hook = rawptr(ignore_label)
		rz_analysis_il_config_add_label(config, label)
	}
	return config
}

// Returns the condition of an instruction, or nil if it is always executed.
@(private = "file")
condition :: proc "contextless" (code: cs.ARMCC_CondCodes) -> ^il.Pure {
	is_less :: proc "contextless" () -> ^il.Pure {
		return il_xor(il_varg("nf"), il_varg("vf"))
	}
	switch code {
	case cs.ARMCC_EQ:
		return il_varg("zf")
	case cs.ARMCC_NE:
		return il_inv(il_varg("zf"))
	case cs.ARMCC_HS:
		return il_varg("cf")
	case cs.ARMCC_LO:
		return il_inv(il_varg("cf"))
	case cs.ARMCC_MI:
		return il_varg("nf")
	case cs.ARMCC_PL:
		return il_inv(il_varg("nf"))
	case cs.ARMCC_VS:
		return il_varg("vf")
	case cs.ARMCC_VC:
		return il_inv(il_varg("vf"))
	case cs.ARMCC_HI:
		return il_and(il_varg("cf"), il_inv(il_varg("zf")))
	case cs.ARMCC_LS:
		return il_or(il_inv(il_varg("cf")), il_varg("zf"))
	case cs.ARMCC_GE:
		return il_inv(is_less())
	case cs.ARMCC_LT:
		return is_less()
	case cs.ARMCC_GT:
		return il_and(il_inv(il_varg("zf")), il_inv(is_less()))
	case cs.ARMCC_LE:
		return il_or(il_varg("zf"), is_less())
	}
	return nil
}

// Lifts an instruction with its condition. Returns nil if it has no IL. The
// instruction must have details.
@(export)
rz_arm_cs_32_il :: proc "c" (handle: ^cs.csh, instruction: ^cs.cs_insn, thumb, mclass: c.bool) -> ^il.Effect {
	if instruction.id == cs.ARM_INS_IT {
		// IT is no branch. The analysis plugin gives its condition to the instructions after it.
		return il_nop()
	}
	if instruction.detail.arm.vcc != cs.ARMVCC_None {
		// Predicated by a VPT block, whose state is not in the IL
		return nil
	}
	i := armil32_new_instruction(instruction, thumb, mclass)
	effect := lift(&i)
	if effect == nil {
		return nil
	}
	holds := condition(i.cc)
	return il_branch(holds, effect, nil) if holds != nil else effect
}

// Lifts an instruction without its condition. These have no IL:
// - bkpt, hlt, udf, dcps1, dcps2, dcps3: exceptions and debug states
// - eret, smc, srs: exceptions and modes, which the IL does not have
// - clrex: the local monitor
// - crc32, crc32c and the instructions of coprocessors
// - csdb, esb, pssbb, sb, ssbb, sev, sevl, wfe, wfi: synchronization and events
// - setend, setpan: the endianness of the IL is fixed
@(private = "file")
lift :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	switch i.raw.id {
	case cs.ARM_INS_DBG, cs.ARM_INS_HINT, cs.ARM_INS_PLD, cs.ARM_INS_PLDW, cs.ARM_INS_PLI, cs.ARM_INS_DMB,
	     cs.ARM_INS_DSB, cs.ARM_INS_ISB:
		return il_nop()
	case cs.ARM_INS_SVC:
		return il_goto("svc")
	case cs.ARM_INS_HVC:
		return il_goto("hvc")

	// Branches, loads and stores
	case cs.ARM_INS_B:
		return armil32_lift_branch(i)
	case cs.ARM_INS_BX, cs.ARM_INS_BXJ:
		return armil32_lift_branch_exchange(i)
	case cs.ARM_INS_BL, cs.ARM_INS_BLX:
		return armil32_lift_branch_link(i)
	case cs.ARM_INS_CBZ, cs.ARM_INS_CBNZ:
		return armil32_lift_compare_branch(i)
	case cs.ARM_INS_TBB, cs.ARM_INS_TBH:
		return armil32_lift_table_branch(i)
	case cs.ARM_INS_RFEDA, cs.ARM_INS_RFEDB, cs.ARM_INS_RFEIA, cs.ARM_INS_RFEIB:
		return armil32_lift_exception_return(i)
	case cs.ARM_INS_LDR, cs.ARM_INS_LDREX, cs.ARM_INS_LDRB, cs.ARM_INS_LDRH, cs.ARM_INS_LDRT,
	     cs.ARM_INS_LDRBT, cs.ARM_INS_LDRHT, cs.ARM_INS_LDA, cs.ARM_INS_LDAB, cs.ARM_INS_LDAH,
	     cs.ARM_INS_LDAEX, cs.ARM_INS_LDAEXB, cs.ARM_INS_LDAEXH, cs.ARM_INS_LDRD, cs.ARM_INS_LDREXD,
	     cs.ARM_INS_LDRSB, cs.ARM_INS_LDRSBT, cs.ARM_INS_LDRSH, cs.ARM_INS_LDRSHT:
		return armil32_lift_load(i)
	case cs.ARM_INS_STR, cs.ARM_INS_STRB, cs.ARM_INS_STRH, cs.ARM_INS_STRT, cs.ARM_INS_STRBT,
	     cs.ARM_INS_STRHT, cs.ARM_INS_STL, cs.ARM_INS_STLB, cs.ARM_INS_STLH, cs.ARM_INS_STRD:
		return armil32_lift_store(i)
	case cs.ARM_INS_STREX, cs.ARM_INS_STREXB, cs.ARM_INS_STREXD, cs.ARM_INS_STREXH, cs.ARM_INS_STLEX,
	     cs.ARM_INS_STLEXB, cs.ARM_INS_STLEXD, cs.ARM_INS_STLEXH:
		return armil32_lift_store_exclusive(i)
	case cs.ARM_INS_STM, cs.ARM_INS_STMDA, cs.ARM_INS_STMDB, cs.ARM_INS_STMIB, cs.ARM_INS_PUSH,
	     cs.ARM_INS_VSTMIA, cs.ARM_INS_VSTMDB:
		return armil32_lift_store_multiple(i)
	case cs.ARM_INS_LDM, cs.ARM_INS_LDMDA, cs.ARM_INS_LDMDB, cs.ARM_INS_LDMIB, cs.ARM_INS_POP,
	     cs.ARM_INS_VLDMIA, cs.ARM_INS_VLDMDB:
		return armil32_lift_load_multiple(i)

	// Data
	case cs.ARM_INS_MOV, cs.ARM_INS_MOVS, cs.ARM_INS_MOVW, cs.ARM_INS_MVN, cs.ARM_INS_LSL, cs.ARM_INS_LSR,
	     cs.ARM_INS_ASR, cs.ARM_INS_ROR, cs.ARM_INS_RRX:
		return armil32_lift_move(i)
	case cs.ARM_INS_MOVT:
		return armil32_lift_movt(i)
	case cs.ARM_INS_ADR:
		return armil32_lift_adr(i)
	case cs.ARM_INS_ADD, cs.ARM_INS_ADDW, cs.ARM_INS_ADC, cs.ARM_INS_SUB, cs.ARM_INS_SUBW, cs.ARM_INS_RSB,
	     cs.ARM_INS_RSC, cs.ARM_INS_SBC:
		return armil32_lift_add_sub(i)
	case cs.ARM_INS_CMP, cs.ARM_INS_CMN:
		return armil32_lift_compare(i)
	case cs.ARM_INS_AND, cs.ARM_INS_ORR, cs.ARM_INS_ORN, cs.ARM_INS_EOR, cs.ARM_INS_BIC:
		return armil32_lift_bitwise(i)
	case cs.ARM_INS_TST, cs.ARM_INS_TEQ:
		return armil32_lift_test(i)
	case cs.ARM_INS_UXTB, cs.ARM_INS_UXTAB, cs.ARM_INS_UXTH, cs.ARM_INS_UXTAH, cs.ARM_INS_SXTB,
	     cs.ARM_INS_SXTAB, cs.ARM_INS_SXTH, cs.ARM_INS_SXTAH:
		return armil32_lift_extend(i)
	case cs.ARM_INS_UXTB16, cs.ARM_INS_UXTAB16, cs.ARM_INS_SXTB16, cs.ARM_INS_SXTAB16:
		return armil32_lift_extend_halves(i)
	case cs.ARM_INS_PKHBT, cs.ARM_INS_PKHTB:
		return armil32_lift_pack(i)
	case cs.ARM_INS_CLZ:
		return armil32_lift_clz(i)
	case cs.ARM_INS_RBIT:
		return armil32_lift_rbit(i)
	case cs.ARM_INS_REV, cs.ARM_INS_REV16, cs.ARM_INS_REVSH:
		return armil32_lift_reverse_bytes(i)
	case cs.ARM_INS_BFC:
		return armil32_lift_bfc(i)
	case cs.ARM_INS_BFI:
		return armil32_lift_bfi(i)
	case cs.ARM_INS_SBFX, cs.ARM_INS_UBFX:
		return armil32_lift_extract(i)
	case cs.ARM_INS_SEL:
		return armil32_lift_sel(i)

	// Multiplications and divisions
	case cs.ARM_INS_MUL:
		return armil32_lift_mul(i)
	case cs.ARM_INS_MLA, cs.ARM_INS_MLS:
		return armil32_lift_mla(i)
	case cs.ARM_INS_SDIV, cs.ARM_INS_UDIV:
		return armil32_lift_divide(i)
	case cs.ARM_INS_UMULL, cs.ARM_INS_UMAAL:
		return armil32_lift_umull(i)
	case cs.ARM_INS_SMLABB, cs.ARM_INS_SMLABT, cs.ARM_INS_SMLATB, cs.ARM_INS_SMLATT, cs.ARM_INS_SMLAD,
	     cs.ARM_INS_SMLADX, cs.ARM_INS_SMLSD, cs.ARM_INS_SMLSDX:
		return armil32_lift_smla(i)
	case cs.ARM_INS_SMULBB, cs.ARM_INS_SMULBT, cs.ARM_INS_SMULTB, cs.ARM_INS_SMULTT, cs.ARM_INS_SMUAD,
	     cs.ARM_INS_SMUADX, cs.ARM_INS_SMUSD, cs.ARM_INS_SMUSDX:
		return armil32_lift_smul(i)
	case cs.ARM_INS_SMLAL, cs.ARM_INS_SMLALBB, cs.ARM_INS_SMLALBT, cs.ARM_INS_SMLALTB, cs.ARM_INS_SMLALTT,
	     cs.ARM_INS_SMLALD, cs.ARM_INS_SMLALDX, cs.ARM_INS_SMLSLD, cs.ARM_INS_SMLSLDX, cs.ARM_INS_UMLAL:
		return armil32_lift_mlal(i)
	case cs.ARM_INS_SMLAWB, cs.ARM_INS_SMLAWT:
		return armil32_lift_smlaw(i)
	case cs.ARM_INS_SMMUL, cs.ARM_INS_SMMULR, cs.ARM_INS_SMMLA, cs.ARM_INS_SMMLAR, cs.ARM_INS_SMMLS,
	     cs.ARM_INS_SMMLSR:
		return armil32_lift_smmul(i)

	// Saturation and parallel arithmetic
	case cs.ARM_INS_SSAT, cs.ARM_INS_USAT:
		return armil32_lift_saturate(i)
	case cs.ARM_INS_SSAT16, cs.ARM_INS_USAT16:
		return armil32_lift_saturate_halves(i)
	case cs.ARM_INS_QADD, cs.ARM_INS_QSUB, cs.ARM_INS_QDADD, cs.ARM_INS_QDSUB:
		return armil32_lift_qadd(i)
	case cs.ARM_INS_QADD16, cs.ARM_INS_QSUB16, cs.ARM_INS_QASX, cs.ARM_INS_QSAX, cs.ARM_INS_UQADD16,
	     cs.ARM_INS_UQSUB16, cs.ARM_INS_UQASX, cs.ARM_INS_UQSAX:
		return armil32_lift_saturating_halves(i)
	case cs.ARM_INS_QADD8, cs.ARM_INS_QSUB8, cs.ARM_INS_UQADD8, cs.ARM_INS_UQSUB8:
		return armil32_lift_saturating_bytes(i)
	case cs.ARM_INS_SADD16, cs.ARM_INS_SSUB16, cs.ARM_INS_SASX, cs.ARM_INS_SSAX, cs.ARM_INS_UADD16,
	     cs.ARM_INS_USUB16, cs.ARM_INS_UASX, cs.ARM_INS_USAX, cs.ARM_INS_SHADD16, cs.ARM_INS_SHSUB16,
	     cs.ARM_INS_SHASX, cs.ARM_INS_SHSAX, cs.ARM_INS_UHADD16, cs.ARM_INS_UHSUB16, cs.ARM_INS_UHASX,
	     cs.ARM_INS_UHSAX:
		return armil32_lift_parallel_halves(i)
	case cs.ARM_INS_SADD8, cs.ARM_INS_SSUB8, cs.ARM_INS_UADD8, cs.ARM_INS_USUB8, cs.ARM_INS_SHADD8,
	     cs.ARM_INS_SHSUB8, cs.ARM_INS_UHADD8, cs.ARM_INS_UHSUB8:
		return armil32_lift_parallel_bytes(i)
	case cs.ARM_INS_USAD8, cs.ARM_INS_USADA8:
		return armil32_lift_usad8(i)

	// Special registers
	case cs.ARM_INS_MRS:
		return armil32_lift_mrs(i)
	case cs.ARM_INS_MSR:
		return armil32_lift_msr(i)
	case cs.ARM_INS_CPS:
		return armil32_lift_cps(i)

	// VFP and Advanced SIMD
	case cs.ARM_INS_VLDR:
		return armil32_lift_vldr(i)
	case cs.ARM_INS_VSTR:
		return armil32_lift_vstr(i)
	case cs.ARM_INS_VLD1, cs.ARM_INS_VLD2, cs.ARM_INS_VLD3, cs.ARM_INS_VLD4:
		return armil32_lift_vload(i)
	case cs.ARM_INS_VST1, cs.ARM_INS_VST2, cs.ARM_INS_VST3, cs.ARM_INS_VST4:
		return armil32_lift_vstore(i)
	case cs.ARM_INS_VMOV, cs.ARM_INS_VMVN:
		return armil32_lift_vmov(i)
	case cs.ARM_INS_VMOVX:
		return armil32_lift_vmovx(i)
	case cs.ARM_INS_VMOVL, cs.ARM_INS_VMOVN:
		return armil32_lift_vmovl(i)
	case cs.ARM_INS_VDUP:
		return armil32_lift_vdup(i)
	case cs.ARM_INS_VEXT:
		return armil32_lift_vext(i)
	case cs.ARM_INS_VZIP, cs.ARM_INS_VUZP, cs.ARM_INS_VSWP:
		return armil32_lift_vpermute(i)
	case cs.ARM_INS_VAND, cs.ARM_INS_VBIC, cs.ARM_INS_VORR, cs.ARM_INS_VORN, cs.ARM_INS_VEOR:
		return armil32_lift_vbitwise(i)
	case cs.ARM_INS_VBIT, cs.ARM_INS_VBIF, cs.ARM_INS_VBSL:
		return armil32_lift_vselect(i)
	case cs.ARM_INS_VTST:
		return armil32_lift_vtst(i)
	case cs.ARM_INS_VADD, cs.ARM_INS_VSUB, cs.ARM_INS_VMUL:
		return armil32_lift_varith(i)
	case cs.ARM_INS_VABS:
		return armil32_lift_vabs(i)
	case cs.ARM_INS_VCEQ, cs.ARM_INS_VCGE, cs.ARM_INS_VCGT, cs.ARM_INS_VCLE, cs.ARM_INS_VCLT,
	     cs.ARM_INS_VACGE, cs.ARM_INS_VACGT:
		return armil32_lift_vcompare(i)
	case cs.ARM_INS_VCMP:
		return armil32_lift_vcmp(i)
	case cs.ARM_INS_VCVT, cs.ARM_INS_VCVTB, cs.ARM_INS_VCVTR, cs.ARM_INS_VCVTT:
		return armil32_lift_vcvt(i)
	case cs.ARM_INS_VMRS:
		return armil32_lift_vmrs(i)
	case cs.ARM_INS_VMSR:
		return armil32_lift_vmsr(i)
	}
	return nil
}
