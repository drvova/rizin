// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the 32 bit ARM: status registers and special registers of the M-profile
package rz_arch

import "base:intrinsics"
import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

// The status registers

// Returns the fields of the status register that an MSR writes, and in spsr
// whether it is the SPSR, otherwise the CPSR. The APSR, also as a part of the
// xPSR of the M-profile, is a view of the flags and status fields of the CPSR.
// The banked and the other special registers have no fields.
@(export)
rz_arm_cs_msr_psr_fields :: proc "c" (instruction: ^cs.cs_insn, spsr: ^bool) -> Arm_Psr_Fields {
	if !util.precondition(instruction != nil && instruction.detail != nil && spsr != nil) {
		return {}
	}
	target := &instruction.detail.arm.operands[0]
	spsr^ = target.type == cs.ARM_OP_SPSR
	if target.type == cs.ARM_OP_CPSR || target.type == cs.ARM_OP_SPSR {
		// The four bits of the SPSR are below those of the CPSR
		#assert(cs.ARM_FIELD_SPSR_C == 1 && cs.ARM_FIELD_SPSR_X == 2 && cs.ARM_FIELD_SPSR_S == 4 && cs.ARM_FIELD_SPSR_F == 8)
		#assert(cs.ARM_FIELD_CPSR_C == 1 << 4 && cs.ARM_FIELD_CPSR_F == 8 << 4)
		bits := u32(target.sysop.psr_bits)
		return transmute(Arm_Psr_Fields)((bits if spsr^ else bits >> 4) & 0xf)
	}
	if target.type != cs.ARM_OP_SYSREG {
		return {}
	}
	// The plain APSR, IAPSR, EAPSR and XPSR are equal to the ones with NZCVQ
	switch target.sysop.reg.mclasssysreg {
	case cs.ARM_MCLASSSYSREG_APSR_NZCVQG, cs.ARM_MCLASSSYSREG_IAPSR_NZCVQG,
	     cs.ARM_MCLASSSYSREG_EAPSR_NZCVQG, cs.ARM_MCLASSSYSREG_XPSR_NZCVQG:
		return {.Flags, .Status}
	case cs.ARM_MCLASSSYSREG_APSR_NZCVQ, cs.ARM_MCLASSSYSREG_IAPSR_NZCVQ,
	     cs.ARM_MCLASSSYSREG_EAPSR_NZCVQ, cs.ARM_MCLASSSYSREG_XPSR_NZCVQ:
		return {.Flags}
	case cs.ARM_MCLASSSYSREG_APSR_G, cs.ARM_MCLASSSYSREG_IAPSR_G,
	     cs.ARM_MCLASSSYSREG_EAPSR_G, cs.ARM_MCLASSSYSREG_XPSR_G:
		return {.Status}
	}
	return {}
}

// Returns the APSR: the flags and GE.
@(private = "file")
apsr :: proc "contextless" () -> ^il.Pure {
	flag :: proc "contextless" (name: cstring, bit: uint) -> ^il.Pure {
		return il_ite(il_varg(name), il_u32(1 << bit), il_u32(0))
	}
	ge := il_shiftl0(il_unsigned(32, il_varg("gef")), il_un(5, 16))
	overflows := il_logor(flag("vf", 28), il_logor(flag("qf", 27), ge))
	return il_logor(flag("nf", 31), il_logor(flag("zf", 30), il_logor(flag("cf", 29), overflows)))
}

// mrs
armil32_lift_mrs :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if i.op_count < 2 || !armil32_is_target(i, 0) {
		return nil
	}
	source := &i.operands[1]
	switch source.type {
	case cs.ARM_OP_SYSREG:
		value := read_special(source.sysop.reg.mclasssysreg)
		return armil32_write(i, 0, value) if value != nil else nil
	case cs.ARM_OP_REG, cs.ARM_OP_CPSR, cs.ARM_OP_SPSR:
		switch source.reg {
		case cs.ARM_REG_SPSR:
			// The M-profile has none
			return armil32_write(i, 0, il_varg("spsr")) if !i.mclass else nil
		case cs.ARM_REG_CPSR, cs.ARM_REG_APSR:
			// The CPSR has more fields, but the IL does not
			return armil32_write(i, 0, apsr())
		}
	}
	return nil
}

// msr
armil32_lift_msr :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	target := &i.operands[0]
	if target.type == cs.ARM_OP_SYSREG && is_special(target.sysop.reg.mclasssysreg) {
		value := armil32_operand(i, 1)
		return write_special(target.sysop.reg.mclasssysreg, value) if value != nil else nil
	}
	is_spsr: bool
	fields := rz_arm_cs_msr_psr_fields(i.raw, &is_spsr)
	if (is_spsr && i.mclass) || fields == {} || (!is_spsr && fields & {.Flags, .Status} == {}) {
		// The M-profile has no SPSR, and the IL no banked registers and no other fields of the CPSR
		return nil
	}
	value := armil32_operand(i, 1)
	if value == nil {
		return nil
	}
	if !is_spsr {
		return armil32_set_psr(value, fields)
	}
	// Whole bytes: unlike the CPSR, the SPSR also takes the bits of the execution state
	mask: u32
	for field in fields {
		mask |= 0xff << (8 * u32(field))
	}
	if mask != max(u32) {
		value = il_logor(il_logand(il_varg("spsr"), il_u32(u64(~mask))), il_logand(value, il_u32(u64(mask))))
	}
	return il_setg("spsr", value)
}

// The M-profile, as Armv8-M without the Security and PACBTI extensions

@(private = "file")
CONTROL_SPSEL :: 1 << 1
// nPRIV, SPSEL and FPCA. SFPA and the bits 7:4 are of the extensions.
@(private = "file")
CONTROL_BITS :: 7

// CurrentModeIsPrivileged(): in a handler, or with nPRIV clear
@(private = "file")
is_privileged :: proc "contextless" () -> ^il.Pure {
	return il_or(il_non_zero(il_varg("ipsr")), il_inv(il_lsb(il_varg("control"))))
}

@(private = "file")
selects_psp :: proc "contextless" () -> ^il.Pure {
	return il_non_zero(il_logand(il_varg("control"), il_un(8, CONTROL_SPSEL)))
}

@(private = "file")
is_thread_mode :: proc "contextless" () -> ^il.Pure {
	return il_is_zero(il_varg("ipsr"))
}

// LookUpSP(): whether sp is the stack pointer of the process
@(private = "file")
sp_is_psp :: proc "contextless" () -> ^il.Pure {
	return il_and(is_thread_mode(), selects_psp())
}

// Whether FAULTMASK can be set, which needs an execution priority above -1: not
// in the handlers of the NMI (2) and of a HardFault (3). With FAULTMASK set the
// priority is -1 as well, but then nothing changes.
@(private = "file")
can_set_faultmask :: proc "contextless" () -> ^il.Pure {
	return il_and(il_inv(il_eq(il_varg("ipsr"), il_u32(2))), il_inv(il_eq(il_varg("ipsr"), il_u32(3))))
}

// Whether the IL has a special register other than the APSR.
@(private = "file")
is_special :: proc "contextless" (reg: cs.arm_sysreg) -> bool {
	switch reg {
	case cs.ARM_MCLASSSYSREG_IPSR, cs.ARM_MCLASSSYSREG_EPSR, cs.ARM_MCLASSSYSREG_IEPSR,
	     cs.ARM_MCLASSSYSREG_MSP, cs.ARM_MCLASSSYSREG_PSP, cs.ARM_MCLASSSYSREG_MSPLIM, cs.ARM_MCLASSSYSREG_PSPLIM,
	     cs.ARM_MCLASSSYSREG_PRIMASK, cs.ARM_MCLASSSYSREG_BASEPRI, cs.ARM_MCLASSSYSREG_BASEPRI_MAX,
	     cs.ARM_MCLASSSYSREG_FAULTMASK, cs.ARM_MCLASSSYSREG_CONTROL:
		return true
	}
	return false
}

// Returns the value of a special register, or nil if the IL does not have it.
@(private = "file")
read_special :: proc "contextless" (reg: cs.arm_sysreg) -> ^il.Pure {
	exception :: proc "contextless" () -> ^il.Pure {
		return il_logand(il_varg("ipsr"), il_u32(0x1ff))
	}
	value: ^il.Pure
	switch reg {
	// The views of the xPSR. The execution state reads as zero.
	case cs.ARM_MCLASSSYSREG_APSR, cs.ARM_MCLASSSYSREG_EAPSR:
		return apsr()
	case cs.ARM_MCLASSSYSREG_IAPSR, cs.ARM_MCLASSSYSREG_XPSR:
		return il_logor(apsr(), exception())
	case cs.ARM_MCLASSSYSREG_IPSR, cs.ARM_MCLASSSYSREG_IEPSR:
		return exception()
	case cs.ARM_MCLASSSYSREG_EPSR:
		return il_u32(0)
	case cs.ARM_MCLASSSYSREG_CONTROL:
		// This one reads in any mode
		return il_unsigned(32, il_logand(il_varg("control"), il_un(8, CONTROL_BITS)))
	case cs.ARM_MCLASSSYSREG_MSP:
		// msp is only up to date while the stack pointer of the process is in use
		value = il_ite(sp_is_psp(), il_varg("msp"), il_varg("sp"))
	case cs.ARM_MCLASSSYSREG_PSP:
		value = il_ite(sp_is_psp(), il_varg("sp"), il_varg("psp"))
	case cs.ARM_MCLASSSYSREG_MSPLIM:
		value = il_varg("msplim")
	case cs.ARM_MCLASSSYSREG_PSPLIM:
		value = il_varg("psplim")
	case cs.ARM_MCLASSSYSREG_PRIMASK:
		value = il_bool_to_bv(il_varg("primask"), 32)
	case cs.ARM_MCLASSSYSREG_BASEPRI, cs.ARM_MCLASSSYSREG_BASEPRI_MAX:
		value = il_unsigned(32, il_varg("basepri"))
	case cs.ARM_MCLASSSYSREG_FAULTMASK:
		value = il_bool_to_bv(il_varg("faultmask"), 32)
	case:
		return nil
	}
	return il_ite(is_privileged(), value, il_u32(0))
}

// Writes a special register which is_special(). Owns the value.
@(private = "file")
write_special :: proc "contextless" (reg: cs.arm_sysreg, value: ^il.Pure) -> ^il.Effect {
	effect: ^il.Effect
	switch reg {
	case cs.ARM_MCLASSSYSREG_IPSR, cs.ARM_MCLASSSYSREG_EPSR, cs.ARM_MCLASSSYSREG_IEPSR:
		// They can only be read
		il.rz_il_op_pure_free(value)
		return il_nop()
	case cs.ARM_MCLASSSYSREG_MSP:
		effect = il_seq(
			il_setg("msp", il_logand(value, il_u32(0xfffffffc))),
			il_branch(sp_is_psp(), nil, il_setg("sp", il_varg("msp"))),
		)
	case cs.ARM_MCLASSSYSREG_PSP:
		effect = il_seq(
			il_setg("psp", il_logand(value, il_u32(0xfffffffc))),
			il_branch(sp_is_psp(), il_setg("sp", il_varg("psp")), nil),
		)
	case cs.ARM_MCLASSSYSREG_MSPLIM:
		effect = il_setg("msplim", il_logand(value, il_u32(0xfffffff8)))
	case cs.ARM_MCLASSSYSREG_PSPLIM:
		effect = il_setg("psplim", il_logand(value, il_u32(0xfffffff8)))
	case cs.ARM_MCLASSSYSREG_PRIMASK:
		effect = il_setg("primask", il_lsb(value))
	case cs.ARM_MCLASSSYSREG_BASEPRI:
		effect = il_setg("basepri", il_unsigned(8, value))
	case cs.ARM_MCLASSSYSREG_BASEPRI_MAX:
		// It can only raise the masked priority. A lower value is a higher one, and 0 masks none.
		is_higher := il_ugt(il_varg("basepri"), il_unsigned(8, il_dup(value)))
		effect = il_branch(
			il_and(il_non_zero(il_unsigned(8, value)), il_or(il_is_zero(il_varg("basepri")), is_higher)),
			il_setg("basepri", il_unsigned(8, il_dup(value))),
			nil,
		)
	case cs.ARM_MCLASSSYSREG_FAULTMASK:
		effect = il_setg("faultmask", il_and(il_lsb(value), il_or(il_varg("faultmask"), can_set_faultmask())))
	case cs.ARM_MCLASSSYSREG_CONTROL:
		// A change of SPSEL in Thread mode switches the stack pointer
		selects := il_non_zero(il_logand(value, il_u32(CONTROL_SPSEL)))
		switch_sp := il_branch(
			selects_psp(),
			il_seq(il_setg("psp", il_varg("sp")), il_setg("sp", il_varg("msp"))),
			il_seq(il_setg("msp", il_varg("sp")), il_setg("sp", il_varg("psp"))),
		)
		kept := il_logand(il_varg("control"), il_un(8, 0xff &~ CONTROL_BITS))
		written := il_logand(il_unsigned(8, il_dup(value)), il_un(8, CONTROL_BITS))
		effect = il_seq(
			il_branch(il_and(is_thread_mode(), il_xor(selects_psp(), selects)), switch_sp, nil),
			il_setg("control", il_logor(kept, written)),
		)
	}
	return il_branch(is_privileged(), effect, nil)
}

// cpsie, cpsid
armil32_lift_cps :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if i.cps_mode != cs.ARM_CPSMODE_IE && i.cps_mode != cs.ARM_CPSMODE_ID {
		return nil
	}
	if i.cps_flag == cs.ARM_CPSFLAG_INVALID || i.cps_flag == cs.ARM_CPSFLAG_NONE || i.op_count > 0 {
		// Without flags it is unpredictable, and a new mode needs the banked registers
		return nil
	}
	if !i.mclass {
		// Of the CPSR it only writes the bits A, I and F, which the IL does not have
		return il_nop()
	}
	if i.raw.size != 2 || i.cps_flag & cs.ARM_CPSFLAG_A != 0 {
		// The M-profile only has the encoding of 16 bits, with I and F
		return nil
	}
	disables := i.cps_mode == cs.ARM_CPSMODE_ID
	primask, faultmask, both: ^il.Effect
	if i.cps_flag & cs.ARM_CPSFLAG_I != 0 {
		primask = il_setg("primask", il_true() if disables else il_false())
	}
	if i.cps_flag & cs.ARM_CPSFLAG_F != 0 {
		if disables {
			faultmask = il_branch(can_set_faultmask(), il_setg("faultmask", il_true()), nil)
		} else {
			faultmask = il_setg("faultmask", il_false())
		}
	}
	if primask != nil && faultmask != nil {
		both = il_seq(primask, faultmask)
	} else {
		both = primask if primask != nil else faultmask
	}
	return il_branch(is_privileged(), both, nil)
}
