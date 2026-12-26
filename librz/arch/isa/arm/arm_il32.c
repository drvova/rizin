// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_util/rz_assert.h>

#if CC_SUPPORTS_W_ENUM_COMPARE
#pragma GCC diagnostic ignored "-Wenum-compare"
#endif

#ifdef CC_SUPPORTS_W_ENUM_CONVERION
#pragma GCC diagnostic ignored "-Wenum-conversion"
#endif

#define CAPSTONE_AARCH64_COMPAT_HEADER
#include <capstone/capstone.h>

#include "arm_cs.h"
#include "arm_accessors32.h"

#include <rz_il/rz_il_opbuilder_begin.h>

#include "arm_il_common.inc"

/**
 * \brief Tests if the instruction is part of the given group.
 *
 * \param insn The instruction to test.
 * \param group The group to test for.
 * \return true The instruction is part of the group.
 * \return false The instruction is not part of the group.
 */
RZ_IPI bool rz_arm_cs_is_group_member(RZ_NONNULL const cs_insn *insn, arm_insn_group group) {
	rz_return_val_if_fail(insn && insn->detail, false);
	uint32_t i = 0;
	arm_insn_group group_it = insn->detail->groups[i];
	while (group_it) {
		if (group_it == group) {
			return true;
		}
		group_it = insn->detail->groups[++i];
	}
	return false;
}

/**
 * \brief Combine the c, x, s and f fields of an MSR into RzArmPsrField bits
 */
static ut32 psr_fields(bool c, bool x, bool s, bool f) {
	return (c ? RZ_ARM_PSR_FIELD_C : 0) | (x ? RZ_ARM_PSR_FIELD_X : 0) | (s ? RZ_ARM_PSR_FIELD_S : 0) | (f ? RZ_ARM_PSR_FIELD_F : 0);
}

/**
 * \brief Get the fields of the CPSR or of the SPSR that an MSR writes.
 *
 * APSR, also as the part of the M-profile xPSR, is a view of the f and s
 * fields of the CPSR. The banked and the other special registers get no
 * fields.
 *
 * \param insn The MSR
 * \param spsr Set to whether the fields are of the SPSR
 * \return The written fields, a combination of RzArmPsrField
 */
RZ_IPI ut32 rz_arm_cs_msr_psr_fields(RZ_NONNULL const cs_insn *insn, RZ_NONNULL RZ_OUT bool *spsr) {
	rz_return_val_if_fail(insn && insn->detail && spsr, 0);
	const cs_arm_op *dst = &INSOP(0);
	*spsr = false;
#if CS_NEXT_VERSION >= 6
	if (dst->type == ARM_OP_CPSR || dst->type == ARM_OP_SPSR) {
		ut32 bits = dst->sysop.psr_bits;
		*spsr = dst->type == ARM_OP_SPSR;
		return *spsr
			? psr_fields(bits & ARM_FIELD_SPSR_C, bits & ARM_FIELD_SPSR_X, bits & ARM_FIELD_SPSR_S, bits & ARM_FIELD_SPSR_F)
			: psr_fields(bits & ARM_FIELD_CPSR_C, bits & ARM_FIELD_CPSR_X, bits & ARM_FIELD_CPSR_S, bits & ARM_FIELD_CPSR_F);
	}
	if (dst->type != ARM_OP_SYSREG) {
		return 0;
	}
	// The plain APSR, IAPSR, EAPSR and XPSR equal their _NZCVQ forms
	switch (dst->sysop.reg.mclasssysreg) {
	case ARM_MCLASSSYSREG_APSR_NZCVQG:
	case ARM_MCLASSSYSREG_IAPSR_NZCVQG:
	case ARM_MCLASSSYSREG_EAPSR_NZCVQG:
	case ARM_MCLASSSYSREG_XPSR_NZCVQG:
		return RZ_ARM_PSR_FIELD_F | RZ_ARM_PSR_FIELD_S;
	case ARM_MCLASSSYSREG_APSR_NZCVQ:
	case ARM_MCLASSSYSREG_IAPSR_NZCVQ:
	case ARM_MCLASSSYSREG_EAPSR_NZCVQ:
	case ARM_MCLASSSYSREG_XPSR_NZCVQ:
		return RZ_ARM_PSR_FIELD_F;
	case ARM_MCLASSSYSREG_APSR_G:
	case ARM_MCLASSSYSREG_IAPSR_G:
	case ARM_MCLASSSYSREG_EAPSR_G:
	case ARM_MCLASSSYSREG_XPSR_G:
		return RZ_ARM_PSR_FIELD_S;
	default:
		return 0;
	}
#else
	if (dst->type != ARM_OP_SYSREG) {
		return 0;
	}
	switch (dst->reg) {
	case ARM_SYSREG_APSR_NZCVQG:
	case ARM_SYSREG_IAPSR_NZCVQG:
	case ARM_SYSREG_EAPSR_NZCVQG:
	case ARM_SYSREG_XPSR_NZCVQG:
		return RZ_ARM_PSR_FIELD_F | RZ_ARM_PSR_FIELD_S;
	case ARM_SYSREG_APSR:
	case ARM_SYSREG_APSR_NZCVQ:
	case ARM_SYSREG_IAPSR:
	case ARM_SYSREG_IAPSR_NZCVQ:
	case ARM_SYSREG_EAPSR:
	case ARM_SYSREG_EAPSR_NZCVQ:
	case ARM_SYSREG_XPSR:
	case ARM_SYSREG_XPSR_NZCVQ:
		return RZ_ARM_PSR_FIELD_F;
	case ARM_SYSREG_APSR_G:
	case ARM_SYSREG_IAPSR_G:
	case ARM_SYSREG_EAPSR_G:
	case ARM_SYSREG_XPSR_G:
		return RZ_ARM_PSR_FIELD_S;
	default:
		break;
	}
	if (dst->reg >= ARM_SYSREG_APSR) {
		// From APSR up the values are register ids, below them OR-combined
		// CPSR or SPSR fields
		return 0;
	}
	*spsr = dst->reg & (ARM_SYSREG_SPSR_C | ARM_SYSREG_SPSR_X | ARM_SYSREG_SPSR_S | ARM_SYSREG_SPSR_F);
	return *spsr
		? psr_fields(dst->reg & ARM_SYSREG_SPSR_C, dst->reg & ARM_SYSREG_SPSR_X, dst->reg & ARM_SYSREG_SPSR_S, dst->reg & ARM_SYSREG_SPSR_F)
		: psr_fields(dst->reg & ARM_SYSREG_CPSR_C, dst->reg & ARM_SYSREG_CPSR_X, dst->reg & ARM_SYSREG_CPSR_S, dst->reg & ARM_SYSREG_CPSR_F);
#endif
}

/**
 * All regs available as global IL variables
 */
static const char *regs_bound_32[] = {
	"lr", "sp",
	"qf", "vf", "cf", "zf", "nf", "gef",
	"fpscr", "spsr",
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
	"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
	"d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31",
	NULL
};

/**
 * All regs available as global IL variables on the M-profile
 */
static const char *regs_bound_32_mclass[] = {
	"lr", "sp",
	"qf", "vf", "cf", "zf", "nf", "gef",
	"fpscr",
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
	"d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",
	"d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31",
	"msp", "psp", "msplim", "psplim", "ipsr",
	"primask", "basepri", "faultmask", "control",
	NULL
};

/**
 * Variable name for a register given by cs
 */
static const char *reg_var_name(arm_reg reg) {
	switch (reg) {
	case ARM_REG_LR: return "lr";
	case ARM_REG_SP: return "sp";
	case ARM_REG_D0: return "d0";
	case ARM_REG_D1: return "d1";
	case ARM_REG_D2: return "d2";
	case ARM_REG_D3: return "d3";
	case ARM_REG_D4: return "d4";
	case ARM_REG_D5: return "d5";
	case ARM_REG_D6: return "d6";
	case ARM_REG_D7: return "d7";
	case ARM_REG_D8: return "d8";
	case ARM_REG_D9: return "d9";
	case ARM_REG_D10: return "d10";
	case ARM_REG_D11: return "d11";
	case ARM_REG_D12: return "d12";
	case ARM_REG_D13: return "d13";
	case ARM_REG_D14: return "d14";
	case ARM_REG_D15: return "d15";
	case ARM_REG_D16: return "d16";
	case ARM_REG_D17: return "d17";
	case ARM_REG_D18: return "d18";
	case ARM_REG_D19: return "d19";
	case ARM_REG_D20: return "d20";
	case ARM_REG_D21: return "d21";
	case ARM_REG_D22: return "d22";
	case ARM_REG_D23: return "d23";
	case ARM_REG_D24: return "d24";
	case ARM_REG_D25: return "d25";
	case ARM_REG_D26: return "d26";
	case ARM_REG_D27: return "d27";
	case ARM_REG_D28: return "d28";
	case ARM_REG_D29: return "d29";
	case ARM_REG_D30: return "d30";
	case ARM_REG_D31: return "d31";
	case ARM_REG_R0: return "r0";
	case ARM_REG_R1: return "r1";
	case ARM_REG_R2: return "r2";
	case ARM_REG_R3: return "r3";
	case ARM_REG_R4: return "r4";
	case ARM_REG_R5: return "r5";
	case ARM_REG_R6: return "r6";
	case ARM_REG_R7: return "r7";
	case ARM_REG_R8: return "r8";
	case ARM_REG_R9: return "r9";
	case ARM_REG_R10: return "r10";
	case ARM_REG_R11: return "r11";
	case ARM_REG_R12: return "r12";
	default: return NULL;
	}
}

static ut32 reg_bits(arm_reg reg) {
	if (reg >= ARM_REG_D0 && reg <= ARM_REG_D31) {
		return 64;
	}
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		return 128;
	}
	return 32;
}

static bool is_vec_signed(arm_vectordata_type vec_type) {
	switch (vec_type) {
	case ARM_VECTORDATA_S8:
	case ARM_VECTORDATA_S16:
	case ARM_VECTORDATA_S32:
	case ARM_VECTORDATA_S64:
	case ARM_VECTORDATA_I8:
	case ARM_VECTORDATA_I16:
	case ARM_VECTORDATA_I32:
	case ARM_VECTORDATA_I64:
#if CS_VERSION_MAJOR > 4
	case ARM_VECTORDATA_F16:
	case ARM_VECTORDATA_F32:
	case ARM_VECTORDATA_F64:
#endif
		return true;
	case ARM_VECTORDATA_U8:
	case ARM_VECTORDATA_U16:
	case ARM_VECTORDATA_U32:
	case ARM_VECTORDATA_U64:
		return false;
	default:
		rz_warn_if_reached();
		return 0;
	}
}

static bool is_core_reg(arm_reg reg) {
	if (reg >= ARM_REG_S0 && reg <= ARM_REG_S31) {
		return false;
	}
	if (reg >= ARM_REG_D0 && reg <= ARM_REG_D31) {
		return false;
	}
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		return false;
	}
	return true;
}

static bool is_single_reg(arm_reg reg) {
	return reg >= ARM_REG_S0 && reg <= ARM_REG_S31;
}

/**
 * \brief Whether write_reg() writes \p reg: the IL has a variable of it, or of the D registers that it is a part of or consists of
 */
static bool is_writable_reg(arm_reg reg) {
	return !is_core_reg(reg) || reg_var_name(reg);
}

/**
 * IL to read the given capstone reg
 */
static RzILOpBitVector *read_reg(ut64 pc, arm_reg reg) {
	if (reg == ARM_REG_PC) {
		return U32(pc);
	}
	if (reg >= ARM_REG_S0 && reg <= ARM_REG_S31) {
		ut32 idx = reg - ARM_REG_S0;
		RzILOpBitVector *var = VARG(reg_var_name(ARM_REG_D0 + idx / 2));
		return UNSIGNED(32, idx % 2 ? SHIFTR0(var, UN(7, 32)) : var);
	}
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		ut32 low_dr_idx = (reg - ARM_REG_Q0) << 1;
		ut32 high_dr_idx = low_dr_idx + 1;
		RzILOpBitVector *low_var = VARG(reg_var_name(ARM_REG_D0 + low_dr_idx));
		RzILOpBitVector *high_var = VARG(reg_var_name(ARM_REG_D0 + high_dr_idx));
		return APPEND(high_var, low_var);
	}

	const char *var = reg_var_name(reg);
	return var ? VARG(var) : NULL;
}

/**
 * Return IL of bitvector store in register lane
 * The length of such bitv is `data_size`
 */
static RzILOpBitVector *read_reg_lane(arm_reg reg, ut32 lane, ut32 data_size) {
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		ut32 lanes = 64 / data_size;
		reg = ARM_REG_D0 + (reg - ARM_REG_Q0) * 2 + lane / lanes;
		lane %= lanes;
	}
	RzILOpBitVector *val = read_reg(0, reg);
	if (!val || data_size == reg_bits(reg)) {
		return val;
	}
	return UNSIGNED(data_size, lane ? SHIFTR0(val, UN(6, lane * data_size)) : val);
}

/**
 * Return the data width of given data type, 0 if it has none
 * note: Those data_type which contains 2 type (F16.F64, F32.F16)
 * is out of the scope of this function
 */
static inline ut32 arm_data_width(arm_vectordata_type vec_type) {
	switch (vec_type) {
	case ARM_VECTORDATA_I32:
	case ARM_VECTORDATA_U32:
	case ARM_VECTORDATA_S32:
#if CS_VERSION_MAJOR > 4
	case ARM_VECTORDATA_F32:
#endif
#if CS_VERSION_MAJOR > 5
	case ARM_VECTORDATA_P16: // 16x16 over 32 bits
#endif
		return 32;
	case ARM_VECTORDATA_I8:
	case ARM_VECTORDATA_U8:
	case ARM_VECTORDATA_S8:
		return 8;
	case ARM_VECTORDATA_I16:
#if CS_VERSION_MAJOR > 4
	case ARM_VECTORDATA_F16:
#endif
	case ARM_VECTORDATA_S16:
	case ARM_VECTORDATA_U16:
#if CS_VERSION_MAJOR > 5
	case ARM_VECTORDATA_P8: // 8x8 over 16 bits
#endif
		return 16;
	case ARM_VECTORDATA_I64:
#if CS_VERSION_MAJOR > 4
	case ARM_VECTORDATA_F64:
#endif
	case ARM_VECTORDATA_U64:
	case ARM_VECTORDATA_S64:
		return 64;
	default:
		return 0;
	}
}

static inline RzFloatFormat dt2fmt(arm_vectordata_type type) {
	switch (type) {
#if CS_API_MAJOR > 4
	case ARM_VECTORDATA_F16:
		return RZ_FLOAT_IEEE754_BIN_16;
#endif
	case ARM_VECTORDATA_F32:
		return RZ_FLOAT_IEEE754_BIN_32;
	case ARM_VECTORDATA_F64:
		return RZ_FLOAT_IEEE754_BIN_64;
	default:
		return RZ_FLOAT_UNK;
	}
}

static bool is_polynomial(arm_vectordata_type type) {
#if CS_VERSION_MAJOR > 5
	return type == ARM_VECTORDATA_P8 || type == ARM_VECTORDATA_P16;
#else
	return false;
#endif
}

#define PC(addr, is_thumb)      (addr + (is_thumb ? 4 : 8))
#define PCALIGN(addr, is_thumb) (PC(addr, is_thumb) & ~3ul)
#define REG_VAL(id)             read_reg(PC(insn->address, is_thumb), id)
#define REG(n)                  REG_VAL(REGID(n))
#define MEMBASE(x)              REG_VAL(insn->detail->arm.operands[x].mem.base)
#define MEMINDEX(x)             REG_VAL(insn->detail->arm.operands[x].mem.index)
#define DT_WIDTH(insn)          arm_data_width(insn->detail->arm.vector_data)
#define REG_WIDTH(n)            reg_bits(REGID(n))
#define VVEC_SIZE(insn)         insn->detail->arm.vector_size
#define VVEC_DT(insn)           insn->detail->arm.vector_data
#define NEON_LANE(n)            insn->detail->arm.operands[n].neon_lane
/// The operand \p n is a register that can be written, which the PC is not
#define ISDST(n) (ISREG(n) && is_writable_reg(REGID(n)))

/**
 * IL to write the given capstone reg
 */
static RzILOpEffect *write_reg(arm_reg reg, RZ_OWN RZ_NONNULL RzILOpBitVector *v) {
	rz_return_val_if_fail(v, NULL);
	if (reg >= ARM_REG_S0 && reg <= ARM_REG_S31) {
		ut32 idx = reg - ARM_REG_S0;
		arm_reg dreg = ARM_REG_D0 + idx / 2;
		RzILOpBitVector *masked = LOGAND(read_reg(0, dreg), U64(idx % 2 ? 0xffffffffull : 0xffffffff00000000ull));
		v = UNSIGNED(64, v);
		if (idx % 2) {
			v = SHIFTL0(v, UN(6, 32));
		}
		return SETG(reg_var_name(dreg), LOGOR(masked, v));
	}
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		arm_reg low_reg = ARM_REG_D0 + ((reg - ARM_REG_Q0) << 1);
		arm_reg high_reg = low_reg + 1;
		// The value can depend on both halves of the register
		return SEQ3(
			SETL("q", v),
			SETG(reg_var_name(low_reg), UNSIGNED(64, VARL("q"))),
			SETG(reg_var_name(high_reg), UNSIGNED(64, SHIFTR0(VARL("q"), UN(8, 64)))));
	}
	const char *var = reg_var_name(reg);
	if (!var) {
		rz_il_op_pure_free(v);
		return NULL;
	}
	return SETG(var, v);
}

/**
 * IL for arm condition
 * unconditional is returned as NULL (rather than true), for simpler code
 */
#if CS_NEXT_VERSION >= 6
static RZ_NULLABLE RzILOpBool *cond(ARMCC_CondCodes c) {
#else
static RZ_NULLABLE RzILOpBool *cond(arm_cc c) {
#endif
	switch (c) {
	case CS_ARMCC(EQ):
		return VARG("zf");
	case CS_ARMCC(NE):
		return INV(VARG("zf"));
	case CS_ARMCC(HS):
		return VARG("cf");
	case CS_ARMCC(LO):
		return INV(VARG("cf"));
	case CS_ARMCC(MI):
		return VARG("nf");
	case CS_ARMCC(PL):
		return INV(VARG("nf"));
	case CS_ARMCC(VS):
		return VARG("vf");
	case CS_ARMCC(VC):
		return INV(VARG("vf"));
	case CS_ARMCC(HI):
		return AND(VARG("cf"), INV(VARG("zf")));
	case CS_ARMCC(LS):
		return OR(INV(VARG("cf")), VARG("zf"));
	case CS_ARMCC(GE):
		return INV(XOR(VARG("nf"), VARG("vf")));
	case CS_ARMCC(LT):
		return XOR(VARG("nf"), VARG("vf"));
	case CS_ARMCC(GT):
		return AND(INV(VARG("zf")), INV(XOR(VARG("nf"), VARG("vf"))));
	case CS_ARMCC(LE):
		return OR(VARG("zf"), XOR(VARG("nf"), VARG("vf")));
	case CS_ARMCC(AL):
	default:
		return NULL;
	}
}

static bool is_reg_shift(arm_shifter type) {
	switch (type) {
	case ARM_SFT_ASR_REG:
	case ARM_SFT_LSL_REG:
	case ARM_SFT_LSR_REG:
	case ARM_SFT_ROR_REG:
#if CS_NEXT_VERSION < 6
	case ARM_SFT_RRX_REG:
#endif
		return true;
	default:
		return false;
	}
}

/**
 * \brief Distance of a shift by a constant, of which the ones to the right go up to 32
 */
static RzILOpBitVector *shift_dist(ut32 dist) {
	return UN(dist < 32 ? 5 : 6, dist);
}

static RZ_NULLABLE RzILOpBitVector *
shift(RzILOpBitVector *val, RZ_NULLABLE RzILOpBool **carry_out, arm_shifter type, RZ_OWN RzILOpBitVector *dist) {
	switch (type) {
	case ARM_SFT_ASR:
	case ARM_SFT_ASR_REG:
		if (!dist) {
			return val;
		}
		if (carry_out) {
			*carry_out = LSB(SHIFTRA(APPEND(DUP(val), ITE(VARG("cf"), UN(1, 1), UN(1, 0))), DUP(dist)));
		}
		return SHIFTRA(val, dist);
	case ARM_SFT_LSL:
	case ARM_SFT_LSL_REG:
		if (!dist) {
			return val;
		}
		if (carry_out) {
			*carry_out = MSB(SHIFTL0(APPEND(ITE(VARG("cf"), UN(1, 1), UN(1, 0)), DUP(val)), DUP(dist)));
		}
		return SHIFTL0(val, dist);
	case ARM_SFT_LSR:
	case ARM_SFT_LSR_REG:
		if (!dist) {
			return val;
		}
		if (carry_out) {
			*carry_out = LSB(SHIFTR0(APPEND(DUP(val), ITE(VARG("cf"), UN(1, 1), UN(1, 0))), DUP(dist)));
		}
		return SHIFTR0(val, dist);
	case ARM_SFT_ROR:
	case ARM_SFT_ROR_REG:
		if (!dist) {
			return val;
		}
		if (carry_out) {
			// Only a distance of 0 keeps the carry, not one of 32, 64, ...
			*carry_out = IS_ZERO(DUP(dist));
		}
		if (dist->code == RZ_IL_OP_CAST) {
			// this takes care of the mod 32 for register-based shifts which originally have 8 bits:
			dist->op.cast.length = 5;
		}
		if (carry_out) {
			*carry_out = ITE(*carry_out, VARG("cf"), MSB(SHIFTL0(DUP(val), NEG(DUP(dist)))));
		}
		return LOGOR(
			SHIFTR0(val, dist),
			SHIFTL0(DUP(val), NEG(DUP(dist))));
	case ARM_SFT_RRX:
#if CS_NEXT_VERSION < 6
	case ARM_SFT_RRX_REG:
#endif
		if (carry_out) {
			*carry_out = LSB(DUP(val));
		}
		rz_il_op_pure_free(dist);
		return SHIFTR(VARG("cf"), val, UN(5, 1));
	default:
		rz_il_op_pure_free(dist);
		return val;
	}
}

static RZ_NULLABLE RzILOpBitVector *arg_mem(RZ_OWN RzILOpBitVector *base_plus_disp, cs_arm_op *op) {
	if (op->mem.index == ARM_REG_INVALID) {
		return base_plus_disp;
	}
	RzILOpBitVector *index = is_writable_reg(op->mem.index) ? read_reg(0, op->mem.index) : NULL;
	if (!index) {
		// The PC as index is unpredictable
		rz_il_op_pure_free(base_plus_disp);
		return NULL;
	}
	index = shift(index, NULL, op->shift.type, shift_dist(op->shift.value));
	// Capstone does not set subtracted for all addressing modes with a shifted index
	return op->subtracted || op->mem.scale == -1 ? SUB(base_plus_disp, index) : ADD(base_plus_disp, index);
}

/**
 * Get immediate value operand
 * \param insn instruction
 * \param n operand number
 * \param carry_out carryout value, NULL if ignore
 * \return return immediate value as ut32
 */
static ut32 get_imm(cs_insn *insn, bool is_thumb, int n, RZ_NULLABLE RzILOpBool **carry_out) {
	if (carry_out) {
		*carry_out = NULL;
	}
	cs_arm_op *op = &insn->detail->arm.operands[n];
	ut32 imm = IMM(n);
	ut32 ror = op->shift.type == ARM_SFT_INVALID && n + 1 < OPCOUNT() && ISIMM(n + 1) ? IMM(n + 1) & 31 : 0;
	if (ror) {
		// sometimes capstone encoded the shift like this, see also comment below
		imm = (imm >> ror) | (imm << (32 - ror));
	}

	if (carry_out) {
		// Some "movs"s leave c alone, some set it to the highest bit of the result.
		// Determining which one it is from capstone's info is tricky:
		// Arm defines that it is set when the imm12's rotate value is not 0.
		// This is the case when:
		// * capstone disassembles to something like "movs r0, 0, 2", giving us an explicit third operand
		// * capstone disassembles to something like "movs r0, 0x4000000" without the third operand,
		//   but we can see that the value is larger than 8 bits, so there must be a shift.
		//   Thumb also has values that repeat a byte in both halves without a shift.
		bool repeated = is_thumb && imm >> 16 == (imm & 0xffff);
		if (ror || (imm > 0xff && !repeated)) {
			*carry_out = (imm & (1ul << 31)) ? IL_TRUE : IL_FALSE;
		}
	}

	return imm;
}

/**
 * IL to retrieve the value of the \p n -th arg of \p insn
 * \p carry_out filled with the carry value of NULL if it does not change
 */
static RzILOpBitVector *arg(cs_insn *insn, bool is_thumb, int n, RZ_NULLABLE RzILOpBool **carry_out) {
	if (carry_out) {
		*carry_out = NULL;
	}
	cs_arm_op *op = &insn->detail->arm.operands[n];
	switch (op->type) {
	case ARM_OP_REG: {
		RzILOpBitVector *r = REG(n);
		if (!r) {
			return NULL;
		}
		RzILOpBitVector *dist = NULL;
		if (is_reg_shift(op->shift.type)) {
			dist = read_reg(PC(insn->address, is_thumb), op->shift.value);
			if (dist) {
				dist = UNSIGNED(8, dist);
			}
		} else if (op->shift.type != ARM_SFT_INVALID) {
			dist = shift_dist(op->shift.value);
		}
		return r ? shift(r, carry_out, op->shift.type, dist) : NULL;
	}
	case ARM_OP_IMM: {
		ut32 imm = get_imm(insn, is_thumb, n, carry_out);
		return U32(imm);
	}
	case ARM_OP_MEM: {
		RzILOpBitVector *addr = MEMBASE(n);
		if (!addr) {
			return NULL;
		}
		int disp = MEMDISP(n);
		if (disp > 0) {
			addr = ADD(addr, U32(disp));
		} else if (disp < 0) {
			addr = SUB(addr, U32(-disp));
		}
		return arg_mem(addr, op);
	}
	default:
		break;
	}
	return NULL;
}

#define ARG_C(n, carry) arg(insn, is_thumb, n, carry)
#define ARG(n)          ARG_C(n, NULL)

/**
 * \brief The index register of the memory operand \p n
 */
static arm_reg mem_index(cs_insn *insn, ut32 n) {
#if CS_NEXT_VERSION < 6
	// The offset of a post-indexed access is an operand of its own
	if (n + 1 < OPCOUNT()) {
		return ISREG(n + 1) ? REGID(n + 1) : ARM_REG_INVALID;
	}
#endif
	return INSOP(n).mem.index;
}

/**
 * \brief Whether the access through the memory operand \p n is post-indexed
 */
static bool is_post_indexed(cs_insn *insn, ut32 n) {
#if CS_NEXT_VERSION < 6
	return n + 1 < OPCOUNT();
#else
	return ISPOSTINDEX32();
#endif
}

/**
 * \brief Whether the access through the memory operand \p n changes its base
 */
static bool has_writeback(cs_insn *insn, ut32 n) {
#if CS_NEXT_VERSION < 6
	// writeback is not set for ldrt, strt and others that are always post-indexed
	return ISWRITEBACK32() || is_post_indexed(insn, n);
#else
	return ISWRITEBACK32();
#endif
}

/**
 * \brief Address of the memory operand \p n, with the offset also if it is post-indexed
 */
static RZ_NULLABLE RzILOpBitVector *mem_addr(cs_insn *insn, bool is_thumb, int n) {
#if CS_NEXT_VERSION < 6
	if (is_post_indexed(insn, n)) {
		RzILOpBitVector *base = ARG(n);
		RzILOpBitVector *offset = ARG(n + 1);
		if (!base || !offset) {
			rz_il_op_pure_free(base);
			rz_il_op_pure_free(offset);
			return NULL;
		}
		// An immediate can be negative already
		bool subtract = INSOP(n + 1).subtracted && !(ISIMM(n + 1) && IMM(n + 1) < 0);
		return subtract ? SUB(base, offset) : ADD(base, offset);
	}
#endif
	return ARG(n);
}

/**
 * \brief As mem_addr(), but for a load, which aligns the PC as base
 */
static RZ_NULLABLE RzILOpBitVector *load_addr(cs_insn *insn, bool is_thumb, int n) {
	if (REGBASE(n) != ARM_REG_PC) {
		return mem_addr(insn, is_thumb, n);
	}
	return arg_mem(U32(PCALIGN(insn->address, is_thumb) + MEMDISP(n)), &INSOP(n));
}

/**
 * zf := v == 0
 * nf := msb v
 */
static RzILOpEffect *update_flags_zn(RzILOpBitVector *v) {
	return SEQ2(
		SETG("zf", IS_ZERO(v)),
		SETG("nf", MSB(DUP(v))));
}

/**
 * \p f set bits [24, 31] (nzcvq)
 * \p s set bits [16: 23] (ge)
 */
static RzILOpEffect *update_flags_from_cpsr(RzILOpBitVector *val, bool f, bool s) {
	RzILOpEffect *setf = f ? SEQ5(
					 SETG("nf", INV(IS_ZERO(LOGAND(val, U32(1ul << 31))))),
					 SETG("zf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 30))))),
					 SETG("cf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 29))))),
					 SETG("vf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 28))))),
					 SETG("qf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 27))))))
			       : NULL;
	RzILOpEffect *sets = s ? SETG("gef", UNSIGNED(4, SHIFTR0(setf ? DUP(val) : val, UN(5, 16)))) : NULL;
	return setf && sets ? SEQ2(sets, setf) : (setf ? setf : sets);
}

/**
 * \brief BXWritePC(): jump to \p addr, of which bit 0 selects the instruction set and is not part of the PC
 *
 * LoadWritePC() and ALUWritePC() set the same PC as of Armv7 and in Thumb. The
 * IL has no instruction set state, so it stays as it is.
 */
static RzILOpEffect *bx_write_pc(RZ_OWN RZ_NONNULL RzILOpBitVector *addr) {
	return JMP(LOGAND(addr, U32(~1u)));
}

/**
 * \brief Write the result \p val of a logical operation to \p reg
 *
 * \param update_flags Whether to update the flags
 * \param carry The new carry, NULL to leave it as it is
 */
static RzILOpEffect *write_result(arm_reg reg, RZ_OWN RzILOpBitVector *val, bool update_flags, RZ_NULLABLE RZ_OWN RzILOpBool *carry) {
	RzILOpEffect *eff = write_reg(reg, val);
	if (!update_flags) {
		return eff;
	}
	RzILOpEffect *zn = update_flags_zn(read_reg(0, reg));
	// The carry can depend on the old value of the register and the result on the old carry
	return carry
		? SEQ4(SETL("cf_tmp", carry), eff, SETG("cf", VARL("cf_tmp")), zn)
		: SEQ2(eff, zn);
}

/**
 * Capstone: ARM_INS_MOV, ARM_INS_MOVW, ARM_INS_LSL, ARM_INS_LSR, ARM_INS_ASR, ARM_INS_RRX, ARM_INS_ROR, ARM_INS_MVN
 * ARM: mov, movs, movw, lsl, lsls, lsr, lsrs, asr, asrs, rrx, rrxs, ror, rors, mvn, mvns
 */
static RzILOpEffect *mov(cs_insn *insn, bool is_thumb) {
	if (!(ISDST(0) || (ISREG(0) && REGID(0) == ARM_REG_PC)) || (!ISIMM(1) && !ISREG(1)) || OPCOUNT() < 2) {
		return NULL;
	}
	size_t base_op = 1;
	// All of lsl, lsr, etc. are really just mov/movs, but capstone encodes them differently,
	// with the shift distance as extra (third) operand. But it doesn't do that always, sometimes the shift is also still
	// embedded in the second operand.
	arm_shifter shift_alias = ARM_SFT_INVALID;
	if (insn->detail->arm.operands[base_op].shift.type == ARM_SFT_INVALID) {
		base_op = OPCOUNT() < 3 ? 0 : 1;
		switch (insn->id) {
		case ARM_INS_LSL:
			shift_alias = ARM_SFT_LSL;
			break;
		case ARM_INS_LSR:
			shift_alias = ARM_SFT_LSR;
			break;
		case ARM_INS_ASR:
			shift_alias = ARM_SFT_ASR;
			break;
		case ARM_INS_RRX:
			shift_alias = ARM_SFT_RRX;
			base_op = 1;
			break;
		case ARM_INS_ROR:
			shift_alias = ARM_SFT_ROR;
			break;
		default:
			base_op = 1;
			break;
		}
	}
	bool update_flags = insn->detail->arm.update_flags;
	RzILOpBool *carry = NULL;
	RzILOpPure *val = ARG_C(base_op, update_flags && shift_alias == ARM_SFT_INVALID ? &carry : NULL);
	if (!val) {
		return NULL;
	}
	if (shift_alias != ARM_SFT_INVALID) {
		RzILOpPure *dist = NULL;
		if (shift_alias != ARM_SFT_RRX) {
			dist = ARG(base_op + 1);
			if (!dist) {
				rz_il_op_pure_free(val);
				return NULL;
			}
		}
		val = shift(val, update_flags ? &carry : NULL, shift_alias, dist ? UNSIGNED(8, dist) : NULL);
	}
	if (insn->id == ARM_INS_MVN) {
		val = LOGNOT(val);
	}
	if (REGID(0) == ARM_REG_PC) {
		if (update_flags) {
			// ALUExceptionReturn()
			rz_il_op_pure_free(carry);
			rz_il_op_pure_free(val);
			return NULL;
		}
		return bx_write_pc(val);
	}
	return write_result(REGID(0), val, update_flags, carry);
}

/**
 * Capstone: ARM_INS_MOVT
 * ARM: movt
 */
static RzILOpEffect *movt(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISIMM(1)) {
		return NULL;
	}
	RzILOpPure *regval = REG(0);
	if (!regval) {
		return NULL;
	}
	return write_reg(REGID(0), APPEND(U16(IMM(1)), UNSIGNED(16, regval)));
}

/**
 * Capstone: ARM_INS_ADR,
 *           if base is pc: ARM_INS_ADD, ARM_INS_ADDW, ARM_INS_SUB, ARM_INS_SUBW
 * ARM: adr, add pc, addw pc, sub pc, subw pc
 */
static RzILOpEffect *adr(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	st32 offset;
	switch (insn->id) {
	case ARM_INS_ADR:
		offset = IMM(1);
		break;
	case ARM_INS_ADD:
	case ARM_INS_ADDW:
		offset = IMM(2);
		break;
	case ARM_INS_SUB:
	case ARM_INS_SUBW:
		offset = -IMM(2);
		break;
	default:
		return NULL;
	}
	return write_reg(REGID(0), U32(PCALIGN(insn->address, is_thumb) + offset));
}

/**
 * Capstone: ARM_INS_ADD, ARM_INS_ADDW, ARM_INS_ADC, ARM_INS_SUB, ARM_INS_SUBW, ARM_INS_RSB, ARM_INS_RSC, ARM_INS_SBC
 * ARM: add, adds, adc, adcs, sub, subs, rsb, rsbs, rsc, rscs, sbc
 */
static RzILOpEffect *add_sub(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) && !(ISREG(0) && REGID(0) == ARM_REG_PC)) {
		return NULL;
	}
	if ((insn->id == ARM_INS_ADD || insn->id == ARM_INS_ADDW || insn->id == ARM_INS_SUB || insn->id == ARM_INS_SUBW) &&
		!insn->detail->arm.update_flags && OPCOUNT() == 3 && REGID(1) == ARM_REG_PC && ISIMM(2) && REGID(0) != ARM_REG_PC) {
		// alias for adr
		return adr(insn, is_thumb);
	}
	bool is_sub =
		insn->id == ARM_INS_SUB || insn->id == ARM_INS_SUBW || insn->id == ARM_INS_RSB || insn->id == ARM_INS_RSC ||
		insn->id == ARM_INS_SBC;
	RzILOpBitVector *a = ARG(OPCOUNT() > 2 ? 1 : 0);
	RzILOpBitVector *b = ARG(OPCOUNT() > 2 ? 2 : 1);
	if (insn->id == ARM_INS_RSB || insn->id == ARM_INS_RSC) {
		RzILOpBitVector *tmp = b;
		b = a;
		a = tmp;
	}
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpBitVector *res = is_sub ? SUB(a, b) : ADD(a, b);
	bool with_carry = false;
	if (insn->id == ARM_INS_ADC) {
		res = ADD(res, ITE(VARG("cf"), U32(1), U32(0)));
		with_carry = true;
	} else if (insn->id == ARM_INS_RSC || insn->id == ARM_INS_SBC) {
		res = SUB(res, ITE(VARG("cf"), U32(0), U32(1)));
		with_carry = true;
	}
	if (REGID(0) == ARM_REG_PC) {
		if (insn->detail->arm.update_flags) {
			// ALUExceptionReturn()
			rz_il_op_pure_free(res);
			return NULL;
		} else {
			return bx_write_pc(res);
		}
	}
	RzILOpEffect *set = write_reg(REGID(0), res);
	bool update_flags = insn->detail->arm.update_flags;
	if (with_carry && insn->mnemonic[3] != 's') {
		// capstone is wrong about this, only the <...>s variants set flags
		update_flags = false;
	}
	if (update_flags) {
		return SEQ6(
			SETL("a", DUP(a)),
			SETL("b", DUP(b)),
			set,
			SETG("cf", (is_sub ? sub_carry : add_carry)(VARL("a"), VARL("b"), with_carry, 32)),
			SETG("vf", (is_sub ? sub_overflow : add_overflow)(VARL("a"), VARL("b"), REG(0))),
			update_flags_zn(REG(0)));
	}
	return set;
}

/**
 * Capstone: ARM_INS_MUL
 * ARM: mul, muls
 */
static RzILOpEffect *mul(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(OPCOUNT() > 2 ? 1 : 0);
	RzILOpBitVector *b = ARG(OPCOUNT() > 2 ? 2 : 1);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpEffect *eff = write_reg(REGID(0), MUL(a, b));
	if (!eff) {
		return NULL;
	}
	return insn->detail->arm.update_flags ? SEQ2(eff, update_flags_zn(REG(0))) : eff;
}

/**
 * Capstone: ARM_INS_LDR, ARM_INS_LDRB, ARM_INS_LDRH, ARM_INS_LDRT, ARM_INS_LDRBT, ARM_INS_LDRHT,
 *           ARM_INS_LDA, ARM_INS_LDAB, ARM_INS_LDAH, ARM_INS_LDAEX, ARM_INS_LDAEXB, ARM_INS_LDAEXH,
 *           ARM_INS_LDRD, ARM_INS_LDREX, ARM_INS_LDREXD,
 *           ARM_INS_LDRSB, ARM_INS_LDRSBT, ARM_INS_LDRSH, ARM_INS_LDRSHT
 * ARM: ldr, ldrb, ldrh, ldrt, ldrbt, ldrht, lda, ldab, ldah, ldaex, ldaexb, ldaexh, ldrd, ldrexd
 */
static RzILOpEffect *ldr(cs_insn *insn, bool is_thumb) {
	bool is_double = insn->id == ARM_INS_LDRD || insn->id == ARM_INS_LDREXD;
	bool to_pc = !is_double && ISREG(0) && REGID(0) == ARM_REG_PC;
	size_t mem_idx = is_double ? 2 : 1;
	if (!ISMEM(mem_idx) || !(ISDST(0) || to_pc) || (is_double && !ISDST(1))) {
		return NULL;
	}
	arm_reg base = REGBASE(mem_idx);
	arm_reg index = mem_index(insn, mem_idx);
	bool writeback = has_writeback(insn, mem_idx);
	if (writeback && !is_writable_reg(base)) {
		// 'ldrb r0, [pc, 0x104]!' (0401ffe5) for example is unpredictable
		return NULL;
	}
	RzILOpBitVector *addr = load_addr(insn, is_thumb, mem_idx);
	if (!addr) {
		return NULL;
	}
	RzILOpEffect *writeback_eff = NULL;
	bool writeback_post = is_post_indexed(insn, mem_idx);
	if (writeback) {
		writeback_eff = write_reg(base, addr);
		if (writeback_post && !is_double && index == REGID(0)) {
			// The load overwrites the offset, so the base must be written before it
			writeback_eff = SEQ2(SETL("base", MEMBASE(mem_idx)), writeback_eff);
			writeback_post = false;
			addr = VARL("base");
		} else {
			addr = MEMBASE(mem_idx);
		}
	}
	RzILOpEffect *eff;
	if (is_double) {
		RzILOpBitVector *low = LOADW(32, addr);
		RzILOpBitVector *high = LOADW(32, ADD(DUP(addr), U32(4)));
		// The first register can be a part of the address
		eff = !writeback && (REGID(0) == base || REGID(0) == index)
			? SEQ3(SETL("low", low), write_reg(REGID(1), high), write_reg(REGID(0), VARL("low")))
			: SEQ2(write_reg(REGID(0), low), write_reg(REGID(1), high));
	} else {
		RzILOpBitVector *data;
		switch (insn->id) {
		case ARM_INS_LDRB:
		case ARM_INS_LDRBT:
		case ARM_INS_LDAB:
		case ARM_INS_LDAEXB:
			data = UNSIGNED(32, LOAD(addr));
			break;
		case ARM_INS_LDRH:
		case ARM_INS_LDRHT:
		case ARM_INS_LDAH:
		case ARM_INS_LDAEXH:
			data = UNSIGNED(32, LOADW(16, addr));
			break;
		case ARM_INS_LDRSB:
		case ARM_INS_LDRSBT:
			data = SIGNED(32, LOAD(addr));
			break;
		case ARM_INS_LDRSH:
		case ARM_INS_LDRSHT:
			data = SIGNED(32, LOADW(16, addr));
			break;
		default: // ARM_INS_LDR, ARM_INS_LDRT, ARM_INS_LDA, ARM_INS_LDAEX
			data = LOADW(32, addr);
			break;
		}
		if (!to_pc) {
			eff = write_reg(REGID(0), data);
		} else if (writeback_eff && writeback_post) {
			// can't have writeback after the jmp, so need to handle this special case with a local var
			return SEQ3(
				SETL("tgt", data),
				writeback_eff,
				bx_write_pc(VARL("tgt")));
		} else {
			eff = bx_write_pc(data);
		}
	}
	if (writeback_eff) {
		return writeback_post ? SEQ2(eff, writeback_eff) : SEQ2(writeback_eff, eff);
	}
	return eff;
}

/**
 * Capstone: ARM_INS_STR, ARM_INS_STRB, ARM_INS_STRH, ARM_INS_STRT, ARM_INS_STRBT, ARM_INS_STRHT,
 *           ARM_INS_STL, ARM_INS_STLB, ARM_INS_STLH, ARM_INS_STRD
 * ARM: str, strb, strh, strt, strbt, strht, stl, stlb, stlh, strd
 */
static RzILOpEffect *str(cs_insn *insn, bool is_thumb) {
	size_t mem_idx = insn->id == ARM_INS_STRD ? 2 : 1;
	if (!ISREG(0) || !ISMEM(mem_idx)) {
		return NULL;
	}
	bool writeback = has_writeback(insn, mem_idx);
	if (writeback && !is_writable_reg(REGBASE(mem_idx))) {
		return NULL;
	}
	RzILOpBitVector *addr = mem_addr(insn, is_thumb, mem_idx);
	if (!addr) {
		return NULL;
	}
	RzILOpEffect *writeback_eff = NULL;
	bool writeback_post = is_post_indexed(insn, mem_idx);
	if (writeback) {
		writeback_eff = write_reg(REGBASE(mem_idx), addr);
		addr = MEMBASE(mem_idx);
	}
	RzILOpBitVector *val = ARG(0);
	if (!val) {
		rz_il_op_effect_free(writeback_eff);
		rz_il_op_pure_free(addr);
		return NULL;
	}
	RzILOpEffect *eff;
	switch (insn->id) {
	case ARM_INS_STRB:
	case ARM_INS_STRBT:
	case ARM_INS_STLB:
		eff = STORE(addr, UNSIGNED(8, val));
		break;
	case ARM_INS_STRH:
	case ARM_INS_STRHT:
	case ARM_INS_STLH:
		eff = STOREW(addr, UNSIGNED(16, val));
		break;
	case ARM_INS_STRD: {
		RzILOpBitVector *val2 = ARG(1);
		if (!val2) {
			rz_il_op_effect_free(writeback_eff);
			rz_il_op_pure_free(val);
			rz_il_op_pure_free(addr);
			return NULL;
		}
		eff = SEQ2(
			STOREW(addr, val),
			STOREW(ADD(DUP(addr), U32(4)), val2));
		break;
	}
	default: // ARM_INS_STR, ARM_INS_STRT, ARM_INS_STL
		eff = STOREW(addr, val);
		break;
	}
	if (writeback_eff) {
		return writeback_post ? SEQ2(eff, writeback_eff) : SEQ2(writeback_eff, eff);
	}
	return eff;
}

/**
 * Capstone: ARM_INS_STREX, ARM_INS_STREXB, ARM_INS_STREXD, ARM_INS_STREXH,
 *           ARM_INS_STLEX, ARM_INS_STLEXB, ARM_INS_STLEXD, ARM_INS_STLEXH
 * ARM: strex, strexb, strexd, strexh, stlex, stlexb, stlexd, stlexh
 */
static RzILOpEffect *strex(cs_insn *insn, bool is_thumb) {
	size_t mem_idx = insn->id == ARM_INS_STREXD || insn->id == ARM_INS_STLEXD ? 3 : 2;
	if (!ISDST(0) || !ISMEM(mem_idx)) {
		return NULL;
	}
	RzILOpBitVector *addr = ARG(mem_idx);
	RzILOpBitVector *val = ARG(1);
	// always return success of exclusive access while it's not represented in IL:
	RzILOpEffect *ret_eff = write_reg(REGID(0), U32(0));
	if (!addr || !val || !ret_eff) {
	err:
		rz_il_op_pure_free(addr);
		rz_il_op_pure_free(val);
		rz_il_op_effect_free(ret_eff);
		return NULL;
	}
	RzILOpEffect *eff;
	switch (insn->id) {
	case ARM_INS_STREXB:
	case ARM_INS_STLEXB:
		eff = STORE(addr, UNSIGNED(8, val));
		break;
	case ARM_INS_STREXH:
	case ARM_INS_STLEXH:
		eff = STOREW(addr, UNSIGNED(16, val));
		break;
	case ARM_INS_STREXD:
	case ARM_INS_STLEXD: {
		RzILOpBitVector *val2 = ARG(2);
		if (!val2) {
			goto err;
		}
		eff = SEQ2(
			STOREW(addr, val),
			STOREW(ADD(DUP(addr), U32(4)), val2));
		break;
	}
	default: // ARM_INS_STREX, ARM_INS_STLEX
		eff = STOREW(addr, val);
		break;
	}
	return SEQ2(eff, ret_eff);
}

/**
 * Capstone: ARM_INS_AND, ARM_INS_ORR, ARM_INS_EOR, ARM_INS_BIC
 * ARM: and, ands, orr, orrs, orn, orns, eor, eors, bic, bics
 */
static RzILOpEffect *bitwise(cs_insn *insn, bool is_thumb) {
	if (!(ISDST(0) || (ISREG(0) && REGID(0) == ARM_REG_PC)) || OPCOUNT() < 2) {
		return NULL;
	}
	// The last operand can have its rotation as a further one
	int a_idx = OPCOUNT() > 2 && ISREG(1) ? 1 : 0;
	bool update_flags = insn->detail->arm.update_flags;
	RzILOpBitVector *a = ARG(a_idx);
	RzILOpBool *carry = NULL;
	RzILOpBitVector *b = ARG_C(a_idx + 1, update_flags ? &carry : NULL);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(carry);
		return NULL;
	}
	RzILOpBitVector *res;
	switch (insn->id) {
	case ARM_INS_AND:
		res = LOGAND(a, b);
		break;
	case ARM_INS_ORR:
		res = LOGOR(a, b);
		break;
	case ARM_INS_ORN:
		res = LOGOR(a, LOGNOT(b));
		break;
	case ARM_INS_EOR:
		res = LOGXOR(a, b);
		break;
	case ARM_INS_BIC:
		res = LOGAND(a, LOGNOT(b));
		break;
	default:
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(carry);
		return NULL;
	}
	if (REGID(0) == ARM_REG_PC) {
		if (insn->detail->arm.update_flags) {
			// ALUExceptionReturn()
			rz_il_op_pure_free(res);
			rz_il_op_pure_free(carry);
			return NULL;
		} else {
			return bx_write_pc(res);
		}
	}
	return write_result(REGID(0), res, update_flags, carry);
}

/**
 * Capstone: ARM_INS_TST, ARM_INS_TEQ
 * ARM: tst, teq
 */
static RzILOpEffect *tst(cs_insn *insn, bool is_thumb) {
	RzILOpBitVector *a = ARG(0);
	RzILOpBool *carry = NULL;
	RzILOpBitVector *b = ARG_C(1, &carry);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(carry);
		return NULL;
	}
	RzILOpBitVector *res = insn->id == ARM_INS_TST ? LOGAND(a, b) : LOGXOR(a, b);
	// With rrx the result depends on the old carry
	return carry
		? SEQ2(update_flags_zn(res), SETG("cf", carry))
		: update_flags_zn(res);
}

/**
 * Capstone: ARM_INS_UXTB, ARM_INS_UXTH, ARM_INS_UXTAB, ARM_INS_UXTAH
 *           ARM_INS_SXTB, ARM_INS_SXTH, ARM_INS_SXTAB, ARM_INS_SXTAH
 * ARM: uxtb, uxth, uxtab, uxtah, sxtb, sxth, sxtab, sxtah
 */
static RzILOpEffect *uxt(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	bool is_add = insn->id == ARM_INS_UXTAB || insn->id == ARM_INS_UXTAH || insn->id == ARM_INS_SXTAB ||
		insn->id == ARM_INS_SXTAH;
	RzILOpBitVector *src = ARG(is_add ? 2 : 1);
	if (!src) {
		return NULL;
	}
	ut32 src_bits =
		insn->id == ARM_INS_UXTH || insn->id == ARM_INS_UXTAH || insn->id == ARM_INS_SXTH ||
			insn->id == ARM_INS_SXTAH
		? 16
		: 8;
	RzILOpBitVector *val = UNSIGNED(src_bits, src);
	val = insn->id == ARM_INS_SXTB || insn->id == ARM_INS_SXTH || insn->id == ARM_INS_SXTAB || insn->id == ARM_INS_SXTAH
		? SIGNED(32, val)
		: UNSIGNED(32, val);
	if (is_add) {
		RzILOpBitVector *b = ARG(1);
		if (!b) {
			rz_il_op_pure_free(val);
			return NULL;
		}
		val = ADD(b, val);
	}
	return write_reg(REGID(0), val);
}

/**
 * Capstone: ARM_INS_UXTB16, ARM_INS_UXTAB16, ARM_INS_SXTB16, ARM_INS_SXTAB16
 * ARM: uxtb16, uxtab16, stxb16, sxtab16
 */
static RzILOpEffect *uxt16(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	bool is_add = insn->id == ARM_INS_UXTAB16 || insn->id == ARM_INS_SXTAB16;
	RzILOpBitVector *src = ARG(is_add ? 2 : 1);
	if (!src) {
		return NULL;
	}
	RzILOpBitVector *l = UNSIGNED(8, VARLP("x"));
	RzILOpBitVector *h = UNSIGNED(8, SHIFTR0(VARLP("x"), UN(5, 16)));
	if (insn->id == ARM_INS_SXTB16 || insn->id == ARM_INS_SXTAB16) {
		l = SIGNED(16, l);
		h = SIGNED(16, h);
	} else {
		l = UNSIGNED(16, l);
		h = UNSIGNED(16, h);
	}
	if (is_add) {
		RzILOpBitVector *b = ARG(1);
		if (!b) {
			rz_il_op_pure_free(src);
			rz_il_op_pure_free(l);
			rz_il_op_pure_free(h);
			return NULL;
		}
		l = ADD(UNSIGNED(16, b), l);
		h = ADD(UNSIGNED(16, SHIFTR0(DUP(b), UN(5, 16))), h);
	}
	return write_reg(REGID(0), LET("x", src, APPEND(h, l)));
}

/**
 * Capstone: ARM_INS_CMP, ARM_INS_CMN
 * ARM: cmp, cmn
 */
static RzILOpEffect *cmp(cs_insn *insn, bool is_thumb) {
	if (!ISREG(0)) {
		return NULL;
	}
	bool is_sub = insn->id == ARM_INS_CMP;
	RzILOpBitVector *a = ARG(0);
	RzILOpBitVector *b = ARG(1);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	return SEQ6(
		SETL("a", a),
		SETL("b", b),
		SETL("res", is_sub ? SUB(VARL("a"), VARL("b")) : ADD(VARL("a"), VARL("b"))),
		SETG("cf", (is_sub ? sub_carry : add_carry)(VARL("a"), VARL("b"), false, 32)),
		SETG("vf", (is_sub ? sub_overflow : add_overflow)(VARL("a"), VARL("b"), VARL("res"))),
		update_flags_zn(VARL("res")));
}

/**
 * Capstone: ARM_INS_STM, ARM_INS_STMDA, ARM_INS_STMDB, ARM_INS_PUSH, ARM_INS_STMIB,
 *           ARM_INS_VSTMIA, ARM_INS_VSTMDB, ARM_INS_VPUSH
 * ARM: stm (stmia, stmea), stmdb (stmfb), push
 */
static RzILOpEffect *stm(cs_insn *insn, bool is_thumb) {
	size_t op_first;
	arm_reg ptr_reg;
	bool writeback;
#if CS_NEXT_VERSION < 6
	if (insn->id == ARM_INS_PUSH || insn->id == ARM_INS_VPUSH) {
		op_first = 0;
		ptr_reg = ARM_REG_SP;
		writeback = true;
#else
	if (insn->alias_id == ARM_INS_ALIAS_PUSH || insn->alias_id == ARM_INS_ALIAS_VPUSH) {
		op_first = 1;
		ptr_reg = ARM_REG_SP;
		writeback = true;
	} else if (insn->id == ARM_INS_PUSH) {
		// Thumb1 PUSH instructions. Have no alias defined in the ISA.
		op_first = 0;
		ptr_reg = ARM_REG_SP;
		writeback = true;
#endif
	} else { // ARM_INS_STMDB.*
		if (!ISREG(0)) {
			return NULL;
		}
		op_first = 1;
		ptr_reg = REGID(0);
		writeback = ISWRITEBACK32();
	}
	size_t op_count = OPCOUNT() - op_first;
	if (!op_count) {
		return NOP();
	}
	RzILOpBitVector *ptr = is_writable_reg(ptr_reg) ? read_reg(0, ptr_reg) : NULL;
	if (!ptr) {
		return NULL;
	}
	if (strchr(insn->op_str, '^')) {
		// stm r0, {sp, lr}^ stores the registers of the User mode, which the IL does not have
		for (size_t i = op_first; i < OPCOUNT(); i++) {
			if (ISREG(i) && (REGID(i) == ARM_REG_SP || REGID(i) == ARM_REG_LR)) {
				rz_il_op_pure_free(ptr);
				return NULL;
			}
		}
	}
	bool decrement = insn->id == ARM_INS_PUSH || insn->id == ARM_INS_STMDA || insn->id == ARM_INS_STMDB || insn->id == ARM_INS_VSTMDB;
#if CS_NEXT_VERSION < 6
	decrement |= insn->id == ARM_INS_VPUSH;
#endif
	bool before = insn->id == ARM_INS_PUSH || insn->id == ARM_INS_STMDB || insn->id == ARM_INS_VSTMDB || insn->id == ARM_INS_STMIB;
#if CS_NEXT_VERSION < 6
	before |= insn->id == ARM_INS_VPUSH;
#endif
	ut32 regsize = reg_bits(REGID(op_first)) / 8;
	RzILOpEffect *eff = NULL;
	// build up in reverse order so the result recurses in the second arg of seq (for tail-call optimization)
	if (writeback) {
		eff = write_reg(ptr_reg,
			decrement
				? SUB(DUP(ptr), U32(op_count * regsize))
				: ADD(DUP(ptr), U32(op_count * regsize)));
	}
	for (size_t i = 0; i < op_count; i++) {
		size_t idx = op_first + (op_count - 1 - i);
		RzILOpPure *val;
		if (!ISREG(idx) || !(val = REG(idx))) {
			rz_il_op_pure_free(ptr);
			rz_il_op_effect_free(eff);
			return NULL;
		}
		RzILOpEffect *store = STOREW(
			decrement
				? SUB(DUP(ptr), U32((i + (before ? 1 : 0)) * regsize))
				: ADD(DUP(ptr), U32((op_count - i - (before ? 0 : 1)) * regsize)),
			val);
		eff = eff ? SEQ2(store, eff) : store;
	}
	rz_il_op_pure_free(ptr);
	return eff;
}

/**
 * Capstone: ARM_INS_LDM, ARM_INS_POP, ARM_INS_LDMDA, ARM_INS_LDMDB, ARM_INS_LDMIB,
 *           ARM_INS_VLDMIA, ARM_INS_VLDMDB, ARM_INS_VPOP
 * ARM: ldm (ldmia, ldmfd), pop, ldmda (ldmfa), ldmdb (ldmea), ldmib (ldmed)
 */
static RzILOpEffect *ldm(cs_insn *insn, bool is_thumb, bool mclass) {
	size_t op_first;
	arm_reg ptr_reg;
	bool writeback;
#if CS_NEXT_VERSION < 6
	if (insn->id == ARM_INS_POP || insn->id == ARM_INS_VPOP) {
		op_first = 0;
		ptr_reg = ARM_REG_SP;
		writeback = true;
#else
	if (insn->alias_id == ARM_INS_ALIAS_POP || insn->alias_id == ARM_INS_ALIAS_VPOP) {
		op_first = 1;
		ptr_reg = ARM_REG_SP;
		writeback = true;
	} else if (insn->id == ARM_INS_POP) {
		// Thumb1 POP instructions. Have no alias defined in the ISA.
		op_first = 0;
		ptr_reg = ARM_REG_SP;
		writeback = true;
#endif
	} else { // ARM_INS_LDM.*
		if (!ISREG(0)) {
			return NULL;
		}
		op_first = 1;
		ptr_reg = REGID(0);
		writeback = ISWRITEBACK32();
	}
	size_t op_count = OPCOUNT() - op_first;
	if (!op_count) {
		return NOP();
	}
	bool to_pc = false;
	bool to_banked = false;
	for (size_t i = op_first; i < OPCOUNT(); i++) {
		if (!ISREG(i) || !(is_writable_reg(REGID(i)) || REGID(i) == ARM_REG_PC)) {
			return NULL;
		}
		to_pc |= REGID(i) == ARM_REG_PC;
		to_banked |= REGID(i) == ARM_REG_SP || REGID(i) == ARM_REG_LR;
	}
	// ldm sp!, {r0, pc}^ is an exception return, without pc the registers are the ones of the User mode
	bool caret = strchr(insn->op_str, '^');
	bool exception_return = caret && to_pc;
	if (exception_return ? mclass : caret && to_banked) {
		return NULL;
	}
	RzILOpBitVector *ptr_initial = is_writable_reg(ptr_reg) ? read_reg(0, ptr_reg) : NULL;
	if (!ptr_initial) {
		return NULL;
	}
	RzILOpEffect *eff = NULL;
	// build up in reverse order so the result recurses in the second arg of seq (for tail-call optimization)
	if (to_pc) {
		// jmp goes last
		eff = bx_write_pc(VARL("tgt"));
	}
	if (exception_return) {
		eff = SEQ2(update_flags_from_cpsr(VARG("spsr"), true, true), eff);
	}
	bool decrement = insn->id == ARM_INS_LDMDA || insn->id == ARM_INS_LDMDB || insn->id == ARM_INS_VLDMDB;
	bool before = insn->id == ARM_INS_LDMDB || insn->id == ARM_INS_LDMIB || insn->id == ARM_INS_VLDMDB;
#if CS_NEXT_VERSION >= 6
	before &= !(insn->alias_id == ARM_INS_ALIAS_POP || insn->alias_id == ARM_INS_ALIAS_VPOP);
#endif
	ut32 regsize = reg_bits(REGID(op_first)) / 8;
	if (writeback) {
		RzILOpEffect *wb = write_reg(ptr_reg,
			decrement
				? SUB(VARL("base"), U32(op_count * regsize))
				: ADD(VARL("base"), U32(op_count * regsize)));
		eff = eff ? SEQ2(wb, eff) : wb;
	}
	for (size_t i = 0; i < op_count; i++) {
		size_t idx = op_first + (op_count - 1 - i);
		RzILOpPure *val = LOADW(regsize * 8,
			decrement
				? SUB(VARL("base"), U32((i + (before ? 1 : 0)) * regsize))
				: ADD(VARL("base"), U32((op_count - i - (before ? 0 : 1)) * regsize)));
		RzILOpEffect *load;
		if (REGID(idx) == ARM_REG_PC) {
			load = SETL("tgt", val);
		} else {
			load = write_reg(REGID(idx), val);
		}
		eff = eff ? SEQ2(load, eff) : load;
	}
	return SEQ2(SETL("base", ptr_initial), eff);
}

/**
 * Capstone: ARM_INS_BL, ARM_INS_BLX
 * ARM: bl, blx
 */
static RzILOpEffect *bl(cs_insn *insn, bool is_thumb) {
	RzILOpBitVector *tgt = ARG(0);
	if (!tgt) {
		return NULL;
	}
	RzILOpEffect *link = SETG("lr", U32(((insn->address + insn->size) & ~1ul) | (is_thumb ? 1 : 0)));
	if (!ISREG(0)) {
		return SEQ2(link, JMP(tgt));
	}
	if (REGID(0) == ARM_REG_LR) {
		// blx lr branches to lr from before the link
		return SEQ3(SETL("tgt", tgt), link, bx_write_pc(VARL("tgt")));
	}
	return SEQ2(link, bx_write_pc(tgt));
}

/**
 * Capstone: ARM_INS_CLZ
 * ARM: clz
 */
static RzILOpEffect *clz(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *v = ARG(1);
	if (!v) {
		return NULL;
	}
	return SEQ4(
		SETL("v", v),
		SETL("i", U32(0x20)),
		REPEAT(INV(IS_ZERO(VARL("v"))),
			SEQ2(
				SETL("v", SHIFTR0(VARL("v"), UN(5, 1))),
				SETL("i", SUB(VARL("i"), U32(1))))),
		write_reg(REGID(0), VARL("i")));
}

/**
 * Capstone: ARM_INS_SVC
 * ARM: svc
 */
static RzILOpEffect *svc(cs_insn *insn, bool is_thumb) {
	return GOTO("svc");
}

static void label_svc(RzILVM *vm, RzILOpEffect *op) {
	// stub, nothing to do here
}

/**
 * Capstone: ARM_INS_HVC
 * ARM: hvc
 */
static RzILOpEffect *hvc(cs_insn *insn, bool is_thumb) {
	return GOTO("hvc");
}

static void label_hvc(RzILVM *vm, RzILOpEffect *op) {
	// stub, nothing to do here
}

/**
 * Capstone: ARM_INS_BFC
 * ARM: bfc
 */
static RzILOpEffect *bfc(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISIMM(1) || !ISIMM(2)) {
		return NULL;
	}
	RzILOpBitVector *val = REG(0);
	if (!val) {
		return NULL;
	}
	return write_reg(REGID(0), LOGAND(val, U32(~(rz_num_bitmask(IMM(2)) << IMM(1)))));
}

/**
 * Capstone: ARM_INS_BFI
 * ARM: bfi
 */
static RzILOpEffect *bfi(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISIMM(2) || !ISIMM(3)) {
		return NULL;
	}
	RzILOpBitVector *dval = REG(0);
	RzILOpBitVector *nval = ARG(1);
	if (!dval || !nval) {
		rz_il_op_pure_free(dval);
		rz_il_op_pure_free(nval);
		return NULL;
	}
	ut32 lsb = IMM(2);
	ut32 mask = rz_num_bitmask(IMM(3));
	return write_reg(REGID(0),
		LOGOR(
			LOGAND(dval, U32(~(mask << lsb))),
			SHIFTL0(LOGAND(nval, U32(mask)), UN(5, lsb))));
}

/**
 * Capstone: ARM_INS_CBZ, ARM_INS_CBNZ
 * ARM: cbz, cbnz
 */
static RzILOpEffect *cbz(cs_insn *insn, bool is_thumb) {
	RzILOpBitVector *val = ARG(0);
	RzILOpBitVector *dst = ARG(1);
	if (!val || !dst) {
		rz_il_op_pure_free(val);
		rz_il_op_pure_free(dst);
		return NULL;
	}
	RzILOpBool *cond = IS_ZERO(val);
	if (insn->id == ARM_INS_CBNZ) {
		cond = INV(cond);
	}
	return BRANCH(cond, JMP(dst), NULL);
}

/**
 * Capstone: ARM_INS_MLA, ARM_INS_MLS
 * ARM: mla, mlas, mls
 */
static RzILOpEffect *mla(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *op0 = ARG(1);
	RzILOpBitVector *op1 = ARG(2);
	RzILOpBitVector *addend = ARG(3);
	if (!op0 || !op1 || !addend) {
		rz_il_op_pure_free(op0);
		rz_il_op_pure_free(op1);
		rz_il_op_pure_free(addend);
		return NULL;
	}
	RzILOpBitVector *val = insn->id == ARM_INS_MLS
		? SUB(addend, MUL(op0, op1))
		: ADD(MUL(op0, op1), addend);
	RzILOpEffect *eff = write_reg(REGID(0), val);
	if (!eff) {
		return NULL;
	}
	return insn->detail->arm.update_flags
		? SEQ2(eff, update_flags_zn(REG(0)))
		: eff;
}

/**
 * M-profile special registers, apart from the APSR
 */
typedef enum {
	MSYSREG_NONE = 0, ///< Not one, or one not in the IL
	MSYSREG_IEPSR, ///< IPSR, EPSR or IEPSR
	MSYSREG_MSP,
	MSYSREG_PSP,
	MSYSREG_MSPLIM,
	MSYSREG_PSPLIM,
	MSYSREG_PRIMASK,
	MSYSREG_BASEPRI,
	MSYSREG_BASEPRI_MAX,
	MSYSREG_FAULTMASK,
	MSYSREG_CONTROL,
} MSysReg;

/**
 * \brief Get the M-profile special register of \p op, apart from the APSR.
 *
 * The registers of the other Security state and the PAC keys are not in the
 * IL, as it has neither Security states nor pointer authentication.
 */
static MSysReg msysreg(const cs_arm_op *op) {
	if (op->type != ARM_OP_SYSREG) {
		return MSYSREG_NONE;
	}
#if CS_NEXT_VERSION >= 6
	switch (op->sysop.reg.mclasssysreg) {
	case ARM_MCLASSSYSREG_IPSR:
	case ARM_MCLASSSYSREG_EPSR:
	case ARM_MCLASSSYSREG_IEPSR: return MSYSREG_IEPSR;
	case ARM_MCLASSSYSREG_MSP: return MSYSREG_MSP;
	case ARM_MCLASSSYSREG_PSP: return MSYSREG_PSP;
	case ARM_MCLASSSYSREG_MSPLIM: return MSYSREG_MSPLIM;
	case ARM_MCLASSSYSREG_PSPLIM: return MSYSREG_PSPLIM;
	case ARM_MCLASSSYSREG_PRIMASK: return MSYSREG_PRIMASK;
	case ARM_MCLASSSYSREG_BASEPRI: return MSYSREG_BASEPRI;
	case ARM_MCLASSSYSREG_BASEPRI_MAX: return MSYSREG_BASEPRI_MAX;
	case ARM_MCLASSSYSREG_FAULTMASK: return MSYSREG_FAULTMASK;
	case ARM_MCLASSSYSREG_CONTROL: return MSYSREG_CONTROL;
	default: return MSYSREG_NONE;
	}
#else
	switch (op->reg) {
	case ARM_SYSREG_IPSR:
	case ARM_SYSREG_EPSR:
	case ARM_SYSREG_IEPSR: return MSYSREG_IEPSR;
	case ARM_SYSREG_MSP: return MSYSREG_MSP;
	case ARM_SYSREG_PSP: return MSYSREG_PSP;
#if CS_API_MAJOR >= 5
	case ARM_SYSREG_MSPLIM: return MSYSREG_MSPLIM;
	case ARM_SYSREG_PSPLIM: return MSYSREG_PSPLIM;
#endif
	case ARM_SYSREG_PRIMASK: return MSYSREG_PRIMASK;
	case ARM_SYSREG_BASEPRI: return MSYSREG_BASEPRI;
	case ARM_SYSREG_BASEPRI_MAX: return MSYSREG_BASEPRI_MAX;
	case ARM_SYSREG_FAULTMASK: return MSYSREG_FAULTMASK;
	case ARM_SYSREG_CONTROL: return MSYSREG_CONTROL;
	default: return MSYSREG_NONE;
	}
#endif
}

/**
 * \brief CurrentModeIsPrivileged() of the M-profile: Handler mode or CONTROL.nPRIV clear
 */
static RzILOpBool *mprofile_privileged(void) {
	return OR(NON_ZERO(VARG("ipsr")), INV(LSB(VARG("control"))));
}

/**
 * \brief CONTROL.SPSEL of the M-profile
 */
static RzILOpBool *mprofile_spsel(void) {
	return NON_ZERO(LOGAND(VARG("control"), UN(8, 1 << 1)));
}

/**
 * \brief Whether sp is the process stack pointer, as LookUpSP() of the M-profile
 */
static RzILOpBool *mprofile_sp_is_psp(void) {
	return AND(IS_ZERO(VARG("ipsr")), mprofile_spsel());
}

/**
 * \brief Whether FAULTMASK can be set: the execution priority is above -1
 *
 * It is not in the NMI (2) or HardFault (3) handler. With FAULTMASK set, it is
 * -1 as well, but setting it again changes nothing.
 */
static RzILOpBool *mprofile_faultmask_settable(void) {
	return AND(INV(EQ(VARG("ipsr"), U32(2))), INV(EQ(VARG("ipsr"), U32(3))));
}

/**
 * \brief MSR to an M-profile special register, apart from the APSR.
 *
 * As in Armv8-M without the Security and PACBTI Extensions.
 *
 * \param reg The register, not MSYSREG_NONE
 * \param val The value to write
 * \return The effect, NULL if the register is not in the IL
 */
static RzILOpEffect *msr_mprofile(MSysReg reg, RZ_OWN RzILOpBitVector *val) {
	RzILOpEffect *eff;
	switch (reg) {
	case MSYSREG_IEPSR:
		// Read-only
		rz_il_op_pure_free(val);
		return NOP();
	case MSYSREG_MSP:
		eff = SEQ2(SETG("msp", LOGAND(val, U32(~3u))),
			BRANCH(mprofile_sp_is_psp(), NOP(), SETG("sp", VARG("msp"))));
		break;
	case MSYSREG_PSP:
		eff = SEQ2(SETG("psp", LOGAND(val, U32(~3u))),
			BRANCH(mprofile_sp_is_psp(), SETG("sp", VARG("psp")), NOP()));
		break;
	case MSYSREG_MSPLIM:
		eff = SETG("msplim", LOGAND(val, U32(~7u)));
		break;
	case MSYSREG_PSPLIM:
		eff = SETG("psplim", LOGAND(val, U32(~7u)));
		break;
	case MSYSREG_PRIMASK:
		eff = SETG("primask", LSB(val));
		break;
	case MSYSREG_BASEPRI:
		eff = SETG("basepri", UNSIGNED(8, val));
		break;
	case MSYSREG_BASEPRI_MAX:
		// Only raises the masked priority: lower values are higher, 0 masks none
		eff = BRANCH(AND(NON_ZERO(UNSIGNED(8, val)),
				     OR(IS_ZERO(VARG("basepri")), UGT(VARG("basepri"), UNSIGNED(8, DUP(val))))),
			SETG("basepri", UNSIGNED(8, DUP(val))),
			NOP());
		break;
	case MSYSREG_FAULTMASK:
		eff = SETG("faultmask", AND(LSB(val), OR(VARG("faultmask"), mprofile_faultmask_settable())));
		break;
	case MSYSREG_CONTROL:
		// Switching SPSEL in Thread mode switches the stack pointer in use.
		// Only nPRIV, SPSEL and FPCA: SFPA and bits [7:4] need the Security
		// and PACBTI Extensions.
		eff = SEQ2(
			BRANCH(AND(IS_ZERO(VARG("ipsr")), XOR(mprofile_spsel(), NON_ZERO(LOGAND(val, U32(1u << 1))))),
				BRANCH(mprofile_spsel(),
					SEQ2(SETG("psp", VARG("sp")), SETG("sp", VARG("msp"))),
					SEQ2(SETG("msp", VARG("sp")), SETG("sp", VARG("psp")))),
				NOP()),
			SETG("control", LOGOR(LOGAND(VARG("control"), UN(8, 0xf8)), LOGAND(UNSIGNED(8, DUP(val)), UN(8, 0x7)))));
		break;
	default:
		rz_il_op_pure_free(val);
		return NULL;
	}
	return BRANCH(mprofile_privileged(), eff, NOP());
}

/**
 * \brief Parts of the xPSR that an M-profile view of it holds
 */
typedef enum {
	MPSR_NONE = 0, ///< Not a view of the xPSR
	MPSR_APSR = 1 << 0, ///< The flags and GE
	MPSR_IPSR = 1 << 1, ///< The exception number
	MPSR_EPSR = 1 << 2, ///< The execution state, which reads as zero
} MPsrPart;

/**
 * \brief Get the parts of the xPSR that \p op, the source of an M-profile MRS, views
 *
 * \return A combination of MPsrPart
 */
static ut32 mprofile_psr_parts(const cs_arm_op *op) {
	if (op->type != ARM_OP_SYSREG) {
		return MPSR_NONE;
	}
#if CS_NEXT_VERSION >= 6
	switch (op->sysop.reg.mclasssysreg) {
	case ARM_MCLASSSYSREG_APSR: return MPSR_APSR;
	case ARM_MCLASSSYSREG_IAPSR: return MPSR_APSR | MPSR_IPSR;
	case ARM_MCLASSSYSREG_EAPSR: return MPSR_APSR | MPSR_EPSR;
	case ARM_MCLASSSYSREG_XPSR: return MPSR_APSR | MPSR_IPSR | MPSR_EPSR;
	case ARM_MCLASSSYSREG_IPSR: return MPSR_IPSR;
	case ARM_MCLASSSYSREG_EPSR: return MPSR_EPSR;
	case ARM_MCLASSSYSREG_IEPSR: return MPSR_IPSR | MPSR_EPSR;
	default: return MPSR_NONE;
	}
#else
	switch (op->reg) {
	case ARM_SYSREG_APSR: return MPSR_APSR;
	case ARM_SYSREG_IAPSR: return MPSR_APSR | MPSR_IPSR;
	case ARM_SYSREG_EAPSR: return MPSR_APSR | MPSR_EPSR;
	case ARM_SYSREG_XPSR: return MPSR_APSR | MPSR_IPSR | MPSR_EPSR;
	case ARM_SYSREG_IPSR: return MPSR_IPSR;
	case ARM_SYSREG_EPSR: return MPSR_EPSR;
	case ARM_SYSREG_IEPSR: return MPSR_IPSR | MPSR_EPSR;
	default: return MPSR_NONE;
	}
#endif
}

/**
 * \brief MRS of an M-profile special register, apart from the xPSR.
 *
 * As in Armv8-M without the Security and PACBTI Extensions: CONTROL reads in
 * any mode, the others read as zero when unprivileged.
 *
 * \param reg The register, not MSYSREG_NONE
 * \return The value read, NULL if the register is not in the IL
 */
static RzILOpBitVector *mrs_mprofile(MSysReg reg) {
	RzILOpBitVector *val;
	switch (reg) {
	case MSYSREG_MSP:
		// msp is only up to date while the process stack pointer is in use
		val = ITE(mprofile_sp_is_psp(), VARG("msp"), VARG("sp"));
		break;
	case MSYSREG_PSP:
		val = ITE(mprofile_sp_is_psp(), VARG("sp"), VARG("psp"));
		break;
	case MSYSREG_MSPLIM:
		val = VARG("msplim");
		break;
	case MSYSREG_PSPLIM:
		val = VARG("psplim");
		break;
	case MSYSREG_PRIMASK:
		val = BOOL_TO_BV(VARG("primask"), 32);
		break;
	case MSYSREG_BASEPRI:
	case MSYSREG_BASEPRI_MAX:
		val = UNSIGNED(32, VARG("basepri"));
		break;
	case MSYSREG_FAULTMASK:
		val = BOOL_TO_BV(VARG("faultmask"), 32);
		break;
	case MSYSREG_CONTROL:
		// nPRIV, SPSEL and FPCA, the bits that MSR writes
		return UNSIGNED(32, LOGAND(VARG("control"), UN(8, 0x7)));
	default:
		return NULL;
	}
	return ITE(mprofile_privileged(), val, U32(0));
}

/**
 * \brief The APSR: the flags and GE
 */
static RzILOpBitVector *apsr_value(void) {
	return LOGOR(ITE(VARG("nf"), U32(1ul << 31), U32(0)),
		LOGOR(ITE(VARG("zf"), U32(1ul << 30), U32(0)),
			LOGOR(ITE(VARG("cf"), U32(1ul << 29), U32(0)),
				LOGOR(ITE(VARG("vf"), U32(1ul << 28), U32(0)),
					LOGOR(ITE(VARG("qf"), U32(1ul << 27), U32(0)),
						SHIFTL0(UNSIGNED(32, VARG("gef")), UN(5, 16)))))));
}

/**
 * Capstone: ARM_INS_MRS
 * ARM: mrs
 */
static RzILOpEffect *mrs(cs_insn *insn, bool is_thumb, bool mclass) {
	if (OPCOUNT() < 2 || !ISREG(0)) {
		return NULL;
	}
	ut32 psr_parts = mprofile_psr_parts(&INSOP(1));
	if (psr_parts != MPSR_NONE) {
		RzILOpBitVector *val = psr_parts & MPSR_APSR ? apsr_value() : NULL;
		if (psr_parts & MPSR_IPSR) {
			RzILOpBitVector *ipsr = LOGAND(VARG("ipsr"), U32(0x1ff));
			val = val ? LOGOR(val, ipsr) : ipsr;
		}
		return write_reg(REGID(0), val ? val : U32(0));
	}
	MSysReg mreg = msysreg(&INSOP(1));
	if (mreg != MSYSREG_NONE) {
		RzILOpBitVector *val = mrs_mprofile(mreg);
		return val ? write_reg(REGID(0), val) : NULL;
	}
#if CS_NEXT_VERSION >= 6
	if (!(ISREG(1) || ISPSRFLAGS(1))) {
		return NULL;
	}
#else
	if (!ISREG(1)) {
		return NULL;
	}
#endif
	if (REGID(1) == ARM_REG_SPSR) {
		if (mclass) {
			// It has none
			return NULL;
		}
		return write_reg(REGID(0), VARG("spsr"));
	}
	if (REGID(1) != ARM_REG_CPSR && REGID(1) != ARM_REG_APSR) {
		return NULL;
	}
	// There are more bits in ARM, but this is all we have:
	return write_reg(REGID(0), apsr_value());
}

/**
 * \brief Mask of the SPSR bits that the fields of an MSR write
 *
 * \param fields A combination of RzArmPsrField
 */
static ut32 spsr_field_mask(ut32 fields) {
	// Whole bytes: unlike the CPSR, the SPSR takes the execution state bits too
	return (fields & RZ_ARM_PSR_FIELD_C ? 0x000000ff : 0) |
		(fields & RZ_ARM_PSR_FIELD_X ? 0x0000ff00 : 0) |
		(fields & RZ_ARM_PSR_FIELD_S ? 0x00ff0000 : 0) |
		(fields & RZ_ARM_PSR_FIELD_F ? 0xff000000 : 0);
}

/**
 * Capstone: ARM_INS_MSR
 * ARM: msr
 */
static RzILOpEffect *msr(cs_insn *insn, bool is_thumb, bool mclass) {
	cs_arm_op *dst = &INSOP(0);
	MSysReg mreg = msysreg(dst);
	if (mreg != MSYSREG_NONE) {
		RzILOpBitVector *val = ARG(1);
		return val ? msr_mprofile(mreg, val) : NULL;
	}
	// Of the status registers the IL has the CPSR flags and the SPSR of the
	// current mode: writing a banked or another special register leaves them
	// alone.
	bool spsr;
	ut32 fields = rz_arm_cs_msr_psr_fields(insn, &spsr);
	ut32 spsr_mask = spsr ? spsr_field_mask(fields) : 0;
	bool update_f = !spsr && fields & RZ_ARM_PSR_FIELD_F;
	bool update_s = !spsr && fields & RZ_ARM_PSR_FIELD_S;
	if (spsr && mclass) {
		// It has none
		return NULL;
	}
	if (spsr_mask) {
		RzILOpBitVector *val = ARG(1);
		if (!val) {
			return NULL;
		}
		return SETG("spsr", spsr_mask == UT32_MAX ? val : LOGOR(LOGAND(VARG("spsr"), U32(~spsr_mask)), LOGAND(val, U32(spsr_mask))));
	}
	if (!update_f && !update_s) {
		// no flags we know
		return NULL;
	}
	RzILOpBitVector *val = ARG(1);
	if (!val) {
		return NULL;
	}
	return update_flags_from_cpsr(val, update_f, update_s);
}

/**
 * Capstone: ARM_INS_CPS
 * ARM: cpsie, cpsid
 *
 * \param insn The CPS
 * \param mclass Whether it is of the M-profile, where the masks are PRIMASK and FAULTMASK
 */
static RzILOpEffect *cps(cs_insn *insn, bool mclass) {
	arm_cpsmode_type imod = insn->detail->arm.cps_mode;
	arm_cpsflag_type iflags = insn->detail->arm.cps_flag;
	if ((imod != ARM_CPSMODE_IE && imod != ARM_CPSMODE_ID) || iflags == ARM_CPSFLAG_INVALID ||
		iflags == ARM_CPSFLAG_NONE || OPCOUNT()) {
		// Without flags it is unpredictable, a new mode would need the banked registers
		return NULL;
	}
	if (!mclass) {
		// Of the CPSR it only writes the A, I and F bits, which the IL lacks
		return NOP();
	}
	if (insn->size != 2 || iflags & ARM_CPSFLAG_A) {
		// The M-profile has only the 16-bit encoding, with I and F
		return NULL;
	}
	bool enable = imod == ARM_CPSMODE_IE;
	RzILOpEffect *pri = iflags & ARM_CPSFLAG_I ? SETG("primask", enable ? IL_FALSE : IL_TRUE) : NULL;
	RzILOpEffect *fault = NULL;
	if (iflags & ARM_CPSFLAG_F) {
		fault = enable
			? SETG("faultmask", IL_FALSE)
			: BRANCH(mprofile_faultmask_settable(), SETG("faultmask", IL_TRUE), NOP());
	}
	return BRANCH(mprofile_privileged(), pri && fault ? SEQ2(pri, fault) : (pri ? pri : fault), NOP());
}

/**
 * Capstone: ARM_INS_PKHBT, ARM_INS_PKHTB
 * ARM: pkhbt, pkhtb
 */
static RzILOpEffect *pkhbt(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *n = ARG(1);
	RzILOpBitVector *m = ARG(2);
	if (!n || !m) {
		rz_il_op_pure_free(n);
		rz_il_op_pure_free(m);
		return NULL;
	}
	// The top half is of the shifted operand in pkhbt and of the first one in pkhtb
	bool tbform = insn->id == ARM_INS_PKHTB;
	return write_reg(REGID(0),
		APPEND(UNSIGNED(16, SHIFTR0(tbform ? n : m, UN(5, 16))), UNSIGNED(16, tbform ? m : n)));
}

/**
 * Saturate the signed value \p val into the local variable \p dst
 * \p bits how many bits the result should have
 * \p val value to saturate, of \p ext_bits bits
 * \p set_q whether to set the q flag on saturation
 * \p min minimal value of the range to saturate into
 * \p min maximal value of the range to saturate into
 */
static RzILOpEffect *
saturate_signed_to_range(const char *dst, ut32 bits, RzILOpBitVector *val, ut32 ext_bits, bool set_q, st64 min,
	st64 max) {
	return SEQ2(
		SETL("er", val),
		BRANCH(SGT(VARL("er"), SN(ext_bits, max)),
			set_q ? SEQ2(SETL(dst, SN(bits, max)), SETG("qf", IL_TRUE)) : SETL(dst, SN(bits, max)),
			BRANCH(SLT(VARL("er"), SN(ext_bits, min)),
				set_q ? SEQ2(SETL(dst, SN(bits, min)), SETG("qf", IL_TRUE)) : SETL(dst, SN(bits, min)),
				SETL(dst, UNSIGNED(bits, VARL("er"))))));
}

static RzILOpEffect *
saturate_signed(bool to_signed, const char *dst, ut32 bits, RzILOpBitVector *val, ut32 ext_bits, bool set_q) {
	st64 max = to_signed ? (1ull << (bits - 1)) - 1 : (1ull << bits) - 1;
	st64 min = to_signed ? -max - 1 : 0;
	// usat to 0 bits always gives 0, but a bitvector has at least one
	return saturate_signed_to_range(dst, RZ_MAX(bits, 1), val, ext_bits, set_q, min, max);
}

/**
 * Saturate the unsigned value \p val into the local variable \p dst
 * \p is_sub whether the value came from addition or subtraction, to differenciate between underflow and overflow
 * \p bits how many bits the result should have
 * \p val value to saturate, of \p ext_bits bits
 * \p set_q whether to set the q flag on saturation
 */
static RzILOpEffect *
saturate_unsigned(bool is_sub, const char *dst, ut32 bits, RzILOpBitVector *val, ut32 ext_bits, bool set_q) {
	ut64 max = (1ull << bits) - 1;
	ut64 min = 0;
	return SEQ2(
		SETL("er", val),
		BRANCH(UGT(VARL("er"), UN(ext_bits, max)),
			set_q ? SEQ2(SETL(dst, UN(bits, max)), SETG("qf", IL_TRUE)) : SETL(dst, UN(bits, is_sub ? min : max)),
			SETL(dst, UNSIGNED(bits, VARL("er")))));
}

static RzILOpEffect *
saturate(bool sign, bool is_sub, const char *dst, ut32 bits, RzILOpBitVector *val, ut32 ext_bits, bool set_q) {
	return sign
		? saturate_signed(true, dst, bits, val, ext_bits, set_q)
		: saturate_unsigned(is_sub, dst, bits, val, ext_bits, set_q);
}

/**
 * Capstone: ARM_INS_SSAT, ARM_INS_USAT
 * ARM: ssat
 */
static RzILOpEffect *ssat(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISIMM(1)) {
		return NULL;
	}
	RzILOpPure *src = ARG(2);
	bool is_signed = insn->id == ARM_INS_SSAT;
	RzILOpEffect *eff = write_reg(REGID(0), is_signed ? SIGNED(32, VARL("r")) : UNSIGNED(32, VARL("r")));
	if (!src || !eff) {
		rz_il_op_pure_free(src);
		rz_il_op_effect_free(eff);
		return NULL;
	}
	return SEQ2(
		saturate_signed(is_signed, "r", IMM(1), src, 32, true),
		eff);
}

/**
 * Capstone: ARM_INS_SSAT16, ARM_INS_USAT16
 * ARM: ssat16
 */
static RzILOpEffect *ssat16(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISIMM(1)) {
		return NULL;
	}
	RzILOpPure *src = ARG(2);
	bool is_signed = insn->id == ARM_INS_SSAT16;
	RzILOpEffect *eff = write_reg(REGID(0),
		APPEND(
			is_signed ? SIGNED(16, VARL("rh")) : UNSIGNED(16, VARL("rh")),
			is_signed ? SIGNED(16, VARL("rl")) : UNSIGNED(16, VARL("rl"))));
	if (!src || !eff) {
		rz_il_op_pure_free(src);
		rz_il_op_effect_free(eff);
		return NULL;
	}
	return SEQ3(
		saturate_signed(is_signed, "rl", IMM(1), UNSIGNED(16, src), 16, true),
		saturate_signed(is_signed, "rh", IMM(1), UNSIGNED(16, SHIFTR0(DUP(src), UN(5, 16))), 16, true),
		eff);
}

/**
 * Capstone: ARM_INS_QADD, ARM_INS_QSUB, ARM_INS_QDADD, ARM_INS_QDSUB
 * ARM: qadd, qsub, qdadd, qdsub
 */
static RzILOpEffect *qadd(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpEffect *eff = write_reg(REGID(0), VARL("r"));
	if (!eff) {
		return NULL;
	}
	RzILOpEffect *dbl = NULL;
	if (insn->id == ARM_INS_QDADD || insn->id == ARM_INS_QDSUB) {
		b = SIGNED(33, b);
		dbl = saturate_signed(true, "dbl", 32, ADD(b, DUP(b)), 33, true);
		b = VARL("dbl");
	}
	eff = SEQ2(
		saturate_signed(true, "r", 32,
			(insn->id == ARM_INS_QSUB || insn->id == ARM_INS_QDSUB)
				? SUB(SIGNED(33, a), SIGNED(33, b))
				: ADD(SIGNED(33, a), SIGNED(33, b)),
			33, true),
		eff);
	return dbl ? SEQ2(dbl, eff) : eff;
}

/**
 * Capstone: ARM_INS_QADD16, ARM_INS_QSUB16, ARM_INS_QASX, ARM_INS_QSAX,
 *           ARM_INS_UQADD16, ARM_INS_UQSUB16, ARM_INS_UQASX, ARM_INS_UQSAX
 * ARM: qadd16, qsub16, qasx, qsax, uqadd16, uqasx, uqsax
 */
static RzILOpEffect *qadd16(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpEffect *eff = write_reg(REGID(0), APPEND(VARL("rh"), VARL("rl")));
	if (!eff) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	bool is_signed = insn->id == ARM_INS_QADD16 || insn->id == ARM_INS_QSUB16 || insn->id == ARM_INS_QASX ||
		insn->id == ARM_INS_QSAX;
	RzILOpBitVector *(*cast)(ut32 length, RzILOpBitVector *val) = is_signed ? rz_il_op_new_signed : rz_il_op_new_unsigned;
	RzILOpBitVector *al = cast(17, UNSIGNED(16, a));
	RzILOpBitVector *ah = cast(17, UNSIGNED(16, SHIFTR0(DUP(a), UN(5, 16))));
	RzILOpBitVector *bl = cast(17, UNSIGNED(16, b));
	RzILOpBitVector *bh = cast(17, UNSIGNED(16, SHIFTR0(DUP(b), UN(5, 16))));
	bool l_sub, h_sub;
	RzILOpBitVector *l, *h;
	switch (insn->id) {
	case ARM_INS_QSUB16:
	case ARM_INS_UQSUB16:
		l_sub = true;
		h_sub = true;
		l = SUB(al, bl);
		h = SUB(ah, bh);
		break;
	case ARM_INS_QASX:
	case ARM_INS_UQASX:
		l_sub = true;
		h_sub = false;
		l = SUB(al, bh);
		h = ADD(ah, bl);
		break;
	case ARM_INS_QSAX:
	case ARM_INS_UQSAX:
		l_sub = false;
		h_sub = true;
		l = ADD(al, bh);
		h = SUB(ah, bl);
		break;
	default: // ARM_INS_QADD16, ARM_INS_UQADD16
		l_sub = false;
		h_sub = false;
		l = ADD(al, bl);
		h = ADD(ah, bh);
		break;
	}
	return SEQ3(saturate(is_signed, l_sub, "rl", 16, l, 17, false), saturate(is_signed, h_sub, "rh", 16, h, 17, false),
		eff);
}

/**
 * Capstone: ARM_INS_QADD8, ARM_INS_QSUB8, ARM_INS_UQADD8, ARM_INS_UQSUB8
 * ARM: qadd8, qsub8, uqadd8, uqsub8
 */
static RzILOpEffect *qadd8(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpEffect *eff = write_reg(REGID(0), APPEND(APPEND(VARL("rb3"), VARL("rb2")), APPEND(VARL("rb1"), VARL("rb0"))));
	if (!eff) {
		return NULL;
	}
	bool is_signed = insn->id == ARM_INS_QADD8 || insn->id == ARM_INS_QSUB8;
	bool is_sub = insn->id == ARM_INS_QSUB8 || insn->id == ARM_INS_UQSUB8;
	RzILOpBitVector *(*cast)(ut32 length, RzILOpBitVector *val) = is_signed ? rz_il_op_new_signed : rz_il_op_new_unsigned;
	return SEQ5(
		saturate(is_signed, is_sub, "rb0", 8,
			is_sub
				? SUB(cast(9, UNSIGNED(8, a)), cast(9, UNSIGNED(8, b)))
				: ADD(cast(9, UNSIGNED(8, a)), cast(9, UNSIGNED(8, b))),
			9, false),
		saturate(is_signed, is_sub, "rb1", 8,
			is_sub
				? SUB(cast(9, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 8)))),
					  cast(9, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 8)))))
				: ADD(cast(9, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 8)))),
					  cast(9, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 8))))),
			9, false),
		saturate(is_signed, is_sub, "rb2", 8,
			is_sub
				? SUB(cast(9, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 16)))),
					  cast(9, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 16)))))
				: ADD(cast(9, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 16)))),
					  cast(9, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 16))))),
			9, false),
		saturate(is_signed, is_sub, "rb3", 8,
			is_sub
				? SUB(cast(9, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 24)))),
					  cast(9, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 24)))))
				: ADD(cast(9, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 24)))),
					  cast(9, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 24))))),
			9, false),
		eff);
}

/**
 * Capstone: ARM_INS_RBIT
 * ARM: rbit
 */
static RzILOpEffect *rbit(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *v = ARG(1);
	if (!v) {
		return NULL;
	}
	RzILOpEffect *eff = write_reg(REGID(0), VARL("r"));
	if (!eff) {
		return NULL;
	}
	return SEQ5(
		SETL("v", v),
		SETL("i", U32(0x20)),
		SETL("r", U32(0x0)),
		REPEAT(INV(IS_ZERO(VARL("v"))),
			SEQ3(
				SETL("i", SUB(VARL("i"), U32(1))),
				SETL("r", LOGOR(VARL("r"), ITE(LSB(VARL("v")), SHIFTL0(U32(1), VARL("i")), U32(0)))),
				SETL("v", SHIFTR0(VARL("v"), UN(5, 1))))),
		eff);
}

/**
 * Capstone: ARM_INS_REV, ARM_INS_REV16
 * ARM: rev, rev16
 */
static RzILOpEffect *rev(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *v = ARG(1);
	if (!v) {
		return NULL;
	}
	RzILOpBitVector *l = APPEND(UNSIGNED(8, v), UNSIGNED(8, SHIFTR0(DUP(v), UN(5, 8))));
	RzILOpBitVector *h = APPEND(UNSIGNED(8, SHIFTR0(DUP(v), UN(5, 16))), UNSIGNED(8, SHIFTR0(DUP(v), UN(5, 24))));
	return write_reg(REGID(0),
		insn->id == ARM_INS_REV
			? APPEND(l, h)
			: APPEND(h, l));
}

/**
 * Capstone: ARM_INS_REVSH
 * ARM: revsh
 */
static RzILOpEffect *revsh(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *v = ARG(1);
	if (!v) {
		return NULL;
	}
	return write_reg(REGID(0),
		LET("r", APPEND(UNSIGNED(8, v), UNSIGNED(8, SHIFTR0(DUP(v), UN(5, 8)))), SIGNED(32, VARLP("r"))));
}

/**
 * Capstone: ARM_INS_RFEDA, ARM_INS_RFEDB, ARM_INS_RFEIA, ARM_INS_RFEIB
 * ARM: rfeda, rfedb, rfaia, rfeib
 */
static RzILOpEffect *rfe(cs_insn *insn, bool is_thumb) {
	if (!ISMEM(0)) {
		return NULL;
	}
	RzILOpBitVector *base = MEMBASE(0);
	if (!base) {
		return NULL;
	}
	RzILOpEffect *wb = NULL;
	bool wordhigher = insn->id == ARM_INS_RFEDA || insn->id == ARM_INS_RFEIB;
	bool increment = insn->id == ARM_INS_RFEIA || insn->id == ARM_INS_RFEIB;
	if (ISWRITEBACK32()) {
		wb = write_reg(REGID(0),
			increment ? ADD(DUP(base), U32(8)) : SUB(DUP(base), U32(8)));
		if (!wb) {
			rz_il_op_pure_free(base);
			return NULL;
		}
	}
	RzILOpBitVector *addr = increment ? base : SUB(base, U32(8));
	if (wordhigher) {
		addr = ADD(addr, U32(4));
	}
	return SEQ5(
		SETL("addr", addr),
		SETL("tgt", LOADW(32, VARL("addr"))),
		SETL("spsr_value", LOADW(32, ADD(VARL("addr"), U32(4)))),
		update_flags_from_cpsr(VARL("spsr_value"), true, true),
		wb ? SEQ2(wb, JMP(VARL("tgt"))) : JMP(VARL("tgt")));
}

/**
 * Capstone: ARM_INS_SADD16, ARM_INS_SHADD16, ARM_INS_SASX, ARM_INS_SSAX, ARM_INS_SHASX, ARM_INS_SHSAX,
 *           ARM_INS_SSUB16, ARM_INS_SHSUB16
 *           ARM_INS_UADD16, ARM_INS_UHADD16, ARM_INS_UASX, ARM_INS_USAX, ARM_INS_UHASX, ARM_INS_UHSAX,
 *           ARM_INS_USUB16, ARM_INS_UHSUB16
 * ARM: sadd16, shadd16, sasx, ssax, shasx, shsax, ssub16, shsub16
 *      uadd16, uhadd16, uasx, usax, uhasx, uhsax, usub16, uhsub16
 */
static RzILOpEffect *sadd16(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpBitVector *al = UNSIGNED(16, a);
	RzILOpBitVector *ah = UNSIGNED(16, SHIFTR0(DUP(a), UN(5, 16)));
	RzILOpBitVector *bl = UNSIGNED(16, b);
	RzILOpBitVector *bh = UNSIGNED(16, SHIFTR0(DUP(b), UN(5, 16)));
	bool is_signed = insn->id == ARM_INS_SADD16 || insn->id == ARM_INS_SHADD16 || insn->id == ARM_INS_SASX ||
		insn->id == ARM_INS_SSAX || insn->id == ARM_INS_SHASX || insn->id == ARM_INS_SHSAX ||
		insn->id == ARM_INS_SSUB16 || insn->id == ARM_INS_SHSUB16;
	RzILOpBitVector *(*cast)(ut32 length, RzILOpBitVector *val) = is_signed ? rz_il_op_new_signed : rz_il_op_new_unsigned;
	al = cast(17, al);
	ah = cast(17, ah);
	bl = cast(17, bl);
	bh = cast(17, bh);
	RzILOpBitVector *l, *h;
	bool halve = false;
	bool l_add = false;
	bool h_add = false;
	switch (insn->id) {
	case ARM_INS_SHASX:
	case ARM_INS_UHASX:
		halve = true;
		// fallthrough
	case ARM_INS_SASX:
	case ARM_INS_UASX:
		l = SUB(al, bh);
		h = ADD(ah, bl);
		h_add = true;
		break;

	case ARM_INS_SHSAX:
	case ARM_INS_UHSAX:
		halve = true;
		// fallthrough
	case ARM_INS_SSAX:
	case ARM_INS_USAX:
		l = ADD(al, bh);
		h = SUB(ah, bl);
		l_add = true;
		break;

	case ARM_INS_SHSUB16:
	case ARM_INS_UHSUB16:
		halve = true;
		// fallthrough
	case ARM_INS_SSUB16:
	case ARM_INS_USUB16:
		l = SUB(al, bl);
		h = SUB(ah, bh);
		break;

	case ARM_INS_SHADD16:
	case ARM_INS_UHADD16:
		halve = true;
		// fallthrough
	default: // ARM_INS_SADD16, ARM_INS_SHADD16, ARM_INS_UADD16, ARM_INS_UHADD16
		l = ADD(al, bl);
		h = ADD(ah, bh);
		l_add = true;
		h_add = true;
		break;
	}
	bool set_ge = !halve;
	RzILOpBitVector *res = halve
		? APPEND(UNSIGNED(16, SHIFTRA(VARL("res1"), UN(4, 1))),
			  UNSIGNED(16, SHIFTRA(VARL("res0"), UN(4, 1))))
		: APPEND(UNSIGNED(16, VARL("res1")), UNSIGNED(16, VARL("res0")));
	RzILOpEffect *eff = write_reg(REGID(0), res);
	if (!eff) {
		rz_il_op_pure_free(l);
		rz_il_op_pure_free(h);
		return NULL;
	}
	if (set_ge) {
		// GE is the carry out of an unsigned sum, otherwise whether the result is >= 0
		ut64 l_tval = !is_signed && l_add ? 3 : 0;
		ut64 h_tval = !is_signed && h_add ? 3 : 0;
		eff = SEQ2(
			SETG("gef",
				APPEND(
					ITE(MSB(VARL("res1")), UN(2, h_tval), UN(2, 3 - h_tval)),
					ITE(MSB(VARL("res0")), UN(2, l_tval), UN(2, 3 - l_tval)))),
			eff);
	}
	return SEQ3(SETL("res0", l), SETL("res1", h), eff);
}

/**
 * Capstone: ARM_INS_SADD8, ARM_INS_SHADD8, ARM_INS_SSUB8, ARM_INS_SHSUB8
 *           ARM_INS_UADD8, ARM_INS_UHADD8, ARM_INS_USUB8, ARM_INS_UHSUB8
 * ARM: sadd8, shadd8, ssub8, shsub8, uadd8, uhadd8, usub8, uhsub8
 */
static RzILOpEffect *sadd8(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpBitVector *a0 = UNSIGNED(8, a);
	RzILOpBitVector *a1 = UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 8)));
	RzILOpBitVector *a2 = UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 16)));
	RzILOpBitVector *a3 = UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 24)));
	RzILOpBitVector *b0 = UNSIGNED(8, b);
	RzILOpBitVector *b1 = UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 8)));
	RzILOpBitVector *b2 = UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 16)));
	RzILOpBitVector *b3 = UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 24)));
	RzILOpBitVector *r0, *r1, *r2, *r3;
	bool halve = false;
	bool add = false;
	switch (insn->id) {
	case ARM_INS_SHSUB8:
	case ARM_INS_UHSUB8:
		halve = true;
		// fallthrough
	case ARM_INS_SSUB8:
	case ARM_INS_USUB8:
		r0 = SUB(a0, b0);
		r1 = SUB(a1, b1);
		r2 = SUB(a2, b2);
		r3 = SUB(a3, b3);
		break;

	case ARM_INS_SHADD8:
	case ARM_INS_UHADD8:
		halve = true;
		// fallthrough
	default: // ARM_INS_SADD8, ARM_INS_UADD8
		r0 = ADD(a0, b0);
		r1 = ADD(a1, b1);
		r2 = ADD(a2, b2);
		r3 = ADD(a3, b3);
		add = true;
		break;
	}
	bool set_ge = !halve;
	bool is_signed = insn->id == ARM_INS_SADD8 || insn->id == ARM_INS_SHADD8 || insn->id == ARM_INS_SSUB8 ||
		insn->id == ARM_INS_SHSUB8;
	// Retroactively patch the ops to extend to 9 before the calculation because ge and the halving need the carry
	// Note: add/sub members here use the same structure, so using just `.add` is fine.
	RzILOpBitVector *(*cast)(ut32 length, RzILOpBitVector *val) = is_signed ? rz_il_op_new_signed : rz_il_op_new_unsigned;
	r0->op.add.x = cast(9, r0->op.add.x);
	r0->op.add.y = cast(9, r0->op.add.y);
	r1->op.add.x = cast(9, r1->op.add.x);
	r1->op.add.y = cast(9, r1->op.add.y);
	r2->op.add.x = cast(9, r2->op.add.x);
	r2->op.add.y = cast(9, r2->op.add.y);
	r3->op.add.x = cast(9, r3->op.add.x);
	r3->op.add.y = cast(9, r3->op.add.y);
	RzILOpBitVector *res;
	if (halve) {
		res = APPEND(
			APPEND(
				UNSIGNED(8, SHIFTRA(VARL("res3"), UN(3, 1))),
				UNSIGNED(8, SHIFTRA(VARL("res2"), UN(3, 1)))),
			APPEND(
				UNSIGNED(8, SHIFTRA(VARL("res1"), UN(3, 1))),
				UNSIGNED(8, SHIFTRA(VARL("res0"), UN(3, 1)))));
	} else {
		res = APPEND(
			APPEND(
				UNSIGNED(8, VARL("res3")),
				UNSIGNED(8, VARL("res2"))),
			APPEND(
				UNSIGNED(8, VARL("res1")),
				UNSIGNED(8, VARL("res0"))));
	}
	RzILOpEffect *eff = write_reg(REGID(0), res);
	if (!eff) {
		rz_il_op_pure_free(r0);
		rz_il_op_pure_free(r1);
		rz_il_op_pure_free(r2);
		rz_il_op_pure_free(r3);
		return NULL;
	}
	if (set_ge) {
		// GE is the carry out of an unsigned sum, otherwise whether the result is >= 0
		ut64 tval = !is_signed && add ? 1 : 0;
		ut64 fval = 1 - tval;
		eff = SEQ2(
			SETG("gef",
				APPEND(
					APPEND(
						ITE(MSB(VARL("res3")), UN(1, tval), UN(1, fval)),
						ITE(MSB(VARL("res2")), UN(1, tval), UN(1, fval))),
					APPEND(
						ITE(MSB(VARL("res1")), UN(1, tval), UN(1, fval)),
						ITE(MSB(VARL("res0")), UN(1, tval), UN(1, fval))))),
			eff);
	}
	return SEQ5(
		SETL("res0", r0),
		SETL("res1", r1),
		SETL("res2", r2),
		SETL("res3", r3),
		eff);
}

/**
 * Capstone: ARM_INS_SEL
 * ARM: sel
 */
static RzILOpEffect *sel(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	return write_reg(REGID(0),
		APPEND(
			APPEND(
				UNSIGNED(8, SHIFTR0(ITE(IS_ZERO(LOGAND(VARG("gef"), UN(4, 1 << 3))), b, a), UN(5, 24))),
				UNSIGNED(8,
					SHIFTR0(ITE(IS_ZERO(LOGAND(VARG("gef"), UN(4, 1 << 2))), DUP(b), DUP(a)),
						UN(5, 16)))),
			APPEND(
				UNSIGNED(8,
					SHIFTR0(ITE(IS_ZERO(LOGAND(VARG("gef"), UN(4, 1 << 1))), DUP(b), DUP(a)),
						UN(5, 8))),
				UNSIGNED(8, ITE(IS_ZERO(LOGAND(VARG("gef"), UN(4, 1))), DUP(b), DUP(a))))));
}

/**
 * Capstone: ARM_INS_SBFX, ARM_INS_UBFX
 * ARM: sbfx, ubfx
 */
static RzILOpEffect *sbfx(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISIMM(2) || !ISIMM(3)) {
		return NULL;
	}
	RzILOpBitVector *val = REG(1);
	if (!val) {
		return NULL;
	}
	val = UNSIGNED(IMM(3), SHIFTR0(val, UN(5, IMM(2))));
	val = insn->id == ARM_INS_SBFX ? SIGNED(32, val) : UNSIGNED(32, val);
	return write_reg(REGID(0), val);
}

/**
 * Capstone: ARM_INS_SDIV
 * ARM: sdiv
 */
static RzILOpEffect *sdiv(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	return write_reg(REGID(0),
		ITE(EQ(b, U32(0)), U32(0),
			ITE(AND(EQ(a, U32(0x80000000)), EQ(DUP(b), U32(0xffffffff))),
				U32(0x80000000),
				SDIV(DUP(a), DUP(b)))));
}

/**
 * Capstone: ARM_INS_UDIV
 * ARM: udiv
 */
static RzILOpEffect *udiv(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	return write_reg(REGID(0),
		ITE(EQ(b, U32(0)), U32(0),
			DIV(a, DUP(b))));
}

/**
 * Capstone: ARM_INS_UMAAL
 * ARM: umaal
 */
static RzILOpEffect *umaal(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISDST(1)) {
		return NULL;
	}
	RzILOpBitVector *dl = ARG(0);
	RzILOpBitVector *dh = ARG(1);
	RzILOpBitVector *a = ARG(2);
	RzILOpBitVector *b = ARG(3);
	RzILOpEffect *wl = write_reg(REGID(0), UNSIGNED(32, VARL("res")));
	RzILOpEffect *wh = write_reg(REGID(1), UNSIGNED(32, SHIFTR0(VARL("res"), UN(6, 32))));
	if (!dl || !dh || !a || !b || !wl || !wh) {
		rz_il_op_pure_free(dl);
		rz_il_op_pure_free(dh);
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_effect_free(wl);
		rz_il_op_effect_free(wh);
		return NULL;
	}
	return SEQ3(
		SETL("res", ADD(ADD(MUL(UNSIGNED(64, a), UNSIGNED(64, b)), UNSIGNED(64, dl)), UNSIGNED(64, dh))),
		wl, wh);
}

/**
 * Capstone: ARM_INS_UMULL
 * ARM: umull
 */
static RzILOpEffect *umull(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISDST(1)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(2);
	RzILOpBitVector *b = ARG(3);
	RzILOpEffect *wl = write_reg(REGID(0), UNSIGNED(32, VARL("res")));
	RzILOpEffect *wh = write_reg(REGID(1), UNSIGNED(32, SHIFTR0(VARL("res"), UN(6, 32))));
	if (!a || !b || !wl || !wh) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_effect_free(wl);
		rz_il_op_effect_free(wh);
		return NULL;
	}
	if (insn->detail->arm.update_flags) {
		return SEQ4(
			SETL("res", MUL(UNSIGNED(64, a), UNSIGNED(64, b))),
			wl, wh, update_flags_zn(VARL("res")));
	} else {
		return SEQ3(SETL("res", MUL(UNSIGNED(64, a), UNSIGNED(64, b))), wl, wh);
	}
}

static RzILOpBitVector *absdiff(RzILOpBitVector *a, RzILOpBitVector *b) {
	return LET("a", a,
		LET("b", b, ITE(ULE(VARLP("a"), VARLP("b")), SUB(VARLP("b"), VARLP("a")), SUB(VARLP("a"), VARLP("b")))));
}

/**
 * Capstone: ARM_INS_USAD8, ARM_INS_USADA8
 * ARM: usad8, usada8
 */
static RzILOpEffect *usad8(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	bool have_acc = insn->id == ARM_INS_USADA8;
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	RzILOpBitVector *acc = have_acc ? ARG(3) : NULL;
	if (!a || !b || (have_acc && !acc)) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(acc);
		return NULL;
	}
	RzILOpBitVector *a0 = UNSIGNED(32, UNSIGNED(8, a));
	RzILOpBitVector *a1 = UNSIGNED(32, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 8))));
	RzILOpBitVector *a2 = UNSIGNED(32, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 16))));
	RzILOpBitVector *a3 = UNSIGNED(32, UNSIGNED(8, SHIFTR0(DUP(a), UN(5, 24))));
	RzILOpBitVector *b0 = UNSIGNED(32, UNSIGNED(8, b));
	RzILOpBitVector *b1 = UNSIGNED(32, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 8))));
	RzILOpBitVector *b2 = UNSIGNED(32, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 16))));
	RzILOpBitVector *b3 = UNSIGNED(32, UNSIGNED(8, SHIFTR0(DUP(b), UN(5, 24))));
	RzILOpBitVector *sum = ADD(absdiff(a0, b0), ADD(absdiff(a1, b1), ADD(absdiff(a2, b2), absdiff(a3, b3))));
	if (have_acc) {
		sum = ADD(acc, sum);
	}
	return write_reg(REGID(0), sum);
}

/**
 * Capstone: ARM_INS_SMLABB, ARM_INS_SMLABT, ARM_INS_SMLATB, ARM_INS_SMLATT, ARM_INS_SMLAD, ARM_INS_SMLADX, ARM_INS_SMLSD, ARM_INS_SMLSDX
 * ARM: smlabb, smlabt, smlatb, smlatt, smlad, smladx, smlsd, smlsdx
 */
static RzILOpEffect *smlabb(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *ra = ARG(1);
	RzILOpBitVector *rb = ARG(2);
	RzILOpBitVector *acc = ARG(3);
	if (!ra || !rb || !acc) {
		rz_il_op_pure_free(ra);
		rz_il_op_pure_free(rb);
		rz_il_op_pure_free(acc);
		return NULL;
	}
	RzILOpBitVector *a = ra;
	RzILOpBitVector *b = rb;
	bool exchange_b = insn->id == ARM_INS_SMLADX || insn->id == ARM_INS_SMLSDX;
	if (insn->id == ARM_INS_SMLATB || insn->id == ARM_INS_SMLATT) {
		a = SHIFTR0(ra, UN(5, 16));
	}
	if (insn->id == ARM_INS_SMLABT || insn->id == ARM_INS_SMLATT || exchange_b) {
		b = SHIFTR0(rb, UN(5, 16));
	}
	a = UNSIGNED(16, a);
	b = UNSIGNED(16, b);
	RzILOpBitVector *product;
	ut32 extend_bits;
	if (insn->id == ARM_INS_SMLAD || insn->id == ARM_INS_SMLADX || insn->id == ARM_INS_SMLSD ||
		insn->id == ARM_INS_SMLSDX) {
		extend_bits = 34; // need more bits for the larger range that can be reached here
		RzILOpBitVector *ah = SIGNED(extend_bits, UNSIGNED(16, SHIFTR0(DUP(ra), UN(5, 16))));
		RzILOpBitVector *bh = SIGNED(extend_bits, UNSIGNED(16, exchange_b ? DUP(rb) : SHIFTR0(DUP(rb), UN(5, 16))));
		RzILOpBitVector *proda = MUL(SIGNED(extend_bits, a), SIGNED(extend_bits, b));
		RzILOpBitVector *prodb = MUL(ah, bh);
		product = insn->id == ARM_INS_SMLSD || insn->id == ARM_INS_SMLSDX
			? SUB(proda, prodb)
			: ADD(proda, prodb);
	} else {
		extend_bits = 33;
		product = MUL(SIGNED(extend_bits, a), SIGNED(extend_bits, b));
	}
	RzILOpEffect *eff = write_reg(REGID(0), UNSIGNED(32, VARL("res")));
	if (!eff) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(acc);
		return NULL;
	}
	return SEQ3(
		SETL("res", ADD(product, SIGNED(extend_bits, acc))),
		eff,
		BRANCH(INV(EQ(VARL("res"), SIGNED(extend_bits, REG(0)))), SETG("qf", IL_TRUE), NULL));
}

/**
 * Capstone: ARM_INS_SMLAL, ARM_INS_SMLALBB, ARM_INS_SMLALBT, ARM_INS_SMLALTB, ARM_INS_SMLALTT, ARM_INS_SMLALD, ARM_INS_SMLALDX,
 *           ARM_INS_SMLSLD, ARM_INS_SMLSLDX, ARM_INS_UMLAL
 * ARM: smlal, smlals, smlalbb, smlalbt, smlaltb, smlaltt, smlald, smlaldx, smlsld, smlsldx, umlal, umlals
 */
static RzILOpEffect *smlal(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0) || !ISDST(1)) {
		return NULL;
	}
	RzILOpBitVector *dl = ARG(0);
	RzILOpBitVector *dh = ARG(1);
	RzILOpBitVector *ra = ARG(2);
	RzILOpBitVector *rb = ARG(3);
	RzILOpEffect *wl = write_reg(REGID(0), UNSIGNED(32, VARL("res")));
	RzILOpEffect *wh = write_reg(REGID(1), UNSIGNED(32, SHIFTR0(VARL("res"), UN(6, 32))));
	if (!dl || !dh || !ra || !rb || !wl || !wh) {
		rz_il_op_pure_free(dl);
		rz_il_op_pure_free(dh);
		rz_il_op_pure_free(ra);
		rz_il_op_pure_free(rb);
		rz_il_op_effect_free(wl);
		rz_il_op_effect_free(wh);
		return NULL;
	}
	RzILOpBitVector *a = ra;
	RzILOpBitVector *b = rb;
	bool exchange_b = insn->id == ARM_INS_SMLALDX || insn->id == ARM_INS_SMLSLDX;
	if (insn->id == ARM_INS_SMLALTB || insn->id == ARM_INS_SMLALTT) {
		a = SHIFTR0(ra, UN(5, 16));
	}
	if (insn->id == ARM_INS_SMLALBT || insn->id == ARM_INS_SMLALTT || exchange_b) {
		b = SHIFTR0(rb, UN(5, 16));
	}
	if (insn->id == ARM_INS_SMLALBB || insn->id == ARM_INS_SMLALBT || insn->id == ARM_INS_SMLALTB ||
		insn->id == ARM_INS_SMLALTT || insn->id == ARM_INS_SMLALD || insn->id == ARM_INS_SMLALDX ||
		insn->id == ARM_INS_SMLSLD || insn->id == ARM_INS_SMLSLDX) {
		a = UNSIGNED(16, a);
		b = UNSIGNED(16, b);
	}
	if (insn->id == ARM_INS_UMLAL) {
		a = UNSIGNED(64, a);
		b = UNSIGNED(64, b);
	} else {
		a = SIGNED(64, a);
		b = SIGNED(64, b);
	}
	RzILOpBitVector *product;
	if (insn->id == ARM_INS_SMLALD || insn->id == ARM_INS_SMLALDX || insn->id == ARM_INS_SMLSLD ||
		insn->id == ARM_INS_SMLSLDX) {
		RzILOpBitVector *ah = SIGNED(64, UNSIGNED(16, SHIFTR0(DUP(ra), UN(5, 16))));
		RzILOpBitVector *bh = SIGNED(64, UNSIGNED(16, exchange_b ? DUP(rb) : SHIFTR0(DUP(rb), UN(5, 16))));
		product = insn->id == ARM_INS_SMLSLD || insn->id == ARM_INS_SMLSLDX
			? SUB(MUL(a, b), MUL(ah, bh))
			: ADD(MUL(a, b), MUL(ah, bh));
	} else {
		product = MUL(a, b);
	}
	RzILOpBitVector *res = ADD(product, APPEND(dh, dl));
	return insn->detail->arm.update_flags
		? SEQ4(SETL("res", res), update_flags_zn(VARL("res")), wl, wh)
		: SEQ3(SETL("res", res), wl, wh);
}

/**
 * Capstone: ARM_INS_SMLAWB, ARM_INS_SMLAWT
 * ARM: smlawb, smlawt
 */
static RzILOpEffect *smlaw(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	RzILOpBitVector *acc = ARG(3);
	RzILOpBitVector *rres = ARG(0);
	RzILOpEffect *eff = write_reg(REGID(0), UNSIGNED(32, VARL("res")));
	if (!a || !b || !acc || !rres || !eff) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(acc);
		rz_il_op_pure_free(rres);
		rz_il_op_effect_free(eff);
		return NULL;
	}
	a = SIGNED(64, a);
	b = SIGNED(64, insn->id == ARM_INS_SMLAWT ? SHIFTRA(b, UN(5, 16)) : UNSIGNED(16, b));
	acc = SIGNED(64, acc);
	return SEQ3(
		SETL("res", ADD(SHIFTR0(MUL(a, b), UN(6, 16)), acc)),
		eff,
		BRANCH(INV(EQ(UNSIGNED(48, VARL("res")), SIGNED(48, rres))), SETG("qf", IL_TRUE), NULL));
}

/**
 * Capstone: ARM_INS_SMMLA, ARM_INS_SMMLAR, ARM_INS_SMMLS, ARM_INS_SMMLSR
 * ARM: smmla, smmlar, smmls, smmlsr
 */
static RzILOpEffect *smmla(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	RzILOpBitVector *acc = ARG(3);
	if (!a || !b || !acc) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		rz_il_op_pure_free(acc);
		return NULL;
	}
	RzILOpBitVector *res = insn->id == ARM_INS_SMMLS || insn->id == ARM_INS_SMMLSR
		? SUB(APPEND(acc, U32(0)), MUL(SIGNED(64, a), SIGNED(64, b)))
		: ADD(MUL(SIGNED(64, a), SIGNED(64, b)), APPEND(acc, U32(0)));
	if (insn->id == ARM_INS_SMMLAR || insn->id == ARM_INS_SMMLSR) {
		res = ADD(res, U64(0x80000000));
	}
	return write_reg(REGID(0), UNSIGNED(32, SHIFTR0(res, UN(6, 32))));
}

/**
 * Capstone: ARM_INS_SMMUL, ARM_INS_SMMULR
 * ARM: smmul, smmulr
 */
static RzILOpEffect *smmul(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *a = ARG(1);
	RzILOpBitVector *b = ARG(2);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpBitVector *res = MUL(SIGNED(64, a), SIGNED(64, b));
	if (insn->id == ARM_INS_SMMULR) {
		res = ADD(res, U64(0x80000000));
	}
	return write_reg(REGID(0), UNSIGNED(32, SHIFTR0(res, UN(6, 32))));
}

/**
 * Capstone: ARM_INS_SMUAD, ARM_INS_SMUADX
 * ARM: smuad
 */
static RzILOpEffect *smuad(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *ra = ARG(1);
	RzILOpBitVector *rb = ARG(2);
	RzILOpEffect *eff = write_reg(REGID(0), UNSIGNED(32, VARL("res")));
	if (!ra || !rb || !eff) {
		rz_il_op_pure_free(ra);
		rz_il_op_pure_free(rb);
		rz_il_op_effect_free(eff);
		return NULL;
	}
	RzILOpBitVector *al = SIGNED(33, UNSIGNED(16, ra));
	RzILOpBitVector *ah = SIGNED(33, UNSIGNED(16, SHIFTR0(DUP(ra), UN(5, 16))));
	RzILOpBitVector *bl = SIGNED(33, UNSIGNED(16, rb));
	RzILOpBitVector *bh = SIGNED(33, UNSIGNED(16, SHIFTR0(DUP(rb), UN(5, 16))));
	if (insn->id == ARM_INS_SMUADX) {
		RzILOpBitVector *tmp = bl;
		bl = bh;
		bh = tmp;
	}
	return SEQ3(
		SETL("res", ADD(MUL(al, bl), MUL(ah, bh))),
		eff,
		BRANCH(XOR(MSB(VARL("res")), MSB(REG(0))), SETG("qf", IL_TRUE), NULL));
}

/**
 * Capstone: ARM_INS_SMULBB, ARM_INS_SMULBT, ARM_INS_SMULTB, ARM_INS_SMULTT, ARM_INS_SMUSD, ARM_INS_SMUSDX
 * ARM: smulbb, smulbt, smultb, smultt, smusd, smusdx
 */
static RzILOpEffect *smulbb(cs_insn *insn, bool is_thumb) {
	if (!ISDST(0)) {
		return NULL;
	}
	RzILOpBitVector *ra = ARG(1);
	RzILOpBitVector *rb = ARG(2);
	if (!ra || !rb) {
		rz_il_op_pure_free(ra);
		rz_il_op_pure_free(rb);
		return NULL;
	}
	RzILOpBitVector *a = ra;
	RzILOpBitVector *b = rb;
	if (insn->id == ARM_INS_SMULTB || insn->id == ARM_INS_SMULTT) {
		a = SHIFTR0(a, UN(5, 16));
	}
	if (insn->id == ARM_INS_SMULBT || insn->id == ARM_INS_SMULTT || insn->id == ARM_INS_SMUSDX) {
		b = SHIFTR0(b, UN(5, 16));
	}
	a = UNSIGNED(16, a);
	b = UNSIGNED(16, b);
	RzILOpBitVector *res = MUL(SIGNED(32, a), SIGNED(32, b));
	if (insn->id == ARM_INS_SMUSD || insn->id == ARM_INS_SMUSDX) {
		res = SUB(res,
			MUL(
				SIGNED(32, UNSIGNED(16, SHIFTR0(DUP(ra), UN(5, 16)))),
				SIGNED(32,
					UNSIGNED(16, insn->id == ARM_INS_SMUSDX ? DUP(rb) : SHIFTR0(DUP(rb), UN(5, 16))))));
	}
	return write_reg(REGID(0), res);
}

/**
 * Capstone: ARM_INS_TBB, ARM_INS_TBH
 * ARM: tbb, tbh
 */
static RzILOpEffect *tbb(cs_insn *insn, bool is_thumb) {
	RzILOpBitVector *addr = ARG(0);
	if (!addr) {
		return NULL;
	}
	RzILOpBitVector *off = insn->id == ARM_INS_TBB ? LOAD(addr) : LOADW(16, addr);
	return JMP(ADD(U32(PC(insn->address, is_thumb)), SHIFTL0(UNSIGNED(32, off), UN(5, 1))));
}

/*
 * VFP and Advanced SIMD
 *
 * An instruction on vectors builds its whole result from the elements of its
 * operands before it writes the destination, which may be an operand as well.
 *
 * Of the FPSCR the VFP instructions use the rounding mode. The bits FZ, FZ16,
 * DN and AHP are taken as clear and the exceptions are not recorded. Advanced
 * SIMD has the "Standard FPSCR value": it rounds to nearest, gives the default
 * NaN and flushes denormal numbers to zero.
 */

/**
 * \brief Whether \p op is an S, D or Q register
 */
static bool is_vec_reg(const cs_arm_op *op) {
	return op->type == ARM_OP_REG && !is_core_reg(op->reg);
}

/**
 * \brief Whether the first \p n operands are S, D or Q registers
 */
static bool are_vec_regs(cs_insn *insn, ut32 n) {
	if (OPCOUNT() < n) {
		return false;
	}
	for (ut32 i = 0; i < n; i++) {
		if (!is_vec_reg(&INSOP(i))) {
			return false;
		}
	}
	return true;
}

/**
 * \brief Index of the scalar that \p op selects from its register, or -1
 */
static int scalar_index(const cs_arm_op *op) {
	return op->neon_lane != -1 ? op->neon_lane : op->vector_index;
}

/**
 * \brief How many elements of \p elem_bits an instruction handles in \p reg, one in an S register
 */
static ut32 lane_count(arm_reg reg, ut32 elem_bits) {
	return is_single_reg(reg) ? 1 : reg_bits(reg) / elem_bits;
}

/**
 * \brief Whether a floating-point instruction on \p reg is one of the VFP: on an S register or a double in a D register
 */
static bool is_vfp(arm_reg reg, RzFloatFormat fmt) {
	return is_single_reg(reg) || fmt == RZ_FLOAT_IEEE754_BIN_64;
}

/**
 * \brief Put \p lane above the elements in \p vec, which is NULL for the first one
 */
static RzILOpBitVector *append_lane(RZ_NULLABLE RZ_OWN RzILOpBitVector *vec, RZ_OWN RzILOpBitVector *lane) {
	return vec ? APPEND(lane, vec) : lane;
}

/**
 * \brief Write \p v of \p elem_bits to an element of a D or Q register
 */
static RzILOpEffect *write_reg_lane(arm_reg reg, ut32 lane, ut32 elem_bits, RZ_OWN RzILOpBitVector *v) {
	if (reg >= ARM_REG_Q0 && reg <= ARM_REG_Q15) {
		ut32 lanes = 64 / elem_bits;
		reg = ARM_REG_D0 + (reg - ARM_REG_Q0) * 2 + lane / lanes;
		lane %= lanes;
	}
	if (reg < ARM_REG_D0 || reg > ARM_REG_D31 || (lane + 1) * elem_bits > 64) {
		rz_il_op_pure_free(v);
		return NULL;
	}
	if (elem_bits == 64) {
		return write_reg(reg, v);
	}
	ut32 offset = lane * elem_bits;
	v = UNSIGNED(64, v);
	return write_reg(reg,
		LOGOR(LOGAND(read_reg(0, reg), U64(~(rz_num_bitmask(elem_bits) << offset))),
			offset ? SHIFTL0(v, UN(6, offset)) : v));
}

/**
 * \brief The bits of \p value in the format \p fmt
 */
static ut64 fp_bits(double value, RzFloatFormat fmt) {
	RzFloat *f64 = rz_float_new_from_f64(value);
	RzFloat *f = rz_float_convert(f64, fmt, RZ_FLOAT_RMODE_RNE);
	ut64 bits = rz_bv_to_ut64(f->s);
	rz_float_free(f);
	rz_float_free(f64);
	return bits;
}

/**
 * \brief The immediate operand \p n, repeated to fill \p reg
 */
static RZ_NULLABLE RzILOpBitVector *vec_imm(cs_insn *insn, int n, arm_reg reg) {
	arm_vectordata_type dt = VVEC_DT(insn);
	ut32 elem_bits = arm_data_width(dt);
	ut32 bits = reg_bits(reg);
	if (!elem_bits || elem_bits > bits) {
		return NULL;
	}
	ut64 elem;
	if (ISFPIMM(n)) {
		RzFloatFormat fmt = dt2fmt(dt);
		if (fmt == RZ_FLOAT_UNK) {
			return NULL;
		}
		elem = fp_bits(FPIMM(n), fmt);
	} else {
		elem = (ut64)INSOP(n).imm & rz_num_bitmask(elem_bits);
	}
	if (bits == 32) {
		return UN(32, elem);
	}
	for (ut32 w = elem_bits; w < 64; w *= 2) {
		elem |= elem << w;
	}
	return bits == 128 ? APPEND(U64(elem), U64(elem)) : U64(elem);
}

/**
 * Capstone: ARM_INS_VMOV, ARM_INS_VMVN
 * ARM: vmov, vmvn
 */
static RzILOpEffect *vmov(cs_insn *insn, bool is_thumb) {
	if (OPCOUNT() < 2 || !ISREG(0) || (!ISIMM(1) && !ISREG(1))) {
		return NULL;
	}
	bool invert = insn->id == ARM_INS_VMVN;
	if (ISIMM(1)) {
		RzILOpBitVector *imm = is_vec_reg(&INSOP(0)) ? vec_imm(insn, 1, REGID(0)) : NULL;
		return imm ? write_reg(REGID(0), invert ? LOGNOT(imm) : imm) : NULL;
	}

	if (OPCOUNT() == 3 && REG_WIDTH(0) == 64) {
		// vmov <Dm>, <Rt>, <Rt2>
		RzILOpBitVector *low = REG(1);
		RzILOpBitVector *high = REG(2);
		if (!low || !high) {
			rz_il_op_pure_free(low);
			rz_il_op_pure_free(high);
			return NULL;
		}
		return write_reg(REGID(0), APPEND(high, low));
	}
	if (OPCOUNT() == 3) {
		// vmov <Rt>, <Rt2>, <Dm>
		if (REG_WIDTH(2) != 64 || !is_writable_reg(REGID(0)) || !is_writable_reg(REGID(1))) {
			return NULL;
		}
		return SEQ2(
			write_reg(REGID(0), UNSIGNED(32, REG(2))),
			write_reg(REGID(1), UNSIGNED(32, SHIFTR0(REG(2), UN(8, 32)))));
	}
	if (OPCOUNT() == 4) {
		// vmov <Sm>, <Sm1>, <Rt>, <Rt2>
		// vmov <Rt>, <Rt2>, <Sm>, <Sm1>
		for (ut32 i = 0; i < 4; i++) {
			if (!ISREG(i) || REG_WIDTH(i) != 32 || !is_writable_reg(REGID(i))) {
				return NULL;
			}
		}
		return SEQ2(write_reg(REGID(0), REG(2)), write_reg(REGID(1), REG(3)));
	}

	int dst_lane = scalar_index(&INSOP(0));
	int src_lane = scalar_index(&INSOP(1));
	if (dst_lane != -1) {
		// vmov.<size> <Dd>[x], <Rt>
		RzILOpBitVector *val = is_core_reg(REGID(1)) && VVEC_SIZE(insn) ? REG(1) : NULL;
		return val ? write_reg_lane(REGID(0), dst_lane, VVEC_SIZE(insn), UNSIGNED(VVEC_SIZE(insn), val)) : NULL;
	}
	if (src_lane != -1) {
		// vmov.<dt> <Rt>, <Dn>[x]
		arm_vectordata_type dt = VVEC_DT(insn);
		ut32 elem_bits = dt == ARM_VECTORDATA_INVALID ? VVEC_SIZE(insn) : arm_data_width(dt);
		RzILOpBitVector *lane = elem_bits && elem_bits <= 32 ? read_reg_lane(REGID(1), src_lane, elem_bits) : NULL;
		if (!lane) {
			return NULL;
		}
		bool sign = dt == ARM_VECTORDATA_S8 || dt == ARM_VECTORDATA_S16;
		return write_reg(REGID(0), sign ? SIGNED(32, lane) : UNSIGNED(32, lane));
	}

	if (REG_WIDTH(0) != REG_WIDTH(1)) {
		return NULL;
	}
	RzILOpBitVector *val = REG(1);
	if (!val) {
		return NULL;
	}
#if CS_API_MAJOR > 4
	if (VVEC_DT(insn) == ARM_VECTORDATA_F16) {
		// vmov.f16 <Sn>, <Rt> and vmov.f16 <Rt>, <Sn>
		val = UNSIGNED(32, UNSIGNED(16, val));
	}
#endif
	return write_reg(REGID(0), invert ? LOGNOT(val) : val);
}

#if CS_API_MAJOR > 4
/**
 * Capstone: ARM_INS_VMOVX
 * ARM: vmovx
 */
static RzILOpEffect *vmovx(cs_insn *insn, bool is_thumb) {
	return are_vec_regs(insn, 2) && is_single_reg(REGID(1))
		? write_reg(REGID(0), SHIFTR0(REG(1), UN(5, 16)))
		: NULL;
}

/**
 * Capstone: ARM_INS_VMOVL, ARM_INS_VMOVN
 * ARM: vmovl, vmovn
 */
static RzILOpEffect *vmovl(cs_insn *insn, bool is_thumb) {
	ut32 src_bits = DT_WIDTH(insn);
	bool lengthen = insn->id == ARM_INS_VMOVL;
	if (!are_vec_regs(insn, 2) || src_bits < 8 || (lengthen ? REG_WIDTH(0) != 128 || REG_WIDTH(1) != 64 : REG_WIDTH(0) != 64 || REG_WIDTH(1) != 128)) {
		return NULL;
	}
	ut32 dst_bits = lengthen ? src_bits * 2 : src_bits / 2;
	bool sign = is_vec_signed(VVEC_DT(insn));
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < REG_WIDTH(0) / dst_bits; i++) {
		RzILOpBitVector *lane = read_reg_lane(REGID(1), i, src_bits);
		vec = append_lane(vec, lengthen && sign ? SIGNED(dst_bits, lane) : UNSIGNED(dst_bits, lane));
	}
	return write_reg(REGID(0), vec);
}
#endif

/**
 * Capstone: ARM_INS_VMRS
 * ARM: vmrs
 * read extension/NEON system register into core register
 */
static RzILOpEffect *vmrs(cs_insn *insn, bool is_thumb) {
	if (!ISREG(0) || !ISREG(1)) {
		return NULL;
	}

	// VMRS <Rt>, FPSCR only
	if (REGID(1) != ARM_REG_FPSCR) {
		return NULL;
	}

	// if <Rt> is APSR, transfer to flags
	if (REGID(0) == ARM_REG_APSR_NZCV) {
		RzILOpBitVector *val = VARG("fpscr");
		return SEQ4(
			SETG("nf", INV(IS_ZERO(LOGAND(val, U32(1ul << 31))))),
			SETG("zf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 30))))),
			SETG("cf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 29))))),
			SETG("vf", INV(IS_ZERO(LOGAND(DUP(val), U32(1ul << 28))))));
	}

	return write_reg(REGID(0), VARG("fpscr"));
}

/**
 * Capstone: ARM_INS_VMSR
 * ARM: vmsr
 * write core register value into extension/NEON system register
 */
static RzILOpEffect *vmsr(cs_insn *insn, bool is_thumb) {
	if (!ISREG(0) || REGID(0) != ARM_REG_FPSCR) {
		return NULL;
	}
	RzILOpBitVector *val = ARG(1);
	return val ? SETG("fpscr", val) : NULL;
}

/**
 * Capstone: ARM_INS_VAND, ARM_INS_VORR, ARM_INS_VORN, ARM_INS_VEOR, ARM_INS_VBIC,
 * vand, vorr, vorn, veor, vbic
 */
static RzILOpEffect *vbitwise(cs_insn *insn, bool is_thumb) {
	if (!are_vec_regs(insn, 1) || OPCOUNT() < 2) {
		return NULL;
	}
	// v<op> <Vd>, <Vn>, <Vm>
	// v<op>.<dt> <Vd>, #imm, only of vorr and vbic: vand and vorn are aliases of them
	int b_idx = OPCOUNT() - 1;
	RzILOpBitVector *a = REG(b_idx - 1);
	RzILOpBitVector *b = ISIMM(b_idx) ? vec_imm(insn, b_idx, REGID(0)) : REG(b_idx);
	if (!a || !b) {
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
	RzILOpBitVector *res;
	switch (insn->id) {
	case ARM_INS_VAND:
		res = LOGAND(a, b);
		break;
	case ARM_INS_VORR:
		res = LOGOR(a, b);
		break;
	case ARM_INS_VORN:
		res = LOGOR(a, LOGNOT(b));
		break;
	case ARM_INS_VEOR:
		res = LOGXOR(a, b);
		break;
	default: // ARM_INS_VBIC
		res = LOGAND(a, LOGNOT(b));
		break;
	}
	return write_reg(REGID(0), res);
}

/**
 * Capstone: ARM_INS_VBIT, ARM_INS_VBIF, ARM_INS_VBSL
 * ARM: vbit, vbif, vbsl
 */
static RzILOpEffect *vbit_insert(cs_insn *insn, bool is_thumb) {
	if (!are_vec_regs(insn, 3)) {
		return NULL;
	}
	RzILOpBitVector *d = REG(0);
	RzILOpBitVector *n = REG(1);
	RzILOpBitVector *m = REG(2);
	RzILOpBitVector *res;
	switch (insn->id) {
	case ARM_INS_VBIF:
		res = LOGOR(LOGAND(d, m), LOGAND(n, LOGNOT(DUP(m))));
		break;
	case ARM_INS_VBIT:
		res = LOGOR(LOGAND(n, m), LOGAND(d, LOGNOT(DUP(m))));
		break;
	default: // ARM_INS_VBSL
		res = LOGOR(LOGAND(n, d), LOGAND(m, LOGNOT(DUP(d))));
		break;
	}
	return write_reg(REGID(0), res);
}

/**
 * \brief The rounding mode in FPSCR.RMode, for the operations with a dynamic one
 */
static RzILOpBitVector *fpscr_rmode(void) {
	// One RzFloatRMode in every four bits, by RMode
	ut32 modes = RZ_FLOAT_RMODE_RNE | RZ_FLOAT_RMODE_RTP << 4 | RZ_FLOAT_RMODE_RTN << 8 | RZ_FLOAT_RMODE_RTZ << 12;
	return LOGAND(SHIFTR0(U32(modes), LOGAND(SHIFTR0(VARG("fpscr"), UN(5, 20)), U32(3 << 2))), U32(0xf));
}

static ut32 fmt_bits(RzFloatFormat fmt) {
	return rz_float_get_format_info(fmt, RZ_FLOAT_INFO_TOTAL_LEN);
}

/**
 * \brief The exponent bits of \p fmt
 */
static ut64 fp_exponent_mask(RzFloatFormat fmt) {
	ut32 man_bits = rz_float_get_format_info(fmt, RZ_FLOAT_INFO_MAN_LEN);
	return rz_num_bitmask(fmt_bits(fmt) - 1 - man_bits) << man_bits;
}

/**
 * \brief The highest bit of the mantissa, which is set in a quiet NaN
 */
static ut64 fp_quiet_bit(RzFloatFormat fmt) {
	return 1ull << (rz_float_get_format_info(fmt, RZ_FLOAT_INFO_MAN_LEN) - 1);
}

static RzILOpBitVector *fp_default_nan(RzFloatFormat fmt) {
	return UN(fmt_bits(fmt), fp_exponent_mask(fmt) | fp_quiet_bit(fmt));
}

/**
 * \brief The LET variable \p name, or a zero of the same sign if \p v is zero or denormal
 */
static RzILOpBitVector *zero_if_denormal(RzFloatFormat fmt, const char *name, RZ_OWN RzILOpBitVector *v) {
	ut32 bits = fmt_bits(fmt);
	return ITE(IS_ZERO(LOGAND(v, UN(bits, fp_exponent_mask(fmt)))),
		LOGAND(VARLP(name), UN(bits, 1ull << (bits - 1))),
		VARLP(name));
}

/**
 * \brief \p v as Advanced SIMD takes and gives it: a zero of the same sign if it is denormal
 */
static RzILOpBitVector *simd_flush(RzFloatFormat fmt, RZ_OWN RzILOpBitVector *v) {
	if (fmt == RZ_FLOAT_IEEE754_BIN_16) {
		// Only FZ16 would flush them
		return v;
	}
	return LET("v", v, zero_if_denormal(fmt, "v", VARLP("v")));
}

/**
 * \brief FPProcessNaNs(): the NaN that an operation on the VFP gives for the operands in the LET variables x and y
 */
static RzILOpBitVector *vfp_nan(RzFloatFormat fmt) {
	ut32 bits = fmt_bits(fmt);
	ut64 quiet = fp_quiet_bit(fmt);
#define IS_NAN(name)  IS_FNAN(BV2F(fmt, VARLP(name)))
#define IS_SNAN(name) AND(IS_NAN(name), IS_ZERO(LOGAND(VARLP(name), UN(bits, quiet))))
	return ITE(IS_SNAN("x"), LOGOR(VARLP("x"), UN(bits, quiet)),
		ITE(IS_SNAN("y"), LOGOR(VARLP("y"), UN(bits, quiet)),
			ITE(IS_NAN("x"), VARLP("x"),
				ITE(IS_NAN("y"), VARLP("y"), fp_default_nan(fmt)))));
#undef IS_SNAN
#undef IS_NAN
}

/**
 * \brief Sum, difference or product of two floating-point numbers
 *
 * \param id ARM_INS_VADD, ARM_INS_VSUB or ARM_INS_VMUL
 * \param vfp Whether it is on the VFP rather than Advanced SIMD
 */
static RzILOpBitVector *fp_arith(ut32 id, RzFloatFormat fmt, bool vfp, RZ_OWN RzILOpBitVector *a, RZ_OWN RzILOpBitVector *b) {
	RzILOpFloat *x = BV2F(fmt, VARLP("x"));
	RzILOpFloat *y = BV2F(fmt, VARLP("y"));
	RzILOpFloat *r;
	switch (id) {
	case ARM_INS_VADD:
		r = vfp ? FADD_DYN_RMODE(fpscr_rmode(), x, y) : FADD(RZ_FLOAT_RMODE_RNE, x, y);
		break;
	case ARM_INS_VSUB:
		r = vfp ? FSUB_DYN_RMODE(fpscr_rmode(), x, y) : FSUB(RZ_FLOAT_RMODE_RNE, x, y);
		break;
	default: // ARM_INS_VMUL
		r = vfp ? FMUL_DYN_RMODE(fpscr_rmode(), x, y) : FMUL(RZ_FLOAT_RMODE_RNE, x, y);
		break;
	}
	RzILOpBitVector *number;
	if (vfp || fmt == RZ_FLOAT_IEEE754_BIN_16) {
		number = VARLP("r");
	} else if (id == ARM_INS_VMUL) {
		// It is flushed if it is too small before it is rounded. Sums and differences that small are exact.
		RzILOpFloat *truncated = FMUL(RZ_FLOAT_RMODE_RTZ, BV2F(fmt, VARLP("x")), BV2F(fmt, VARLP("y")));
		number = zero_if_denormal(fmt, "r", F2BV(truncated));
	} else {
		number = simd_flush(fmt, VARLP("r"));
	}
	return LET("x", vfp ? a : simd_flush(fmt, a),
		LET("y", vfp ? b : simd_flush(fmt, b),
			LET("r", F2BV(r),
				ITE(IS_FNAN(BV2F(fmt, VARLP("r"))),
					vfp ? vfp_nan(fmt) : fp_default_nan(fmt),
					number))));
}

/**
 * Capstone: ARM_INS_VADD, ARM_INS_VSUB, ARM_INS_VMUL
 * ARM: vadd, vsub, vmul, also vmul by a scalar
 */
static RzILOpEffect *varith(cs_insn *insn, bool is_thumb) {
	arm_vectordata_type dt = VVEC_DT(insn);
	ut32 elem_bits = DT_WIDTH(insn);
	if (!are_vec_regs(insn, 3) || !elem_bits || is_polynomial(dt)) {
		return NULL;
	}
	RzFloatFormat fmt = dt2fmt(dt);
	bool vfp = is_vfp(REGID(0), fmt);
	int scalar = scalar_index(&INSOP(2));
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < lane_count(REGID(0), elem_bits); i++) {
		RzILOpBitVector *a = read_reg_lane(REGID(1), i, elem_bits);
		RzILOpBitVector *b = read_reg_lane(REGID(2), scalar != -1 ? scalar : i, elem_bits);
		RzILOpBitVector *res;
		if (fmt != RZ_FLOAT_UNK) {
			res = fp_arith(insn->id, fmt, vfp, a, b);
		} else if (insn->id == ARM_INS_VADD) {
			res = ADD(a, b);
		} else if (insn->id == ARM_INS_VSUB) {
			res = SUB(a, b);
		} else {
			res = MUL(a, b);
		}
		vec = append_lane(vec, res);
	}
	return write_reg(REGID(0), vec);
}

/**
 * \brief Condition of a comparison of two elements, NULL if \p id has none for numbers of \p dt
 */
static RZ_NULLABLE RzILOpBool *vec_cmp_cond(ut32 id, arm_vectordata_type dt, RZ_OWN RzILOpBitVector *a, RZ_OWN RzILOpBitVector *b) {
	RzFloatFormat fmt = dt2fmt(dt);
	if (fmt != RZ_FLOAT_UNK) {
		RzILOpFloat *x = BV2F(fmt, simd_flush(fmt, a));
		RzILOpFloat *y = BV2F(fmt, simd_flush(fmt, b));
		switch (id) {
		case ARM_INS_VCEQ: return FEQ(x, y);
		case ARM_INS_VCGE: return FGE(x, y);
		case ARM_INS_VCGT: return FGT(x, y);
		case ARM_INS_VCLE: return FLE(x, y);
		case ARM_INS_VCLT: return FLT(x, y);
		case ARM_INS_VACGE: return FGE(FABS(x), FABS(y));
		default: return FGT(FABS(x), FABS(y)); // ARM_INS_VACGT
		}
	}
	bool sign = is_vec_signed(dt);
	switch (id) {
	case ARM_INS_VCEQ: return EQ(a, b);
	case ARM_INS_VCGE: return sign ? SGE(a, b) : UGE(a, b);
	case ARM_INS_VCGT: return sign ? SGT(a, b) : UGT(a, b);
	case ARM_INS_VCLE: return sign ? SLE(a, b) : ULE(a, b);
	case ARM_INS_VCLT: return sign ? SLT(a, b) : ULT(a, b);
	default:
		rz_il_op_pure_free(a);
		rz_il_op_pure_free(b);
		return NULL;
	}
}

/**
 * Capstone: ARM_INS_VCEQ, ARM_INS_VCGE, ARM_INS_VCGT, ARM_INS_VCLE, ARM_INS_VCLT
 * ARM_INS_VACGE, ARM_INS_VACGT
 * ARM: vceq, vcge, vcgt, vcle, vclt, vacge, vacgt, [pseudo: vacle, vaclt]
 */
static RzILOpEffect *vec_cmp(cs_insn *insn, bool is_thumb) {
	ut32 elem_bits = DT_WIDTH(insn);
	if (!are_vec_regs(insn, 2) || OPCOUNT() < 3 || !elem_bits || !(ISIMM(2) || is_vec_reg(&INSOP(2)))) {
		return NULL;
	}
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < lane_count(REGID(0), elem_bits); i++) {
		RzILOpBool *cond = vec_cmp_cond(insn->id, VVEC_DT(insn),
			read_reg_lane(REGID(1), i, elem_bits),
			ISIMM(2) ? UN(elem_bits, 0) : read_reg_lane(REGID(2), i, elem_bits));
		if (!cond) {
			rz_il_op_pure_free(vec);
			return NULL;
		}
		vec = append_lane(vec, ITE(cond, UN(elem_bits, rz_num_bitmask(elem_bits)), UN(elem_bits, 0)));
	}
	return write_reg(REGID(0), vec);
}

/**
 * Capstone: ARM_INS_VTST
 * ARM: vtst
 */
static RzILOpEffect *vtst(cs_insn *insn, bool is_thumb) {
	ut32 elem_bits = VVEC_SIZE(insn);
	if (!are_vec_regs(insn, 3) || !elem_bits) {
		return NULL;
	}
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < lane_count(REGID(0), elem_bits); i++) {
		vec = append_lane(vec,
			ITE(IS_ZERO(LOGAND(read_reg_lane(REGID(1), i, elem_bits), read_reg_lane(REGID(2), i, elem_bits))),
				UN(elem_bits, 0),
				UN(elem_bits, rz_num_bitmask(elem_bits))));
	}
	return write_reg(REGID(0), vec);
}

/**
 * \brief Elements that a VLDn or VSTn transfers
 *
 * The register \p k of group \p r is the operand `r + k * n_groups`: of
 * vld2 {d0, d1, d2, d3} the pairs are d0 with d2 and d1 with d3.
 */
typedef struct {
	ut32 regs; ///< Number of registers in the list, the index of the memory operand
	ut32 group; ///< Elements of one structure, the n of the mnemonic
	ut32 elem_bits;
	int lane; ///< Element of the registers to transfer, or -1 for all of them
} NeonList;

/**
 * \brief Get the register list of a VLDn or VSTn
 *
 * \return false if it runs past d31, where it is unpredictable: Capstone
 *         continues it with other registers or again with d0
 */
static bool neon_list(cs_insn *insn, ut32 group, RZ_OUT NeonList *list) {
	ut32 regs = 0;
	for (; regs < OPCOUNT() && !ISMEM(regs); regs++) {
		if (!ISREG(regs) || REGID(regs) < ARM_REG_D0 || REGID(regs) > ARM_REG_D31 || (regs && REGID(regs) <= REGID(regs - 1))) {
			return false;
		}
	}
	list->regs = regs;
	list->group = group;
	list->elem_bits = VVEC_SIZE(insn);
	list->lane = NEON_LANE(0);
	return regs && regs < OPCOUNT() && regs % group == 0 && list->elem_bits && is_writable_reg(REGBASE(regs));
}

/**
 * \brief Address of the element \p index of the memory operand of a VLDn or VSTn
 */
static RzILOpBitVector *neon_elem_addr(cs_insn *insn, const NeonList *list, ut32 index) {
	RzILOpBitVector *base = read_reg(0, REGBASE(list->regs));
	ut32 offset = index * list->elem_bits / 8;
	return offset ? ADD(base, U32(offset)) : base;
}

/**
 * \brief Append the writeback of a VLDn or VSTn that transfers \p size bytes to \p eff
 */
static RzILOpEffect *neon_writeback(cs_insn *insn, const NeonList *list, RZ_OWN RzILOpEffect *eff, ut32 size) {
	if (!has_writeback(insn, list->regs)) {
		return eff;
	}
	arm_reg base = REGBASE(list->regs);
	arm_reg index = mem_index(insn, list->regs);
	return SEQ2(eff, write_reg(base, ADD(read_reg(0, base), is_writable_reg(index) ? read_reg(0, index) : U32(size))));
}

static RzILOpEffect *seq_append(RZ_NULLABLE RZ_OWN RzILOpEffect *eff, RZ_OWN RzILOpEffect *next) {
	return eff ? SEQ2(eff, next) : next;
}

/**
 * Capstone: ARM_INS_VLD1, ARM_INS_VLD2, ARM_INS_VLD3, ARM_INS_VLD4
 * ARM: vld1, vld2, vld3, vld4
 */
static RzILOpEffect *vldn(cs_insn *insn, bool is_thumb) {
	NeonList list;
	if (!neon_list(insn, insn->id - ARM_INS_VLD1 + 1, &list)) {
		return NULL;
	}
	RzILOpEffect *eff = NULL;
	if (list.lane != -1) {
		// vld1.8 {d0[1]}, [r0]
		for (ut32 k = 0; k < list.regs; k++) {
			eff = seq_append(eff, write_reg_lane(REGID(k), list.lane, list.elem_bits, LOADW(list.elem_bits, neon_elem_addr(insn, &list, k))));
		}
		return neon_writeback(insn, &list, eff, list.group * list.elem_bits / 8);
	}
	ut32 lanes = 64 / list.elem_bits;
	if (strstr(insn->op_str, "[]")) {
		// vld1.8 {d0[], d1[]}, [r0]: the details do not tell it from vld1.8 {d0, d1}, [r0]
		for (ut32 k = 0; k < list.regs; k++) {
			RzILOpBitVector *vec = NULL;
			for (ut32 e = 0; e < lanes; e++) {
				vec = append_lane(vec, VARLP("x"));
			}
			RzILOpBitVector *elem = LOADW(list.elem_bits, neon_elem_addr(insn, &list, list.group == 1 ? 0 : k));
			eff = seq_append(eff, write_reg(REGID(k), LET("x", elem, vec)));
		}
		return neon_writeback(insn, &list, eff, list.group * list.elem_bits / 8);
	}
	ut32 n_groups = list.regs / list.group;
	for (ut32 r = 0; r < n_groups; r++) {
		for (ut32 k = 0; k < list.group; k++) {
			RzILOpBitVector *vec = NULL;
			for (ut32 e = 0; e < lanes; e++) {
				vec = append_lane(vec, LOADW(list.elem_bits, neon_elem_addr(insn, &list, (r * lanes + e) * list.group + k)));
			}
			eff = seq_append(eff, write_reg(REGID(r + k * n_groups), vec));
		}
	}
	return neon_writeback(insn, &list, eff, list.regs * 8);
}

/**
 * Capstone: ARM_INS_VST1, ARM_INS_VST2, ARM_INS_VST3, ARM_INS_VST4
 * ARM: vst1, vst2, vst3, vst4
 */
static RzILOpEffect *vstn(cs_insn *insn, bool is_thumb) {
	NeonList list;
	if (!neon_list(insn, insn->id - ARM_INS_VST1 + 1, &list)) {
		return NULL;
	}
	RzILOpEffect *eff = NULL;
	if (list.lane != -1) {
		// vst1.8 {d0[1]}, [r0]
		for (ut32 k = 0; k < list.regs; k++) {
			eff = seq_append(eff, STOREW(neon_elem_addr(insn, &list, k), read_reg_lane(REGID(k), list.lane, list.elem_bits)));
		}
		return neon_writeback(insn, &list, eff, list.group * list.elem_bits / 8);
	}
	ut32 lanes = 64 / list.elem_bits;
	ut32 n_groups = list.regs / list.group;
	for (ut32 i = 0; i < n_groups * lanes * list.group; i++) {
		ut32 k = i % list.group;
		ut32 e = i / list.group % lanes;
		ut32 r = i / list.group / lanes;
		eff = seq_append(eff, STOREW(neon_elem_addr(insn, &list, i), read_reg_lane(REGID(r + k * n_groups), e, list.elem_bits)));
	}
	return neon_writeback(insn, &list, eff, list.regs * 8);
}

/**
 * \brief Type of the numbers that a VCVT takes or gives
 */
typedef struct {
	RzFloatFormat fmt; ///< RZ_FLOAT_UNK for an integer
	ut32 bits;
	bool sign; ///< Whether it is a signed integer
} CvtType;

/**
 * \brief Get the types that a VCVT converts between
 *
 * \return false for the ones that only fixed-point numbers have
 */
static bool cvt_types(arm_vectordata_type dt, RZ_OUT CvtType *to, RZ_OUT CvtType *from) {
	static const CvtType f16 = { RZ_FLOAT_IEEE754_BIN_16, 16 };
	static const CvtType f32 = { RZ_FLOAT_IEEE754_BIN_32, 32 };
	static const CvtType f64 = { RZ_FLOAT_IEEE754_BIN_64, 64 };
	static const CvtType s32 = { RZ_FLOAT_UNK, 32, true };
	static const CvtType u32 = { RZ_FLOAT_UNK, 32, false };
#define CVT(dt, dst, src) \
	case ARM_VECTORDATA_##dt: \
		*to = dst; \
		*from = src; \
		return true
	switch (dt) {
		CVT(F16F64, f16, f64);
		CVT(F64F16, f64, f16);
		CVT(F32F16, f32, f16);
		CVT(F16F32, f16, f32);
		CVT(F64F32, f64, f32);
		CVT(F32F64, f32, f64);
		CVT(S32F32, s32, f32);
		CVT(U32F32, u32, f32);
		CVT(F32S32, f32, s32);
		CVT(F32U32, f32, u32);
		CVT(S32F64, s32, f64);
		CVT(U32F64, u32, f64);
		CVT(F64S32, f64, s32);
		CVT(F64U32, f64, u32);
#if CS_NEXT_VERSION >= 6
		CVT(S32F16, s32, f16);
		CVT(U32F16, u32, f16);
		CVT(F16S32, f16, s32);
		CVT(F16U32, f16, u32);
	case ARM_VECTORDATA_S16F16:
	case ARM_VECTORDATA_U16F16:
		*to = (CvtType){ RZ_FLOAT_UNK, 16, dt == ARM_VECTORDATA_S16F16 };
		*from = f16;
		return true;
	case ARM_VECTORDATA_F16S16:
	case ARM_VECTORDATA_F16U16:
		*to = f16;
		*from = (CvtType){ RZ_FLOAT_UNK, 16, dt == ARM_VECTORDATA_F16S16 };
		return true;
#endif
	default:
		return false;
	}
#undef CVT
}

/**
 * \brief FPToFixed() without fraction bits: a number out of range saturates and a NaN gives 0
 *
 * \param to_zero Round towards zero instead of as FPSCR.RMode says
 */
static RzILOpBitVector *fp_to_int(CvtType to, RzFloatFormat fmt, bool to_zero, RZ_OWN RzILOpBitVector *v) {
	double limit = (double)(1ull << (to.sign ? to.bits - 1 : to.bits));
	ut64 max = rz_num_bitmask(to.sign ? to.bits - 1 : to.bits);
	ut64 min = to.sign ? max + 1 : 0;
	RzILOpBitVector *in_range;
	if (to_zero) {
		in_range = to.sign ? F2SINT(to.bits, RZ_FLOAT_RMODE_RTZ, BV2F(fmt, VARLP("x"))) : F2INT(to.bits, RZ_FLOAT_RMODE_RTZ, BV2F(fmt, VARLP("x")));
	} else {
		// Rounding can lead to the first integer above the range
		in_range = to.sign ? F2SINT_DYN_RMODE(to.bits + 1, fpscr_rmode(), BV2F(fmt, VARLP("x"))) : F2INT_DYN_RMODE(to.bits + 1, fpscr_rmode(), BV2F(fmt, VARLP("x")));
		in_range = LET("i", in_range,
			ITE(EQ(VARLP("i"), UN(to.bits + 1, max + 1)), UN(to.bits, max), UNSIGNED(to.bits, VARLP("i"))));
	}
	return LET("x", v,
		ITE(IS_FNAN(BV2F(fmt, VARLP("x"))), UN(to.bits, 0),
			ITE(FLE(BV2F(fmt, VARLP("x")), BV2F(fmt, UN(fmt_bits(fmt), fp_bits(to.sign ? -limit : 0, fmt)))), UN(to.bits, min),
				ITE(FGE(BV2F(fmt, VARLP("x")), BV2F(fmt, UN(fmt_bits(fmt), fp_bits(limit, fmt)))), UN(to.bits, max),
					in_range))));
}

/**
 * \brief Convert one number of a VCVT
 *
 * \param vfp Whether it is on the VFP rather than Advanced SIMD
 * \param to_zero Whether the conversion to an integer rounds towards zero instead of as FPSCR.RMode says
 */
static RzILOpBitVector *cvt_elem(CvtType to, CvtType from, bool vfp, bool to_zero, RZ_OWN RzILOpBitVector *v) {
	if (to.fmt == RZ_FLOAT_UNK) {
		return fp_to_int(to, from.fmt, to_zero, v);
	}
	if (from.fmt == RZ_FLOAT_UNK) {
		if (vfp) {
			return F2BV(from.sign ? SINT2F_DYN_RMODE(to.fmt, fpscr_rmode(), v) : INT2F_DYN_RMODE(to.fmt, fpscr_rmode(), v));
		}
		return F2BV(from.sign ? SINT2F(to.fmt, RZ_FLOAT_RMODE_RNE, v) : INT2F(to.fmt, RZ_FLOAT_RMODE_RNE, v));
	}
	if (vfp) {
		RzILOpFloat *x = BV2F(from.fmt, v);
		return F2BV(to.bits < from.bits ? FCONVERT_DYN_RMODE(to.fmt, fpscr_rmode(), x) : FCONVERT(to.fmt, RZ_FLOAT_RMODE_RNE, x));
	}
	return LET("x", v,
		ITE(IS_FNAN(BV2F(from.fmt, VARLP("x"))), fp_default_nan(to.fmt),
			F2BV(FCONVERT(to.fmt, RZ_FLOAT_RMODE_RNE, BV2F(from.fmt, VARLP("x"))))));
}

/**
 * Capstone: ARM_INS_VCVT, ARM_INS_VCVTR, ARM_INS_VCVTB, ARM_INS_VCVTT
 * ARM: vcvt, vcvtr, vcvtb, vcvtt, apart from vcvt with fixed-point numbers, which has a third operand
 */
static RzILOpEffect *vcvt(cs_insn *insn, bool is_thumb) {
	CvtType to, from;
	if (!are_vec_regs(insn, 2) || OPCOUNT() != 2 || !cvt_types(VVEC_DT(insn), &to, &from) ||
		to.bits > REG_WIDTH(0) || from.bits > REG_WIDTH(1)) {
		return NULL;
	}
#if CS_API_MAJOR > 4
	if (insn->id == ARM_INS_VCVTB || insn->id == ARM_INS_VCVTT) {
		// They have a half of an S register, or in MVE a half of each word of a Q register
		bool top = insn->id == ARM_INS_VCVTT;
		bool mve = REG_WIDTH(0) == 128;
		if (mve != (REG_WIDTH(1) == 128)) {
			return NULL;
		}
		RzILOpBitVector *vec = NULL;
		for (ut32 i = 0; i < (mve ? 4 : 1); i++) {
			RzILOpBitVector *src = mve ? read_reg_lane(REGID(1), i, 32) : REG(1);
			if (from.bits == 16) {
				src = UNSIGNED(16, top ? SHIFTR0(src, UN(5, 16)) : src);
			}
			RzILOpBitVector *res = cvt_elem(to, from, !mve, false, src);
			if (to.bits == 16) {
				// The other half stays
				RzILOpBitVector *old = mve ? read_reg_lane(REGID(0), i, 32) : REG(0);
				res = top ? APPEND(res, UNSIGNED(16, old)) : APPEND(UNSIGNED(16, SHIFTR0(old, UN(5, 16))), res);
			}
			vec = append_lane(vec, res);
		}
		return write_reg(REGID(0), vec);
	}
	bool to_zero = insn->id != ARM_INS_VCVTR;
#else
	bool to_zero = true;
#endif
	bool vfp = is_single_reg(REGID(0)) || is_single_reg(REGID(1));
	ut32 lanes = vfp ? 1 : RZ_MIN(REG_WIDTH(0) / to.bits, REG_WIDTH(1) / from.bits);
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < lanes; i++) {
		vec = append_lane(vec, cvt_elem(to, from, vfp, to_zero, read_reg_lane(REGID(1), i, from.bits)));
	}
	return write_reg(REGID(0), vec);
}

/**
 * Capstone: ARM_INS_VDUP
 * ARM: vdup
 */
static RzILOpEffect *vdup(cs_insn *insn, bool is_thumb) {
	ut32 elem_bits = VVEC_SIZE(insn);
	if (!are_vec_regs(insn, 1) || OPCOUNT() < 2 || !elem_bits) {
		return NULL;
	}
	// vdup.<size> <Vd>, <Dm>[x]
	// vdup.<size> <Vd>, <Rt>
	int scalar = scalar_index(&INSOP(1));
	RzILOpBitVector *elem = scalar != -1 ? read_reg_lane(REGID(1), scalar, elem_bits) : REG(1);
	if (!elem) {
		return NULL;
	}
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < REG_WIDTH(0) / elem_bits; i++) {
		vec = append_lane(vec, VARLP("x"));
	}
	return write_reg(REGID(0), LET("x", scalar != -1 ? elem : UNSIGNED(elem_bits, elem), vec));
}

/**
 * Capstone: ARM_INS_VEXT
 * ARM: vext
 */
static RzILOpEffect *vext(cs_insn *insn, bool is_thumb) {
	if (!are_vec_regs(insn, 3) || OPCOUNT() < 4) {
		return NULL;
	}
	// The immediate counts elements: vext.16 and vext.32 are pseudo-instructions of vext.8
	ut32 distance = IMM(3) * VVEC_SIZE(insn);
	if (distance >= REG_WIDTH(0)) {
		return NULL;
	}
	return write_reg(REGID(0), UNSIGNED(REG_WIDTH(0), SHIFTR0(APPEND(REG(2), REG(1)), UN(8, distance))));
}

/**
 * Capstone: ARM_INS_VZIP, ARM_INS_VUZP, ARM_INS_VSWP
 * ARM: vzip, vuzp, vswp
 */
static RzILOpEffect *vpermute(cs_insn *insn, bool is_thumb) {
	if (!are_vec_regs(insn, 2) || REGID(0) == REGID(1)) {
		// With the same register twice the result is unknown
		return NULL;
	}
	RzILOpBitVector *d = NULL;
	RzILOpBitVector *m = NULL;
	if (insn->id == ARM_INS_VSWP) {
		d = REG(1);
		m = REG(0);
	} else {
		ut32 elem_bits = VVEC_SIZE(insn);
		if (!elem_bits) {
			return NULL;
		}
		ut32 lanes = REG_WIDTH(0) / elem_bits;
		if (insn->id == ARM_INS_VZIP) {
			// d: B1 A1 B0 A0, m: B3 A3 B2 A2
			for (ut32 i = 0; i < lanes / 2; i++) {
				for (ut32 op = 0; op < 2; op++) {
					d = append_lane(d, read_reg_lane(REGID(op), i, elem_bits));
					m = append_lane(m, read_reg_lane(REGID(op), i + lanes / 2, elem_bits));
				}
			}
		} else {
			// d: B2 B0 A2 A0, m: B3 B1 A3 A1
			for (ut32 op = 0; op < 2; op++) {
				for (ut32 i = 0; i < lanes; i += 2) {
					d = append_lane(d, read_reg_lane(REGID(op), i, elem_bits));
					m = append_lane(m, read_reg_lane(REGID(op), i + 1, elem_bits));
				}
			}
		}
	}
	return SEQ3(
		SETL("d", d),
		write_reg(REGID(1), m),
		write_reg(REGID(0), VARL("d")));
}

/**
 * \brief Number of bits that a VLDR or VSTR transfers
 */
static ut32 vldr_bits(cs_insn *insn) {
	// vldr.16 has an S register too
	return VVEC_SIZE(insn) == 16 ? 16 : REG_WIDTH(0);
}

/**
 * Capstone: ARM_INS_VLDR
 * ARM: vldr
 */
static RzILOpEffect *vldr(cs_insn *insn, bool is_thumb) {
	if (!are_vec_regs(insn, 1) || !ISMEM(1)) {
		return NULL;
	}
	RzILOpBitVector *addr = load_addr(insn, is_thumb, 1);
	return addr ? write_reg(REGID(0), LOADW(vldr_bits(insn), addr)) : NULL;
}

/**
 * Capstone: ARM_INS_VSTR
 * ARM: vstr
 */
static RzILOpEffect *vstr(cs_insn *insn, bool is_thumb) {
	if (!are_vec_regs(insn, 1) || !ISMEM(1)) {
		return NULL;
	}
	RzILOpBitVector *addr = ARG(1);
	return addr ? STOREW(addr, read_reg_lane(REGID(0), 0, vldr_bits(insn))) : NULL;
}

/**
 * Capstone: ARM_INS_VCMP
 * ARM: vcmp
 */
static RzILOpEffect *vcmp(cs_insn *insn, bool is_thumb) {
	RzFloatFormat fmt = dt2fmt(VVEC_DT(insn));
	// The vcmp of the M-profile vector extension has Q registers
	if (fmt == RZ_FLOAT_UNK || !are_vec_regs(insn, 1) || OPCOUNT() < 2 || !is_vfp(REGID(0), fmt) || !(ISIMM(1) || is_vec_reg(&INSOP(1)))) {
		return NULL;
	}
	ut32 bits = fmt_bits(fmt);
	RzILOpBitVector *y = ISIMM(1) ? UN(bits, 0) : read_reg_lane(REGID(1), 0, bits);
#define X() BV2F(fmt, VARLP("x"))
#define Y() BV2F(fmt, VARLP("y"))
	RzILOpBitVector *nzcv = LET("x", read_reg_lane(REGID(0), 0, bits),
		LET("y", y,
			ITE(OR(IS_FNAN(X()), IS_FNAN(Y())), U32(0x30000000),
				ITE(FEQ(X(), Y()), U32(0x60000000),
					ITE(FLT(X(), Y()), U32(0x80000000), U32(0x20000000))))));
#undef X
#undef Y
	return SETG("fpscr", LOGOR(LOGAND(VARG("fpscr"), U32(0x0fffffff)), nzcv));
}

/**
 * Capstone: ARM_INS_VABS
 * ARM: vabs
 */
static RzILOpEffect *vabs(cs_insn *insn, bool is_thumb) {
	ut32 elem_bits = DT_WIDTH(insn);
	if (!are_vec_regs(insn, 2) || !elem_bits) {
		return NULL;
	}
	RzFloatFormat fmt = dt2fmt(VVEC_DT(insn));
	RzILOpBitVector *vec = NULL;
	for (ut32 i = 0; i < lane_count(REGID(0), elem_bits); i++) {
		RzILOpBitVector *lane = read_reg_lane(REGID(1), i, elem_bits);
		vec = append_lane(vec, fmt != RZ_FLOAT_UNK ? F2BV(FABS(BV2F(fmt, lane))) : LET("x", lane, ITE(MSB(VARLP("x")), NEG(VARLP("x")), VARLP("x"))));
	}
	return write_reg(REGID(0), vec);
}

/**
 * Lift an ARM instruction to RzIL, without considering its condition
 *
 * Currently unimplemented:
 * - BKPT: causes a breakpoint instruction exception
 * - CLREX: clears the local monitor
 * - CPS changing the mode: needs the banked registers
 * - CRC32, CRC32C: does crc32, new feature in armv8
 * - CSDB, DMB, DSB, ESB, ISB, PSSBB, SB, SSBB: synchronization, memory barriers
 * - DCPS1, DCPS2, DCPS3: for debuggers
 * - ERET: exception return
 * - HLT: software breakpoint
 * - LDC, MCR, MRC, MRRC, STC: coprocessor instructions
 * - SETEND: switches endianness, but it's out of control of the IL
 * - SETPAN: not supported by capstone
 * - SEV, SEVL: multiprocessor event
 * - SMC: secure monitor call
 * - SRS: depends on mode, unpredictable in user mode
 * - UDF: permanently undefined
 * - WFE, WFI: wait
 */
static RzILOpEffect *il_unconditional(csh *handle, cs_insn *insn, bool is_thumb, bool mclass) {
	switch (insn->id) {
	// --
	// Base Instruction Set
	case ARM_INS_DBG:
#if CS_NEXT_VERSION < 6
	case ARM_INS_NOP:
#else
	case ARM_INS_HINT:
#endif
	case ARM_INS_PLD:
	case ARM_INS_PLDW:
	case ARM_INS_PLI:
		// barriers/synchronization
	case ARM_INS_DMB:
	case ARM_INS_DSB:
	case ARM_INS_ISB:
		return NOP();
	case ARM_INS_B: {
		RzILOpBitVector *dst = ARG(0);
		return dst ? JMP(dst) : NULL;
	}
	case ARM_INS_BX:
	case ARM_INS_BXJ: {
		RzILOpBitVector *dst = ARG(0);
		return dst ? bx_write_pc(dst) : NULL;
	}
	case ARM_INS_BL:
	case ARM_INS_BLX:
		return bl(insn, is_thumb);
	case ARM_INS_MOV:
#if CS_API_MAJOR > 4
	case ARM_INS_MOVS:
#endif
	case ARM_INS_MOVW:
	case ARM_INS_LSL:
	case ARM_INS_LSR:
	case ARM_INS_ASR:
	case ARM_INS_RRX:
	case ARM_INS_ROR:
	case ARM_INS_MVN:
		return mov(insn, is_thumb);
	case ARM_INS_MOVT:
		return movt(insn, is_thumb);
	case ARM_INS_ADR:
		return adr(insn, is_thumb);
	case ARM_INS_ADD:
	case ARM_INS_ADDW:
	case ARM_INS_ADC:
	case ARM_INS_SUB:
	case ARM_INS_SUBW:
	case ARM_INS_RSB:
	case ARM_INS_RSC:
	case ARM_INS_SBC:
		return add_sub(insn, is_thumb);
	case ARM_INS_MUL:
		return mul(insn, is_thumb);
	case ARM_INS_LDR:
	case ARM_INS_LDREX:
	case ARM_INS_LDRB:
	case ARM_INS_LDRH:
	case ARM_INS_LDRT:
	case ARM_INS_LDRBT:
	case ARM_INS_LDRHT:
	case ARM_INS_LDA:
	case ARM_INS_LDAB:
	case ARM_INS_LDAH:
	case ARM_INS_LDAEX:
	case ARM_INS_LDAEXB:
	case ARM_INS_LDAEXH:
	case ARM_INS_LDRD:
	case ARM_INS_LDREXD:
	case ARM_INS_LDRSB:
	case ARM_INS_LDRSBT:
	case ARM_INS_LDRSH:
	case ARM_INS_LDRSHT:
		return ldr(insn, is_thumb);
	case ARM_INS_STR:
	case ARM_INS_STRB:
	case ARM_INS_STRH:
	case ARM_INS_STRT:
	case ARM_INS_STRBT:
	case ARM_INS_STRHT:
	case ARM_INS_STL:
	case ARM_INS_STLB:
	case ARM_INS_STLH:
	case ARM_INS_STRD:
		return str(insn, is_thumb);
	case ARM_INS_STREX:
	case ARM_INS_STREXB:
	case ARM_INS_STREXD:
	case ARM_INS_STREXH:
	case ARM_INS_STLEX:
	case ARM_INS_STLEXB:
	case ARM_INS_STLEXD:
	case ARM_INS_STLEXH:
		return strex(insn, is_thumb);
	case ARM_INS_AND:
	case ARM_INS_ORR:
	case ARM_INS_ORN:
	case ARM_INS_EOR:
	case ARM_INS_BIC:
		return bitwise(insn, is_thumb);
	case ARM_INS_TST:
	case ARM_INS_TEQ:
		return tst(insn, is_thumb);
	case ARM_INS_UXTB:
	case ARM_INS_UXTAB:
	case ARM_INS_UXTH:
	case ARM_INS_UXTAH:
	case ARM_INS_SXTB:
	case ARM_INS_SXTAB:
	case ARM_INS_SXTH:
	case ARM_INS_SXTAH:
		return uxt(insn, is_thumb);
	case ARM_INS_UXTB16:
	case ARM_INS_UXTAB16:
	case ARM_INS_SXTB16:
	case ARM_INS_SXTAB16:
		return uxt16(insn, is_thumb);
	case ARM_INS_CMP:
	case ARM_INS_CMN:
		return cmp(insn, is_thumb);
	case ARM_INS_STM:
	case ARM_INS_STMDA:
	case ARM_INS_STMDB:
	case ARM_INS_PUSH:
#if CS_NEXT_VERSION < 6
	case ARM_INS_VPUSH:
#endif
	case ARM_INS_STMIB:
		return stm(insn, is_thumb);
#if CS_NEXT_VERSION < 6
	case ARM_INS_VPOP:
#endif
	case ARM_INS_POP:
	case ARM_INS_LDM:
	case ARM_INS_LDMDA:
	case ARM_INS_LDMDB:
	case ARM_INS_LDMIB:
		return ldm(insn, is_thumb, mclass);
	case ARM_INS_CLZ:
		return clz(insn, is_thumb);
	case ARM_INS_SVC:
		return svc(insn, is_thumb);
	case ARM_INS_HVC:
		return hvc(insn, is_thumb);
	case ARM_INS_BFC:
		return bfc(insn, is_thumb);
	case ARM_INS_BFI:
		return bfi(insn, is_thumb);
	case ARM_INS_CBZ:
	case ARM_INS_CBNZ:
		return cbz(insn, is_thumb);
	case ARM_INS_MLA:
	case ARM_INS_MLS:
		return mla(insn, is_thumb);
	case ARM_INS_MRS:
		return mrs(insn, is_thumb, mclass);
	case ARM_INS_MSR:
		return msr(insn, is_thumb, mclass);
	case ARM_INS_CPS:
		return cps(insn, mclass);
	case ARM_INS_PKHBT:
	case ARM_INS_PKHTB:
		return pkhbt(insn, is_thumb);
	case ARM_INS_SSAT:
	case ARM_INS_USAT:
		return ssat(insn, is_thumb);
	case ARM_INS_SSAT16:
	case ARM_INS_USAT16:
		return ssat16(insn, is_thumb);
	case ARM_INS_QADD:
	case ARM_INS_QSUB:
	case ARM_INS_QDADD:
	case ARM_INS_QDSUB:
		return qadd(insn, is_thumb);
	case ARM_INS_QADD16:
	case ARM_INS_QSUB16:
	case ARM_INS_QASX:
	case ARM_INS_QSAX:
	case ARM_INS_UQADD16:
	case ARM_INS_UQSUB16:
	case ARM_INS_UQASX:
	case ARM_INS_UQSAX:
		return qadd16(insn, is_thumb);
	case ARM_INS_QADD8:
	case ARM_INS_QSUB8:
	case ARM_INS_UQADD8:
	case ARM_INS_UQSUB8:
		return qadd8(insn, is_thumb);
	case ARM_INS_RBIT:
		return rbit(insn, is_thumb);
	case ARM_INS_REV:
	case ARM_INS_REV16:
		return rev(insn, is_thumb);
	case ARM_INS_REVSH:
		return revsh(insn, is_thumb);
	case ARM_INS_RFEDA:
	case ARM_INS_RFEDB:
	case ARM_INS_RFEIA:
	case ARM_INS_RFEIB:
		return rfe(insn, is_thumb);
	case ARM_INS_SADD16:
	case ARM_INS_SHADD16:
	case ARM_INS_SASX:
	case ARM_INS_SSAX:
	case ARM_INS_SHASX:
	case ARM_INS_SHSAX:
	case ARM_INS_SSUB16:
	case ARM_INS_SHSUB16:
	case ARM_INS_UADD16:
	case ARM_INS_UHADD16:
	case ARM_INS_UASX:
	case ARM_INS_USAX:
	case ARM_INS_UHASX:
	case ARM_INS_UHSAX:
	case ARM_INS_USUB16:
	case ARM_INS_UHSUB16:
		return sadd16(insn, is_thumb);
	case ARM_INS_SADD8:
	case ARM_INS_SHADD8:
	case ARM_INS_SSUB8:
	case ARM_INS_SHSUB8:
	case ARM_INS_UADD8:
	case ARM_INS_UHADD8:
	case ARM_INS_USUB8:
	case ARM_INS_UHSUB8:
		return sadd8(insn, is_thumb);
	case ARM_INS_SEL:
		return sel(insn, is_thumb);
	case ARM_INS_SBFX:
	case ARM_INS_UBFX:
		return sbfx(insn, is_thumb);
	case ARM_INS_SDIV:
		return sdiv(insn, is_thumb);
	case ARM_INS_UDIV:
		return udiv(insn, is_thumb);
	case ARM_INS_UMAAL:
		return umaal(insn, is_thumb);
	case ARM_INS_UMULL:
		return umull(insn, is_thumb);
	case ARM_INS_USAD8:
	case ARM_INS_USADA8:
		return usad8(insn, is_thumb);
	case ARM_INS_SMLABB:
	case ARM_INS_SMLABT:
	case ARM_INS_SMLATB:
	case ARM_INS_SMLATT:
	case ARM_INS_SMLAD:
	case ARM_INS_SMLADX:
	case ARM_INS_SMLSD:
	case ARM_INS_SMLSDX:
		return smlabb(insn, is_thumb);
	case ARM_INS_SMLAL:
	case ARM_INS_SMLALBB:
	case ARM_INS_SMLALBT:
	case ARM_INS_SMLALTB:
	case ARM_INS_SMLALTT:
	case ARM_INS_SMLALD:
	case ARM_INS_SMLALDX:
	case ARM_INS_SMLSLD:
	case ARM_INS_SMLSLDX:
	case ARM_INS_UMLAL:
		return smlal(insn, is_thumb);
	case ARM_INS_SMLAWB:
	case ARM_INS_SMLAWT:
		return smlaw(insn, is_thumb);
	case ARM_INS_SMMLA:
	case ARM_INS_SMMLAR:
	case ARM_INS_SMMLS:
	case ARM_INS_SMMLSR:
		return smmla(insn, is_thumb);
	case ARM_INS_SMMUL:
	case ARM_INS_SMMULR:
		return smmul(insn, is_thumb);
	case ARM_INS_SMUAD:
	case ARM_INS_SMUADX:
		return smuad(insn, is_thumb);
	case ARM_INS_SMULBB:
	case ARM_INS_SMULBT:
	case ARM_INS_SMULTB:
	case ARM_INS_SMULTT:
	case ARM_INS_SMUSD:
	case ARM_INS_SMUSDX:
		return smulbb(insn, is_thumb);
	case ARM_INS_TBB:
	case ARM_INS_TBH:
		return tbb(insn, is_thumb);

	// --
	// Advanced SIMD and Floating-point
	case ARM_INS_VSTMIA:
	case ARM_INS_VSTMDB:
		return stm(insn, is_thumb);
	case ARM_INS_VLDMIA:
	case ARM_INS_VLDMDB:
		return ldm(insn, is_thumb, mclass);
#if CS_API_MAJOR > 4
	case ARM_INS_VMOVL:
	case ARM_INS_VMOVN:
		return vmovl(insn, is_thumb);
	case ARM_INS_VMOVX:
		return vmovx(insn, is_thumb);
#endif
	case ARM_INS_VMOV:
	case ARM_INS_VMVN:
		return vmov(insn, is_thumb);
	case ARM_INS_VMSR:
		return vmsr(insn, is_thumb);
	case ARM_INS_VMRS:
		return vmrs(insn, is_thumb);
	// NEON (advanced SIMD)
	case ARM_INS_VAND:
	case ARM_INS_VBIC:
	case ARM_INS_VORR:
	case ARM_INS_VORN:
	case ARM_INS_VEOR:
		return vbitwise(insn, is_thumb);
	case ARM_INS_VBIT:
	case ARM_INS_VBIF:
	case ARM_INS_VBSL:
		return vbit_insert(insn, is_thumb);
	case ARM_INS_VACGT:
	case ARM_INS_VACGE:
	case ARM_INS_VCEQ:
	case ARM_INS_VCGE:
	case ARM_INS_VCGT:
	case ARM_INS_VCLE:
	case ARM_INS_VCLT:
		return vec_cmp(insn, is_thumb);
	case ARM_INS_VTST:
		return vtst(insn, is_thumb);
	case ARM_INS_VLD1:
	case ARM_INS_VLD2:
	case ARM_INS_VLD3:
	case ARM_INS_VLD4:
		return vldn(insn, is_thumb);
	case ARM_INS_VST1:
	case ARM_INS_VST2:
	case ARM_INS_VST3:
	case ARM_INS_VST4:
		return vstn(insn, is_thumb);
	case ARM_INS_VCVT:
#if CS_API_MAJOR > 4
	case ARM_INS_VCVTB:
	case ARM_INS_VCVTR:
	case ARM_INS_VCVTT:
#endif
		return vcvt(insn, is_thumb);
	case ARM_INS_VDUP:
		return vdup(insn, is_thumb);
	case ARM_INS_VEXT:
		return vext(insn, is_thumb);
	case ARM_INS_VZIP:
	case ARM_INS_VUZP:
	case ARM_INS_VSWP:
		return vpermute(insn, is_thumb);
	case ARM_INS_VADD:
	case ARM_INS_VSUB:
	case ARM_INS_VMUL:
		return varith(insn, is_thumb);
	case ARM_INS_VLDR:
		return vldr(insn, is_thumb);
	case ARM_INS_VSTR:
		return vstr(insn, is_thumb);
	case ARM_INS_VABS:
		return vabs(insn, is_thumb);
	case ARM_INS_VCMP:
		return vcmp(insn, is_thumb);
	default:
		return NULL;
	}
}

/**
 * \brief Lift a 32-bit ARM instruction to RzIL
 *
 * \param handle The Capstone handle that disassembled \p insn
 * \param insn The instruction, with its details
 * \param thumb Whether it is a Thumb instruction
 * \param mclass Whether it is of the M-profile
 */
RZ_IPI RzILOpEffect *rz_arm_cs_32_il(csh *handle, cs_insn *insn, bool thumb, bool mclass) {
	if (insn->id == ARM_INS_IT) {
		// Note: IT is **not** a conditional branch!
		// It's currently handled in analysis_arm_cs.c using ArmCSContext as a hack to turn the following instructions
		// into conditional ones. So in the IL, we don't do anything for IT.
		return NOP();
	}
#if CS_NEXT_VERSION >= 6
	if (insn->detail->arm.vcc != ARMVCC_None) {
		// Predicated by a VPT block, whose state is not in the IL
		return NULL;
	}
#endif
	RzILOpEffect *eff = il_unconditional(handle, insn, thumb, mclass);
	if (!eff) {
		return NULL;
	}
	RzILOpBool *c = cond(insn->detail->arm.cc);
	if (c) {
		return BRANCH(c, eff, NOP());
	}
	return eff;
}

#include <rz_il/rz_il_opbuilder_end.h>

/**
 * \brief Get the IL config of 32-bit ARM.
 *
 * \param big_endian Big endian memory
 * \param mclass The M-profile, with its special registers
 */
RZ_IPI RzAnalysisILConfig *rz_arm_cs_32_il_config(bool big_endian, bool mclass) {
	RzAnalysisILConfig *r = rz_analysis_il_config_new(32, big_endian, 32);
	r->reg_bindings = mclass ? regs_bound_32_mclass : regs_bound_32;
	RzILEffectLabel *svc_label = rz_il_effect_label_new("svc", EFFECT_LABEL_SYSCALL);
	svc_label->hook = label_svc;
	rz_analysis_il_config_add_label(r, svc_label);
	RzILEffectLabel *hvc_label = rz_il_effect_label_new("hvc", EFFECT_LABEL_SYSCALL);
	hvc_label->hook = label_hvc;
	rz_analysis_il_config_add_label(r, hvc_label);
	return r;
}
