// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-License-Identifier: LGPL-3.0-only

#define MIPS_DWORD_SIZE 64
#define MIPS_WORD_SIZE  32
#define MIPS_HALF_SIZE  16
#define MIPS_BYTE_SIZE  8

#define MIPS_NAME_LO "lo"
#define MIPS_NAME_HI "hi"
#define MIPS_NAME_RA "ra"

#define IS_ZERO_REG(idx) mips_is_zero_reg(insn, idx)
#define TRUNC64(x)       UNSIGNED(MIPS_DWORD_SIZE, x)
#define TRUNC32(x)       UNSIGNED(MIPS_WORD_SIZE, x)
#define TRUNC16(x)       UNSIGNED(MIPS_HALF_SIZE, x)
#define TRUNC8(x)        UNSIGNED(MIPS_BYTE_SIZE, x)

#define MIPS_REG(idx)     mips_get_reg(handle, insn, idx, gprlen)
#define MIPS_REG_LOW(idx) mips_get_reg_low(handle, insn, idx, gprlen, oplen)
#define MIPS_IMM(idx)     UN(gprlen, IMM(idx))
#define MIPS_IMM32(idx)   UN(32, IMM(idx))
#define MIPS_ZERO()       UN(gprlen, 0)

/* The instructions which work on words sign extend the result to the size of the GPR. */
#define MIPS_RESULT(x) (oplen < gprlen ? SIGNED(gprlen, x) : (x))
/* Only the low bits of the register are used by the variable shifts. */
#define MIPS_SHIFT_AMOUNT(idx) LOGAND(MIPS_REG(idx), UN(gprlen, oplen - 1))
/* True when the 64-bit value x is not a sign extended word. */
#define MIPS_NOT_WORD(x) NE(SIGNED(64, UNSIGNED(32, x)), x)

/* The 16-bit forms with 2 operands use the destination also as first source. */
#define MIPS_SRC1() (OPCOUNT() > 2 ? 1 : 0)
#define MIPS_SRC2() (OPCOUNT() > 2 ? 2 : 1)
/* The comparisons of MIPS16 have only the sources as operands and write to $t8. */
#define MIPS_SLT_TARGET() (OPCOUNT() > 2 ? REG(0) : "t8")

#define MIPS_DELAY_SLOT    4 /* size of the instruction in the delay slot */
#define MIPS_NO_DELAY_SLOT 0
#define MIPS_LINK(slot)    SETG(MIPS_NAME_RA, UN(gprlen, mips_link_address(insn, slot))) /* link register $ra */

#define IS_NANOMIPS() cs_insn_group(*handle, insn, MIPS_FEATURE_HASNANOMIPS)

/**
 * Instructions which cannot be represented with the operands given by
 * capstone or with the size of the GPR have no IL.
 **/
#define MIPS_REQUIRE(cond) \
	do { \
		if (!(cond)) { \
			return NULL; \
		} \
	} while (0)

/**
 * This macro checks for any writes to the $zero
 * register and returns a NOP operation.
 **/
#define MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP() \
	do { \
		if (IS_ZERO_REG(0)) { \
			return NOP(); \
		} \
	} while (0)

static bool mips_is_zero_reg(const cs_insn *insn, ut32 idx) {
	const ut32 regid = REGID(idx);

	return regid == MIPS_REG_ZERO ||
		regid == MIPS_REG_ZERO_NM ||
		regid == MIPS_REG_ZERO_64;
}

static RzILOpPure *mips_get_reg(const csh *handle, const cs_insn *insn, unsigned regid, ut32 gprlen) {
	if (IS_ZERO_REG(regid)) {
		return SN(gprlen, 0);
	}

	return VARG_REG(regid);
}

/// Low \p oplen bits of the register.
static RzILOpPure *mips_get_reg_low(const csh *handle, const cs_insn *insn, unsigned regid, ut32 gprlen, ut32 oplen) {
	if (IS_ZERO_REG(regid)) {
		return SN(RZ_MIN(oplen, gprlen), 0);
	}

	return oplen < gprlen ? UNSIGNED(oplen, VARG_REG(regid)) : VARG_REG(regid);
}

/// Address after the instruction and its delay slot (of \p slot bytes).
static ut64 mips_link_address(const cs_insn *insn, ut32 slot) {
	return insn->address + insn->size + slot;
}

/// Address given by the offset in operand 1, relative to the PC aligned to \p align bits.
static ut64 mips_pc_relative(const cs_insn *insn, ut32 align) {
	return (insn->address & ~(ut64)(align / 8 - 1)) + (st64)IMM(1);
}

/// Checks that none of the additional accumulators of the DSP module is used.
static bool mips_uses_hi_lo(const cs_insn *insn) {
	for (ut32 i = 0; i < OPCOUNT(); i++) {
		if (!IS_REG(i)) {
			continue;
		}
		switch (REGID(i)) {
		case MIPS_REG_AC1:
		case MIPS_REG_AC2:
		case MIPS_REG_AC3:
		case MIPS_REG_HI1:
		case MIPS_REG_HI2:
		case MIPS_REG_HI3:
		case MIPS_REG_LO1:
		case MIPS_REG_LO2:
		case MIPS_REG_LO3:
			return false;
		default:
			break;
		}
	}
	return true;
}

/// Since the release 6 the divisions write the quotient to a GPR.
static bool mips_div_has_target(const csh *handle, const cs_insn *insn) {
	return cs_insn_group(*handle, insn, MIPS_FEATURE_HASMIPS32R6) ||
		cs_insn_group(*handle, insn, MIPS_FEATURE_HASMIPS64R6) ||
		cs_insn_group(*handle, insn, MIPS_FEATURE_HASNANOMIPS);
}

/// Remainder of the signed division, which has the sign of the dividend. The one of SMOD depends on the divisor.
static RzILOpPure *mips_signed_remainder(RZ_OWN RzILOpPure *rs, RZ_OWN RzILOpPure *rt) {
	RzILOpPure *quotient = SDIV(DUP(rs), DUP(rt));
	return SUB(rs, MUL(quotient, rt));
}

/// Product (64 bits) of the words in the operands \p first and \p first + 1.
static RzILOpPure *mips_word_product(const csh *handle, const cs_insn *insn, const ut32 gprlen, ut32 first, bool is_signed) {
	const ut32 oplen = MIPS_WORD_SIZE;
	RzILOpPure *rs = NULL;
	RzILOpPure *rt = NULL;
	if (is_signed) {
		// a word in a 64-bit GPR is already sign extended
		rs = MIPS_REG(first);
		rt = MIPS_REG(first + 1);
		if (gprlen == 32) {
			rs = SIGNED(64, rs);
			rt = SIGNED(64, rt);
		}
	} else {
		rs = UNSIGNED(64, MIPS_REG_LOW(first));
		rt = UNSIGNED(64, MIPS_REG_LOW(first + 1));
	}
	return MUL(rs, rt);
}

/// Sets HI and LO to the halves of the local variable "temp", which has 2 * \p oplen bits.
static RzILOpEffect *mips_set_hi_lo(RZ_OWN RzILOpPure *temp, const ut32 gprlen, const ut32 oplen) {
	RzILOpEffect *res = SETL("temp", temp);

	RzILOpPure *res_hi = UNSIGNED(oplen, SHIFTR0(VARL("temp"), U8(oplen)));
	RzILOpPure *res_lo = UNSIGNED(oplen, VARL("temp"));

	RzILOpEffect *set_hi = SETG(MIPS_NAME_HI, MIPS_RESULT(res_hi));
	RzILOpEffect *set_lo = SETG(MIPS_NAME_LO, MIPS_RESULT(res_lo));

	return SEQ3(res, set_hi, set_lo);
}

static RzILOpEffect *mips_il_mult_hi_lo(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen, bool is_signed) {
	// the DSP forms have the accumulator as first operand
	const ut32 first = OPCOUNT() - 2;
	if (IS_ZERO_REG(first) || IS_ZERO_REG(first + 1)) {
		// multiply by zero always returns zero.
		RzILOpEffect *set_hi = SETG(MIPS_NAME_HI, MIPS_ZERO());
		RzILOpEffect *set_lo = SETG(MIPS_NAME_LO, MIPS_ZERO());
		return SEQ2(set_hi, set_lo);
	}

	RzILOpPure *prod = NULL;
	if (oplen > 32) {
		RzILOpPure *rs = MIPS_REG(first);
		RzILOpPure *rt = MIPS_REG(first + 1);
		prod = is_signed ? MUL(SIGNED(128, rs), SIGNED(128, rt)) : MUL(UNSIGNED(128, rs), UNSIGNED(128, rt));
	} else {
		prod = mips_word_product(handle, insn, gprlen, first, is_signed);
	}
	return mips_set_hi_lo(prod, gprlen, oplen);
}

/// Adds the product to (or subtracts it from) the 64-bit value in HI and LO.
static RzILOpEffect *mips_il_accumulate(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool is_signed, bool is_sub) {
	RzILOpPure *prod = mips_word_product(handle, insn, gprlen, OPCOUNT() - 2, is_signed);

	RzILOpPure *hi64 = UNSIGNED(64, VARG(MIPS_NAME_HI));
	RzILOpPure *lo = VARG(MIPS_NAME_LO);
	RzILOpPure *lo64 = UNSIGNED(64, gprlen > 32 ? TRUNC32(lo) : lo);
	RzILOpPure *hi_lo = LOGOR(SHIFTL0(hi64, U8(32)), lo64);

	return mips_set_hi_lo(is_sub ? SUB(hi_lo, prod) : ADD(hi_lo, prod), gprlen, MIPS_WORD_SIZE);
}

/// The link register is written even when the branch is not taken.
static RzILOpEffect *mips_il_branch_and_link(const csh *handle, const cs_insn *insn, const ut32 gprlen, ut32 slot, RZ_OWN RzILOpBool *condition) {
	RzILOpPure *jump_target = MIPS_IMM(1);
	return BRANCH(condition, SEQ2(MIPS_LINK(slot), JMP(jump_target)), MIPS_LINK(slot));
}

/// Jumps to \p target, which is computed with the register in operand 0.
static RzILOpEffect *mips_il_jump_and_link(const csh *handle, const cs_insn *insn, const ut32 gprlen, ut32 slot, RZ_OWN RzILOpPure *target) {
	if (REGID(0) == MIPS_REG_RA || REGID(0) == MIPS_REG_RA_64 || REGID(0) == MIPS_REG_RA_NM) {
		// the target must be read before it is overwritten by the link
		return SEQ3(SETL("target", target), MIPS_LINK(slot), JMP(VARL("target")));
	}
	return SEQ2(MIPS_LINK(slot), JMP(target));
}

static RzILOpEffect *mips_il_move(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	const char *rt = REG(0);
	if (IS_IMM(1)) {
		return SETG(rt, MIPS_IMM(1));
	}
	MIPS_REQUIRE(IS_REG(1));
	return SETG(rt, MIPS_RESULT(MIPS_REG_LOW(1)));
}

static RzILOpEffect *mips_il_add(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(OPCOUNT() > 2);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(2);

	RzILOpPure *sum = SIGNED(gprlen, ADD(rs, rt));
	return SETG(rd, sum);
}

static RzILOpEffect *mips_il_addi(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(OPCOUNT() > 2 && IS_IMM(2));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *imm = UN(oplen, IMM(2));

	RzILOpPure *sum = SIGNED(gprlen, ADD(rs, imm));
	return SETG(rd, sum);
}

static RzILOpEffect *mips_il_addiu(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(OPCOUNT() > 1 && IS_IMM(OPCOUNT() - 1));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	if (OPCOUNT() < 3 && insn->is_alias) {
		// li
		return mips_il_move(handle, insn, gprlen, oplen);
	}

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(MIPS_SRC1());
	RzILOpPure *imm = UN(oplen, IMM(MIPS_SRC2()));
	RzILOpPure *sum = ADD(rs, imm);
	return SETG(rd, MIPS_RESULT(sum));
}

static RzILOpEffect *mips_il_addiupc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// LAPC is also an alias of addiupc
	MIPS_REQUIRE(OPCOUNT() > 1 && IS_IMM(1));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rs = REG(0);
	RzILOpPure *pc_imm = UN(gprlen, mips_pc_relative(insn, MIPS_WORD_SIZE));
	return SETG(rs, pc_imm);
}

static RzILOpEffect *mips_il_addu(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	if (OPCOUNT() < 3) {
		// move
		return mips_il_move(handle, insn, gprlen, oplen);
	}

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(2);
	RzILOpPure *sum = ADD(rs, rt);
	return SETG(rd, MIPS_RESULT(sum));
}

static RzILOpEffect *mips_il_align(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Concatenate two GPRs, and extract a contiguous subset at a byte position | [D]ALIGN rd,rs,rt,bp
	// GPR[rd] = (GPR[rt] << (8*bp)) or (GPR[rs] >> (oplen-8*bp))
	MIPS_REQUIRE(oplen <= gprlen && OPCOUNT() > 3 && IS_IMM(3));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(2);
	const ut32 bp_8 = IMM(3) << 3; // bp * 8

	RzILOpPure *or = LOGOR(SHIFTL0(rt, UN(oplen, bp_8)), SHIFTR0(rs, UN(oplen, oplen - bp_8)));
	return SETG(rd, MIPS_RESULT(or));
}

static RzILOpEffect *mips_il_aluipc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Aligned Add Upper Immediate to PC
	MIPS_REQUIRE(OPCOUNT() > 1 && IS_IMM(1));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rs = REG(0);
	st64 imm = (st64)IMM(1);
	if (IS_NANOMIPS()) {
		// the operand is already the address of the page
		return SETG(rs, UN(gprlen, (ut64)imm & ~0xfffull));
	}
	// cast required due possible left shift of negative value
	ut64 pc_imm = insn->address + (st64)((ut64)imm << 16);
	pc_imm &= 0xffffffffffff0000ull;
	return SETG(rs, UN(gprlen, pc_imm));
}

static RzILOpEffect *mips_il_and(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(MIPS_SRC1());
	RzILOpPure *rt = MIPS_REG(MIPS_SRC2());
	RzILOpPure *and = LOGAND(rs, rt);
	return SETG(rd, and);
}

static RzILOpEffect *mips_il_andi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);
	RzILOpPure *and = LOGAND(rs, imm);
	return SETG(rd, and);
}

static RzILOpEffect *mips_il_aui(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Add Upper Immediate signed
	// AUI is a 32 gpr instruction, so when in 64 gpr mode, the result
	// is sign extended as if a 32-bits signed address.
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	// Capstone does not sign extend the operand
	st64 imm = (st16)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 16);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	if (gprlen > 32) {
		rs = TRUNC32(rs);
	}

	RzILOpPure *add = ADD(rs, SN(32, imm));
	if (gprlen > 32) {
		add = SIGNED(gprlen, add);
	}
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_daui(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Add Upper Immediate signed
	// DAUI is a 64 gpr instruction
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	// Capstone does not sign extend the operand
	st64 imm = (st16)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 16);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *add = ADD(rs, SN(gprlen, imm));
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_dahi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Add Higher Immediate
	// DAUI is a 64 gpr instruction
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	// Capstone does not sign extend the operand
	st64 imm = (st16)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 32);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *add = ADD(rs, SN(gprlen, imm));
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_dati(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Add Top Immediate
	// DAUI is a 64 gpr instruction
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	// Capstone does not sign extend the operand
	st64 imm = (st16)IMM(2);
	// cast required due possible left shift of negative value
	imm = (st64)((ut64)imm << 48);

	if (IS_ZERO_REG(1)) {
		return SETG(rt, SN(gprlen, imm));
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *add = ADD(rs, SN(gprlen, imm));
	return SETG(rt, add);
}

static RzILOpEffect *mips_il_auipc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Add Upper Immediate to PC
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rs = REG(0);
	st64 imm = (st64)IMM(1);
	// cast required due possible left shift of negative value
	ut64 pc_imm = insn->address + (st64)((ut64)imm << 16);
	return SETG(rs, SN(gprlen, pc_imm));
}

static RzILOpEffect *mips_il_b(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// the target is always the last operand
	MIPS_REQUIRE(OPCOUNT() > 0 && IS_IMM(OPCOUNT() - 1));
	RzILOpPure *target = MIPS_IMM(OPCOUNT() - 1);
	return JMP(target);
}

static RzILOpEffect *mips_il_bal(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 slot) {
	MIPS_REQUIRE(OPCOUNT() > 0 && IS_IMM(OPCOUNT() - 1));
	RzILOpPure *jump_target = MIPS_IMM(OPCOUNT() - 1);
	RzILOpEffect *link_op = MIPS_LINK(slot);
	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

static RzILOpEffect *mips_il_beqz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *target = MIPS_IMM(1);
	if (IS_ZERO_REG(0)) {
		// always taken
		return JMP(target);
	}

	RzILOpPure *rs = MIPS_REG(0);
	return BRANCH(IS_ZERO(rs), JMP(target), NOP());
}

static RzILOpEffect *mips_il_beqzalc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1 || IS_ZERO_REG(0)) {
		return mips_il_bal(handle, insn, gprlen, MIPS_NO_DELAY_SLOT);
	}

	RzILOpPure *rs = MIPS_REG(0);
	return mips_il_branch_and_link(handle, insn, gprlen, MIPS_NO_DELAY_SLOT, IS_ZERO(rs));
}

static RzILOpEffect *mips_il_beq(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	} else if (OPCOUNT() == 2) {
		return mips_il_beqz(handle, insn, gprlen);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	return BRANCH(EQ(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bgec(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool is_signed) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	}

	RzILOpPure *target = MIPS_IMM(2);
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);

	return BRANCH(is_signed ? SGE(rs, rt) : UGE(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bgez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	}

	RzILOpPure *target = MIPS_IMM(1);
	if (IS_ZERO_REG(0)) {
		return JMP(target);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();

	return BRANCH(SGE(rs, zero), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bgezal(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 slot) {
	if (OPCOUNT() == 1 || IS_ZERO_REG(0)) {
		return mips_il_bal(handle, insn, gprlen, slot);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	return mips_il_branch_and_link(handle, insn, gprlen, slot, SGE(rs, zero));
}

static RzILOpEffect *mips_il_bgtzalc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 2 || IS_ZERO_REG(0)) {
		// never taken
		return MIPS_LINK(MIPS_NO_DELAY_SLOT);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	return mips_il_branch_and_link(handle, insn, gprlen, MIPS_NO_DELAY_SLOT, SGT(rs, zero));
}

static RzILOpEffect *mips_il_bgtz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *target = MIPS_IMM(1);

	return BRANCH(SGT(rs, zero), JMP(target), NOP());
}

static RzILOpEffect *mips_il_blez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1) {
		return mips_il_b(handle, insn, gprlen);
	}

	RzILOpPure *target = MIPS_IMM(1);
	if (IS_ZERO_REG(0)) {
		return JMP(target);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();

	return BRANCH(SLE(rs, zero), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bltc(const csh *handle, const cs_insn *insn, const ut32 gprlen, bool is_signed) {
	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	return BRANCH(is_signed ? SLT(rs, rt) : ULT(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bltz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	RzILOpPure *target = MIPS_IMM(1);

	return BRANCH(SLT(rs, zero), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bltzal(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 slot) {
	if (OPCOUNT() < 2 || IS_ZERO_REG(0)) {
		// never taken
		return MIPS_LINK(slot);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	return mips_il_branch_and_link(handle, insn, gprlen, slot, SLT(rs, zero));
}

static RzILOpEffect *mips_il_blezalc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() == 1 || IS_ZERO_REG(0)) {
		return mips_il_bal(handle, insn, gprlen, MIPS_NO_DELAY_SLOT);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *zero = MIPS_ZERO();
	return mips_il_branch_and_link(handle, insn, gprlen, MIPS_NO_DELAY_SLOT, SLE(rs, zero));
}

static RzILOpEffect *mips_il_bnez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (IS_ZERO_REG(0)) {
		// never taken
		return NOP();
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *target = MIPS_IMM(1);

	return BRANCH(NON_ZERO(rs), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bnezalc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 2 || IS_ZERO_REG(0)) {
		// never taken
		return MIPS_LINK(MIPS_NO_DELAY_SLOT);
	}

	RzILOpPure *rs = MIPS_REG(0);
	return mips_il_branch_and_link(handle, insn, gprlen, MIPS_NO_DELAY_SLOT, NON_ZERO(rs));
}

static RzILOpEffect *mips_il_bne(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	if (OPCOUNT() < 3) {
		return mips_il_bnez(handle, insn, gprlen);
	}

	RzILOpPure *rs = MIPS_REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *target = MIPS_IMM(2);

	return BRANCH(NE(rs, rt), JMP(target), NOP());
}

static RzILOpEffect *mips_il_bitswap(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Swaps (reverses) bits in each byte
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_bovc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Branch on Overflow of the signed 32-bit addition.
	RzILOpPure *rs = SIGNED(64, MIPS_REG(0));
	RzILOpPure *rt = SIGNED(64, MIPS_REG(1));
	RzILOpPure *target = MIPS_IMM(2);

	RzILOpPure *overflow = MIPS_NOT_WORD(VARLP("sum"));
	if (gprlen > 32) {
		// an input which is not a sign extended word is also an overflow
		overflow = OR(OR(MIPS_NOT_WORD(DUP(rs)), MIPS_NOT_WORD(DUP(rt))), overflow);
	}
	return BRANCH(LET("sum", ADD(rs, rt), overflow), JMP(target), NOP());
}

static RzILOpEffect *mips_il_clo(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Count Leading Ones in Word
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_clz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Count Leading Zeros in Word
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_div(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(oplen <= gprlen && OPCOUNT() > 1);
	const bool has_rd = mips_div_has_target(handle, insn);
	if (has_rd) {
		// only the quotient
		MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	}
	const ut32 offset = OPCOUNT() - 2;
	RzILOpPure *rs = MIPS_REG_LOW(offset + 0);
	RzILOpPure *rt = MIPS_REG_LOW(offset + 1);
	if (has_rd) {
		return SETG(REG(0), MIPS_RESULT(SDIV(rs, rt)));
	}

	RzILOpPure *quotient = SDIV(DUP(rs), DUP(rt));
	RzILOpPure *remainder = mips_signed_remainder(rs, rt);

	RzILOpEffect *set_lo = SETG(MIPS_NAME_LO, MIPS_RESULT(quotient));
	RzILOpEffect *set_hi = SETG(MIPS_NAME_HI, MIPS_RESULT(remainder));
	return SEQ2(set_lo, set_hi);
}

static RzILOpEffect *mips_il_divu(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(oplen <= gprlen && OPCOUNT() > 1);
	const bool has_rd = mips_div_has_target(handle, insn);
	if (has_rd) {
		// only the quotient
		MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	}
	const ut32 offset = OPCOUNT() - 2;
	RzILOpPure *rs = MIPS_REG_LOW(offset + 0);
	RzILOpPure *rt = MIPS_REG_LOW(offset + 1);
	if (has_rd) {
		return SETG(REG(0), MIPS_RESULT(DIV(rs, rt)));
	}

	RzILOpPure *quotient = DIV(DUP(rs), DUP(rt));
	RzILOpPure *remainder = MOD(rs, rt);

	RzILOpEffect *set_lo = SETG(MIPS_NAME_LO, MIPS_RESULT(quotient));
	RzILOpEffect *set_hi = SETG(MIPS_NAME_HI, MIPS_RESULT(remainder));
	return SEQ2(set_lo, set_hi);
}

static RzILOpEffect *mips_il_ext(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Extract Bit Field ([D]EXT rt, rs, pos, size)
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *pos = MIPS_IMM32(2); // EXTRACT64 requires 32 bit value.
	RzILOpPure *size = MIPS_IMM32(3); // EXTRACT64 requires 32 bit value.
	RzILOpPure *extract = NULL;
	if (oplen > 32) {
		extract = EXTRACT64(rs, pos, size);
	} else {
		extract = EXTRACT32(rs, pos, size);
	}
	return SETG(rt, MIPS_RESULT(extract));
}

static RzILOpEffect *mips_il_ins(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Insert Bit Field ([D]INS rt, rs, pos, size)
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rt = MIPS_REG_LOW(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *pos = MIPS_IMM32(2); // DEPOSIT64 requires 32 bit value
	RzILOpPure *size = MIPS_IMM32(3); // DEPOSIT64 requires 32 bit value

	RzILOpPure *deposit = NULL;
	if (oplen > 32) {
		deposit = DEPOSIT64(rt, pos, size, rs);
	} else {
		deposit = DEPOSIT32(rt, pos, size, rs);
	}
	return SETG(REG(0), MIPS_RESULT(deposit));
}

static RzILOpEffect *mips_il_j(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *target = MIPS_IMM(0);
	return JMP(target);
}

static RzILOpEffect *mips_il_jal(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *jump_target = MIPS_IMM(0);
	RzILOpEffect *link_op = MIPS_LINK(MIPS_DELAY_SLOT);
	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

static RzILOpEffect *mips_il_jalr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// microMIPS replaced the 16-bit JALR by the compact JALRC in the release 6
	const bool is_compact = insn->size == 2 && cs_insn_group(*handle, insn, MIPS_FEATURE_HASMIPS32R6);
	const ut32 slot = is_compact ? MIPS_NO_DELAY_SLOT : MIPS_DELAY_SLOT;
	if (OPCOUNT() > 1) {
		RzILOpPure *target = MIPS_REG(1);
		if (IS_ZERO_REG(0)) {
			return JMP(target);
		}
		return SEQ2(SETG(REG(0), UN(gprlen, mips_link_address(insn, slot))), JMP(target));
	} else if (insn->is_alias && insn->alias_id == MIPS_INS_ALIAS_JR) {
		// jalr zero, rs
		return JMP(MIPS_REG(0));
	}
	return mips_il_jump_and_link(handle, insn, gprlen, slot, MIPS_REG(0));
}

static RzILOpEffect *mips_il_jalx(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Jump and Link Exchange
	// TODO: handle change of isamode: ISAMode = !ISAMode
	RzILOpPure *jump_target = MIPS_IMM(0);
	RzILOpEffect *link_op = MIPS_LINK(MIPS_DELAY_SLOT);
	RzILOpEffect *jmp_op = JMP(jump_target);
	return SEQ2(link_op, jmp_op);
}

static RzILOpEffect *mips_il_jialc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Jump Indexed and Link, Compact
	RzILOpPure *jump_target = MIPS_REG(0);
	if (OPCOUNT() > 1) {
		jump_target = ADD(jump_target, SN(gprlen, (st16)IMM(1)));
	}
	return mips_il_jump_and_link(handle, insn, gprlen, MIPS_NO_DELAY_SLOT, jump_target);
}

static RzILOpEffect *mips_il_jic(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Jump Indexed, Compact
	RzILOpPure *jump_target = MIPS_REG(0);
	if (OPCOUNT() < 2 || IMM(1) == 0) {
		return JMP(jump_target);
	}
	RzILOpPure *jump_offset = SN(gprlen, (st16)IMM(1));
	return JMP(ADD(jump_target, jump_offset));
}

static RzILOpEffect *mips_il_jr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *target = MIPS_REG(0);
	return JMP(target);
}

static RzILOpEffect *mips_il_lb(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = SIGNED(gprlen, LOADW(MIPS_BYTE_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_lbu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = UNSIGNED(gprlen, LOADW(MIPS_BYTE_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_ld(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return SETG(rt, LOADW(MIPS_DWORD_SIZE, memaddr));
}

static RzILOpEffect *mips_il_ldpc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Doubleword PC-relative
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *memaddr = UN(gprlen, mips_pc_relative(insn, MIPS_DWORD_SIZE));
	return SETG(REG(0), LOADW(MIPS_DWORD_SIZE, memaddr));
}

static RzILOpEffect *mips_il_lh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = SIGNED(gprlen, LOADW(MIPS_HALF_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_lhu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *byte = UNSIGNED(gprlen, LOADW(MIPS_HALF_SIZE, memaddr));
	return SETG(rt, byte);
}

static RzILOpEffect *mips_il_lui(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	ut32 imm = IMM(1);
	if (!IS_NANOMIPS()) {
		// the operand of nanoMIPS is already shifted
		imm <<= 16u;
	}

	return SETG(rt, SN(gprlen, (st32)imm));
}

static RzILOpEffect *mips_il_lw(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// MIPS16 has an immediate for both, the $pc and the $sp relative load.
	MIPS_REQUIRE(IS_MEM(1));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = SIGNED(gprlen, res);
	}
	return SETG(rt, res);
}

static RzILOpEffect *mips_il_lwpc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word PC-relative (signed)
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *memaddr = UN(gprlen, mips_pc_relative(insn, MIPS_WORD_SIZE));
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = SIGNED(gprlen, res);
	}
	return SETG(REG(0), res);
}

static RzILOpEffect *mips_il_lwu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rt = REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = UNSIGNED(gprlen, res);
	}
	return SETG(rt, res);
}

static RzILOpEffect *mips_il_lwupc(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word PC-relative (unsigned)
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *memaddr = UN(gprlen, mips_pc_relative(insn, MIPS_WORD_SIZE));
	RzILOpPure *res = LOADW(MIPS_WORD_SIZE, memaddr);
	if (gprlen > 32) {
		res = UNSIGNED(gprlen, res);
	}
	return SETG(REG(0), res);
}

static RzILOpEffect *mips_il_lwl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_ldl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Doubleword Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_lwr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Word Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_ldr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Load Doubleword Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_lsa(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Load Scaled Address
	// [D]LSA rd, rs, rt, sa | rd = (rs << (sa+1)) + rt
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(2);
	ut64 sa = IMM(3); // plus one added by capstone

	RzILOpPure *shiftl = SHIFTL0(rs, U8(sa));
	return SETG(rd, MIPS_RESULT(ADD(shiftl, rt)));
}

static RzILOpEffect *mips_il_madd(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return mips_il_accumulate(handle, insn, gprlen, true, false);
}

static RzILOpEffect *mips_il_maddu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return mips_il_accumulate(handle, insn, gprlen, false, false);
}

static RzILOpEffect *mips_il_mfhi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	return SETG(REG(0), VARG(MIPS_NAME_HI));
}

static RzILOpEffect *mips_il_mflo(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	return SETG(REG(0), VARG(MIPS_NAME_LO));
}

static RzILOpEffect *mips_il_mod(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Modulo Signed
	// [D]MOD rd, rs, rt
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(2);
	return SETG(rd, MIPS_RESULT(mips_signed_remainder(rs, rt)));
}

static RzILOpEffect *mips_il_modu(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Modulo Unsigned
	// [D]MODU rd, rs, rt
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(2);
	return SETG(rd, MIPS_RESULT(MOD(rs, rt)));
}

static RzILOpEffect *mips_il_movn(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	// Move Conditional on Not Zero
	if (IS_ZERO_REG(2)) {
		// rt is zero, thus always false
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);
	return BRANCH(IS_ZERO(rt), NOP(), SETG(rd, rs));
}

static RzILOpEffect *mips_il_movz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Move Conditional on Zero
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();
	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);

	if (IS_ZERO_REG(2)) {
		// rt is zero, thus always true
		return SETG(rd, rs);
	}

	RzILOpPure *rt = MIPS_REG(2);
	return BRANCH(IS_ZERO(rt), SETG(rd, rs), NOP());
}

static RzILOpEffect *mips_il_msub(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return mips_il_accumulate(handle, insn, gprlen, true, true);
}

static RzILOpEffect *mips_il_msubu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return mips_il_accumulate(handle, insn, gprlen, false, true);
}

static RzILOpEffect *mips_il_mthi(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return SETG(MIPS_NAME_HI, MIPS_REG(0));
}

static RzILOpEffect *mips_il_mtlo(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return SETG(MIPS_NAME_LO, MIPS_REG(0));
}

static RzILOpEffect *mips_il_mul(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	// truncate to 32 bits (lo) and sign-extend to gprlen.
	RzILOpPure *lo = TRUNC32(mips_word_product(handle, insn, gprlen, 1, true));
	return SETG(rd, gprlen > 32 ? SIGNED(gprlen, lo) : lo);
}

static RzILOpEffect *mips_il_mulu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	// truncate to 32 bits (lo) and sign-extend to gprlen (even when unsigned).
	RzILOpPure *lo = TRUNC32(mips_word_product(handle, insn, gprlen, 1, false));
	return SETG(rd, gprlen > 32 ? SIGNED(gprlen, lo) : lo);
}

static RzILOpEffect *mips_il_dmul(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so sign extend it
	rs = SIGNED(128, rs);
	rt = SIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// truncate to 64 bits (lo).
	return SETG(rd, TRUNC64(prod));
}

static RzILOpEffect *mips_il_dmulu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so zero extend it
	rs = UNSIGNED(128, rs);
	rt = UNSIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// truncate to 64 bits (lo).
	return SETG(rd, TRUNC64(prod));
}

static RzILOpEffect *mips_il_muh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	// shift, truncate to 32 bits (hi) and sign-extend to gprlen.
	RzILOpPure *prod = mips_word_product(handle, insn, gprlen, 1, true);
	RzILOpPure *hi = TRUNC32(SHIFTR0(prod, U8(32)));
	return SETG(rd, gprlen > 32 ? SIGNED(gprlen, hi) : hi);
}

static RzILOpEffect *mips_il_dmuh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so sign extend it
	rs = SIGNED(128, rs);
	rt = SIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// shift and truncate to 64 bits (hi).
	RzILOpPure *res = TRUNC64(SHIFTR0(prod, U8(64)));
	return SETG(rd, res);
}

static RzILOpEffect *mips_il_muhu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	// shift, truncate to 32 bits (hi) and sign-extend to gprlen (even when unsigned).
	RzILOpPure *prod = mips_word_product(handle, insn, gprlen, 1, false);
	RzILOpPure *hi = TRUNC32(SHIFTR0(prod, U8(32)));
	return SETG(rd, gprlen > 32 ? SIGNED(gprlen, hi) : hi);
}

static RzILOpEffect *mips_il_dmuhu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	if (IS_ZERO_REG(1) || IS_ZERO_REG(2)) {
		// multiply by zero always returns zero.
		return SETG(rd, MIPS_ZERO());
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	// product is on 128 bit value so zero extend it
	rs = UNSIGNED(128, rs);
	rt = UNSIGNED(128, rt);
	RzILOpPure *prod = MUL(rs, rt);

	// shift and truncate to 64 bits (hi).
	RzILOpPure *res = TRUNC64(SHIFTR0(prod, U8(64)));
	return SETG(rd, res);
}

static RzILOpEffect *mips_il_mult(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return mips_il_mult_hi_lo(handle, insn, gprlen, MIPS_WORD_SIZE, true);
}

static RzILOpEffect *mips_il_dmult(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	return mips_il_mult_hi_lo(handle, insn, gprlen, MIPS_DWORD_SIZE, true);
}

static RzILOpEffect *mips_il_multu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(mips_uses_hi_lo(insn));
	return mips_il_mult_hi_lo(handle, insn, gprlen, MIPS_WORD_SIZE, false);
}

static RzILOpEffect *mips_il_dmultu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// 64bit only
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	return mips_il_mult_hi_lo(handle, insn, gprlen, MIPS_DWORD_SIZE, false);
}

static RzILOpEffect *mips_il_nor(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	if (OPCOUNT() < 3) {
		// not
		return SETG(rd, LOGNOT(rs));
	}

	RzILOpPure *rt = MIPS_REG(2);
	return SETG(rd, LOGNOT(LOGOR(rs, rt)));
}

static RzILOpEffect *mips_il_or(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (OPCOUNT() < 3 && insn->is_alias) {
		// move
		return mips_il_move(handle, insn, gprlen, gprlen);
	}

	const char *rd = REG(0);
	const ut32 src1 = MIPS_SRC1();
	const ut32 src2 = MIPS_SRC2();
	if (IS_ZERO_REG(src1) && IS_ZERO_REG(src2)) {
		RzILOpPure *zero = SN(gprlen, 0);
		return SETG(rd, zero);
	} else if (IS_ZERO_REG(src1)) {
		RzILOpPure *rt = MIPS_REG(src2);
		return SETG(rd, rt);
	} else if (IS_ZERO_REG(src2)) {
		RzILOpPure *rs = MIPS_REG(src1);
		return SETG(rd, rs);
	}

	RzILOpPure *rs = MIPS_REG(src1);
	RzILOpPure *rt = MIPS_REG(src2);

	return SETG(rd, LOGOR(rs, rt));
}

static RzILOpEffect *mips_il_ori(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);

	if (IS_ZERO_REG(1)) {
		// this also covers when IMM(2) is 0
		RzILOpPure *imm = MIPS_IMM(2);
		return SETG(rd, imm);
	} else if (IMM(2) == 0) {
		RzILOpPure *rs = MIPS_REG(1);
		return SETG(rd, rs);
	}

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	return SETG(rd, LOGOR(rs, imm));
}

static RzILOpEffect *mips_il_rotr(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Rotate Right
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	ut32 sa = IMM(2);
	if (!sa) {
		// is just a move.
		return mips_il_move(handle, insn, gprlen, oplen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *left = SHIFTL0(DUP(rt), U8(oplen - sa));
	RzILOpPure *right = SHIFTR0(rt, U8(sa));
	RzILOpPure *rotr = LOGOR(left, right);
	return SETG(rd, MIPS_RESULT(rotr));
}

static RzILOpEffect *mips_il_drotr32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Rotate Right Plus 32
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	ut32 sa = IMM(2) + 32;

	RzILOpPure *left = SHIFTL0(DUP(rt), U8(gprlen - sa));
	RzILOpPure *right = SHIFTR0(rt, U8(sa));
	RzILOpPure *rotr = LOGOR(left, right);
	return SETG(rd, rotr);
}

static RzILOpEffect *mips_il_rotrv(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	// Rotate Right Variable
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *rs = MIPS_SHIFT_AMOUNT(2);
	RzILOpPure *reglen = UN(gprlen, oplen);

	RzILOpPure *left = SHIFTL0(DUP(rt), SUB(reglen, DUP(rs)));
	RzILOpPure *right = SHIFTR0(rt, rs);
	RzILOpPure *rotr = LOGOR(left, right);
	return SETG(rd, MIPS_RESULT(rotr));
}

static RzILOpEffect *mips_il_sb(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *trunc = NULL;
	if (IS_ZERO_REG(0)) {
		trunc = SN(MIPS_BYTE_SIZE, 0);
	} else {
		RzILOpPure *rt = MIPS_REG(0);
		trunc = TRUNC8(rt);
	}
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, trunc);
}

static RzILOpEffect *mips_il_sd(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	RzILOpPure *rt = MIPS_REG(0);
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, rt);
}

static RzILOpEffect *mips_il_seb(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Sign-Extend Byte
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rt = MIPS_REG(OPCOUNT() - 1);
	return SETG(REG(0), SIGNED(gprlen, UNSIGNED(MIPS_BYTE_SIZE, rt)));
}

static RzILOpEffect *mips_il_seh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Sign-Extend Halfword
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rt = MIPS_REG(OPCOUNT() - 1);
	return SETG(REG(0), SIGNED(gprlen, UNSIGNED(MIPS_HALF_SIZE, rt)));
}

static RzILOpEffect *mips_il_seleqz(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Select GPR value or zero (equal zero)
	// rd = rt == 0 ? rs : 0
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return BRANCH(IS_ZERO(rt), SETG(REG(0), rs), SETG(REG(0), MIPS_ZERO()));
}

static RzILOpEffect *mips_il_selnez(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Select GPR value or zero (not equal zero)
	// rd = rt != 0 ? rs : 0
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *rt = MIPS_REG(2);

	return BRANCH(IS_ZERO(rt), SETG(REG(0), MIPS_ZERO()), SETG(REG(0), rs));
}

static RzILOpEffect *mips_il_sh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *trunc = NULL;
	if (IS_ZERO_REG(0)) {
		trunc = SN(MIPS_HALF_SIZE, 0);
	} else {
		RzILOpPure *rt = MIPS_REG(0);
		trunc = TRUNC16(rt);
	}
	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, trunc);
}

static RzILOpEffect *mips_il_sll(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	if (!IMM(2)) {
		return mips_il_move(handle, insn, gprlen, oplen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *sa = MIPS_IMM(2);

	return SETG(rd, MIPS_RESULT(SHIFTL0(rt, sa)));
}

static RzILOpEffect *mips_il_dsll32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	//  Doubleword Shift Left Logical Plus 32
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = UN(gprlen, IMM(2) + 32);

	return SETG(rd, SHIFTL0(rt, sa));
}

static RzILOpEffect *mips_il_sllv(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(OPCOUNT() > 2);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *rs = MIPS_SHIFT_AMOUNT(2);

	return SETG(rd, MIPS_RESULT(SHIFTL0(rt, rs)));
}

static RzILOpEffect *mips_il_slt(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(MIPS_SRC1());
	RzILOpPure *rt = MIPS_REG(MIPS_SRC2());

	RzILOpPure *slt = SLT(rs, rt);
	return SETG(MIPS_SLT_TARGET(), BOOL_TO_BV(slt, gprlen));
}

static RzILOpEffect *mips_il_slti(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(MIPS_SRC1());
	RzILOpPure *imm = MIPS_IMM(MIPS_SRC2());

	RzILOpPure *slt = SLT(rs, imm);
	return SETG(MIPS_SLT_TARGET(), BOOL_TO_BV(slt, gprlen));
}

static RzILOpEffect *mips_il_sltiu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(MIPS_SRC1());
	RzILOpPure *imm = MIPS_IMM(MIPS_SRC2());

	RzILOpPure *ult = ULT(rs, imm);
	return SETG(MIPS_SLT_TARGET(), BOOL_TO_BV(ult, gprlen));
}

static RzILOpEffect *mips_il_sltu(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	RzILOpPure *rs = MIPS_REG(MIPS_SRC1());
	RzILOpPure *rt = MIPS_REG(MIPS_SRC2());

	RzILOpPure *ult = ULT(rs, rt);
	return SETG(MIPS_SLT_TARGET(), BOOL_TO_BV(ult, gprlen));
}

static RzILOpEffect *mips_il_sra(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (!IMM(2)) {
		// is a move
		return mips_il_move(handle, insn, gprlen, oplen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *sa = MIPS_IMM(2);

	return SETG(rd, MIPS_RESULT(SHIFTRA(rt, sa)));
}

static RzILOpEffect *mips_il_dsra32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Shift Right Arithmetic Plus 32
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = UN(gprlen, IMM(2) + 32);

	return SETG(rd, SHIFTRA(rt, sa));
}

static RzILOpEffect *mips_il_srav(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(oplen <= gprlen && OPCOUNT() > 2);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *sa = MIPS_SHIFT_AMOUNT(2);

	return SETG(rd, MIPS_RESULT(SHIFTRA(rt, sa)));
}

static RzILOpEffect *mips_il_srl(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(oplen <= gprlen);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	if (!IMM(2)) {
		// is a move
		return mips_il_move(handle, insn, gprlen, oplen);
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *sa = MIPS_IMM(2);

	return SETG(rd, MIPS_RESULT(SHIFTR0(rt, sa)));
}

static RzILOpEffect *mips_il_dsrl32(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Shift Right Logical Plus 32
	MIPS_REQUIRE(gprlen >= MIPS_DWORD_SIZE);
	if (OPCOUNT() < 3 || IS_ZERO_REG(0)) {
		return NOP();
	}

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG(1);
	RzILOpPure *sa = UN(gprlen, IMM(2) + 32);

	return SETG(rd, SHIFTR0(rt, sa));
}

static RzILOpEffect *mips_il_srlv(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_REQUIRE(oplen <= gprlen && OPCOUNT() > 2);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rt = MIPS_REG_LOW(1);
	RzILOpPure *sa = MIPS_SHIFT_AMOUNT(2);

	return SETG(rd, MIPS_RESULT(SHIFTR0(rt, sa)));
}

static RzILOpEffect *mips_il_sub(const csh *handle, const cs_insn *insn, const ut32 gprlen, const ut32 oplen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	// neg and negu have only the subtrahend
	RzILOpPure *rs = OPCOUNT() < 3 ? UN(oplen, 0) : MIPS_REG_LOW(1);
	RzILOpPure *rt = MIPS_REG_LOW(OPCOUNT() - 1);

	return SETG(rd, MIPS_RESULT(SUB(rs, rt)));
}

static RzILOpEffect *mips_il_sw(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	RzILOpPure *rt = NULL;
	if (IS_ZERO_REG(0)) {
		rt = SN(MIPS_WORD_SIZE, 0);
	} else {
		rt = MIPS_REG(0);
		if (gprlen > 32) {
			rt = TRUNC32(rt);
		}
	}

	RzILOpPure *offset = SN(gprlen, MEMOFFSET(1));
	RzILOpPure *base = VARG_MEMBASE(1);

	RzILOpPure *memaddr = ADD(base, offset);
	return STOREW(memaddr, rt);
}

static RzILOpEffect *mips_il_swl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Word Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_sdl(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Doubleword Left
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_swr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Word Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_sdr(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Store Doubleword Right
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_wsbh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Word Swap Bytes Within Halfwords
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_dsbh(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Swap Bytes Within Halfwords
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_dshd(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	// Doubleword Swap Halfwords Within Doublewords
	NOT_IMPLEMENTED;
}

static RzILOpEffect *mips_il_xor(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_REQUIRE(OPCOUNT() > 1);
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(MIPS_SRC1());
	RzILOpPure *rt = MIPS_REG(MIPS_SRC2());

	return SETG(rd, LOGXOR(rs, rt));
}

static RzILOpEffect *mips_il_xori(const csh *handle, const cs_insn *insn, const ut32 gprlen) {
	MIPS_CHECK_IF_TARGET_IS_ZERO_REG_AND_NOP();

	const char *rd = REG(0);
	RzILOpPure *rs = MIPS_REG(1);
	RzILOpPure *imm = MIPS_IMM(2);

	return SETG(rd, LOGXOR(rs, imm));
}
