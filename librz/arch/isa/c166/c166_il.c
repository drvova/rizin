// SPDX-FileCopyrightText: 2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "c166/c166_il.h"
#include "c166_common.h"

#define C166_ADDR_PSW 0xFF10U

#include <rz_il/rz_il_opbuilder_begin.h>

/**
 * All registers available as global IL variables
 */
static const char *c166_global_registers[] = {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9",
	"r10", "r11", "r12", "r13", "r14", "r15",
	"DPP0", "DPP1", "DPP2", "DPP3",
	"SP", "CP", "STKOV", "STKUN", "MDH", "MDL", "MDC",
	"CPUCON1", "CPUCON2", "CPUCON3", "CPUCON4",
	"CSP", "SGTDIS",
	"PSW", ///< Overlaps the flags in the register profile, so it must be written before them
	"e", "z", "v", "c", "n", "usr0", "usr1",
	"PLLCON", "FOCON",
	"SYSCON",
	"SYSCON1", "SYSCON3",
	"BUSCON0", "BUSCON1", "BUSCON2", "BUSCON3", "BUSCON4",
	"XADRS5",
	"P8",
	NULL
};

typedef struct {
	ut16 addr;
	const char *name;
	ut8 bits;
} C166SfrVar;

/**
 * Special function registers which are global IL variables, all others are memory
 */
static const C166SfrVar c166_sfr_vars[] = {
	{ REG_DPP0, "DPP0", 10 },
	{ REG_DPP1, "DPP1", 10 },
	{ REG_DPP2, "DPP2", 10 },
	{ REG_DPP3, "DPP3", 10 },
	{ REG_CSP, "CSP", 8 },
	{ REG_MDH, "MDH", 16 },
	{ REG_MDL, "MDL", 16 },
	{ REG_CP, "CP", 16 },
	{ REG_SP, "SP", 16 },
	{ REG_STKOV, "STKOV", 16 },
	{ REG_STKUN, "STKUN", 16 },
	{ REG_CPUCON1, "CPUCON1", 16 },
	{ REG_CPUCON2, "CPUCON2", 16 },
	{ 0xfe1c, "CPUCON3", 16 },
	{ 0xfe1e, "CPUCON4", 16 },
	{ 0xff0c, "BUSCON0", 16 },
	{ 0xff0e, "MDC", 16 },
	{ C166_ADDR_PSW, "PSW", 16 },
	{ 0xff12, "SYSCON", 16 },
	{ 0xff14, "BUSCON1", 16 },
	{ 0xff16, "BUSCON2", 16 },
	{ 0xff18, "BUSCON3", 16 },
	{ 0xff1a, "BUSCON4", 16 },
	{ 0xffaa, "FOCON", 16 },
	{ 0xffd4, "P8", 16 },
	{ 0xf01c, "XADRS5", 16 },
	{ 0xf1d0, "PLLCON", 16 },
	{ 0xf1d4, "SYSCON3", 16 },
	{ 0xf1dc, "SYSCON1", 16 },
};

/**
 * Flags in the PSW. The other bits are only in the variable "PSW".
 */
static const struct {
	const char *name;
	ut8 bit;
} c166_psw_flags[] = {
	{ "n", 0 },
	{ "c", 1 },
	{ "v", 2 },
	{ "z", 3 },
	{ "e", 4 },
	{ "usr0", 6 },
	{ "usr1", 7 },
};

#define PSW_FLAGS_MASK 0xDF
#define SGTDIS_BIT     3 ///< Bit of CPUCON1

static const C166SfrVar *find_sfr_var(const ut16 addr) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(c166_sfr_vars); i++) {
		if (c166_sfr_vars[i].addr == addr) {
			return &c166_sfr_vars[i];
		}
	}
	return NULL;
}

/**
 * \brief Read the special function register at \p addr as 16 bits.
 */
static RzILOpBitVector *read_sfr(const ut16 addr) {
	const C166SfrVar *var = find_sfr_var(addr);
	if (!var) {
		return LOADW(16, U32(addr));
	}
	if (addr == C166_ADDR_PSW) {
		RzILOpBitVector *psw = LOGAND(VARG("PSW"), U16((ut16)~PSW_FLAGS_MASK));
		for (size_t i = 0; i < RZ_ARRAY_SIZE(c166_psw_flags); i++) {
			psw = LOGOR(psw, ITE(VARG(c166_psw_flags[i].name), U16(1 << c166_psw_flags[i].bit), U16(0)));
		}
		return psw;
	}
	return var->bits == 16 ? VARG(var->name) : UNSIGNED(16, VARG(var->name));
}

static RzILOpEffect *write_psw(RZ_OWN RzILOpBitVector *val) {
	RzILOpEffect *eff = SEQ2(SETL("psw", val), SETG("PSW", VARL("psw")));
	for (size_t i = 0; i < RZ_ARRAY_SIZE(c166_psw_flags); i++) {
		eff = SEQ2(eff, SETG(c166_psw_flags[i].name, NON_ZERO(LOGAND(VARL("psw"), U16(1 << c166_psw_flags[i].bit)))));
	}
	return eff;
}

/**
 * \brief Write 16 bits to the special function register at \p addr.
 */
static RzILOpEffect *write_sfr(const ut16 addr, RZ_OWN RzILOpBitVector *val) {
	const C166SfrVar *var = find_sfr_var(addr);
	if (!var) {
		return STOREW(U32(addr), val);
	}
	switch (addr) {
	case C166_ADDR_PSW:
		return write_psw(val);
	case REG_CSP:
		// Only branches change the segment
		rz_il_op_pure_free(val);
		return EMPTY();
	case REG_CPUCON1:
		return SEQ2(
			SETG("CPUCON1", val),
			SETG("SGTDIS", NON_ZERO(LOGAND(VARG("CPUCON1"), U16(1 << SGTDIS_BIT)))));
	default:
		return SETG(var->name, var->bits == 16 ? val : UNSIGNED(var->bits, val));
	}
}

/**
 * \brief Write \p val to a special function register after the flags of the instruction are set.
 * The flags are not changed if the destination is the PSW, which contains them.
 */
static RzILOpEffect *write_sfr_after_flags(const ut16 addr, RZ_OWN RzILOpEffect *flags, RZ_OWN RzILOpBitVector *val) {
	if (addr == C166_ADDR_PSW) {
		rz_il_op_effect_free(flags);
		return write_psw(val);
	}
	return SEQ2(flags, write_sfr(addr, val));
}

const char *c166_instr_name(ut8 instr);

static RzILOpEffect *c166_il_unk(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_lifted_nop(void) {
	return EMPTY(); ///< Lifted hardware functions
}

#define CHECK_STATE \
	const C166State *state = (C166State *)analysis->plugin_data; \
	if (!state) { \
		RZ_LOG_FATAL("C166State was NULL."); \
		return EMPTY(); \
	}

static RzILOpEffect *WRITE_RL(const char *dst, RzILOpBitVector *v) {
	return SEQ4(
		SETL("r", VARG(dst)),
		SETL("rh", LOGAND(VARL("r"), U16(0xFF00))),
		SETL("val", READ_RL(v)),
		SETG(dst, LOGOR(VARL("rh"), VARL("val"))));
}

static RzILOpBitVector *read_rb(const ut8 rb) {
	const char *rw = c166_get_word_reg_name(rb);
	return c166_get_byte_offset(rb) ? READ_RH8(VARG(rw)) : READ_RL8(VARG(rw));
}

/**
 * \brief Write the low 8 bits of \p v to the lower or upper half of a word register. The upper 8 bits of \p v must be zero.
 */
static RzILOpEffect *WRITE_RB(const char *dst, const bool hi_low, RzILOpBitVector *v) {
	return hi_low ? SEQ3(
				SETL("rw", VARG(dst)),
				SETL("rl", LOGAND(VARL("rw"), U16(0x00FF))),
				SETG(dst, LOGOR(VARL("rl"), SHIFTL0(v, U16(8)))))
		      : SEQ3(
				SETL("rw", VARG(dst)),
				SETL("rh", LOGAND(VARL("rw"), U16(0xFF00))),
				SETG(dst, LOGOR(VARL("rh"), v)));
}

/**
 * \brief Write the 8 bits \p v to the byte register \p rb.
 */
static RzILOpEffect *write_rb(const ut8 rb, RZ_OWN RzILOpBitVector *v) {
	return WRITE_RB(c166_get_word_reg_name(rb), c166_get_byte_offset(rb), UNSIGNED(16, v));
}

static RzILOpBitVector *page_base(RZ_OWN RzILOpBitVector *page) {
	return SHIFTL0(LOGAND(page, U32(0x3FF)), U32(14));
}

static RzILOpBitVector *segment_base(RZ_OWN RzILOpBitVector *seg) {
	return SHIFTL0(LOGAND(seg, U32(0xFF)), U32(16));
}

/**
 * \brief Physical address of the long address \p mem, regarding an active EXTP(R) or EXTS(R) sequence.
 */
static RzILOpBitVector *mem_addr(const C166State *state, const ut16 mem) {
	const ut32 page_offset = mem & 0x3FFF;
	switch (state->ext.mode) {
	case C166_EXT_MODE_SEG:
		return U32((ut32)state->ext.value << 16 | mem);
	case C166_EXT_MODE_SEG_REG:
		return LOGOR(segment_base(UNSIGNED(32, VARG(c166_rw[state->ext.value]))), U32(mem));
	case C166_EXT_MODE_PAGE:
		return ADD(page_base(U32(state->ext.value)), U32(page_offset));
	case C166_EXT_MODE_PAGE_REG:
		return ADD(page_base(UNSIGNED(32, VARG(c166_rw[state->ext.value]))), U32(page_offset));
	default:
		return ADD(page_base(UNSIGNED(32, VARG(find_sfr_var(SFR_ADDR(mem >> 14))->name))), U32(page_offset));
	}
}

/**
 * \brief Set the local variable "offset" to the 16 bit indirect address \p offset and "addr" to its physical address.
 */
static RzILOpEffect *set_indirect_addr(const C166State *state, RZ_OWN RzILOpBitVector *offset) {
	RzILOpBitVector *base = NULL;
	switch (state->ext.mode) {
	case C166_EXT_MODE_SEG:
		base = segment_base(U32(state->ext.value));
		break;
	case C166_EXT_MODE_SEG_REG:
		base = segment_base(UNSIGNED(32, VARG(c166_rw[state->ext.value])));
		break;
	case C166_EXT_MODE_PAGE:
		base = page_base(U32(state->ext.value));
		break;
	case C166_EXT_MODE_PAGE_REG:
		base = page_base(UNSIGNED(32, VARG(c166_rw[state->ext.value])));
		break;
	default:
		// The upper 2 bits select the DPP register
		return SEQ3(
			SETL("offset", offset),
			SETL("page",
				ITE(MSB(VARL("offset")),
					ITE(NON_ZERO(LOGAND(VARL("offset"), U16(0x4000))), VARG("DPP3"), VARG("DPP2")),
					ITE(NON_ZERO(LOGAND(VARL("offset"), U16(0x4000))), VARG("DPP1"), VARG("DPP0")))),
			SETL("addr", LOGOR(page_base(UNSIGNED(32, VARL("page"))), UNSIGNED(32, LOGAND(VARL("offset"), U16(0x3FFF))))));
	}
	const bool page = state->ext.mode == C166_EXT_MODE_PAGE || state->ext.mode == C166_EXT_MODE_PAGE_REG;
	RzILOpBitVector *low = page ? LOGAND(VARL("offset"), U16(0x3FFF)) : VARL("offset");
	return SEQ2(
		SETL("offset", offset),
		SETL("addr", LOGOR(base, UNSIGNED(32, low))));
}

/**
 * \brief Set the local variable "op2" to the memory operand `[Rwi]` or `[Rwi+]`.
 */
static RzILOpEffect *load_op2_orwi(const C166State *state, const ut8 reg, const ut32 bits) {
	return SEQ2(
		set_indirect_addr(state, VARG(c166_rw[reg & 0x3])),
		SETL("op2", LOADW(bits, VARL("addr"))));
}

/**
 * \brief Append the increment of the pointer to \p eff if \p reg is the operand `[Rwi+]`.
 */
static RzILOpEffect *post_increment_orwi(RZ_OWN RzILOpEffect *eff, const ut8 reg, const ut32 bits) {
	if (!bitmask(reg, 0xC)) {
		return eff;
	}
	return SEQ2(eff, SETG(c166_rw[reg & 0x3], ADD(VARL("offset"), U16(bits / 8))));
}

/**
 * \brief Flags E, Z and N of an instruction which only moves the word \p val.
 */
#define FLAGS_MOV(val) SEQ3(SET_E(val), SET_Z(val), SET_N(val))

#define FLAGS_MOVB(val) SEQ3(SET_E8(val), SET_Z(val), SET_N8(val))

#define FLAGS_LOGIC(op2, res) SEQ5(SET_E(op2), SET_Z(res), C_FALSE, V_FALSE, SET_N(res))

/**
 * \brief Compare the local variables \p op1 and \p op2 of 16 bits.
 */
static RzILOpEffect *compare_words(const char *op1, const char *op2) {
	return SEQ6(
		SETL("res", SUB(VARL(op1), VARL(op2))),
		SET_E(VARL(op2)),
		SETG("z", EQ(VARL(op1), VARL(op2))),
		SET_V_SUB_16(VARL(op1), VARL(op2), VARL("res")),
		SETG("c", ULT(VARL(op1), VARL(op2))),
		SET_N(VARL("res")));
}

/**
 * \brief Compare two bytes.
 */
static RzILOpEffect *compare_bytes(RZ_OWN RzILOpBitVector *op1, RZ_OWN RzILOpBitVector *op2) {
	return SEQ8(
		SETL("op1", op1),
		SETL("op2", op2),
		SETL("res", SUB(VARL("op1"), VARL("op2"))),
		SET_E8(VARL("op2")),
		SETG("z", EQ(VARL("op1"), VARL("op2"))),
		SETG("c", ULT(VARL("op1"), VARL("op2"))),
		SET_V_SUB_8(VARL("op1"), VARL("op2"), VARL("res")),
		SET_N8(VARL("res")));
}

static RzILOpBool *check_condition(const ut8 condition) {
	RzILOpBool *cond = NULL;
	switch (condition) {
	case C166_CC_UC:
		cond = IL_TRUE;
		break;
	case C166_CC_EQ:
		cond = VARG("z");
		break;
	case C166_CC_NE:
		cond = INV(VARG("z"));
		break;
	case C166_CC_N:
		cond = VARG("n");
		break;
	case C166_CC_NN:
		cond = INV(VARG("n"));
		break;
	case C166_CC_C:
		cond = VARG("c");
		break;
	case C166_CC_NC:
		cond = INV(VARG("c"));
		break;
	case C166_CC_V:
		cond = VARG("v");
		break;
	case C166_CC_NV:
		cond = INV(VARG("v"));
		break;
	case C166_CC_NET:
		///< cc_NET (Z∨E) = 0 Not equal AND not end of table
		cond = INV(OR(VARG("z"), VARG("e")));
		break;
	case C166_CC_SGT:
		///< cc_SGT (Z∨(N⊕V)) = 0 Signed greater than
		cond = INV(OR(VARG("z"), XOR(VARG("n"), VARG("v"))));
		break;
	case C166_CC_SLE:
		///< cc_SLE (Z∨(N⊕V)) = 1 Signed less than or equal
		cond = OR(VARG("z"), XOR(VARG("n"), VARG("v")));
		break;
	case C166_CC_SLT:
		///< cc_SLT (N⊕V) = 1 Signed less than
		cond = XOR(VARG("n"), VARG("v"));
		break;
	case C166_CC_SGE:
		///< cc_SGE (N⊕V) = 0 Signed greater than or equal
		cond = INV(XOR(VARG("n"), VARG("v")));
		break;
	case C166_CC_UGT:
		///< cc_UGT (Z∨C) = 0 Unsigned greater than
		cond = INV(OR(VARG("z"), VARG("c")));
		break;
	case C166_CC_ULE:
		///< cc_ULE (Z∨C) = 1 Unsigned less than or equal
		cond = OR(VARG("z"), VARG("c"));
		break;
	case C166_CC_NUSR0:
		///< USR-bit 0 is cleared (*)
		cond = INV(VARG("usr0"));
		break;
	case C166_CC_NUSR1:
		///< USR-bit 1 is cleared (*)
		cond = INV(VARG("usr1"));
		break;
	case C166_CC_USR0:
		///< USR-bit 0 is set 1
		cond = VARG("usr0");
		break;
	case C166_CC_USR1:
		///< USR-bit 1 is set 1
		cond = VARG("usr1");
		break;
	default:
		rz_warn_if_reached();
	}
	return cond;
}

static ut16 reg_addr(const C166State *state, const ut8 reg) {
	return state->ext.esfr ? ESFR_ADDR(reg) : SFR_ADDR(reg);
}

/**
 * \brief Address of the operand `bitoff`, which must not be a GPR.
 */
static ut16 bitoff_addr(const C166State *state, const ut8 bitoff) {
	if (IS_RAM(bitoff)) {
		return RAM_B_ADDR(bitoff);
	}
	return state->ext.esfr ? ESFR_B_ADDR(bitoff) : SFR_B_ADDR(bitoff);
}

static RzILOpEffect *c166_il_add_rwn_rwm(const ut8 *buf) {
	const ut8 m = L_NIB(buf[1]);
	const ut8 n = H_NIB(buf[1]);
	const char *dst = c166_global_registers[n];
	const char *src = c166_global_registers[m];
	return SEQN(9,
		SETL("op2", VARG(src)),
		SETL("op1", VARG(dst)),
		SETL("res", ADD(VARL("op1"), VARL("op2"))),
		SETG(dst, VARL("res")),
		SET_E(VARL("op2")),
		SET_Z(VARL("res")),
		SET_V_ADD_16(VARL("op1"), VARL("op2"), VARL("res")),
		SET_C_ADD_16(VARL("op1"), VARL("op2")),
		SET_N(VARL("res")));
}

static RzILOpEffect *c166_il_clr_set_bitoff(const RzAnalysis *analysis, const ut8 *buf, const bool set) {
	const ut8 bit = H_NIB(buf[0]);
	const ut8 bitoff = buf[1];

	if (IS_GPR(bitoff)) {
		const char *dst = c166_rw[L_NIB(bitoff)];
		RzILOpBitVector *res = set ? SET_BIT16(VARL("reg"), bit) : CLR_BIT16(VARL("reg"), bit);
		return SEQ4(
			SETL("reg", VARG(dst)),
			SETL("bit", NON_ZERO(GET_BIT16(VARL("reg"), bit))),
			SETG(dst, res),
			SEQ5(
				E_FALSE,
				SETG("z", INV(VARL("bit"))),
				V_FALSE,
				C_FALSE,
				SETG("n", VARL("bit"))));
	}

	CHECK_STATE;
	RzILOpBitVector *res = set ? SET_BIT16(VARL("src"), bit) : CLR_BIT16(VARL("src"), bit);
	RzILOpEffect *flags = SEQ5(
		E_FALSE,
		SETG("z", INV(VARL("bit"))),
		V_FALSE,
		C_FALSE,
		SETG("n", VARL("bit")));
	const ut16 addr = bitoff_addr(state, bitoff);
	if (addr == C166_ADDR_PSW) {
		return SEQ3(
			SETL("src", read_sfr(addr)),
			SETL("bit", NON_ZERO(GET_BIT16(VARL("src"), bit))),
			write_sfr_after_flags(addr, flags, res));
	}
	return SEQ4(
		SETL("src", read_sfr(addr)),
		SETL("bit", NON_ZERO(GET_BIT16(VARL("src"), bit))),
		write_sfr(addr, res),
		flags);
}

static RzILOpEffect *c166_il_xorb_rbn_rbm(const ut8 *buf) {
	const ut8 n = H_NIB(buf[1]);
	const ut8 m = L_NIB(buf[1]);
	return SEQ5(SETL("op1", read_rb(n)),
		SETL("op2", read_rb(m)),
		SETL("res", LOGXOR(VARL("op1"), VARL("op2"))),
		write_rb(n, VARL("res")),
		SEQ5(
			SET_E8(VARL("op2")),
			SET_Z(VARL("res")),
			V_FALSE,
			C_FALSE,
			SET_N8(VARL("res"))));
}

static RzILOpEffect *c166_il_xor_reg_mem(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_shl_rwn_data4(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_div_rwn(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_cmpb_rbn_rbm(const ut8 *buf) {
	return compare_bytes(read_rb(H_NIB(buf[1])), read_rb(L_NIB(buf[1])));
}

static RzILOpEffect *c166_il_cmpb_reg_data8(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	// Short ‘reg’ addresses from F0 to FF always specify GPRs.
	return compare_bytes(IS_GPR(reg) ? read_rb(L_NIB(reg)) : UNSIGNED(8, read_sfr(reg_addr(state, reg))), U8(buf[2]));
}

static RzILOpEffect *c166_il_cmp_rwn_x(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_cmp_reg_mem(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 mem = rz_read_at_le16(buf, 2);
	return SEQ4(
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		SETL("op1_val", IS_GPR(reg) ? VARG(c166_rw[L_NIB(reg)]) : read_sfr(reg_addr(state, reg))),
		SETL("dpp_val", mem_addr(state, mem)),
		SETL("op2_val", LOADW(16, UNSIGNED(32, VARL("dpp_val")))),
		compare_words("op1_val", "op2_val"));
}

static RzILOpEffect *c166_il_cmpb_rbn_x(const ut8 *buf) {
	const ut8 op2 = L_NIB(buf[1]);
	if (bitmask(op2, 0xC)) {
		///< [Rw+]
		NOT_IMPLEMENTED;
	} else if (bitmask(op2, 0x8)) {
		///< [Rw]
		NOT_IMPLEMENTED;
	}
	///< #data3
	return compare_bytes(read_rb(H_NIB(buf[1])), U8(op2));
}

static bool is_ext_reg_mode(const C166State *state) {
	return state->ext.mode == C166_EXT_MODE_SEG_REG || state->ext.mode == C166_EXT_MODE_PAGE_REG;
}

static RzILOpEffect *c166_il_mov_rwn_orwm(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const char *src = c166_rw[L_NIB(buf[1])];
	const char *dst = c166_rw[H_NIB(buf[1])];
	if (!is_ext_reg_mode(state)) {
		NOT_IMPLEMENTED;
	}
	return SEQ4(
		set_indirect_addr(state, VARG(src)),
		SETL("load", LOADW(16, VARL("addr"))),
		SETG(dst, VARL("load")),
		FLAGS_MOV(VARL("load")));
}

/**
 * (count) ← 0
 * DO WHILE ((count) <8)
 *	IF op2[(count)] = 1
 *		(op1[(count)]) ← op3[(count)]  or  (op1[(count) + 8]) ← op3[(count)] if high
 *	ENDIF
 * (count) ← (count) + 1
 * END WHILE
 *
 * From User Manual:
 * BFLDL bitoff.Q, #mask8, #data8	0A QQ @@ ##	4
 * BFLDH bitoff.Q, #mask8, #data8	1A QQ ## @@	4
 *
 * From Keil:
 * 0000001A 0A863F2E  BFLDL    BUSCON0,#0x3F,#0x2E
 *    691:            BFLDL    BUSCON0,#03FH,#BCON0L
 * 0000001E 1A8600D2  BFLDH    BUSCON0,#0xD2,#0x00
 *    692:            BFLDH    BUSCON0,#0D2H,#BCON0H
 *
 *
 *    0x0000001a      4       0a 86 3f 2e   bfldl BUSCON0, #0x3f, #0x2e ; START167.A66:691
 *    0x0000001e      4       1a 86 00 d2   bfldh BUSCON0, #0xd2, #0x00 ; START167.A66:692
 */
static RzILOpEffect *c166_il_bfldhl_bitoff_x(RzAnalysis *analysis, const ut8 *buf, bool is_high) {
	const ut8 bitoff = buf[1];
	// BFLDH encodes the immediate bytes in the reverse order from BFLDL.-
	const ut8 mask8 = is_high ? buf[3] : buf[2];
	const ut8 data8 = is_high ? buf[2] : buf[3];

	const ut16 mask = is_high ? (ut16)mask8 << 8 : (ut16)mask8;
	const ut16 data = is_high ? (ut16)data8 << 8 : (ut16)data8;

	CHECK_STATE;

	RzILOpEffect *flags = SEQ5(
		E_FALSE,
		SET_Z(VARL("res")),
		V_FALSE,
		C_FALSE,
		SET_N(VARL("res")));

	if (IS_GPR(bitoff)) {
		const char *reg_name = c166_rw[L_NIB(bitoff)];
		return SEQ5(SETL("old", VARG(reg_name)),
			SETL("masked_old", LOGAND(VARL("old"), LOGNOT(U16(mask)))),
			SETL("res", LOGOR(VARL("masked_old"), U16(data))),
			SETG(reg_name, VARL("res")),
			flags);
	}
	const ut16 addr = bitoff_addr(state, bitoff);
	if (IS_RAM(bitoff)) {
		return SEQ6(
			SETL("addr", UNSIGNED(32, U16(addr))),
			SETL("old", LOADW(16, VARL("addr"))),
			SETL("masked_old", LOGAND(VARL("old"), LOGNOT(U16(mask)))),
			SETL("res", LOGOR(VARL("masked_old"), U16(data))),
			STOREW(VARL("addr"), VARL("res")),
			flags);
	}
	if (!find_sfr_var(addr)) {
		rz_il_op_effect_free(flags);
		NOT_IMPLEMENTED;
	}
	RzILOpEffect *res = SEQ3(
		SETL("old", read_sfr(addr)),
		SETL("masked_old", LOGAND(VARL("old"), LOGNOT(U16(mask)))),
		SETL("res", LOGOR(VARL("masked_old"), U16(data))));
	if (addr == C166_ADDR_PSW) {
		return SEQ2(res, write_sfr_after_flags(addr, flags, VARL("res")));
	}
	return SEQ3(res, write_sfr(addr, VARL("res")), flags);
}

static RzILOpEffect *c166_il_movb_rbn_oRwm(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	if (!is_ext_reg_mode(state)) {
		NOT_IMPLEMENTED;
	}
	return SEQ4(
		set_indirect_addr(state, VARG(c166_rw[L_NIB(buf[1])])),
		SETL("load", LOADW(8, VARL("addr"))),
		write_rb(H_NIB(buf[1]), VARL("load")),
		FLAGS_MOVB(VARL("load")));
}

static RzILOpEffect *c166_il_movb_rbn_orwm_data16(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut16 data16 = rz_read_at_le16(buf, 2);
	return SEQ4(
		set_indirect_addr(state, ADD(VARG(c166_rw[L_NIB(buf[1])]), U16(data16))),
		SETL("load", LOADW(8, VARL("addr"))),
		write_rb(H_NIB(buf[1]), VARL("load")),
		FLAGS_MOVB(VARL("load")));
}

static RzILOpEffect *c166_il_jnb_bitaddr_rel(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	CHECK_STATE;
	const ut8 bitoff = buf[1];
	const ut8 q = H_NIB(buf[3]);
	const ut32 target = (ut32)op->addr + C166_BYTESIZE_4 + (2 * (st8)buf[2]);
	RzILOpBitVector *word = IS_GPR(bitoff) ? VARG(c166_rw[L_NIB(bitoff)]) : read_sfr(bitoff_addr(state, bitoff));
	return BRANCH(IS_ZERO(GET_BIT16(word, q)), JMP(U32(target)), NOP());
}

static RzILOpEffect *c166_il_and_rwn_x(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	// 08 n:11ii
	const ut8 reg = L_NIB(buf[1]);
	const ut8 n = H_NIB(buf[1]);
	const char *dst = c166_global_registers[n];

	if (bitmask(reg, 0x8)) { ///< (Rwn, [Rwi]) and (Rwn, [Rwi+])
		CHECK_STATE;
		return SEQ5(SETL("op1", VARG(dst)),
			load_op2_orwi(state, reg, 16),
			SETL("res", LOGAND(VARL("op1"), VARL("op2"))),
			post_increment_orwi(SETG(dst, VARL("res")), reg, 16),
			FLAGS_LOGIC(VARL("op2"), VARL("res")));
	}
	///< 0b0111  (Rwn, #data3)
	return SEQ4(
		SETL("op1", VARG(dst)),
		SETL("res", LOGAND(VARL("op1"), U16(reg & 0x7))),
		SETG(dst, VARL("res")),
		SEQ5(
			SET_E(U16(reg & 0x7)),
			SET_Z(VARL("res")),
			C_FALSE,
			V_FALSE,
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_and_reg_data16(const RzAnalysis *analysis, const ut8 *buf) {
	const ut8 reg = buf[1];
	const ut16 data = rz_read_at_le16(buf, 2);
	const char *op1 = c166_rw[L_NIB(reg)];

	if (IS_GPR(reg)) {
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		return SEQ7(
			SETL("res", LOGAND(VARG(op1), U16(data))),
			SET_E(U16(data)),
			SET_Z(VARL("res")),
			V_FALSE,
			C_FALSE,
			SET_N(VARL("res")),
			SETG(op1, VARL("res")));
	}
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_jb_bitaddr_rel(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 qq = buf[1];
	const ut8 rr = buf[2];
	const ut8 op3 = buf[3];
	const ut8 q = H_NIB(op3);
	const char *reg = NULL;
	const ut32 addr = op->addr + C166_BYTESIZE_4 + (2 * ((st8)rr));
	if (IS_GPR(qq)) {
		reg = c166_rw[L_NIB(qq)];
	}
	if (IS_RAM(qq)) {
		NOT_IMPLEMENTED;
	}
	if (IS_bSFR(qq)) {
		CHECK_STATE;
		const ut16 bitaddr = state->ext.esfr ? ESFR_B_ADDR(qq) : SFR_B_ADDR(qq);
		(void)bitaddr;
		NOT_IMPLEMENTED;
	}
	RzILOpBitVector *mask = U16(1 << q);

	RzILOpBitVector *_iar = LOGAND(VARG(reg), mask);
	_iar = SHIFTR0(_iar, U16(q));

	RzILOpBool *cond = NON_ZERO(_iar);
	return BRANCH(cond, JMP(U32(addr)), NOP());
}

static RzILOpEffect *c166_il_or_reg_data16(const ut8 *buf) {
	const ut8 reg = buf[1];
	const ut16 data = rz_read_at_le16(buf, 2);
	if (IS_GPR(reg)) {
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		const char *op1 = c166_rw[L_NIB(reg)];
		return SEQ3(
			SETL("res", LOGOR(VARG(op1), U16(data))),
			SETG(op1, VARL("res")),
			FLAGS_LOGIC(U16(data), VARL("res")));
	}
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_or_rwn_x(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_orb_rbn_x(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_bmovn_bitaddr_bitaddr(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_cmp_rwn_rwm(void) {
	NOT_IMPLEMENTED;
}

/**
 * \brief Set the local variable "res" to the sum of "op1", "op2" and the carry flag, and set the flags.
 */
static RzILOpEffect *add_with_carry(void) {
	return SEQ7(
		SETL("sum", ADD(ADD(UNSIGNED(32, VARL("op1")), UNSIGNED(32, VARL("op2"))), BOOL_TO_BV(VARG("c"), 32))),
		SETL("res", UNSIGNED(16, VARL("sum"))),
		SET_E(VARL("op2")),
		SET_Z_CARRY(VARL("res"), VARG("z")),
		SET_V_ADD_16(VARL("op1"), VARL("op2"), VARL("res")),
		SETG("c", UGT(VARL("sum"), U32(0xFFFF))),
		SET_N(VARL("res")));
}

static RzILOpEffect *c166_il_addc_rwn_x(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 reg = L_NIB(buf[1]);
	const char *dst = c166_global_registers[H_NIB(buf[1])];
	if (bitmask(reg, 0x8)) { ///< (Rwn, [Rwi]) and (Rwn, [Rwi+])
		CHECK_STATE;
		return SEQ4(
			SETL("op1", VARG(dst)),
			load_op2_orwi(state, reg, 16),
			add_with_carry(),
			post_increment_orwi(SETG(dst, VARL("res")), reg, 16));
	}

	return SEQ4(
		SETL("op1", VARG(dst)),
		SETL("op2", U16(reg & 0x7)),
		add_with_carry(),
		SETG(dst, VARL("res")));
}

static RzILOpEffect *c166_il_sub_rwn_x(const RzAnalysis *analysis, const ut8 *buf) {
	const ut8 reg = L_NIB(buf[1]);
	const char *src = c166_global_registers[H_NIB(buf[1])];
	if (bitmask(reg, 0x8)) { ///< (Rwn, [Rwi]) and (Rwn, [Rwi+])
		CHECK_STATE;
		return SEQ5(SETL("op1", VARG(src)),
			load_op2_orwi(state, reg, 16),
			SETL("res", SUB(VARL("op1"), VARL("op2"))),
			post_increment_orwi(SETG(src, VARL("res")), reg, 16),
			SEQ5(
				SET_E(VARL("op2")),
				SET_Z(VARL("res")),
				SETG("c", ULT(VARL("op1"), VARL("op2"))),
				SET_V_SUB_16(VARL("op1"), VARL("op2"), VARL("res")),
				SET_N(VARL("res"))));
	}

	const ut8 data = L_NIB(reg) & 0x7; ///< n:0### - SUB Rwn, #data3
	return SEQ8(
		SETL("op1", VARG(src)),
		SETL("res", SUB(VARL("op1"), U16(data))),
		SETG(src, VARL("res")),
		SET_E(U16(data)),
		SET_Z(VARL("res")),
		SET_V_SUB_16(VARL("op1"), U16(data), VARL("res")),
		SETG("c", ULT(VARL("op1"), U16(data))),
		SET_N(VARL("res")));
}

static RzILOpEffect *c166_il_movb_orwm_rbn(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	return SEQ4(
		SETL("val", read_rb(H_NIB(buf[1]))),
		set_indirect_addr(state, VARG(c166_rw[L_NIB(buf[1])])),
		STORE(VARL("addr"), VARL("val")),
		FLAGS_MOVB(VARL("val")));
}

static RzILOpEffect *c166_il_movbz_rwn_rbm(const ut8 *buf) {
	const ut8 m = H_NIB(buf[1]);
	const ut8 n = L_NIB(buf[1]);

	const char *dst = c166_global_registers[n];
	const char *src = c166_get_word_reg_name(m);
	const ut8 reg_offset = c166_get_byte_offset(m);

	return SEQ4(SETL("val", SHIFTR0(VARG(src), U16(reg_offset))),
		SETL("val", READ_RL(VARL("val"))),
		SETG(dst, VARL("val")),
		SEQ3(E_FALSE, SET_Z(VARL("val")), N_FALSE));
}

static RzILOpEffect *c166_il_cpl_rwn(const ut8 *buf) {
	const ut8 reg = buf[1];
	const ut8 n = H_NIB(reg);
	const char *dst = c166_global_registers[n];
	return SEQ4(SETL("val", VARG(dst)),
		SETL("res", LOGNOT(VARL("val"))),
		SETG(dst, VARL("res")),
		SEQ5(
			SET_E(VARL("val")),
			SET_Z(VARL("res")),
			V_FALSE,
			C_FALSE,
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_shl_rwn_rwm(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 m = L_NIB(buf[1]);
	const ut8 n = H_NIB(buf[1]);
	const char *dst = c166_global_registers[n];
	const char *src = c166_global_registers[m];
	return SEQ6(
		SETL("op1", VARG(dst)),
		SETL("cnt", VARG(src)),
		SETL("cnt", LOGAND(VARL("cnt"), U16(0x000F))),
		SETL("res", SHIFTL0(VARL("op1"), VARL("cnt"))),
		SETG(dst, VARL("res")),
		SEQ5(
			E_FALSE,
			SET_Z(VARL("res")),
			V_FALSE,
			SETG("c", ITE(IS_ZERO(VARL("cnt")), IL_FALSE, LSB(SHIFTR0(VARL("op1"), SUB(U16(16), VARL("cnt")))))),
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_shr_rwn_data4(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 n = L_NIB(buf[1]);
	const ut8 data4 = H_NIB(buf[1]);
	const char *dst = c166_global_registers[n];
	return SEQ7(
		SETL("op1", VARG(dst)),
		SETL("raw_cnt", U16(data4)),
		SETL("cnt", LOGAND(VARL("raw_cnt"), U16(0x000F))),
		SETL("cnt_m1", SUB(VARL("cnt"), U16(1))),
		SETL("res", SHIFTR0(VARL("op1"), VARL("cnt"))),
		SETG(dst, VARL("res")),
		SEQ5(
			E_FALSE,
			SET_Z(VARL("res")),
			SETG("c", ITE(IS_ZERO(VARL("cnt")), IL_FALSE, LSB(SHIFTR0(VARL("op1"), VARL("cnt_m1"))))),
			SETG("v", ITE(ULE(VARL("cnt"), U16(1)), IL_FALSE, NON_ZERO(LOGAND(VARL("op1"), SUB(SHIFTL0(U16(1), VARL("cnt_m1")), U16(1)))))),
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_divl_rwn(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_add_rwn_x(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	// 08 n:11ii
	const ut8 reg = L_NIB(buf[1]);
	const ut8 n = H_NIB(buf[1]);
	const char *dst = c166_global_registers[n];

	if (bitmask(reg, 0x8)) { ///< (Rwn, [Rwi]) and (Rwn, [Rwi+])
		CHECK_STATE;
		return SEQ5(SETL("op1", VARG(dst)),
			load_op2_orwi(state, reg, 16),
			SETL("res", ADD(VARL("op1"), VARL("op2"))),
			post_increment_orwi(SETG(dst, VARL("res")), reg, 16),
			SEQ5(
				SET_E(VARL("op2")),
				SET_Z(VARL("res")),
				SET_C_ADD_16(VARL("op1"), VARL("op2")),
				SET_V_ADD_16(VARL("op1"), VARL("op2"), VARL("res")),
				SET_N(VARL("res"))));
	}
	///< 0b0111  (Rwn, #data3)
	return SEQ4(
		SETL("op1", VARG(dst)),
		SETL("res", ADD(VARL("op1"), U16(reg & 0x7))),
		SETG(dst, VARL("res")),
		SEQ5(
			SET_E(U16(reg & 0x7)),
			SET_Z(VARL("res")),
			SET_V_ADD_16(VARL("op1"), U16(reg & 0x7), VARL("res")),
			SET_C_ADD_16(VARL("op1"), U16(reg & 0x7)),
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_addb_rbn_x(const RzAnalysis *analysis, const ut8 *buf) {
	const ut8 reg = L_NIB(buf[1]);
	const ut8 n = H_NIB(buf[1]);
	if (bitmask(reg, 0x8)) { ///< (Rbn, [Rwi]) and (Rbn, [Rwi+])
		CHECK_STATE;
		return SEQ5(SETL("op1", read_rb(n)),
			load_op2_orwi(state, reg, 8),
			SETL("res", ADD(VARL("op1"), VARL("op2"))),
			post_increment_orwi(write_rb(n, VARL("res")), reg, 8),
			SEQ5(
				SET_E8(VARL("op2")),
				SET_Z(VARL("res")),
				SET_C_ADD_8(VARL("op1"), VARL("op2")),
				SET_V_ADD_8(VARL("op1"), VARL("op2"), VARL("res")),
				SET_N8(VARL("res"))));
	}

	///< 0b0111  (Rbn, #data3)
	return SEQ4(
		SETL("op1", read_rb(n)),
		SETL("res", ADD(VARL("op1"), U8(reg & 0x7))),
		write_rb(n, VARL("res")),
		SEQ5(
			SET_E8(U8(reg & 0x7)),
			SET_Z(VARL("res")),
			SET_V_ADD_8(VARL("op1"), U8(reg & 0x7), VARL("res")),
			SET_C_ADD_8(VARL("op1"), U16(reg & 0x7)),
			SET_N8(VARL("res"))));
}

static RzILOpEffect *c166_il_add_reg_data16(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 reg = buf[1];
	const ut16 data = rz_read_at_le16(buf, 2);
	if (IS_GPR(reg)) {
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		const char *dst = c166_global_registers[L_NIB(reg)];
		return SEQ9(
			SETL("op1", VARG(dst)),
			SETL("op2", U16(data)),
			SETL("res", ADD(VARL("op1"), VARL("op2"))),
			SETG(dst, VARL("res")),
			SET_E(VARL("op2")),
			SET_Z(VARL("res")),
			SET_C_ADD_16(VARL("op1"), VARL("op2")),
			SET_V_ADD_16(VARL("op1"), VARL("op2"), VARL("res")),
			SET_N(VARL("res")));
	}
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_addc_reg_data16(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 addr = reg_addr(state, reg);
	// Short ‘reg’ addresses from F0 to FF always specify GPRs.
	const char *gpr = IS_GPR(reg) ? c166_rw[L_NIB(reg)] : NULL;
	return SEQ4(
		SETL("op1", gpr ? VARG(gpr) : read_sfr(addr)),
		SETL("op2", U16(rz_read_at_le16(buf, 2))),
		add_with_carry(),
		gpr ? SETG(gpr, VARL("res")) : write_sfr(addr, VARL("res")));
}

/**
 * \brief Address of the 16 bit \p ip in the segment of the instruction \p op.
 */
static RzILOpBitVector *near_target(const RzAnalysisOp *op, RZ_OWN RzILOpBitVector *ip) {
	return LOGOR(U32((ut32)op->addr & 0xFF0000), UNSIGNED(32, ip));
}

/*
 * (IP) ← ((SP))
 * (SP) ← (SP) + 2
 * IF (CPUCON1.SGTDIS = 0) THEN
 *	(CSP) ← ((SP))
 * END IF
 * (SP) ← (SP) + 2
 */
static RzILOpEffect *c166_il_rets(void) {
	return SEQ6(SETL("SP", VARG("SP")),
		SETL("addr", SP_GET_VAL16),
		SETL("SP", SP_INC),
		BRANCH(INV(VARG("SGTDIS")),
			SETG("CSP", SP_GET_VAL8),
			NOP()),
		SETG("SP", SP_INC),
		JMP(SEGMENTED_ADDR(VARG("CSP"), VARL("addr"))));
}

/*
 *	(IP) ← ((SP))
 *	(SP) ← (SP) + 2
 *	(tmp) ← ((SP))
 *	(SP) ← (SP) + 2
 *	(op1) ← (tmp)
 *
 */
static RzILOpEffect *c166_il_retp(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 reg = buf[1];
	if (IS_GPR(reg)) {
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		NOT_IMPLEMENTED;
	}
	CHECK_STATE;
	return SEQ7(SETL("SP", VARG("SP")),
		SETL("ip", SP_GET_VAL16),
		SETL("SP", SP_INC),
		SETL("tmp", SP_GET_VAL16),
		SETG("SP", SP_INC),
		write_sfr_after_flags(reg_addr(state, reg), FLAGS_MOV(VARL("tmp")), VARL("tmp")),
		JMP(near_target(op, VARL("ip"))));
}

/*
 *	(IP) ← ((SP))
 *	(SP) ← (SP) + 2
 *	IF (CPUCON1.SGTDIS = 0) THEN
 *		(CSP) ← ((SP))
 *		(SP) ← (SP) + 2
 *	END IF
 *	(PSW) ← ((SP))
 *	(SP) ← (SP) + 2
 *
 */
static RzILOpEffect *c166_il_reti(void) {
	return SEQ8(SETL("SP", VARG("SP")),
		SETL("addr", SP_GET_VAL16),
		SETL("SP", SP_INC),
		BRANCH(INV(VARG("SGTDIS")),
			SEQ2(
				SETG("CSP", SP_GET_VAL8),
				SETL("SP", SP_INC)),
			NOP()),
		write_psw(SP_GET_VAL16),
		SETL("SP", SP_INC),
		SETG("SP", VARL("SP")),
		JMP(SEGMENTED_ADDR(VARG("CSP"), VARL("addr"))));
}

/*
 *	(IP) ← ((SP))
 *	(SP) ← (SP) + 2
 *
 */
static RzILOpEffect *c166_il_ret(const RzAnalysisOp *op) {
	return SEQ4(SETL("SP", VARG("SP")),
		SETL("ip", SP_GET_VAL16),
		SETG("SP", SP_INC),
		JMP(near_target(op, VARL("ip"))));
}

static RzILOpEffect *c166_il_or_rwn_rwm(const ut8 *buf) {
	const ut8 reg = buf[1];
	const ut8 op1 = H_NIB(reg);
	const ut8 op2 = L_NIB(reg);
	const char *src = c166_global_registers[op2];
	const char *dst = c166_global_registers[op1];
	return SEQ5(SETL("op1", VARG(dst)),
		SETL("op2", VARG(src)),
		SETL("res", LOGOR(VARL("op1"), VARL("op2"))),
		SETG(dst, VARL("res")),
		SEQ5(
			SET_E(VARL("op2")),
			SET_Z(VARL("res")),
			V_FALSE,
			C_FALSE,
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_push_reg(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 addr = reg_addr(state, reg);
	if (!IS_GPR(reg) && !find_sfr_var(addr)) {
		NOT_IMPLEMENTED;
	}
	return SEQ7(
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		SETL("reg_val", IS_GPR(reg) ? VARG(c166_rw[L_NIB(reg)]) : read_sfr(addr)),
		SETL("SP", VARG("SP")),
		SETL("SP", SP_DEC),
		SETG("SP", VARL("SP")),
		SETL("addr", UNSIGNED(32, VARL("SP"))),
		STOREW(VARL("addr"), VARL("reg_val")),
		FLAGS_MOV(VARL("reg_val")));
}

static RzILOpEffect *c166_il_pop_reg(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 addr = reg_addr(state, reg);
	RzILOpEffect *flags = FLAGS_MOV(VARL("tmp"));
	RzILOpEffect *write;
	if (IS_GPR(reg)) {
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		write = SEQ2(SETG(c166_rw[L_NIB(reg)], VARL("tmp")), flags);
	} else if (find_sfr_var(addr)) {
		write = write_sfr_after_flags(addr, flags, VARL("tmp"));
	} else {
		rz_il_op_effect_free(flags);
		NOT_IMPLEMENTED;
	}
	return SEQ4(SETL("SP", VARG("SP")),
		SETL("tmp", SP_GET_VAL16),
		SETG("SP", SP_INC),
		write);
}

static RzILOpEffect *c166_il_mov_orwm_rwn(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	return SEQ4(
		SETL("val", VARG(c166_rw[H_NIB(buf[1])])),
		set_indirect_addr(state, VARG(c166_rw[L_NIB(buf[1])])),
		STOREW(VARL("addr"), VARL("val")),
		FLAGS_MOV(VARL("val")));
}

static RzILOpEffect *c166_il_movb_rbn_rbm(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_mov_mem_reg(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 mem = rz_read_at_le16(buf, 2);
	if (state->ext.mode == C166_EXT_MODE_SEG) {
		NOT_IMPLEMENTED;
	}
	return SEQ5(
		// Short ‘reg’ addresses from F0 to FF always specify GPRs.
		SETL("src", IS_GPR(reg) ? VARG(c166_rw[L_NIB(reg)]) : read_sfr(reg_addr(state, reg))),
		SET_E(VARL("src")),
		SET_Z(VARL("src")),
		SET_N(VARL("src")),
		STOREW(mem_addr(state, mem), VARL("src")));
}

static RzILOpEffect *c166_il_movb_reg_mem(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 mem = rz_read_at_le16(buf, 2);
	if (!IS_GPR(reg)) {
		NOT_IMPLEMENTED;
	}
	// Short ‘reg’ addresses from F0 to FF always specify GPRs.
	return SEQ4(SETL("dpp_val", mem_addr(state, mem)),
		SETL("val", LOADW(8, UNSIGNED(32, VARL("dpp_val")))),
		write_rb(L_NIB(reg), VARL("val")),
		FLAGS_MOVB(VARL("val")));
}

static RzILOpEffect *c166_il_add_reg_mem(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 reg = buf[1];
	const ut16 mem = rz_read_at_le16(buf, 2);
	if (!IS_GPR(reg)) {
		NOT_IMPLEMENTED;
	}
	// Short ‘reg’ addresses from F0 to FF always specify GPRs.
	const char *dst = c166_rw[L_NIB(reg)];
	return SEQ6(
		SETL("addr", mem_addr(state, mem)),
		SETL("op2", LOADW(16, VARL("addr"))),
		SETL("op1", VARG(dst)),
		SETL("res", ADD(VARL("op1"), VARL("op2"))),
		SETG(dst, VARL("res")),
		SEQ5(
			SET_E(VARL("op2")),
			SET_Z(VARL("res")),
			SET_V_ADD_16(VARL("op1"), VARL("op2"), VARL("res")),
			SET_C_ADD_16(VARL("op1"), VARL("op2")),
			SET_N(VARL("res"))));
}

static RzILOpEffect *c166_il_movb_orwm_data16_rbn(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut16 data16 = rz_read_at_le16(buf, 2);
	return SEQ4(
		SETL("val", read_rb(H_NIB(buf[1]))),
		set_indirect_addr(state, ADD(VARG(c166_rw[L_NIB(buf[1])]), U16(data16))),
		STORE(VARL("addr"), VARL("val")),
		FLAGS_MOVB(VARL("val")));
}

static RzILOpEffect *c166_il_mov_rwn_rwm(const ut8 *buf) {
	const ut8 reg = buf[1];
	const char *dst = c166_global_registers[H_NIB(reg)];
	const char *src = c166_global_registers[L_NIB(reg)];
	return SEQ5(
		SETL("src", VARG(src)),
		SETG(dst, VARL("src")),
		SET_E(VARL("src")),
		SET_Z(VARL("src")),
		SET_N(VARL("src")));
}

static RzILOpEffect *c166_il_mov_rwn_orwmp(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const char *src = c166_rw[L_NIB(buf[1])];
	const char *dst = c166_rw[H_NIB(buf[1])];
	return SEQ5(
		set_indirect_addr(state, VARG(src)),
		SETL("load", LOADW(16, VARL("addr"))),
		SETG(dst, VARL("load")),
		SETG(src, ADD(VARL("offset"), U16(2))),
		FLAGS_MOV(VARL("load")));
}

static RzILOpEffect *c166_il_mov_rwn_data4(const ut8 *buf) {
	const ut8 reg = L_NIB(buf[1]);
	const ut8 data = H_NIB(buf[1]);
	return SEQ3(SETL("val", U8(data)),
		SETG(c166_global_registers[reg], U16(data)),
		SEQ3(
			SET_E8(VARL("val")),
			SET_Z(VARL("val")),
			SET_N(VARL("val"))));
}

static RzILOpEffect *c166_il_mov_reg_data16(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut16 data = rz_read_at_le16(buf, 2);
	const ut8 reg = buf[1];
	RzILOpEffect *flags = FLAGS_MOV(U16(data));
	if (IS_GPR(reg)) {
		return SEQ2(SETG(c166_rw[L_NIB(reg)], U16(data)), flags);
	}
	const ut16 addr = reg_addr(state, reg);
	if (addr == C166_ADDR_PSW) {
		return write_sfr_after_flags(addr, flags, U16(data));
	}
	return SEQ2(write_sfr(addr, U16(data)), flags);
}

static RzILOpEffect *c166_il_movb_rbn_data4(const RzAnalysis *analysis, const ut8 *buf) {
	CHECK_STATE;
	const ut8 data4 = H_NIB(buf[1]);
	const ut8 n = L_NIB(buf[1]);
	if (is_ext_reg_mode(state)) {
		NOT_IMPLEMENTED;
	}
	const char *dst = c166_get_word_reg_name(n);
	return SEQ3(SETL("val", U16(data4)),
		c166_get_byte_offset(n) ? WRITE_RB(dst, true, VARL("val")) : WRITE_RL(dst, VARL("val")),
		FLAGS_MOV(VARL("val")));
}

static RzILOpEffect *c166_il_mov_rwn_orwm_data16(void) {
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_extp_or_exts_pag10_or_seg8_irang2(void) {
	return c166_il_lifted_nop();
}

static RzILOpEffect *c166_il_jbc_bitaddr_rel(const RzAnalysis *analysis, const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 rr = buf[2];
	const ut64 new_IP = op->addr + op->size + (2 * (st8)rr);
	const ut8 bitoff = buf[1];
	const ut8 bit_index = H_NIB(buf[3]);
	if (IS_GPR(bitoff)) {
		const char *reg = NULL;
		reg = c166_rw[L_NIB(bitoff)];
		return SEQN(11,
			SETL("mask", U16(1 << bit_index)),
			SETL("reg", VARG(reg)),
			SETL("_iar", LOGAND(VARL("reg"), VARL("mask"))),
			SETL("_iar", SHIFTR0(VARL("_iar"), U16(bit_index))),
			SETL("cond", NON_ZERO(VARL("_iar"))),
			SETG("e", IL_FALSE),
			SETG("z", INV(VARL("cond"))),
			SETG("v", IL_FALSE),
			SETG("c", IL_FALSE),
			SETG("n", VARL("cond")),
			BRANCH(VARL("cond"),
				SEQ2(
					SETG(reg, CLR_BIT16(VARL("reg"), bit_index)), ///< clear_bit
					JMP(U32(new_IP))), ///< jump
				NOP()));
	}

	if (IS_RAM(bitoff)) {
		NOT_IMPLEMENTED;
	}
	if (IS_bSFR(bitoff)) {
		CHECK_STATE;
		const ut16 addr = state->ext.esfr ? ESFR_B_ADDR(bitoff) : SFR_B_ADDR(bitoff);
		(void)addr;
		NOT_IMPLEMENTED;
	}
	rz_warn_if_reached();
	NOT_IMPLEMENTED;
}

static RzILOpEffect *c166_il_jmpr_rel(const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 condition = (buf[0] & 0xf0) >> 4;
	const ut64 new_IP = op->addr + op->size + (2 * (st8)buf[1]);
	if (condition > 0xF) {
		rz_warn_if_reached();
		NOT_IMPLEMENTED;
	}
	RzILOpBool *cond = check_condition(condition << 1);
	return BRANCH(cond, JMP(U32(new_IP)), NOP());
}

/**
 *
 * (SP) ← (SP) - 2
 * ((SP)) ← (CSP)
 * (SP) ← (SP) - 2
 * ((SP)) ← (IP)
 * IF (CPUCON1.SGTDIS = 0) THEN
 *	(CSP) ← op1
 * END IF
 * (IP) ← op2
 *
 */
static RzILOpEffect *c166_il_calls_seg_caddr(const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 seg = buf[1];
	const ut16 caddr = rz_read_at_le16(buf, 2);
	const ut32 to_addr = (((ut32)seg) << 16) | caddr;
	RzILOpBitVector *_loc = UN(C166_ADDR_SIZE, to_addr);
	return SEQ9(
		SETL("SP", VARG("SP")),
		SETL("SP", SP_DEC),
		SETL("CSP", VARG("CSP")),
		SP_SET_VAL16(UNSIGNED(16, VARL("CSP"))),
		SETL("SP", SP_DEC),
		SP_SET_VAL16(U16(op->addr + op->size)),
		SETG("SP", VARL("SP")),
		SETG("CSP", ITE(INV(VARG("SGTDIS")), U8(seg), VARL("CSP"))),
		JMP(_loc));
}

/**
 *
 * IF (op1) THEN
 *	(SP) ← (SP) - 2
 *	((SP)) ← (IP)
 *	(IP) ← op2
 * ELSE
 *	next instruction
 * END IF
 */
static RzILOpEffect *c166_il_calli_cc_rwn(const ut8 *buf, const RzAnalysisOp *op) {
	const ut8 op1 = buf[1];
	const ut8 condition = H_NIB(op1);
	const ut32 seg = (ut32)op->addr & 0xFF0000;

	return SEQ3(
		SETL("addr", UNSIGNED(32, VARG(c166_global_registers[L_NIB(op1)]))),
		SETL("addr", LOGOR(U32(seg), VARL("addr"))),
		BRANCH(
			check_condition(condition << 1),
			SEQ5(
				SETL("SP", VARG("SP")),
				SETL("SP", SP_DEC),
				SETG("SP", VARL("SP")),
				SP_SET_VAL16(U16(op->addr + op->size)),
				JMP(VARL("addr"))),
			NOP()));
}

/**
 * CALLA:
 * IF (op1) THEN
 *	(SP) ← (SP) - 2
 *	((SP)) ← (IP)
 *	(IP) ← op2
 * ELSE
 *	next instruction
 * END IF
 *
 * JMPA:
 * IF ((op1) = 1) THEN
 *	(IP) ← op2
 * ELSE
 *	Next Instruction
 * END IF
 */
static RzILOpEffect *c166_il_calla_cc_caddr(const ut8 *buf, const RzAnalysisOp *op, const bool is_call) {
	const ut8 op1 = buf[1];
	const ut32 seg = (ut32)op->addr & 0xFF0000;
	const ut32 addr = seg | rz_read_at_le16(buf, 2);
	const ut8 d = op1 >> 3;
	const ut8 a = op1 & 0x1;
	const bool l = op1 >> 1 & 0x1;
	(void)a;
	(void)l;

	/**
	 * CALLA xcc, caddr  | CA d00a MM MM | 4
	 * JMPA  xcc, caddr  | EA d0la MM MM | 4
	 * d : 5-bit condition code specification (xcc)
	 * l : 1-bit short backward loop bit
	 * a : 1-bit branch assumption bit
	 */
	return SEQ2(
		SETL("addr", U32(addr)),
		BRANCH(
			check_condition(d),
			is_call
				? SEQ5(
					  SETL("SP", VARG("SP")),
					  SETL("SP", SP_DEC),
					  SETG("SP", VARL("SP")),
					  SP_SET_VAL16(U16(op->addr + op->size)),
					  JMP(VARL("addr")))
				: JMP(VARL("addr")),
			NOP()));
}

/**
 *
 * IF (CPUCON1.SGTDIS = 0) THEN
 *	(CSP) ← op1
 * END IF
 * (IP) ← op2
 *
 */
static RzILOpEffect *c166_il_jmps_seg_caddr(const ut8 *buf) {
	const ut8 seg = buf[1];
	const ut16 caddr = rz_read_at_le16(buf, 2);
	const ut32 to_addr = ((ut32)seg << 16) | caddr;

	RzILOpEffect *set_CSP = SETG("CSP", ITE(INV(VARG("SGTDIS")), U8(seg), VARG("CSP")));
	RzILOpBitVector *_loc = UN(C166_ADDR_SIZE, to_addr);
	return SEQ2(set_CSP, JMP(_loc));
}

RZ_IPI bool rz_c166_il_opcode(RzAnalysis *analysis, RzAnalysisOp *op, const ut8 *buf) {
	rz_return_val_if_fail(analysis && op, false);

	switch (op->id) {
	case C166_ADD_Rwn_Rwm:
		op->il_op = c166_il_add_rwn_rwm(buf);
		break;
	case C166_ADD_reg_data16:
		op->il_op = c166_il_add_reg_data16(analysis, buf, op);
		break;
	case C166_ADD_Rwn_x:
		op->il_op = c166_il_add_rwn_x(analysis, buf, op);
		break;
	case C166_ADDB_Rbn_x:
		op->il_op = c166_il_addb_rbn_x(analysis, buf);
		break;
	case C166_BFLDL_bitoff_x:
		op->il_op = c166_il_bfldhl_bitoff_x(analysis, buf, false);
		break;
	case C166_JMPR_cc_UC_rel:
	case C166_JMPR_cc_NET_rel:
	case C166_JMPR_cc_EQ_or_Z_rel:
	case C166_JMPR_cc_NE_or_NZ_rel:
	case C166_JMPR_cc_V_rel:
	case C166_JMPR_cc_NV_rel:
	case C166_JMPR_cc_N_rel:
	case C166_JMPR_cc_NN_rel:
	case C166_JMPR_cc_C_or_ULT_rel:
	case C166_JMPR_cc_NC_or_NGE_rel:
	case C166_JMPR_cc_SGT_rel:
	case C166_JMPR_cc_SLE_rel:
	case C166_JMPR_cc_SLT_rel:
	case C166_JMPR_cc_SGE_rel:
	case C166_JMPR_cc_UGT_rel:
	case C166_JMPR_cc_ULE_rel:
		op->il_op = c166_il_jmpr_rel(buf, op);
		break;
	case C166_BCLR_bitoff0:
	case C166_BCLR_bitoff1:
	case C166_BCLR_bitoff2:
	case C166_BCLR_bitoff3:
	case C166_BCLR_bitoff4:
	case C166_BCLR_bitoff5:
	case C166_BCLR_bitoff6:
	case C166_BCLR_bitoff7:
	case C166_BCLR_bitoff8:
	case C166_BCLR_bitoff9:
	case C166_BCLR_bitoff10:
	case C166_BCLR_bitoff11:
	case C166_BCLR_bitoff12:
	case C166_BCLR_bitoff13:
	case C166_BCLR_bitoff14:
	case C166_BCLR_bitoff15:
		op->il_op = c166_il_clr_set_bitoff(analysis, buf, false);
		break;
	case C166_BSET_bitoff0:
	case C166_BSET_bitoff1:
	case C166_BSET_bitoff2:
	case C166_BSET_bitoff3:
	case C166_BSET_bitoff4:
	case C166_BSET_bitoff5:
	case C166_BSET_bitoff6:
	case C166_BSET_bitoff7:
	case C166_BSET_bitoff8:
	case C166_BSET_bitoff9:
	case C166_BSET_bitoff10:
	case C166_BSET_bitoff11:
	case C166_BSET_bitoff12:
	case C166_BSET_bitoff13:
	case C166_BSET_bitoff14:
	case C166_BSET_bitoff15:
		op->il_op = c166_il_clr_set_bitoff(analysis, buf, true);
		break;
	case C166_ADDC_Rwn_x:
		op->il_op = c166_il_addc_rwn_x(analysis, buf, op);
		break;
	case C166_ADDC_reg_data16:
		op->il_op = c166_il_addc_reg_data16(analysis, buf);
		break;
	case C166_ADD_reg_mem:
		op->il_op = c166_il_add_reg_mem(analysis, buf);
		break;
	case C166_BFLDH_bitoff_x:
		op->il_op = c166_il_bfldhl_bitoff_x(analysis, buf, true);
		break;
	case C166_SUB_Rwn_x:
		op->il_op = c166_il_sub_rwn_x(analysis, buf);
		break;
	case C166_BMOVN_bitaddr_bitaddr:
		op->il_op = c166_il_bmovn_bitaddr_bitaddr();
		break;
	case C166_CMP_Rwn_Rwm:
		op->il_op = c166_il_cmp_rwn_rwm();
		break;
	case C166_CMPB_Rbn_Rbm:
		op->il_op = c166_il_cmpb_rbn_rbm(buf);
		break;
	case C166_CMPB_reg_data8:
		op->il_op = c166_il_cmpb_reg_data8(analysis, buf);
		break;
	case C166_CMP_Rwn_x:
		op->il_op = c166_il_cmp_rwn_x();
		break;
	case C166_CMP_reg_mem:
		op->il_op = c166_il_cmp_reg_mem(analysis, buf);
		break;
	case C166_CMPB_Rbn_x:
		op->il_op = c166_il_cmpb_rbn_x(buf);
		break;
	case C166_DIV_Rwn:
		op->il_op = c166_il_div_rwn();
		break;
	case C166_SHL_Rwn_Rwm:
		op->il_op = c166_il_shl_rwn_rwm(analysis, buf, op);
		break;
	case C166_XORB_Rbn_Rbm:
		op->il_op = c166_il_xorb_rbn_rbm(buf);
		break;
	case C166_XOR_reg_mem:
		op->il_op = c166_il_xor_reg_mem();
		break;
	case C166_SHL_Rwn_data4:
		op->il_op = c166_il_shl_rwn_data4();
		break;
	case C166_AND_reg_data16:
		op->il_op = c166_il_and_reg_data16(analysis, buf);
		break;
	case C166_AND_Rwn_x:
		op->il_op = c166_il_and_rwn_x(analysis, buf, op);
		break;
	case C166_DIVL_Rwn:
		op->il_op = c166_il_divl_rwn();
		break;
	case C166_OR_Rwn_Rwm:
		op->il_op = c166_il_or_rwn_rwm(buf);
		break;
	case C166_OR_reg_data16:
		op->il_op = c166_il_or_reg_data16(buf);
		break;
	case C166_OR_Rwn_x:
		op->il_op = c166_il_or_rwn_x();
		break;
	case C166_ORB_Rbn_x:
		op->il_op = c166_il_orb_rbn_x();
		break;
	case C166_SHR_Rwn_data4:
		op->il_op = c166_il_shr_rwn_data4(analysis, buf, op);
		break;
	case C166_JB_bitaddr_rel:
		op->il_op = c166_il_jb_bitaddr_rel(analysis, buf, op);
		break;
	case C166_CPL_Rwn:
		op->il_op = c166_il_cpl_rwn(buf);
		break;
	case C166_MOV_Rwn_oRwmp:
		op->il_op = c166_il_mov_rwn_orwmp(analysis, buf);
		break;
	case C166_JNB_bitaddr_rel:
		op->il_op = c166_il_jnb_bitaddr_rel(analysis, buf, op);
		break;
	case C166_MOV_Rwn_oRwm:
		op->il_op = c166_il_mov_rwn_orwm(analysis, buf);
		break;
	case C166_MOVB_Rbn_oRwm:
		op->il_op = c166_il_movb_rbn_oRwm(analysis, buf);
		break;
	case C166_JBC_bitaddr_rel:
		op->il_op = c166_il_jbc_bitaddr_rel(analysis, buf, op);
		break;
	case C166_CALLI_cc_Rwn:
		op->il_op = c166_il_calli_cc_rwn(buf, op);
		break;
	case C166_MOV_oRwm_Rwn:
		op->il_op = c166_il_mov_orwm_rwn(analysis, buf);
		break;
	case C166_MOVB_oRwm_Rbn:
		op->il_op = c166_il_movb_orwm_rbn(analysis, buf);
		break;
	case C166_MOVBZ_Rwn_Rbm:
		op->il_op = c166_il_movbz_rwn_rbm(buf);
		break;
	case C166_CALLA_cc_caddr:
		op->il_op = c166_il_calla_cc_caddr(buf, op, true);
		break;
	case C166_JMPA_cc_caddr:
		op->il_op = c166_il_calla_cc_caddr(buf, op, false);
		break;
	case C166_ATOMIC_or_EXTR_irang2:
	case C166_EXTP_or_EXTS_pag10_or_seg8_irang2:
	case C166_EXTP_or_EXTS_Rwm_irang2:
		op->il_op = c166_il_extp_or_exts_pag10_or_seg8_irang2();
		break;
	case C166_MOV_Rwn_oRwm_data16:
		op->il_op = c166_il_mov_rwn_orwm_data16();
		break;
	case C166_CALLS_seg_caddr:
		op->il_op = c166_il_calls_seg_caddr(buf, op);
		break;
	case C166_MOV_Rwn_data4:
		op->il_op = c166_il_mov_rwn_data4(buf);
		break;
	case C166_MOVB_Rbn_data4:
		op->il_op = c166_il_movb_rbn_data4(analysis, buf);
		break;
	case C166_MOVB_oRwm_data16_Rbn:
		op->il_op = c166_il_movb_orwm_data16_rbn(analysis, buf);
		break;
	case C166_MOV_reg_data16:
		op->il_op = c166_il_mov_reg_data16(analysis, buf);
		break;
	case C166_RET:
		op->il_op = c166_il_ret(op);
		break;
	case C166_RETS:
		op->il_op = c166_il_rets();
		break;
	case C166_RETP_reg:
		op->il_op = c166_il_retp(analysis, buf, op);
		break;
	case C166_RETI:
		op->il_op = c166_il_reti();
		break;
	case C166_PUSH_reg:
		op->il_op = c166_il_push_reg(analysis, buf);
		break;
	case C166_MOV_Rwn_Rwm:
		op->il_op = c166_il_mov_rwn_rwm(buf);
		break;
	case C166_MOVB_Rbn_Rbm:
		op->il_op = c166_il_movb_rbn_rbm();
		break;
	case C166_MOVB_Rbn_oRwm_data16:
		op->il_op = c166_il_movb_rbn_orwm_data16(analysis, buf);
		break;
	case C166_MOV_mem_reg:
		op->il_op = c166_il_mov_mem_reg(analysis, buf);
		break;
	case C166_MOVB_reg_mem:
		op->il_op = c166_il_movb_reg_mem(analysis, buf);
		break;
	case C166_JMPS_seg_caddr:
		op->il_op = c166_il_jmps_seg_caddr(buf);
		break;
	case C166_ENWDT:
	case C166_IDLE:
	case C166_SBRK:
	case C166_CoXXX_93:
	case C166_PWRDN:
	case C166_CoXXX_A3:
	case C166_DISWDT:
	case C166_SRVWDT:
	case C166_CoSTORE_B3:
	case C166_EINIT:
	case C166_SRST:
	case C166_CoSTORE_C3:
	case C166_STALLAM_44:
	case C166_STALLEW_45:
		op->il_op = c166_il_lifted_nop();
		break;
	case C166_POP_reg:
		op->il_op = c166_il_pop_reg(analysis, buf);
		break;
	case C166_NOP:
		op->il_op = NOP();
		break;
	case C166_ADDB_Rbn_Rbm:
	case C166_ADDB_reg_mem:
	case C166_ADD_mem_reg:
	case C166_ADDB_mem_reg:
	case C166_ADDB_reg_data8:
	case C166_MUL_Rwn_Rwm:
	case C166_ROL_Rwn_Rwm:
	case C166_ADDC_Rwn_Rwm:
	case C166_ADDCB_Rbn_Rbm:
	case C166_ADDC_reg_mem:
	case C166_ADDCB_reg_mem:
	case C166_ADDC_mem_reg:
	case C166_ADDCB_mem_reg:
	case C166_ADDCB_reg_data8:
	case C166_ADDCB_Rbn_x:
	case C166_MULU_Rwn_Rwm:
	case C166_ROL_Rwn_data4:
	case C166_SUB_Rwn_Rwm:
	case C166_SUBB_Rbn_Rbm:
	case C166_SUB_reg_mem:
	case C166_SUBB_reg_mem:
	case C166_SUB_mem_reg:
	case C166_SUBB_mem_reg:
	case C166_SUB_reg_data16:
	case C166_SUBB_reg_data8:
	case C166_SUBB_Rbn_x:
	case C166_BCMP_bitaddr_bitaddr:
	case C166_PRIOR_Rwn_Rwm:
	case C166_ROR_Rwn_Rwm:
	case C166_SUBC_Rwn_Rwm:
	case C166_SUBCB_Rbn_Rbm:
	case C166_SUBC_reg_mem:
	case C166_SUBCB_reg_mem:
	case C166_SUBC_mem_reg:
	case C166_SUBCB_mem_reg:
	case C166_SUBC_reg_data16:
	case C166_SUBCB_reg_data8:
	case C166_SUBC_Rwn_x:
	case C166_SUBCB_Rbn_x:
	case C166_CMPB_reg_mem:
	case C166_CMP_reg_data16:
	case C166_BMOV_bitaddr_bitaddr:
	case C166_XOR_Rwn_Rwm:
	case C166_XORB_reg_mem:
	case C166_XOR_mem_reg:
	case C166_XORB_mem_reg:
	case C166_XOR_reg_data16:
	case C166_XORB_reg_data8:
	case C166_XOR_Rwn_x:
	case C166_XORB_Rbn_x:
	case C166_BOR_bitaddr_bitaddr:
	case C166_DIVU_Rwn:
	case C166_CMPI2_Rwn_data4:
	case C166_CMPI2_Rwn_mem:
	case C166_MOV_mem_oRwn:
	case C166_CMPI2_Rwn_data16:
	case C166_MOVB_Rbn_oRwmp:
	case C166_TRAP_trap7:
	case C166_JMPI_cc_oRwn:
	case C166_CMPD1_Rwn_data4:
	case C166_NEGB_Rbn:
	case C166_CMPD1_Rwn_mem:
	case C166_MOVB_oRwn_mem:
	case C166_CMPD1_Rwn_data16:
	case C166_ASHR_Rwn_Rwm:
	case C166_CMPD2_Rwn_data4:
	case C166_CPLB_Rbn:
	case C166_CMPD2_Rwn_mem:
	case C166_MOVB_mem_oRwn:
	case C166_CMPD2_Rwn_data16:
	case C166_JNBS_bitaddr_rel:
	case C166_CALLR_rel:
	case C166_ASHR_Rwn_data4:
	case C166_MOVBZ_reg_mem:
	case C166_MOV_oRwm_data16_Rwn:
	case C166_MOVBZ_mem_reg:
	case C166_SCXT_reg_data16:
	case C166_MOV_oRwn_oRwm:
	case C166_MOVB_oRwn_oRwm:
	case C166_MOVBS_Rwn_Rbm:
	case C166_MOVBS_reg_mem:
	case C166_CoMOV:
	case C166_MOVBS_mem_reg:
	case C166_SCXT_reg_mem:
	case C166_MOV_oRwnp_oRwm:
	case C166_MOVB_oRwnp_oRwm:
	case C166_PCALL_reg_caddr:
	case C166_MOVB_reg_data8:
	case C166_MOV_oRwn_oRwmp:
	case C166_MOVB_oRwn_oRwmp:
	case C166_MOV_reg_mem:
	case C166_MOVB_mem_reg:
	case C166_AND_Rwn_Rwm:
	case C166_ANDB_Rbn_Rbm:
	case C166_AND_reg_mem:
	case C166_ANDB_reg_mem:
	case C166_AND_mem_reg:
	case C166_ANDB_mem_reg:
	case C166_ANDB_reg_data8:
	case C166_ANDB_Rbn_x:
	case C166_BAND_bitaddr_bitaddr:
	case C166_SHR_Rwn_Rwm:
	case C166_ORB_Rbn_Rbm:
	case C166_OR_reg_mem:
	case C166_ORB_reg_mem:
	case C166_OR_mem_reg:
	case C166_ORB_mem_reg:
	case C166_ORB_reg_data8:
	case C166_BXOR_bitaddr_bitaddr:
	case C166_DIVLU_Rwn:
	case C166_CMPI1_Rwn_data4:
	case C166_NEG_Rwn:
	case C166_CMPI1_Rwn_mem:
	case C166_CoXXX_83:
	case C166_MOV_oRwn_mem:
	case C166_CMPI1_Rwn_data16:
	case C166_MOV_noRwm_Rwn:
	case C166_MOVB_noRwm_Rbn:
	case C166_ROR_Rwn_data4:
	default:
		op->il_op = c166_il_unk();
	}
	return true;
}

RZ_IPI RzAnalysisILConfig *rz_c166_il_config(RZ_NONNULL RzAnalysis *analysis) {
	rz_return_val_if_fail(analysis, NULL);

	RzAnalysisILConfig *r = rz_analysis_il_config_new(32, analysis->big_endian, C166_ADDR_SIZE);
	if (!r) {
		RZ_LOG_FATAL("RzAnalysisILConfig was NULL.");
		return NULL;
	}
	r->reg_bindings = c166_global_registers;
	r->init_state = rz_analysis_il_init_state_new();
	if (!r->init_state) {
		rz_analysis_il_config_free(r);
		return NULL;
	}
	rz_analysis_il_init_state_set_var(r->init_state, "CP", IL_U16(0xFC00));
	rz_analysis_il_init_state_set_var(r->init_state, "SP", IL_U16(0xFC00));
	rz_analysis_il_init_state_set_var(r->init_state, "STKOV", IL_U16(0xFA00));
	rz_analysis_il_init_state_set_var(r->init_state, "STKUN", IL_U16(0xFC00));
	rz_analysis_il_init_state_set_var(r->init_state, "DPP0", IL_UN(10, 0x0000));
	rz_analysis_il_init_state_set_var(r->init_state, "DPP1", IL_UN(10, 0x0001));
	rz_analysis_il_init_state_set_var(r->init_state, "DPP2", IL_UN(10, 0x0002));
	rz_analysis_il_init_state_set_var(r->init_state, "DPP3", IL_UN(10, 0x0003));
	rz_analysis_il_init_state_set_var(r->init_state, "BUSCON0", IL_U16(0x0680));
	return r;
}

#include <rz_il/rz_il_opbuilder_end.h>
