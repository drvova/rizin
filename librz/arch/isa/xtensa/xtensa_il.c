// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "xtensa.h"

static const char *epc_tbl[] = {
	NULL, "epc1", "epc2", "epc3", "epc4", "epc5", "epc6", "epc7"
};
static const char *eps_tbl[] = {
	NULL, "eps1", "eps2", "eps3", "eps4", "eps5", "eps6", "eps7"
};

#include <rz_il/rz_il_opbuilder_begin.h>

static const char *xAR[] = {
	"a0",
	"a1",
	"a2",
	"a3",
	"a4",
	"a5",
	"a6",
	"a7",
	"a8",
	"a9",
	"a10",
	"a11",
	"a12",
	"a13",
	"a14",
	"a15",
};

static RzILOpPure *x_ARindex(ut8 i) {
	return MUL(U32(4), LOGOR(U32(i & 0x3), SHIFTL0(ADD(VARG("windowbase"), U32((i & 0xc) >> 2)), U32(2))));
}

static const char *xBR[] = {
	"b0",
	"b1",
	"b2",
	"b3",
	"b4",
	"b5",
	"b6",
	"b7",
	"b8",
	"b9",
	"b10",
	"b11",
	"b12",
	"b13",
	"b14",
	"b15",
};

/**
 * \brief The special register br: b0 is its lowest bit
 */
static RzILOpPure *x_br_get(void) {
	RzILOpPure *br = BOOL_TO_BV(VARG(xBR[0]), 32);
	for (size_t i = 1; i < RZ_ARRAY_SIZE(xBR); ++i) {
		br = LOGOR(br, SHIFTL0(BOOL_TO_BV(VARG(xBR[i]), 32), U32(i)));
	}
	return br;
}

static RzILOpEffect *x_br_set(RzILOpPure *x) {
	RzILOpEffect *eff = SETG(xBR[RZ_ARRAY_SIZE(xBR) - 1], NON_ZERO(LOGAND(VARL("br"), U32(1U << (RZ_ARRAY_SIZE(xBR) - 1)))));
	for (size_t i = RZ_ARRAY_SIZE(xBR) - 1; i-- > 0;) {
		eff = SEQ2(SETG(xBR[i], NON_ZERO(LOGAND(VARL("br"), U32(1U << i)))), eff);
	}
	return SEQ2(SETL("br", x), eff);
}

/**
 * We need to hook VARG and SETG to replace a0-a15 with the actual address according to windowbase and windowstart,
 * and br with b0-b15.
 */
static RzILOpPure *x_varg(const char *name) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(xAR); ++i) {
		if (RZ_STR_EQ(name, xAR[i])) {
			return rz_il_op_new_loadw(1, x_ARindex(i), 32);
		}
	}
	return RZ_STR_EQ(name, "br") ? x_br_get() : VARG(name);
}

static RzILOpEffect *x_setg(const char *name, RzILOpPure *x) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(xAR); ++i) {
		if (RZ_STR_EQ(name, xAR[i])) {
			return rz_il_op_new_storew(1, x_ARindex(i), x);
		}
	}
	return RZ_STR_EQ(name, "br") ? x_br_set(x) : SETG(name, x);
}

#undef VARG
#undef SETG
#define VARG x_varg
#define SETG x_setg

#define FORMAT (ctx->insn->detail->xtensa.format)
#define PC     (ctx->insn->address)
#define nextPC (ctx->insn->address + ctx->insn->size)

#define IREG(I)     VARG(REGN(I))
#define FREG(I)     FLOATV32(UNSIGNED(32, IREG(I)))
#define IREGi(I, i) VARG(cs_reg_name(ctx->handle, (REGI(I) + i)))
#define IMEM(I)     ADD(VARG(REGNAME(MEM((I))->base)), S32(MEM((I))->disp))
#define IEPC(I)     VARG(epc_tbl[I])
#define IEPS(I)     VARG(eps_tbl[I])

#define ABS(X) ITE(SGT(X, S32(0)), X, NEG(X))
#define V32(X) UNSIGNED(32, (X))
#define V64(X) UNSIGNED(64, (X))

#define B2U32(X) BOOL_TO_BV(X, 32)

typedef RzAnalysisLiftedILOp (*fn_analyze_op_il)(XtensaContext *ctx);
typedef RzILOpPure *(fn_op2)(RzILOpBool * x, RzILOpBool *y);

enum {
	PS_INTLEVEL, /// Interrupt level mask
	PS_EXCM, /// Exception mask
	PS_UM,
	PS_RING,
	PS_OWB, /// Old window base
	PS_CALLINC, /// Call increment
	PS_WOE, /// Window overflow enable
};

#define FCR_RM_MASK 0x3

/// Rounding modes of FCR.RM
enum {
	FCR_RM_NEAREST,
	FCR_RM_ZERO,
	FCR_RM_UP,
	FCR_RM_DOWN,
};

/// Status flags of FSR
enum {
	FSR_I = 1 << 7,
	FSR_U = 1 << 8,
	FSR_O = 1 << 9,
	FSR_Z = 1 << 10,
	FSR_V = 1 << 11,
};

typedef struct {
	ut32 field;
	ut8 offset;
	ut8 width;
} RegField;

typedef struct {
	RegField tbl[64];
	size_t size;
	ut8 width;
} RegFieldTbl;

static const RegFieldTbl ps_field_tbl = {
	.tbl = {
		{ PS_INTLEVEL, 0, 4 },
		{ PS_EXCM, 4, 1 },
		{ PS_UM, 5, 1 },
		{ PS_RING, 6, 2 },
		{ PS_OWB, 8, 4 },
		{ PS_CALLINC, 16, 2 },
		{ PS_WOE, 18, 1 },
	},
	.size = 7,
	.width = 32,
};

static RzILOpPure *reg_field_set(const RegFieldTbl *tbl, ut32 field, RzILOpPure *orig, RzILOpPure *v) {
	for (size_t i = 0; i < tbl->size; ++i) {
		const RegField *f = tbl->tbl + i;
		if (field == f->field) {
			return tbl->width == 32
				? DEPOSIT32(orig, U32(f->offset), U32(f->width), v)
				: DEPOSIT64(orig, U32(f->offset), U32(f->width), v);
		}
	}
	rz_warn_if_reached();
	return NULL;
}

static RzILOpPure *reg_field_get(const RegFieldTbl *tbl, ut32 field, RzILOpPure *orig) {
	for (size_t i = 0; i < tbl->size; ++i) {
		const RegField *f = tbl->tbl + i;
		if (field == f->field) {
			return tbl->width == 32
				? EXTRACT32(orig, U32(f->offset), U32(f->width))
				: EXTRACT64(orig, U32(f->offset), U32(f->width));
		}
	}
	rz_warn_if_reached();
	return NULL;
}

#define PS_field_set(F, V) SETG("ps", reg_field_set(&ps_field_tbl, (F), VARG("ps"), (V)))
#define PS_field_get(F)    reg_field_get(&ps_field_tbl, (F), VARG("ps"))
#define PS_EXCM_CLEAR      PS_field_set(PS_EXCM, U32(0))

/**
 * \brief The rounding mode which FCR.RM selects
 */
static RzILOpPure *fcr_rmode(void) {
	return LET("rm", LOGAND(VARG("fcr"), U32(FCR_RM_MASK)),
		ITE(EQ(VARLP("rm"), U32(FCR_RM_NEAREST)), U32(RZ_FLOAT_RMODE_RNE),
			ITE(EQ(VARLP("rm"), U32(FCR_RM_ZERO)), U32(RZ_FLOAT_RMODE_RTZ),
				ITE(EQ(VARLP("rm"), U32(FCR_RM_UP)), U32(RZ_FLOAT_RMODE_RTP),
					U32(RZ_FLOAT_RMODE_RTN)))));
}

/**
 * \brief Adds the exceptions of the local variable \p name, a float, to the sticky status flags of FSR
 * \param flags The flags FSR_* which the instruction can set
 */
static RzILOpEffect *fsr_update(ut32 flags, const char *name) {
	static const struct {
		ut32 flag;
		RzFloatException exception;
	} tbl[] = {
		{ FSR_V, RZ_FLOAT_E_INVALID_OP },
		{ FSR_O, RZ_FLOAT_E_OVERFLOW },
		{ FSR_U, RZ_FLOAT_E_UNDERFLOW },
		{ FSR_I, RZ_FLOAT_E_INEXACT },
	};
	RzILOpPure *fsr = VARG("fsr");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(tbl); ++i) {
		if (flags & tbl[i].flag) {
			fsr = LOGOR(fsr, ITE(FEXCEPT(tbl[i].exception, VARL(name)), U32(tbl[i].flag), U32(0)));
		}
	}
	return SETG("fsr", fsr);
}

static RzILOpEffect *freg_set(const char *name, RzILOpFloat *f) {
	return SETG(name, UNSIGNED(64, F2BV(f)));
}

static RzAnalysisLiftedILOp op_abs(XtensaContext *ctx) {
	return SETG(REGN(0), ABS(IREG(1)));
}

static RzAnalysisLiftedILOp op_abs_s(XtensaContext *ctx) {
	return freg_set(REGN(0), FABS(FREG(1)));
}

static RzAnalysisLiftedILOp op_add(XtensaContext *ctx) {
	return SETG(REGN(0), ADD(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_addi(XtensaContext *ctx) {
	return SETG(REGN(0), ADD(IREG(1), S32(IMM(2))));
}

typedef RzILOpFloat *(*fn_float_op2_dyn)(RzILOpBitVector *rmode, RzILOpFloat *x, RzILOpFloat *y);

static RzAnalysisLiftedILOp f_float_op2(XtensaContext *ctx, fn_float_op2_dyn f, ut32 flags) {
	return SEQ3(
		SETL("fres", f(fcr_rmode(), FREG(1), FREG(2))),
		freg_set(REGN(0), VARL("fres")),
		fsr_update(flags, "fres"));
}

// statusflags: VOI
static RzAnalysisLiftedILOp op_add_s(XtensaContext *ctx) {
	return f_float_op2(ctx, rz_il_op_new_fadd_dyn_rmode, FSR_V | FSR_O | FSR_I);
}

static RzILOpPure *apply2_range2(RzILOpPure *self, fn_op2 fn, RzILOpPure *x, RzILOpPure *y,
	unsigned begin1, unsigned begin2, unsigned length) {
	return DEPOSIT64(
		self,
		U64(begin1), U32(length),
		fn(EXTRACT64(x, U64(begin1), U32(length)), EXTRACT64(y, U64(begin2), U32(length))));
}

static RzILOpPure *f_add_sub127(RzILOpPure *x, RzILOpPure *y) {
	return SUB(ADD(x, y), U64(127));
}

static RzAnalysisLiftedILOp op_addexp_s(XtensaContext *ctx) {
	return SEQ3(
		SETL("FRr", apply2_range2(IREG(0), rz_il_op_new_log_xor, IREG(0), IREG(1), 31, 31, 1)),
		SETL("FRr", apply2_range2(VARL("FRr"), f_add_sub127, IREG(0), IREG(1), 23, 23, 8)),
		SETG(REGN(0), VARL("FRr")));
}

static RzAnalysisLiftedILOp op_addexpm_s(XtensaContext *ctx) {
	return SEQ3(
		SETL("FRr", apply2_range2(IREG(0), rz_il_op_new_log_xor, IREG(0), IREG(1), 31, 22, 1)),
		SETL("FRr", apply2_range2(VARL("FRr"), f_add_sub127, IREG(0), IREG(1), 23, 14, 8)),
		SETG(REGN(0), VARL("FRr")));
}

static RzAnalysisLiftedILOp op_addx2(XtensaContext *ctx) {
	return SETG(REGN(0), ADD(SHIFTL0(IREG(1), U32(1)), IREG(2)));
}

static RzAnalysisLiftedILOp op_addx4(XtensaContext *ctx) {
	return SETG(REGN(0), ADD(SHIFTL0(IREG(1), U32(2)), IREG(2)));
}

static RzAnalysisLiftedILOp op_addx8(XtensaContext *ctx) {
	return SETG(REGN(0), ADD(SHIFTL0(IREG(1), U32(3)), IREG(2)));
}

/**
 * \brief Combines \p count (4 or 8) boolean registers, the number of the first must be a multiple of \p count
 */
static RzAnalysisLiftedILOp f_bool_reduce(XtensaContext *ctx, fn_op2 f, unsigned count) {
	// The field s has the same position in both byte orders
	if ((ctx->insn->bytes[1] & 0xf) % count) {
		return NULL;
	}
	RzILOpPure *res = NULL;
	for (unsigned i = 0; i < count; i += 4) {
		RzILOpPure *res4 = f(f(f(IREGi(1, i), IREGi(1, i + 1)), IREGi(1, i + 2)), IREGi(1, i + 3));
		res = res ? f(res, res4) : res4;
	}
	return SETG(REGN(0), res);
}

static RzAnalysisLiftedILOp op_all4(XtensaContext *ctx) {
	return f_bool_reduce(ctx, rz_il_op_new_bool_and, 4);
}

static RzAnalysisLiftedILOp op_all8(XtensaContext *ctx) {
	return f_bool_reduce(ctx, rz_il_op_new_bool_and, 8);
}

static RzAnalysisLiftedILOp op_any4(XtensaContext *ctx) {
	return f_bool_reduce(ctx, rz_il_op_new_bool_or, 4);
}

static RzAnalysisLiftedILOp op_any8(XtensaContext *ctx) {
	return f_bool_reduce(ctx, rz_il_op_new_bool_or, 8);
}

static RzAnalysisLiftedILOp op_and(XtensaContext *ctx) {
	return SETG(REGN(0), LOGAND(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_andb(XtensaContext *ctx) {
	return SETG(REGN(0), AND(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_andbc(XtensaContext *ctx) {
	return SETG(REGN(0), AND(IREG(1), INV(IREG(2))));
}

static RzAnalysisLiftedILOp op_ball(XtensaContext *ctx) {
	return BRANCH(
		IS_ZERO(LOGAND(LOGNOT(IREG(0)), IREG(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bnall(XtensaContext *ctx) {
	return BRANCH(
		NON_ZERO(LOGAND(LOGNOT(IREG(0)), IREG(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bany(XtensaContext *ctx) {
	return BRANCH(
		NON_ZERO(LOGAND(IREG(0), IREG(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bnone(XtensaContext *ctx) {
	return BRANCH(
		IS_ZERO(LOGAND(IREG(0), IREG(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzILOpPure *msbFirst_n(XtensaContext *ctx, unsigned n) {
	bool big_endian = (ctx->mode & CS_MODE_BIG_ENDIAN) == CS_MODE_BIG_ENDIAN;
	return big_endian ? U32((1 << n) - 1) : U32(0);
}

#define msbFirst(n) msbFirst_n(ctx, n)

static RzAnalysisLiftedILOp op_bbc(XtensaContext *ctx) {
	return SEQ2(
		SETL("b", LOGXOR(EXTRACT32(IREG(1), U32(0), U32(5)), msbFirst(5))),
		BRANCH(
			IS_ZERO(EXTRACT32(IREG(0), VARL("b"), U32(1))),
			JMP(U32(PC + IMM(2))),
			NOP()));
}

static RzAnalysisLiftedILOp op_bbs(XtensaContext *ctx) {
	return SEQ2(
		SETL("b", LOGXOR(EXTRACT32(IREG(1), U32(0), U32(5)), msbFirst(5))),
		BRANCH(
			NON_ZERO(EXTRACT32(IREG(0), VARL("b"), U32(1))),
			JMP(U32(PC + IMM(2))),
			NOP()));
}

static RzAnalysisLiftedILOp op_bbci(XtensaContext *ctx) {
	return SEQ2(
		SETL("b", LOGXOR(U32(IMM(1)), msbFirst(5))),
		BRANCH(
			IS_ZERO(EXTRACT32(IREG(0), VARL("b"), U32(1))),
			JMP(U32(PC + IMM(2))),
			NOP()));
}

static RzAnalysisLiftedILOp op_bbsi(XtensaContext *ctx) {
	return SEQ2(
		SETL("b", LOGXOR(U32(IMM(1)), msbFirst(5))),
		BRANCH(
			NON_ZERO(EXTRACT32(IREG(0), VARL("b"), U32(1))),
			JMP(U32(PC + IMM(2))),
			NOP()));
}

static RzAnalysisLiftedILOp op_beq(XtensaContext *ctx) {
	return BRANCH(
		EQ(IREG(0), IREG(1)),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bne(XtensaContext *ctx) {
	return BRANCH(
		NE(IREG(0), IREG(1)),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_beqi(XtensaContext *ctx) {
	return BRANCH(
		EQ(IREG(0), U32(IMM(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bnei(XtensaContext *ctx) {
	return BRANCH(
		NE(IREG(0), U32(IMM(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_beqz(XtensaContext *ctx) {
	return BRANCH(
		EQ(IREG(0), U32(0)),
		JMP(U32(PC + IMM(1))),
		NOP());
}

static RzAnalysisLiftedILOp op_bnez(XtensaContext *ctx) {
	return BRANCH(
		NE(IREG(0), U32(0)),
		JMP(U32(PC + IMM(1))),
		NOP());
}

static RzAnalysisLiftedILOp op_bf(XtensaContext *ctx) {
	return BRANCH(
		INV(IREG(0)),
		JMP(U32(PC + IMM(1))),
		NOP());
}

static RzAnalysisLiftedILOp op_bt(XtensaContext *ctx) {
	return BRANCH(
		IREG(0),
		JMP(U32(PC + IMM(1))),
		NOP());
}

static RzAnalysisLiftedILOp op_bge(XtensaContext *ctx) {
	return BRANCH(
		SGE(IREG(0), IREG(1)),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_blt(XtensaContext *ctx) {
	return BRANCH(
		SLT(IREG(0), IREG(1)),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bgei(XtensaContext *ctx) {
	return BRANCH(
		SGE(IREG(0), S32(IMM(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_blti(XtensaContext *ctx) {
	return BRANCH(
		SLT(IREG(0), S32(IMM(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bgeu(XtensaContext *ctx) {
	return BRANCH(
		UGE(IREG(0), IREG(1)),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bltu(XtensaContext *ctx) {
	return BRANCH(
		ULT(IREG(0), IREG(1)),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bgeui(XtensaContext *ctx) {
	return BRANCH(
		UGE(IREG(0), S32(IMM(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bltui(XtensaContext *ctx) {
	return BRANCH(
		ULT(IREG(0), S32(IMM(1))),
		JMP(U32(PC + IMM(2))),
		NOP());
}

static RzAnalysisLiftedILOp op_bgez(XtensaContext *ctx) {
	return BRANCH(
		SGE(IREG(0), S32(0)),
		JMP(U32(PC + IMM(1))),
		NOP());
}

static RzAnalysisLiftedILOp op_bltz(XtensaContext *ctx) {
	return BRANCH(
		SLT(IREG(0), S32(0)),
		JMP(U32(PC + IMM(1))),
		NOP());
}

/**
 * \brief Whether the bit of WindowStart for the window at WindowBase + \p offset is set
 */
static RzILOpBool *window_is_started(int offset) {
	return NON_ZERO(EXTRACT32(VARG("windowstart"), ADD(VARG("windowbase"), S32(offset)), U32(1)));
}

/**
 * \brief Whether PS.WOE = 0 or PS.EXCM = 1
 */
static RzILOpBool *window_is_disabled(void) {
	return OR(IS_ZERO(PS_field_get(PS_WOE)), NON_ZERO(PS_field_get(PS_EXCM)));
}

/**
 * \brief Does \p body unless it needs the registers of a window that is in use
 * \param increment Upper two bits of the number of the highest register, the only one which is checked
 *
 * procedure WindowCheck (wr, ws, wt)
 *   n ← if (wr ≠ 2'b00 or ws ≠ 2'b00 or wt ≠ 2'b00)
 *          and WindowStartWindowBase+1 then 2’b01
 *       else if (wr1 or ws1 or wt1)
 *               and WindowStartWindowBase+2 then 2’b10
 *       else if (wr = 2'b11 or ws = 2'b11 or wt = 2'b11)
 *               and WindowStartWindowBase+3 then 2’b11
 *     else 2’b00
 *   if CWOE = 1 and n ≠ 2’b00 then
 *     PS.OWB ← WindowBase
 *     m ← WindowBase + (2'b00ǁn)
 *     PS.EXCM ← 1
 *     EPC[1] ← PC
 *     nextPC ← if WindowStartm+1 then WindowOverflow4
 *       else if WindowStartm+2 then WindowOverflow8
 *       else WindowOverflow12
 *    WindowBase ← m
 *   endif
 * endprocedure WindowCheck
 */
static RzILOpEffect *WindowCheck(XtensaContext *ctx, RzILOpPure *increment, RzILOpEffect *body) {
	RzILOpPure *n = ITE(AND(NON_ZERO(VARL("inc")), window_is_started(1)), U32(1),
		ITE(AND(NON_ZERO(LOGAND(VARL("inc"), U32(2))), window_is_started(2)), U32(2),
			ITE(AND(EQ(VARL("inc"), U32(3)), window_is_started(3)), U32(3),
				U32(0))));
	// windowbase has its new value when the vector is chosen
	RzILOpEffect *overflow = SEQ5(
		PS_field_set(PS_OWB, VARG("windowbase")),
		PS_field_set(PS_EXCM, U32(1)),
		SETG("epc1", U32(PC)),
		SETG("windowbase", ADD(VARG("windowbase"), VARL("n"))),
		JMP(ITE(window_is_started(1), VARG("windowoverflow4"),
			ITE(window_is_started(2), VARG("windowoverflow8"),
				VARG("windowoverflow12")))));
	return SEQ3(
		SETL("inc", increment),
		SETL("n", n),
		BRANCH(AND(NON_ZERO(VARL("n")), INV(window_is_disabled())),
			overflow,
			body));
}

static RzAnalysisLiftedILOp op_break(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_call0(XtensaContext *ctx) {
	return SEQ2(
		SETG("a0", U32(nextPC)),
		JMP(U32((PC + IMM(0)) & ~0x3)));
}

/**
 * \brief Calls \p target, which rotates the window by \p n * 4 registers
 *
 * The upper two bits of the return address are \p n.
 */
static RzAnalysisLiftedILOp f_call_window(XtensaContext *ctx, ut32 n, RzILOpPure *target) {
	return WindowCheck(ctx, U32(n),
		SEQ4(
			SETL("next", target),
			PS_field_set(PS_CALLINC, U32(n)),
			SETG(xAR[n * 4], U32(n << 30 | (nextPC & 0x3fffffff))),
			JMP(VARL("next"))));
}

static RzAnalysisLiftedILOp op_call4(XtensaContext *ctx) {
	return f_call_window(ctx, 1, U32((PC + IMM(0)) & ~0x3));
}

static RzAnalysisLiftedILOp op_call8(XtensaContext *ctx) {
	return f_call_window(ctx, 2, U32((PC + IMM(0)) & ~0x3));
}

static RzAnalysisLiftedILOp op_call12(XtensaContext *ctx) {
	return f_call_window(ctx, 3, U32((PC + IMM(0)) & ~0x3));
}

static RzAnalysisLiftedILOp op_callx0(XtensaContext *ctx) {
	return SEQ3(
		SETL("next", IREG(0)),
		SETG("a0", U32(nextPC)),
		JMP(VARL("next")));
}

static RzAnalysisLiftedILOp op_callx4(XtensaContext *ctx) {
	return f_call_window(ctx, 1, IREG(0));
}

static RzAnalysisLiftedILOp op_callx8(XtensaContext *ctx) {
	return f_call_window(ctx, 2, IREG(0));
}

static RzAnalysisLiftedILOp op_callx12(XtensaContext *ctx) {
	return f_call_window(ctx, 3, IREG(0));
}

/**
 * \brief Converts the register FR[s] * 2^t to an integer, with the saturation of the conversion instructions
 * \param is_unsigned The range is that of ut32 for positive values, but still that of st32 for negative ones
 */
static RzAnalysisLiftedILOp f_float_to_int(XtensaContext *ctx, RzFloatRMode rmode, bool is_unsigned) {
	const float limit = is_unsigned ? 0x1p32f : 0x1p31f;
	const ut32 max = is_unsigned ? UT32_MAX : ST32_MAX;
	// statusflags: VI
	return SEQ6(
		SETL("fs", FMUL(RZ_FLOAT_RMODE_RNE, FREG(1), F32((float)(1 << IMM(2))))),
		SETL("fres", FROUND(rmode, VARL("fs"))),
		SETL("high", OR(IS_FNAN(VARL("fs")), FGE(VARL("fres"), F32(limit)))),
		SETL("low", AND(INV(VARL("high")), FLT(VARL("fres"), F32(-0x1p31f)))),
		SETG(REGN(0),
			ITE(VARL("high"), U32(max),
				ITE(VARL("low"), U32(ST32_MIN), F2SINT(32, rmode, VARL("fs"))))),
		SETG("fsr",
			LOGOR(VARG("fsr"),
				ITE(OR(VARL("high"), VARL("low")), U32(FSR_V),
					ITE(FEQ(VARL("fs"), VARL("fres")), U32(0), U32(FSR_I))))));
}

static RzAnalysisLiftedILOp op_ceil_s(XtensaContext *ctx) {
	return f_float_to_int(ctx, RZ_FLOAT_RMODE_RTP, false);
}

static RzAnalysisLiftedILOp op_clamps(XtensaContext *ctx) {
	st32 high = (1 << IMM(2)) - 1;
	st32 low = -high - 1;
	return SEQ2(
		SETL("x", IREG(1)),
		SETG(REGN(0),
			ITE(SGT(VARL("x"), S32(high)), S32(high),
				ITE(SLT(VARL("x"), S32(low)), S32(low), VARL("x")))));
}

static const double const_s_tbl[16] = {
	.0,
	1.,
	2.,
	.5,
	0,
};

static RzAnalysisLiftedILOp op_const_s(XtensaContext *ctx) {
	return SETG(REGN(0), UNSIGNED(64, F2BV(F32(const_s_tbl[IMM(1)]))));
}

/**
 * \brief Sets the local variables of the instructions that begin a divide or square root sequence
 *
 * "fs" gets the bits of the register, normalized if it is denormal. The scale 2^24 is a power of 4, so it
 * does not change the result of narrowing the exponent range to 1.0 <= |x| < 4.0.
 * "odd" gets the lowest bit of the biased exponent: 1 if the narrowed value is below 2.0.
 */
static RzILOpEffect *f_narrow_exponent(XtensaContext *ctx) {
	return SEQ3(
		SETL("fs", UNSIGNED(32, IREG(1))),
		BRANCH(IS_ZERO(EXTRACT32(VARL("fs"), U32(23), U32(8))),
			SETL("fs", F2BV(FMUL(RZ_FLOAT_RMODE_RNE, FLOATV32(VARL("fs")), F32(0x1p24f)))),
			NOP()),
		SETL("odd", EXTRACT32(VARL("fs"), U32(23), U32(1))));
}

/**
 * \see p114 https://www.cadence.com/content/dam/cadence-www/global/en_US/documents/tools/silicon-solutions/compute-ip/isa-summary.pdf
 * \brief All single-precision and double-precision divide and reciprocal sequences start with a
 * table lookup approximation:
 *
 * The row in the table is determined by the first three mantissa bits after the hidden bit in the
 * divisor. If the divisor is a denormal, then it is normalized and the row in the table is
 * determined by the first three mantissa bits after the ’1’ at the beginning. Which entry in the
 * row is determined by the next four mantissa bits. The decimal number in the table is
 * converted to an 8-bit value, which determines the first eight bits of the first reciprocal
 * approximation, including the hidden bit. This process results in a worst case relative error of
 * 2**-7.485. The values in the table cover the range for a single exponent starting at just over a
 * power of two and going up to just under the next power of two.
 *
 * The entry i of the table is 2^16 / (2 * i + 257), rounded to the nearest, except for the last one, which is 129.
 */
static RzAnalysisLiftedILOp op_div0_s(XtensaContext *ctx) {
	return SEQ5(
		f_narrow_exponent(ctx),
		SETL("i", EXTRACT32(VARL("fs"), U32(16), U32(7))),
		SETL("q", DIV(ADD(VARL("i"), U32(0x10000 + 128)), ADD(SHIFTL0(VARL("i"), U32(1)), U32(257)))),
		SETL("q", ITE(EQ(VARL("i"), U32(127)), U32(129), VARL("q"))),
		SETG(REGN(0),
			UNSIGNED(64,
				LOGOR(LOGAND(VARL("fs"), U32(1U << 31)),
					LOGOR(SHIFTL0(ADD(VARL("odd"), U32(125)), U32(23)),
						SHIFTL0(LOGAND(VARL("q"), U32(0x7f)), U32(16)))))));
}

/**
 * \brief FR[r] + FR[s] * FR[t] without an intermediate rounding
 */
static RzILOpFloat *f_fused_madd(XtensaContext *ctx, RzILOpPure *rmode, bool negate) {
	return FMAD_DYN_RMODE(rmode, negate ? FNEG(FREG(1)) : FREG(1), FREG(2), FREG(0));
}

// statusflags: OUI
static RzAnalysisLiftedILOp op_divn_s(XtensaContext *ctx) {
	return SEQ3(
		SETL("fres", f_fused_madd(ctx, fcr_rmode(), false)),
		freg_set(REGN(0), VARL("fres")),
		fsr_update(FSR_O | FSR_U | FSR_I, "fres"));
}

static RzAnalysisLiftedILOp op_dsync(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_entry(XtensaContext *ctx) {
	RzILOpEffect *body = NOP();
	for (size_t i = 0; i < 4; ++i) {
		// The operation is undefined for registers after a3
		if (RZ_STR_EQ(REGN(0), xAR[i])) {
			rz_il_op_effect_free(body);
			body = BRANCH(window_is_disabled(),
				NOP(),
				SEQ4(
					SETL("sp", SUB(IREG(0), U32(IMM(1)))),
					SETG("windowbase", ADD(VARG("windowbase"), PS_field_get(PS_CALLINC))),
					SETG(REGN(0), VARL("sp")),
					SETG("windowstart",
						LOGOR(VARG("windowstart"), SHIFTL0(U32(1), VARG("windowbase"))))));
			break;
		}
	}
	return WindowCheck(ctx, PS_field_get(PS_CALLINC), body);
}

static RzAnalysisLiftedILOp op_esync(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_excw(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_extui(XtensaContext *ctx) {
	// The last operand is the number of bits, 1 to 16
	ut32 mask = (1U << IMM(3)) - 1;
	return SETG(REGN(0), LOGAND(SHIFTR0(IREG(1), U32(IMM(2))), U32(mask)));
}

static RzAnalysisLiftedILOp op_extw(XtensaContext *ctx) {
	return NOP();
}

/**
 * \brief Converts an integer to a float and divides it by 2^t, which is exact
 */
static RzAnalysisLiftedILOp f_int_to_float(XtensaContext *ctx, RzILOpFloat *f) {
	return SEQ3(
		SETL("fres", f),
		freg_set(REGN(0), FMUL(RZ_FLOAT_RMODE_RNE, VARL("fres"), F32(1.0f / (1 << IMM(2))))),
		fsr_update(FSR_I, "fres"));
}

// statusflags: I
static RzAnalysisLiftedILOp op_float_s(XtensaContext *ctx) {
	return f_int_to_float(ctx, SINT2F_DYN_RMODE(RZ_FLOAT_IEEE754_BIN_32, fcr_rmode(), IREG(1)));
}

static RzAnalysisLiftedILOp op_floor_s(XtensaContext *ctx) {
	return f_float_to_int(ctx, RZ_FLOAT_RMODE_RTN, false);
}

static RzAnalysisLiftedILOp op_isync(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_j(XtensaContext *ctx) {
	return JMP(U32(PC + IMM(0)));
}

static RzAnalysisLiftedILOp op_jx(XtensaContext *ctx) {
	return JMP(IREG(0));
}

static RzAnalysisLiftedILOp op_l8ui(XtensaContext *ctx) {
	return SETG(REGN(0), UNSIGNED(32, LOAD(IMEM(1))));
}

static RzAnalysisLiftedILOp op_l16si(XtensaContext *ctx) {
	return SETG(REGN(0),
		LET("mem16", LOADW(16, IMEM(1)),
			SEXTRACT32(UNSIGNED(32, VARLP("mem16")), U32(0), U32(16))));
}

static RzAnalysisLiftedILOp op_l16ui(XtensaContext *ctx) {
	return SETG(REGN(0),
		LET("mem16", LOADW(16, IMEM(1)),
			UNSIGNED(32, VARLP("mem16"))));
}

// FIXME: ring?
static RzAnalysisLiftedILOp op_l32e(XtensaContext *ctx) {
	return SETG(REGN(0), LOADW(32, ADD(IREG(1), U32(IMM(2)))));
}

static RzAnalysisLiftedILOp op_l32i(XtensaContext *ctx) {
	return SETG(REGN(0), LOADW(32, IMEM(1)));
}

static RzAnalysisLiftedILOp op_l32r(XtensaContext *ctx) {
	return SETG(REGN(0), LOADW(32, U32(L32R(1))));
}

static RzAnalysisLiftedILOp op_lddec(XtensaContext *ctx) {
	return SEQ3(
		SETL("vAddr", SUB(IREG(1), U32(4))),
		SETG(REGN(0), LOADW(32, VARL("vAddr"))),
		SETG(REGN(1), VARL("vAddr")));
}

static RzAnalysisLiftedILOp op_ldinc(XtensaContext *ctx) {
	return SEQ3(
		SETL("vAddr", ADD(IREG(1), U32(4))),
		SETG(REGN(0), LOADW(32, VARL("vAddr"))),
		SETG(REGN(1), VARL("vAddr")));
}

static RzAnalysisLiftedILOp op_loop(XtensaContext *ctx) {
	return SEQ3(
		SETG("lcount", SUB(IREG(0), U32(1))),
		SETG("lbeg", U32(nextPC)),
		SETG("lend", U32(PC + IMM(1))));
}

static RzAnalysisLiftedILOp op_loopgtz(XtensaContext *ctx) {
	return SEQ2(
		op_loop(ctx),
		BRANCH(SLE(IREG(0), S32(0)),
			JMP(U32(PC + IMM(1))), NOP()));
}

static RzAnalysisLiftedILOp op_loopnez(XtensaContext *ctx) {
	return SEQ2(
		op_loop(ctx),
		BRANCH(EQ(IREG(0), S32(0)),
			JMP(U32(PC + IMM(1))), NOP()));
}

static RzAnalysisLiftedILOp op_lsi(XtensaContext *ctx) {
	return SEQ3(
		SETL("vAddr", IMEM(1)),
		SETL("memVal", LOADW(32, VARL("vAddr"))),
		SETG(REGN(0), UNSIGNED(64, VARL("memVal"))));
}

static RzAnalysisLiftedILOp op_lsip(XtensaContext *ctx) {
	return SEQ4(
		SETL("vAddr", IREG(1)),
		SETL("memVal", LOADW(32, VARL("vAddr"))),
		SETG(REGN(0), UNSIGNED(64, VARL("memVal"))),
		SETG(REGN(1), ADD(VARL("vAddr"), U32(IMM(2)))));
}

static RzAnalysisLiftedILOp op_lsx(XtensaContext *ctx) {
	return SEQ3(
		SETL("vAddr", ADD(IREG(1), IREG(2))),
		SETL("memVal", LOADW(32, VARL("vAddr"))),
		SETG(REGN(0), UNSIGNED(64, VARL("memVal"))));
}

static RzAnalysisLiftedILOp op_lsxp(XtensaContext *ctx) {
	return SEQ4(
		SETL("vAddr", IREG(1)),
		SETL("memVal", LOADW(32, VARL("vAddr"))),
		SETG(REGN(0), UNSIGNED(64, VARL("memVal"))),
		SETG(REGN(1), ADD(VARL("vAddr"), IREG(2))));
}

// statusflags: VOUI
static RzAnalysisLiftedILOp op_madd_s(XtensaContext *ctx) {
	return SEQ3(
		SETL("fres", f_fused_madd(ctx, fcr_rmode(), false)),
		freg_set(REGN(0), VARL("fres")),
		fsr_update(FSR_V | FSR_O | FSR_U | FSR_I, "fres"));
}

/// Always rounds to the nearest and sets no flags
static RzAnalysisLiftedILOp op_maddn_s(XtensaContext *ctx) {
	return freg_set(REGN(0), f_fused_madd(ctx, U32(RZ_FLOAT_RMODE_RNE), false));
}

// statusflags: VOUI
static RzAnalysisLiftedILOp op_msub_s(XtensaContext *ctx) {
	return SEQ3(
		SETL("fres", f_fused_madd(ctx, fcr_rmode(), true)),
		freg_set(REGN(0), VARL("fres")),
		fsr_update(FSR_V | FSR_O | FSR_U | FSR_I, "fres"));
}

static RzAnalysisLiftedILOp op_max(XtensaContext *ctx) {
	return SETG(REGN(0), ITE(SLT(IREG(1), IREG(2)), IREG(2), IREG(1)));
}

static RzAnalysisLiftedILOp op_maxu(XtensaContext *ctx) {
	return SETG(REGN(0), ITE(ULT(IREG(1), IREG(2)), IREG(2), IREG(1)));
}

static RzAnalysisLiftedILOp op_min(XtensaContext *ctx) {
	return SETG(REGN(0), ITE(SGT(IREG(1), IREG(2)), IREG(2), IREG(1)));
}

static RzAnalysisLiftedILOp op_minu(XtensaContext *ctx) {
	return SETG(REGN(0), ITE(UGT(IREG(1), IREG(2)), IREG(2), IREG(1)));
}

static RzAnalysisLiftedILOp op_memw(XtensaContext *ctx) {
	return NOP();
}

// TODO: float
static RzAnalysisLiftedILOp op_mkdadj_s(XtensaContext *ctx) {
	return NOP();
}

// TODO: float
static RzAnalysisLiftedILOp op_mksadj_s(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_moveqz(XtensaContext *ctx) {
	return BRANCH(
		EQ(IREG(2), U32(0)),
		SETG(REGN(0), IREG(1)),
		NOP());
}

static RzAnalysisLiftedILOp op_movnez(XtensaContext *ctx) {
	return BRANCH(
		NE(IREG(2), U32(0)),
		SETG(REGN(0), IREG(1)),
		NOP());
}

/*
if Windowed Register Option & WindowStartWindowBase-0011..WindowBase-0001 = 03 then
    Exception (AllocaCause)
else
    AR[t] ← AR[s]
endif
*/
static RzAnalysisLiftedILOp op_movsp(XtensaContext *ctx) {
	return BRANCH(
		OR(window_is_started(-1), OR(window_is_started(-2), window_is_started(-3))),
		SETG(REGN(0), IREG(1)),
		NOP());
}

static RzAnalysisLiftedILOp op_movt(XtensaContext *ctx) {
	return BRANCH(
		IREG(2),
		SETG(REGN(0), IREG(1)),
		NOP());
}

static RzAnalysisLiftedILOp op_movf(XtensaContext *ctx) {
	return BRANCH(
		INV(IREG(2)),
		SETG(REGN(0), IREG(1)),
		NOP());
}

static RzAnalysisLiftedILOp op_movgez(XtensaContext *ctx) {
	return BRANCH(
		SGE(IREG(2), S32(0)),
		SETG(REGN(0), IREG(1)),
		NOP());
}

static RzAnalysisLiftedILOp op_mov(XtensaContext *ctx) {
	return SETG(REGN(0), IREG(1));
}

static RzAnalysisLiftedILOp op_movi(XtensaContext *ctx) {
	return SETG(REGN(0), U32(IMM(1)));
}

static RzAnalysisLiftedILOp op_movltz(XtensaContext *ctx) {
	return BRANCH(
		SLT(IREG(2), S32(0)),
		SETG(REGN(0), IREG(1)),
		NOP());
}

#define LO4(x)  EXTRACT32(x, U32(0), U32(4))
#define HI4(x)  EXTRACT32(x, U32(4), U32(4))
#define LO8(x)  EXTRACT32(x, U32(0), U32(8))
#define HI8(x)  EXTRACT32(x, U32(8), U32(8))
#define LO16(x) EXTRACT32(x, U32(0), U32(16))
#define HI16(x) EXTRACT32(x, U32(16), U32(16))

/**
 * \brief The halves of the operands of a MAC16 instruction
 *
 * Bit 0 is set for the high half of the first operand, bit 1 for that of the second.
 */
static ut8 RRR_half(XtensaContext *ctx) {
	rz_warn_if_fail(FORMAT == XTENSA_INSN_FORM_RRR);
	return ctx->insn->bytes[2] & 0x3;
}

/**
 * \brief The product of a MAC16 instruction, which has 64 bits
 * \param a, b Numbers of the operands
 */
static RzILOpPure *mac16_product(XtensaContext *ctx, unsigned a, unsigned b, bool is_unsigned) {
	ut8 half = RRR_half(ctx);
	RzILOpPure *x = UNSIGNED(16, half & 0x1 ? HI16(IREG(a)) : IREG(a));
	RzILOpPure *y = UNSIGNED(16, half & 0x2 ? HI16(IREG(b)) : IREG(b));
	return is_unsigned ? MUL(V64(x), V64(y)) : MUL(SIGNED(64, x), SIGNED(64, y));
}

/**
 * \brief Sets the accumulator, which has 40 bits
 *
 * acchi has the upper 8 bits, and like RSR.ACCHI their sign in the others.
 */
static RzAnalysisLiftedILOp ACC_set(RzILOpPure *v) {
	return SEQ3(
		SETL("acc", v),
		SETG("acclo", UNSIGNED(32, VARL("acc"))),
		SETG("acchi", SIGNED(32, UNSIGNED(8, SHIFTR0(VARL("acc"), U32(32))))));
}

static RzILOpPure *ACC_val(void) {
	return APPEND(VARG("acchi"), VARG("acclo"));
}

static RzAnalysisLiftedILOp op_mul_aa(XtensaContext *ctx) {
	return ACC_set(mac16_product(ctx, 0, 1, false));
}

static RzAnalysisLiftedILOp op_mula_aa(XtensaContext *ctx) {
	return ACC_set(ADD(ACC_val(), mac16_product(ctx, 0, 1, false)));
}

static RzAnalysisLiftedILOp op_mula_da_lddec(XtensaContext *ctx) {
	return SEQ2(
		ACC_set(ADD(ACC_val(), mac16_product(ctx, 2, 3, false))),
		op_lddec(ctx));
}

static RzAnalysisLiftedILOp op_mula_da_ldinc(XtensaContext *ctx) {
	return SEQ2(
		ACC_set(ADD(ACC_val(), mac16_product(ctx, 2, 3, false))),
		op_ldinc(ctx));
}

// statusflags: VOUI
static RzAnalysisLiftedILOp op_mul_s(XtensaContext *ctx) {
	return f_float_op2(ctx, rz_il_op_new_fmul_dyn_rmode, FSR_V | FSR_O | FSR_U | FSR_I);
}

static RzAnalysisLiftedILOp op_mul16s(XtensaContext *ctx) {
	return SEQ3(
		SETL("ars", SEXTRACT32(IREG(1), U32(0), U32(16))),
		SETL("art", SEXTRACT32(IREG(2), U32(0), U32(16))),
		SETG(REGN(0), MUL(VARL("ars"), VARL("art"))));
}

static RzAnalysisLiftedILOp op_mul16u(XtensaContext *ctx) {
	return SEQ3(
		SETL("ars", LO16(IREG(1))),
		SETL("art", LO16(IREG(2))),
		SETG(REGN(0), MUL(VARL("ars"), VARL("art"))));
}

static RzAnalysisLiftedILOp op_mull(XtensaContext *ctx) {
	return SEQ3(
		SETL("ars", UNSIGNED(64, IREG(1))),
		SETL("art", UNSIGNED(64, IREG(2))),
		SETG(REGN(0), UNSIGNED(32, MUL(VARL("ars"), VARL("art")))));
}

static RzAnalysisLiftedILOp op_muls_aa(XtensaContext *ctx) {
	return ACC_set(SUB(ACC_val(), mac16_product(ctx, 0, 1, false)));
}

static RzAnalysisLiftedILOp op_mulsh(XtensaContext *ctx) {
	return SEQ4(
		SETL("ars", SIGNED(64, IREG(1))),
		SETL("art", SIGNED(64, IREG(2))),
		SETL("tp", MUL(VARL("ars"), VARL("art"))),
		SETG(REGN(0), UNSIGNED(32, SHIFTR0(VARL("tp"), U32(32)))));
}

static RzAnalysisLiftedILOp op_muluh(XtensaContext *ctx) {
	return SEQ4(
		SETL("ars", UNSIGNED(64, IREG(1))),
		SETL("art", UNSIGNED(64, IREG(2))),
		SETL("tp", MUL(VARL("ars"), VARL("art"))),
		SETG(REGN(0), UNSIGNED(32, SHIFTR0(VARL("tp"), U32(32)))));
}

static RzAnalysisLiftedILOp op_neg(XtensaContext *ctx) {
	return SETG(REGN(0), NEG(IREG(1)));
}

static RzAnalysisLiftedILOp op_neg_s(XtensaContext *ctx) {
	return freg_set(REGN(0), FNEG(FREG(1)));
}

static RzAnalysisLiftedILOp op_nexp01_s(XtensaContext *ctx) {
	return SEQ3(
		f_narrow_exponent(ctx),
		SETL("rs31", LOGXOR(LOGAND(VARL("fs"), U32(1U << 31)), U32(1U << 31))),
		SETG(REGN(0),
			UNSIGNED(64,
				LOGOR(VARL("rs31"),
					LOGOR(SHIFTL0(SUB(U32(128), VARL("odd")), U32(23)),
						EXTRACT32(VARL("fs"), U32(0), U32(23)))))));
}

static RzAnalysisLiftedILOp op_nop(XtensaContext *ctx) {
	return NOP();
}

/**
 * \brief The number of leading zeros of the local variable "ars"
 */
static RzILOpPure *f_leading_zeros(void) {
	RzILOpPure *bits =
		LET("t1", ITE(VARLP("b2"), LO4(VARLP("t2")), HI4(VARLP("t2"))),
			LET("b1", IS_ZERO(EXTRACT32(VARLP("t1"), U32(2), U32(2))),
				LET("b0", IS_ZERO(ITE(VARLP("b1"), EXTRACT32(VARLP("t1"), U32(1), U32(1)), EXTRACT32(VARLP("t1"), U32(3), U32(1)))),
					LOGOR(SHIFTL0(B2U32(VARLP("b4")), U32(4)),
						LOGOR(SHIFTL0(B2U32(VARLP("b3")), U32(3)),
							LOGOR(SHIFTL0(B2U32(VARLP("b2")), U32(2)),
								LOGOR(SHIFTL0(B2U32(VARLP("b1")), U32(1)),
									B2U32(VARLP("b0")))))))));
	return ITE(IS_ZERO(VARL("ars")), U32(32),
		LET("b4", IS_ZERO(HI16(VARL("ars"))),
			LET("t3", ITE(VARLP("b4"), LO16(VARL("ars")), HI16(VARL("ars"))),
				LET("b3", IS_ZERO(HI8(VARLP("t3"))),
					LET("t2", ITE(VARLP("b3"), LO8(VARLP("t3")), HI8(VARLP("t3"))),
						LET("b2", IS_ZERO(HI4(VARLP("t2"))),
							bits))))));
}

static RzAnalysisLiftedILOp op_nsa(XtensaContext *ctx) {
	// The bits which are equal to the sign become leading zeros, and the sign itself is one of them
	return SEQ2(
		SETL("ars", LOGXOR(IREG(1), SHIFTRA(IREG(1), U32(31)))),
		SETG(REGN(0), SUB(f_leading_zeros(), U32(1))));
}

static RzAnalysisLiftedILOp op_nsau(XtensaContext *ctx) {
	return SEQ2(
		SETL("ars", IREG(1)),
		SETG(REGN(0), f_leading_zeros()));
}

/// Whether the local variable \p name, a float, is a signaling NaN
static RzILOpBool *is_snan(const char *name) {
	return AND(IS_FNAN(VARL(name)), IS_ZERO(LOGAND(F2BV(VARL(name)), U32(1 << 22))));
}

/**
 * \param f The result for other operands, false if NULL
 * \param unordered The result if one of the operands is a NaN
 * \param quiet Whether only signaling NaNs are invalid
 */
static RzAnalysisLiftedILOp f_float_compare(XtensaContext *ctx, fn_op2 f, bool unordered, bool quiet) {
	return SEQ5(
		SETL("fs", FREG(1)),
		SETL("ft", FREG(2)),
		SETL("un", OR(IS_FNAN(VARL("fs")), IS_FNAN(VARL("ft")))),
		SETG(REGN(0),
			ITE(VARL("un"), unordered ? IL_TRUE : IL_FALSE,
				f ? f(VARL("fs"), VARL("ft")) : IL_FALSE)),
		SETG("fsr",
			LOGOR(VARG("fsr"),
				ITE(quiet ? OR(is_snan("fs"), is_snan("ft")) : VARL("un"), U32(FSR_V), U32(0)))));
}

// statusflags: V
static RzAnalysisLiftedILOp op_oeq_s(XtensaContext *ctx) {
	return f_float_compare(ctx, rz_il_op_new_feq, false, true);
}

// statusflags: V
static RzAnalysisLiftedILOp op_ole_s(XtensaContext *ctx) {
	return f_float_compare(ctx, rz_il_op_new_fle, false, false);
}

// statusflags: V
static RzAnalysisLiftedILOp op_olt_s(XtensaContext *ctx) {
	return f_float_compare(ctx, rz_il_op_new_flt, false, false);
}

static RzAnalysisLiftedILOp op_or(XtensaContext *ctx) {
	return SETG(REGN(0), LOGOR(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_orb(XtensaContext *ctx) {
	return SETG(REGN(0), OR(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_orbc(XtensaContext *ctx) {
	return SETG(REGN(0), OR(IREG(1), INV(IREG(2))));
}

static RzAnalysisLiftedILOp op_quos(XtensaContext *ctx) {
	return SETG(REGN(0), SDIV(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_quou(XtensaContext *ctx) {
	return SETG(REGN(0), DIV(IREG(1), IREG(2)));
}

// TODO: see Divide and Square Root Sequences
static RzAnalysisLiftedILOp op_recip0_s(XtensaContext *ctx) {
	return NOP();
}

/// The remainder has the sign of the dividend
static RzAnalysisLiftedILOp op_rems(XtensaContext *ctx) {
	return SEQ3(
		SETL("ars", IREG(1)),
		SETL("art", IREG(2)),
		SETG(REGN(0), SUB(VARL("ars"), MUL(SDIV(VARL("ars"), VARL("art")), VARL("art")))));
}

static RzAnalysisLiftedILOp op_remu(XtensaContext *ctx) {
	return SETG(REGN(0), MOD(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_ret(XtensaContext *ctx) {
	return JMP(VARG("a0"));
}

/*
n ← AR[0]31..30
nextPC ← PC31..30ǁAR[0]29..0
owb ← WindowBase
m ← if WindowStartWindowBase-4’b0001 then 2’b01
    elsif WindowStartWindowBase-4’b0010 then 2’b10
    elsif WindowStartWindowBase-4’b0011 then 2’b11
    else 2’b00
if n=2’b00 | (m≠2’b00 & m≠n) | PS.WOE=0 | PS.EXCM=1 then
    -- undefined operation
    -- may raise illegal instruction exception
else
    if WindowStartWindowBase − (02ǁn) ≠ 0 then
	WindowStartowb ← 0
    else
	-- Underflow exception
	PS.EXCM ← 1
	EPC[1] ← PC
	PS.OWB ← owb
	nextPC ← if n = 2'b01 then WindowUnderflow4
		  else if n = 2'b10 then WindowUnderflow8
		  else WindowUnderflow12
	endif
	WindowBase ← WindowBase − (02ǁn)
	PS.CALLINC ← n -- in some implementations
    endif
*/
static RzAnalysisLiftedILOp op_retw(XtensaContext *ctx) {
	RzILOpBool *undefined = OR(IS_ZERO(VARL("n")),
		OR(AND(NON_ZERO(VARL("m")), NE(VARL("m"), VARL("n"))), window_is_disabled()));
	RzILOpEffect *underflow = SEQ4(
		PS_field_set(PS_EXCM, U32(1)),
		SETG("epc1", U32(PC)),
		PS_field_set(PS_OWB, VARL("owb")),
		SETL("nextPC",
			ITE(EQ(VARL("n"), U32(1)), VARG("windowunderflow4"),
				ITE(EQ(VARL("n"), U32(2)), VARG("windowunderflow8"),
					VARG("windowunderflow12")))));
	// windowbase has its new value when the window of the caller is checked
	RzILOpEffect *ret = SEQ4(
		SETG("windowbase", SUB(VARG("windowbase"), VARL("n"))),
		BRANCH(window_is_started(0),
			SETG("windowstart", LOGAND(VARG("windowstart"), LOGNOT(SHIFTL0(U32(1), VARL("owb"))))),
			underflow),
		PS_field_set(PS_CALLINC, VARL("n")),
		JMP(VARL("nextPC")));
	return SEQ5(
		SETL("n", EXTRACT32(VARG("a0"), U32(30), U32(2))),
		SETL("nextPC", LOGOR(U32(PC & (0x3U << 30)), LOGAND(VARG("a0"), U32(0x3fffffff)))),
		SETL("owb", VARG("windowbase")),
		SETL("m",
			ITE(window_is_started(-1), U32(1),
				ITE(window_is_started(-2), U32(2),
					ITE(window_is_started(-3), U32(3),
						U32(0))))),
		// Undefined operation, may raise illegal instruction exception
		BRANCH(undefined, NOP(), ret));
}

static RzAnalysisLiftedILOp op_rfde(XtensaContext *ctx) {
	return JMP(ITE(VARG("ndepc"), VARG("depc"), IEPC(1)));
}

static RzAnalysisLiftedILOp op_rfe(XtensaContext *ctx) {
	return SEQ2(
		PS_EXCM_CLEAR,
		JMP(IEPC(1)));
}

static RzAnalysisLiftedILOp op_rfi(XtensaContext *ctx) {
	ut64 level = IMM(0);
	if (level == 0 || level >= RZ_ARRAY_SIZE(epc_tbl)) {
		return NULL;
	}
	return SEQ2(
		SETG("ps", IEPS(level)),
		JMP(IEPC(level)));
}

static RzAnalysisLiftedILOp op_rfr(XtensaContext *ctx) {
	return SETG(REGN(0), UNSIGNED(32, IREG(1)));
}

static RzAnalysisLiftedILOp op_rfwo(XtensaContext *ctx) {
	return SEQ4(
		PS_EXCM_CLEAR,
		SETG("windowstart",
			DEPOSIT32(VARG("windowstart"), VARG("windowbase"), U32(1),
				U32(0))),
		SETG("windowbase", PS_field_get(PS_OWB)),
		JMP(IEPC(1)));
}

static RzAnalysisLiftedILOp op_rfwu(XtensaContext *ctx) {
	return SEQ4(
		PS_EXCM_CLEAR,
		SETG("windowstart",
			DEPOSIT32(VARG("windowstart"), VARG("windowbase"), U32(1),
				U32(1))),
		SETG("windowbase", PS_field_get(PS_OWB)),
		JMP(IEPC(1)));
}

/**
 * Under the Windowed Register Option, ROTW adds a constant to WindowBase, thereby moving
 * the current window into the register file. ROTW is intended for use in exception handlers and
 * context switch code.
 * ROTW is a privileged instruction.
 */
static RzAnalysisLiftedILOp op_rotw(XtensaContext *ctx) {
	// WindowBase ¬ WindowBase + imm4, which is signed
	st32 imm4 = IMM(0) & 0x7;
	if (IMM(0) & 0x8) {
		imm4 -= 0x8;
	}
	return SETG("windowbase", ADD(VARG("windowbase"), S32(imm4)));
}

static RzAnalysisLiftedILOp op_round_s(XtensaContext *ctx) {
	return f_float_to_int(ctx, RZ_FLOAT_RMODE_RNE, false);
}

static RzAnalysisLiftedILOp op_rsil(XtensaContext *ctx) {
	return SEQ2(SETG(REGN(0), VARG("ps")),
		PS_field_set(PS_INTLEVEL, U32(IMM(1))));
}

// FIXME: statusflags: VZI  + reciprocal_square_root_approximation
static RzAnalysisLiftedILOp op_rsqrt0_s(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_rsr(XtensaContext *ctx) {
	return SETG(REGN(0), IREG(1));
}

static RzAnalysisLiftedILOp op_rsync(XtensaContext *ctx) {
	return NOP();
}

#define RUR_IMPL(S) \
	static RzAnalysisLiftedILOp op_rur_##S(XtensaContext *ctx) { \
		return SETG(REGN(0), VARG(#S)); \
	}
#define RUR_AE_IMPL(S) \
	static RzAnalysisLiftedILOp op_rur_ae_##S(XtensaContext *ctx) { \
		return SETG(REGN(0), VARG(#S)); \
	}

RUR_IMPL(accx_0);
RUR_IMPL(accx_1);
RUR_AE_IMPL(bithead);
RUR_AE_IMPL(bitptr);
RUR_AE_IMPL(bitsused);
RUR_AE_IMPL(cbegin0);
RUR_AE_IMPL(cend0);
RUR_AE_IMPL(cwrap);
RUR_AE_IMPL(cw_sd_no);
RUR_AE_IMPL(first_ts);
RUR_AE_IMPL(nextoffset);
RUR_AE_IMPL(overflow);
RUR_AE_IMPL(ovf_sar);
RUR_AE_IMPL(sar);
RUR_AE_IMPL(searchdone);
RUR_AE_IMPL(tablesize);
RUR_AE_IMPL(ts_fts_bu_bp);
RUR_IMPL(fft_bit_width);
RUR_IMPL(gpio_out);
RUR_IMPL(qacc_h_0);
RUR_IMPL(qacc_h_1);
RUR_IMPL(qacc_h_2);
RUR_IMPL(qacc_h_3);
RUR_IMPL(qacc_h_4);
RUR_IMPL(qacc_l_0);
RUR_IMPL(qacc_l_1);
RUR_IMPL(qacc_l_2);
RUR_IMPL(qacc_l_3);
RUR_IMPL(qacc_l_4);
RUR_IMPL(sar_byte);
RUR_IMPL(ua_state_0);
RUR_IMPL(ua_state_1);
RUR_IMPL(ua_state_2);
RUR_IMPL(ua_state_3);

static RzAnalysisLiftedILOp op_s16i(XtensaContext *ctx) {
	return SEQ2(
		SETL("vAddr", IMEM(1)),
		STOREW(VARL("vAddr"), UNSIGNED(16, IREG(0))));
}

static RzAnalysisLiftedILOp op_s32c1i(XtensaContext *ctx) {
	return SEQ4(
		SETL("vAddr", IMEM(1)),
		SETL("mem", LOADW(32, VARL("vAddr"))),
		BRANCH(EQ(VARL("mem"), VARG("scompare1")),
			STOREW(VARL("vAddr"), IREG(0)),
			NOP()),
		SETG(REGN(0), VARL("mem")));
}

// FIXME: ring
static RzAnalysisLiftedILOp op_s32e(XtensaContext *ctx) {
	return SEQ2(
		SETL("vAddr", ADD(IREG(1), S32(IMM(2)))),
		STOREW(VARL("vAddr"), IREG(0)));
}

static RzAnalysisLiftedILOp op_s32i(XtensaContext *ctx) {
	return SEQ2(
		SETL("vAddr", IMEM(1)),
		STOREW(VARL("vAddr"), IREG(0)));
}

static RzAnalysisLiftedILOp op_s8i(XtensaContext *ctx) {
	return SEQ2(
		SETL("vAddr", IMEM(1)),
		STORE(VARL("vAddr"), UNSIGNED(8, IREG(0))));
}

static RzAnalysisLiftedILOp op_sext(XtensaContext *ctx) {
	// The last operand is the position of the sign bit
	return SETG(REGN(0), SEXTRACT32(IREG(1), U32(0), U32(IMM(2) + 1)));
}

static RzAnalysisLiftedILOp op_simcall(XtensaContext *ctx) {
	return NOP();
}

/// SAR has 6 bits, 32 is a valid shift amount
#define SAR_val EXTRACT32(VARG("sar"), U32(0), U32(6))

static RzAnalysisLiftedILOp op_sll(XtensaContext *ctx) {
	// SAR is 32 minus the number of bits
	return SEQ2(
		SETL("sa", SUB(U32(32), SAR_val)),
		SETG(REGN(0), SHIFTL0(IREG(1), VARL("sa"))));
}

static RzAnalysisLiftedILOp op_slli(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", U32(IMM(2))),
		SETG(REGN(0), SHIFTL0(IREG(1), VARL("sa"))));
}

// TODO: see Divide and Square Root Sequences on page 110.
static RzAnalysisLiftedILOp op_sqrt0_s(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_sra(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", SAR_val),
		SETG(REGN(0), SHIFTRA(IREG(1), VARL("sa"))));
}

static RzAnalysisLiftedILOp op_srai(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", U32(IMM(2))),
		SETG(REGN(0), SHIFTRA(IREG(1), VARL("sa"))));
}

static RzAnalysisLiftedILOp op_src(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", SAR_val),
		SETG(REGN(0), UNSIGNED(32, SHIFTR0(APPEND(IREG(1), IREG(2)), VARL("sa")))));
}

static RzAnalysisLiftedILOp op_srl(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", SAR_val),
		SETG(REGN(0), SHIFTR0(IREG(1), VARL("sa"))));
}

static RzAnalysisLiftedILOp op_srli(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", U32(IMM(2))),
		SETG(REGN(0), SHIFTR0(IREG(1), VARL("sa"))));
}

static RzAnalysisLiftedILOp op_ssa8l(XtensaContext *ctx) {
	return SETG("sar", SHIFTL0(EXTRACT32(IREG(0), U32(0), U32(2)), U32(3)));
}

static RzAnalysisLiftedILOp op_ssai(XtensaContext *ctx) {
	return SETG("sar", U32(IMM(0)));
}

static RzAnalysisLiftedILOp op_ssi(XtensaContext *ctx) {
	return SEQ2(
		SETL("vAddr", IMEM(1)),
		STOREW(VARL("vAddr"), UNSIGNED(32, IREG(0))));
}

static RzAnalysisLiftedILOp op_ssip(XtensaContext *ctx) {
	return SEQ3(
		SETL("vAddr", IREG(1)),
		STOREW(VARL("vAddr"), V32(IREG(0))),
		SETG(REGN(1), ADD(VARL("vAddr"), U32(IMM(2)))));
}

static RzAnalysisLiftedILOp op_ssl(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", UNSIGNED(5, IREG(0))),
		SETG("sar", SUB(U32(32), V32(VARL("sa")))));
}

static RzAnalysisLiftedILOp op_ssr(XtensaContext *ctx) {
	return SEQ2(
		SETL("sa", UNSIGNED(5, IREG(0))),
		SETG("sar", V32(VARL("sa"))));
}

static RzAnalysisLiftedILOp op_ssx(XtensaContext *ctx) {
	return SEQ2(
		SETL("vAddr", ADD(IREG(1), IREG(2))),
		STOREW(VARL("vAddr"), V32(IREG(0))));
}

static RzAnalysisLiftedILOp op_ssxp(XtensaContext *ctx) {
	return SEQ3(
		SETL("vAddr", IREG(1)),
		STOREW(VARL("vAddr"), V32(IREG(0))),
		SETG(REGN(1), ADD(VARL("vAddr"), IREG(2))));
}

static RzAnalysisLiftedILOp op_sub(XtensaContext *ctx) {
	return SETG(REGN(0), SUB(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_subx2(XtensaContext *ctx) {
	return SETG(REGN(0), SUB(SHIFTL0(IREG(1), U32(1)), IREG(2)));
}

static RzAnalysisLiftedILOp op_subx4(XtensaContext *ctx) {
	return SETG(REGN(0), SUB(SHIFTL0(IREG(1), U32(2)), IREG(2)));
}

static RzAnalysisLiftedILOp op_subx8(XtensaContext *ctx) {
	return SETG(REGN(0), SUB(SHIFTL0(IREG(1), U32(3)), IREG(2)));
}

// statusflags: VOI
static RzAnalysisLiftedILOp op_sub_s(XtensaContext *ctx) {
	return f_float_op2(ctx, rz_il_op_new_fsub_dyn_rmode, FSR_V | FSR_O | FSR_I);
}

static RzAnalysisLiftedILOp op_syscall(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_trunc_s(XtensaContext *ctx) {
	return f_float_to_int(ctx, RZ_FLOAT_RMODE_RTZ, false);
}

// statusflags: V
static RzAnalysisLiftedILOp op_ueq_s(XtensaContext *ctx) {
	return f_float_compare(ctx, rz_il_op_new_feq, true, true);
}

// statusflags: I
static RzAnalysisLiftedILOp op_ufloat_s(XtensaContext *ctx) {
	return f_int_to_float(ctx, INT2F_DYN_RMODE(RZ_FLOAT_IEEE754_BIN_32, fcr_rmode(), IREG(1)));
}

// statusflags: V
static RzAnalysisLiftedILOp op_ule_s(XtensaContext *ctx) {
	return f_float_compare(ctx, rz_il_op_new_fle, true, true);
}

// statusflags: V
static RzAnalysisLiftedILOp op_ult_s(XtensaContext *ctx) {
	return f_float_compare(ctx, rz_il_op_new_flt, true, true);
}

static RzAnalysisLiftedILOp op_umul_aa(XtensaContext *ctx) {
	return ACC_set(mac16_product(ctx, 0, 1, true));
}

// statusflags: V
static RzAnalysisLiftedILOp op_un_s(XtensaContext *ctx) {
	return f_float_compare(ctx, NULL, true, true);
}

static RzAnalysisLiftedILOp op_utrunc_s(XtensaContext *ctx) {
	return f_float_to_int(ctx, RZ_FLOAT_RMODE_RTZ, true);
}

// TODO: interrupt
static RzAnalysisLiftedILOp op_waiti(XtensaContext *ctx) {
	return NOP();
}

// TODO: datatlb
static RzAnalysisLiftedILOp op_wdtlb(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_wer(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_wfr(XtensaContext *ctx) {
	return SETG(REGN(0), V64(IREG(1)));
}

// TODO: datatlb
static RzAnalysisLiftedILOp op_witlb(XtensaContext *ctx) {
	return NOP();
}

static RzAnalysisLiftedILOp op_wsr(XtensaContext *ctx) {
	if (ctx->insn->detail->xtensa.op_count < 2) {
		// Capstone has no operands for intset
		return NULL;
	}
	return SETG(REGN(1), IREG(0));
}

#define WUR_IMPL(S) \
	static RzAnalysisLiftedILOp op_wur_##S(XtensaContext *ctx) { \
		return SETG(#S, IREG(0)); \
	}
#define WUR_AE_IMPL(S) \
	static RzAnalysisLiftedILOp op_wur_ae_##S(XtensaContext *ctx) { \
		return SETG(#S, IREG(0)); \
	}

WUR_IMPL(accx_0);
WUR_IMPL(accx_1);
WUR_AE_IMPL(bithead);
WUR_AE_IMPL(bitptr);
WUR_AE_IMPL(bitsused);
WUR_AE_IMPL(cbegin0);
WUR_AE_IMPL(cend0);
WUR_AE_IMPL(cwrap);
WUR_AE_IMPL(cw_sd_no);
WUR_AE_IMPL(first_ts);
WUR_AE_IMPL(nextoffset);
WUR_AE_IMPL(overflow);
WUR_AE_IMPL(ovf_sar);
WUR_AE_IMPL(sar);
WUR_AE_IMPL(searchdone);
WUR_AE_IMPL(tablesize);
WUR_AE_IMPL(ts_fts_bu_bp);
WUR_IMPL(fcr);
WUR_IMPL(fft_bit_width);
WUR_IMPL(fsr);
WUR_IMPL(gpio_out);
WUR_IMPL(qacc_h_0);
WUR_IMPL(qacc_h_1);
WUR_IMPL(qacc_h_2);
WUR_IMPL(qacc_h_3);
WUR_IMPL(qacc_h_4);
WUR_IMPL(qacc_l_0);
WUR_IMPL(qacc_l_1);
WUR_IMPL(qacc_l_2);
WUR_IMPL(qacc_l_3);
WUR_IMPL(qacc_l_4);
WUR_IMPL(sar_byte);
WUR_IMPL(ua_state_0);
WUR_IMPL(ua_state_1);
WUR_IMPL(ua_state_2);
WUR_IMPL(ua_state_3);

static RzAnalysisLiftedILOp op_xor(XtensaContext *ctx) {
	return SETG(REGN(0), LOGXOR(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_xorb(XtensaContext *ctx) {
	return SETG(REGN(0), XOR(IREG(1), IREG(2)));
}

static RzAnalysisLiftedILOp op_xsr(XtensaContext *ctx) {
	return SEQ3(
		SETL("t0", IREG(0)),
		SETG(REGN(0), IREG(1)),
		SETG(REGN(1), VARL("t0")));
}

#include <rz_il/rz_il_opbuilder_end.h>

static const fn_analyze_op_il fn_tbl[] = {
	[XTENSA_INS_ABS] = op_abs,
	[XTENSA_INS_ABS_S] = op_abs_s,
	[XTENSA_INS_ADD] = op_add,
	[XTENSA_INS_ADD_N] = op_add,
	[XTENSA_INS_ADD_S] = op_add_s,
	[XTENSA_INS_ADDEXP_S] = op_addexp_s,
	[XTENSA_INS_ADDEXPM_S] = op_addexpm_s,
	[XTENSA_INS_ADDI] = op_addi,
	[XTENSA_INS_ADDI_N] = op_addi,
	[XTENSA_INS_ADDMI] = op_addi,
	[XTENSA_INS_ADDX2] = op_addx2,
	[XTENSA_INS_ADDX4] = op_addx4,
	[XTENSA_INS_ADDX8] = op_addx8,
	[XTENSA_INS_ALL4] = op_all4,
	[XTENSA_INS_ALL8] = op_all8,
	[XTENSA_INS_AND] = op_and,
	[XTENSA_INS_ANDB] = op_andb,
	[XTENSA_INS_ANDBC] = op_andbc,
	[XTENSA_INS_ANY4] = op_any4,
	[XTENSA_INS_ANY8] = op_any8,
	[XTENSA_INS_BALL] = op_ball,
	[XTENSA_INS_BNALL] = op_bnall,
	[XTENSA_INS_BANY] = op_bany,
	[XTENSA_INS_BNONE] = op_bnone,
	[XTENSA_INS_BBC] = op_bbc,
	[XTENSA_INS_BBS] = op_bbs,
	[XTENSA_INS_BBCI] = op_bbci,
	[XTENSA_INS_BBSI] = op_bbsi,
	[XTENSA_INS_BEQ] = op_beq,
	[XTENSA_INS_BNE] = op_bne,
	[XTENSA_INS_BEQI] = op_beqi,
	[XTENSA_INS_BNEI] = op_bnei,
	[XTENSA_INS_BEQZ] = op_beqz,
	[XTENSA_INS_BNEZ] = op_bnez,
	[XTENSA_INS_BF] = op_bf,
	[XTENSA_INS_BT] = op_bt,
	[XTENSA_INS_BGE] = op_bge,
	[XTENSA_INS_BLT] = op_blt,
	[XTENSA_INS_BGEI] = op_bgei,
	[XTENSA_INS_BLTI] = op_blti,
	[XTENSA_INS_BGEU] = op_bgeu,
	[XTENSA_INS_BLTU] = op_bltu,
	[XTENSA_INS_BGEUI] = op_bgeui,
	[XTENSA_INS_BLTUI] = op_bltui,
	[XTENSA_INS_BGEZ] = op_bgez,
	[XTENSA_INS_BLTZ] = op_bltz,
	[XTENSA_INS_BREAK] = op_break,
	[XTENSA_INS_BREAK_N] = op_break,
	[XTENSA_INS_CALL0] = op_call0,
	[XTENSA_INS_CALL4] = op_call4,
	[XTENSA_INS_CALL8] = op_call8,
	[XTENSA_INS_CALL12] = op_call12,
	[XTENSA_INS_CALLX0] = op_callx0,
	[XTENSA_INS_CALLX4] = op_callx4,
	[XTENSA_INS_CALLX8] = op_callx8,
	[XTENSA_INS_CALLX12] = op_callx12,
	[XTENSA_INS_CEIL_S] = op_ceil_s,
	[XTENSA_INS_CLAMPS] = op_clamps,
	[XTENSA_INS_CONST_S] = op_const_s,
	[XTENSA_INS_DIV0_S] = op_div0_s,
	[XTENSA_INS_DIVN_S] = op_divn_s,
	[XTENSA_INS_DSYNC] = op_dsync,
	[XTENSA_INS_ENTRY] = op_entry,
	[XTENSA_INS_ESYNC] = op_esync,
	[XTENSA_INS_EXCW] = op_excw,
	[XTENSA_INS_EXTUI] = op_extui,
	[XTENSA_INS_EXTW] = op_extw,
	[XTENSA_INS_FLOAT_S] = op_float_s,
	[XTENSA_INS_FLOOR_S] = op_floor_s,
	[XTENSA_INS_ISYNC] = op_isync,
	[XTENSA_INS_J] = op_j,
	[XTENSA_INS_JX] = op_jx,
	[XTENSA_INS_L8UI] = op_l8ui,
	[XTENSA_INS_L16SI] = op_l16si,
	[XTENSA_INS_L16UI] = op_l16ui,
	[XTENSA_INS_L32E] = op_l32e,
	[XTENSA_INS_L32I] = op_l32i,
	[XTENSA_INS_L32I_N] = op_l32i,
	[XTENSA_INS_L32R] = op_l32r,
	[XTENSA_INS_LDDEC] = op_lddec,
	[XTENSA_INS_LDINC] = op_ldinc,
	[XTENSA_INS_LOOP] = op_loop,
	[XTENSA_INS_LOOPGTZ] = op_loopgtz,
	[XTENSA_INS_LOOPNEZ] = op_loopnez,
	[XTENSA_INS_LSI] = op_lsi,
	[XTENSA_INS_LSIP] = op_lsip,
	[XTENSA_INS_LSX] = op_lsx,
	[XTENSA_INS_LSXP] = op_lsxp,
	[XTENSA_INS_MADD_S] = op_madd_s,
	[XTENSA_INS_MADDN_S] = op_maddn_s,
	[XTENSA_INS_MAX] = op_max,
	[XTENSA_INS_MAXU] = op_maxu,
	[XTENSA_INS_MEMW] = op_memw,
	[XTENSA_INS_MIN] = op_min,
	[XTENSA_INS_MINU] = op_minu,
	[XTENSA_INS_MKDADJ_S] = op_mkdadj_s,
	[XTENSA_INS_MKSADJ_S] = op_mksadj_s,
	[XTENSA_INS_MOV_N] = op_mov,
	[XTENSA_INS_MOV_S] = op_mov,
	[XTENSA_INS_MOVEQZ] = op_moveqz,
	[XTENSA_INS_MOVEQZ_S] = op_moveqz,
	[XTENSA_INS_MOVF] = op_movf,
	[XTENSA_INS_MOVF_S] = op_movf,
	[XTENSA_INS_MOVGEZ] = op_movgez,
	[XTENSA_INS_MOVGEZ_S] = op_movgez,
	[XTENSA_INS_MOVI] = op_movi,
	[XTENSA_INS_MOVI_N] = op_movi,
	[XTENSA_INS_MOVLTZ] = op_movltz,
	[XTENSA_INS_MOVLTZ_S] = op_movltz,
	[XTENSA_INS_MOVNEZ] = op_movnez,
	[XTENSA_INS_MOVNEZ_S] = op_movnez,
	[XTENSA_INS_MOVSP] = op_movsp,
	[XTENSA_INS_MOVT] = op_movt,
	[XTENSA_INS_MOVT_S] = op_movt,
	[XTENSA_INS_MSUB_S] = op_msub_s,
	[XTENSA_INS_MUL_AA_LL] = op_mul_aa,
	[XTENSA_INS_MUL_AA_LH] = op_mul_aa,
	[XTENSA_INS_MUL_AA_HL] = op_mul_aa,
	[XTENSA_INS_MUL_AA_HH] = op_mul_aa,
	[XTENSA_INS_MUL_AD_LL] = op_mul_aa,
	[XTENSA_INS_MUL_AD_LH] = op_mul_aa,
	[XTENSA_INS_MUL_AD_HL] = op_mul_aa,
	[XTENSA_INS_MUL_AD_HH] = op_mul_aa,
	[XTENSA_INS_MUL_DA_LL] = op_mul_aa,
	[XTENSA_INS_MUL_DA_LH] = op_mul_aa,
	[XTENSA_INS_MUL_DA_HL] = op_mul_aa,
	[XTENSA_INS_MUL_DA_HH] = op_mul_aa,
	[XTENSA_INS_MUL_DD_LL] = op_mul_aa,
	[XTENSA_INS_MUL_DD_LH] = op_mul_aa,
	[XTENSA_INS_MUL_DD_HL] = op_mul_aa,
	[XTENSA_INS_MUL_DD_HH] = op_mul_aa,
	[XTENSA_INS_MUL_S] = op_mul_s,
	[XTENSA_INS_MUL16S] = op_mul16s,
	[XTENSA_INS_MUL16U] = op_mul16u,
	[XTENSA_INS_MULA_AA_LL] = op_mula_aa,
	[XTENSA_INS_MULA_AA_LH] = op_mula_aa,
	[XTENSA_INS_MULA_AA_HL] = op_mula_aa,
	[XTENSA_INS_MULA_AA_HH] = op_mula_aa,
	[XTENSA_INS_MULA_AD_LL] = op_mula_aa,
	[XTENSA_INS_MULA_AD_LH] = op_mula_aa,
	[XTENSA_INS_MULA_AD_HL] = op_mula_aa,
	[XTENSA_INS_MULA_AD_HH] = op_mula_aa,
	[XTENSA_INS_MULA_DA_LL] = op_mula_aa,
	[XTENSA_INS_MULA_DA_LH] = op_mula_aa,
	[XTENSA_INS_MULA_DA_HL] = op_mula_aa,
	[XTENSA_INS_MULA_DA_HH] = op_mula_aa,
	[XTENSA_INS_MULA_DD_LL] = op_mula_aa,
	[XTENSA_INS_MULA_DD_LH] = op_mula_aa,
	[XTENSA_INS_MULA_DD_HL] = op_mula_aa,
	[XTENSA_INS_MULA_DD_HH] = op_mula_aa,
	[XTENSA_INS_MULA_DA_LL_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DA_LH_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DA_HL_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DA_HH_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DA_LL_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DA_LH_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DA_HL_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DA_HH_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DD_LL_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DD_LH_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DD_HL_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DD_HH_LDDEC] = op_mula_da_lddec,
	[XTENSA_INS_MULA_DD_LL_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DD_LH_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DD_HL_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULA_DD_HH_LDINC] = op_mula_da_ldinc,
	[XTENSA_INS_MULL] = op_mull,
	[XTENSA_INS_MULS_AA_LL] = op_muls_aa,
	[XTENSA_INS_MULS_AA_LH] = op_muls_aa,
	[XTENSA_INS_MULS_AA_HL] = op_muls_aa,
	[XTENSA_INS_MULS_AA_HH] = op_muls_aa,
	[XTENSA_INS_MULS_AD_LL] = op_muls_aa,
	[XTENSA_INS_MULS_AD_LH] = op_muls_aa,
	[XTENSA_INS_MULS_AD_HL] = op_muls_aa,
	[XTENSA_INS_MULS_AD_HH] = op_muls_aa,
	[XTENSA_INS_MULS_DA_LL] = op_muls_aa,
	[XTENSA_INS_MULS_DA_LH] = op_muls_aa,
	[XTENSA_INS_MULS_DA_HL] = op_muls_aa,
	[XTENSA_INS_MULS_DA_HH] = op_muls_aa,
	[XTENSA_INS_MULS_DD_LL] = op_muls_aa,
	[XTENSA_INS_MULS_DD_LH] = op_muls_aa,
	[XTENSA_INS_MULS_DD_HL] = op_muls_aa,
	[XTENSA_INS_MULS_DD_HH] = op_muls_aa,
	[XTENSA_INS_MULSH] = op_mulsh,
	[XTENSA_INS_MULUH] = op_muluh,
	[XTENSA_INS_NEG] = op_neg,
	[XTENSA_INS_NEG_S] = op_neg_s,
	[XTENSA_INS_NEXP01_S] = op_nexp01_s,
	[XTENSA_INS_NOP] = op_nop,
	[XTENSA_INS_NSA] = op_nsa,
	[XTENSA_INS_NSAU] = op_nsau,
	[XTENSA_INS_OEQ_S] = op_oeq_s,
	[XTENSA_INS_OLE_S] = op_ole_s,
	[XTENSA_INS_OLT_S] = op_olt_s,
	[XTENSA_INS_OR] = op_or,
	[XTENSA_INS_ORB] = op_orb,
	[XTENSA_INS_ORBC] = op_orbc,
	[XTENSA_INS_QUOS] = op_quos,
	[XTENSA_INS_QUOU] = op_quou,
	[XTENSA_INS_RECIP0_S] = op_recip0_s,
	[XTENSA_INS_REMS] = op_rems,
	[XTENSA_INS_REMU] = op_remu,
	[XTENSA_INS_RER] = op_nop,
	[XTENSA_INS_RET] = op_ret,
	[XTENSA_INS_RETW] = op_retw,
	[XTENSA_INS_RETW_N] = op_retw,
	[XTENSA_INS_RET_N] = op_ret,
	[XTENSA_INS_RFDE] = op_rfde,
	[XTENSA_INS_RFE] = op_rfe,
	[XTENSA_INS_RFI] = op_rfi,
	[XTENSA_INS_RFR] = op_rfr,
	[XTENSA_INS_RFWO] = op_rfwo,
	[XTENSA_INS_RFWU] = op_rfwu,
	[XTENSA_INS_ROTW] = op_rotw,
	[XTENSA_INS_ROUND_S] = op_round_s,
	[XTENSA_INS_RSIL] = op_rsil,
	[XTENSA_INS_RSQRT0_S] = op_rsqrt0_s,
	[XTENSA_INS_RSR] = op_rsr,
	[XTENSA_INS_RSYNC] = op_rsync,
	[XTENSA_INS_RUR_ACCX_0] = op_rur_accx_0,
	[XTENSA_INS_RUR_ACCX_1] = op_rur_accx_1,
	[XTENSA_INS_RUR_AE_BITHEAD] = op_rur_ae_bithead,
	[XTENSA_INS_RUR_AE_BITPTR] = op_rur_ae_bitptr,
	[XTENSA_INS_RUR_AE_BITSUSED] = op_rur_ae_bitsused,
	[XTENSA_INS_RUR_AE_CBEGIN0] = op_rur_ae_cbegin0,
	[XTENSA_INS_RUR_AE_CEND0] = op_rur_ae_cend0,
	[XTENSA_INS_RUR_AE_CWRAP] = op_rur_ae_cwrap,
	[XTENSA_INS_RUR_AE_CW_SD_NO] = op_rur_ae_cw_sd_no,
	[XTENSA_INS_RUR_AE_FIRST_TS] = op_rur_ae_first_ts,
	[XTENSA_INS_RUR_AE_NEXTOFFSET] = op_rur_ae_nextoffset,
	[XTENSA_INS_RUR_AE_OVERFLOW] = op_rur_ae_overflow,
	[XTENSA_INS_RUR_AE_OVF_SAR] = op_rur_ae_ovf_sar,
	[XTENSA_INS_RUR_AE_SAR] = op_rur_ae_sar,
	[XTENSA_INS_RUR_AE_SEARCHDONE] = op_rur_ae_searchdone,
	[XTENSA_INS_RUR_AE_TABLESIZE] = op_rur_ae_tablesize,
	[XTENSA_INS_RUR_AE_TS_FTS_BU_BP] = op_rur_ae_ts_fts_bu_bp,
	[XTENSA_INS_RUR_FFT_BIT_WIDTH] = op_rur_fft_bit_width,
	[XTENSA_INS_RUR_GPIO_OUT] = op_rur_gpio_out,
	[XTENSA_INS_RUR_QACC_H_0] = op_rur_qacc_h_0,
	[XTENSA_INS_RUR_QACC_H_1] = op_rur_qacc_h_1,
	[XTENSA_INS_RUR_QACC_H_2] = op_rur_qacc_h_2,
	[XTENSA_INS_RUR_QACC_H_3] = op_rur_qacc_h_3,
	[XTENSA_INS_RUR_QACC_H_4] = op_rur_qacc_h_4,
	[XTENSA_INS_RUR_QACC_L_0] = op_rur_qacc_l_0,
	[XTENSA_INS_RUR_QACC_L_1] = op_rur_qacc_l_1,
	[XTENSA_INS_RUR_QACC_L_2] = op_rur_qacc_l_2,
	[XTENSA_INS_RUR_QACC_L_3] = op_rur_qacc_l_3,
	[XTENSA_INS_RUR_QACC_L_4] = op_rur_qacc_l_4,
	[XTENSA_INS_RUR_SAR_BYTE] = op_rur_sar_byte,
	[XTENSA_INS_RUR_UA_STATE_0] = op_rur_ua_state_0,
	[XTENSA_INS_RUR_UA_STATE_1] = op_rur_ua_state_1,
	[XTENSA_INS_RUR_UA_STATE_2] = op_rur_ua_state_2,
	[XTENSA_INS_RUR_UA_STATE_3] = op_rur_ua_state_3,
	[XTENSA_INS_S16I] = op_s16i,
	[XTENSA_INS_S32C1I] = op_s32c1i,
	[XTENSA_INS_S32E] = op_s32e,
	[XTENSA_INS_S32I] = op_s32i,
	[XTENSA_INS_S32I_N] = op_s32i,
	[XTENSA_INS_S8I] = op_s8i,
	[XTENSA_INS_SEXT] = op_sext,
	[XTENSA_INS_SIMCALL] = op_simcall,
	[XTENSA_INS_SLL] = op_sll,
	[XTENSA_INS_SLLI] = op_slli,
	[XTENSA_INS_SQRT0_S] = op_sqrt0_s,
	[XTENSA_INS_SRA] = op_sra,
	[XTENSA_INS_SRAI] = op_srai,
	[XTENSA_INS_SRC] = op_src,
	[XTENSA_INS_SRL] = op_srl,
	[XTENSA_INS_SRLI] = op_srli,
	[XTENSA_INS_SSA8L] = op_ssa8l,
	[XTENSA_INS_SSAI] = op_ssai,
	[XTENSA_INS_SSI] = op_ssi,
	[XTENSA_INS_SSIP] = op_ssip,
	[XTENSA_INS_SSL] = op_ssl,
	[XTENSA_INS_SSR] = op_ssr,
	[XTENSA_INS_SSX] = op_ssx,
	[XTENSA_INS_SSXP] = op_ssxp,
	[XTENSA_INS_SUB] = op_sub,
	[XTENSA_INS_SUBX2] = op_subx2,
	[XTENSA_INS_SUBX4] = op_subx4,
	[XTENSA_INS_SUBX8] = op_subx8,
	[XTENSA_INS_SUB_S] = op_sub_s,
	[XTENSA_INS_SYSCALL] = op_syscall,
	[XTENSA_INS_TRUNC_S] = op_trunc_s,
	[XTENSA_INS_UEQ_S] = op_ueq_s,
	[XTENSA_INS_UFLOAT_S] = op_ufloat_s,
	[XTENSA_INS_ULE_S] = op_ule_s,
	[XTENSA_INS_ULT_S] = op_ult_s,
	[XTENSA_INS_UMUL_AA_HH] = op_umul_aa,
	[XTENSA_INS_UMUL_AA_HL] = op_umul_aa,
	[XTENSA_INS_UMUL_AA_LH] = op_umul_aa,
	[XTENSA_INS_UMUL_AA_LL] = op_umul_aa,
	[XTENSA_INS_UN_S] = op_un_s,
	[XTENSA_INS_UTRUNC_S] = op_utrunc_s,
	[XTENSA_INS_WAITI] = op_waiti,
	[XTENSA_INS_WDTLB] = op_wdtlb,
	[XTENSA_INS_WER] = op_wer,
	[XTENSA_INS_WFR] = op_wfr,
	[XTENSA_INS_WITLB] = op_witlb,
	[XTENSA_INS_WSR] = op_wsr,
	[XTENSA_INS_WUR_ACCX_0] = op_wur_accx_0,
	[XTENSA_INS_WUR_ACCX_1] = op_wur_accx_1,
	[XTENSA_INS_WUR_AE_BITHEAD] = op_wur_ae_bithead,
	[XTENSA_INS_WUR_AE_BITPTR] = op_wur_ae_bitptr,
	[XTENSA_INS_WUR_AE_BITSUSED] = op_wur_ae_bitsused,
	[XTENSA_INS_WUR_AE_CBEGIN0] = op_wur_ae_cbegin0,
	[XTENSA_INS_WUR_AE_CEND0] = op_wur_ae_cend0,
	[XTENSA_INS_WUR_AE_CWRAP] = op_wur_ae_cwrap,
	[XTENSA_INS_WUR_AE_CW_SD_NO] = op_wur_ae_cw_sd_no,
	[XTENSA_INS_WUR_AE_FIRST_TS] = op_wur_ae_first_ts,
	[XTENSA_INS_WUR_AE_NEXTOFFSET] = op_wur_ae_nextoffset,
	[XTENSA_INS_WUR_AE_OVERFLOW] = op_wur_ae_overflow,
	[XTENSA_INS_WUR_AE_OVF_SAR] = op_wur_ae_ovf_sar,
	[XTENSA_INS_WUR_AE_SAR] = op_wur_ae_sar,
	[XTENSA_INS_WUR_AE_SEARCHDONE] = op_wur_ae_searchdone,
	[XTENSA_INS_WUR_AE_TABLESIZE] = op_wur_ae_tablesize,
	[XTENSA_INS_WUR_AE_TS_FTS_BU_BP] = op_wur_ae_ts_fts_bu_bp,
	[XTENSA_INS_WUR_FCR] = op_wur_fcr,
	[XTENSA_INS_WUR_FFT_BIT_WIDTH] = op_wur_fft_bit_width,
	[XTENSA_INS_WUR_FSR] = op_wur_fsr,
	[XTENSA_INS_WUR_GPIO_OUT] = op_wur_gpio_out,
	[XTENSA_INS_WUR_QACC_H_0] = op_wur_qacc_h_0,
	[XTENSA_INS_WUR_QACC_H_1] = op_wur_qacc_h_1,
	[XTENSA_INS_WUR_QACC_H_2] = op_wur_qacc_h_2,
	[XTENSA_INS_WUR_QACC_H_3] = op_wur_qacc_h_3,
	[XTENSA_INS_WUR_QACC_H_4] = op_wur_qacc_h_4,
	[XTENSA_INS_WUR_QACC_L_0] = op_wur_qacc_l_0,
	[XTENSA_INS_WUR_QACC_L_1] = op_wur_qacc_l_1,
	[XTENSA_INS_WUR_QACC_L_2] = op_wur_qacc_l_2,
	[XTENSA_INS_WUR_QACC_L_3] = op_wur_qacc_l_3,
	[XTENSA_INS_WUR_QACC_L_4] = op_wur_qacc_l_4,
	[XTENSA_INS_WUR_SAR_BYTE] = op_wur_sar_byte,
	[XTENSA_INS_WUR_UA_STATE_0] = op_wur_ua_state_0,
	[XTENSA_INS_WUR_UA_STATE_1] = op_wur_ua_state_1,
	[XTENSA_INS_WUR_UA_STATE_2] = op_wur_ua_state_2,
	[XTENSA_INS_WUR_UA_STATE_3] = op_wur_ua_state_3,
	[XTENSA_INS_XOR] = op_xor,
	[XTENSA_INS_XORB] = op_xorb,
	[XTENSA_INS_XSR] = op_xsr,

	[XTENSA_INS__L32I] = op_l32i,
	[XTENSA_INS__L32I_N] = op_l32i,
	[XTENSA_INS__MOVI] = op_movi,
	[XTENSA_INS__S32I] = op_s32i,
	[XTENSA_INS__S32I_N] = op_s32i,
	[XTENSA_INS__SLLI] = op_slli,
	[XTENSA_INS__SRLI] = op_srli,
	[XTENSA_INS_MV_QR] = op_nop,
};

void xtensa_il_init_cb(RzAnalysisILVM *vm, RzReg *reg) {
	RzBuffer *buf = rz_buf_new_sparse(0);
	if (!buf) {
		return;
	}
	RzILMem *mem = rz_il_mem_new_owned(buf, 32);
	if (!mem) {
		rz_buf_free(buf);
		return;
	}
	rz_il_vm_add_mem(vm->vm, 1, mem);
}

RzAnalysisILConfig *xtensa_il_config(RzAnalysis *a) {
	rz_return_val_if_fail(a, NULL);

	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(32, a->big_endian, 32);
	if (!cfg) {
		return NULL;
	}
	cfg->init_state = rz_analysis_il_init_state_new();
	if (!cfg->init_state) {
		rz_analysis_il_config_free(cfg);
		return NULL;
	}
	cfg->init_state->cb = xtensa_il_init_cb;
	RzAnalysisILInitStateVar var = {
		.name = "ps",
		// WOE=1
		.val = rz_il_value_new_bitv(rz_bv_new_from_ut64(32, 1 << 18))
	};
	rz_vector_push(&cfg->init_state->vars, &var);
	return cfg;
}

void xtensa_analyze_op_rzil(XtensaContext *ctx, RzAnalysisOp *op) {
	unsigned id = ctx->insn->id;
	if (id >= RZ_ARRAY_SIZE(fn_tbl)) {
		return;
	}

	fn_analyze_op_il fn = fn_tbl[id];
	if (!fn) {
		return;
	}
	op->il_op = fn(ctx);
}
