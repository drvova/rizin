// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "v810.h"
#include <rz_il/rz_il_opbuilder_begin.h>

static const char *registers[] = {
	"r0",
	"r1",
	"r2",
	"r3",
	"r4",
	"r5",
	"r6",
	"r7",
	"r8",
	"r9",
	"r10",
	"r11",
	"r12",
	"r13",
	"r14",
	"r15",
	"r16",
	"r17",
	"r18",
	"r19",
	"r20",
	"r21",
	"r22",
	"r23",
	"r24",
	"r25",
	"r26",
	"r27",
	"r28",
	"r29",
	"r30",
	"r31",
	"EIPC",
	"EIPSW",
	"FEPC",
	"FEPSW",
	"ECR",
	"PSW",
	"PIR",
	"TKCW",
	"Reserved_8",
	"Reserved_9",
	"Reserved_10",
	"Reserved_11",
	"Reserved_12",
	"Reserved_13",
	"Reserved_14",
	"Reserved_15",
	"Reserved_16",
	"Reserved_17",
	"Reserved_18",
	"Reserved_19",
	"Reserved_20",
	"Reserved_21",
	"Reserved_22",
	"Reserved_23",
	"CHCW",
	"ADTRE",
	"Reserved_26",
	"Reserved_27",
	"Reserved_28",
	"Reserved_29",
	"Reserved_30",
	"Reserved_31",
	NULL
};

static const char *GR[] = {
	"r0",
	"r1",
	"r2",
	"r3",
	"r4",
	"r5",
	"r6",
	"r7",
	"r8",
	"r9",
	"r10",
	"r11",
	"r12",
	"r13",
	"r14",
	"r15",
	"r16",
	"r17",
	"r18",
	"r19",
	"r20",
	"r21",
	"r22",
	"r23",
	"r24",
	"r25",
	"r26",
	"r27",
	"r28",
	"r29",
	"r30",
	"r31",
	NULL
};

static const char **SR = registers + 32;

RzAnalysisILConfig *v810_il_config(RzAnalysis *a) {
	rz_return_val_if_fail(a, NULL);
	rz_return_val_if_fail(RZ_STR_EQ(SR[0], "EIPC"), NULL);

	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(32, false, 32);
	cfg->reg_bindings = registers;
	return cfg;
}

static inline int32_t sext32(uint32_t X, unsigned B) {
	rz_warn_if_fail(B > 0 && B <= 32);
	return (int32_t)(X << (32 - B)) >> (32 - B);
}

#define COPCODE ((ctx->w1 >> 10) & 0x3F)
#define R1      (GR[((ctx->w1) & 0x1F)])
#define R2      (GR[(((ctx->w1) >> 5) & 0x1F)])
#define I5      REG1((ctx->w1))
#define I9      (ctx->w1 & 0x1fe)
#define I16     (ctx->w2)
#define I26     ((ctx->w2 & 0xfffe) | ((ctx->w1 & 0x3ff) << 16))
#define CCOND   (((ctx->w1) >> 9) & 0xF)
#define SUBOPC  (((ctx->w2) >> 10) & 0x3F)

#define R1V    VARG(R1)
#define R2V    VARG(R2)
#define SEXT5  S32(sext32(I5, 5))
#define SEXT9  S32(sext32(I9, 9))
#define SEXT16 S32(sext32(I16, 16))
#define SEXT26 S32(sext32(I26, 26))
#define ZEXT5  U32(I5)
#define ZEXT9  U32(I9)
#define ZEXT16 U32(I16)
#define ZEXT26 U32(I26)

#define R1F FLOATV32(VARG(R1))
#define R2F FLOATV32(VARG(R2))

static RzILOpPure *shl0(RzILOpPure *a, RzILOpPure *b) {
	return SHIFTL0(a, b);
}

static RzILOpPure *shr0(RzILOpPure *a, RzILOpPure *b) {
	return SHIFTR0(a, b);
}

static RzILOpPure *fadd_(RzILOpPure *a, RzILOpPure *b) {
	return FADD(RZ_FLOAT_RMODE_RNE, a, b);
}

static RzILOpPure *fsub_(RzILOpPure *a, RzILOpPure *b) {
	return FSUB(RZ_FLOAT_RMODE_RNE, a, b);
}

static RzILOpPure *fmul_(RzILOpPure *a, RzILOpPure *b) {
	return FMUL(RZ_FLOAT_RMODE_RNE, a, b);
}

static RzILOpPure *fdiv_(RzILOpPure *a, RzILOpPure *b) {
	return FDIV(RZ_FLOAT_RMODE_RNE, a, b);
}

typedef struct {
	const char *p;
	const char *x;
	unsigned i;
	unsigned b;
} FLG;

static const FLG flags[] = {
	{ "PSW", "RFU", 20, 12 },
	{ "PSW", "I3", 19, 1 },
	{ "PSW", "I2", 18, 1 },
	{ "PSW", "I1", 17, 1 },
	{ "PSW", "I0", 16, 1 },
	{ "PSW", "NP", 15, 1 },
	{ "PSW", "EP", 14, 1 },
	{ "PSW", "AE", 13, 1 },
	{ "PSW", "ID", 12, 1 },
	{ "PSW", "RFU", 10, 2 },
	{ "PSW", "FRO", 9, 1 },
	{ "PSW", "FIV", 8, 1 },
	{ "PSW", "FZD", 7, 1 },
	{ "PSW", "FOV", 6, 1 },
	{ "PSW", "FUD", 5, 1 },
	{ "PSW", "FPR", 4, 1 },
	{ "PSW", "CY", 3, 1 },
	{ "PSW", "OV", 2, 1 },
	{ "PSW", "S", 1, 1 },
	{ "PSW", "Z", 0, 1 },

	{ "PIR", "RFU", 16, 16 },
	{ "PIR", "PT", 4, 12 },
	{ "PIR", "NECRV", 0, 4 },

	{ "TKCW", "RFU", 9, 24 },
	{ "TKCW", "OTM", 8, 1 },
	{ "TKCW", "FIT", 7, 1 },
	{ "TKCW", "FZT", 6, 1 },
	{ "TKCW", "FVT", 5, 1 },
	{ "TKCW", "FUT", 4, 1 },
	{ "TKCW", "FPT", 3, 1 },
	{ "TKCW", "RDI", 2, 1 },
	{ "TKCW", "RD", 0, 2 },

	{ "CHCW", "SA", 8, 25 },
	{ "CHCW", "CEN", 20, 12 },
	{ "CHCW", "CEC", 8, 12 },
	{ "CHCW", "RFU", 6, 2 },
	{ "CHCW", "ICR", 5, 1 },
	{ "CHCW", "ICD", 4, 1 },
	{ "CHCW", "RFU", 2, 2 },
	{ "CHCW", "ICE", 1, 1 },
	{ "CHCW", "ICC", 0, 1 },
};

static const FLG *flag_find(const char *p, const char *x) {
	for (int i = 0; i < RZ_ARRAY_SIZE(flags); ++i) {
		const FLG *f = flags + i;
		if (RZ_STR_NE(p, f->p)) {
			continue;
		}
		if (RZ_STR_NE(x, f->x)) {
			continue;
		}
		return f;
	}
	return NULL;
}

static RzILOpPure *VARGb(const char *p, const char *x) {
	const FLG *f = flag_find(p, x);
	if (!f) {
		rz_warn_if_reached();
		return NULL;
	}
	RzILOpPure *y = LET("_v_parent", VARG(p),
		LOGAND(shr0(VARLP("_v_parent"), U32(f->i)), U32(f->b)));
	if (f->b == 1) {
		y = LET("_v_part", y,
			NON_ZERO(VARLP("_v_part")));
	}
	return y;
}

// Set only the given fields of the register p, which keeps the other ones.
static RzILOpEffect *SETGbs(const char *p, unsigned n, ...) {
	va_list args;
	va_start(args, n);

	ut32 mask = 0;
	RzILOpPure *expr = NULL;
	for (unsigned i = 0; i < n; ++i) {
		const char *x = va_arg(args, const char *);
		RzILOpPure *y = va_arg(args, RzILOpPure *);

		const FLG *f = flag_find(p, x);
		if (!f) {
			rz_warn_if_reached();
			va_end(args);
			return NULL;
		}

		mask |= (ut32)(((1ull << f->b) - 1) << f->i);
		RzILOpPure *v = shl0(f->b == 1 ? BOOL_TO_BV(y, 32) : y, U32(f->i));
		expr = !expr ? v : LOGOR(expr, v);
	}
	va_end(args);
	return SETG(p, LOGOR(LOGAND(VARG(p), U32(~mask)), expr));
}

// The second operand, which is the subtrahend, divisor or distance.
static RzILOpPure *source(const V810AnalysisContext *ctx) {
	switch (COPCODE) {
	case V810_ADD_IMM5:
	case V810_CMP_IMM5:
		return SEXT5;
	case V810_ADDI:
		return SEXT16;
	case V810_SHL:
	case V810_SHR:
	case V810_SAR:
		return LOGAND(R1V, U32(0x1f));
	case V810_SHL_IMM5:
	case V810_SHR_IMM5:
	case V810_SAR_IMM5:
		return ZEXT5;
	case V810_CAXI:
		return VARL("_tmp");
	default:
		return R1V;
	}
}

static RzILOpPure *is_reserved(RzILOpFloat *x) {
	return LET("_x", x, OR(IS_FNAN(VARLP("_x")), IS_FINF(VARLP("_x"))));
}

// Set the flags of the instruction. This has to happen before the operands are
// overwritten, and after the local variable "result" was set. FRO and FZD stay
// set until the program clears them.
static RzAnalysisLiftedILOp flags_update(const V810AnalysisContext *ctx) {
	switch (COPCODE) {
	case V810_NOT:
	case V810_DIVU:
	case V810_AND:
	case V810_OR:
	case V810_ORI:
	case V810_XOR:
	case V810_XORI:
		return SETGbs("PSW", 3,
			"OV", IL_FALSE,
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")));
	case V810_ANDI:
		return SETGbs("PSW", 3,
			"OV", IL_FALSE,
			"S", IL_FALSE,
			"Z", IS_ZERO(VARL("result")));

	case V810_DIV:
		return SETGbs("PSW", 3,
			"OV", AND(EQ(R2V, U32(0x80000000)), EQ(R1V, U32(0xffffffff))),
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")));
	case V810_MUL:
		return SETGbs("PSW", 3,
			"OV", NE(VARL("result"), SIGNED(64, UNSIGNED(32, VARL("result")))),
			"S", MSB(UNSIGNED(32, VARL("result"))),
			"Z", IS_ZERO(UNSIGNED(32, VARL("result"))));
	case V810_MULU:
		return SETGbs("PSW", 3,
			"OV", NE(VARL("result"), UNSIGNED(64, UNSIGNED(32, VARL("result")))),
			"S", MSB(UNSIGNED(32, VARL("result"))),
			"Z", IS_ZERO(UNSIGNED(32, VARL("result"))));

	case V810_CMP_IMM5:
	case V810_CMP:
	case V810_SUB:
	case V810_CAXI:
		return SETGbs("PSW", 4,
			"CY", ULT(R2V, source(ctx)),
			"OV", MSB(LOGAND(LOGXOR(R2V, source(ctx)), LOGXOR(R2V, VARL("result")))),
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")));
	case V810_ADD:
	case V810_ADD_IMM5:
	case V810_ADDI: {
		const char *augend = COPCODE == V810_ADDI ? R1 : R2;
		return SETGbs("PSW", 4,
			"CY", ULT(VARL("result"), VARG(augend)),
			"OV", MSB(LOGAND(LOGXOR(VARG(augend), VARL("result")), LOGXOR(source(ctx), VARL("result")))),
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")));
	}
	// CY is the last bit which was shifted out.
	case V810_SAR:
	case V810_SHR:
	case V810_SAR_IMM5:
	case V810_SHR_IMM5:
		return SETGbs("PSW", 4,
			"CY", AND(NON_ZERO(source(ctx)), LSB(shr0(R2V, SUB(source(ctx), U32(1))))),
			"OV", IL_FALSE,
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")));
	case V810_SHL:
	case V810_SHL_IMM5:
		return SETGbs("PSW", 4,
			"CY", AND(NON_ZERO(source(ctx)), LSB(shr0(R2V, SUB(U32(32), source(ctx))))),
			"OV", IL_FALSE,
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")));
	case V810_EXT: {
		switch (SUBOPC) {
		// TODO: FIV, FUD, FOV, FPR and denormal operands for FRO
		case V810_EXT_CVT_WS: return SETGbs("PSW", 4,
			"CY", FLT(VARL("result"), F32(0)),
			"OV", IL_FALSE,
			"S", FLT(VARL("result"), F32(0)),
			"Z", IS_FZERO(VARL("result")));
		case V810_EXT_CMPF_S:
		case V810_EXT_ADDF_S:
		case V810_EXT_SUBF_S:
		case V810_EXT_MULF_S: return SETGbs("PSW", 5,
			"CY", FLT(VARL("result"), F32(0)),
			"OV", IL_FALSE,
			"S", FLT(VARL("result"), F32(0)),
			"Z", IS_FZERO(VARL("result")),
			"FRO", OR(VARGb("PSW", "FRO"), OR(is_reserved(R1F), is_reserved(R2F))));
		case V810_EXT_DIVF_S: return SETGbs("PSW", 6,
			"CY", FLT(VARL("result"), F32(0)),
			"OV", IL_FALSE,
			"S", FLT(VARL("result"), F32(0)),
			"Z", IS_FZERO(VARL("result")),
			"FRO", OR(VARGb("PSW", "FRO"), OR(is_reserved(R1F), is_reserved(R2F))),
			"FZD", OR(VARGb("PSW", "FZD"), AND(IS_FZERO(R1F), INV(OR(IS_FZERO(R2F), is_reserved(R2F))))));
		case V810_EXT_CVT_SW:
		case V810_EXT_TRNC_SW: return SETGbs("PSW", 4,
			"OV", IL_FALSE,
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")),
			"FRO", OR(VARGb("PSW", "FRO"), is_reserved(R1F)));
		default:
			return NOP();
		}
	}
	default:
		return NOP();
	}
}

static RzAnalysisLiftedILOp lift_mov(const V810AnalysisContext *ctx, RzILOpPure *x0) {
	return SETG(R2, x0);
}

static RzAnalysisLiftedILOp lift_op(const V810AnalysisContext *ctx, RzILOpPure *result) {
	return SEQ3(
		SETL("result", result),
		flags_update(ctx),
		SETG(R2, VARL("result")));
}

static RzAnalysisLiftedILOp lift_fop(const V810AnalysisContext *ctx, RzILOpPure *result) {
	return SEQ3(
		SETL("result", result),
		flags_update(ctx),
		SETG(R2, F2BV(VARL("result"))));
}

static RzAnalysisLiftedILOp lift_cmp(const V810AnalysisContext *ctx, RzILOpPure *result) {
	return SEQ2(
		SETL("result", result),
		flags_update(ctx));
}

static RzAnalysisLiftedILOp lift_div(const V810AnalysisContext *ctx, RzILOpPure *quotient) {
	return SEQ5(
		SETL("result", quotient),
		// SMOD() has the sign of the divisor, but this one the sign of the dividend
		SETL("_remainder", SUB(R2V, MUL(VARL("result"), R1V))),
		flags_update(ctx),
		// If R2 is r30, it holds the quotient
		SETG(GR[30], VARL("_remainder")),
		SETG(R2, VARL("result")));
}

static RzAnalysisLiftedILOp lift_mul(const V810AnalysisContext *ctx, RzILOpPure *product) {
	return SEQ4(
		SETL("result", product),
		flags_update(ctx),
		// If R2 is r30, it holds the lower half
		SETG(GR[30], UNSIGNED(32, shr0(VARL("result"), U32(32)))),
		SETG(R2, UNSIGNED(32, VARL("result"))));
}

// The lowest bits are ignored, so that a value of B bits is aligned.
static RzILOpPure *operand_address(const V810AnalysisContext *ctx, unsigned B) {
	RzILOpPure *addr = ADD(R1V, SEXT16);
	return B == 8 ? addr : LOGAND(addr, U32(~(B / 8 - 1)));
}

static RzAnalysisLiftedILOp lift_in(const V810AnalysisContext *ctx, unsigned B) {
	RzILOpPure *y = LOADW(B, VARL("_adr"));
	return SEQ2(
		SETL("_adr", operand_address(ctx, B)),
		SETG(R2, B == 32 ? y : UNSIGNED(32, y)));
}

static RzAnalysisLiftedILOp lift_ld(const V810AnalysisContext *ctx, unsigned B) {
	RzILOpPure *y = LOADW(B, VARL("_adr"));
	if (B == 8 || B == 16) {
		y = LET("_v", UNSIGNED(32, y), SEXTRACT32(VARLP("_v"), U32(0), U32(B)));
	} else {
		rz_warn_if_fail(B == 32);
	}
	return SEQ2(
		SETL("_adr", operand_address(ctx, B)),
		SETG(R2, y));
}

static RzAnalysisLiftedILOp lift_st(const V810AnalysisContext *ctx, unsigned B) {
	RzILOpPure *y = R2V;
	if (B == 8 || B == 16) {
		y = UNSIGNED(B, y);
	} else {
		rz_warn_if_fail(B == 32);
	}
	return SEQ2(
		SETL("_adr", operand_address(ctx, B)),
		STOREW(VARL("_adr"), y));
}

static RzAnalysisLiftedILOp lift_reti(const V810AnalysisContext *ctx) {
	return SEQ3(
		SETL("_pc", ITE(VARGb("PSW", "NP"), VARG("FEPC"), VARG("EIPC"))),
		SETG("PSW", ITE(VARGb("PSW", "NP"), VARG("FEPSW"), VARG("EIPSW"))),
		JMP(VARL("_pc")));
}

static RzAnalysisLiftedILOp lift_jal(const V810AnalysisContext *ctx) {
	return SEQ3(
		SETG(GR[31], ADD(U32(ctx->pc), U32(4))),
		SETL("_pc", ADD(U32(ctx->pc), SEXT26)),
		JMP(VARL("_pc")));
}

static RzAnalysisLiftedILOp lift_jr(const V810AnalysisContext *ctx) {
	return SEQ2(
		SETL("_pc", ADD(S32(ctx->pc), SEXT26)),
		JMP(VARL("_pc")));
}

static RzAnalysisLiftedILOp lift_caxi(const V810AnalysisContext *ctx) {
	return SEQ5(
		SETL("_adr", operand_address(ctx, 32)),
		SETL("_tmp", LOADW(32, VARL("_adr"))),
		SETL("result", SUB(R2V, VARL("_tmp"))),
		flags_update(ctx),
		BRANCH(IS_ZERO(VARL("result")),
			SEQ2(
				STOREW(VARL("_adr"), VARG(GR[30])),
				SETG(R2, VARL("_tmp"))),
			SEQ2(
				STOREW(VARL("_adr"), VARL("_tmp")),
				SETG(R2, VARL("_tmp")))));
}

static RzILOpPure *condition(ut8 cond) {
	switch (cond) {
	case C_BGT: return INV(OR(XOR(VARGb("PSW", "S"), VARGb("PSW", "OV")), VARGb("PSW", "Z")));
	case C_BGE: return INV(XOR(VARGb("PSW", "S"), VARGb("PSW", "OV")));
	case C_BLT: return XOR(VARGb("PSW", "S"), VARGb("PSW", "OV"));
	case C_BLE: return OR(XOR(VARGb("PSW", "S"), VARGb("PSW", "OV")), VARGb("PSW", "Z"));

	case C_BH: return INV(OR(VARGb("PSW", "CY"), VARGb("PSW", "Z")));
	case C_BNL: return INV(VARGb("PSW", "CY"));
	case C_BL: return VARGb("PSW", "CY");
	case C_BNH: return OR(VARGb("PSW", "CY"), VARGb("PSW", "Z"));

	case C_BE: return VARGb("PSW", "Z");
	case C_BNE: return INV(VARGb("PSW", "Z"));

	case C_BV: return VARGb("PSW", "OV");
	case C_BNV: return INV(VARGb("PSW", "OV"));
	case C_BN: return VARGb("PSW", "S");
	case C_BP: return INV(VARGb("PSW", "S"));
	case C_BR: return IL_TRUE;
	default: return IL_FALSE; // C_NOP
	}
}

static RzAnalysisLiftedILOp lift_bcond(const V810AnalysisContext *ctx, RzILOpPure *cond) {
	return BRANCH(cond, SEQ2(SETL("_pc", ADD(S32(ctx->pc), SEXT9)), JMP(VARL("_pc"))), NOP());
}

RzAnalysisLiftedILOp v810_il_op(const V810AnalysisContext *ctx) {
	switch (COPCODE) {
	case V810_MOV: return lift_mov(ctx, R1V);
	case V810_MOV_IMM5: return lift_mov(ctx, SEXT5);
	case V810_MOVHI: return lift_mov(ctx, ADD(R1V, shl0(ZEXT16, U32(16))));
	case V810_MOVEA: return lift_mov(ctx, ADD(R1V, SEXT16));
	case V810_LDSR: return SETG(SR[I5], R2V);
	case V810_STSR: return SETG(R2, VARG(SR[I5]));
	case V810_NOT: return lift_op(ctx, LOGNOT(R1V));
	case V810_DIV: return lift_div(ctx, SDIV(R2V, R1V));
	case V810_DIVU: return lift_div(ctx, DIV(R2V, R1V));
	case V810_OR: return lift_op(ctx, LOGOR(R2V, R1V));
	case V810_ORI: return lift_op(ctx, LOGOR(R1V, ZEXT16));
	case V810_MUL: return lift_mul(ctx, MUL(SIGNED(64, R2V), SIGNED(64, R1V)));
	case V810_MULU: return lift_mul(ctx, MUL(UNSIGNED(64, R2V), UNSIGNED(64, R1V)));
	case V810_XOR: return lift_op(ctx, LOGXOR(R2V, R1V));
	case V810_XORI: return lift_op(ctx, LOGXOR(R1V, ZEXT16));
	case V810_AND: return lift_op(ctx, LOGAND(R2V, R1V));
	case V810_ANDI: return lift_op(ctx, LOGAND(R1V, ZEXT16));
	case V810_CMP:
	case V810_CMP_IMM5: return lift_cmp(ctx, SUB(R2V, source(ctx)));
	case V810_SUB: return lift_op(ctx, SUB(R2V, R1V));
	case V810_ADD:
	case V810_ADD_IMM5: return lift_op(ctx, ADD(R2V, source(ctx)));
	case V810_ADDI: return lift_op(ctx, ADD(R1V, SEXT16));
	case V810_SHR:
	case V810_SHR_IMM5: return lift_op(ctx, shr0(R2V, source(ctx)));
	case V810_SAR:
	case V810_SAR_IMM5: return lift_op(ctx, SHIFTRA(R2V, source(ctx)));
	case V810_SHL:
	case V810_SHL_IMM5: return lift_op(ctx, shl0(R2V, source(ctx)));
	case V810_SETF: return SETG(R2, BOOL_TO_BV(condition(I5 & 0xf), 32));

	case V810_LDB: return lift_ld(ctx, 8);
	case V810_LDH: return lift_ld(ctx, 16);
	case V810_LDW: return lift_ld(ctx, 32);
	case V810_INB: return lift_in(ctx, 8);
	case V810_INH: return lift_in(ctx, 16);
	case V810_INW: return lift_in(ctx, 32);

	case V810_OUTB:
	case V810_STB: return lift_st(ctx, 8);
	case V810_OUTH:
	case V810_STH: return lift_st(ctx, 16);
	case V810_OUTW:
	case V810_STW: return lift_st(ctx, 32);

	case V810_HALT:
	case V810_TRAP: return NOP();
	case V810_RETI: return lift_reti(ctx);
	case V810_JMP: return JMP(LOGAND(R1V, U32(0xfffffffe)));
	case V810_JAL: return lift_jal(ctx);
	case V810_JR: return lift_jr(ctx);
	case V810_CLI:
	case V810_SEI: return NOP();
	case V810_CAXI: return lift_caxi(ctx);
	case V810_EXT: {
		switch (SUBOPC) {
		case V810_EXT_CMPF_S: return lift_cmp(ctx, fsub_(R2F, R1F));
		case V810_EXT_CVT_WS: return lift_fop(ctx, SINT2F(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE, R1V));
		case V810_EXT_CVT_SW: return lift_op(ctx, F2SINT(32, RZ_FLOAT_RMODE_RNE, R1F));
		case V810_EXT_ADDF_S: return lift_fop(ctx, fadd_(R2F, R1F));
		case V810_EXT_SUBF_S: return lift_fop(ctx, fsub_(R2F, R1F));
		case V810_EXT_MULF_S: return lift_fop(ctx, fmul_(R2F, R1F));
		case V810_EXT_DIVF_S: return lift_fop(ctx, fdiv_(R2F, R1F));
		case V810_EXT_XB:
		case V810_EXT_XH:
		case V810_EXT_REV: return NOP();
		case V810_EXT_TRNC_SW: return lift_op(ctx, F2SINT(32, RZ_FLOAT_RMODE_RTZ, R1F));
		case V810_EXT_MPYHW: return NOP();
		default: break;
		}
		break;
	}
	case V810_BSTR:
		return NULL; // not implemented
	default:
		if (COPCODE >> 3 == 4) {
			return lift_bcond(ctx, condition(CCOND));
		}
		break;
	}
	rz_warn_if_reached();
	return NULL;
}

#include <rz_il/rz_il_opbuilder_end.h>
