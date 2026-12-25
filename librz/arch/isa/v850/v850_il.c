// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "v850_il.h"

static const char *v850_registers[] = {
	"r0",
	"r1",
	"r2",
	"sp",
	"gp",
	"tp",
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
	"ep", // EP
	"lp", // LP
	/*PC*/

	/*
	 * \see Section 3.3-3.5  https://www.renesas.com/us/en/document/mas/rh850g3kh-users-manual-software
	 * \see SR_get() in v850_disas.h
	 * regID Symbol*/
	/*0 */ "EIPC",
	/*1 */ "EIPSW",
	/*2 */ "FEPC",
	/*3 */ "FEPSW",
	/*4 */ "ECR",
	/*5 */ "PSW",
	/*6 */ "FPSR",
	/*7 */ "FPEPC",
	/*8 */ "FPST",
	/*9 */ "FPCC",
	/*10*/ "FPCFG",
	/*11*/ "FPEC",
	/*13*/ "EIIC",
	/*14*/ "FEIC",
	/*16*/ "CTPC",
	/*17*/ "CTPSW",
	/*20*/ "CTBP",
	/*28*/ "EIWR",
	/*29*/ "FEWR",
	/*31*/ "BSEL",
	/*0 */ "MCFG0",
	/*2 */ "RBASE",
	/*3 */ "EBASE",
	/*4 */ "INTBP",
	/*5 */ "MCTL",
	/*6 */ "PID",
	/*7 */ "FPIPR",
	/*11*/ "SCCFG",
	/*12*/ "SCBP",
	/*0 */ "HTCFG0",
	/*6 */ "MEA",
	/*7 */ "ASID",
	/*8 */ "MEI",
	/*10*/ "ISPR",
	/*11*/ "PMR",
	/*12*/ "ICSR",
	/*13*/ "INTCFG",
	/*0 */ "MPM",
	/*1 */ "MPRC",
	/*4 */ "MPBRGN",
	/*5 */ "MPTRGN",
	/*8 */ "MCA",
	/*9 */ "MCS",
	/*10*/ "MCC",
	/*11*/ "MCR",
	/*0 */ "MPLA0",
	/*1 */ "MPUA0",
	/*2 */ "MPAT0",
	/*4 */ "MPLA1",
	/*5 */ "MPUA1",
	/*6 */ "MPAT1",
	/*8 */ "MPLA2",
	/*9 */ "MPUA2",
	/*10*/ "MPAT2",
	/*12*/ "MPLA3",
	/*13*/ "MPUA3",
	/*14*/ "MPAT3",
	/*16*/ "MPLA4",
	/*17*/ "MPUA4",
	/*18*/ "MPAT4",
	/*20*/ "MPLA5",
	/*21*/ "MPUA5",
	/*22*/ "MPAT5",
	/*24*/ "MPLA6",
	/*25*/ "MPUA6",
	/*26*/ "MPAT6",
	/*28*/ "MPLA7",
	/*29*/ "MPUA7",
	/*30*/ "MPAT7",
	/*0 */ "MPLA8",
	/*1 */ "MPUA8",
	/*2 */ "MPAT8",
	/*4 */ "MPLA9",
	/*5 */ "MPUA9",
	/*6 */ "MPAT9",
	/*8 */ "MPLA10",
	/*9 */ "MPUA10",
	/*10*/ "MPAT10",
	/*12*/ "MPLA11",
	/*13*/ "MPUA11",
	/*14*/ "MPAT11",
	/*16*/ "MPLA12",
	/*17*/ "MPUA12",
	/*18*/ "MPAT12",
	/*20*/ "MPLA13",
	/*21*/ "MPUA13",
	/*22*/ "MPAT13",
	/*24*/ "MPLA14",
	/*25*/ "MPUA14",
	/*26*/ "MPAT14",
	/*28*/ "MPLA15",
	/*29*/ "MPUA15",
	/*30*/ "MPAT15",
	NULL
};

RzAnalysisILConfig *v850_il_config(RzAnalysis *a) {
	rz_return_val_if_fail(a, NULL);

	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(32, false, 32);
	cfg->reg_bindings = v850_registers;
	return cfg;
}

typedef struct {
	const char *p;
	const char *x;
	unsigned i;
	unsigned b;
} V850_FLG;

static const V850_FLG flags[] = {
	{ "PSW", "UM", 30, 1 },
	{ "PSW", "CU2", 18, 1 },
	{ "PSW", "CU1", 17, 1 },
	{ "PSW", "CU0", 16, 1 },
	{ "PSW", "EBV", 15, 1 },
	{ "PSW", "Debug", 9, 11 },
	{ "PSW", "NP", 7, 1 },
	{ "PSW", "EP", 6, 1 },
	{ "PSW", "ID", 5, 1 },
	{ "PSW", "SAT", 4, 1 },
	{ "PSW", "CY", 3, 1 },
	{ "PSW", "OV", 2, 1 },
	{ "PSW", "S", 1, 1 },
	{ "PSW", "Z", 0, 1 },

	{ "ECR", "FECC", 16, 16 },
	{ "ECR", "EICC", 0, 16 },

	{ "SCCFG", "SIZE", 0, 8 }
};

static const V850_FLG *flag_find(const char *p, const char *x) {
	for (int i = 0; i < RZ_ARRAY_SIZE(flags); ++i) {
		const V850_FLG *f = flags + i;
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

#include <rz_il/rz_il_opbuilder_begin.h>

// Set only the given fields of the register p, which keeps the other ones.
static RzILOpEffect *SETGbs(const char *p, unsigned n, ...) {
	va_list args;
	va_start(args, n);

	ut32 mask = 0;
	RzILOpPure *expr = NULL;
	for (unsigned i = 0; i < n; ++i) {
		const char *x = va_arg(args, const char *);
		RzILOpPure *y = va_arg(args, RzILOpPure *);

		const V850_FLG *f = flag_find(p, x);
		if (!f) {
			rz_warn_if_reached();
			va_end(args);
			return NULL;
		}

		mask |= (ut32)(((1ull << f->b) - 1) << f->i);
		RzILOpPure *v = SHIFTL0(f->b == 1 ? BOOL_TO_BV(y, 32) : y, U32(f->i));
		expr = !expr ? v : LOGOR(expr, v);
	}
	va_end(args);
	return SETG(p, LOGOR(LOGAND(VARG(p), U32(~mask)), expr));
}
#define SETGb(p, ...) SETGbs(p, 1, __VA_ARGS__)

// Copy the 5 bits CY, OV, S, Z and SAT of the status register src to dst.
static RzILOpEffect *copy_flags(const char *dst, const char *src) {
	return SETG(dst, LOGOR(LOGAND(VARG(dst), U32(~0x1fu)), LOGAND(VARG(src), U32(0x1f))));
}

static RzILOpPure *nth(unsigned b, RzILOpPure *x, unsigned n) {
	return NON_ZERO(LOGAND(SHIFTR0(x, UN(b, n)), UN(b, 1)));
}

static RzILOpPure *isext32(RzILOpPure *x, unsigned n) {
	return SEXTRACT32(x, U32(0), U32(n));
}

#define LH(x) LOGAND(x, U32(0xffff))

#define PSW_SAT nth(32, VARG("PSW"), 4)
#define PSW_CY  nth(32, VARG("PSW"), 3)
#define PSW_OV  nth(32, VARG("PSW"), 2)
#define PSW_S   nth(32, VARG("PSW"), 1)
#define PSW_Z   nth(32, VARG("PSW"), 0)

#define R1_ get_reg1(ctx->x)
#define R2_ get_reg2(ctx->x)
#define R3_ get_reg3(ctx->x)
#define PC_ (ctx->x->addr)
#define PC  U32(ctx->x->addr)
#define R1  (GR_get(R1_))
#define R2  (GR_get(R2_))
#define R3  (GR_get(R3_))
#define R1V VARG(R1)
#define R2V VARG(R2)
#define R3V VARG(R3)

#define selID (get_selID(ctx->x))
#define DISP  S32(ctx->x->sdisp)

#define V850_FORMAT (ctx->x->format)
#define IMM_V       S32(ctx->x->imm)

#define mnull(x) \
	if (!(x)) { \
		return NULL; \
	}
#define merr(x) \
	if (!(x)) { \
		goto err; \
	}

static RzILOpEffect *new_seq2(RzILOpEffect *x, RzILOpEffect *y) {
	RzILOpEffect *seq = RZ_NEW0(RzILOpEffect);
	rz_warn_if_fail(seq);
	merr(seq);
	seq->code = RZ_IL_OP_SEQ;
	seq->op.seq.x = x;
	seq->op.seq.y = y;
	return seq;
err:
	rz_il_op_effect_free(x);
	rz_il_op_effect_free(y);
	return NULL;
}

static bool cons(RzILOpEffect **x, RzILOpEffect *y) {
	RzILOpEffect *last = *x;
	RzILOpEffect *seq = NULL;
	if (last->code != RZ_IL_OP_SEQ) {
		merr(last = new_seq2(last, y));
		*x = last;
		return true;
	}

	while (last->op.seq.y && last->op.seq.y->code == RZ_IL_OP_SEQ) {
		last = last->op.seq.y;
	}
	if (last->op.seq.y) {
		if (!(seq = new_seq2(last->op.seq.y, y))) {
			last->op.seq.y = NULL;
			y = NULL;
			goto err;
		}
		last->op.seq.y = seq;
	} else {
		last->op.seq.y = y;
	}
	return true;
err:
	rz_il_op_effect_free(*x);
	rz_il_op_effect_free(y);
	return false;
}

#define mcons(x, y) mnull(cons((x), (y)))

// r0 is always zero
static RzILOpEffect *set_gr(ut8 reg, RzILOpPure *v) {
	if (reg == V850_ZERO) {
		rz_il_op_pure_free(v);
		return NOP();
	}
	return SETG(GR_get(reg), v);
}

static RzILOpPure *shl0(RzILOpPure *a, RzILOpPure *b) {
	return SHIFTL0(a, b);
}

static RzILOpPure *shr0(RzILOpPure *a, RzILOpPure *b) {
	return SHIFTR0(a, b);
}

static RzILOpPure *condition_table(ut8 x) {
	switch (x) {
	case C_BGT: return INV(OR(XOR(PSW_S, PSW_OV), PSW_Z));
	case C_BGE: return INV(XOR(PSW_S, PSW_OV));
	case C_BLT: return XOR(PSW_S, PSW_OV);
	case C_BLE: return OR(XOR(PSW_S, PSW_OV), PSW_Z);

	case C_BH: return INV(OR(PSW_CY, PSW_Z));
	case C_BNL: return INV(PSW_CY);
	case C_BL: return PSW_CY;
	case C_BNH: return OR(PSW_CY, PSW_Z);

	case C_BE: return PSW_Z;
	case C_BNE: return INV(PSW_Z);

	case C_BV: return PSW_OV;
	case C_BNV: return INV(PSW_OV);
	case C_BN: return PSW_S;
	case C_BP: return INV(PSW_S);
	// case C_BC: break;
	// case C_BNC: break;
	// case C_BZ: break;
	// case C_BNZ: break;
	case C_BR: return IL_TRUE;
	case C_BSA: return PSW_SAT;
	default: break;
	}
	rz_warn_if_reached();
	return NULL;
}

// The result is in the local variable "result".
static RzILOpEffect *logic_flags(void) {
	return SETGbs("PSW", 3,
		"OV", IL_FALSE,
		"S", MSB(VARL("result")),
		"Z", IS_ZERO(VARL("result")));
}

static RzILOpEffect *logic_flags_with_carry(RzILOpPure *carry) {
	return SETGbs("PSW", 4,
		"CY", carry,
		"OV", IL_FALSE,
		"S", MSB(VARL("result")),
		"Z", IS_ZERO(VARL("result")));
}

static RzAnalysisLiftedILOp lift_logic(ut8 dst, RzILOpPure *result) {
	return SEQ3(
		SETL("result", result),
		logic_flags(),
		set_gr(dst, VARL("result")));
}

typedef enum {
	SUM_SUBTRACT = 1 << 0,
	SUM_SATURATE = 1 << 1,
} SumFlags;

/**
 * \brief Add or subtract \p b and \p carry (can be NULL), and set the flags
 *
 * The local variable "result" has the value of the instruction afterwards, but
 * no register is written, so that the operands are still there.
 */
static RzAnalysisLiftedILOp lift_sum(RZ_OWN RzILOpPure *a, RZ_OWN RzILOpPure *b, RZ_OWN RZ_NULLABLE RzILOpPure *carry, SumFlags f) {
	const bool subtract = f & SUM_SUBTRACT;
	const char *sum = f & SUM_SATURATE ? "_sum" : "result";
	RzILOpPure *limit = subtract ? b : a;
	RzILOpPure *value = subtract ? a : VARL(sum);
	RzILOpPure *cy = carry
		? ITE(carry, ULE(DUP(value), DUP(limit)), ULT(DUP(value), DUP(limit)))
		: ULT(DUP(value), DUP(limit));
	RzILOpPure *ov = subtract
		? MSB(LOGAND(LOGXOR(DUP(a), DUP(b)), LOGXOR(DUP(a), VARL(sum))))
		: MSB(LOGAND(LOGXOR(DUP(a), VARL(sum)), LOGXOR(DUP(b), VARL(sum))));
	if (!subtract) {
		rz_il_op_pure_free(value);
	}
	RzILOpPure *bound = f & SUM_SATURATE ? ITE(MSB(DUP(a)), U32(0x80000000), U32(0x7fffffff)) : NULL;
	RzILOpPure *y = subtract ? SUB(a, b) : ADD(a, b);
	if (carry) {
		y = subtract ? SUB(y, BOOL_TO_BV(DUP(carry), 32)) : ADD(y, BOOL_TO_BV(DUP(carry), 32));
	}
	if (!(f & SUM_SATURATE)) {
		return SEQ2(
			SETL(sum, y),
			SETGbs("PSW", 4,
				"CY", cy,
				"OV", ov,
				"S", MSB(VARL("result")),
				"Z", IS_ZERO(VARL("result"))));
	}
	return SEQ4(
		SETL(sum, y),
		SETL("_overflow", ov),
		SETL("result", ITE(VARL("_overflow"), bound, VARL(sum))),
		SETGbs("PSW", 5,
			"CY", cy,
			"OV", VARL("_overflow"),
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(VARL("result")),
			"SAT", OR(PSW_SAT, VARL("_overflow"))));
}

static RzAnalysisLiftedILOp lift_add(ut8 dst, RzILOpPure *a, RzILOpPure *b, RzILOpPure *carry, SumFlags f) {
	return SEQ2(lift_sum(a, b, carry, f), set_gr(dst, VARL("result")));
}

/**
 * \brief Shift reg2, CY is the last bit which was shifted out
 */
static RzAnalysisLiftedILOp lift_shift(const V850AnalysisContext *ctx) {
	const bool left = ctx->x->id == V850_SHL;
	RzILOpPure *n = V850_FORMAT == II_imm_reg ? IMM_V : LOGAND(R1V, U32(0x1f));
	RzILOpPure *last = left ? SUB(U32(32), DUP(n)) : SUB(DUP(n), U32(1));
	RzILOpPure *carry = AND(NON_ZERO(DUP(n)), LSB(shr0(R2V, last)));
	RzILOpPure *result = NULL;
	switch (ctx->x->id) {
	case V850_SHL: result = shl0(R2V, n); break;
	case V850_SHR: result = shr0(R2V, n); break;
	default: result = SHIFTRA(R2V, n); break;
	}
	return SEQ3(
		SETL("result", result),
		logic_flags_with_carry(carry),
		set_gr(V850_FORMAT == XI_extended3 ? R3_ : R2_, VARL("result")));
}

static RzAnalysisLiftedILOp lift_bcond(const V850AnalysisContext *ctx) {
	return BRANCH(condition_table(get_cond(ctx->x)),
		SEQ2(SETL("_pc", ADD(PC, DISP)), JMP(VARL("_pc"))), NOP());
}

/**
 * \brief Lift the instructions which test and change one bit of a byte
 */
static RzAnalysisLiftedILOp lift_bit(const V850AnalysisContext *ctx) {
	const bool is_register = V850_FORMAT == IX_extended1;
	RzILOpPure *mask = is_register
		? SHIFTL0(U8(1), LOGAND(R2V, U32(7)))
		: U8(1 << viii_bit(ctx->x));
	RzILOpPure *val = NULL;
	switch (ctx->x->id) {
	case V850_SET1: val = LOGOR(VARL("_val"), DUP(mask)); break;
	case V850_CLR1: val = LOGAND(VARL("_val"), LOGNOT(DUP(mask))); break;
	case V850_NOT1: val = LOGXOR(VARL("_val"), DUP(mask)); break;
	default: break;
	}
	RzILOpEffect *y = SEQ3(
		SETL("_adr", is_register ? R1V : ADD(R1V, DISP)),
		SETL("_val", LOADW(8, VARL("_adr"))),
		SETGb("PSW", "Z", IS_ZERO(LOGAND(VARL("_val"), mask))));
	if (val) {
		mcons(&y, STOREW(VARL("_adr"), val));
	}
	return y;
}

static RzAnalysisLiftedILOp lift_jarl(const V850AnalysisContext *ctx) {
	switch (V850_FORMAT) {
	case V_jump: return SEQ3(
		SETG(R2, ADD(PC, U32(4))),
		SETL("_pc", ADD(PC, DISP)),
		JMP(VARL("_pc")));
	case VI_3operand: return SEQ3(
		SETG(R1, ADD(PC, U32(6))),
		SETL("_pc", ADD(PC, DISP)),
		JMP(VARL("_pc")));
	case XI_extended3: return SEQ3(
		SETG(R3, ADD(PC, U32(4))),
		SETL("_pc", R1V),
		JMP(VARL("_pc")));
	default: rz_warn_if_reached(); return NULL;
	}
}

static unsigned access_bits(V850_InstID id) {
	switch (id) {
	case V850_SLDB:
	case V850_SLDBU:
	case V850_LDB:
	case V850_LDBU:
	case V850_SSTB:
	case V850_STB: return 8;
	case V850_SLDH:
	case V850_SLDHU:
	case V850_LDH:
	case V850_LDHU:
	case V850_SSTH:
	case V850_STH: return 16;
	case V850_LDDW:
	case V850_STDW: return 64;
	default: return 32;
	}
}

static RzILOpPure *access_address(const V850AnalysisContext *ctx) {
	return ADD(V850_FORMAT == IV_load_store16 ? VARG("ep") : R1V, DISP);
}

static RzAnalysisLiftedILOp lift_ld(const V850AnalysisContext *ctx) {
	const unsigned B = access_bits(ctx->x->id);
	const ut8 dst = V850_FORMAT == XIV_load_store48 ? R3_ : R2_;
	if (B == 64) {
		if (dst & 1) {
			// The pairs of registers start with an even one
			return NULL;
		}
		return SEQ4(
			SETL("_adr", access_address(ctx)),
			SETL("_src_v", LOADW(B, VARL("_adr"))),
			set_gr(dst, UNSIGNED(32, VARL("_src_v"))),
			SETG(GR_get(dst + 1), UNSIGNED(32, shr0(VARL("_src_v"), U32(32)))));
	}

	RzILOpPure *val = LOADW(B, VARL("_adr"));
	switch (ctx->x->id) {
	case V850_SLDB:
	case V850_LDB:
	case V850_SLDH:
	case V850_LDH:
		val = LET("_v", UNSIGNED(32, val), isext32(VARLP("_v"), B));
		break;
	default:
		if (B < 32) {
			val = UNSIGNED(32, val);
		}
		break;
	}
	return SEQ2(
		SETL("_adr", access_address(ctx)),
		set_gr(dst, val));
}

static RzAnalysisLiftedILOp lift_st(const V850AnalysisContext *ctx) {
	const unsigned B = access_bits(ctx->x->id);
	const ut8 src = V850_FORMAT == XIV_load_store48 ? R3_ : R2_;
	if (B == 64 && src & 1) {
		return NULL;
	}
	RzILOpPure *val = VARG(GR_get(src));
	if (B < 32) {
		val = UNSIGNED(B, val);
	} else if (B == 64) {
		val = APPEND(VARG(GR_get(src + 1)), val);
	}
	return SEQ2(
		SETL("_adr", access_address(ctx)),
		STOREW(VARL("_adr"), val));
}

/**
 * \brief Lift the exceptions of the EI level (TRAP and SYSCALL)
 * \param target The address of the handler. It is read after the change of the PSW.
 */
static RzAnalysisLiftedILOp lift_ei_exception(const V850AnalysisContext *ctx, ut32 cause, RzILOpEffect *target) {
	return SEQ5(
		SETG("EIPC", ADD(PC, U32(ctx->x->byte_size))),
		SETG("EIPSW", VARG("PSW")),
		SETG("EIIC", U32(cause)),
		SETGbs("PSW", 3,
			"UM", IL_FALSE,
			"EP", IL_TRUE,
			"ID", IL_TRUE),
		target);
}

static RzAnalysisLiftedILOp lift_fe_exception(ut32 return_address, ut32 cause, ut32 handler) {
	return SEQ5(
		SETG("FEPC", U32(return_address)),
		SETG("FEPSW", VARG("PSW")),
		SETG("FEIC", U32(cause)),
		SETGbs("PSW", 4,
			"UM", IL_FALSE,
			"NP", IL_TRUE,
			"EP", IL_TRUE,
			"ID", IL_TRUE),
		JMP(U32(handler)));
}

static RzILOpPure *rotl32(RzILOpPure *x, RzILOpPure *y) {
	return LET("_expr", x,
		LET("_n", y,
			LOGOR(SHIFTL0(VARLP("_expr"), VARLP("_n")),
				SHIFTR0(VARLP("_expr"), SUB(U32(32), VARLP("_n"))))));
}

static RzAnalysisLiftedILOp lift_rotl(const V850AnalysisContext *ctx) {
	const bool is_register = extract(ctx->x->d, 16, 11) == 0b00011000110;
	RzILOpPure *n = is_register ? LOGAND(R1V, U32(0x1f)) : U32(ctx->x->imm);
	return SEQ3(
		SETL("result", rotl32(R2V, DUP(n))),
		logic_flags_with_carry(AND(LSB(VARL("result")), NON_ZERO(n))),
		set_gr(R3_, VARL("result")));
}

// The lower 2 bits of the stack pointer are ignored by accesses.
#define STACK_ADDRESS LOGAND(VARL("_tmp"), U32(~0b11u))

static bool cons_push(RzILOpEffect **y, ut8 reg) {
	return cons(y, SETL("_tmp", SUB(VARL("_tmp"), U32(4)))) &&
		cons(y, SETL("_adr", STACK_ADDRESS)) &&
		cons(y, STOREW(VARL("_adr"), VARG(GR_get(reg))));
}

static bool cons_pop(RzILOpEffect **y, ut8 reg) {
	return cons(y, SETL("_adr", STACK_ADDRESS)) &&
		cons(y, set_gr(reg, LOADW(32, VARL("_adr")))) &&
		cons(y, SETL("_tmp", ADD(VARL("_tmp"), U32(4))));
}

static RzAnalysisLiftedILOp lift_prepare(const V850AnalysisContext *ctx) {
	RzILOpEffect *y = SETL("_tmp", VARG("sp"));
	ut8 lst[12];
	unsigned n = 0;
	xiii_sorted_list(xiii_list(ctx->x), lst, &n, false);
	for (unsigned i = 0; i < n; ++i) {
		mnull(cons_push(&y, lst[i]));
	}
	mcons(&y, SETG("sp", SUB(VARL("_tmp"), shl0(U32(xiii_imm5(ctx->x)), U32(2)))));
	if ((xiii_sub_r1(ctx->x) & 0x7) == 0b011) {
		if (xiii_ff(ctx->x) == 0b00) {
			mcons(&y, SETG("ep", VARG("sp")));
		} else {
			mcons(&y, SETG("ep", U32(ctx->x->imm)));
		}
	}
	return y;
}

static RzAnalysisLiftedILOp lift_dispose(const V850AnalysisContext *ctx) {
	RzILOpEffect *y = SETL("_tmp", ADD(VARG("sp"), shl0(U32(xiii_imm5(ctx->x)), U32(2))));
	ut8 lst[12];
	unsigned n = 0;
	xiii_sorted_list(xiii_list(ctx->x), lst, &n, true);
	for (unsigned i = 0; i < n; ++i) {
		mnull(cons_pop(&y, lst[i]));
	}
	ut8 r1 = xiii_sub_r1(ctx->x);
	if (r1) {
		// r1 can be sp
		mcons(&y, SETL("_pc", VARG(GR_get(r1))));
	}
	mcons(&y, SETG("sp", VARL("_tmp")));
	if (r1) {
		mcons(&y, JMP(VARL("_pc")));
	}
	return y;
}

static RzAnalysisLiftedILOp lift_mov(const V850AnalysisContext *ctx) {
	switch (V850_FORMAT) {
	case I_reg_reg: return SETG(R2, R1V);
	case II_imm_reg: return SETG(R2, IMM_V);
	case VI_3operand: return set_gr(R1_, U32(ctx->x->imm));
	default: rz_warn_if_reached(); return NULL;
	}
}

static RzAnalysisLiftedILOp lift_bins(const V850AnalysisContext *ctx) {
	const ut8 pos = bins_pos(ctx->x);
	const ut32 mask = (ut32)(((1ull << bins_width(ctx->x)) - 1) << pos);
	return lift_logic(R2_,
		LOGOR(LOGAND(R2V, U32(~mask)), LOGAND(shl0(R1V, U32(pos)), U32(mask))));
}

static RzILOpPure *slice32x(RzILOpPure *x, unsigned l, unsigned r) {
	return UNSIGNED(r + 1 - l, EXTRACT32(x, U32(l), U32(r + 1 - l)));
}

/**
 * \brief Lift the instructions which reorder the bytes or halfwords of reg2
 *
 * CY is set if one of these parts is zero. BSH and HSH only check those of the
 * lower halfword.
 */
static RzAnalysisLiftedILOp lift_swap(const V850AnalysisContext *ctx) {
	const bool is_byte = ctx->x->id == V850_BSH || ctx->x->id == V850_BSW;
	const bool is_word = ctx->x->id == V850_BSW || ctx->x->id == V850_HSW;
	RzILOpPure *result = NULL;
	switch (ctx->x->id) {
	case V850_BSH:
		result = APPEND(
			APPEND(slice32x(R2V, 16, 23), slice32x(R2V, 24, 31)),
			APPEND(slice32x(R2V, 0, 7), slice32x(R2V, 8, 15)));
		break;
	case V850_BSW:
		result = APPEND(
			APPEND(slice32x(R2V, 0, 7), slice32x(R2V, 8, 15)),
			APPEND(slice32x(R2V, 16, 23), slice32x(R2V, 24, 31)));
		break;
	case V850_HSW:
		result = APPEND(slice32x(R2V, 0, 15), slice32x(R2V, 16, 31));
		break;
	default: // V850_HSH
		result = R2V;
		break;
	}
	const unsigned step = is_byte ? 8 : 16;
	const ut32 part = is_byte ? 0xff : 0xffff;
	RzILOpBool *carry = IS_ZERO(LOGAND(VARL("result"), U32(part)));
	for (unsigned i = step; i < (is_word ? 32 : 16); i += step) {
		carry = OR(carry, IS_ZERO(LOGAND(VARL("result"), U32(part << i))));
	}
	return SEQ3(
		SETL("result", result),
		SETGbs("PSW", 4,
			"CY", carry,
			"OV", IL_FALSE,
			"S", MSB(VARL("result")),
			"Z", IS_ZERO(is_word ? VARL("result") : LH(VARL("result")))),
		set_gr(R3_, VARL("result")));
}

static RzAnalysisLiftedILOp lift_callt(const V850AnalysisContext *ctx) {
	return SEQ4(
		SETG("CTPC", ADD(PC, U32(2))),
		copy_flags("CTPSW", "PSW"),
		SETL("_adr", ADD(VARG("CTBP"), U32(ctx->x->imm))),
		JMP(ADD(VARG("CTBP"), UNSIGNED(32, LOADW(16, VARL("_adr"))))));
}

static RzAnalysisLiftedILOp lift_caxi(const V850AnalysisContext *ctx) {
	return SEQ5(
		SETL("_adr", R1V),
		SETL("_token", LOADW(32, VARL("_adr"))),
		lift_sum(R2V, VARL("_token"), NULL, SUM_SUBTRACT),
		STOREW(VARL("_adr"), ITE(IS_ZERO(VARL("result")), R3V, VARL("_token"))),
		set_gr(R3_, VARL("_token")));
}

static RzAnalysisLiftedILOp lift_ldl_w(const V850AnalysisContext *ctx) {
	return SEQ2(
		SETL("_adr", R1V),
		set_gr(R3_, LOADW(32, VARL("_adr")))
		// TODO: LLbit
	);
}

static RzAnalysisLiftedILOp lift_stc_w(const V850AnalysisContext *ctx) {
	return SEQ3(
		SETL("_adr", R1V),
		SETL("_data", R3V),
		STOREW(VARL("_adr"), VARL("_data"))
		// TODO: LLbit
	);
}

static RzAnalysisLiftedILOp lift_popsp(const V850AnalysisContext *ctx) {
	const int first = xi_rh(ctx->x);
	const int last = xi_rt(ctx->x);
	if (first > last) {
		return NOP();
	}
	RzILOpEffect *y = SETL("_tmp", VARG("sp"));
	for (int cur = last; cur >= first; --cur) {
		// The value of sp is skipped
		mnull(cons_pop(&y, cur == V850_SP ? V850_ZERO : cur));
	}
	mcons(&y, SETG("sp", VARL("_tmp")));
	return y;
}

static RzAnalysisLiftedILOp lift_pushsp(const V850AnalysisContext *ctx) {
	const int first = xi_rh(ctx->x);
	const int last = xi_rt(ctx->x);
	if (first > last) {
		return NOP();
	}
	RzILOpEffect *y = SETL("_tmp", VARG("sp"));
	for (int cur = first; cur <= last; ++cur) {
		mnull(cons_push(&y, cur));
	}
	mcons(&y, SETG("sp", VARL("_tmp")));
	return y;
}

/**
 * \brief Lift the search for the first 0 or 1 from the left or right side
 */
static RzAnalysisLiftedILOp lift_sch(const V850AnalysisContext *ctx) {
	const bool one = ctx->x->id == V850_SCH1L || ctx->x->id == V850_SCH1R;
	const bool left = ctx->x->id == V850_SCH0L || ctx->x->id == V850_SCH1L;
	RzILOpPure *bit = left ? MSB(VARL("_tmp")) : LSB(VARL("_tmp"));
	RzILOpPure *next = left ? shl0(VARL("_tmp"), U32(1)) : shr0(VARL("_tmp"), U32(1));

	RzILOpEffect *y = SEQ3(
		SETL("_i", U32(0)),
		SETL("_tmp", R2V),
		REPEAT(AND(one ? INV(bit) : bit, ULT(VARL("_i"), U32(32))),
			SEQ2(
				SETL("_i", ADD(VARL("_i"), U32(1))),
				SETL("_tmp", next))));
	mcons(&y, set_gr(R3_, ITE(EQ(VARL("_i"), U32(32)), U32(0), ADD(VARL("_i"), U32(1)))));
	mcons(&y,
		SETGbs("PSW", 4,
			"CY", EQ(VARL("_i"), U32(31)),
			"OV", IL_FALSE,
			"S", IL_FALSE,
			"Z", EQ(VARL("_i"), U32(32))));
	return y;
}

#define SCCFG_SIZE LOGAND(VARG("SCCFG"), U32(0xff))

static RzAnalysisLiftedILOp lift_syscall(const V850AnalysisContext *ctx) {
	const ut8 vector = x_vector8(ctx->x);
	return lift_ei_exception(ctx, 0x8000 + vector,
		SEQ2(
			SETL("_adr",
				ITE(ULE(U32(vector), SCCFG_SIZE),
					ADD(VARG("SCBP"), SHIFTL0(U32(vector), U32(2))), VARG("SCBP"))),
			JMP(ADD(VARG("SCBP"), LOADW(32, VARL("_adr"))))));
}

static RzAnalysisLiftedILOp lift_loop(const V850AnalysisContext *ctx) {
	return SEQ3(
		lift_sum(R1V, U32(0xffffffff), NULL, 0),
		SETG(R1, VARL("result")),
		BRANCH(NON_ZERO(VARL("result")),
			JMP(SUB(PC, U32(ctx->x->disp))),
			NOP()));
}

/**
 * \brief Lift a division of reg2, which stores the remainder if it has a third register
 */
static RzAnalysisLiftedILOp lift_div(const V850AnalysisContext *ctx, RZ_OWN RzILOpPure *divisor, bool is_signed) {
	RzILOpPure *overflow = IS_ZERO(DUP(divisor));
	if (is_signed) {
		overflow = OR(overflow, AND(EQ(R2V, U32(0x80000000)), EQ(DUP(divisor), U32(0xffffffff))));
	}
	RzILOpEffect *y = SETL("result", is_signed ? SDIV(R2V, DUP(divisor)) : DIV(R2V, DUP(divisor)));
	if (V850_FORMAT == XI_extended3) {
		// SMOD() has the sign of the divisor, but this one the sign of the dividend
		mcons(&y, SETL("_remainder", SUB(R2V, MUL(VARL("result"), DUP(divisor)))));
	}
	rz_il_op_pure_free(divisor);
	mcons(&y, SETGbs("PSW", 3, "OV", overflow, "S", MSB(VARL("result")), "Z", IS_ZERO(VARL("result"))));
	mcons(&y, set_gr(R2_, VARL("result")));
	if (V850_FORMAT == XI_extended3) {
		// If both registers are the same, it holds the remainder
		mcons(&y, set_gr(R3_, VARL("_remainder")));
	}
	return y;
}

static RzAnalysisLiftedILOp lift_mac(const V850AnalysisContext *ctx) {
	const ut8 addend = xi_reg3(ctx->x), dst = xi_reg4(ctx->x);
	RzILOpPure *product = ctx->x->id == V850_MAC
		? MUL(SIGNED(64, R2V), SIGNED(64, R1V))
		: MUL(UNSIGNED(64, R2V), UNSIGNED(64, R1V));
	return SEQ3(
		SETL("result", ADD(product, APPEND(VARG(GR_get(addend + 1)), VARG(GR_get(addend))))),
		set_gr(dst, UNSIGNED(32, VARL("result"))),
		SETG(GR_get(dst + 1), UNSIGNED(32, shr0(VARL("result"), U32(32)))));
}

static RzAnalysisLiftedILOp lift_mulu(const V850AnalysisContext *ctx) {
	return SEQ3(
		SETL("_v", MUL(UNSIGNED(64, R2V), UNSIGNED(64, V850_FORMAT == XII_extended4 ? U32(ctx->x->imm) : R1V))),
		set_gr(R2_, UNSIGNED(32, VARL("_v"))),
		set_gr(R3_, UNSIGNED(32, shr0(VARL("_v"), U32(32)))));
}

static RzAnalysisLiftedILOp lift_system_register(const V850AnalysisContext *ctx) {
	const bool load = ctx->x->id == V850_LDSR;
	const char *name = SR_get(load ? LDSR_regID : STSR_regID, selID);
	if (!name) {
		return NULL;
	}
	return load ? SETG(name, R1V) : set_gr(R2_, VARG(name));
}

RzAnalysisLiftedILOp v850_il_op(const V850AnalysisContext *ctx) {
	const bool is_imm5 = V850_FORMAT == II_imm_reg;
	const ut8 dst = V850_FORMAT == XI_extended3 ? R3_ : R2_;
	switch (ctx->x->id) {
	case V850_MOV: return lift_mov(ctx);
	case V850_MOVEA: return SETG(R2, ADD(R1V, IMM_V));
	case V850_MOVHI: return SETG(R2, ADD(R1V, U32(ctx->x->imm << 16)));
	case V850_SSTB:
	case V850_SSTH:
	case V850_SSTW:
	case V850_STB:
	case V850_STH:
	case V850_STW:
	case V850_STDW: return lift_st(ctx);
	case V850_SLDB:
	case V850_SLDBU:
	case V850_SLDH:
	case V850_SLDHU:
	case V850_SLDW:
	case V850_LDB:
	case V850_LDBU:
	case V850_LDH:
	case V850_LDHU:
	case V850_LDW:
	case V850_LDDW: return lift_ld(ctx);
	case V850_LDLW: return lift_ldl_w(ctx);
	case V850_STCW: return lift_stc_w(ctx);
	case V850_NOT: return lift_logic(R2_, LOGNOT(R1V));
	case V850_DIVH: return lift_div(ctx, isext32(R1V, 16), true);
	case V850_DIVHU: return lift_div(ctx, LH(R1V), false);
	case V850_DIVQ:
	case V850_DIV: return lift_div(ctx, R1V, true);
	case V850_DIVQU:
	case V850_DIVU: return lift_div(ctx, R1V, false);
	case V850_JMP: return JMP(LOGAND(V850_FORMAT == I_reg_reg ? R1V : ADD(R1V, DISP), U32(0xfffffffe)));
	case V850_JARL: return lift_jarl(ctx);
	case V850_JR: return JMP(U32(V850_target(ctx->x)));
	case V850_OR: return lift_logic(R2_, LOGOR(R2V, R1V));
	case V850_ORI: return lift_logic(R2_, LOGOR(R1V, IMM_V));
	case V850_XOR: return lift_logic(R2_, LOGXOR(R2V, R1V));
	case V850_XORI: return lift_logic(R2_, LOGXOR(R1V, IMM_V));
	case V850_AND: return lift_logic(R2_, LOGAND(R2V, R1V));
	case V850_ANDI: return lift_logic(R2_, LOGAND(R1V, IMM_V));
	case V850_TST: return SEQ2(SETL("result", LOGAND(R2V, R1V)), logic_flags());
	case V850_MULH: return SETG(R2, MUL(isext32(R2V, 16), is_imm5 ? IMM_V : isext32(R1V, 16)));
	case V850_MULHI: return SETG(R2, MUL(isext32(R1V, 16), IMM_V));
	case V850_MULU: return lift_mulu(ctx);
	case V850_MAC:
	case V850_MACU: return lift_mac(ctx);
	case V850_CMP: return lift_sum(R2V, is_imm5 ? IMM_V : R1V, NULL, SUM_SUBTRACT);
	case V850_CALLT: return lift_callt(ctx);
	case V850_CAXI: return lift_caxi(ctx);
	case V850_CLL: return NOP(); // TODO: LLbit atomic manipulation link
	case V850_CMOV: return set_gr(R3_, ITE(condition_table(xi_cond(ctx->x)), V850_FORMAT == XII_extended4 ? IMM_V : R1V, R2V));
	case V850_CTRET: return SEQ2(copy_flags("PSW", "CTPSW"), JMP(VARG("CTPC")));
	case V850_SUB: return lift_add(R2_, R2V, R1V, NULL, SUM_SUBTRACT);
	case V850_SUBR: return lift_add(R2_, R1V, R2V, NULL, SUM_SUBTRACT);
	case V850_SATADD: return lift_add(dst, R2V, is_imm5 ? IMM_V : R1V, NULL, SUM_SATURATE);
	case V850_SATSUB: return lift_add(dst, R2V, R1V, NULL, SUM_SUBTRACT | SUM_SATURATE);
	case V850_SATSUBI: return lift_add(R2_, R1V, IMM_V, NULL, SUM_SUBTRACT | SUM_SATURATE);
	case V850_SATSUBR: return lift_add(R2_, R1V, R2V, NULL, SUM_SUBTRACT | SUM_SATURATE);
	case V850_ADD: return lift_add(R2_, R2V, is_imm5 ? IMM_V : R1V, NULL, 0);
	case V850_ADDI: return lift_add(R2_, R1V, IMM_V, NULL, 0);
	case V850_ADF: return lift_add(R3_, R2V, R1V, condition_table(xi_cond(ctx->x)), 0);
	case V850_SBF: return lift_add(R3_, R2V, R1V, condition_table(xi_cond(ctx->x)), SUM_SUBTRACT);
	case V850_BCOND: return lift_bcond(ctx);
	case V850_BINS: return lift_bins(ctx);
	case V850_BSH:
	case V850_BSW:
	case V850_HSH:
	case V850_HSW: return lift_swap(ctx);
	case V850_CLR1:
	case V850_SET1:
	case V850_NOT1:
	case V850_TST1: return lift_bit(ctx);
	case V850_SHL:
	case V850_SHR:
	case V850_SAR: return lift_shift(ctx);
	case V850_ROTL: return lift_rotl(ctx);
	case V850_SETF: return set_gr(R2_, ITE(condition_table(get_cond(ctx->x)), U32(1), U32(0)));
	case V850_SASF: return set_gr(R2_, LOGOR(SHIFTL0(R2V, U32(1)), ITE(condition_table(get_cond(ctx->x)), U32(1), U32(0))));
	case V850_LDSR:
	case V850_STSR: return lift_system_register(ctx);
	case V850_SCH0L:
	case V850_SCH0R:
	case V850_SCH1L:
	case V850_SCH1R: return lift_sch(ctx);
	case V850_SWITCH:
		return SEQ2(
			SETL("_adr", ADD(ADD(PC, U32(2)), SHIFTL0(R1V, U32(1)))),
			JMP(ADD(ADD(PC, U32(2)), SHIFTL0(isext32(UNSIGNED(32, LOADW(16, VARL("_adr"))), 16), U32(1)))));

	case V850_SXB: return set_gr(R1_, isext32(R1V, 8));
	case V850_SXH: return set_gr(R1_, isext32(R1V, 16));
	case V850_ZXB: return set_gr(R1_, LOGAND(R1V, U32(0xff)));
	case V850_ZXH: return set_gr(R1_, LH(R1V));

	case V850_SYSCALL: return lift_syscall(ctx);
	case V850_TRAP: return lift_ei_exception(ctx, 0x40 + R1_, JMP(U32(R1_ < 0x10 ? 0x40 : 0x50)));
	case V850_FETRAP: return lift_fe_exception(PC_ + 2, 0x30 + i_vec4(ctx->x), 0x30);
	case V850_RIE: return lift_fe_exception(PC_, 0x60, 0x60);
	case V850_DI: return SETGb("PSW", "ID", IL_TRUE);
	case V850_EI: return SETGb("PSW", "ID", IL_FALSE);
	case V850_EIRET: return SEQ2(SETG("PSW", VARG("EIPSW")), JMP(VARG("EIPC")));
	case V850_FERET: return SEQ2(SETG("PSW", VARG("FEPSW")), JMP(VARG("FEPC")));
	case V850_PREPARE: return lift_prepare(ctx);
	case V850_DISPOSE: return lift_dispose(ctx);
	case V850_POPSP: return lift_popsp(ctx);
	case V850_PUSHSP: return lift_pushsp(ctx);
	case V850_LOOP: return lift_loop(ctx);
	case V850_HALT:
	case V850_SNOOZE:
	case V850_SYNCE:
	case V850_SYNCI:
	case V850_SYNCM:
	case V850_SYNCP:
	case V850_NOP: return NOP();
	default: break;
	}

	return NULL;
}
