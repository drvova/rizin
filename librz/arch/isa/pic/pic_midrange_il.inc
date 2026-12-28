// SPDX-FileCopyrightText: 2023 Siddharth Mishra <admin@brightprogrammer.in>
// SPDX-FileCopyrightText: 2024 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_il/rz_il_opbuilder_begin.h>
#include "analysis_private.h"
#include "pic_baseline.h"
#include "pic_midrange.h"
#include "pic_il.inc"

/**
 * \file
 * RzIL of the mid-range and the baseline instructions.
 *
 * The data memory with the special function registers is the memory 0. The
 * registers up to INTCON and the common RAM are the same in all banks, so they
 * are always accessed in bank 0. `_bank` mirrors the BSR.
 *
 * The baseline has an FSR of 8 bits, and neither BSR, WREG nor PCLATH are mapped
 * to memory: W is the register `wreg`, the upper bits of the FSR select the bank
 * and the page of the program memory is in the STATUS register. Only few devices
 * have a BSR, `_bank` is 0 on the others.
 *
 * The program counter counts instructions, which have two bytes here.
 *
 * TOSH and TOSL hold the top of the return address stack, and `_callers` the 15
 * entries below it, the next one in the lowest bits. These are the 16 levels of the
 * enhanced mid-range, which includes the 8 ones of the older devices. The stack is
 * circular: when it is empty, returns start again with the last entry. The
 * baseline only has 2 levels, a return copies the second one to the first one.
 */

enum {
	INDF0,
	INDF1,
	PCL,
	STATUS,
	FSR0L,
	FSR0H,
	FSR1L,
	FSR1H,
	BSR,
	WREG,
	PCLATH,
	INTCON,
} GPRs;

enum {
	COMMON_RAM = 0x70, ///< First register of the common RAM of the mid-range devices
	OPTION_REG = 0x95,
	TOSL = 0xfee,
	TOSH = 0xfef,
	CALLERS_BITS = 15 * 16, ///< Size of `_callers`
	BASELINE_BANKED = 0x10 ///< First register which has banks on the baseline devices
};

enum {
	C,
	DC,
	Z,
	PD,
	TO
} STATUS_Register;

#define STATUS_FLAGS     ((1 << C) | (1 << DC) | (1 << Z))
#define STATUS_READ_ONLY ((1 << PD) | (1 << TO))
#define INTCON_GIE       (1 << 7)

typedef struct pic_midrange_il_context_t {
	const PicMidrangeOp *x;
} PicMidrangeILContext;

typedef RzILOpEffect *(*pic_midrange_il_handler)(RZ_NONNULL const PicMidrangeILContext *);

#define IL_LIFTER(op)      pic_midrange_##op##_il_lifter
#define IL_LIFTER_IMPL(op) static RzILOpEffect *pic_midrange_##op##_il_lifter( \
	RZ_NONNULL const PicMidrangeILContext *ctx)

#define K        (ctx->x->args.k)
#define D        (ctx->x->args.d)
#define F        (ctx->x->args.f)
#define B        (ctx->x->args.b)
#define N        (ctx->x->args.n)
#define NEXT_PC  (ctx->x->addr + 2)
#define SKIP_PC  (ctx->x->addr + 4)
#define BASELINE (ctx->x->baseline)
#define RES      VARL("_res")

static RzILOpPure *core_register(ut16 i) {
	return LOAD(U16(i));
}

static RzILOpPure *fsr_value(const PicMidrangeILContext *ctx, ut8 n) {
	if (BASELINE) {
		// the first registers of each bank are those of bank 0
		return UNSIGNED(16, ITE(NON_ZERO(LOGAND(core_register(FSR0L), U8(BASELINE_BANKED))), LOGAND(core_register(FSR0L), U8(0x7f)), LOGAND(core_register(FSR0L), U8(0x0f))));
	}
	return APPEND(core_register(2 * n + FSR0H), core_register(2 * n + FSR0L));
}

static RzILOpEffect *set_fsr(ut8 n, RzILOpPure *x) {
	return SEQ3(
		SETL("_fsr", x),
		STORE(U16(2 * n + FSR0H), UNSIGNED(8, SHIFTR0(VARL("_fsr"), U8(8)))),
		STORE(U16(2 * n + FSR0L), UNSIGNED(8, VARL("_fsr"))));
}

static RzILOpPure *register_address(const PicMidrangeILContext *ctx, ut16 i) {
	if (i == INDF0 || (i == INDF1 && !BASELINE)) {
		return fsr_value(ctx, i);
	}
	if (BASELINE) {
		if (i < BASELINE_BANKED) {
			return U16(i);
		}
		RzILOpPure *bank = LOGOR(LOGAND(core_register(FSR0L), U8(0x60)), SHIFTL0(VARG("_bank"), U8(5)));
		return ADD(U16(i), UNSIGNED(16, bank));
	}
	if (i <= INTCON || i >= COMMON_RAM) {
		return U16(i);
	}
	return ADD(U16(i), MUL(UNSIGNED(16, VARG("_bank")), U16(0x80)));
}

static RzILOpPure *register_i(const PicMidrangeILContext *ctx, ut16 i) {
	if (i == PCL) {
		return U8(NEXT_PC >> 1);
	}
	return LOAD(register_address(ctx, i));
}

/** \brief Jump to an instruction, \p x is the number of the instruction with 16 bits. */
static RzILOpEffect *jump_to(RzILOpPure *x) {
	return JMP(SHIFTL0(x, U8(1)));
}

/** \brief The bits of the program counter above \p mask, for a call or a jump. */
static RzILOpPure *program_page(const PicMidrangeILContext *ctx, ut8 mask) {
	if (BASELINE) {
		return SHIFTL0(UNSIGNED(16, LOGAND(core_register(STATUS), U8(0x60))), U8(4));
	}
	return SHIFTL0(UNSIGNED(16, LOGAND(core_register(PCLATH), U8(mask))), U8(8));
}

/**
 * \brief Write a register
 * \param x value which must not read the register again after a jump
 * \param affects_flags whether the instruction affects flags. It does not write those of the
 * STATUS register then, if that is its destination.
 *
 * It is a jump for the register PCL, so nothing may follow.
 */
static RzILOpEffect *set_register_i(const PicMidrangeILContext *ctx, ut16 i, RzILOpPure *x, bool affects_flags) {
	switch (i) {
	case PCL:
		return jump_to(LOGOR(program_page(ctx, 0x7f), UNSIGNED(16, x)));
	case STATUS: {
		ut8 keep = STATUS_READ_ONLY | (affects_flags ? STATUS_FLAGS : 0);
		return STORE(U16(STATUS), LOGOR(LOGAND(x, U8((ut8)~keep)), LOGAND(core_register(STATUS), U8(keep))));
	}
	case BSR:
		if (!BASELINE) {
			return SEQ2(
				STORE(U16(BSR), x),
				SETG("_bank", LOGAND(core_register(BSR), U8(0x3f))));
		}
		break;
	default:
		break;
	}
	return STORE(register_address(ctx, i), x);
}

static RzILOpPure *w_value(const PicMidrangeILContext *ctx) {
	return BASELINE ? VARG("wreg") : core_register(WREG);
}

static RzILOpEffect *set_w(const PicMidrangeILContext *ctx, RzILOpPure *x) {
	return BASELINE ? SETG("wreg", x) : STORE(U16(WREG), x);
}

#define VRW          w_value(ctx)
#define SET_W(x)     set_w(ctx, x)
#define VRF          register_i(ctx, F)
#define SET_F(x)     set_register_i(ctx, F, x, false)
#define VCARRY       BOOL_TO_BV(pic_il_bit(core_register(STATUS), C), 16)
#define VTOS         APPEND(LOAD(U16(TOSH)), LOAD(U16(TOSL)))
#define PUSH_NEXT_PC SEQ3( \
	SETG("_callers", APPEND(UNSIGNED(CALLERS_BITS - 16, VARG("_callers")), VTOS)), \
	STORE(U16(TOSH), U8(NEXT_PC >> 8)), \
	STORE(U16(TOSL), U8(NEXT_PC)))

/** \brief Remove the top of the return address stack and jump to it. */
static RzILOpEffect *pop_and_jump(const PicMidrangeILContext *ctx) {
	RzILOpEffect *pop = SEQ2(
		STORE(U16(TOSH), UNSIGNED(8, SHIFTR0(VARG("_callers"), U8(8)))),
		STORE(U16(TOSL), UNSIGNED(8, VARG("_callers"))));
	if (!BASELINE) {
		RzILOpPure *below = UNSIGNED(CALLERS_BITS - 16, SHIFTR0(VARG("_callers"), U8(16)));
		pop = SEQ2(pop, SETG("_callers", APPEND(VARL("_pc"), below)));
	}
	return SEQ3(
		SETL("_pc", VTOS),
		pop,
		JMP(VARL("_pc")));
}

/**
 * \brief Set the flags in \p mask of the STATUS register
 *
 * Z depends on the local variable `_res`, the others are the local variables
 * `_c` and `_dc`.
 */
static RzILOpEffect *set_flags(ut8 mask) {
	RzILOpPure *status = LOGAND(core_register(STATUS), U8((ut8)~mask));
	if (mask & (1 << C)) {
		status = LOGOR(status, pic_il_flag(VARL("_c"), C));
	}
	if (mask & (1 << DC)) {
		status = LOGOR(status, pic_il_flag(VARL("_dc"), DC));
	}
	if (mask & (1 << Z)) {
		status = LOGOR(status, pic_il_flag(IS_ZERO(RES), Z));
	}
	return STORE(U16(STATUS), status);
}

/** \brief Write `_res` to W or to the register `f`, and set the flags in \p mask. */
static RzILOpEffect *set_dest(const PicMidrangeILContext *ctx, ut8 mask) {
	RzILOpEffect *write = D ? set_register_i(ctx, F, RES, mask != 0) : SET_W(RES);
	if (!mask) {
		return write;
	}
	if (D && F == PCL) {
		return SEQ2(set_flags(mask), write);
	}
	return SEQ2(write, set_flags(mask));
}

static RzILOpEffect *arithmetic(const PicMidrangeILContext *ctx, RzILOpPure *a, RzILOpPure *b, RzILOpPure *carry) {
	return SEQ2(
		pic_il_add(a, b, carry),
		set_dest(ctx, STATUS_FLAGS));
}

static RzILOpEffect *arithmetic_w(const PicMidrangeILContext *ctx, RzILOpPure *a, RzILOpPure *b, RzILOpPure *carry) {
	return SEQ3(
		pic_il_add(a, b, carry),
		SET_W(RES),
		set_flags(STATUS_FLAGS));
}

static RzILOpEffect *logic(const PicMidrangeILContext *ctx, RzILOpPure *x) {
	return SEQ2(
		SETL("_res", x),
		set_dest(ctx, 1 << Z));
}

static RzILOpEffect *logic_w(const PicMidrangeILContext *ctx, RzILOpPure *x) {
	return SEQ3(
		SETL("_res", x),
		SET_W(RES),
		set_flags(1 << Z));
}

static RzILOpEffect *skip_if(const PicMidrangeILContext *ctx, RzILOpBool *condition) {
	return BRANCH(condition, JMP(U16(SKIP_PC)), NOP());
}

static RzILOpEffect *skip_if_zero(const PicMidrangeILContext *ctx, RzILOpPure *x) {
	if (D && F == PCL) {
		return SET_F(x);
	}
	return SEQ3(
		SETL("_res", x),
		set_dest(ctx, 0),
		skip_if(ctx, IS_ZERO(RES)));
}

/** \brief Shift or rotate the register `f`, \p carry is the bit which gets lost. */
static RzILOpEffect *shift(const PicMidrangeILContext *ctx, RzILOpBool *carry, RzILOpPure *x, ut8 mask) {
	return SEQ4(
		SETL("_f", VRF),
		SETL("_c", carry),
		SETL("_res", x),
		set_dest(ctx, mask));
}

#define VF       VARL("_f")
#define VCARRY8  BOOL_TO_BV(pic_il_bit(core_register(STATUS), C), 8)
#define NOT_VRW  LOGNOT(VRW)
#define NO_CARRY U16(0)
#define BORROW_0 U16(1)

IL_LIFTER_IMPL(NOP) {
	return NOP();
}

IL_LIFTER_IMPL(ADDLW) {
	return arithmetic_w(ctx, VRW, U8(K), NO_CARRY);
}

IL_LIFTER_IMPL(SUBLW) {
	return arithmetic_w(ctx, U8(K), NOT_VRW, BORROW_0);
}

IL_LIFTER_IMPL(ADDWF) {
	return arithmetic(ctx, VRF, VRW, NO_CARRY);
}

IL_LIFTER_IMPL(ADDWFC) {
	return arithmetic(ctx, VRF, VRW, VCARRY);
}

IL_LIFTER_IMPL(SUBWF) {
	return arithmetic(ctx, VRF, NOT_VRW, BORROW_0);
}

IL_LIFTER_IMPL(SUBWFB) {
	return arithmetic(ctx, VRF, NOT_VRW, VCARRY);
}

IL_LIFTER_IMPL(ANDLW) {
	return logic_w(ctx, LOGAND(VRW, U8(K)));
}

IL_LIFTER_IMPL(IORLW) {
	return logic_w(ctx, LOGOR(VRW, U8(K)));
}

IL_LIFTER_IMPL(XORLW) {
	return logic_w(ctx, LOGXOR(VRW, U8(K)));
}

IL_LIFTER_IMPL(ANDWF) {
	return logic(ctx, LOGAND(VRW, VRF));
}

IL_LIFTER_IMPL(IORWF) {
	return logic(ctx, LOGOR(VRW, VRF));
}

IL_LIFTER_IMPL(XORWF) {
	return logic(ctx, LOGXOR(VRW, VRF));
}

IL_LIFTER_IMPL(COMF) {
	return logic(ctx, LOGNOT(VRF));
}

IL_LIFTER_IMPL(DECF) {
	return logic(ctx, SUB(VRF, U8(1)));
}

IL_LIFTER_IMPL(INCF) {
	return logic(ctx, ADD(VRF, U8(1)));
}

IL_LIFTER_IMPL(MOVF) {
	return logic(ctx, VRF);
}

IL_LIFTER_IMPL(CLRF) {
	RzILOpEffect *write = set_register_i(ctx, F, U8(0), true);
	RzILOpEffect *flag = STORE(U16(STATUS), pic_il_bit_set(core_register(STATUS), Z, true));
	return F == PCL ? SEQ2(flag, write) : SEQ2(write, flag);
}

IL_LIFTER_IMPL(CLRW) {
	return SEQ2(
		SET_W(U8(0)),
		STORE(U16(STATUS), pic_il_bit_set(core_register(STATUS), Z, true)));
}

IL_LIFTER_IMPL(BCF) {
	return SET_F(pic_il_bit_set(VRF, B, false));
}

IL_LIFTER_IMPL(BSF) {
	return SET_F(pic_il_bit_set(VRF, B, true));
}

IL_LIFTER_IMPL(BTFSC) {
	return skip_if(ctx, INV(pic_il_bit(VRF, B)));
}

IL_LIFTER_IMPL(BTFSS) {
	return skip_if(ctx, pic_il_bit(VRF, B));
}

IL_LIFTER_IMPL(DECFSZ) {
	return skip_if_zero(ctx, SUB(VRF, U8(1)));
}

IL_LIFTER_IMPL(INCFSZ) {
	return skip_if_zero(ctx, ADD(VRF, U8(1)));
}

IL_LIFTER_IMPL(RLF) {
	return shift(ctx, MSB(VF), LOGOR(SHIFTL0(VF, U8(1)), VCARRY8), 1 << C);
}

IL_LIFTER_IMPL(RRF) {
	return shift(ctx, LSB(VF), LOGOR(SHIFTR0(VF, U8(1)), SHIFTL0(VCARRY8, U8(7))), 1 << C);
}

IL_LIFTER_IMPL(LSLF) {
	return shift(ctx, MSB(VF), SHIFTL0(VF, U8(1)), (1 << C) | (1 << Z));
}

IL_LIFTER_IMPL(LSRF) {
	return shift(ctx, LSB(VF), SHIFTR0(VF, U8(1)), (1 << C) | (1 << Z));
}

IL_LIFTER_IMPL(ASRF) {
	return shift(ctx, LSB(VF), SHIFTRA(VF, U8(1)), (1 << C) | (1 << Z));
}

IL_LIFTER_IMPL(SWAPF) {
	return SEQ3(
		SETL("_f", VRF),
		SETL("_res", LOGOR(SHIFTL0(VF, U8(4)), SHIFTR0(VF, U8(4)))),
		set_dest(ctx, 0));
}

IL_LIFTER_IMPL(MOVLW) {
	return SET_W(U8(K));
}

IL_LIFTER_IMPL(MOVWF) {
	return SET_F(VRW);
}

IL_LIFTER_IMPL(MOVLB) {
	if (BASELINE) {
		return SETG("_bank", U8(K));
	}
	return set_register_i(ctx, BSR, U8(K), false);
}

IL_LIFTER_IMPL(MOVLP) {
	return STORE(U16(PCLATH), U8(K));
}

IL_LIFTER_IMPL(OPTION) {
	// write-only and not mapped to memory on the baseline
	return BASELINE ? NOP() : STORE(U16(OPTION_REG), VRW);
}

IL_LIFTER_IMPL(TRIS) {
	// the TRIS registers are not mapped to one place on all devices, `tris` is the last written one
	return SETG("tris", VRW);
}

static RzILOpEffect *set_power_bits(bool power_down) {
	RzILOpPure *status = pic_il_bit_set(core_register(STATUS), TO, true);
	return STORE(U16(STATUS), pic_il_bit_set(status, PD, power_down));
}

IL_LIFTER_IMPL(CLRWDT) {
	return set_power_bits(true);
}

IL_LIFTER_IMPL(SLEEP) {
	return set_power_bits(false);
}

IL_LIFTER_IMPL(CALL) {
	return SEQ2(
		PUSH_NEXT_PC,
		jump_to(LOGOR(program_page(ctx, 0x78), U16(K))));
}

IL_LIFTER_IMPL(CALLW) {
	return SEQ2(
		PUSH_NEXT_PC,
		jump_to(LOGOR(program_page(ctx, 0x7f), UNSIGNED(16, VRW))));
}

IL_LIFTER_IMPL(GOTO) {
	return jump_to(LOGOR(program_page(ctx, 0x78), U16(K)));
}

IL_LIFTER_IMPL(BRA) {
	return JMP(U16(NEXT_PC + 2 * K));
}

IL_LIFTER_IMPL(BRW) {
	return JMP(ADD(U16(NEXT_PC), SHIFTL0(UNSIGNED(16, VRW), U8(1))));
}

IL_LIFTER_IMPL(RETURN) {
	return pop_and_jump(ctx);
}

IL_LIFTER_IMPL(RETFIE) {
	if (BASELINE) {
		return pop_and_jump(ctx);
	}
	return SEQ2(
		STORE(U16(INTCON), LOGOR(core_register(INTCON), U8(INTCON_GIE))),
		pop_and_jump(ctx));
}

IL_LIFTER_IMPL(RETLW) {
	return SEQ2(
		SET_W(U8(K)),
		pop_and_jump(ctx));
}

IL_LIFTER_IMPL(RESET) {
	return JMP(U16(0));
}

/** \brief The update of the FSR by an instruction with one of the modes ++FSR, --FSR, FSR++ and FSR--. */
static RzILOpEffect *step_fsr(const PicMidrangeILContext *ctx) {
	bool decrement = ctx->x->args.m & 1;
	return set_fsr(N, decrement ? SUB(fsr_value(ctx, N), U16(1)) : ADD(fsr_value(ctx, N), U16(1)));
}

static bool steps_after_access(const PicMidrangeILContext *ctx) {
	return ctx->x->args.m & 2;
}

IL_LIFTER_IMPL(MOVIW_1) {
	RzILOpEffect *load = SETL("_res", LOAD(fsr_value(ctx, N)));
	RzILOpEffect *step = step_fsr(ctx);
	return SEQ3(
		steps_after_access(ctx) ? SEQ2(load, step) : SEQ2(step, load),
		SET_W(RES),
		set_flags(1 << Z));
}

IL_LIFTER_IMPL(MOVIW_2) {
	return logic_w(ctx, LOAD(ADD(fsr_value(ctx, N), S16(K))));
}

IL_LIFTER_IMPL(MOVWI_1) {
	RzILOpEffect *store = STORE(fsr_value(ctx, N), VRW);
	RzILOpEffect *step = step_fsr(ctx);
	return steps_after_access(ctx) ? SEQ2(store, step) : SEQ2(step, store);
}

IL_LIFTER_IMPL(MOVWI_2) {
	return STORE(ADD(fsr_value(ctx, N), S16(K)), VRW);
}

IL_LIFTER_IMPL(ADDFSR) {
	return set_fsr(N, ADD(fsr_value(ctx, N), S16(K)));
}

#undef K
#undef D
#undef F
#undef B
#undef N
#undef NEXT_PC
#undef SKIP_PC
#undef BASELINE
#undef RES
#undef VRW
#undef SET_W
#undef VRF
#undef SET_F
#undef VCARRY
#undef VTOS
#undef PUSH_NEXT_PC
#undef VF
#undef VCARRY8
#undef NOT_VRW
#undef NO_CARRY
#undef BORROW_0

static const char *pic_midrange_reg_bindings[] = {
	"tris",
	"_bank",
	"_callers",
	NULL,
};

static const char *pic_baseline_reg_bindings[] = {
	"wreg",
	"tris",
	"_bank",
	"_callers",
	NULL,
};

/**
 * \brief Returns IL VM config for the PIC Mid-Range and Baseline devices.
 *
 * \param analysis \c RzAnalysis instance, its cpu selects the family.
 *
 * \return valid ptr to RzAnalysisILConfig on success, NULL otherwise.
 * */
RzAnalysisILConfig *pic_midrange_il_config(
	RZ_NONNULL RzAnalysis *analysis) {
	RzAnalysisILConfig *cfg = rz_analysis_il_config_new(16, false, 16);
	cfg->reg_bindings = is_pic_baseline(rz_analysis_get_cpu(analysis)) ? pic_baseline_reg_bindings : pic_midrange_reg_bindings;
	return cfg;
}
