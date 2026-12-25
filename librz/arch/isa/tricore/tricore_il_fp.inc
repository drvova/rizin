// SPDX-FileCopyrightText: 2024 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#define F32_SIGN         0x80000000u
#define F32_INFINITY     0x7f800000u ///< Also the bits of the exponent
#define F32_FRACTION     0x007fffffu
#define F32_QUIET        0x00400000u ///< Set in the quiet NaNs
#define F32_TWO_POWER_31 0x4f000000u
#define F32_TWO_POWER_32 0x4f800000u
#define F64_BIAS         1023
#define F64_FRACTION_LEN 52

#define F16_SIGN     0x8000u
#define F16_INFINITY 0x7c00u ///< Also the bits of the exponent
#define F16_FRACTION 0x03ffu
#define F16_QUIET    0x0200u

/// Results which are not a number, each for another reason
#define F32_QUIET_NAN 0x7fc00000u
#define F32_ADD_NAN   0x7fc00001u
#define F32_MUL_NAN   0x7fc00002u
#define F32_SQRT_NAN  0x7fc00004u
#define F32_DIV_NAN   0x7fc00008u

/**
 * \brief The rounding mode of PSW.RM as RzFloatRMode
 */
static RzILOpBitVector *rounding_mode(void) {
	return LET("rm", LOGAND(VARG("PSW"), U32(TRICORE_PSW_RM)),
		ITE(IS_ZERO(VARLP("rm")), U32(RZ_FLOAT_RMODE_RNE),
			ITE(EQ(VARLP("rm"), U32(1u << TRICORE_PSW_RM_SHIFT)), U32(RZ_FLOAT_RMODE_RTP),
				ITE(EQ(VARLP("rm"), U32(2u << TRICORE_PSW_RM_SHIFT)), U32(RZ_FLOAT_RMODE_RTN), U32(RZ_FLOAT_RMODE_RTZ)))));
}

static RzILOpBool *is_nan(RzILOpBitVector *x) {
	return UGT(LOGAND(x, U32(~F32_SIGN)), U32(F32_INFINITY));
}

static RzILOpBool *is_signaling_nan(RzILOpBitVector *x) {
	return AND(is_nan(x), IS_ZERO(LOGAND(DUP(x), U32(F32_QUIET))));
}

static RzILOpBool *is_infinite(RzILOpBitVector *x) {
	return EQ(LOGAND(x, U32(~F32_SIGN)), U32(F32_INFINITY));
}

static RzILOpBool *is_float_zero(RzILOpBitVector *x) {
	return IS_ZERO(LOGAND(x, U32(~F32_SIGN)));
}

static RzILOpBool *is_denormal(RzILOpBitVector *x) {
	return AND(IS_ZERO(LOGAND(x, U32(F32_INFINITY))), NON_ZERO(LOGAND(DUP(x), U32(F32_FRACTION))));
}

/**
 * \brief The FPU treats denormal numbers as zeros with the same sign.
 */
static RzILOpBitVector *without_denormal(RzILOpBitVector *x) {
	return ITE(IS_ZERO(LOGAND(x, U32(F32_INFINITY))), LOGAND(DUP(x), U32(F32_SIGN)), DUP(x));
}

/// New exception flags of an instruction. Those which are NULL are not changed by it.
typedef struct {
	RzILOpBool *invalid;
	RzILOpBool *overflow;
	RzILOpBool *divide_by_zero;
	RzILOpBool *underflow;
	RzILOpBool *inexact;
} FpuFlags;

/**
 * \brief Set the exception flags. FS is set if there is one of them now, the others are only ever set in the PSW.
 */
static RzILOpEffect *set_fpu_flags(FpuFlags flags) {
	const struct {
		const char *name;
		RzILOpBool *flag;
		ut32 bit;
	} items[] = {
		{ "set_FI", flags.invalid, TRICORE_PSW_FI },
		{ "set_FV", flags.overflow, TRICORE_PSW_FV },
		{ "set_FZ", flags.divide_by_zero, TRICORE_PSW_FZ },
		{ "set_FU", flags.underflow, TRICORE_PSW_FU },
		{ "set_FX", flags.inexact, TRICORE_PSW_FX },
	};
	RzILOpEffect *effect = NULL;
	RzILOpBitVector *bits = NULL;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(items); i++) {
		if (!items[i].flag) {
			continue;
		}
		effect = then(effect, SETG(items[i].name, items[i].flag));
		RzILOpBitVector *x = ITE(VARG(items[i].name), U32(TRICORE_PSW_FS | items[i].bit), U32(0));
		bits = bits ? LOGOR(bits, x) : x;
	}
	return then(effect, set_bits("PSW", TRICORE_PSW_FS, bits));
}

/**
 * \brief Set the flags and the destination from the rounded result in the local variable "result", which was computed
 * from the operands 1 to \p sources without denormal numbers. Denormal results are zeros.
 *
 * \param invalid_result  result if the operation is not possible with the operands
 */
static RzILOpEffect *finish_float(const RzAsmTriCoreContext *ctx, ut32 sources, RzILOpBitVector *invalid_result, bool division) {
	RzILOpBool *nan = is_nan(value(ctx, 1));
	RzILOpBool *signaling = is_signaling_nan(value(ctx, 1));
	for (ut32 i = 2; i <= sources; i++) {
		nan = OR(nan, is_nan(value(ctx, i)));
		signaling = OR(signaling, is_signaling_nan(value(ctx, i)));
	}
	const FpuFlags flags = {
		.invalid = OR(VARL("invalid"), signaling),
		.overflow = FEXCEPT(RZ_FLOAT_E_OVERFLOW, VARL("result")),
		.divide_by_zero = division ? FEXCEPT(RZ_FLOAT_E_DIV_ZERO, VARL("result")) : NULL,
		.underflow = VARL("underflow"),
		.inexact = OR(VARL("underflow"), FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result"))),
	};
	return SEQ6(
		SETL("bits", F2BV(VARL("result"))),
		SETL("nan", nan),
		SETL("invalid", AND(INV(VARL("nan")), is_nan(VARL("bits")))),
		SETL("underflow", AND(IS_ZERO(LOGAND(VARL("bits"), U32(F32_INFINITY))), OR(NON_ZERO(LOGAND(VARL("bits"), U32(F32_FRACTION))), FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result"))))),
		set_fpu_flags(flags),
		write_operand(ctx, 0,
			ITE(VARL("nan"), U32(F32_QUIET_NAN),
				ITE(VARL("invalid"), invalid_result,
					ITE(VARL("underflow"), LOGAND(VARL("bits"), U32(F32_SIGN)), VARL("bits"))))));
}

static RzILOpFloat *float_operand(const RzAsmTriCoreContext *ctx, ut32 i) {
	return FLOATV32(without_denormal(value(ctx, i)));
}

static RzILOpEffect *float_add(const RzAsmTriCoreContext *ctx, bool subtract) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	RzILOpFloat *a = float_operand(ctx, 1);
	RzILOpFloat *b = float_operand(ctx, 2);
	return SEQ2(
		SETL("result", subtract ? FSUB_DYN_RMODE(rounding_mode(), a, b) : FADD_DYN_RMODE(rounding_mode(), a, b)),
		finish_float(ctx, 2, U32(F32_ADD_NAN), false));
}

static RzILOpEffect *float_multiply(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	return SEQ2(
		SETL("result", FMUL_DYN_RMODE(rounding_mode(), float_operand(ctx, 1), float_operand(ctx, 2))),
		finish_float(ctx, 2, U32(F32_MUL_NAN), false));
}

static RzILOpEffect *float_divide(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	return SEQ2(
		SETL("result", FDIV_DYN_RMODE(rounding_mode(), float_operand(ctx, 1), float_operand(ctx, 2))),
		finish_float(ctx, 2, U32(F32_DIV_NAN), true));
}

/**
 * \brief madd.f and msub.f: D[d] + D[a] * D[b] or D[d] - D[a] * D[b], rounded once
 */
static RzILOpEffect *float_multiply_add(const RzAsmTriCoreContext *ctx, bool subtract) {
	if (!operands_are(ctx, "rrrr")) {
		return NULL;
	}
	RzILOpFloat *a = float_operand(ctx, 2);
	RzILOpBool *impossible_product = OR(
		AND(is_infinite(value(ctx, 2)), is_float_zero(without_denormal(value(ctx, 3)))),
		AND(is_float_zero(without_denormal(value(ctx, 2))), is_infinite(value(ctx, 3))));
	return SEQ3(
		SETL("result", FMAD_DYN_RMODE(rounding_mode(), subtract ? FNEG(a) : a, float_operand(ctx, 3), float_operand(ctx, 1))),
		SETL("impossible", impossible_product),
		finish_float(ctx, 3, ITE(VARL("impossible"), U32(F32_MUL_NAN), U32(F32_ADD_NAN)), false));
}

static RzILOpEffect *float_compare(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	RzILOpBool *results[] = {
		FLT(VARL("a"), VARL("b")),
		FEQ(VARL("a"), VARL("b")),
		FGT(VARL("a"), VARL("b")),
	};
	RzILOpBool *others[] = {
		VARL("nan"),
		is_denormal(value(ctx, 1)),
		is_denormal(value(ctx, 2)),
	};
	RzILOpBitVector *bits = U32(0);
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(results); i++) {
		bits = LOGOR(bits, ITE(AND(INV(VARL("nan")), results[i]), U32(1u << i), U32(0)));
	}
	for (ut32 i = 0; i < RZ_ARRAY_SIZE(others); i++) {
		bits = LOGOR(bits, ITE(others[i], U32(1u << (RZ_ARRAY_SIZE(results) + i)), U32(0)));
	}
	const FpuFlags flags = { .invalid = OR(is_signaling_nan(value(ctx, 1)), is_signaling_nan(value(ctx, 2))) };
	return SEQ5(
		SETL("a", FLOATV32(value(ctx, 1))),
		SETL("b", FLOATV32(value(ctx, 2))),
		SETL("nan", OR(is_nan(value(ctx, 1)), is_nan(value(ctx, 2)))),
		set_fpu_flags(flags),
		write_operand(ctx, 0, bits));
}

/**
 * \brief qseed.f: approximation of the inverse square root
 */
static RzILOpEffect *float_inverse_square_root(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	RzILOpFloat *root = FSQRT(RZ_FLOAT_RMODE_RNE, FLOATV32(VARL("a")));
	RzILOpBitVector *result = ITE(is_nan(value(ctx, 1)), U32(F32_QUIET_NAN),
		ITE(is_float_zero(VARL("a")), LOGOR(VARL("a"), U32(F32_INFINITY)),
			ITE(MSB(VARL("a")), U32(F32_SQRT_NAN), F2BV(FDIV(RZ_FLOAT_RMODE_RNE, F32(1.f), root)))));
	const FpuFlags flags = { .invalid = OR(is_signaling_nan(value(ctx, 1)), EQ(VARL("result"), U32(F32_SQRT_NAN))) };
	return SEQ4(
		SETL("a", without_denormal(value(ctx, 1))),
		SETL("result", result),
		set_fpu_flags(flags),
		write_operand(ctx, 0, VARL("result")));
}

/**
 * \brief The value 2^(\p exponent + \p count) as binary64. The count is a signed number with 9 bits.
 */
static RzILOpFloat *power_of_two(ut32 exponent, bool negative, RzILOpBitVector *count) {
	count = SIGNED(DOUBLE_WORD_BITS, UNSIGNED(9, count));
	return FLOATV64(SHIFTL0(signed_sum(U64(F64_BIAS + exponent), negative, count), U8(F64_FRACTION_LEN)));
}

static RzILOpFloat *to_double(RzILOpFloat *x) {
	return FCONVERT(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, x);
}

/**
 * \brief ftoi, ftou, ftoq31 and the variants which always round towards zero
 *
 * \param sign      the result is a signed number
 * \param fraction  the result is a fraction with 31 bits, whose exponent is decreased by the operand 2
 */
static RzILOpEffect *float_to_integer(const RzAsmTriCoreContext *ctx, bool sign, bool fraction, bool to_zero) {
	if (!operands_are(ctx, fraction ? "rrr" : "rr")) {
		return NULL;
	}
	RzILOpFloat *x = to_double(float_operand(ctx, 1));
	if (fraction) {
		x = FMUL(RZ_FLOAT_RMODE_RNE, x, power_of_two(31, true, value(ctx, 2)));
	}
	const double min = sign ? (double)ST32_MIN : 0.0;
	const double max = sign ? (double)ST32_MAX : (double)UT32_MAX;
	RzILOpBitVector *mode = to_zero ? U32(RZ_FLOAT_RMODE_RTZ) : rounding_mode();
	RzILOpBitVector *rounded = sign ? F2SINT_DYN_RMODE(WORD_BITS, mode, VARL("x")) : F2INT_DYN_RMODE(WORD_BITS, mode, VARL("x"));
	RzILOpFloat *back = sign ? SINT2F(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, VARL("result")) : INT2F(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, VARL("result"));
	RzILOpBitVector *result = ITE(VARL("nan"), U32(0),
		ITE(VARL("above"), U32(sign ? ST32_MAX : UT32_MAX),
			ITE(VARL("below"), U32(sign ? (ut32)ST32_MIN : 0), rounded)));
	const FpuFlags flags = {
		.invalid = OR(VARL("nan"), OR(VARL("above"), VARL("below"))),
		.inexact = AND(INV(VARG("set_FI")), FNE(VARL("x"), back)),
	};
	return SEQ7(
		SETL("nan", is_nan(value(ctx, 1))),
		SETL("x", x),
		SETL("above", AND(INV(VARL("nan")), FGT(VARL("x"), F64(max)))),
		SETL("below", AND(INV(VARL("nan")), FLT(VARL("x"), F64(min)))),
		SETL("result", result),
		set_fpu_flags(flags),
		write_operand(ctx, 0, VARL("result")));
}

/**
 * \brief itof and utof
 */
static RzILOpEffect *integer_to_float(const RzAsmTriCoreContext *ctx, bool sign) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	RzILOpFloat *x = sign ? SINT2F_DYN_RMODE(RZ_FLOAT_IEEE754_BIN_32, rounding_mode(), value(ctx, 1)) : INT2F_DYN_RMODE(RZ_FLOAT_IEEE754_BIN_32, rounding_mode(), value(ctx, 1));
	const FpuFlags flags = { .inexact = FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result")) };
	return SEQ3(
		SETL("result", x),
		set_fpu_flags(flags),
		write_operand(ctx, 0, F2BV(VARL("result"))));
}

/**
 * \brief q31tof: a fraction with 31 bits, whose exponent is increased by the operand 2
 */
static RzILOpEffect *fraction_to_float(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rrr")) {
		return NULL;
	}
	RzILOpFloat *x = FMUL(RZ_FLOAT_RMODE_RNE,
		SINT2F(RZ_FLOAT_IEEE754_BIN_64, RZ_FLOAT_RMODE_RNE, value(ctx, 1)),
		power_of_two(-31, false, value(ctx, 2)));
	RzILOpBool *underflow = AND(
		IS_ZERO(LOGAND(VARL("bits"), U32(F32_INFINITY))),
		OR(NON_ZERO(LOGAND(VARL("bits"), U32(F32_FRACTION))), FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result"))));
	const FpuFlags flags = {
		.underflow = VARL("underflow"),
		.inexact = OR(VARL("underflow"), FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result"))),
	};
	return SEQ5(
		SETL("result", FCONVERT_DYN_RMODE(RZ_FLOAT_IEEE754_BIN_32, rounding_mode(), x)),
		SETL("bits", F2BV(VARL("result"))),
		SETL("underflow", underflow),
		set_fpu_flags(flags),
		write_operand(ctx, 0, without_denormal(VARL("bits"))));
}

/**
 * \brief ftohp: binary32 to binary16. A NaN keeps its sign, the two upper bits and the lowest byte of the fraction.
 */
static RzILOpEffect *float_to_half(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	RzILOpBitVector *sign = LOGAND(SHIFTR0(value(ctx, 1), U8(16)), U32(F16_SIGN));
	RzILOpBitVector *payload = LOGOR(
		LOGAND(SHIFTR0(value(ctx, 1), U8(13)), U32(0x300)),
		LOGAND(value(ctx, 1), U32(0xff)));
	RzILOpBitVector *nan_bits = LOGOR(LOGOR(sign, U32(F16_INFINITY)),
		ITE(IS_ZERO(VARL("payload")), U32(0x100), VARL("payload")));
	const FpuFlags flags = {
		.invalid = is_signaling_nan(value(ctx, 1)),
		.overflow = AND(INV(VARL("nan")), FEXCEPT(RZ_FLOAT_E_OVERFLOW, VARL("result"))),
		.underflow = AND(INV(VARL("nan")), AND(FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result")), ULT(LOGAND(value(ctx, 1), U32(~F32_SIGN)), U32(0x38800000)))),
		.inexact = AND(INV(VARL("nan")), FEXCEPT(RZ_FLOAT_E_INEXACT, VARL("result"))),
	};
	return SEQ5(
		SETL("nan", is_nan(value(ctx, 1))),
		SETL("payload", payload),
		SETL("result", FCONVERT_DYN_RMODE(RZ_FLOAT_IEEE754_BIN_16, rounding_mode(), float_operand(ctx, 1))),
		set_fpu_flags(flags),
		write_operand(ctx, 0, ITE(VARL("nan"), nan_bits, UNSIGNED(WORD_BITS, F2BV(VARL("result"))))));
}

/**
 * \brief hptof: binary16 to binary32, which is always exact. The bits of a NaN are moved like by ftohp.
 */
static RzILOpEffect *half_to_float(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rr")) {
		return NULL;
	}
	RzILOpBool *nan = UGT(LOGAND(VARL("half"), U32(F16_INFINITY | F16_FRACTION)), U32(F16_INFINITY));
	RzILOpBitVector *nan_bits = LOGOR(
		LOGOR(SHIFTL0(LOGAND(VARL("half"), U32(F16_SIGN)), U8(16)), U32(F32_INFINITY)),
		LOGOR(SHIFTL0(LOGAND(VARL("half"), U32(0x300)), U8(13)), LOGAND(VARL("half"), U32(0xff))));
	const FpuFlags flags = { .invalid = AND(VARL("nan"), IS_ZERO(LOGAND(VARL("half"), U32(F16_QUIET)))) };
	return SEQ4(
		SETL("half", LOGAND(value(ctx, 1), U32(UT16_MAX))),
		SETL("nan", nan),
		set_fpu_flags(flags),
		write_operand(ctx, 0,
			ITE(VARL("nan"), nan_bits,
				F2BV(FCONVERT(RZ_FLOAT_IEEE754_BIN_32, RZ_FLOAT_RMODE_RNE, FLOATV16(UNSIGNED(16, VARL("half"))))))));
}

/**
 * \brief unpack: the exponent of a binary32 value without bias and the fraction with the leading one at bit 30
 */
static RzILOpEffect *float_unpack(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "pr")) {
		return NULL;
	}
	RzILOpBitVector *biased = ITE(EQ(VARL("exponent"), U32(255)), U32(255),
		ITE(NON_ZERO(VARL("exponent")), SUB(VARL("exponent"), U32(127)),
			ITE(IS_ZERO(VARL("fraction")), S32(-127), S32(-126))));
	RzILOpBool *normal = AND(NON_ZERO(VARL("exponent")), NE(VARL("exponent"), U32(255)));
	return SEQ4(
		SETL("exponent", LOGAND(SHIFTR0(value(ctx, 1), U8(23)), U32(0xff))),
		SETL("fraction", SHIFTL0(LOGAND(value(ctx, 1), U32(F32_FRACTION)), U8(7))),
		SETG(half_name(ctx, 0, false), ITE(normal, LOGOR(VARL("fraction"), U32(1u << 30)), VARL("fraction"))),
		SETG(half_name(ctx, 0, true), biased));
}

/**
 * \brief pack: a binary32 value from an exponent without bias, a fraction with the leading one at bit 31 and the sign of
 * the third operand
 */
static RzILOpEffect *float_pack(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "rpr")) {
		return NULL;
	}
#define FRACTION VARG(half_name(ctx, 1, false))
#define EXPONENT VARG(half_name(ctx, 1, true))
	/// Round to nearest even. PSW.C is set if bits were lost before.
	RzILOpBool *round = AND(NON_ZERO(LOGAND(FRACTION, U32(0x80))),
		OR(NON_ZERO(LOGAND(FRACTION, U32(0x17f))), any_bit("PSW", TRICORE_PSW_C)));
	RzILOpBitVector *rounded = ADD(
		LOGOR(ITE(VARL("normal"), SHIFTL0(LOGAND(ADD(EXPONENT, U32(128)), U32(0xff)), U8(23)), U32(0)),
			LOGAND(SHIFTR0(FRACTION, U8(8)), U32(F32_FRACTION))),
		bool_word(round));
	RzILOpBitVector *bits = ITE(AND(INV(VARL("normal")), EQ(EXPONENT, U32(255))),
		LOGOR(U32(F32_INFINITY), LOGAND(SHIFTR0(FRACTION, U8(8)), U32(F32_FRACTION))),
		ITE(AND(VARL("normal"), SGE(EXPONENT, S32(127))), U32(F32_INFINITY),
			ITE(OR(AND(VARL("normal"), SLE(EXPONENT, S32(-128))), IS_ZERO(FRACTION)), U32(0),
				LOGAND(rounded, U32(~F32_SIGN)))));
#undef FRACTION
#undef EXPONENT
	return SEQ2(
		SETL("normal", MSB(VARG(half_name(ctx, 1, false)))),
		write_operand(ctx, 0, LOGOR(LOGAND(value(ctx, 2), U32(F32_SIGN)), bits)));
}

/**
 * \brief updfl: change those of the user status bits which are set in the second byte to the ones in the first byte
 */
static RzILOpEffect *float_update_flags(const RzAsmTriCoreContext *ctx) {
	if (!operands_are(ctx, "r")) {
		return NULL;
	}
	return SEQ2(
		SETL("mask", LOGAND(SHIFTL0(value(ctx, 0), U8(16)), U32(TRICORE_PSW_USER_BITS))),
		SETG("PSW",
			LOGOR(LOGAND(VARG("PSW"), LOGNOT(VARL("mask"))), LOGAND(SHIFTL0(value(ctx, 0), U8(24)), VARL("mask")))));
}
