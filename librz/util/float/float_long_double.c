// SPDX-FileCopyrightText: 2022 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file float_long_double.c
 * Functions which pass or print a `long double`. Its format depends on the
 * platform and Odin has no counterpart, so both versions of the module use this
 * file: float.c includes it, the Odin build compiles it separately. It must only
 * depend on public functions.
 */

#include <rz_util.h>
#include <math.h>
#include <fenv.h>
#include "float_long_double.h"

RZ_API long double rz_types_gen_f128_nan(void) {
	/* The static modifier is on purpose and necessary for all compilers
	 * to avoid optimizing them and generate NaN values portably */
	static long double zero = 0;
	long double ret = zero / zero;
	feclearexcept(FE_ALL_EXCEPT);
	return ret;
}

RZ_API long double rz_types_gen_f128_inf(void) {
	/* The static modifier is on purpose and necessary for all compilers
	 * to avoid optimizing them and generate INF values portably */
	static long double zero = 0;
	static long double one = 1.0;
	long double ret = one / zero;
	feclearexcept(FE_ALL_EXCEPT);
	return ret;
}

/**
 * Number of bits after the radix point. Only binary80 stores an integer bit.
 */
static ut32 long_double_fraction_len(RzFloatFormat format) {
	ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	return format == RZ_FLOAT_IEEE754_BIN_80 ? man_len - 1 : man_len;
}

/**
 * Create a binary80 or binary128 float with the value of a long double.
 */
static RZ_OWN RzFloat *new_from_long_double(RzFloatFormat format, long double value) {
	if (isinf(value)) {
		return rz_float_new_inf(format, value != F128_PINF);
	} else if (isnan(value)) {
		return rz_float_new_qnan(format);
	} else if (value == 0) {
		return rz_float_new_zero(format, IS_NEG_ZEROLD(value));
	}

	RzFloat *f = rz_float_new(format);
	if (!f) {
		RZ_LOG_ERROR("float: failed to allocate float\n");
		return NULL;
	}

	st32 bias = rz_float_get_format_info(format, RZ_FLOAT_INFO_BIAS);
	ut32 exp_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(format, RZ_FLOAT_INFO_MAN_LEN);
	int exponent = 0;
	long double fraction = frexpl(value < 0 ? -value : value, &exponent);
	// fraction * 2 is 1.M..M for a normal value
	st32 biased = exponent - 1 + bias;
	if (biased > 0) {
		fraction = fraction * 2 - 1;
		if (format == RZ_FLOAT_IEEE754_BIN_80) {
			rz_bv_set(f->s, man_len - 1, true);
		}
	} else {
		fraction = ldexpl(fraction, biased);
		biased = 0;
	}
	for (ut32 i = long_double_fraction_len(format); i > 0 && fraction != 0; i--) {
		fraction *= 2;
		if (fraction >= 1) {
			fraction -= 1;
			rz_bv_set(f->s, i - 1, true);
		}
	}
	for (ut32 i = 0; i < exp_len; i++) {
		rz_bv_set(f->s, man_len + i, biased >> i & 1);
	}
	rz_float_set_sign(f, value < 0);
	return f;
}

static bool set_from_long_double(RZ_NONNULL RzFloat *f, long double value) {
	RzFloat *converted = new_from_long_double(f->r, value);
	if (!converted) {
		return false;
	}
	rz_bv_free(f->s);
	f->s = converted->s;
	free(converted);
	return true;
}

/**
 * Set float bv from C type `long double`
 * \param f      A normal float
 * \param value  Value of type `long double`
 * \return       True if success
 */
RZ_API bool rz_float_set_from_f80(RZ_NONNULL RzFloat *f, long double value) {
	rz_return_val_if_fail(f, false);

	// TODO : should we support quadruple float to a given format float ?
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	if (exp_len != 15 || man_len != 64) {
		RZ_LOG_ERROR("float: failed to cast float80 to other float conversion\n");
		return false;
	}

	return set_from_long_double(f, value);
}

/**
 * Set float bv from C type `long double`
 * \param f      A normal float
 * \param value  Value of type `long double`
 * \return       True if success
 */
RZ_API bool rz_float_set_from_f128(RZ_NONNULL RzFloat *f, long double value) {
	rz_return_val_if_fail(f, false);

	// TODO : should we support quadruple float to a given format float ?
	ut32 exp_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_EXP_LEN);
	ut32 man_len = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_MAN_LEN);
	if (exp_len != 15 || man_len != 112) {
		RZ_LOG_ERROR("float: failed to cast float128 to other float conversion\n");
		return false;
	}

	return set_from_long_double(f, value);
}

/**
 * \brief Create a float80 by given the long double value
 * \param value  Long double value
 * \return       RzFloat representation of long double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f80(long double value) {
	return new_from_long_double(RZ_FLOAT_IEEE754_BIN_80, value);
}

/**
 * \brief Create a float128 by given the long double value
 * \param value  Long double value
 * \return       RzFloat representation of long double
 */
RZ_API RZ_OWN RzFloat *rz_float_new_from_f128(long double value) {
	return new_from_long_double(RZ_FLOAT_IEEE754_BIN_128, value);
}

/**
 * \brief Print a finite binary32, binary64, binary80 or binary128 float.
 */
RZ_IPI RZ_OWN char *rz_float_long_double_as_string(RZ_NONNULL RzFloat *f) {
	int bias = rz_float_get_format_info(f->r, RZ_FLOAT_INFO_BIAS);
	int exponent = rz_float_get_exponent_val(f);
	ut32 fraction_len = long_double_fraction_len(f->r);

	long double value = 0;
	for (ut32 i = 0; i < fraction_len; i++) {
		if (rz_bv_get(f->s, i)) {
			value += 1;
		}
		value /= 2;
	}
	// The integer bit is only explicit in binary80.
	if (f->r == RZ_FLOAT_IEEE754_BIN_80 ? rz_bv_get(f->s, fraction_len) : exponent != 0) {
		value += 1;
	}
	value = ldexpl(value, RZ_MAX(exponent, 1) - bias);
	return rz_str_newf("%" LDBLFMTg, rz_float_is_negative(f) ? -value : value);
}
