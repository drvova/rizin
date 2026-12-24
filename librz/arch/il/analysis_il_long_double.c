// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file analysis_il_long_double.c
 * The only function which takes a `long double`. Its format depends on the
 * platform and Odin has no counterpart, so both versions of the module use this
 * file: analysis_il.c includes it, the Odin build compiles it separately. It must
 * only depend on public functions.
 */

#include "analysis_private.h"

/**
 * \brief Set a vm variable to a given float value
 * \return whether the set succeeded
 */
RZ_API bool rz_analysis_il_vm_set_float(RZ_NONNULL RzAnalysis *analysis, RZ_NULLABLE const char *var_name, long double value) {
	rz_return_val_if_fail(analysis && var_name, false);
	if (!analysis->il_vm || RZ_STR_ISEMPTY(var_name)) {
		return false;
	}

	RzILVar *var = rz_il_vm_get_var(analysis->il_vm->vm, RZ_IL_VAR_KIND_GLOBAL, var_name);
	if (!var || var->sort.type != RZ_IL_TYPE_PURE_FLOAT) {
		RZ_LOG_ERROR("RzIL: cannot set non-float var with a float\n");
		return false;
	}

	RzFloat *vfloat = NULL;
	switch (var->sort.props.f.format) {
	case RZ_FLOAT_IEEE754_BIN_32:
		vfloat = rz_float_new_from_f32(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_64:
		vfloat = rz_float_new_from_f64(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_80:
		vfloat = rz_float_new_from_f80(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_128:
		vfloat = rz_float_new_from_f128(value);
		break;
	case RZ_FLOAT_IEEE754_BIN_16:
		RZ_LOG_ERROR("RzIL: Set float var from RZ_FLOAT_IEEE754_BIN_16 is not supported\n");
		return false;
	case RZ_FLOAT_IEEE754_DEC_64:
		RZ_LOG_ERROR("RzIL: Set float var from RZ_FLOAT_IEEE754_DEC_64 is not supported\n");
		return false;
	case RZ_FLOAT_IEEE754_DEC_128:
		RZ_LOG_ERROR("RzIL: Set float var from RZ_FLOAT_IEEE754_DEC_128 is not supported\n");
		return false;
	default:
		RZ_LOG_ERROR("RzIL: Set float var from %u supported\n", (ut32)var->sort.props.f.format);
		return false;
	}

	RzILVal *val = rz_il_value_new_float(vfloat);
	if (!val) {
		return false;
	}
	rz_il_vm_set_global_var(analysis->il_vm->vm, var_name, val);
	rz_analysis_il_vm_sync_to_reg(analysis->il_vm, analysis->reg);
	return true;
}
