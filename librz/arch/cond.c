// SPDX-FileCopyrightText: 2010-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

RZ_API RzAnalysisCond *rz_analysis_cond_new(void) {
	return RZ_NEW0(RzAnalysisCond);
}

RZ_API void rz_analysis_cond_fini(RzAnalysisCond *c) {
	if (!c) {
		return;
	}
	rz_analysis_value_free(c->arg[0]);
	rz_analysis_value_free(c->arg[1]);
	c->arg[0] = c->arg[1] = NULL;
}

RZ_API void rz_analysis_cond_free(RzAnalysisCond *c) {
	if (!c) {
		return;
	}
	rz_analysis_cond_fini(c);
	free(c);
}

/**
 * \brief Copy a condition with its values.
 * \return A condition to release with rz_analysis_cond_free(), or NULL on failure.
 */
RZ_API RzAnalysisCond *rz_analysis_cond_clone(RzAnalysisCond *cond) {
	RzAnalysisCond *c = RZ_NEW(RzAnalysisCond);
	if (!c) {
		return NULL;
	}
	c->type = cond->type;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(c->arg); i++) {
		c->arg[i] = cond->arg[i] ? rz_analysis_value_copy(cond->arg[i]) : NULL;
	}
	return c;
}

/**
 * \brief The operator of a comparison, or with a \p single value what goes in front of it.
 *
 * The type of a condition taken from a compare instruction is not known, it is
 * RZ_TYPE_COND_AL and shown like an equality.
 */
static const char *condstring(RzTypeCond type, bool single) {
	switch (type) {
	case RZ_TYPE_COND_AL:
	case RZ_TYPE_COND_EQ:
		return single ? "!" : "==";
	case RZ_TYPE_COND_NE:
		return single ? "" : "!=";
	case RZ_TYPE_COND_GE:
	case RZ_TYPE_COND_HS:
	case RZ_TYPE_COND_PL:
		return single ? "0<=" : ">=";
	case RZ_TYPE_COND_GT:
	case RZ_TYPE_COND_HI:
		return single ? "0<" : ">";
	case RZ_TYPE_COND_LE:
	case RZ_TYPE_COND_LS:
		return single ? "0>=" : "<=";
	case RZ_TYPE_COND_LT:
	case RZ_TYPE_COND_LO:
	case RZ_TYPE_COND_MI:
		return single ? "0>" : "<";
	default:
		return "?";
	}
}

RZ_API int rz_analysis_cond_eval(RzAnalysis *analysis, RzAnalysisCond *cond) {
	// XXX: sign issue here?
	st64 arg0 = (st64)rz_analysis_value_to_ut64(analysis, cond->arg[0]);
	if (cond->arg[1]) {
		st64 arg1 = (st64)rz_analysis_value_to_ut64(analysis, cond->arg[1]);
		return rz_type_cond_eval(cond->type, arg0, arg1);
	} else {
		return rz_type_cond_eval_single(cond->type, arg0);
	}
	return false;
}

// XXX conflict naming with tostring()
RZ_API char *rz_analysis_cond_to_string(RzAnalysisCond *cond) {
	char *val0, *val1, *out = NULL;
	const char *cnd;
	if (!cond) {
		return NULL;
	}
	cnd = condstring(cond->type, !cond->arg[1]);
	val0 = rz_analysis_value_to_string(cond->arg[0]);
	val1 = rz_analysis_value_to_string(cond->arg[1]);
	if (val0) {
		if (RZ_TYPE_COND_SINGLE(cond)) {
			int val0len = strlen(val0) + 10;
			if ((out = malloc(val0len))) {
				snprintf(out, val0len, "%s%s", cnd, val0);
			}
		} else {
			if (val1) {
				int val0len = strlen(val0) + strlen(val1) + 10;
				if ((out = malloc(val0len))) {
					snprintf(out, val0len, "%s %s %s", val0, cnd, val1);
				}
			}
		}
	}
	free(val0);
	free(val1);
	return out ? out : rz_str_dup("?");
}

RZ_API RzAnalysisCond *rz_analysis_cond_new_from_op(RzAnalysisOp *op) {
	RzAnalysisCond *cond;
	if (!(cond = rz_analysis_cond_new())) {
		return NULL;
	}
	// v->reg[0] = op->src[0];
	// v->reg[1] = op->src[1];
	cond->arg[0] = op->src[0];
	op->src[0] = NULL;
	cond->arg[1] = op->src[1];
	op->src[1] = NULL;
	// TODO: moar!
	// cond->arg[1] = op->src[1];
	return cond;
}

RZ_API RzAnalysisCond *rz_analysis_cond_new_from_string(const char *str) {
	RzAnalysisCond *cond = rz_analysis_cond_new();
	// TODO: find '<','=','>','!'...
	return cond;
}
