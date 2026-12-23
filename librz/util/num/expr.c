// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file
 * \brief Build an RzNumExpression tree from an RzNum expression string.
 *
 * Walks the tree-sitter parse tree and renders it as a self-contained
 * RzNumExpression - one that keeps no tree-sitter references - which
 * librz_il converts into an RzILOpPure. The structural shape mirrors what
 * the RzIL pure form expects: binary and unary operators become typed
 * BINOP / UNOP nodes, ternaries become ITE nodes, numeric literals become
 * bit-vector (or float) constants.
 *
 * Constructs that have no structural RzIL counterpart - function calls,
 * the typed-address dereference, host variables, exponent / logarithm,
 * and ';'-separated sequences - are evaluated to a concrete value first
 * (through \p num and \p opts) and embedded as a constant leaf, so the
 * resulting tree is fully grounded and carries no tree-sitter state.
 *
 * Keeping this in librz_util means the tree-sitter dependency stays here;
 * the librz_il converter only ever sees RzNumExpression.
 */

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include <rz_types.h>
#include <rz_util/rz_num.h>
#include <rz_util/rz_num_expression.h>
#include <rz_util/rz_str.h>
#include <rz_util/rz_bitvector.h>
#include <tree_sitter/api.h>

#include "parser.h"

// Default bit-vector width for a plain numeric literal that carries no
// explicit width suffix. RzNum's ut64 domain is 64-bit.
#define EXPR_DEFAULT_WIDTH 64

typedef struct {
	RzNum *num;
	const char *src;
	const RzNumMathOptions *opts;
	char *err; // first error encountered
	ut32 depth; // current recursion depth of build_node()
} BuildCtx;

// Same limit as the one of the evaluator, which does not count wrappers either.
// Without it, a long chain of operators exhausts the stack.
#define EXPR_MAX_DEPTH 256

#define EXPR_FIELD(node, name) \
	ts_node_child_by_field_name((node), (name), (uint32_t)(sizeof(name) - 1))

static RzNumExpression *build_node(BuildCtx *c, TSNode n, bool condition);

/**
 * \brief Recursively free an RzNumExpression and all of its children.
 * \param e Expression tree to free; NULL is ignored.
 */
RZ_API void rz_num_expression_free(RZ_NULLABLE RzNumExpression *e) {
	if (!e) {
		return;
	}
	rz_bv_free(e->bv);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(e->operands); i++) {
		rz_num_expression_free(e->operands[i]);
	}
	free(e);
}

static void build_set_err(BuildCtx *c, const char *fmt, ...) {
	if (c->err) {
		return; // keep the first error
	}
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	va_list ap;
	va_start(ap, fmt);
	rz_strbuf_vappendf(&sb, fmt, ap);
	va_end(ap);
	c->err = rz_strbuf_drain_nofree(&sb);
}

// --- node constructors ---

static RzNumExpression *expr_bv(RZ_OWN RzBitVector *bv) {
	if (!bv) {
		return NULL;
	}
	RzNumExpression *e = RZ_NEW0(RzNumExpression);
	if (!e) {
		rz_bv_free(bv);
		return NULL;
	}
	e->kind = RZ_NUM_EXPRESSION_KIND_BV;
	e->bv = bv;
	return e;
}

static RzNumExpression *expr_float(double d) {
	RzNumExpression *e = RZ_NEW0(RzNumExpression);
	if (e) {
		e->kind = RZ_NUM_EXPRESSION_KIND_FLOAT;
		e->f = d;
	}
	return e;
}

static RzNumExpression *expr_binop(RzNumExpressionOp op, RZ_OWN RzNumExpression *l, RZ_OWN RzNumExpression *r) {
	if (!l || !r) {
		rz_num_expression_free(l);
		rz_num_expression_free(r);
		return NULL;
	}
	RzNumExpression *e = RZ_NEW0(RzNumExpression);
	if (!e) {
		rz_num_expression_free(l);
		rz_num_expression_free(r);
		return NULL;
	}
	e->kind = RZ_NUM_EXPRESSION_KIND_BINOP;
	e->op = op;
	e->operands[0] = l;
	e->operands[1] = r;
	return e;
}

static RzNumExpression *expr_unop(RzNumExpressionOp op, RZ_OWN RzNumExpression *x) {
	if (!x) {
		return NULL;
	}
	RzNumExpression *e = RZ_NEW0(RzNumExpression);
	if (!e) {
		rz_num_expression_free(x);
		return NULL;
	}
	e->kind = RZ_NUM_EXPRESSION_KIND_UNOP;
	e->op = op;
	e->operands[0] = x;
	return e;
}

static RzNumExpression *expr_ite(RZ_OWN RzNumExpression *cond, RZ_OWN RzNumExpression *t, RZ_OWN RzNumExpression *f) {
	if (!cond || !t || !f) {
		rz_num_expression_free(cond);
		rz_num_expression_free(t);
		rz_num_expression_free(f);
		return NULL;
	}
	RzNumExpression *e = RZ_NEW0(RzNumExpression);
	if (!e) {
		rz_num_expression_free(cond);
		rz_num_expression_free(t);
		rz_num_expression_free(f);
		return NULL;
	}
	e->kind = RZ_NUM_EXPRESSION_KIND_ITE;
	e->operands[0] = cond;
	e->operands[1] = t;
	e->operands[2] = f;
	return e;
}

// --- float detection (mirrors the kind-promotion the evaluator does) ---

static char *node_text(TSNode n, const char *src) {
	ut32 a = ts_node_start_byte(n);
	ut32 b = ts_node_end_byte(n);
	if (b < a) {
		return NULL;
	}
	ut32 len = b - a;
	char *s = malloc(len + 1);
	if (!s) {
		return NULL;
	}
	memcpy(s, src + a, len);
	s[len] = '\0';
	return s;
}

// Skip the nodes which only wrap a single other one.
static TSNode skip_wrappers(TSNode n) {
	const RzNumSymCache *s = rz_num_parse_syms();
	for (;;) {
		TSSymbol sym = ts_node_symbol(n);
		if ((sym != s->sym_expression && sym != s->sym_source_file &&
			    sym != s->sym_parenthesized_expression && sym != s->sym_argument) ||
			ts_node_named_child_count(n) != 1) {
			return n;
		}
		n = ts_node_named_child(n, 0);
	}
}

// Whether the evaluator gives a float for a literal. Neither the digit 'e' of a
// hexadecimal one makes it a float, nor a point if a suffix gives it a width or
// scales it to a number of bytes.
static bool number_node_is_float(const char *src, TSNode n) {
	TSNode v = ts_node_named_child(n, 0);
	if (ts_node_is_null(v) || !strcmp(ts_node_type(v), "number_legacy_hex")) {
		return false;
	}
	ut32 start = ts_node_start_byte(v), end = ts_node_end_byte(v);
	bool hex = end - start >= 2 && src[start] == '0' && src[start + 1] == 'x';
	const char *marks = hex ? ".pP" : ".eEpP";
	bool is_float = false;
	for (ut32 i = start; i < end && !is_float; i++) {
		is_float = strchr(marks, src[i]) != NULL;
	}
	TSNode tail = ts_node_named_child(n, 1);
	if (!is_float || ts_node_is_null(tail)) {
		return is_float;
	}
	const char *type = ts_node_type(tail);
	if (!strcmp(type, "number_legacy_suffix")) {
		return false;
	}
	return strcmp(type, "number_suffix") || !isdigit((ut8)src[ts_node_end_byte(tail) - 1]);
}

typedef enum {
	FLOAT_SHAPE_NONE, ///< not a float, as far as this is known without evaluating it
	FLOAT_SHAPE_MIXED, ///< may give a float, but has no form with only float operations
	FLOAT_SHAPE_PURE, ///< build_node() gives a float expression
} FloatShape;

static FloatShape combine_shapes(FloatShape a, FloatShape b) {
	return a == b ? a : FLOAT_SHAPE_MIXED;
}

/**
 * \brief Classify the use of floats in a sub-expression.
 * \param budget Limits the recursion. Deeper trees are rejected by build_node().
 *
 * Function calls and typed reads can give floats too, which is only known after
 * calling them. They count as integers, and are grounded to one.
 */
static FloatShape float_shape(const char *src, TSNode n, ut32 budget) {
	if (!budget) {
		return FLOAT_SHAPE_NONE;
	}
	budget--;
	const RzNumSymCache *s = rz_num_parse_syms();
	n = skip_wrappers(n);
	TSSymbol sym = ts_node_symbol(n);
	if (sym == s->sym_number) {
		return number_node_is_float(src, n) ? FLOAT_SHAPE_PURE : FLOAT_SHAPE_NONE;
	}
	if (sym == s->sym_unary_minus || sym == s->sym_unary_plus) {
		return float_shape(src, EXPR_FIELD(n, "right"), budget);
	}
	if (sym == s->sym_sum || sym == s->sym_subtraction ||
		sym == s->sym_product || sym == s->sym_division ||
		sym == s->sym_modulo) {
		FloatShape shape = combine_shapes(
			float_shape(src, EXPR_FIELD(n, "left"), budget),
			float_shape(src, EXPR_FIELD(n, "right"), budget));
		return sym == s->sym_modulo && shape == FLOAT_SHAPE_PURE ? FLOAT_SHAPE_MIXED : shape;
	}
	if (sym == s->sym_conditional) {
		return combine_shapes(
			float_shape(src, EXPR_FIELD(n, "consequence"), budget),
			float_shape(src, EXPR_FIELD(n, "alternative"), budget));
	}
	return FLOAT_SHAPE_NONE;
}

// --- operator maps (node type -> RzNumExpressionOp) ---

static bool binop_of(TSSymbol sym, RzNumExpressionOp *out) {
	const RzNumSymCache *s = rz_num_parse_syms();
	RzNumExpressionOp op;
	if (sym == s->sym_sum) {
		op = RZ_NUM_EXPRESSION_OP_ADD;
	} else if (sym == s->sym_subtraction) {
		op = RZ_NUM_EXPRESSION_OP_SUB;
	} else if (sym == s->sym_product) {
		op = RZ_NUM_EXPRESSION_OP_MUL;
	} else if (sym == s->sym_division) {
		op = RZ_NUM_EXPRESSION_OP_DIV;
	} else if (sym == s->sym_signed_division) {
		op = RZ_NUM_EXPRESSION_OP_SDIV;
	} else if (sym == s->sym_modulo) {
		op = RZ_NUM_EXPRESSION_OP_MOD;
	} else if (sym == s->sym_signed_modulo) {
		op = RZ_NUM_EXPRESSION_OP_SMOD;
	} else if (sym == s->sym_logical_and) {
		op = RZ_NUM_EXPRESSION_OP_LOGAND;
	} else if (sym == s->sym_logical_or) {
		op = RZ_NUM_EXPRESSION_OP_LOGOR;
	} else if (sym == s->sym_logical_xor) {
		op = RZ_NUM_EXPRESSION_OP_LOGXOR;
	} else if (sym == s->sym_logical_shl) {
		op = RZ_NUM_EXPRESSION_OP_SHL;
	} else if (sym == s->sym_logical_shr) {
		op = RZ_NUM_EXPRESSION_OP_SHR;
	} else if (sym == s->sym_arith_shr) {
		op = RZ_NUM_EXPRESSION_OP_SAR;
	} else if (sym == s->sym_equal) {
		op = RZ_NUM_EXPRESSION_OP_EQ;
	} else if (sym == s->sym_less_equal) {
		op = RZ_NUM_EXPRESSION_OP_ULE;
	} else {
		return false;
	}
	*out = op;
	return true;
}

// Float arithmetic has a direct RzIL equivalent only for + - * / .
static bool float_binop_of(TSSymbol sym, RzNumExpressionOp *out) {
	const RzNumSymCache *s = rz_num_parse_syms();
	if (sym == s->sym_sum) {
		*out = RZ_NUM_EXPRESSION_OP_FADD;
	} else if (sym == s->sym_subtraction) {
		*out = RZ_NUM_EXPRESSION_OP_FSUB;
	} else if (sym == s->sym_product) {
		*out = RZ_NUM_EXPRESSION_OP_FMUL;
	} else if (sym == s->sym_division) {
		*out = RZ_NUM_EXPRESSION_OP_FDIV;
	} else {
		return false;
	}
	return true;
}

// Evaluate the sub-expression a node spans to a concrete value.
static bool eval_subexpr(BuildCtx *c, TSNode n, RzNumValue *v) {
	rz_num_value_init(v);
	char *text = node_text(n, c->src);
	if (!text) {
		build_set_err(c, "out of memory");
		return false;
	}
	char *everr = NULL;
	bool ok = rz_num_math_value_ex(c->num, text, c->opts, v, &everr);
	free(text);
	if (!ok) {
		build_set_err(c, "cannot ground sub-expression: %s",
			everr ? everr : "evaluation failed");
		free(everr);
		rz_num_value_fini(v);
		return false;
	}
	free(everr);
	return true;
}

/**
 * \brief Restrict sign inspection to literal arithmetic that is safe to repeat.
 *
 * Reads, callbacks and assignments may change between evaluations. Nested
 * comparisons also need grounding because RzNum returns integers where RzIL
 * returns booleans. The depth budget bounds this optional structural path;
 * larger expressions fall back to the evaluator's own depth checks.
 */
static bool is_literal_arithmetic(TSNode n, unsigned budget) {
	if (!budget) {
		return false;
	}
	const RzNumSymCache *s = rz_num_parse_syms();
	TSSymbol sym = ts_node_symbol(n);
	if (sym == s->sym_number) {
		return true;
	}
	if (sym == s->sym_expression || sym == s->sym_source_file ||
		sym == s->sym_parenthesized_expression || sym == s->sym_argument) {
		return ts_node_named_child_count(n) == 1 &&
			is_literal_arithmetic(ts_node_named_child(n, 0), budget - 1);
	}
	if (sym == s->sym_unary_minus || sym == s->sym_unary_plus || sym == s->sym_logical_negation) {
		return is_literal_arithmetic(EXPR_FIELD(n, "right"), budget - 1);
	}
	RzNumExpressionOp op;
	return binop_of(sym, &op) && op != RZ_NUM_EXPRESSION_OP_EQ &&
		op != RZ_NUM_EXPRESSION_OP_ULE &&
		is_literal_arithmetic(EXPR_FIELD(n, "left"), budget - 1) &&
		is_literal_arithmetic(EXPR_FIELD(n, "right"), budget - 1);
}

/**
 * \brief Select an IL operation only when it preserves the evaluator's value.
 *
 * Mixed signed/unsigned values need more than 64 signed bits. RzIL also gives
 * smod a different sign from C when only the divisor is negative. Ground these
 * cases instead of emitting an operation with different semantics.
 */
static bool select_integer_op(BuildCtx *c, TSNode l, TSNode r, RzNumExpressionOp *op) {
	if (!is_literal_arithmetic(l, 64) || !is_literal_arithmetic(r, 64)) {
		return false;
	}
	RzNumValue lv, rv;
	if (!eval_subexpr(c, l, &lv)) {
		return false;
	}
	if (!eval_subexpr(c, r, &rv)) {
		rz_num_value_fini(&lv);
		return false;
	}
	bool keep = false;
	bool division = *op == RZ_NUM_EXPRESSION_OP_DIV || *op == RZ_NUM_EXPRESSION_OP_SDIV ||
		*op == RZ_NUM_EXPRESSION_OP_MOD || *op == RZ_NUM_EXPRESSION_OP_SMOD;
	if (lv.kind == RZ_NUM_KIND_BITVECTOR && rv.kind == RZ_NUM_KIND_BITVECTOR) {
		keep = rz_bv_len(lv.val.bv) == rz_bv_len(rv.val.bv);
		if (division && rz_bv_is_zero_vector(rv.val.bv)) {
			build_set_err(c, "division by zero");
			keep = false;
		}
	} else if (lv.kind == RZ_NUM_KIND_UT64 && rv.kind == RZ_NUM_KIND_UT64) {
		keep = true;
		if (division && !rv.val.n) {
			build_set_err(c, "division by zero");
			keep = false;
		} else if (*op == RZ_NUM_EXPRESSION_OP_SMOD) {
			keep = (st64)lv.val.n < 0 || (st64)rv.val.n >= 0;
		} else if (*op != RZ_NUM_EXPRESSION_OP_SDIV && (lv.negative || rv.negative)) {
			bool fits = (lv.negative || lv.val.n <= (ut64)ST64_MAX) &&
				(rv.negative || rv.val.n <= (ut64)ST64_MAX);
			switch (*op) {
			case RZ_NUM_EXPRESSION_OP_DIV:
				*op = RZ_NUM_EXPRESSION_OP_SDIV;
				keep = fits;
				break;
			case RZ_NUM_EXPRESSION_OP_MOD:
				*op = RZ_NUM_EXPRESSION_OP_SMOD;
				keep = fits && lv.negative;
				break;
			case RZ_NUM_EXPRESSION_OP_EQ:
				keep = fits;
				break;
			default:
				keep = false;
				break;
			}
		}
	}
	rz_num_value_fini(&lv);
	rz_num_value_fini(&rv);
	return keep;
}

// Evaluate the sub-expression a node spans to a concrete value and emit
// it as a constant leaf (used for constructs with no structural form).
// Set condition if only the truth of the value matters.
static RzNumExpression *build_ground(BuildCtx *c, TSNode n, bool condition) {
	RzNumValue v;
	if (!eval_subexpr(c, n, &v)) {
		return NULL;
	}
	// Width follows the grounded value's kind: a bit-vector keeps its
	// width, everything else projects to the default 64-bit domain.
	if (v.kind == RZ_NUM_KIND_BITVECTOR && v.val.bv) {
		RzBitVector *bv = rz_bv_dup(v.val.bv);
		rz_num_value_fini(&v);
		return expr_bv(bv);
	}
	ut64 value = rz_num_value_to_ut64(&v);
	if (condition) {
		// The projection of 0.5 or 2 ** 64 is 0.
		if (v.kind == RZ_NUM_KIND_BIG) {
			value = !rz_big_is_zero(v.val.big);
		} else if (v.kind == RZ_NUM_KIND_FLOAT) {
			value = v.val.d != 0.0;
		} else if (v.kind == RZ_NUM_KIND_BIGDECIMAL) {
			value = !rz_big_decimal_is_zero(v.val.bigdec);
		}
	}
	rz_num_value_fini(&v);
	return expr_bv(rz_bv_new_from_ut64(EXPR_DEFAULT_WIDTH, value));
}

// Numeric literal -> float constant or a grounded bit-vector constant (which
// uniformly handles width and base suffixes).
static RzNumExpression *build_number(BuildCtx *c, TSNode n, bool condition) {
	if (!number_node_is_float(c->src, n)) {
		return build_ground(c, n, condition);
	}
	RzNumValue v;
	if (!eval_subexpr(c, n, &v)) {
		return NULL;
	}
	double d = rz_num_value_to_double(&v);
	rz_num_value_fini(&v);
	return expr_float(d);
}

static RzNumExpression *build_conditional(BuildCtx *c, TSNode n) {
	TSNode cond = EXPR_FIELD(n, "condition");
	TSNode then_n = EXPR_FIELD(n, "consequence");
	TSNode else_n = EXPR_FIELD(n, "alternative");
	// Both branches need the same type.
	if (float_shape(c->src, then_n, EXPR_MAX_DEPTH) != float_shape(c->src, else_n, EXPR_MAX_DEPTH)) {
		return build_ground(c, n, false);
	}
	bool cond_is_float = float_shape(c->src, cond, EXPR_MAX_DEPTH) == FLOAT_SHAPE_PURE;
	RzNumExpression *ce = build_node(c, cond, true);
	RzNumExpression *te = build_node(c, then_n, false);
	RzNumExpression *ee = build_node(c, else_n, false);
	// A float condition uses RzNum's "non-zero float is true" semantic,
	// which RzIL's ite (Bool condition) does not share; the faithful form is
	// is_fzero(cond) ? else : then (branches swapped because is_fzero is true
	// exactly when the original condition was false).
	if (cond_is_float) {
		return expr_ite(expr_unop(RZ_NUM_EXPRESSION_OP_IS_FZERO, ce), ee, te);
	}
	return expr_ite(ce, te, ee);
}

static RzNumExpression *build_binop(BuildCtx *c, TSNode n, RzNumExpressionOp op, bool condition) {
	TSNode l = EXPR_FIELD(n, "left");
	TSNode r = EXPR_FIELD(n, "right");
	FloatShape shape = combine_shapes(
		float_shape(c->src, l, EXPR_MAX_DEPTH), float_shape(c->src, r, EXPR_MAX_DEPTH));
	RzNumExpressionOp fop;
	if (shape == FLOAT_SHAPE_PURE && float_binop_of(ts_node_symbol(n), &fop)) {
		op = fop;
	} else if (shape != FLOAT_SHAPE_NONE) {
		// Do not fabricate a cast which the user did not write.
		return build_ground(c, n, condition);
	} else if ((op == RZ_NUM_EXPRESSION_OP_DIV || op == RZ_NUM_EXPRESSION_OP_MOD ||
			   op == RZ_NUM_EXPRESSION_OP_EQ || op == RZ_NUM_EXPRESSION_OP_ULE ||
			   op == RZ_NUM_EXPRESSION_OP_SDIV || op == RZ_NUM_EXPRESSION_OP_SMOD) &&
		!select_integer_op(c, l, r, &op)) {
		return c->err ? NULL : build_ground(c, n, condition);
	}
	// Grounded callbacks must run in the evaluator's left-to-right order.
	RzNumExpression *left = build_node(c, l, false);
	RzNumExpression *right = build_node(c, r, false);
	return expr_binop(op, left, right);
}

static RzNumExpression *build_unary_minus(BuildCtx *c, TSNode n, bool condition) {
	TSNode operand = EXPR_FIELD(n, "right");
	FloatShape shape = float_shape(c->src, operand, EXPR_MAX_DEPTH);
	if (shape == FLOAT_SHAPE_MIXED) {
		return build_ground(c, n, condition);
	}
	RzNumExpression *e = build_node(c, operand, false);
	if (shape == FLOAT_SHAPE_NONE || !e) {
		return expr_unop(RZ_NUM_EXPRESSION_OP_NEG, e);
	}
	if (e->kind == RZ_NUM_EXPRESSION_KIND_FLOAT) {
		e->f = -e->f;
		return e;
	}
	// There is no float negation. -0.0 - x is -x for zeros too.
	return expr_binop(RZ_NUM_EXPRESSION_OP_FSUB, expr_float(-0.0), e);
}

// The body of build_node() for a node without wrappers.
static RzNumExpression *build_inner(BuildCtx *c, TSNode n, bool condition) {
	const RzNumSymCache *s = rz_num_parse_syms();
	TSSymbol sym = ts_node_symbol(n);
	if (sym == s->sym_number) {
		return build_number(c, n, condition);
	}
	if (sym == s->sym_conditional) {
		return build_conditional(c, n);
	}
	RzNumExpressionOp op;
	if (binop_of(sym, &op)) {
		return build_binop(c, n, op, condition);
	}
	if (sym == s->sym_unary_minus) {
		return build_unary_minus(c, n, condition);
	}
	if (sym == s->sym_logical_negation) {
		TSNode operand = EXPR_FIELD(n, "right");
		if (float_shape(c->src, operand, EXPR_MAX_DEPTH) == FLOAT_SHAPE_NONE) {
			return expr_unop(RZ_NUM_EXPRESSION_OP_LOGNOT, build_node(c, operand, false));
		}
	}
	// unary_plus is a no-op on the value.
	if (sym == s->sym_unary_plus) {
		return build_node(c, EXPR_FIELD(n, "right"), condition);
	}
	// Everything else (function calls, typed reads, host variables,
	// exponent / logarithm, string-bytes) has no structural form. Neither has
	// a ';'-separated sequence: lifting only its last statement would lose the
	// variables bound before it.
	return build_ground(c, n, condition);
}

// Set condition if only the truth of the value matters.
static RzNumExpression *build_node(BuildCtx *c, TSNode n, bool condition) {
	if (c->err) {
		return NULL;
	}
	if (c->depth >= EXPR_MAX_DEPTH) {
		build_set_err(c, "expression nesting exceeds the evaluator depth limit");
		return NULL;
	}
	c->depth++;
	RzNumExpression *e = build_inner(c, skip_wrappers(n), condition);
	c->depth--;
	return e;
}

/**
 * \brief Parse \p expr into a self-contained RzNumExpression (no tree-sitter references).
 * \param num Evaluation context used to fold non-structural sub-expressions to constants.
 * \param expr Expression source string.
 * \param opts Evaluation options forwarded to the evaluator.
 * \param error_msg Set to an error string on failure when non-NULL.
 * \return Expression tree, or NULL on a parse or grounding error.
 *
 * Sub-expressions with no structural lift (function calls, typed reads,
 * host variables, exponent / logarithm, ';' sequences) are evaluated
 * through \p num / \p opts and embedded as constant leaves, so the
 * returned tree carries no tree-sitter state.
 */
RZ_API RZ_OWN RzNumExpression *rz_num_expression_parse(RZ_NULLABLE RzNum *num,
	RZ_NONNULL const char *expr, RZ_NULLABLE const RzNumMathOptions *opts,
	RZ_NULLABLE char **error_msg) {
	rz_return_val_if_fail(expr, NULL);
	RzNumParseResult *pr = rz_num_parse(expr);
	if (!pr) {
		if (error_msg) {
			*error_msg = rz_str_dup("out of memory");
		}
		return NULL;
	}
	if (pr->has_error) {
		if (error_msg) {
			*error_msg = rz_str_dup(pr->error_msg ? pr->error_msg : "parse error");
		}
		rz_num_parse_result_free(pr);
		return NULL;
	}

	// Sub-expressions are evaluated on their own, but a variable has to be
	// visible in the ones after its assignment.
	RzNumMathOptions own_opts = { 0 };
	HtSP *own_vars = NULL;
	if (opts) {
		own_opts = *opts;
	}
	if (!own_opts.vars) {
		own_opts.vars = own_vars = rz_num_value_store_new();
	}
	BuildCtx c = {
		.num = num,
		.src = rz_num_parse_source(pr),
		.opts = &own_opts,
		.err = NULL
	};
	RzNumExpression *e = build_node(&c, rz_num_parse_root(pr), false);
	rz_num_value_store_free(own_vars);
	rz_num_parse_result_free(pr);

	if (!e || c.err) {
		if (error_msg) {
			*error_msg = c.err ? c.err : rz_str_dup("lift failed");
		} else {
			free(c.err);
		}
		rz_num_expression_free(e);
		return NULL;
	}
	return e;
}
