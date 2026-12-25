// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include "analysis_private.h"
#include "minunit.h"

#define UNREADABLE 0x1000

// The memory of both sides: a block of 16 bytes per 0x100, only its first bytes differ.
static bool read_at(RzIO *io, ut64 addr, ut8 *buf, size_t len) {
	if (addr >= UNREADABLE) {
		return false;
	}
	for (size_t i = 0; i < len; i++) {
		buf[i] = i < addr / 0x100 ? 0xff - i : i;
	}
	return true;
}

static RzAnalysis *new_analysis(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	analysis->iob.read_at = read_at;
	return analysis;
}

static RzAnalysisFunction *add_function(RzAnalysis *analysis, const char *name, ut64 entry, const ut64 *blocks, size_t n_blocks) {
	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, name, entry, RZ_ANALYSIS_FCN_TYPE_FCN);
	for (size_t i = 0; i < n_blocks; i++) {
		RzAnalysisBlock *block = rz_analysis_create_block(analysis, blocks[i], 16);
		rz_analysis_function_add_block(fcn, block);
		rz_analysis_block_unref(block);
	}
	return fcn;
}

static bool test_match_basic_blocks_best(void) {
	RzAnalysis *a = new_analysis();
	RzAnalysis *b = new_analysis();
	const ut64 blocks_a[] = { 0 };
	const ut64 blocks_b[] = { 0x100, 0x600, 0xc00 };
	RzAnalysisFunction *fcn_a = add_function(a, "a", 0, blocks_a, RZ_ARRAY_SIZE(blocks_a));
	RzAnalysisFunction *fcn_b = add_function(b, "b", 0x100, blocks_b, RZ_ARRAY_SIZE(blocks_b));
	RzAnalysisMatchOpt opt = { .analysis_a = a, .analysis_b = b };
	RzAnalysisMatchResult *result = rz_analysis_match_basic_blocks(fcn_a, fcn_b, &opt);
	mu_assert_notnull(result, "result");
	mu_assert_eq(rz_list_length(result->matches), 1, "one pair");
	const RzAnalysisMatchPair *pair = rz_list_first_val(result->matches);
	mu_assert_eq(((RzAnalysisBlock *)pair->pair_a)->addr, 0, "block of a");
	mu_assert_eq(((RzAnalysisBlock *)pair->pair_b)->addr, 0x100, "the most similar block, not the last similar one");
	mu_assert_true(pair->similarity == 15.0 / 16.0, "similarity");
	mu_assert_eq(rz_list_length(result->unmatch_a), 0, "nothing left in a");
	mu_assert_eq(rz_list_length(result->unmatch_b), 2, "the others of b");
	rz_analysis_match_result_free(result);
	rz_analysis_free(a);
	rz_analysis_free(b);
	mu_end;
}

static bool keep_going(size_t n_left, size_t n_matches, void *user) {
	return true;
}

static bool cancel(size_t n_left, size_t n_matches, void *user) {
	return false;
}

static bool test_match_one_function(void) {
	RzAnalysis *a = new_analysis();
	RzAnalysis *b = new_analysis();
	RzList *list_a = rz_list_new();
	RzList *list_b = rz_list_new();
	const ut64 block_a = 0x200;
	rz_list_append(list_a, add_function(a, "find", 0x200, &block_a, 1));
	// More functions which can not be read than there are threads
	for (ut64 i = 0; i < 300; i++) {
		const ut64 addr = UNREADABLE + i * 0x100;
		rz_list_append(list_b, add_function(b, NULL, addr, &addr, 1));
	}
	const ut64 blocks_b[] = { 0x900, 0x100, 0x200, 0x500 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(blocks_b); i++) {
		rz_list_append(list_b, add_function(b, NULL, blocks_b[i], &blocks_b[i], 1));
	}
	RzAnalysisMatchOpt opt = { .analysis_a = a, .analysis_b = b, .callback = keep_going };
	RzAnalysisMatchResult *result = rz_analysis_match_functions(list_a, list_b, &opt);
	mu_assert_notnull(result, "result");
	mu_assert_eq(rz_list_length(result->matches), RZ_ARRAY_SIZE(blocks_b), "pair for each readable function");
	RzListIter *it;
	const RzAnalysisMatchPair *pair;
	ut64 sum = 0;
	// The inputs are swapped in the result
	rz_list_foreach (result->matches, it, pair) {
		const ut64 addr = ((RzAnalysisFunction *)pair->pair_a)->addr;
		mu_assert_ptreq(pair->pair_b, rz_list_first_val(list_a), "function of a");
		mu_assert_eq(pair->similarity == 1.0, addr == block_a, "same bytes");
		sum += addr;
	}
	mu_assert_eq(sum, 0x900 + 0x100 + 0x200 + 0x500, "functions of b");
	mu_assert_eq(rz_list_length(result->unmatch_a), 300, "functions of b which can not be read");
	mu_assert_eq(rz_list_length(result->unmatch_b), 0, "nothing left in a");
	rz_analysis_match_result_free(result);

	// The only function can not be read
	RzList *unreadable = rz_list_new();
	rz_list_append(unreadable, rz_list_first_val(list_b));
	opt.analysis_a = b;
	result = rz_analysis_match_functions(unreadable, list_b, &opt);
	mu_assert_notnull(result, "result");
	mu_assert_eq(rz_list_length(result->matches), 0, "no pairs");
	mu_assert_eq(rz_list_length(result->unmatch_a), rz_list_length(list_b), "functions of b");
	mu_assert_eq(rz_list_length(result->unmatch_b), 1, "function of a");
	rz_analysis_match_result_free(result);
	rz_list_free(unreadable);

	opt.analysis_a = a;
	opt.callback = cancel;
	mu_assert_null(rz_analysis_match_functions(list_b, list_b, &opt), "cancelled");

	rz_list_free(list_a);
	rz_list_free(list_b);
	rz_analysis_free(a);
	rz_analysis_free(b);
	mu_end;
}

static bool test_match_functions(void) {
	RzAnalysis *a = new_analysis();
	RzAnalysis *b = new_analysis();
	RzList *list_a = rz_list_new();
	RzList *list_b = rz_list_new();
	const ut64 same = 0x100, near = 0x200, other = 0xf00;
	rz_list_append(list_a, add_function(a, "named", same, &same, 1));
	rz_list_append(list_a, add_function(a, "fcn.near", near, &near, 1));
	rz_list_append(list_b, add_function(b, "fcn.same", same, &same, 1));
	rz_list_append(list_b, add_function(b, "named", other, &other, 1));
	RzAnalysisMatchOpt opt = { .analysis_a = a, .analysis_b = b };
	RzAnalysisMatchResult *result = rz_analysis_match_functions(list_a, list_b, &opt);
	mu_assert_notnull(result, "result");
	mu_assert_eq(rz_list_length(result->matches), 2, "two pairs");
	RzListIter *it;
	const RzAnalysisMatchPair *pair;
	rz_list_foreach (result->matches, it, pair) {
		const RzAnalysisFunction *fcn_a = pair->pair_a, *fcn_b = pair->pair_b;
		if (fcn_a->addr == near) {
			mu_assert_eq(fcn_b->addr, same, "similar function");
			mu_assert_true(pair->similarity == 15.0 / 16.0, "similarity");
		} else {
			mu_assert_eq(fcn_a->addr, same, "identical function");
			mu_assert_eq(fcn_b->addr, same, "identical function before the one of the same name");
			mu_assert_true(pair->similarity == 1.0, "similarity");
		}
	}
	mu_assert_eq(rz_list_length(result->unmatch_b), 1, "the other one of b");
	rz_analysis_match_result_free(result);

	RzAnalysisFunction *fa = rz_list_first_val(list_a), *fb = rz_list_last_val(list_b);
	mu_assert_true(rz_analysis_similarity_function_2(a, fa, b, rz_list_first_val(list_b)) == 1.0, "same bytes");
	mu_assert_true(rz_analysis_similarity_function_2(a, fa, b, fb) == 2.0 / 16.0, "other bytes");
	const ut64 unreadable = UNREADABLE;
	RzAnalysisFunction *bad = add_function(a, "bad", unreadable, &unreadable, 1);
	mu_assert_true(rz_analysis_similarity_function(a, fa, bad) == -1.0, "not readable");
	mu_assert_true(rz_analysis_similarity_basic_block(a, rz_pvector_at(fa->bbs, 0), rz_pvector_at(bad->bbs, 0)) == -1.0, "not readable");
	rz_list_free(list_a);
	rz_list_free(list_b);
	rz_analysis_free(a);
	rz_analysis_free(b);
	mu_end;
}

int all_tests() {
	mu_run_test(test_match_basic_blocks_best);
	mu_run_test(test_match_functions);
	mu_run_test(test_match_one_function);
	return tests_passed != tests_run;
}

mu_main(all_tests)
