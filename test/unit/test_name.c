// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

static bool test_rz_name_check(void) {
	mu_assert_true(rz_name_check("sym.main_1:x", true), "valid name");
	mu_assert_false(rz_name_check("1abc", true), "starts with a digit");
	mu_assert_false(rz_name_check("a-b[0]", true), "strict");
	mu_assert_true(rz_name_check("a-b[0]", false), "not strict");
	mu_assert_false(rz_name_check("a\xc3\xa4", false), "not ASCII");
	mu_assert_false(rz_name_check("", false), "empty");
	mu_assert_false(rz_name_check(NULL, false), "NULL");
	mu_end;
}

static bool test_rz_name_filter(void) {
	static const struct {
		const char *input;
		int maxlen;
		bool strict;
		const char *expected;
		bool is_valid;
	} cases[] = {
		{ " main ", 0, true, "main", true },
		{ "operator<<(a)", -1, true, "operator___a", true },
		{ "__a b__", 0, true, "a_b", true },
		{ "a\\nb\\qc\\", 0, true, "a__b_qc", true },
		{ "\\tabc", 0, true, "abc", true },
		{ "a-b[0]", 0, true, "a_b_0", true },
		{ "a-b[0]", 0, false, "a-b[0]", true },
		{ "1abc", 0, true, "1abc", false },
		{ "???", 0, true, "___", true },
		{ "abcdef", 3, true, "abcd", true },
		{ "  ", 0, true, "", false },
		{ "", -1, true, "", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		char *name = rz_str_dup(cases[i].input);
		mu_assert_eq(rz_name_filter(name, cases[i].maxlen, cases[i].strict), cases[i].is_valid, cases[i].input);
		mu_assert_streq_free(name, cases[i].expected, cases[i].input);
	}
	mu_assert_false(rz_name_filter(NULL, 0, true), "NULL");
	mu_end;
}

static bool test_rz_name_filter2(void) {
	mu_assert_streq_free(rz_name_filter2("??a b-c??", true), "a_b_c", "strict");
	mu_assert_streq_free(rz_name_filter2("??a b-c??", false), "a_b-c", "not strict");
	mu_assert_streq_free(rz_name_filter2("_?", true), "_", "keep the first character");
	// The copies are on the heap to notice accesses beyond the terminator.
	char *name = rz_str_dup("???");
	mu_assert_streq_free(rz_name_filter2(name, true), "", "no valid character");
	free(name);
	name = rz_str_dup("");
	mu_assert_streq_free(rz_name_filter2(name, true), "", "empty");
	free(name);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_name_check);
	mu_run_test(test_rz_name_filter);
	mu_run_test(test_rz_name_filter2);
	return tests_passed != tests_run;
}

mu_main(all_tests)
