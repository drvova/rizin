// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

#include "../../librz/cons/pager.c"

bool test_pager_splitlines(void) {
	char *s = strdup("line1\nline2\nline3");
	int count = 0;
	int *lines = pager_splitlines(s, &count);

	mu_assert_eq(count, 3, "Split 3 lines");
	mu_assert_eq(lines[0], 0, "First line offset");
	mu_assert_streq(s + lines[0], "line1", "First line content");
	mu_assert_streq(s + lines[1], "line2", "Second line content");
	mu_assert_streq(s + lines[2], "line3", "Third line content");

	free(lines);
	free(s);
	mu_end;
}

bool test_pager_matches(void) {
	RzPVector *none = NULL;
	RzPVector *some = rz_pvector_new(NULL);
	rz_pvector_push(some, some);
	RzPVector *matches[] = { some, none, some, none };
	const int count = RZ_ARRAY_SIZE(matches);

	mu_assert_eq(pager_next_match(0, matches, count), 2, "next match");
	mu_assert_eq(pager_next_match(2, matches, count), 2, "no next match");
	mu_assert_eq(pager_next_match(3, matches, count), 3, "last line");
	mu_assert_eq(pager_prev_match(3, matches), 2, "previous match");
	mu_assert_eq(pager_prev_match(2, matches), 0, "previous match in the first line");
	mu_assert_eq(pager_prev_match(0, matches), 0, "first line");

	rz_pvector_free(some);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_pager_matches);
	mu_run_test(test_pager_splitlines);
	return tests_passed != tests_run;
}

mu_main(all_tests)
