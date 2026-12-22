// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_luhn(void) {
	ut64 result = 42;
	mu_assert_true(rz_calculate_luhn_value("79927398713", &result), "valid number");
	mu_assert_eq(result, 0, "valid check digit");
	mu_assert_true(rz_calculate_luhn_value("79927398710", &result), "wrong check digit");
	mu_assert_eq(result, 7, "distance from a valid number");
	mu_end;
}

bool test_luhn_invalid(void) {
	ut64 result = 42;
	mu_assert_false(rz_calculate_luhn_value("", &result), "empty");
	mu_assert_false(rz_calculate_luhn_value("1234x", &result), "not a digit");
	mu_assert_eq(result, 42, "result untouched on failure");
	mu_end;
}

int all_tests() {
	mu_run_test(test_luhn);
	mu_run_test(test_luhn_invalid);
	return tests_passed != tests_run;
}

mu_main(all_tests)
