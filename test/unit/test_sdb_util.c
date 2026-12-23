// SPDX-FileCopyrightText: pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include "minunit.h"
#include <sdb.h>
#include <fcntl.h>
#include <stdio.h>

bool test_sdb_itoa_null_arg() {
	mu_assert_streq_free(sdb_itoa(0, NULL, 10), "0", "0 is converted");
	mu_assert_streq_free(sdb_itoa(10, NULL, 10), "10", "10 is converted");
	mu_assert_streq_free(sdb_itoa(3, NULL, 10), "3", "3 is converted");
	mu_assert_streq_free(sdb_itoa(100, NULL, 16), "0x64", "100 is converted");
	mu_assert_streq_free(sdb_itoa(100, NULL, 10), "100", "100 is converted");
	mu_end;
}

bool test_sdb_itoa() {
	char s[64];
	mu_assert_streq(sdb_itoa(0, s, 10), "0", "0 is converted");
	mu_assert_streq(sdb_itoa(10, s, 10), "10", "10 is converted");
	mu_assert_streq(sdb_itoa(3, s, 10), "3", "3 is converted");
	mu_assert_streq(sdb_itoa(100, s, 16), "0x64", "100 is converted");
	mu_assert_streq(sdb_itoa(100, s, 10), "100", "100 is converted");
	mu_end;
}

bool test_sdb_itoa_invalid_base() {
	const int bases[] = { 0, 17, -17, INT_MAX, INT_MIN };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bases); i++) {
		char s[64] = "old";
		mu_assert_null(sdb_itoa(1, s, bases[i]), "invalid base");
		mu_assert_streq(s, "", "string is cleared");
		mu_assert_null(sdb_itoa(1, NULL, bases[i]), "invalid base without a string");
	}
	mu_end;
}

bool test_sdb_atoi() {
	mu_assert_eq(sdb_atoi(NULL), 0, "NULL");
	mu_assert_eq(sdb_atoi("-1"), 0, "negative");
	mu_assert_eq(sdb_atoi("42"), 42, "decimal");
	mu_assert_eq(sdb_atoi("0x2a"), 42, "hexadecimal");
	mu_assert_eq(sdb_atoi("052"), 42, "octal");
	mu_assert_eq(sdb_atoi("18446744073709551616"), UT64_MAX, "too large");
	mu_assert_eq(sdb_atoi("0b"), 0, "only the prefix");
	mu_assert_eq(sdb_atoi("0b2"), 0, "no binary digit");
#ifdef __GLIBC_PREREQ
#if __GLIBC_PREREQ(2, 38)
	// strtoull() of older versions stops at the b.
	mu_assert_eq(sdb_atoi("0b101010"), 42, "binary");
	mu_assert_eq(sdb_atoi("+0B101010"), 42, "binary with a sign");
	mu_assert_eq(sdb_atoi(" -0b11"), UT64_MAX - 2, "negative binary behind a space");
	mu_assert_eq(sdb_atoi("0b11111111111111111111111111111111111111111111111111111111111111111"), UT64_MAX, "too large binary");
#endif
#endif
	mu_end;
}

int all_tests() {
	mu_run_test(test_sdb_itoa_invalid_base);
	mu_run_test(test_sdb_itoa_null_arg);
	mu_run_test(test_sdb_itoa);
	mu_run_test(test_sdb_atoi);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
