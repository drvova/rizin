// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The Odin code of rz_io mirrors these declarations of libzip and rzar.

#include <ar.h>
#include <zip.h>
#include "minunit.h"

static bool test_rz_io_ar_layout(void) {
	mu_assert_eq(offsetof(RzArFp, name), 0, "name");
	mu_assert_eq(offsetof(RzArFp, start), 8, "start");
	mu_assert_eq(offsetof(RzArFp, end), 16, "end");
	mu_assert_eq(offsetof(RzArFp, buf), 24, "buf");
	mu_assert_eq(offsetof(RzArFp, st_mode), 24 + sizeof(void *), "st_mode");
	if (sizeof(void *) == 8) {
		mu_assert_eq(sizeof(RzArFp), 40, "size");
	}
	mu_end;
}

static bool test_rz_io_zip_layout(void) {
	if (sizeof(void *) == 8) {
		mu_assert_eq(offsetof(struct zip_stat, valid), 0, "valid");
		mu_assert_eq(offsetof(struct zip_stat, name), 8, "name");
		mu_assert_eq(offsetof(struct zip_stat, index), 16, "index");
		mu_assert_eq(offsetof(struct zip_stat, size), 24, "size");
		mu_assert_eq(offsetof(struct zip_stat, mtime), 40, "mtime");
		mu_assert_eq(offsetof(struct zip_stat, crc), 48, "crc");
		mu_assert_eq(offsetof(struct zip_stat, encryption_method), 54, "encryption_method");
		mu_assert_eq(offsetof(struct zip_stat, flags), 56, "flags");
		mu_assert_eq(sizeof(struct zip_stat), 64, "size of the struct");
	}
	mu_assert_eq(ZIP_CREATE, 1, "ZIP_CREATE");
	mu_assert_eq(ZIP_ER_READ, 5, "ZIP_ER_READ");
	mu_assert_eq(ZIP_ER_NOENT, 9, "ZIP_ER_NOENT");
	mu_assert_eq(ZIP_ER_OPEN, 11, "ZIP_ER_OPEN");
	mu_assert_eq(ZIP_ER_INVAL, 18, "ZIP_ER_INVAL");
	mu_assert_eq(ZIP_ER_NOZIP, 19, "ZIP_ER_NOZIP");
	mu_assert_eq(ZIP_ER_INCONS, 21, "ZIP_ER_INCONS");
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_rz_io_ar_layout);
	mu_run_test(test_rz_io_zip_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
