// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <blake2.h>
#include <blake3.h>
#include "minunit.h"

// The Odin version allocates these states, see librz/hash/odin/blake2.odin.
bool test_blake2_layout(void) {
	if (sizeof(size_t) != 8) {
		mu_ignore;
	}
	mu_assert_eq(sizeof(blake2b_state), 248, "size of blake2b_state");
	mu_assert_eq(sizeof(blake2bp_state), 1768, "size of blake2bp_state");
	mu_assert_eq(sizeof(blake2xb_state), 312, "size of blake2xb_state");
	mu_assert_eq(sizeof(blake2s_state), 136, "size of blake2s_state");
	mu_assert_eq(sizeof(blake2sp_state), 1752, "size of blake2sp_state");
	mu_assert_eq(sizeof(blake2xs_state), 168, "size of blake2xs_state");
	mu_end;
}

// See librz/hash/odin/blake3.odin.
bool test_blake3_layout(void) {
	if (sizeof(size_t) != 8) {
		mu_ignore;
	}
	mu_assert_eq(sizeof(blake3_hasher), 1912, "size of blake3_hasher");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_blake2_layout);
	mu_run_test(test_blake3_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
