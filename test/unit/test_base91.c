// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_base91_encode(void) {
	char encoded[32] = { 0 };
	int len = rz_base91_encode(encoded, (const ut8 *)"test", 4);
	mu_assert_eq(len, 5, "encoded length");
	mu_assert_streq(encoded, "fPNKd", "encoded");
	mu_assert_eq(rz_base91_encode(encoded, (const ut8 *)"test", -1), 5, "length from NUL");
	mu_assert_eq(rz_base91_encode(encoded, (const ut8 *)"", 0), 0, "empty input");
	mu_end;
}

bool test_base91_decode(void) {
	ut8 decoded[32] = { 0 };
	int len = rz_base91_decode(decoded, "fPNKd", -1);
	mu_assert_eq(len, 4, "decoded length");
	mu_assert_memeq(decoded, (const ut8 *)"test", 4, "decoded");
	len = rz_base91_decode(decoded, "fP -\nNKd", -1);
	mu_assert_eq(len, 4, "bytes outside of the alphabet are skipped");
	mu_assert_memeq(decoded, (const ut8 *)"test", 4, "decoded with junk");
	mu_end;
}

bool test_base91_roundtrip(void) {
	ut8 plain[256], decoded[sizeof(plain) + 1];
	char encoded[2 * sizeof(plain)];
	for (size_t i = 0; i < sizeof(plain); i++) {
		plain[i] = (ut8)(i * 37);
	}
	for (int len = 0; len <= sizeof(plain); len++) {
		int encoded_len = rz_base91_encode(encoded, plain, len);
		int decoded_len = rz_base91_decode(decoded, encoded, encoded_len);
		mu_assert_eq(decoded_len, len, "round trip length");
		mu_assert_memeq(decoded, plain, len, "round trip");
	}
	mu_end;
}

int all_tests() {
	mu_run_test(test_base91_encode);
	mu_run_test(test_base91_decode);
	mu_run_test(test_base91_roundtrip);
	return tests_passed != tests_run;
}

mu_main(all_tests)
