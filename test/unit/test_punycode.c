// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

static const struct {
	const char *utf8;
	const char *punycode;
} samples[] = {
	{ "b\xc3\xbc"
	  "cher",
		"bcher-kva" },
	{ "\xc3\xbc", "tda" },
	{ "abc", "abc-" },
	// "Why can't they just speak in Czech?" from RFC 3492, section 7.1
	{ "Pro\xc4\x8dprost\xc4\x9bnemluv\xc3\xad\xc4\x8d"
	  "esky",
		"Proprostnemluvesky-uyb24dma41a" },
};

bool test_punycode_samples(void) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(samples); i++) {
		int len = 0;
		char *encoded = rz_punycode_encode((const ut8 *)samples[i].utf8, strlen(samples[i].utf8), &len);
		mu_assert_eq(len, strlen(samples[i].punycode), "encoded length");
		mu_assert_streq_free(encoded, samples[i].punycode, "encoded");
		char *decoded = rz_punycode_decode(samples[i].punycode, strlen(samples[i].punycode), &len);
		mu_assert_eq(len, strlen(samples[i].utf8), "decoded length");
		mu_assert_streq_free(decoded, samples[i].utf8, "decoded");
	}
	mu_end;
}

bool test_punycode_distant_code_points(void) {
	// Every code point needs several digits, more than its length in UTF-8.
	ut8 utf8[65] = { 0 };
	for (size_t i = 0; i < 16; i++) {
		rz_utf8_encode(utf8 + 4 * i, 0x10000 + i * 0xffff);
	}
	int len = 0;
	char *encoded = rz_punycode_encode(utf8, 64, &len);
	mu_assert_notnull(encoded, "encoded");
	char *decoded = rz_punycode_decode(encoded, len, &len);
	free(encoded);
	mu_assert_eq(len, 64, "decoded length");
	mu_assert_streq_free(decoded, (const char *)utf8, "round trip");
	mu_end;
}

bool test_punycode_invalid(void) {
	int len = 42;
	mu_assert_null(rz_punycode_encode((const ut8 *)"", 0, &len), "empty");
	mu_assert_eq(len, 0, "length cleared");
	mu_assert_null(rz_punycode_encode((const ut8 *)"\xc3", 1, &len), "truncated UTF-8");
	mu_assert_null(rz_punycode_decode("a-!", 3, &len), "invalid digit");
	mu_assert_null(rz_punycode_decode("\xc3\xbc", 2, &len), "not ASCII");
	// The digit after the given length would complete the integer.
	mu_assert_null(rz_punycode_decode("a-zza", 4, &len), "truncated integer");
	mu_end;
}

int all_tests() {
	mu_run_test(test_punycode_samples);
	mu_run_test(test_punycode_distant_code_points);
	mu_run_test(test_punycode_invalid);
	return tests_passed != tests_run;
}

mu_main(all_tests)
