// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_io.h>
#include <rz_util/rz_ebcdic.h>
#include "minunit.h"
#include <string.h>

bool test_ascii_to_ebcdic() {
	ut8 dst[1];
	rz_str_ibm037_from_ascii(dst, 'a');
	mu_assert_eq(dst[0], 0x81, "rz_str_ibm037_from_ascii 'a'");
	rz_str_ibm037_from_ascii(dst, 'z');
	mu_assert_eq(dst[0], 0xa9, "rz_str_ibm037_from_ascii 'z'");
	rz_str_ibm037_from_ascii(dst, 'A');
	mu_assert_eq(dst[0], 0xc1, "rz_str_ibm037_from_ascii 'A'");
	rz_str_ibm037_from_ascii(dst, 'Z');
	mu_assert_eq(dst[0], 0xe9, "rz_str_ibm037_from_ascii 'Z'");

	mu_end;
}

bool test_ebcdic_to_ascii() {
	ut8 dst[1];
	rz_str_ibm037_to_ascii(0x81, dst);
	mu_assert_eq(dst[0], 'a', "rz_str_ibm037_to_ascii 'a'");
	rz_str_ibm037_to_ascii(0xa9, dst);
	mu_assert_eq(dst[0], 'z', "rz_str_ibm037_to_ascii 'z'");
	rz_str_ibm037_to_ascii(0xc1, dst);
	mu_assert_eq(dst[0], 'A', "rz_str_ibm037_to_ascii 'A'");
	rz_str_ibm037_to_ascii(0xe9, dst);
	mu_assert_eq(dst[0], 'Z', "rz_str_ibm037_to_ascii 'Z'");

	mu_end;
}

typedef int (*ToUnicode)(const ut8 src, RzCodePoint *dst);
typedef int (*FromUnicode)(ut8 *dst, const RzCodePoint src);
typedef int (*ToAscii)(const ut8 src, ut8 *dst);
typedef int (*FromAscii)(ut8 *dst, const ut8 src);

static const struct {
	const char *name;
	ToUnicode to_unicode;
	FromUnicode from_unicode;
	ToAscii to_ascii;
	FromAscii from_ascii;
} charsets[] = {
	{ "ibm037", rz_str_ibm037_to_unicode, rz_str_ibm037_from_unicode, rz_str_ibm037_to_ascii, rz_str_ibm037_from_ascii },
	{ "ibm290", rz_str_ibm290_to_unicode, rz_str_ibm290_from_unicode, rz_str_ibm290_to_ascii, rz_str_ibm290_from_ascii },
	{ "ebcdic_uk", rz_str_ebcdic_uk_to_unicode, rz_str_ebcdic_uk_from_unicode, rz_str_ebcdic_uk_to_ascii, rz_str_ebcdic_uk_from_ascii },
	{ "ebcdic_us", rz_str_ebcdic_us_to_unicode, rz_str_ebcdic_us_from_unicode, rz_str_ebcdic_us_to_ascii, rz_str_ebcdic_us_from_ascii },
	{ "ebcdic_es", rz_str_ebcdic_es_to_unicode, rz_str_ebcdic_es_from_unicode, rz_str_ebcdic_es_to_ascii, rz_str_ebcdic_es_from_ascii },
};

bool test_ebcdic_round_trip() {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(charsets); i++) {
		for (ut32 byte = 0; byte <= UT8_MAX; byte++) {
			RzCodePoint cp = 1;
			ut8 ascii = 1;
			if (!charsets[i].to_unicode(byte, &cp)) {
				mu_assert_eq(cp, 0, "an unmapped byte gives 0");
				continue;
			}
			mu_assert_true(rz_str_ebcdic_valid_code_point(cp), charsets[i].name);
			mu_assert_eq(charsets[i].to_ascii(byte, &ascii), cp < 0x80, charsets[i].name);
			mu_assert_eq(ascii, cp < 0x80 ? cp : 0, charsets[i].name);
			ut8 encoded = 0;
			mu_assert_eq(charsets[i].from_unicode(&encoded, cp), 1, charsets[i].name);
			mu_assert_eq(encoded, byte, charsets[i].name);
			if (cp < 0x80) {
				mu_assert_eq(charsets[i].from_ascii(&encoded, cp), 1, charsets[i].name);
				mu_assert_eq(encoded, byte, charsets[i].name);
			}
		}
	}
	mu_end;
}

bool test_ebcdic_invalid_code_point() {
	// The low byte of some of these is 0 or in the charset.
	static const RzCodePoint code_points[] = { 0x100, 0x141, 0x2000, 0x2100, 0x3000, 0x3100, 0x10ffff };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(charsets); i++) {
		for (size_t j = 0; j < RZ_ARRAY_SIZE(code_points); j++) {
			ut8 encoded = 1;
			mu_assert_eq(charsets[i].from_unicode(&encoded, code_points[j]), 0, charsets[i].name);
			mu_assert_eq(encoded, 0, charsets[i].name);
		}
	}
	mu_assert_false(rz_str_ebcdic_valid_code_point(0x3000), "not in any charset");
	mu_assert_true(rz_str_ebcdic_valid_code_point(0x30a1), "in IBM290");
	mu_assert_true(rz_str_ebcdic_valid_code_point(0), "NUL");
	mu_end;
}

int all_tests() {
	mu_run_test(test_ascii_to_ebcdic);
	mu_run_test(test_ebcdic_to_ascii);
	mu_run_test(test_ebcdic_round_trip);
	mu_run_test(test_ebcdic_invalid_code_point);

	return tests_passed != tests_run;
}

mu_main(all_tests)
