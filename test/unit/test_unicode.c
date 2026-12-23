// SPDX-FileCopyrightText: 2026 Anton Angelov <anton.angelov@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

#include "../../librz/util/unicode_tables.inc"
#include "../../librz/util/undefined_ranges_bitmap.inc"

bool test_undefined_ranges_bitmap_is_synced(void) {
	size_t n_words = RZ_ARRAY_SIZE(undefined_ranges_bitmap);
	size_t n_bits = n_words * sizeof(undefined_ranges_bitmap[0]) * 8;
	ut64 *reference = RZ_NEWS0(ut64, n_words);

	mu_assert_notnull(reference, "allocation failed");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(undefined_ranges); i++) {
		ut32 from = undefined_ranges[i].from;
		if (from >= n_bits) {
			break;
		}
		ut32 to = RZ_MIN(undefined_ranges[i].to, (ut32)(n_bits - 1));
		for (ut32 cp = from; cp <= to; cp++) {
			reference[cp / 64] |= 1ull << (cp % 64);
		}
	}

	bool in_sync = !memcmp(reference, undefined_ranges_bitmap, n_words * sizeof(ut64));
	free(reference);

	mu_assert_true(in_sync,
		"undefined_ranges_bitmap.inc is out of sync with the `undefined_ranges` table in "
		"unicode.c. Regenerate it with: python3 sys/gen_unicode_undefined_bitmap.py");

	mu_end;
}

// The Odin version relies on this layout, see librz/util/odin/unicode.odin.
bool test_rz_unicode_layout(void) {
	mu_assert_eq(rz_offsetof(RzUnicodeCaseMapping, key), 0, "key");
	mu_assert_eq(rz_offsetof(RzUnicodeCaseMapping, val), 4, "val");
	mu_assert_eq(sizeof(RzUnicodeCaseMapping), 16, "case mapping size");
	mu_assert_eq(sizeof(struct rz_unicode_range_entry_t), 8, "range size");
	mu_assert_eq(rz_offsetof(RzStrEscOptions, show_asciidot), 0, "show_asciidot");
	mu_assert_eq(rz_offsetof(RzStrEscOptions, esc_bslash), 1, "esc_bslash");
	mu_assert_eq(rz_offsetof(RzStrEscOptions, esc_double_quotes), 2, "esc_double_quotes");
	mu_assert_eq(rz_offsetof(RzStrEscOptions, dot_nl), 3, "dot_nl");
	mu_assert_eq(rz_offsetof(RzStrEscOptions, keep_printable), 4, "keep_printable");
	mu_assert_eq(sizeof(RzStrEscOptions), 5, "escape options size");
	mu_end;
}

static bool in_ranges(const struct rz_unicode_range_entry_t *ranges, size_t count, RzCodePoint cp) {
	for (size_t i = 0; i < count; i++) {
		if (cp >= ranges[i].from && cp <= ranges[i].to) {
			return true;
		}
	}
	return false;
}

#define IN_RANGES(table, cp) in_ranges(table, RZ_ARRAY_SIZE(table), cp)

static bool check_categories(RzCodePoint cp) {
	const bool is_control = IN_RANGES(control_ranges, cp);
	const bool is_surrogate = IN_RANGES(surrogate_ranges, cp);
	const bool is_private = IN_RANGES(private_ranges, cp);
	const bool is_format = IN_RANGES(format_ranges, cp);
	const bool is_defined = cp <= RZ_UNICODE_LAST_CODE_POINT && !IN_RANGES(undefined_ranges, cp);
	return rz_unicode_code_point_is_control(cp) == is_control &&
		rz_unicode_code_point_is_surrogate(cp) == is_surrogate &&
		rz_unicode_code_point_is_private(cp) == is_private &&
		rz_unicode_code_point_is_format(cp) == is_format &&
		rz_unicode_code_point_is_defined(cp) == is_defined &&
		rz_unicode_code_point_is_legal_decode(cp) == (is_defined && !is_surrogate) &&
		rz_unicode_code_point_is_printable(cp) == (is_defined && !is_control && !is_surrogate && !is_private && !is_format);
}

bool test_rz_unicode_categories(void) {
	for (RzCodePoint cp = 0; cp <= 0x3000; cp++) {
		mu_assert_true(check_categories(cp), "first code points");
	}
	for (RzCodePoint cp = 0; cp <= RZ_UNICODE_LAST_CODE_POINT + 0x1000; cp += 0x3f) {
		mu_assert_true(check_categories(cp), "all planes");
	}
	mu_assert_true(check_categories(UT32_MAX), "not a code point");
	mu_end;
}

bool test_rz_unicode_case_mapping(void) {
	RzUnicodeCaseMapping mapping = rz_unicode_code_point_find_lower('A');
	mu_assert_eq(mapping.key, 'A', "key");
	mu_assert_eq(mapping.val[0], 'a', "lowercase");
	mu_assert_false(rz_unicode_case_mapping_is_empty(&mapping), "mapped");
	mapping = rz_unicode_code_point_find_upper(0xdf);
	mu_assert_eq(mapping.val[0], 'S', "first letter of the uppercase of U+00DF");
	mu_assert_eq(mapping.val[1], 'S', "second letter");
	mu_assert_eq(mapping.val[2], 0, "no third letter");
	mapping = rz_unicode_code_point_find_upper('1');
	mu_assert_eq(mapping.key, '1', "key without a mapping");
	mu_assert_true(rz_unicode_case_mapping_is_empty(&mapping), "not mapped");
	mapping = rz_unicode_case_mapping_default(0x1f600);
	mu_assert_eq(mapping.key, 0x1f600, "default key");
	mu_assert_true(rz_unicode_case_mapping_is_empty(&mapping), "default mapping");
	mu_assert_true(rz_unicode_case_mapping_is_empty(NULL), "NULL");
	mu_end;
}

bool test_rz_unicode_bom_encoding(void) {
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"\xff\xfe\0\0", 4), RZ_STRING_ENC_UTF32LE, "UTF-32LE");
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"\0\0\xfe\xff", 4), RZ_STRING_ENC_UTF32BE, "UTF-32BE");
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"\xff\xfe\0", 3), RZ_STRING_ENC_UTF16LE, "UTF-16LE");
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"\xfe\xff", 2), RZ_STRING_ENC_UTF16BE, "UTF-16BE");
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"\xef\xbb\xbf", 3), RZ_STRING_ENC_UTF8, "UTF-8");
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"\xef\xbb\xbf", 2), RZ_STRING_ENC_GUESS, "too short");
	mu_assert_eq(rz_unicode_bom_encoding((const ut8 *)"abcd", 4), RZ_STRING_ENC_GUESS, "no mark");
	mu_end;
}

static bool check_escape(RzCodePoint cp, bool is_byte, const RzStrEscOptions *options, const char *expected) {
	char output[RZ_UNICODE_ESCAPED_STR_WIDTH + 1] = { 0 };
	char *end = output;
	if (is_byte) {
		rz_unicode_byte_escape((char)cp, &end, options);
	} else {
		rz_unicode_code_point_escape(cp, &end, options);
	}
	mu_assert_streq(output, expected, "escaped");
	mu_assert_ptreq(end, output + strlen(expected), "end");
	return true;
}

bool test_rz_unicode_escape(void) {
	RzStrEscOptions options = { 0 };
	mu_assert_true(check_escape('\n', true, &options, "\\n"), "newline");
	mu_assert_true(check_escape(0x1b, false, &options, "\\e"), "escape");
	mu_assert_true(check_escape('\\', true, &options, "\\"), "backslash");
	mu_assert_true(check_escape('"', false, &options, "\""), "quote");
	mu_assert_true(check_escape('a', true, &options, "\\x61"), "printable byte");
	mu_assert_true(check_escape(0xf0, true, &options, "\\xf0"), "byte");
	mu_assert_true(check_escape(0x1f600, false, &options, "\\U0001f600"), "code point");
	mu_assert_true(check_escape(0x12345678, false, &options, "\\U00123456"), "too long");
	options = (RzStrEscOptions){ .esc_bslash = true, .esc_double_quotes = true, .dot_nl = true };
	mu_assert_true(check_escape('\n', false, &options, "\\l"), "newline for graphviz");
	mu_assert_true(check_escape('\\', false, &options, "\\\\"), "escaped backslash");
	mu_assert_true(check_escape('"', true, &options, "\\\""), "escaped quote");
	options.show_asciidot = true;
	mu_assert_true(check_escape('\n', true, &options, "."), "dot for a byte");
	mu_assert_true(check_escape(0x1f600, false, &options, "."), "dot for a code point");
	mu_assert_true(check_escape('"', false, &options, "\\\""), "quote is printable");
	mu_end;
}

int all_tests() {
	mu_run_test(test_undefined_ranges_bitmap_is_synced);
	mu_run_test(test_rz_unicode_layout);
	mu_run_test(test_rz_unicode_categories);
	mu_run_test(test_rz_unicode_case_mapping);
	mu_run_test(test_rz_unicode_bom_encoding);
	mu_run_test(test_rz_unicode_escape);
	return tests_passed != tests_run;
}

mu_main(all_tests)
