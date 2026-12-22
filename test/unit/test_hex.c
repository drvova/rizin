// SPDX-FileCopyrightText: 2017 kriw <kotarou777775@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_rz_hex_from_code() {
	const char *s;
	char *r;
	s = "char *s = \"ABCD\";";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"AB\" \"CD\";";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"\x41\x42\x43\x44\"";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"\x41\x42\" /* test */ \"\x43\x44\";";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"\n\r\033\"";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "0a0d1b", s);
	free(r);
	s = "uint8_t buffer[3] = {0x41, 0x42, 0x43, 0x44};";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "uint8_t buffer[3] = {0x41,\n0x42,\n0x43,\n0x44};";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "uint8_t buffer[3] = { 0x41 , \n 0x42, \n 0x43 , \n 0x44 } ;";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "uint8_t buffer[3] = {0x41, /* test */0x42, 0x43,/*test*/ 0x44};";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "buf = \"\x41\x42\x43\x44\"";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "buf = [0x41, 0x42, 0x43, 0x44]";
	r = rz_hex_from_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);

	mu_end;
}

bool test_rz_hex_from_c() {
	const char *s;
	char *r;
	s = "char *s = \"ABCD\";";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"AB\" \"CD\";";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"\x41\x42\x43\x44\"";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"\x41\x42\" /* test */ \"\x43\x44\";";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "char *s = \"\n\r\033\"";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "0a0d1b", s);
	free(r);
	s = "uint8_t buffer[3] = {0x41, 0x42, 0x43, 0x44};";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "uint8_t buffer[3] = {0x41,\n0x42,\n0x43,\n0x44};";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "uint8_t buffer[3] = { 0x41 , \n 0x42, \n 0x43 , \n 0x44 } ;";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "uint8_t buffer[3] = {0x41, /* test */0x42, 0x43,/*test*/ 0x44};";
	r = rz_hex_from_c(s);
	mu_assert_streq(r, "41424344", s);
	free(r);

	mu_end;
}

bool test_rz_hex_from_py() {
	const char *s;
	char *r;
	s = "s = \"ABCD\";";
	r = rz_hex_from_py(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "s = \"\x41\x42\x43\x44\"";
	r = rz_hex_from_py(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "s = \"\n\r\"";
	r = rz_hex_from_py(s);
	mu_assert_streq(r, "0a0d", s);
	free(r);
	s = "buffer = [0x41, 0x42, 0x43, 0x44]";
	r = rz_hex_from_py(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "buffer = [0x41,\n0x42,\n0x43,\n0x44]";
	r = rz_hex_from_py(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "buffer = [ 0x41 , \n 0x42, \n 0x43 , \n 0x44 ]";
	r = rz_hex_from_py(s);
	mu_assert_streq(r, "41424344", s);
	free(r);

	mu_end;
}

bool test_rz_hex_no_code() {
	const char *s;
	char *r;
	s = "\"ABCD\"";
	r = rz_hex_no_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "\"AB\" \"CD\"";
	r = rz_hex_no_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "\"AB\"\n\"CD\"\n";
	r = rz_hex_no_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "\"\x41\x42\x43\x44\"";
	r = rz_hex_no_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);
	s = "\"\x41\x42\"  \"\x43\x44\";";
	r = rz_hex_no_code(s);
	mu_assert_streq(r, "41424344", s);
	free(r);

	mu_end;
}

bool test_rz_str2bin(void) {
	ut8 *buf = calloc(100, sizeof(ut8));
	mu_assert_eq(rz_hex_str2bin("", buf), 0, "0 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"", 0, "'0' has been written");

	mu_assert_eq(rz_hex_str2bin("41424344", buf), 4, "4 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"ABCD", 4, "ABCD has been written");

	mu_assert_eq(rz_hex_str2bin("0x41424344", buf), 4, "4 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"ABCD", 4, "ABCD has been written");

	mu_assert_eq(rz_hex_str2bin("616263646566", buf), 6, "6 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"abcdef", 6, "abcdef has been written");

	mu_assert_eq(rz_hex_str2bin("61626364656", buf), -6, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"abcde\x60", 6, "abcdef has been written");

	mu_assert_eq(rz_hex_str2bin("61", buf), 1, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"a", 1, "a has been written");
	free(buf);
	mu_end;
}

bool test_rz_str2bin_msb(void) {
	ut8 *buf = calloc(100, sizeof(ut8));
	mu_assert_eq(rz_hex_str2bin_msb("", buf), 0, "0 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"", 0, "'0' has been written");

	mu_assert_eq(rz_hex_str2bin_msb("61", buf), 1, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"a", 1, "a has been written");

	mu_assert_eq(rz_hex_str2bin_msb("41424344", buf), 4, "4 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"ABCD", 4, "ABCD has been written");

	mu_assert_eq(rz_hex_str2bin_msb("0x41424344", buf), 4, "4 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"ABCD", 4, "ABCD has been written");

	mu_assert_eq(rz_hex_str2bin_msb("616263646566", buf), 6, "6 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"abcdef", 6, "abcdef has been written");

	mu_assert_eq(rz_hex_str2bin_msb("61626364656", buf), -6, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x06\x16\x26\x36\x46\x56", 6, "abcdef has been written");

	mu_assert_eq(rz_hex_str2bin_msb("0x61626364656", buf), -6, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x06\x16\x26\x36\x46\x56", 6, "abcdef has been written");
	free(buf);
	mu_end;
}

bool test_rz_str2bin_mask(void) {
	ut8 *buf = calloc(100, sizeof(ut8));
	ut8 *mask = calloc(100, sizeof(ut8));
	mu_assert_eq(rz_hex_str2bin_mask("", buf, mask, false), 0, "0 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"", 0, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"", 0, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("41424344", buf, mask, false), 4, "4 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"ABCD", 4, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xff\xff\xff\xff", 4, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask(".14.", buf, mask, false), 2, "2 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"\x01\x40", 2, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\x0f\xf0", 2, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("0140", buf, mask, false), 2, "2 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"\x01\x40", 2, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xff\xff", 2, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("0x41424344", buf, mask, false), 4, "4 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"ABCD", 4, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xff\xff\xff\xff", 4, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("616263646566", buf, mask, false), 6, "6 bytes are written");
	mu_assert_memeq(buf, (ut8 *)"abcdef", 6, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xff\xff\xff\xff\xff\xff", 6, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("61626364656", buf, mask, true), 6, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"abcde\x60", 6, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xff\xff\xff\xff\xff\xf0", 6, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("61626364656", buf, mask, false), 6, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x06\x16\x26\x36\x46\x56", 6, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\x0f\xff\xff\xff\xff\xff", 6, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("6", buf, mask, true), 1, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x60", 1, "Mem mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xf0", 1, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("6", buf, mask, false), 1, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x06", 1, "Mem mismatch");
	mu_assert_memeq(mask, (ut8 *)"\x0f", 1, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("61", buf, mask, false), 1, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"a", 1, "Buffer mismatch");
	mu_assert_memeq(mask, (ut8 *)"\xff", 1, "Mask doesn't match");

	mu_assert_eq(rz_hex_str2bin_mask("ffffffffff", buf, NULL, false), 5, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\xff\xff\xff\xff\xff", 5, "Buffer mismatch");

	mu_assert_eq(rz_hex_str2bin_mask("fffffffff", buf, NULL, false), 5, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x0f\xff\xff\xff\xff", 5, "Buffer mismatch");

	mu_assert_eq(rz_hex_str2bin_mask("0xffffffffff", buf, NULL, false), 5, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\xff\xff\xff\xff\xff", 5, "Buffer mismatch");

	mu_assert_eq(rz_hex_str2bin_mask("0xfffffffff", buf, NULL, false), 5, "error should be returned");
	mu_assert_memeq(buf, (ut8 *)"\x0f\xff\xff\xff\xff", 5, "Buffer mismatch");
	free(mask);
	free(buf);
	mu_end;
}

bool test_rz_hex_nibble_to_byte(void) {
	mu_assert_eq(rz_hex_digit_to_byte('/'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('0'), 0, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('1'), 1, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('8'), 8, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('9'), 9, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte(':'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('@'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('A'), 10, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('B'), 11, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('E'), 14, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('F'), 15, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('G'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('`'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('a'), 10, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('b'), 11, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('e'), 14, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('f'), 15, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('g'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('\0'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('\x80'), UT8_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_to_byte('\xff'), UT8_MAX, "Mismatch");
	mu_end;
}

bool test_rz_hex_nibble_pair_to_byte(void) {
	mu_assert_eq(rz_hex_digit_pair_to_byte("1"), 1, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("11"), 17, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("12"), 18, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("fe"), 254, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("ff01"), 255, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("ff"), 255, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("F@"), 15, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte("p1"), UT16_MAX, "Mismatch");
	mu_assert_eq(rz_hex_digit_pair_to_byte(""), UT16_MAX, "Mismatch");
	mu_end;
}

/**
 * \brief Check every input byte against printf and round-trip both encoders.
 */
static bool test_rz_hex_bin2str_all_bytes(void) {
	ut8 input[256], decoded[256] = { 0 };
	char expected[513], actual[513];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(input); i++) {
		input[i] = i;
		snprintf(expected + 2 * i, 3, "%02x", (unsigned int)input[i]);
	}
	mu_assert_eq(rz_hex_bin2str(input, sizeof(input), actual), sizeof(input), "encoded size");
	mu_assert_streq(actual, expected, "all bytes encoded as lowercase hex");
	char *allocated = rz_hex_bin2strdup(input, sizeof(input));
	mu_assert_notnull(allocated, "allocated hex string");
	mu_assert_streq(allocated, expected, "allocated encoding");
	free(allocated);
	mu_assert_eq(rz_hex_str2bin(actual, decoded), sizeof(input), "decoded size");
	mu_assert_memeq(decoded, input, sizeof(input), "hex round trip");
	mu_assert_eq(rz_hex_str2bin_msb(actual, decoded), sizeof(input), "MSB decoded size");
	mu_assert_memeq(decoded, input, sizeof(input), "MSB hex round trip");
	mu_end;
}

static bool check_code(char *(*parse)(const char *), const char *code, const char *expected) {
	char *r = parse(code);
	if (expected) {
		mu_assert_streq_free(r, expected, code);
	} else {
		mu_assert_null(r, code);
	}
	return true;
}

/**
 * \brief Comments, escaped quotes and code around the literal.
 */
static bool test_rz_hex_from_code_syntax(void) {
	mu_assert_true(check_code(rz_hex_from_c, "x = {1, // a, b\n2, /* c, 9 */ 3 // d\n};", "010203"), "C comments");
	mu_assert_true(check_code(rz_hex_from_c, "x = {1,\r\n2};", "0102"), "C array with CRLF");
	mu_assert_true(check_code(rz_hex_from_c, "x = /* c */{1, 2};", "0102"), "comment before the C array");
	mu_assert_true(check_code(rz_hex_from_c, "x = {1, 2}; int a, b;", "0102"), "code after the C array");
	mu_assert_true(check_code(rz_hex_from_c, "int x[] = {1}, y;", "01"), "comma after the C array");
	mu_assert_true(check_code(rz_hex_from_c, "x = {};", ""), "empty C array");
	mu_assert_true(check_code(rz_hex_from_c, "x = \"a\\\"b\";", "612262"), "escaped quote");
	mu_assert_true(check_code(rz_hex_from_py, "x = [1, # a, b\n2] # c", "0102"), "Python comments");
	mu_assert_true(check_code(rz_hex_from_py, "x = [1]; a, b", "01"), "code after the Python array");
	mu_assert_true(check_code(rz_hex_from_py, "x = '''ab'''", "6162"), "triple quotes");
	mu_end;
}

/**
 * \brief Input which ends in the middle of a construct.
 */
static bool test_rz_hex_from_code_truncated(void) {
	mu_assert_true(check_code(rz_hex_from_code, "", NULL), "empty");
	mu_assert_true(check_code(rz_hex_no_code, "abc", NULL), "no string");
	mu_assert_true(check_code(rz_hex_no_code, "\"ab", "6162"), "unterminated string");
	mu_assert_true(check_code(rz_hex_no_code, "\"\\", NULL), "unterminated escape");
	mu_assert_true(check_code(rz_hex_no_code, "\"\\x", NULL), "no hex digits");
	mu_assert_true(check_code(rz_hex_no_code, "\"\\x4", NULL), "one hex digit");
	mu_assert_true(check_code(rz_hex_from_c, "x=\"ab", "6162"), "unterminated C string");
	mu_assert_true(check_code(rz_hex_from_c, "x=/**/", ""), "C comment at the end");
	mu_assert_true(check_code(rz_hex_from_c, "x=//", ""), "C line comment at the end");
	mu_assert_true(check_code(rz_hex_from_c, "x={1,//\n}", "01"), "C comment before the end of the array");
	mu_assert_true(check_code(rz_hex_from_c, "x={1,2//}", "0102"), "C array end in a comment");
	mu_assert_true(check_code(rz_hex_from_c, "x={1,2", NULL), "unterminated C array");
	mu_assert_true(check_code(rz_hex_from_py, "x=#", ""), "Python comment at the end");
	mu_assert_true(check_code(rz_hex_from_py, "x='''", ""), "unterminated triple quotes");
	mu_end;
}

static bool check_mask(const char *in, bool lsb_extend, const char *out_expected, const char *mask_expected, size_t size) {
	ut8 out[16], mask[16];
	mu_assert_eq(rz_hex_str2bin_mask(in, out, mask, lsb_extend), size, in);
	mu_assert_memeq(out, (const ut8 *)out_expected, size, in);
	mu_assert_memeq(mask, (const ut8 *)mask_expected, size, in);
	return true;
}

/**
 * \brief The mask must follow the nibbles, wherever they are in the input.
 */
static bool test_rz_str2bin_mask_alignment(void) {
	mu_assert_true(check_mask("f.ee4", false, "\x0f\x0e\xe4", "\x0f\x0f\xff", 3), "odd, MSB");
	mu_assert_true(check_mask("f.ee4", true, "\xf0\xee\x40", "\xf0\xff\xf0", 3), "odd, LSB");
	mu_assert_true(check_mask(".", false, "\x00", "\x00", 1), "one wildcard");
	mu_assert_true(check_mask("0xff.4", false, "\xff\x04", "\xff\x0f", 2), "prefix, MSB");
	mu_assert_true(check_mask("0xff.4", true, "\xff\x04", "\xff\x0f", 2), "prefix, LSB");
	mu_assert_true(check_mask("ff .4", true, "\xff\x04", "\xff\x0f", 2), "whitespace");
	mu_end;
}

static bool test_rz_hex_ut2st_str(void) {
	char out[sizeof("-0xffffffff")];
	rz_hex_ut2st_str(UT32_MAX, out, sizeof(out));
	mu_assert_streq(out, "-0x1", "smallest magnitude");
	rz_hex_ut2st_str(1, out, sizeof(out));
	mu_assert_streq(out, "-0xffffffff", "longest output");
	mu_end;
}

static bool test_rz_hex_negative_length(void) {
	mu_assert_null(rz_hex_bin2strdup((const ut8 *)"a", -1), "length -1");
	mu_assert_null(rz_hex_bin2strdup((const ut8 *)"a", INT_MIN), "length INT_MIN");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_hex_from_code_syntax);
	mu_run_test(test_rz_hex_from_code_truncated);
	mu_run_test(test_rz_str2bin_mask_alignment);
	mu_run_test(test_rz_hex_ut2st_str);
	mu_run_test(test_rz_hex_negative_length);
	mu_run_test(test_rz_hex_bin2str_all_bytes);
	mu_run_test(test_rz_hex_from_c);
	mu_run_test(test_rz_hex_from_py);
	mu_run_test(test_rz_hex_from_code);
	mu_run_test(test_rz_hex_no_code);
	mu_run_test(test_rz_hex_nibble_to_byte);
	mu_run_test(test_rz_hex_nibble_pair_to_byte);
	mu_run_test(test_rz_str2bin);
	mu_run_test(test_rz_str2bin_msb);
	mu_run_test(test_rz_str2bin_mask);
	return tests_passed != tests_run;
}

mu_main(all_tests)
