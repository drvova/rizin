// SPDX-FileCopyrightText: 2018 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_file_slurp(void) {

#ifdef __WINDOWS__
#define S_IRWXU _S_IREAD | _S_IWRITE
#endif

	const char *test_file = "./empty_file";
	size_t s;
	const char *some_words = "some words";

	int f = open(test_file, O_CREAT, S_IRWXU);
	mu_assert_neq(f, -1, "cannot create empty file");
	close(f);

	char *content = rz_file_slurp(test_file, &s);
	mu_assert_notnull(content, "content should not be NULL");
	mu_assert_eq(s, 0, "size should be zero");
	mu_assert_eq(strlen(content), 0, "returned buffer should be empty");
	free(content);

	f = open(test_file, O_WRONLY, S_IRWXU);
	mu_assert_neq(f, -1, "cannot reopen empty file");
	rz_xwrite(f, some_words, strlen(some_words));
	close(f);

	content = rz_file_slurp(test_file, &s);
	mu_assert_eq(s, strlen(some_words), "size should be correct");
	mu_assert_eq(strlen(content), strlen(some_words), "size for the buffer should be correct");
	mu_assert_streq(content, some_words, "content should match");
	free(content);

	unlink(test_file);

	mu_end;
}

#define test_leading_zeros_case(x, expect) \
	mu_assert_eq(rz_bits_leading_zeros(x), expect, "should be " #expect)

bool test_leading_zeros(void) {
	test_leading_zeros_case(0ULL, 64);
	test_leading_zeros_case(1ULL, 63);

	test_leading_zeros_case(0xffffffffffffffffULL, 0);
	test_leading_zeros_case(0xffffffffULL, 32);
	test_leading_zeros_case(0x80000000ULL, 32);
	test_leading_zeros_case(0x100000000ULL, 31);
	test_leading_zeros_case(0x40000000ULL, 33);
	test_leading_zeros_case(0x400000000ULL, 29);

	test_leading_zeros_case(0x1000000000000, 15);
	test_leading_zeros_case(0x800000000000, 16);
	test_leading_zeros_case(0x400000000000, 17);
	test_leading_zeros_case(0x200000000000, 18);
	test_leading_zeros_case(0x100000000000, 19);
	mu_end;
}

bool test_path_prefix(void) {
	size_t equal;
	RzPath *sys_path = rz_path_new();
	if (!sys_path) {
		mu_assert_eq(1, 0, "initialization error");
	}
	const char *output = rz_path_prefix(sys_path);
	equal = strcmp(output, RZ_PREFIX);
	mu_assert_eq(equal, 0, "not equal");
	rz_path_free(sys_path);
	mu_end;
}

bool test_getopt_long_option(void) {
	RzGetopt opt;
	int c;
	RzPVector cmd_catalog_values;
	rz_pvector_init(&cmd_catalog_values, NULL);
	rz_pvector_push(&cmd_catalog_values, "json");
	enum {
		TEST_LONG_CMD_CATALOG = RZ_GETOPT_LONG_BASE,
	};
	RzGetoptLong cmd_catalog = {
		"cmd-catalog", TEST_LONG_CMD_CATALOG, &cmd_catalog_values, "json"
	};
	RzVector longopts;
	rz_vector_init(&longopts, sizeof(RzGetoptLong), NULL, NULL);
	rz_vector_push(&longopts, &cmd_catalog);

	const char *argv_default[] = { "test", "--cmd-catalog" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_default), argv_default, "", &longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "long option should return descriptor value");
	mu_assert_streq(opt.arg, "json", "long option should use default value");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_default), "long option should be consumed");

	const char *argv_arg[] = { "test", "--cmd-catalog", "json" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_arg), argv_arg, "", &longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "long option with separated argument should return descriptor value");
	mu_assert_streq(opt.arg, "json", "separated long option value should be available in opt.arg");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_arg), "long option with separated argument should consume option and value");

	const char *argv_eq_arg[] = { "test", "--cmd-catalog=json" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_eq_arg), argv_eq_arg, "", &longopts);
	opt.err = 0;
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, '?', "long option with inline argument should not be supported");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_eq_arg), "unsupported inline long option argument should be consumed");

	const char *argv_bad_separated_arg[] = { "test", "--cmd-catalog", "yaml" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_bad_separated_arg), argv_bad_separated_arg, "", &longopts);
	opt.err = 0;
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, '?', "unknown separated long option value should be rejected");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_bad_separated_arg), "long option with bad separated value should consume option and value");

	const char *argv_next_option[] = { "test", "--cmd-catalog", "--cmd-catalog" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_next_option), argv_next_option, "", &longopts);
	opt.err = 0;
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, '?', "long option should reject another long option as its value");
	mu_assert_eq(opt.ind, 2, "invalid long-option value should not consume the next long option");
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "unconsumed long option should be parsed next");

	const char *argv_end[] = { "test", "--", "--cmd-catalog" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_end), argv_end, "", &longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, -1, "exact -- should end option parsing");
	mu_assert_eq(opt.ind, 2, "exact -- should be consumed");

	RzGetoptLong flag = { "flag", TEST_LONG_CMD_CATALOG, NULL, NULL };
	RzVector flag_longopts;
	rz_vector_init(&flag_longopts, sizeof(RzGetoptLong), NULL, NULL);
	rz_vector_push(&flag_longopts, &flag);
	const char *argv_flag[] = { "test", "--flag", "positional" };
	rz_getopt_init_long(&opt, RZ_ARRAY_SIZE(argv_flag), argv_flag, "", &flag_longopts);
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, TEST_LONG_CMD_CATALOG, "flag long option should return descriptor value");
	mu_assert_null(opt.arg, "flag long option should not have an argument");
	mu_assert_eq(opt.ind, 2, "flag long option should not consume following argv entry");

	const char *argv_compat[] = { "test", "--cmd-catalog" };
	rz_getopt_init(&opt, RZ_ARRAY_SIZE(argv_compat), argv_compat, "-");
	c = rz_getopt_next(&opt);
	mu_assert_eq(c, -1, "long-option parsing should be opt-in");
	mu_assert_eq(opt.ind, RZ_ARRAY_SIZE(argv_compat), "legacy -- handling should be preserved without longopts");
	rz_vector_fini(&flag_longopts);
	rz_vector_fini(&longopts);
	rz_pvector_fini(&cmd_catalog_values);
	mu_end;
}

bool test_getopt_reentrant(void) {
	// Test grouped options because they retain meaningful state between calls.
	const char *argv_first[] = { "test", "-ab" };
	const char *argv_second[] = { "test", "-xy" };
	RzGetopt first;
	RzGetopt second;
	rz_getopt_init(&first, RZ_ARRAY_SIZE(argv_first), argv_first, "ab");
	rz_getopt_init(&second, RZ_ARRAY_SIZE(argv_second), argv_second, "xy");

	mu_assert_eq(rz_getopt_next(&first), 'a', "first parser should consume its first grouped option");
	mu_assert_eq(rz_getopt_next(&second), 'x', "second parser should consume its first grouped option");
	mu_assert_eq(rz_getopt_next(&first), 'b', "first parser should retain its grouped-option state");
	mu_assert_eq(rz_getopt_next(&second), 'y', "second parser should retain its grouped-option state");
	mu_assert_eq(rz_getopt_next(&first), -1, "first parser should reach the end of its arguments");
	mu_assert_eq(rz_getopt_next(&second), -1, "second parser should reach the end of its arguments");
	mu_end;
}

bool test_getopt_dash_in_group(void) {
	const char *argv[] = { "test", "-a-b", "-c" };
	RzGetopt opt;
	rz_getopt_init(&opt, RZ_ARRAY_SIZE(argv), argv, "abc");
	mu_assert_eq(rz_getopt_next(&opt), 'a', "option in front of the dash");
	mu_assert_eq(rz_getopt_next(&opt), '-', "dash together with the option behind it");
	mu_assert_eq(opt.opt, 'b', "option behind the dash");
	mu_assert_eq(opt.ind, 2, "only the group is consumed");
	mu_assert_eq(rz_getopt_next(&opt), 'c', "next argument is not skipped");
	mu_assert_eq(rz_getopt_next(&opt), -1, "end of the arguments");
	mu_assert_eq(opt.ind, 3, "index does not exceed argc");

	const char *argv_positional[] = { "test", "-", "file" };
	rz_getopt_init(&opt, RZ_ARRAY_SIZE(argv_positional), argv_positional, "a");
	mu_assert_eq(rz_getopt_next(&opt), -1, "single dash is a positional argument");
	mu_assert_eq(opt.ind, 1, "single dash is not consumed");
	mu_end;
}

bool test_rz_getopt_layout(void) {
	mu_assert_eq(rz_offsetof(RzGetopt, err), 0, "err");
	mu_assert_eq(rz_offsetof(RzGetopt, ind), 4, "ind");
	mu_assert_eq(rz_offsetof(RzGetopt, opt), 8, "opt");
	mu_assert_eq(rz_offsetof(RzGetopt, reset), 12, "reset");
	mu_assert_eq(rz_offsetof(RzGetopt, arg), 16, "arg");
	mu_assert_eq(rz_offsetof(RzGetopt, place), 16 + sizeof(void *), "place");
	mu_assert_eq(rz_offsetof(RzGetopt, argc), 16 + 2 * sizeof(void *), "argc");
	mu_assert_eq(rz_offsetof(RzGetopt, argv), 16 + 3 * sizeof(void *), "argv");
	mu_assert_eq(rz_offsetof(RzGetopt, ostr), 16 + 4 * sizeof(void *), "ostr");
	mu_assert_eq(rz_offsetof(RzGetopt, longopts), 16 + 5 * sizeof(void *), "longopts");
	mu_assert_eq(sizeof(RzGetopt), 16 + 6 * sizeof(void *), "RzGetopt");

	mu_assert_eq(rz_offsetof(RzGetoptLong, name), 0, "name");
	mu_assert_eq(rz_offsetof(RzGetoptLong, val), sizeof(void *), "val");
	mu_assert_eq(rz_offsetof(RzGetoptLong, values), 2 * sizeof(void *), "values");
	mu_assert_eq(rz_offsetof(RzGetoptLong, default_value), 3 * sizeof(void *), "default_value");
	mu_assert_eq(sizeof(RzGetoptLong), 4 * sizeof(void *), "RzGetoptLong");
	mu_end;
}

bool test_path_normalize_expand(void) {
	char *out;

	out = rz_path_normalize_expand("", strlen(""));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, ".", "empty input should normalize to '.'");
	free(out);

	out = rz_path_normalize_expand("foo/bar", strlen("foo/bar"));
	mu_assert_notnull(out, "result should not be NULL");
#ifdef __WINDOWS__
	mu_assert_streq(out, ".\\foo\\bar", "relative path should be prefixed with '.\\'");
#else
	mu_assert_streq(out, "./foo/bar", "relative path should be prefixed with './'");
#endif
	free(out);
	out = rz_path_normalize_expand(".hidden_dir", strlen(".hidden_dir"));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, ".hidden_dir", "dotfile should be preserved");
	free(out);

	out = rz_path_normalize_expand("/home/user/.././etc", strlen("/home/user/.././etc"));
	mu_assert_notnull(out, "result should not be NULL");
#ifdef __WINDOWS__
	free(out);
	out = rz_path_normalize_expand("C:\\Users\\Test", strlen("C:\\Users\\Test"));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, "C:\\Users\\Test", "Windows absolute path should be unchanged");
#else
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, "/home/user/.././etc", "absolute path should be unchanged");
#endif
	free(out);

	out = rz_path_normalize_expand("/home/user/./doc/././", strlen("/home/user/./doc/././"));
	mu_assert_notnull(out, "result should not be NULL");
#ifdef __WINDOWS__
	free(out);
	out = rz_path_normalize_expand("C:\\Users\\Test\\.\\.\\", strlen("C:\\Users\\Test\\.\\.\\"));
	mu_assert_notnull(out, "result should not be NULL");
	mu_assert_streq(out, "C:\\Users\\Test\\.\\.\\", "should preserve . in absolute paths");
#else
	mu_assert_streq(out, "/home/user/./doc/././", "should preserve . in absolute paths");
#endif
	free(out);

	mu_end;
}

bool test_protobuf_decode_malformed(void) {
	// 1. 64-bit wrapping length 0xffffffff7fffffff (would wrap pointer and attempt 2 GiB read).
	static const ut8 wrap_2gb[] = {
		0x0a, 0xff, 0xff, 0xff, 0xff, 0xf7, 0xff, 0xff, 0xff, 0xff, 0x01, 0x41, 0x42
	};
	ut8 *buf = malloc(sizeof(wrap_2gb));
	mu_assert_notnull(buf, "alloc wrap_2gb");
	memcpy(buf, wrap_2gb, sizeof(wrap_2gb));
	char *res = rz_protobuf_decode(buf, sizeof(wrap_2gb), false);
	mu_assert_notnull(res, "wrap_2gb decode returns cleanly");
	free(res);
	free(buf);

	// 2. 64-bit wrapping length (ut64)-11 (would wrap buffer back by 1 byte -> infinite loop).
	static const ut8 wrap_loop[] = {
		0x0a, 0xf5, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
	};
	buf = malloc(sizeof(wrap_loop));
	mu_assert_notnull(buf, "alloc wrap_loop");
	memcpy(buf, wrap_loop, sizeof(wrap_loop));
	res = rz_protobuf_decode(buf, sizeof(wrap_loop), false);
	mu_assert_notnull(res, "wrap_loop decode terminates cleanly");
	free(res);
	free(buf);

	// 3. Truncated varints across wire types (read_u64/u32_leb128 returning 0).
	static const ut8 trunc_cases[][2] = {
		{ 0x08, 0x80 }, // WIRE_VARINT
		{ 0x09, 0x80 }, // WIRE_64_BIT
		{ 0x0a, 0x80 }, // WIRE_LEN_DELIM
		{ 0x0d, 0x80 }, // WIRE_32_BIT
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(trunc_cases); i++) {
		buf = malloc(sizeof(trunc_cases[i]));
		mu_assert_notnull(buf, "alloc trunc case");
		memcpy(buf, trunc_cases[i], sizeof(trunc_cases[i]));
		res = rz_protobuf_decode(buf, sizeof(trunc_cases[i]), false);
		mu_assert_notnull(res, "truncated varint returns cleanly");
		free(res);
		free(buf);
	}

	// 4. Deeply nested (> 64 levels) WIRE_LEN_DELIM messages must hit depth cap without stack overflow.
	const size_t depth = 72;
	ut8 nested[512];
	size_t nlen = 2;
	nested[0] = 0x08;
	nested[1] = 0x01;
	for (size_t d = 0; d < depth; d++) {
		ut8 hdr[3];
		size_t hlen = 0;
		hdr[hlen++] = 0x0a; // field 1, WIRE_LEN_DELIM
		if (nlen < 0x80) {
			hdr[hlen++] = (ut8)nlen;
		} else {
			hdr[hlen++] = (ut8)((nlen & 0x7f) | 0x80);
			hdr[hlen++] = (ut8)(nlen >> 7);
		}
		memmove(nested + hlen, nested, nlen);
		memcpy(nested, hdr, hlen);
		nlen += hlen;
	}
	buf = malloc(nlen);
	mu_assert_notnull(buf, "alloc nested");
	memcpy(buf, nested, nlen);
	res = rz_protobuf_decode(buf, nlen, false);
	mu_assert_notnull(res, "deeply nested protobuf terminates cleanly");
	free(res);
	free(buf);

	// 5. Valid delimited string still decodes cleanly.
	static const ut8 valid_str[] = { 0x0a, 0x05, 'h', 'e', 'l', 'l', 'o' };
	res = rz_protobuf_decode(valid_str, sizeof(valid_str), false);
	mu_assert_notnull(res, "valid string decode");
	mu_assert_streq(res, "1: \"hello\"\n", "valid string content");
	free(res);

	mu_end;
}

static char *decode_protobuf(const ut8 *data, size_t size) {
	// ASAN finds reads after the end of an allocation of the exact size.
	ut8 *copy = rz_mem_dup(data, size);
	char *result = rz_protobuf_decode(copy, size, false);
	free(copy);
	return result;
}

bool test_protobuf_decode_wire_types(void) {
	static const ut8 fixed[] = {
		0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f, // double 1.5
		0x15, 0x00, 0x00, 0x20, 0xc0, // float -2.5
		0x18, 0x01
	};
	mu_assert_streq_free(decode_protobuf(fixed, sizeof(fixed)),
		"1: 4609434218613702656 | 4609434218613702656 | 1.500000\n"
		"2: 3223322624 | -1071644672 | -2.500000\n"
		"3: 1 | 1\n",
		"fields with a fixed size");
	mu_assert_streq_free(decode_protobuf(fixed, 8), "1", "truncated 64-bit field");
	mu_assert_streq_free(decode_protobuf(fixed + 9, 4), "2", "truncated 32-bit field");

	static const ut8 numbers[] = {
		0x78, 0x01, // field 15
		0x82, 0x01, 0x01, 'a', // field 16
		0xf8, 0xff, 0xff, 0xff, 0x0f, 0x02 // field 2^29 - 1
	};
	mu_assert_streq_free(decode_protobuf(numbers, sizeof(numbers)),
		"15: 1 | 1\n16: \"a\"\n536870911: 2 | 2\n", "field numbers which need several bytes");

	static const ut8 groups[] = {
		0x0b, 0x10, 0x01, 0x13, 0x18, 0x02, 0x14, 0x0c, // group 1 with group 2
		0x20, 0x03,
		0x2a, 0x04, 0x0b, 0x08, 0x01, 0x0c, // message 5 which ends with a group
		0x33, 0x34 // group 6 at the end
	};
	mu_assert_streq_free(decode_protobuf(groups, sizeof(groups)),
		"1 {\n"
		"    2: 1 | 1\n"
		"    2 {\n"
		"        3: 2 | 2\n"
		"    }\n"
		"}\n"
		"4: 3 | 3\n"
		"5 {\n"
		"    1 {\n"
		"        1: 1 | 1\n"
		"    }\n"
		"}\n"
		"6 {\n"
		"}\n",
		"groups");

	static const ut8 unmatched[] = { 0x0c, 0x0a, 0x04, 0x0c, 0x0c, 0x08, 0x01, 0x08, 0x02 };
	mu_assert_streq_free(decode_protobuf(unmatched, sizeof(unmatched)),
		"}\n1 {\n    }\n    }\n    1: 1 | 1\n}\n1: 2 | 2\n", "end of a group without a start");
	mu_end;
}

bool test_asn1_stringify_bits(void) {
	// 1-byte bitstring with non-zero unused bits must be rejected (no heap underflow)
	const ut8 invalid_unused[] = { 0x01 };
	mu_assert_null(rz_asn1_stringify_bits(invalid_unused, sizeof(invalid_unused)),
		"1-byte bitstring with unused bits should return NULL");

	// Unused-bits octet > 7 is invalid per X.690
	const ut8 invalid_high_unused[] = { 0x08, 0xff };
	mu_assert_null(rz_asn1_stringify_bits(invalid_high_unused, sizeof(invalid_high_unused)),
		"bitstring with >7 unused bits should return NULL");

	// Empty 0-bit bitstring (1 byte, 0 unused bits)
	const ut8 empty_bits[] = { 0x00 };
	RzASN1String *s = rz_asn1_stringify_bits(empty_bits, sizeof(empty_bits));
	mu_assert_notnull(s, "empty bitstring should succeed");
	mu_assert_streq(s->string, "", "empty bitstring should produce empty string");
	rz_asn1_string_free(s);

	// Valid DER bitstring (e.g. X.509 keyUsage 01 86)
	const ut8 valid_bits[] = { 0x01, 0x86 };
	s = rz_asn1_stringify_bits(valid_bits, sizeof(valid_bits));
	mu_assert_notnull(s, "valid bitstring should succeed");
	mu_assert_streq(s->string, "0110000", "valid bitstring should match expected bits");
	rz_asn1_string_free(s);

	mu_end;
}

bool test_asn1_stringify_string_and_x509_params(void) {
	// Leading NUL byte yields empty filtered string -> must return NULL without leaking
	const ut8 nul_byte[] = { 0x00 };
	mu_assert_null(rz_asn1_stringify_string(nul_byte, sizeof(nul_byte)),
		"NUL-only string should return NULL without leaking");

	// Minimal DER X.509 Certificate whose AlgorithmIdentifier has a 1-byte {0x00} parameter:
	// SEQUENCE { SEQUENCE {}, SEQUENCE { OID 2.5.4.3, OCTET STRING { 0x00 } }, BIT STRING { 0x00, 0xaa } }
	const ut8 cert_der[] = {
		0x30, 0x10,
		0x30, 0x00,
		0x30, 0x08,
		0x06, 0x03, 0x55, 0x04, 0x03,
		0x04, 0x01, 0x00,
		0x03, 0x02, 0x00, 0xaa
	};
	RzX509Certificate *cert = rz_x509_certificate_parse2(cert_der, sizeof(cert_der));
	mu_assert_notnull(cert, "minimal X.509 cert should parse");
	mu_assert_notnull(cert->algorithmIdentifier.parameters, "AlgorithmIdentifier parameters should be parsed");

	RzStructuredData *sd = rz_x509_certificate_to_structure(cert);
	mu_assert_notnull(sd, "X.509 cert to structure should not crash on 1-byte NUL parameter");
	rz_structured_data_free(sd);
	rz_x509_certificate_free(cert);

	mu_end;
}

bool test_rz_asn1_layout(void) {
	// Mirrored in librz/util/odin/asn1.odin
	mu_assert_eq(rz_offsetof(RzASN1String, string), sizeof(void *), "string");
	mu_assert_eq(rz_offsetof(RzASN1String, allocated), 2 * sizeof(void *), "allocated");
	mu_assert_eq(sizeof(RzASN1String), 3 * sizeof(void *), "size of a string");
	mu_assert_eq(rz_offsetof(RzASN1List, objects), sizeof(void *), "objects");
	mu_assert_eq(sizeof(RzASN1List), 2 * sizeof(void *), "size of a list");
	mu_assert_eq(rz_offsetof(RzASN1Binary, binary), sizeof(void *), "binary");
	mu_assert_eq(sizeof(RzASN1Binary), 2 * sizeof(void *), "size of a binary");
	mu_assert_eq(rz_offsetof(RzASN1Object, form), 1, "form");
	mu_assert_eq(rz_offsetof(RzASN1Object, tag), 2, "tag");
	mu_assert_eq(rz_offsetof(RzASN1Object, sector), sizeof(void *), "sector");
	mu_assert_eq(rz_offsetof(RzASN1Object, length), 2 * sizeof(void *), "length");
	mu_assert_eq(rz_offsetof(RzASN1Object, total_size), rz_offsetof(RzASN1Object, offset) + 8, "total_size");
	mu_assert_eq(rz_offsetof(RzASN1Object, list), rz_offsetof(RzASN1Object, offset) + 16, "list");
	mu_end;
}

bool test_asn1_stringify_bytes_long(void) {
	enum { ROW_SIZE = 65 };
	const ut32 lengths[] = { 1, 15, 16, 17, 1024, 1039, 1040, 1041, 5000 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(lengths); i++) {
		const ut32 length = lengths[i];
		ut8 *bytes = malloc(length);
		mu_assert_notnull(bytes, "bytes");
		memset(bytes, 0x80, length);
		RzASN1String *s = rz_asn1_stringify_bytes(bytes, length);
		free(bytes);
		mu_assert_notnull(s, "hexdump");
		const ut32 last = (length - 1) % 16;
		const ut32 expected = (length - 1) / 16 * ROW_SIZE + 48 + last + 1;
		mu_assert_eq(strlen(s->string), expected, "every byte is printed");
		mu_assert_memeq((const ut8 *)s->string + expected - last - 1, (const ut8 *)"................", last + 1, "last row");
		mu_assert_memeq((const ut8 *)s->string + expected - last - 1 - 48, (const ut8 *)"80 ", 3, "last row bytes");
		rz_asn1_string_free(s);
	}
	mu_end;
}

bool test_asn1_stringify_too_long(void) {
	// The size of the string does not fit in 32 bits. The input is not read then.
	const ut8 bytes[] = { 0x01, 0x02, 0x03, 0x04 };
	mu_assert_null(rz_asn1_stringify_integer(bytes, 0x55555556), "integer");
	mu_assert_null(rz_asn1_stringify_bytes(bytes, 0x40000001), "bytes");
	mu_end;
}

static bool check_oid(const ut8 *bytes, ut32 length, const char *expected) {
	RzASN1String *s = rz_asn1_stringify_oid(bytes, length);
	mu_assert_notnull(s, "OID");
	mu_assert_streq(s->string, expected, "OID");
	mu_assert_eq(s->length, strlen(expected) + 1, "OID length");
	rz_asn1_string_free(s);
	return true;
}

#define CHECK_OID(expected, ...) \
	do { \
		const ut8 oid[] = { __VA_ARGS__ }; \
		if (!check_oid(oid, sizeof(oid), expected)) { \
			return false; \
		} \
	} while (0)

bool test_asn1_stringify_oid(void) {
	CHECK_OID("commonName (2.5.4.3)", 0x55, 0x04, 0x03);
	CHECK_OID("1.2.3.4", 0x2a, 0x03, 0x04);
	// Second arcs above 39 are allowed below 2
	CHECK_OID("2.40", 0x78);
	CHECK_OID("2.999", 0x88, 0x37);
	CHECK_OID("tunneling (2.54.1775.6)", 0x81, 0x06, 0x8d, 0x6f, 0x06);
	// Arcs of more than 32 bits
	CHECK_OID("1.2.3.4294967297", 0x2a, 0x03, 0x90, 0x80, 0x80, 0x80, 0x01);
	CHECK_OID("1.2.3.18446744073709551615", 0x2a, 0x03, 0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f);
	const ut8 too_big[] = { 0x2a, 0x03, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
	mu_assert_null(rz_asn1_stringify_oid(too_big, sizeof(too_big)), "arc of more than 64 bits");
	const ut8 incomplete[] = { 0x55, 0x84 };
	mu_assert_null(rz_asn1_stringify_oid(incomplete, sizeof(incomplete)), "incomplete arc");
	mu_end;
}

bool test_asn1_stringify_oid_partial(void) {
	// The name is shorter than the known OID
	CHECK_OID("Telesec/99/1 (0.2.262.1.10.99.1)", 0x02, 0x82, 0x06, 0x01, 0x0a, 0x63, 0x01);
	// 2.5.4.20 is telephoneNumber, but 2.5.4.2001 is not below it
	RzASN1String *s = rz_asn1_stringify_oid((const ut8 *)"\x55\x04\x8f\x51", 4);
	mu_assert_notnull(s, "OID");
	mu_assert_false(rz_str_startswith(s->string, "telephoneNumber"), "different arc");
	mu_assert_true(rz_str_endswith(s->string, "2.5.4.2001") || rz_str_endswith(s->string, "(2.5.4.2001)"), "arcs");
	rz_asn1_string_free(s);
	mu_end;
}

static ut32 asn1_depth(const RzASN1Object *object) {
	ut32 depth = 0;
	while (object) {
		depth++;
		object = object->list.length ? object->list.objects[0] : NULL;
	}
	return depth;
}

// Returns SEQUENCEs which are nested inside each other around an INTEGER.
static ut8 *asn1_nested_sequences(ut32 count, ut32 *length) {
	enum { HEADER_SIZE = 6 };
	*length = count * HEADER_SIZE + 3;
	ut8 *bytes = malloc(*length);
	if (!bytes) {
		return NULL;
	}
	for (ut32 i = 0; i < count; i++) {
		ut8 *header = bytes + i * HEADER_SIZE;
		header[0] = 0x30;
		header[1] = 0x84;
		rz_write_be32(header + 2, *length - (i + 1) * HEADER_SIZE);
	}
	memcpy(bytes + count * HEADER_SIZE, "\x02\x01\x05", 3);
	return bytes;
}

bool test_asn1_nesting(void) {
	const ut32 max_nesting = 64;
	ut32 length;
	ut8 *bytes = asn1_nested_sequences(max_nesting - 1, &length);
	mu_assert_notnull(bytes, "bytes");
	RzASN1Object *object = rz_asn1_object_parse(bytes, length);
	mu_assert_eq(asn1_depth(object), max_nesting, "every object is parsed");
	RzStructuredData *sd = rz_asn1_to_structure(object, true);
	char *json = rz_structured_data_to_json(sd);
	mu_assert_notnull(json, "JSON");
	mu_assert_notnull(strstr(json, "{\"type\":\"INTEGER\",\"value\":\"05\"}"), "innermost object");
	free(json);
	rz_structured_data_free(sd);
	rz_asn1_object_free(object);
	free(bytes);

	// Deep enough to exhaust the stack without a limit
	bytes = asn1_nested_sequences(100000, &length);
	mu_assert_notnull(bytes, "bytes");
	object = rz_asn1_object_parse(bytes, length);
	mu_assert_eq(asn1_depth(object), max_nesting, "nesting is limited");
	sd = rz_asn1_to_structure(object, true);
	mu_assert_notnull(sd, "structure");
	rz_structured_data_free(sd);
	char *text = rz_asn1_to_string(object);
	mu_assert_notnull(text, "text");
	free(text);
	rz_asn1_object_free(object);
	free(bytes);
	mu_end;
}

bool test_asn1_indefinite_length(void) {
	const ut8 nested[] = { 0x30, 0x80, 0x02, 0x01, 0x05, 0x30, 0x80, 0x02, 0x01, 0x06, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb };
	RzASN1Object *object = rz_asn1_object_parse(nested, sizeof(nested));
	mu_assert_notnull(object, "object");
	mu_assert_eq(object->list.length, 3, "children and end-of-contents");
	mu_assert_eq(object->list.objects[1]->list.length, 1, "children of the nested object");
	mu_assert_eq(object->list.objects[1]->list.objects[0]->sector[0], 6, "innermost value");
	rz_asn1_object_free(object);

	const ut32 length = 4000000;
	ut8 *bytes = malloc(length);
	mu_assert_notnull(bytes, "bytes");
	for (ut32 i = 0; i < length; i += 2) {
		bytes[i] = 0x30;
		bytes[i + 1] = 0x80;
	}
	object = rz_asn1_object_parse(bytes, length);
	mu_assert_true(asn1_depth(object) <= 64, "nesting is limited");
	rz_asn1_object_free(object);
	free(bytes);
	mu_end;
}

int all_tests() {
	mu_run_test(test_file_slurp);
	mu_run_test(test_leading_zeros);
	mu_run_test(test_path_prefix);
	mu_run_test(test_getopt_long_option);
	mu_run_test(test_getopt_reentrant);
	mu_run_test(test_getopt_dash_in_group);
	mu_run_test(test_rz_getopt_layout);
	mu_run_test(test_path_normalize_expand);
	mu_run_test(test_protobuf_decode_malformed);
	mu_run_test(test_protobuf_decode_wire_types);
	mu_run_test(test_asn1_stringify_bits);
	mu_run_test(test_asn1_stringify_string_and_x509_params);
	mu_run_test(test_rz_asn1_layout);
	mu_run_test(test_asn1_stringify_bytes_long);
	mu_run_test(test_asn1_stringify_too_long);
	mu_run_test(test_asn1_stringify_oid);
	mu_run_test(test_asn1_stringify_oid_partial);
	mu_run_test(test_asn1_nesting);
	mu_run_test(test_asn1_indefinite_length);
	return tests_passed != tests_run;
}

mu_main(all_tests)
