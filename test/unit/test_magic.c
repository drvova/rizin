// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_magic.h>
#include <rz_util.h>
#include "minunit.h"

#if __UNIX__
#include <time.h>
#include <unistd.h>
#endif

static bool load_and_match(const char *magic_src, const char *expect) {
	char *path = NULL;
	int fd = rz_file_mkstemp("magic", &path);
	if (fd < 0) {
		return false;
	}
	close(fd);
	bool ok = rz_file_dump(path, (const ut8 *)magic_src, strlen(magic_src), false);
	RzMagic *m = rz_magic_new();
	ok = ok && m && rz_magic_load(m, path);
	const ut8 buf[] = "hello world";
	char *res = ok ? rz_magic_buffer(m, buf, sizeof(buf) - 1) : NULL;
	ok = res && strstr(res, expect);
	free(res);
	rz_magic_free(m);
	rz_file_rm(path);
	free(path);
	return ok;
}

static bool test_magic_load_no_trailing_newline(void) {
	// Last line without '\n' must not make the loader scan past the line buffer.
	mu_assert_true(load_and_match("0\tstring\thello\tHELLO-NONL", "HELLO-NONL"), "magic without trailing newline");
	mu_end;
}

static bool test_magic_load_long_line(void) {
	// Lines longer than the fgets() buffer are split without a '\n' in the first chunk.
	RzStrBuf *sb = rz_strbuf_new("0\tstring\thello\tLONG");
	for (int i = 0; i < 5000; i++) {
		rz_strbuf_append(sb, "A");
	}
	rz_strbuf_append(sb, "\n0\tstring\thello\tHELLO-AFTER\n");
	char *src = rz_strbuf_drain(sb);
	// Only checks that loading does not read/write out of bounds (run with ASan).
	(void)load_and_match(src, "HELLO");
	free(src);
	mu_end;
}

static char *load_and_match_buf(const char *magic_src, const ut8 *buf, size_t buf_len) {
	char *path = NULL;
	int fd = rz_file_mkstemp("magic", &path);
	if (fd < 0) {
		return NULL;
	}
	close(fd);
	bool ok = rz_file_dump(path, (const ut8 *)magic_src, strlen(magic_src), false);
	RzMagic *m = rz_magic_new();
	ok = ok && m && rz_magic_load(m, path);
	ut8 *exact = malloc(buf_len);
	if (!exact) {
		ok = false;
	} else {
		memcpy(exact, buf, buf_len);
	}
	char *res = ok ? rz_magic_buffer(m, exact, buf_len) : NULL;
	free(exact);
	rz_magic_free(m);
	rz_file_rm(path);
	free(path);
	return res;
}

static bool test_magic_search_bounds_and_not(void) {
	// Match near the end of an exact-sized heap buffer (no NUL terminator):
	// magic_add_string must bound by remaining bytes from `found`, not `ms->offset`.
	const ut8 near_end[12] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', 'X', 'Y', 'Z' };
	char *res = load_and_match_buf("0\tsearch/16\tXY\tFOUND %s\n", near_end, sizeof(near_end));
	mu_assert_notnull(res, "search near end matched");
	mu_assert_strcontains(res, "FOUND XYZ", "search near end result");
	free(res);

	// Negated search non-match (`test_not == 1`, `found == NULL`): must not NULL-deref.
	const ut8 no_match[] = "hello world";
	res = load_and_match_buf("0\tsearch/16\t!ZZZ\tNOTFOUND %s\n", no_match, sizeof(no_match) - 1);
	free(res);
	mu_end;
}

static bool test_magic_qdate_out_of_range(void) {
	// Out-of-range 64-bit timestamps (0x7fffffffffffffff) cause gmtime_r/localtime_r to fail;
	// must not pass NULL to rz_asctime_r or read uninitialized stack bytes.
	const ut8 max_le[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f };
	const ut8 max_be[8] = { 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	const char *rules_le[] = {
		"0\tleqldate\tx\tLEQLDATE %s\n",
		"0\tleqdate\tx\tLEQDATE %s\n",
		"0\tuleqldate\tx\tULEQLDATE %s\n",
		"0\tuleqdate\tx\tULEQDATE %s\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rules_le); i++) {
		char *res = load_and_match_buf(rules_le[i], max_le, sizeof(max_le));
		mu_assert_null(res, "out-of-range LE qdate must fail cleanly");
		free(res);
	}
	const char *rules_be[] = {
		"0\tbeqldate\tx\tBEQLDATE %s\n",
		"0\tbeqdate\tx\tBEQDATE %s\n",
		"0\tubeqldate\tx\tUBEQLDATE %s\n",
		"0\tubeqdate\tx\tUBEQDATE %s\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(rules_be); i++) {
		char *res = load_and_match_buf(rules_be[i], max_be, sizeof(max_be));
		mu_assert_null(res, "out-of-range BE qdate must fail cleanly");
		free(res);
	}

	// Unsigned 64-bit UINT64_MAX wraps negative if blindly cast to signed time_t; must fail cleanly.
	const ut8 umax[8] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	char *res = load_and_match_buf("0\tuleqdate\tx\tULEQDATE %s\n", umax, sizeof(umax));
	mu_assert_null(res, "UINT64_MAX uleqdate must fail cleanly");
	free(res);

	// Valid epoch 0 timestamps across date/udate/qdate/uqdate still format cleanly.
	const ut8 zero_ts[8] = { 0 };
	const char *valid_rules[] = {
		"0\tledate\tx\tDATE %s\n",
		"0\tuledate\tx\tDATE %s\n",
		"0\tleqdate\tx\tDATE %s\n",
		"0\tuleqdate\tx\tDATE %s\n",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(valid_rules); i++) {
		res = load_and_match_buf(valid_rules[i], zero_ts, sizeof(zero_ts));
		mu_assert_notnull(res, "valid date matched");
		mu_assert_strcontains(res, "1970", "valid date formatted");
		free(res);
	}
	mu_end;
}

// Compare the result of the rules for size bytes of data, where NULL is no match.
#define mu_assert_magic(rules, data, size, expected) \
	do { \
		char *res_ = load_and_match_buf(rules, (const ut8 *)(data), size); \
		if (expected) { \
			mu_assert_streq_free(res_, expected, rules); \
		} else { \
			mu_assert_null(res_, rules); \
		} \
	} while (0)

static bool test_magic_incomplete_rules(void) {
	mu_assert_magic("0\tregex\n0\tsearch\n0\tsearch/4\n0\tstring\ta\tA\n", "abc", 3, "A");
	mu_assert_magic("0\tuse\n0\tname\n0\tstring\ta\tA\n", "abc", 3, "A");
	mu_assert_magic("!:strength +5\n!:mime a/b\n0\tstring\ta\tA\n", "abc", 3, "A");
	mu_assert_magic("0\tbyte\tx\tT\n>>>0\tbyte\tx\tskipped\n!:strength *2\n", "abc", 3, "T");
	// Only the last MIME type is kept, checked with LeakSanitizer.
	mu_assert_magic("0\tstring\ta\tA\n!:mime a/b\n!:mime c/d\n", "abc", 3, "A");
	mu_end;
}

static bool test_magic_operators(void) {
	mu_assert_magic("0\tbyte/0\tx\tV\n", "abc", 3, NULL);
	mu_assert_magic("0\tushort%0x10000\tx\tV\n", "abc", 3, NULL);
	mu_assert_magic("0\tbyte/0xff\tx\t%d\n", "\x80", 1, "-128");
	mu_assert_magic("0\tlong/0xffffffff\tx\t%d\n", "\x00\x00\x00\x80", 4, "-2147483648");
	mu_assert_magic("0\tlong%0xffffffff\tx\t%d\n", "\x00\x00\x00\x80", 4, "0");
	mu_assert_magic("0\tquad/0xffffffffffffffff\tx\t%lld\n", "\x00\x00\x00\x00\x00\x00\x00\x80", 8, "-9223372036854775808");
	mu_assert_magic("0\tquad%0xffffffffffffffff\tx\t%lld\n", "\x00\x00\x00\x00\x00\x00\x00\x80", 8, "0");
	mu_assert_magic("0\tlelong/7\tx\t%d\n", "\xec\xff\xff\xff", 4, "-2");
	mu_assert_magic("0\tulelong/7\tx\t%u\n", "\xec\xff\xff\xff", 4, "613566753");
	mu_end;
}

static bool test_magic_numbers(void) {
	mu_assert_magic("0\tbyte\t0x61\tHEX\n", "abc", 3, "HEX");
	mu_assert_magic("0\tbyte\t0141\tOCT\n", "abc", 3, "OCT");
	mu_assert_magic("0\tubyte\tfaL\tHEX\n", "\xfa", 1, "HEX");
	mu_assert_magic("0\tbyte\t0b2\tBAD\n", "abc", 3, NULL);
#ifdef __GLIBC_PREREQ
#if __GLIBC_PREREQ(2, 38)
	// strtoll() of older versions stops at the b.
	mu_assert_magic("0\tbyte\t0b1100001\tBIN\n", "abc", 3, "BIN");
	mu_assert_magic("0\tubyte&0B11\t+0b1\tBIN\n", "abc", 3, "BIN");
	mu_assert_magic("0\tbyte\t-0b1\tBIN\n", "\xff", 1, "BIN");
#endif
#endif
	mu_end;
}

static bool test_magic_named(void) {
	const char *reverse = "0\tname\tfoo\n>0\t%s\tx\t%%d\n0\tbyte\tx\tT\n>0\tuse\t%sfoo\n";
	const char *types[] = { "beshort", "ubeshort", "leshort", "uleshort" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(types); i++) {
		char *rules = rz_str_newf(reverse, types[i], "");
		mu_assert_magic(rules, "\x01\x00", 2, i < 2 ? "T 256" : "T 1");
		free(rules);
		rules = rz_str_newf(reverse, types[i], "^");
		mu_assert_magic(rules, "\x01\x00", 2, i < 2 ? "T 1" : "T 256");
		free(rules);
	}
	// A rule without a parent can use a named one, and does not hide it.
	mu_assert_magic("0\tname\tfoo\n>0\tstring\ta\tNAMED\n0\tuse\tfoo\n", "abc", 3, "NAMED");
	mu_assert_magic("0\tname\tx\n>0\tstring\ta\tNAMED\n0\tuse\tx\n", "abc", 3, "NAMED");
	mu_assert_magic("0\tuse\tfoo %q\n0\tname\tfoo\n>0\tstring\ta\tNAMED\n0\tbyte\tx\tT\n>0\tuse\tfoo\n", "abc", 3, "T NAMED");
	// Endless recursion stops the test, also if there are many ways to recurse.
	mu_assert_magic("0\tname\tfoo\n>0\tuse\tfoo\n>0\tuse\tfoo\n0\tbyte\tx\tT\n>0\tuse\tfoo\n", "abc", 3, "T");
	mu_end;
}

static bool test_magic_offsets(void) {
	const size_t size = 0x10100;
	char *data = calloc(1, size);
	mu_assert_notnull(data, "allocated");
	data[2] = data[5] = 1;
	data[0] = data[7] = 0x10;
	strcpy(data + 0x10010, "hello");
	mu_assert_magic("(0.l)\tstring\thello\tHELLO\n", data, size, "HELLO");
	mu_assert_magic("(4.L)\tstring\thello\tHELLO\n", data, size, "HELLO");
	free(data);
	// The lowest offset cannot be negated, checked with UBSan.
	mu_assert_magic("0\tbyte\tx\tV\n>&-9223372036854775808\tbyte\tx\tT\n", "abc", 3, "V");
	mu_assert_magic("(&-9223372036854775808.b)\tbyte\tx\tT\n", "abc", 3, NULL);
	// Rules continue behind a match which has no result.
	mu_assert_magic("0\tregex\thel\n>&0\tstring\tlo\tOK\n", "hello", 5, "OK");
	mu_assert_magic("0\tregex/s\tlo\n>&0\tstring\tlo\tOK\n", "hello", 5, "OK");
	mu_end;
}

static bool test_magic_search_end(void) {
	mu_assert_magic("0\tsearch/16\tworld\tFOUND %s\n", "hello world", 11, "FOUND world");
	mu_assert_magic("0\tsearch/16\tabc\tFOUND %s\n", "abc", 3, "FOUND abc");
	mu_assert_magic("0\tsearch/16\tabcd\tFOUND %s\n", "abc", 3, NULL);
	// Only the first byte of the string is in the data.
	mu_assert_magic("0\tsearch/3\tAB\tFOUND %s\n", "xxxxA", 5, NULL);
	mu_end;
}

static bool test_magic_float(void) {
	mu_assert_magic("0\tlefloat\t1.5\t%g\n", "\x00\x00\xc0\x3f", 4, "1.5");
	mu_assert_magic("0\tlefloat\t1.5\n>0\tbyte\tx\tBAD\n", "\x00\x00\xc0\x40", 4, NULL);
	mu_assert_magic("0\tbedouble\t1.5\t%g\n0\tbyte\t0x40\tGOOD\n", "\x40\xf8\x00\x00\x00\x00\x00\x00", 8, "GOOD");
	mu_assert_magic("0\tbedouble\t!1.5\t%g\n", "\x3f\xf8\x00\x00\x00\x00\x00\x00", 8, NULL);
	mu_end;
}

static bool test_magic_unsigned_date(void) {
	mu_assert_magic("0\tubedate\tx\t%s\n", "\x00\x00\x00\x01", 4, "Thu Jan  1 00:00:01 1970");
	mu_assert_magic("0\tuledate\tx\t%s\n", "\x01\x00\x00\x00", 4, "Thu Jan  1 00:00:01 1970");
	mu_assert_magic("0\tuqldate\t5\tFIVE\n", "\x05\x00\x00\x00\x00\x00\x00\x00", 8, RZ_SYS_ENDIAN == RZ_SYS_ENDIAN_BIG ? NULL : "FIVE");
	mu_assert_magic("0\tuqldate\t5\tFIVE\n", "\x00\x00\x00\x00\x00\x00\x00\x00", 8, NULL);
#if __UNIX__
	char *old = rz_sys_getenv("TZ");
	rz_sys_setenv("TZ", "XYZ-1");
	tzset();
	char *local = load_and_match_buf("0\tubeldate\tx\t%s\n", (const ut8 *)"\x00\x00\x00\x01", 4);
	rz_sys_setenv("TZ", old);
	tzset();
	free(old);
	mu_assert_streq_free(local, "Thu Jan  1 01:00:01 1970", "local time");
#endif
	mu_end;
}

static bool test_magic_formats(void) {
	mu_assert_magic("0\tbelong\tx\t%ld\n", "\xff\xff\xff\xff", 4, "-1");
	mu_assert_magic("0\tbeshort\tx\t%li\n", "\xff\xfe", 2, "-2");
	mu_assert_magic("0\tbelong\tx\t100%% 0x%08lx\n", "\xff\xff\xff\xff", 4, "100% 0xffffffff");
	mu_assert_magic("0\tbyte\tx\t100%%\n", "abc", 3, "100%");
	mu_assert_magic("0\tbyte\tx\t%%%d%%s\n", "abc", 3, "%97%s");
	mu_assert_magic("0\tbyte\tx\t%%%\n", "abc", 3, NULL);
	mu_assert_magic("0\tbyte\tx\t%5%%s\n", "abc", 3, NULL);
	mu_assert_magic("0\tubelong\tx\t%ld\n", "\xff\xff\xff\xff", 4, "4294967295");
	mu_assert_magic("0\tbelong\tx\t<%s>\n", "\xff\xff\xff\xff", 4, "<-1>");
	mu_assert_magic("0\tbelong\tx\t%d %n\n", "\xff\xff\xff\xff", 4, NULL);
	mu_assert_magic("0\tbelong\tx\t%n\n", "\xff\xff\xff\xff", 4, NULL);

	// The result is truncated without formatting all of it.
	char *res = load_and_match_buf("0\tbelong\tx\t%2147483647d\n", (const ut8 *)"\xff\xff\xff\xff", 4);
	mu_assert_notnull(res, "wide result");
	mu_assert_eq(strlen(res), sizeof(((RzMagicState *)NULL)->out) - 1, "size of a wide result");
	free(res);
	mu_end;
}

static bool test_magic_directory(void) {
	char *dir = rz_file_tmpdir();
	char *path = rz_str_newf("%s/rz_magic_test_%d", dir, rz_sys_getpid());
	char *file = rz_file_path_join(path, "rules");
	free(dir);
	mu_assert_true(rz_sys_mkdirp(path), "directory");
	const char rules[] = "0\tstring\ta\tA\n";
	mu_assert_true(rz_file_dump(file, (const ut8 *)rules, strlen(rules), false), "file");
	RzMagic *m = rz_magic_new();
	mu_assert_true(rz_magic_load(m, path), "load a directory");
	mu_assert_true(rz_magic_load(m, m->path), "load the same path again");
	mu_assert_streq(m->path, path, "path");
	mu_assert_streq_free(rz_magic_buffer(m, (const ut8 *)"abc", 3), "A", "result");
	mu_assert_false(rz_magic_load(m, "/does/not/exist"), "missing file");
#if __UNIX__
	// The path of the file which cannot be opened is released, checked with LeakSanitizer.
	char *link = rz_file_path_join(path, "dangling");
	mu_assert_eq(symlink("/does/not/exist", link), 0, "symbolic link");
	mu_assert_false(rz_magic_load(m, path), "missing file in a directory");
	unlink(link);
	free(link);
#endif
	rz_magic_free(m);
	rz_file_rm(file);
	rz_file_rm(path);
	free(file);
	free(path);
	mu_end;
}

#if __linux__
// The Odin version mirrors these layouts.
static bool test_rz_magic_layout(void) {
	const size_t word = sizeof(void *);
	mu_assert_eq(rz_offsetof(RzMagicLine, root), 3 * word, "RzMagicLine.root");
	mu_assert_eq(rz_offsetof(RzMagicLine, line), 4 * word, "RzMagicLine.line");
	mu_assert_eq(rz_offsetof(RzMagic, magic_tree), word, "RzMagic.magic_tree");
	mu_assert_eq(rz_offsetof(RzMagic, compiled), 3 * word, "RzMagic.compiled");
	mu_assert_eq(rz_offsetof(RzMagic, format_short), 4 * word, "RzMagic.format_short");
	mu_assert_eq(rz_offsetof(RzMagic, format_string), 8 * word, "RzMagic.format_string");
	mu_assert_eq(sizeof(RzMagic), 9 * word, "RzMagic");
#if __x86_64__ || __aarch64__
	mu_assert_eq(rz_offsetof(RzMagicLine, parent), 40, "RzMagicLine.parent");
	mu_assert_eq(rz_offsetof(RzMagicLine, strength_value), 52, "RzMagicLine.strength_value");
	mu_assert_eq(rz_offsetof(RzMagicLine, offset), 64, "RzMagicLine.offset");
	mu_assert_eq(rz_offsetof(RzMagicLine, indirect_type), 76, "RzMagicLine.indirect_type");
	mu_assert_eq(rz_offsetof(RzMagicLine, indirect_relative), 80, "RzMagicLine.indirect_relative");
	mu_assert_eq(rz_offsetof(RzMagicLine, indirect_offset), 88, "RzMagicLine.indirect_offset");
	mu_assert_eq(rz_offsetof(RzMagicLine, indirect_operand), 104, "RzMagicLine.indirect_operand");
	mu_assert_eq(rz_offsetof(RzMagicLine, name), 112, "RzMagicLine.name");
	mu_assert_eq(rz_offsetof(RzMagicLine, type), 120, "RzMagicLine.type");
	mu_assert_eq(rz_offsetof(RzMagicLine, type_string), 128, "RzMagicLine.type_string");
	mu_assert_eq(rz_offsetof(RzMagicLine, type_operand), 144, "RzMagicLine.type_operand");
	mu_assert_eq(rz_offsetof(RzMagicLine, test_not), 156, "RzMagicLine.test_not");
	mu_assert_eq(rz_offsetof(RzMagicLine, test_string), 160, "RzMagicLine.test_string");
	mu_assert_eq(rz_offsetof(RzMagicLine, test_double), 192, "RzMagicLine.test_double");
	mu_assert_eq(rz_offsetof(RzMagicLine, stringify), 200, "RzMagicLine.stringify");
	mu_assert_eq(rz_offsetof(RzMagicLine, result), 208, "RzMagicLine.result");
	mu_assert_eq(rz_offsetof(RzMagicLine, children), 224, "RzMagicLine.children");
	mu_assert_eq(sizeof(RzMagicLine), 232, "RzMagicLine");
#endif
	mu_end;
}
#endif

static int all_tests(void) {
	mu_run_test(test_magic_load_no_trailing_newline);
	mu_run_test(test_magic_load_long_line);
	mu_run_test(test_magic_search_bounds_and_not);
	mu_run_test(test_magic_qdate_out_of_range);
	mu_run_test(test_magic_incomplete_rules);
	mu_run_test(test_magic_operators);
	mu_run_test(test_magic_numbers);
	mu_run_test(test_magic_named);
	mu_run_test(test_magic_offsets);
	mu_run_test(test_magic_search_end);
	mu_run_test(test_magic_float);
	mu_run_test(test_magic_unsigned_date);
	mu_run_test(test_magic_formats);
	mu_run_test(test_magic_directory);
#if __linux__
	mu_run_test(test_rz_magic_layout);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
