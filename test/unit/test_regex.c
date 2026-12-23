// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "minunit.h"
#include <rz_util/rz_regex.h>
#include <rz_util/rz_strbuf.h>
#include <rz_util/rz_str.h>
#include <rz_vector.h>
#include <rz_platform.h>
#include <rz_util/rz_log.h>
#include <rz_util/rz_mem.h>

bool exec_regex(RzRegex *regex, const char *str, RzRegexMatch **out) {
	RzPVector *matches = rz_regex_match_all_not_grouped(regex, str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	if (!matches || rz_pvector_empty(matches)) {
		return false;
	}
	*out = (RzRegexMatch *)rz_pvector_pop_front(matches);
	rz_pvector_free(matches);
	return true;
}

bool test_rz_regex_all_match(void) {
	RzRegex *reg = rz_regex_new("push", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(reg, "Regex was NULL");
	RzRegexMatch *match = NULL;
	mu_assert_true(exec_regex(reg, "push", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 0, "Start of match is not 0");
	mu_assert_eq(match->len, 4, "Len of match is not 4");
	free(match);
	rz_regex_free(reg);
	mu_end;
}

bool test_rz_regex_posix_blank(void) {
	RzRegex *reg = rz_regex_new("[[:blank:]]", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(reg, "Regex was NULL");
	RzRegexMatch *match = NULL;
	mu_assert_true(exec_regex(reg, "push\tpush", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 4, "Start of match is not 4");
	mu_assert_eq(match->len, 1, "Len of match is not 1");
	free(match);
	rz_regex_free(reg);
	mu_end;
}

bool test_rz_regex_extend_space(void) {
	RzRegex *reg = rz_regex_new("push esi", RZ_REGEX_DEFAULT, 0, NULL);
	mu_assert_notnull(reg, "Regex was NULL");
	RzRegexMatch *match = NULL;
	mu_assert_notnull(reg, "Regex was NULL");
	mu_assert_true(exec_regex(reg, "push esi", &match), "Regex match failed. Was ' ' replaced with \\s in the pattern?");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 0, "Start of match is not 0");
	mu_assert_eq(match->len, 8, "Len of match is not 8");
	free(match);
	rz_regex_free(reg);
	mu_end;
}

bool test_rz_regex_all_to_str(void) {
	RzRegex *reg = rz_regex_new("123", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(reg, "Regex was NULL");
	RzStrBuf *res = rz_regex_full_match_str("(123)", "123 123 123", RZ_REGEX_ZERO_TERMINATED, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, "\n");
	char *str = rz_strbuf_drain(res);
	mu_assert_streq(str, "123\n123\n123", "String match failed.");
	free(str);

	res = rz_regex_full_match_str("(123)", "123", RZ_REGEX_ZERO_TERMINATED, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, "\n");
	str = rz_strbuf_drain(res);
	mu_assert_streq(str, "123", "String match failed.");
	free(str);

	res = rz_regex_full_match_str("(123)", "", RZ_REGEX_ZERO_TERMINATED, RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, "\n");
	str = rz_strbuf_drain(res);
	mu_assert_streq(str, "", "String match failed.");
	free(str);
	rz_regex_free(reg);
	mu_end;
}

bool test_rz_reg_exec(void) {
	const char *p = "abc|123";
	RzRegex *reg = rz_regex_new(p, RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(reg, "Regex was NULL");
	RzRegexMatch *match = NULL;
	mu_assert_true(exec_regex(reg, "abc", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 0, "Start of match is not 0");
	mu_assert_eq(match->len, 3, "Len of match is not 3");
	free(match);
	mu_assert_true(exec_regex(reg, "zabc", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 1, "Start of match is not 1");
	mu_assert_eq(match->len, 3, "Len of match is not 3");
	free(match);
	mu_assert_true(exec_regex(reg, "abcz", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 0, "Start of match is not 0");
	mu_assert_eq(match->len, 3, "Len of match is not 3");
	free(match);
	mu_assert_true(exec_regex(reg, "123", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 0, "Start of match is not 0");
	mu_assert_eq(match->len, 3, "Len of match is not 3");
	free(match);
	mu_assert_true(exec_regex(reg, "z123", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 1, "Start of match is not 1");
	mu_assert_eq(match->len, 3, "Len of match is not 3");
	free(match);
	mu_assert_true(exec_regex(reg, "123z", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 0, "Start of match is not 0");
	mu_assert_eq(match->len, 3, "Len of match is not 3");
	free(match);
	rz_regex_free(reg);
	const char *p_big = "\\d+(([abc]*d[efg])+|[123]4[567]+)*|[zyx]+(test)+[mnb]";
	reg = rz_regex_new(p_big, RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_true(exec_regex(reg, "z1abcde123z", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 1, "Start of match is not 1");
	mu_assert_eq(match->len, 6, "Len of match is not 6");
	free(match);
	mu_assert_true(exec_regex(reg, "ayztesttestb123z", &match), "Regex match failed");
	mu_assert_notnull(match, "match was not set");
	mu_assert_eq(match->start, 1, "Start of match is not 1");
	mu_assert_eq(match->len, 11, "Len of match is not 11");
	free(match);
	rz_regex_free(reg);
	mu_end;
}

bool test_rz_regex_capture(void) {
	char *str = "abcd PrefixHello42s xyz";

	RzRegex *re = rz_regex_new("[a-zA-Z]*(H[a-z]+)([0-9]*)s", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(re, "regex_new");

	RzPVector *matches = rz_regex_match_all_not_grouped(re, str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_true(matches && !rz_pvector_empty(matches), "Regex match failed");
	mu_assert_eq(rz_pvector_len(matches), 3, "Regex match count failed.");

	RzRegexMatch *match = rz_pvector_at(matches, 0);
	mu_assert_eq(match->start, 5, "full match start");
	mu_assert_eq(match->len, 14, "full match len");
	char *s = rz_str_ndup(str + match->start, match->len);
	mu_assert_streq_free(s, "PrefixHello42s", "full match extract");

	match = rz_pvector_at(matches, 1);
	mu_assert_eq(match->start, 11, "capture 1 start");
	mu_assert_eq(match->len, 5, "capture 1 len");
	s = rz_str_ndup(str + match->start, match->len);
	mu_assert_streq_free(s, "Hello", "capture 1 extract");

	match = rz_pvector_at(matches, 2);
	mu_assert_eq(match->start, 16, "capture 2 start");
	mu_assert_eq(match->len, 2, "capture 2 len");
	s = rz_str_ndup(str + match->start, match->len);
	mu_assert_streq_free(s, "42", "capture 2 extract");

	rz_regex_free(re);
	rz_pvector_free(matches);
	mu_end;
}

bool test_rz_regex_find(void) {
	char *str = "\x1b[90m?\x1b[0m\x1b[37m   \x1b[0m\x1b[36mR0\x1b[0m\x1b[37m \x1b[0m\x1b[37m=\x1b[0m\x1b[37m \x1b[0m\x1b[90m##\x1b[0m\x1b[33m0x17\x1b[0m";

	RzRegexSize num_offset = rz_regex_find("(\\W|m)((0x[a-fA-F0-9]+)|\\d+)(\x1b|[^\\w;])", str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT);
	mu_assert_eq(num_offset, 78, "Wrong offset");

	num_offset = rz_regex_find("\\d+", str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT);
	mu_assert_eq(num_offset, 2, "Wrong offset");

	num_offset = rz_regex_find("0x111+", str, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT);
	mu_assert_eq(num_offset, SZT_MAX, "Wrong offset");

	mu_end;
}

bool test_rz_regex_named_matches(void) {
	RzRegex *reg = rz_regex_new("(?<proto>^\\w+)(:\\/\\/)(?<domain>\\w+)\\.(?<tdomain>\\w+)", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(reg, "Regex was NULL");
	mu_assert_streq((char *)rz_regex_get_match_name(reg, 1), "proto", "proto name not set.");
	mu_assert_streq((char *)rz_regex_get_match_name(reg, 3), "domain", "domain name not set.");
	mu_assert_streq((char *)rz_regex_get_match_name(reg, 4), "tdomain", "tdomain name not set.");

	mu_assert_eq(rz_regex_get_group_idx_by_name(reg, "proto"), 1, "proto name not set.");
	mu_assert_eq(rz_regex_get_group_idx_by_name(reg, "domain"), 3, "domain name not set.");
	mu_assert_eq(rz_regex_get_group_idx_by_name(reg, "tdomain"), 4, "tdomain name not set.");
	mu_assert_eq(rz_regex_get_group_idx_by_name(reg, "nonexistent"), -1, "shouldn't exis");

	RzPVector *matches = rz_regex_match_all_not_grouped(reg, "https://rizin.re", RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_true(matches && !rz_pvector_empty(matches), "Regex match failed");
	mu_assert_eq(rz_pvector_len(matches), 5, "Regex match count failed.");

	RzRegexMatch *match = rz_pvector_at(matches, 0);
	mu_assert_streq((char *)rz_regex_get_match_name(reg, match->group_idx), "(null)", "(null) was not matched.");
	match = rz_pvector_at(matches, 1);
	mu_assert_streq((char *)rz_regex_get_match_name(reg, match->group_idx), "proto", "proto was not matched.");
	match = rz_pvector_at(matches, 2);
	mu_assert_streq((char *)rz_regex_get_match_name(reg, match->group_idx), "(null)", "(null) was not matched.");
	match = rz_pvector_at(matches, 3);
	mu_assert_streq((char *)rz_regex_get_match_name(reg, match->group_idx), "domain", "domain was not matched.");
	match = rz_pvector_at(matches, 4);
	mu_assert_streq((char *)rz_regex_get_match_name(reg, match->group_idx), "tdomain", "tdomain was not matched.");

	rz_regex_free(reg);
	rz_pvector_free(matches);
	mu_end;
}

bool test_rz_regex_match_all_native_utf8(void) {
	RzPVector *match_groups = NULL;
	RzRegexMatch *match = NULL;

	const char *utf8 = "A salat with 🍇🍉🍍 Extra 🍍🍍🍍现代汉语常用字表 please.";

	RzRegex *re = rz_regex_new("🍍..", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(re, "Regex was NULL");
	RzPVector *matches = rz_regex_match_all(re, utf8, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_notnull(matches, "matches was not set");
	mu_assert_eq(rz_pvector_len(matches), 2, "matches len was wrong");

	match_groups = rz_pvector_at(matches, 0);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 21, "match.start wrong");
	mu_assert_eq(match->len, 6, "match.len wrong");

	match_groups = rz_pvector_at(matches, 1);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 32, "match.start wrong");
	mu_assert_eq(match->len, 12, "match.len wrong");

	rz_pvector_free(matches);

	// Overlap
	matches = rz_regex_match_all_overlap(re, utf8, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_notnull(matches, "matches was not set");
	mu_assert_eq(rz_pvector_len(matches), 4, "matches len was wrong");

	match_groups = rz_pvector_at(matches, 0);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 21, "match.start wrong");
	mu_assert_eq(match->len, 6, "match.len wrong");

	match_groups = rz_pvector_at(matches, 1);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 32, "match.start wrong");
	mu_assert_eq(match->len, 12, "match.len wrong");

	match_groups = rz_pvector_at(matches, 2);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 36, "match.start wrong");
	mu_assert_eq(match->len, 11, "match.len wrong");

	match_groups = rz_pvector_at(matches, 3);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 40, "match.start wrong");
	mu_assert_eq(match->len, 10, "match.len wrong");

	rz_pvector_free(matches);

	rz_regex_free(re);
	mu_end;
}

bool test_rz_regex_match_all_native_utf16(void) {
	RzPVector *match_groups = NULL;
	RzRegexMatch *match = NULL;

	const char *utf8 = "A salat with 🍇🍉🍍 Extra 🍍🍍🍍现代汉语常用字表 please.";
	// Encode to host endianess UTF-16/32
	ut16 *utf16_he = rz_str_utf8_to_utf16(utf8, RZ_HOST_IS_BIG_ENDIAN);

	RzRegex16 *re = rz_regex_new_16("🍍..", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(re, "Regex was NULL");
	RzPVector *matches = rz_regex_match_all_16(re, utf16_he, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_notnull(matches, "matches was not set");
	mu_assert_eq(rz_pvector_len(matches), 2, "matches len was wrong");

	match_groups = rz_pvector_at(matches, 0);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 17, "match.start wrong");
	mu_assert_eq(match->len, 4, "match.len wrong");

	match_groups = rz_pvector_at(matches, 1);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 26, "match.start wrong");
	mu_assert_eq(match->len, 6, "match.len wrong");

	rz_pvector_free(matches);

	// Overlap
	matches = rz_regex_match_all_overlap_16(re, utf16_he, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_notnull(matches, "matches was not set");
	mu_assert_eq(rz_pvector_len(matches), 4, "matches len was wrong");

	match_groups = rz_pvector_at(matches, 0);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 17, "match.start wrong");
	mu_assert_eq(match->len, 4, "match.len wrong");

	match_groups = rz_pvector_at(matches, 1);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 26, "match.start wrong");
	mu_assert_eq(match->len, 6, "match.len wrong");

	match_groups = rz_pvector_at(matches, 2);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 28, "match.start wrong");
	mu_assert_eq(match->len, 5, "match.len wrong");

	match_groups = rz_pvector_at(matches, 3);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 30, "match.start wrong");
	mu_assert_eq(match->len, 4, "match.len wrong");

	rz_pvector_free(matches);

	rz_regex_free_16(re);
	free(utf16_he);
	mu_end;
}

bool test_rz_regex_match_all_native_utf32(void) {
	RzPVector *match_groups = NULL;
	RzRegexMatch *match = NULL;

	const char *utf8 = "A salat with 🍇🍉🍍 Extra 🍍🍍🍍现代汉语常用字表 please.";
	// Encode to host endianess UTF-32/32
	ut32 *utf32_he = rz_str_utf8_to_utf32(utf8, RZ_HOST_IS_BIG_ENDIAN);

	RzRegex32 *re = rz_regex_new_32("🍍..", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(re, "Regex was NULL");
	RzPVector *matches = rz_regex_match_all_32(re, (ut32 *)utf32_he, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_notnull(matches, "matches was not set");
	mu_assert_eq(rz_pvector_len(matches), 2, "matches len was wrong");

	match_groups = rz_pvector_at(matches, 0);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 15, "match.start wrong");
	mu_assert_eq(match->len, 3, "match.len wrong");

	match_groups = rz_pvector_at(matches, 1);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 23, "match.start wrong");
	mu_assert_eq(match->len, 3, "match.len wrong");

	rz_pvector_free(matches);

	// Overlap
	matches = rz_regex_match_all_overlap_32(re, utf32_he, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	mu_assert_notnull(matches, "matches was not set");
	mu_assert_eq(rz_pvector_len(matches), 4, "matches len was wrong");

	match_groups = rz_pvector_at(matches, 0);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 15, "match.start wrong");
	mu_assert_eq(match->len, 3, "match.len wrong");

	match_groups = rz_pvector_at(matches, 1);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 23, "match.start wrong");
	mu_assert_eq(match->len, 3, "match.len wrong");

	match_groups = rz_pvector_at(matches, 2);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 24, "match.start wrong");
	mu_assert_eq(match->len, 3, "match.len wrong");

	match_groups = rz_pvector_at(matches, 3);
	mu_assert_eq(rz_pvector_len(match_groups), 1, "num of match groups was wrong");
	match = rz_pvector_at(match_groups, 0);
	mu_assert_eq(match->start, 25, "match.start wrong");
	mu_assert_eq(match->len, 3, "match.len wrong");

	rz_pvector_free(matches);

	rz_regex_free_32(re);
	free(utf32_he);
	mu_end;
}

bool test_rz_regex_invalid_utf8_pattern(void) {
	// Truncated UTF-8 sequences at the end of the pattern must be rejected,
	// not decoded past the terminating NUL.
	const char *pats[] = { "a\xf7", "[\xfc", "\\\xf7", "a\xff" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(pats); i++) {
		// Copy into an exactly sized heap buffer so ASan catches over-reads.
		char *pat = rz_str_dup(pats[i]);
		RzRegex *re = rz_regex_new(pat, RZ_REGEX_EXTENDED, 0, NULL);
		mu_assert_null(re, "Invalid UTF-8 pattern must not compile");
		RzRegex16 *re16 = rz_regex_new_16(pat, RZ_REGEX_EXTENDED, 0, NULL);
		rz_regex_free_16(re16);
		RzRegex32 *re32 = rz_regex_new_32(pat, RZ_REGEX_EXTENDED, 0, NULL);
		rz_regex_free_32(re32);
		free(pat);
	}
	// Valid multi-byte UTF-8 patterns still work.
	RzRegex *re = rz_regex_new("\xc3\xa4+", RZ_REGEX_EXTENDED, 0, NULL);
	mu_assert_notnull(re, "Valid UTF-8 pattern must compile");
	mu_assert_true(rz_regex_contains("\xc3\xa4+", "x\xc3\xa4\xc3\xa4", RZ_REGEX_ZERO_TERMINATED, RZ_REGEX_EXTENDED, RZ_REGEX_DEFAULT), "Valid UTF-8 pattern must match");
	rz_regex_free(re);
	mu_end;
}

static char last_log[512];
static size_t log_count;

static void log_callback(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	rz_str_ncpy(last_log, output, sizeof(last_log));
	log_count++;
}

static void log_capture_start(void) {
	last_log[0] = '\0';
	log_count = 0;
	rz_log_set_level(RZ_LOGLVL_WARN);
	rz_log_add_callback(log_callback);
}

static void log_capture_stop(void) {
	rz_log_del_callback(log_callback);
}

/**
 * \brief Describe grouped matches as "start+len" of every whole match, and free them.
 */
static char *matches_to_str(RZ_OWN RzPVector /*<RzPVector<RzRegexMatch *> *>*/ *matches) {
	RzStrBuf *sb = rz_strbuf_new("");
	void **it;
	rz_pvector_foreach (matches, it) {
		RzRegexMatch *m = rz_pvector_head(*it);
		rz_strbuf_appendf(sb, "%s%" PFMTSZu "+%" PFMTSZu, rz_strbuf_is_empty(sb) ? "" : " ", m->start, m->len);
	}
	rz_pvector_free(matches);
	return rz_strbuf_drain(sb);
}

static char *all_matches_flat(const char *pattern, const char *text) {
	RzRegex *re = rz_regex_new(pattern, RZ_REGEX_DEFAULT, 0, NULL);
	RzPVector *matches = rz_regex_match_all_not_grouped(re, text, RZ_REGEX_ZERO_TERMINATED, 0, RZ_REGEX_DEFAULT);
	RzStrBuf *sb = rz_strbuf_new("");
	void **it;
	rz_pvector_foreach (matches, it) {
		RzRegexMatch *m = *it;
		rz_strbuf_appendf(sb, "%s%" PFMTSZu ":%" PFMTSZu "+%" PFMTSZu, rz_strbuf_is_empty(sb) ? "" : " ", m->group_idx, m->start, m->len);
	}
	rz_pvector_free(matches);
	rz_regex_free(re);
	return rz_strbuf_drain(sb);
}

bool test_rz_regex_empty_matches(void) {
	const struct {
		const char *pattern;
		const char *text;
		const char *expected;
		const char *expected_overlap;
	} cases[] = {
		{ "|a", "a", "0+1", "0+1" },
		{ "a*?", "a", "0+1", "0+1" },
		{ "a*", "b", "", "" },
		{ "a*", "", "", "" },
		{ "a*", "baab", "1+2", "1+2 2+1" },
		{ "a*?", "baab", "1+1 2+1", "1+1 2+1" },
		// The empty match is not at the offset where the search starts.
		{ "(?<=b)a*?", "ba", "1+1", "1+1" },
		{ "(?=a)|aa", "xaaa", "1+2", "1+2 2+2" },
		// The start of the match is moved behind the search offset.
		{ "a\\K", "aa", "", "" },
		{ "a\\Kb?", "aab", "2+1", "2+1" },
	};
	log_capture_start();
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		const char *p = cases[i].pattern;
		const char *t = cases[i].text;
		RzRegex *re = rz_regex_new(p, RZ_REGEX_DEFAULT, 0, NULL);
		mu_assert_notnull(re, p);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all(re, t, RZ_REGEX_ZERO_TERMINATED, 0, 0)), cases[i].expected, p);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all(re, t, strlen(t), 0, 0)), cases[i].expected, p);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_overlap(re, t, RZ_REGEX_ZERO_TERMINATED, 0, 0)), cases[i].expected_overlap, p);
		rz_regex_free(re);

		ut16 *t16 = rz_str_utf8_to_utf16(t, RZ_HOST_IS_BIG_ENDIAN);
		re = rz_regex_new_16(p, RZ_REGEX_DEFAULT, 0, NULL);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_16(re, t16, RZ_REGEX_ZERO_TERMINATED, 0, 0)), cases[i].expected, p);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_overlap_16(re, t16, strlen(t), 0, 0)), cases[i].expected_overlap, p);
		rz_regex_free_16(re);
		free(t16);

		ut32 *t32 = rz_str_utf8_to_utf32(t, RZ_HOST_IS_BIG_ENDIAN);
		re = rz_regex_new_32(p, RZ_REGEX_DEFAULT, 0, NULL);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_32(re, t32, RZ_REGEX_ZERO_TERMINATED, 0, 0)), cases[i].expected, p);
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_overlap_32(re, t32, strlen(t), 0, 0)), cases[i].expected_overlap, p);
		rz_regex_free_32(re);
		free(t32);
	}
	log_capture_stop();
	mu_assert_eq(log_count, 0, "empty matches do not cause warnings");
	mu_end;
}

bool test_rz_regex_empty_matches_not_grouped(void) {
	mu_assert_streq_free(all_matches_flat("a*", "b"), "", "only empty matches");
	mu_assert_streq_free(all_matches_flat("(a)|", "bab"), "0:1+1 1:1+1", "empty and other matches");
	mu_end;
}

bool test_rz_regex_escaped_space(void) {
	const ut32 flags[] = { RZ_REGEX_EXTENDED, RZ_REGEX_EXTENDED_MORE };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(flags); i++) {
		mu_assert_true(rz_regex_contains("^a\\ b$", "a b", RZ_REGEX_ZERO_TERMINATED, flags[i], 0), "escaped space");
		mu_assert_false(rz_regex_contains("^a\\ b$", "a\\sb", RZ_REGEX_ZERO_TERMINATED, flags[i], 0), "no literal \\s");
		mu_assert_true(rz_regex_contains("^a\\\\ b$", "a\\ b", RZ_REGEX_ZERO_TERMINATED, flags[i], 0), "escaped backslash and space");
		mu_assert_true(rz_regex_contains("^a b [ ]$", "a\tb  ", RZ_REGEX_ZERO_TERMINATED, flags[i], 0), "space is \\s");
	}
	RzRegex16 *re = rz_regex_new_16("a b\\ ", RZ_REGEX_EXTENDED, 0, NULL);
	const ut16 text[] = { 'a', '\t', 'b', ' ', 0 };
	mu_assert_streq_free(matches_to_str(rz_regex_match_all_16(re, text, RZ_REGEX_ZERO_TERMINATED, 0, 0)), "0+4", "UTF-16");
	rz_regex_free_16(re);
	mu_end;
}

bool test_rz_regex_error_messages(void) {
	log_capture_start();
	mu_assert_null(rz_regex_new("aaaaaaaa(", RZ_REGEX_DEFAULT, 0, NULL), "invalid pattern");
	mu_assert_streq(last_log, "ERROR: Regex compilation for 'aaaaaaaa(' failed at 9: missing closing parenthesis\n", "UTF-8");
	last_log[0] = '\0';
	mu_assert_null(rz_regex_new_32("aaaaaaaa(", RZ_REGEX_DEFAULT, 0, NULL), "invalid pattern");
	mu_assert_streq(last_log, "ERROR: Regex compilation for 'aaaaaaaa(' failed at 9: missing closing parenthesis\n", "UTF-32");

	// The bytes are not NUL-terminated.
	ut8 *bytes = rz_mem_dup("a(", 2);
	mu_assert_null(rz_regex_new_bytes(bytes, 2, RZ_REGEX_DEFAULT, 0, NULL), "invalid bytes");
	free(bytes);
	mu_assert_streq(last_log, "ERROR: Regex compilation for 'a(' failed at 2: missing closing parenthesis\n", "bytes");

	// An invalid pattern of the user is not a programming error.
	log_count = 0;
	mu_assert_eq(rz_regex_find("(", "a", 1, 0, 0, 0), SZT_MAX, "find");
	mu_assert_eq(log_count, 1, "only the compile error");
	log_count = 0;
	char *joined = rz_strbuf_drain(rz_regex_full_match_str("(", "a", 1, 0, 0, ","));
	mu_assert_streq_free(joined, "", "full match");
	mu_assert_eq(log_count, 1, "only the compile error");
	log_capture_stop();
	mu_end;
}

bool test_rz_regex_bytes(void) {
	const ut8 pattern[] = { 'a', '\0', 0xff, '+' };
	RzRegex *re = rz_regex_new_bytes(pattern, sizeof(pattern), RZ_REGEX_DEFAULT, 0, NULL);
	mu_assert_notnull(re, "bytes");
	mu_assert_streq_free(matches_to_str(rz_regex_match_all(re, "xa\0\xff\xff", 5, 0, 0)), "1+4", "match");
	rz_regex_free(re);

	const ut8 literal[] = { '(', '*', '\0', 0xff };
	re = rz_regex_new_bytes(literal, sizeof(literal), RZ_REGEX_LITERAL, 0, NULL);
	mu_assert_notnull(re, "literal bytes");
	mu_assert_streq_free(matches_to_str(rz_regex_match_all(re, "x(*\0\xff", 5, 0, 0)), "1+4", "literal match");
	rz_regex_free(re);

	// The last byte starts a sequence of 6 bytes, of which only one is in the buffer.
	const char *utf_pattern = "(*UTF)[^b]+";
	re = rz_regex_new_bytes((const ut8 *)utf_pattern, strlen(utf_pattern), RZ_REGEX_DEFAULT, 0, NULL);
	mu_assert_notnull(re, "UTF pattern");
	char *text = rz_mem_dup("\xc3\xa9\xfc", 3);
	mu_assert_streq_free(matches_to_str(rz_regex_match_all(re, text, 3, 0, 0)), "0+2", "invalid UTF-8 is not matched");
	free(text);
	rz_regex_free(re);
	mu_end;
}

bool test_rz_regex_multi(void) {
	const char *text = "xaay";
	ut16 *text16 = rz_str_utf8_to_utf16(text, RZ_HOST_IS_BIG_ENDIAN);
	ut32 *text32 = rz_str_utf8_to_utf32(text, RZ_HOST_IS_BIG_ENDIAN);
	const struct {
		const void *text;
		size_t width;
	} texts[] = { [RZ_REGEX_UTF8] = { text, 1 }, [RZ_REGEX_UTF16] = { text16, 2 }, [RZ_REGEX_UTF32] = { text32, 4 } };
	for (size_t type = 0; type < RZ_ARRAY_SIZE(texts); type++) {
		const ut8 *t = texts[type].text;
		size_t width = texts[type].width;
		RzRegexMulti *re = rz_regex_new_multi("a", RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, type);
		mu_assert_notnull(re, "new");
		mu_assert_eq(re->re_type, type, "type");
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_multi(re, t, 4 * width, 0, 0)), "1+1 2+1", "size in bytes");
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_multi(re, t, 4 * width, 2 * width, 0)), "2+1", "offset in bytes");
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_multi(re, t, RZ_REGEX_ZERO_TERMINATED, 0, 0)), "1+1 2+1", "zero terminated");
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_overlap_multi(re, t, RZ_REGEX_ZERO_TERMINATED, 0, 0)), "1+1 2+1", "zero terminated, overlap");
		RzRegexMulti *clone = rz_regex_multi_clone(re, false);
		mu_assert_notnull(clone, "clone");
		mu_assert_streq_free(matches_to_str(rz_regex_match_all_multi(clone, t, 4 * width, 0, 0)), "1+1 2+1", "clone without JIT");
		rz_regex_free_multi_clone(clone);
		rz_regex_free_multi(re);
	}
	free(text16);
	free(text32);
	mu_end;
}

bool test_rz_regex_multi_clone_jit_stack(void) {
	// This needs more than the 32 KiB which JIT code can use without a stack of its own.
	const size_t size = 8000;
	char *text = malloc(size);
	mu_assert_notnull(text, "alloc");
	memset(text, 'a', size);
	RzRegexMulti *re = rz_regex_new_multi("(a|b)*c|(\\w|\\W)+", RZ_REGEX_DEFAULT, RZ_REGEX_DEFAULT, RZ_REGEX_UTF8);
	mu_assert_notnull(re, "new");
	RzRegexMulti *clone = rz_regex_multi_clone(re, true);
	mu_assert_notnull(clone, "clone");
	mu_assert_streq_free(matches_to_str(rz_regex_match_all_multi(re, (ut8 *)text, size, 0, 0)), "0+8000", "original");
	mu_assert_streq_free(matches_to_str(rz_regex_match_all_multi(clone, (ut8 *)text, size, 0, 0)), "0+8000", "clone");
	rz_regex_free_multi_clone(clone);
	rz_regex_free_multi(re);
	free(text);
	mu_end;
}

bool test_rz_regex_flags_and_wildcard(void) {
	mu_assert_eq(rz_regex_parse_flag_desc(NULL), RZ_REGEX_DEFAULT, "NULL");
	mu_assert_eq(rz_regex_parse_flag_desc("ri"), RZ_REGEX_CASELESS, "ri");
	mu_assert_eq(rz_regex_parse_flag_desc("li"), RZ_REGEX_LITERAL | RZ_REGEX_CASELESS, "li");
	mu_assert_eq(rz_regex_parse_flag_desc("Eimde"), RZ_REGEX_EXTENDED_MORE | RZ_REGEX_CASELESS | RZ_REGEX_MULTILINE | RZ_REGEX_DOTALL | RZ_REGEX_EXTENDED, "Eimde");
	mu_assert_eq(rz_regex_parse_flag_desc("rl"), (RzRegexFlags)~RZ_REGEX_DEFAULT, "rl");
	mu_assert_eq(rz_regex_parse_flag_desc("ii"), (RzRegexFlags)~RZ_REGEX_DEFAULT, "ii");

	mu_assert_streq_free(rz_regex_create_wildcard_pattern(0, 0), "[\\w\\e\\pS\\s\\n\\r\\pP]*", "any length");
	mu_assert_streq_free(rz_regex_create_wildcard_pattern(4, 0), "[\\w\\e\\pS\\s\\n\\r\\pP]{4,}", "min length");
	mu_assert_streq_free(rz_regex_create_wildcard_pattern(4, 9), "[\\w\\e\\pS\\s\\n\\r\\pP]{4,9}", "both");
	char *expected = rz_str_newf("[\\w\\e\\pS\\s\\n\\r\\pP]{1,%" PFMTSZu "}", (size_t)SZT_MAX);
	char *pattern = rz_regex_create_wildcard_pattern(1, SZT_MAX);
	mu_assert_streq(pattern, expected, "lengths are unsigned");
	free(pattern);
	free(expected);
	mu_end;
}

bool test_rz_regex_layout(void) {
	// librz/util/odin/regex.odin mirrors these structures.
	const size_t ptr = sizeof(void *);
	mu_assert_eq(rz_offsetof(RzRegexMulti, re_type), 0, "re_type");
	mu_assert_eq(rz_offsetof(RzRegexMulti, compile_flags_jit), 4, "compile_flags_jit");
	mu_assert_eq(rz_offsetof(RzRegexMulti, re8), 8, "re8");
	mu_assert_eq(rz_offsetof(RzRegexMulti, re16), 8, "re16");
	mu_assert_eq(rz_offsetof(RzRegexMulti, re32), 8, "re32");
	mu_assert_eq(rz_offsetof(RzRegexMulti, jit_stack), 8 + ptr, "jit_stack");
	mu_assert_eq(rz_offsetof(RzRegexMulti, ccontext), 8 + 2 * ptr, "ccontext");
	mu_assert_eq(sizeof(RzRegexMulti), 8 + 3 * ptr, "RzRegexMulti");
	mu_assert_eq(rz_offsetof(RzRegexMatch, group_idx), 0, "group_idx");
	mu_assert_eq(rz_offsetof(RzRegexMatch, start), ptr, "start");
	mu_assert_eq(rz_offsetof(RzRegexMatch, len), 2 * ptr, "len");
	mu_assert_eq(sizeof(RzRegexMatch), 3 * ptr, "RzRegexMatch");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_regex_all_match);
	mu_run_test(test_rz_regex_extend_space);
	mu_run_test(test_rz_reg_exec);
	mu_run_test(test_rz_regex_capture);
	mu_run_test(test_rz_regex_all_to_str);
	mu_run_test(test_rz_regex_named_matches);
	mu_run_test(test_rz_regex_posix_blank);
	mu_run_test(test_rz_regex_find);
	mu_run_test(test_rz_regex_match_all_native_utf8);
	mu_run_test(test_rz_regex_match_all_native_utf16);
	mu_run_test(test_rz_regex_match_all_native_utf32);
	mu_run_test(test_rz_regex_invalid_utf8_pattern);
	mu_run_test(test_rz_regex_empty_matches);
	mu_run_test(test_rz_regex_empty_matches_not_grouped);
	mu_run_test(test_rz_regex_escaped_space);
	mu_run_test(test_rz_regex_error_messages);
	mu_run_test(test_rz_regex_bytes);
	mu_run_test(test_rz_regex_multi);
	mu_run_test(test_rz_regex_multi_clone_jit_stack);
	mu_run_test(test_rz_regex_flags_and_wildcard);
	mu_run_test(test_rz_regex_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
