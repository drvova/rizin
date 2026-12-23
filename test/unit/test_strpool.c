// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_rz_strpool_append(void) {
	RzStrpool *p = rz_strpool_new(0);
	mu_assert_eq(p->size, 1024, "default size");
	mu_assert_eq(rz_strpool_append(p, "Hello"), 0, "first index");
	mu_assert_eq(rz_strpool_append(p, "World"), 6, "second index");
	mu_assert_eq(rz_strpool_memcat(p, "abc", 3), 12, "third index");
	mu_assert_eq(p->len, 15, "length");
	mu_assert_streq(rz_strpool_get(p, 6), "World", "get");
	mu_assert_null(rz_strpool_get(p, 15), "get behind the end");
	mu_assert_null(rz_strpool_get(p, -1), "get in front of the start");
	mu_assert_eq(rz_strpool_get_index(p, p->str + 6), 6, "get_index");
	mu_assert_streq(rz_strpool_empty(p), "", "empty");
	mu_assert_eq(p->len, 0, "length of empty pool");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_grow(void) {
	RzStrpool *p = rz_strpool_new(1);
	char large[3000];
	memset(large, 'x', sizeof(large));
	mu_assert_eq(rz_strpool_memcat(p, "ab", 2), 0, "small");
	mu_assert_eq(p->size, 1 + 1024, "size after small string");
	mu_assert_eq(rz_strpool_memcat(p, large, sizeof(large)), 2, "large");
	mu_assert_eq(p->size, 1025 + 3000 + 1024, "size after large string");
	mu_assert_memeq((const ut8 *)p->str + 2, (const ut8 *)large, sizeof(large), "content");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_next(void) {
	RzStrpool *p = rz_strpool_new(0);
	rz_strpool_append(p, "a");
	rz_strpool_append(p, "bc");
	rz_strpool_append(p, "def");
	mu_assert_streq(rz_strpool_next(p, 0), "bc", "next");
	mu_assert_streq(rz_strpool_next(p, 3), "def", "next from the middle of a string");
	mu_assert_null(rz_strpool_next(p, 5), "no next string");
	mu_assert_streq(rz_strpool_get_i(p, 0), "a", "first");
	mu_assert_streq(rz_strpool_get_i(p, 2), "def", "third");
	mu_assert_null(rz_strpool_get_i(p, 3), "there are only three strings");
	mu_assert_null(rz_strpool_get_i(p, 6), "there are only three strings");
	mu_assert_eq(rz_strpool_get_index(p, NULL), 0, "index of NULL");
	mu_assert_null(rz_strpool_slice(p, 2), "slice after the last string");
	mu_assert_null(rz_strpool_slice(p, INT_MAX), "slice after the last string");
	mu_assert_streq(rz_strpool_slice(p, 0), "bc", "slice");
	mu_assert_eq(p->len, 7, "length of the slice");
	mu_assert_streq(rz_strpool_get_i(p, 1), "def", "second string of the slice");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_unterminated(void) {
	RzStrpool *p = rz_strpool_new(0);
	rz_strpool_append(p, "a");
	rz_strpool_memcat(p, "bcd", 3);
	mu_assert_true(rz_strpool_fit(p), "fit");
	mu_assert_eq(p->size, 5, "size");
	mu_assert_false(rz_strpool_fit(p), "fit again");
	mu_assert_null(rz_strpool_next(p, 2), "no string after the unterminated one");
	mu_assert_eq(rz_strpool_ansi_chop(p, 100), 5, "nothing to chop");
	mu_assert_streq(p->str + 2, "bcd", "terminated");
	mu_assert_eq(rz_strpool_ansi_chop(p, 1), 1, "chop");
	mu_assert_streq(p->str, "a", "chopped");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_fit_empty(void) {
	RzStrpool *p = rz_strpool_new(0);
	mu_assert_true(rz_strpool_fit(p), "fit");
	mu_assert_false(rz_strpool_fit(p), "fit again");
	mu_assert_streq(rz_strpool_empty(p), "", "empty");
	mu_assert_eq(rz_strpool_append(p, "abc"), 0, "append");
	mu_assert_streq(p->str, "abc", "content");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_single_byte(void) {
	RzStrpool *p = rz_strpool_new(1);
	mu_assert_eq(p->size, 1, "size");
	mu_assert_streq(rz_strpool_empty(p), "", "empty");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_limits(void) {
	RzStrpool *p = rz_strpool_new(0);
	rz_strpool_append(p, "abc");
	mu_assert_null(rz_strpool_alloc(p, INT_MAX), "length overflow");
	mu_assert_null(rz_strpool_alloc(p, INT_MAX - 100), "size overflow");
	mu_assert_null(rz_strpool_alloc(p, -5), "less than nothing");
	mu_assert_eq(rz_strpool_memcat(p, "def", -1), -1, "negative length");
	mu_assert_eq(p->len, 4, "length is unchanged");
	mu_assert_eq(p->size, 1024, "size is unchanged");
	mu_assert_streq(p->str, "abc", "content is unchanged");
	rz_strpool_free(p);
	mu_end;
}

bool test_rz_strpool_own_content(void) {
	RzStrpool *p = rz_strpool_new(8);
	rz_strpool_append(p, "abcdef");
	mu_assert_eq(rz_strpool_append(p, p->str + 2), 7, "append a part of the pool");
	mu_assert_streq(p->str + 7, "cdef", "content");
	rz_strpool_free(p);
	mu_end;
}

// The Odin version relies on this layout, see librz/util/odin/strpool.odin.
bool test_rz_strpool_layout(void) {
	mu_assert_eq(rz_offsetof(RzStrpool, str), 0, "str");
	mu_assert_eq(rz_offsetof(RzStrpool, len), sizeof(void *), "len");
	mu_assert_eq(rz_offsetof(RzStrpool, size), sizeof(void *) + 4, "size");
	mu_assert_eq(sizeof(RzStrpool), sizeof(void *) + 8, "size of RzStrpool");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_strpool_append);
	mu_run_test(test_rz_strpool_grow);
	mu_run_test(test_rz_strpool_next);
	mu_run_test(test_rz_strpool_unterminated);
	mu_run_test(test_rz_strpool_fit_empty);
	mu_run_test(test_rz_strpool_single_byte);
	mu_run_test(test_rz_strpool_limits);
	mu_run_test(test_rz_strpool_own_content);
	mu_run_test(test_rz_strpool_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
