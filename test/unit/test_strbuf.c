// SPDX-FileCopyrightText: 2019 radare <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_rz_strbuf_slice(void) {
	RzStrBuf *sa = rz_strbuf_new("foo,bar,cow");
	rz_strbuf_slice(sa, 2, 4);
	mu_assert_streq_free(rz_strbuf_drain(sa), "o,ba", "from + len");

	sa = rz_strbuf_new("Restore our vision of natural progression");
	rz_strbuf_slice(sa, 0, 18);
	mu_assert_streq_free(rz_strbuf_drain(sa), "Restore our vision", "len");

	sa = rz_strbuf_new("Drift with the ebb and flow");
	rz_strbuf_slice(sa, 15, 9001);
	mu_assert_streq_free(rz_strbuf_drain(sa), "ebb and flow", "from + escessive len");

	sa = rz_strbuf_new("Intuition speak to me");
	rz_strbuf_slice(sa, 0, 9001);
	mu_assert_streq_free(rz_strbuf_drain(sa), "Intuition speak to me", "escessive len");

	mu_end;
}

bool test_rz_strbuf_append(void) {
	RzStrBuf *sa = rz_strbuf_new("foo");
	rz_strbuf_append(sa, "bar");
	rz_strbuf_prepend(sa, "pre");
	char *a = rz_strbuf_drain(sa);
	mu_assert_streq(a, "prefoobar", "append+prepend");
	free(a);

	mu_end;
}

bool test_rz_strbuf_string(void) {
	// small string
	RzStrBuf *sa = rz_strbuf_new("");
	rz_strbuf_set(sa, "food");
	mu_assert_eq(rz_strbuf_length(sa), 4, "rz_strbuf_set:food");
	mu_assert_eq(sa->len, 4, "len of string");
	// ptrlen not used here
	rz_strbuf_free(sa);

	sa = rz_strbuf_new("");
	rz_strbuf_set(sa, "food");
	char *drained = rz_strbuf_drain(sa);
	mu_assert_streq(drained, "food", "drained string");
	free(drained);

	// long string
	sa = rz_strbuf_new("");
	rz_strbuf_set(sa, "VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER");
	mu_assert_eq(rz_strbuf_length(sa), 46, "length from api");
	mu_assert_eq(sa->len, 46, "len of string");
	mu_assert_eq(sa->ptrlen, 47, "ptrlen of string");
	rz_strbuf_free(sa);

	sa = rz_strbuf_new("");
	rz_strbuf_set(sa, "VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER");
	drained = rz_strbuf_drain(sa);
	mu_assert_streq(drained, "VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", "drained string");
	free(drained);

	mu_end;
}

bool test_rz_strbuf_binary(void) {
	RzStrBuf *sa = rz_strbuf_new("");
	bool res = rz_strbuf_setbin(sa, (const ut8 *)"food", 4);
	mu_assert("setbin success", res);
	mu_assert_memeq((const ut8 *)rz_strbuf_get(sa), (const ut8 *)"food", 4, "small binary data");
	mu_assert_eq(sa->len, 4, "len of binary data");
	rz_strbuf_free(sa);

	sa = rz_strbuf_new("");
	rz_strbuf_setbin(sa, (const ut8 *)"food", 4);
	char *drained = rz_strbuf_drain(sa);
	mu_assert_memeq((const ut8 *)drained, (const ut8 *)"food", 4, "drained binary data");
	free(drained);

	sa = rz_strbuf_new("");
	res = rz_strbuf_setbin(sa, (const ut8 *)"VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", 46);
	mu_assert("setbin success", res);
	mu_assert_memeq((const ut8 *)rz_strbuf_get(sa), (const ut8 *)"VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", 46, "big binary data");
	mu_assert_eq(sa->len, 46, "len of binary data");
	mu_assert_eq(sa->ptrlen, 47, "ptrlen of binary data");
	rz_strbuf_free(sa);

	sa = rz_strbuf_new("");
	rz_strbuf_setbin(sa, (const ut8 *)"VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", 46);
	drained = rz_strbuf_drain(sa);
	mu_assert_memeq((const ut8 *)drained, (const ut8 *)"VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", 46, "drained binary data");
	free(drained);

	mu_end;
}

bool test_rz_strbuf_setbin(void) {
	RzStrBuf *sa = rz_strbuf_new("");
	rz_strbuf_setbin(sa, (const ut8 *)"inbuffffffff", 5);
	mu_assert_streq(rz_strbuf_get(sa), "inbuf", "setbin str with size");
	mu_assert_eq(rz_strbuf_length(sa), 5, "len from api");

	ut8 *buf = malloc(46); // alloc this on the heap to help valgrind and asan detect overflows
	memcpy(buf, "VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", 46);
	rz_strbuf_setbin(sa, buf, 46);
	mu_assert_memeq((const ut8 *)rz_strbuf_get(sa), buf, 46, "long binary");
	free(buf);
	mu_assert_eq(rz_strbuf_get(sa)[46], 0, "still null terminated");
	mu_assert_eq(rz_strbuf_length(sa), 46, "len from api");
	mu_assert_eq(sa->ptrlen, 46 + 1, "ptrlen");

	// reallocation
	buf = malloc(46 * 2);
	memcpy(buf, "VERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFERVERYLONGTEXTTHATDOESNTFITINSIDETHESTRUCTBUFFER", 46 * 2);
	rz_strbuf_setbin(sa, buf, 46 * 2);
	mu_assert_memeq((const ut8 *)rz_strbuf_get(sa), buf, 46 * 2, "long binary");
	free(buf);
	mu_assert_eq(rz_strbuf_get(sa)[46 * 2], 0, "still null terminated");
	mu_assert_eq(rz_strbuf_length(sa), 46 * 2, "len from api");
	mu_assert_eq(sa->ptrlen, 46 * 2 + 1, "ptrlen");

	rz_strbuf_free(sa);
	mu_end;
}

bool test_rz_strbuf_set(void) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	const char *s = rz_strbuf_set(&sb, "I have packed only the essentials");
	mu_assert_notnull(s, "set return notnull");
	mu_assert_ptreq(s, rz_strbuf_get(&sb), "set return");
	mu_assert_streq(rz_strbuf_get(&sb), "I have packed only the essentials", "set");
	rz_strbuf_fini(&sb);
	mu_end;
}

bool test_rz_strbuf_setf(void) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	const char *s = rz_strbuf_setf(&sb, "One %s for hydration", "water");
	mu_assert_notnull(s, "setf return notnull");
	mu_assert_ptreq(s, rz_strbuf_get(&sb), "setf return");
	mu_assert_streq(rz_strbuf_get(&sb), "One water for hydration", "setf");
	rz_strbuf_fini(&sb);
	mu_end;
}

bool test_rz_strbuf_initf(void) {
	RzStrBuf sb;
	const char *s = rz_strbuf_initf(&sb, "hmmst, %s was that audial occurence? %d", "wat", 42);
	mu_assert_notnull(s, "initf return notnull");
	mu_assert_ptreq(s, rz_strbuf_get(&sb), "initf return");
	mu_assert_streq(rz_strbuf_get(&sb), "hmmst, wat was that audial occurence? 42", "initf");
	rz_strbuf_fini(&sb);
	mu_end;
}

bool test_rz_strbuf_append_signed_hex(void) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_strbuf_append_signed_hex(&sb, 0);
	mu_assert_streq(rz_strbuf_get(&sb), "0x0", "zero");
	rz_strbuf_fini(&sb);

	rz_strbuf_init(&sb);
	rz_strbuf_append_signed_hex(&sb, 0x2a);
	mu_assert_streq(rz_strbuf_get(&sb), "0x2a", "positive");
	rz_strbuf_fini(&sb);

	rz_strbuf_init(&sb);
	rz_strbuf_append_signed_hex(&sb, -8);
	mu_assert_streq(rz_strbuf_get(&sb), "-0x8", "the sign goes in front of the prefix");
	rz_strbuf_fini(&sb);

	rz_strbuf_init(&sb);
	rz_strbuf_append_signed_hex(&sb, ST64_MIN);
	mu_assert_streq(rz_strbuf_get(&sb), "-0x8000000000000000", "ST64_MIN negates without overflow");
	rz_strbuf_fini(&sb);

	rz_strbuf_init(&sb);
	rz_strbuf_append(&sb, "n=");
	rz_strbuf_append_signed_hex(&sb, -1);
	mu_assert_streq(rz_strbuf_get(&sb), "n=-0x1", "appends rather than replaces");
	rz_strbuf_fini(&sb);
	mu_end;
}

#define LONG_TEXT "0123456789012345678901234567890123456789"

bool test_rz_strbuf_slice_append(void) {
	RzStrBuf *sb = rz_strbuf_new(LONG_TEXT);
	mu_assert_true(rz_strbuf_slice(sb, 0, 3), "slice");
	mu_assert_true(rz_strbuf_append(sb, "xyz"), "append");
	mu_assert_streq(rz_strbuf_get(sb), "012xyz", "content is kept");
	mu_assert_eq(rz_strbuf_length(sb), 6, "length");
	rz_strbuf_free(sb);
	mu_end;
}

bool test_rz_strbuf_own_content(void) {
	RzStrBuf *sb = rz_strbuf_new(LONG_TEXT);
	mu_assert_true(rz_strbuf_append(sb, rz_strbuf_get(sb)), "append itself");
	mu_assert_streq(rz_strbuf_get(sb), LONG_TEXT LONG_TEXT, "append itself");
	mu_assert_notnull(rz_strbuf_setf(sb, "<%s>", rz_strbuf_get(sb)), "format itself");
	mu_assert_streq(rz_strbuf_get(sb), "<" LONG_TEXT LONG_TEXT ">", "format itself");
	mu_assert_notnull(rz_strbuf_set(sb, rz_strbuf_get(sb) + 41), "set long tail");
	mu_assert_streq(rz_strbuf_get(sb), LONG_TEXT ">", "set long tail");
	mu_assert_notnull(rz_strbuf_set(sb, rz_strbuf_get(sb) + 35), "set short tail");
	mu_assert_streq(rz_strbuf_get(sb), "56789>", "set short tail");
	mu_assert_true(rz_strbuf_copy(sb, sb), "copy to itself");
	mu_assert_streq(rz_strbuf_get(sb), "56789>", "copy to itself");
	rz_strbuf_free(sb);
	mu_end;
}

bool test_rz_strbuf_embedded_nul(void) {
	RzStrBuf *a = rz_strbuf_new(NULL);
	RzStrBuf *b = rz_strbuf_new(NULL);
	rz_strbuf_setbin(a, (const ut8 *)"a\0b", 3);
	rz_strbuf_setbin(b, (const ut8 *)"a\0c", 3);
	mu_assert_false(rz_strbuf_equals(a, b), "bytes after the NUL differ");
	mu_assert_true(rz_strbuf_prepend(b, "x"), "prepend");
	mu_assert_eq(rz_strbuf_length(b), 4, "length after prepend");
	mu_assert_memeq((const ut8 *)rz_strbuf_get(b), (const ut8 *)"xa\0c", 5, "prepend");
	rz_strbuf_free(b);
	char *drained = rz_strbuf_drain(a);
	mu_assert_memeq((const ut8 *)drained, (const ut8 *)"a\0b", 4, "drain");
	free(drained);
	mu_end;
}

bool test_rz_strbuf_long_format(void) {
	char text[3001];
	memset(text, 'a', sizeof(text) - 1);
	text[sizeof(text) - 1] = '\0';
	RzStrBuf *sb = rz_strbuf_new("x");
	mu_assert_true(rz_strbuf_appendf(sb, "%d%s%.1f%d%d%d%d%d", 1, text, 2.5, 3, 4, 5, 6, 7), "appendf");
	mu_assert_eq(rz_strbuf_length(sb), 3010, "length");
	mu_assert_memeq((const ut8 *)rz_strbuf_get(sb), (const ut8 *)"x1a", 3, "start");
	mu_assert_streq(rz_strbuf_get(sb) + 3001, "a2.534567", "end");
	mu_assert_notnull(rz_strbuf_set(sb, NULL), "set NULL");
	mu_assert_true(rz_strbuf_is_empty(sb), "set NULL");
	mu_assert_false(rz_strbuf_reserve(sb, SZT_MAX), "size overflow");
	rz_strbuf_free(sb);
	mu_end;
}

// The Odin version relies on this layout, see librz/util/odin/strbuf.odin.
bool test_rz_strbuf_layout(void) {
	mu_assert_eq(rz_offsetof(RzStrBuf, len), 32, "len");
	mu_assert_eq(rz_offsetof(RzStrBuf, ptr), 32 + sizeof(void *), "ptr");
	mu_assert_eq(rz_offsetof(RzStrBuf, ptrlen), 32 + 2 * sizeof(void *), "ptrlen");
	mu_assert_eq(rz_offsetof(RzStrBuf, progress_cb), 32 + 3 * sizeof(void *), "progress_cb");
	mu_assert_eq(rz_offsetof(RzStrBuf, progress_user), 32 + 4 * sizeof(void *), "progress_user");
	mu_assert_eq(sizeof(RzStrBuf), 32 + 5 * sizeof(void *), "size");
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_strbuf_append);
	mu_run_test(test_rz_strbuf_string);
	mu_run_test(test_rz_strbuf_binary);
	mu_run_test(test_rz_strbuf_slice);
	mu_run_test(test_rz_strbuf_setbin);
	mu_run_test(test_rz_strbuf_set);
	mu_run_test(test_rz_strbuf_setf);
	mu_run_test(test_rz_strbuf_initf);
	mu_run_test(test_rz_strbuf_append_signed_hex);
	mu_run_test(test_rz_strbuf_slice_append);
	mu_run_test(test_rz_strbuf_own_content);
	mu_run_test(test_rz_strbuf_embedded_nul);
	mu_run_test(test_rz_strbuf_long_format);
	mu_run_test(test_rz_strbuf_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
