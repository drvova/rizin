// SPDX-FileCopyrightText: pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <sdb.h>
#include "minunit.h"

// #define SAVE_FILES

static Sdb *test_sdb_new(const char *file) {
#ifdef SAVE_FILES
	Sdb *r = sdb_new(NULL, file, 0);
	// sdb_disk_create (r);
#else
	Sdb *r = sdb_new0();
#endif
	sdb_set(r, "some", "stuff");
	sdb_set(r, "and", "even");
	sdb_set(r, "more", "stuff");

	sdb_ns(r, "emptyns", true);

	Sdb *test_ns = sdb_ns(r, "test", true);
	sdb_set(test_ns, "a", "123");
	sdb_set(test_ns, "b", "test");
	sdb_set(test_ns, "c", "hello");

	Sdb *subspace_ns = sdb_ns(test_ns, "subspace", true);
	sdb_set(subspace_ns, "some", "values");
	sdb_set(subspace_ns, "are", "saved");
	sdb_set(subspace_ns, "here", "lol");
	return r;
}

static void test_sdb_free(Sdb *sdb) {
	if (!sdb) {
		return;
	}
#ifdef SAVE_FILES
	sdb_sync(sdb); // sdb_disk_finish (sdb);
#endif
	sdb_free(sdb);
}

typedef struct {
	char buf[2048];
	size_t buf_len;
} Ctx;

void diff_cb(const SdbDiff *diff, void *user) {
	Ctx *ctx = user;
	int r = sdb_diff_format(ctx->buf + ctx->buf_len, sizeof(ctx->buf) - ctx->buf_len, diff);
	if (r >= 0) {
		ctx->buf_len += r;
		if (ctx->buf_len >= sizeof(ctx->buf)) {
			ctx->buf_len = sizeof(ctx->buf) - 1;
		}
		if (ctx->buf_len < sizeof(ctx->buf) + 1) {
			ctx->buf[ctx->buf_len++] = '\n';
			ctx->buf[ctx->buf_len] = '\0';
		}
	}
}

static bool diff_str(Sdb *a, Sdb *b, char **diff) {
	Ctx ctx = { 0 };
	bool eq = sdb_diff(a, b, diff ? diff_cb : NULL, diff ? &ctx : NULL);
	if (diff) {
		*diff = strdup(ctx.buf);
	}
	return eq;
}

bool test_sdb_diff_equal_empty() {
	Sdb *a = sdb_new0();
	Sdb *b = sdb_new0();
	mu_assert("equal db (no diff)", diff_str(a, b, NULL));
	char *diff;
	mu_assert("equal db (diff)", diff_str(a, b, &diff));
	mu_assert_streq(diff, "", "equal db diff");
	free(diff);
	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

bool test_sdb_diff_equal() {
	Sdb *a = test_sdb_new("equal_a.sdb");
	Sdb *b = test_sdb_new("equal_b.sdb");
	mu_assert("equal db (no diff)", diff_str(a, b, NULL));
	char *diff;
	mu_assert("equal db (diff)", diff_str(a, b, &diff));
	mu_assert_streq(diff, "", "equal db diff");
	free(diff);
	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

bool test_sdb_diff_ns_empty() {
	Sdb *a = test_sdb_new("ns_empty_a.sdb");
	Sdb *b = test_sdb_new("ns_empty_b.sdb");
	sdb_ns_unset(b, "emptyns", NULL);

	mu_assert("empty ns removed (no diff)", !diff_str(a, b, NULL));
	char *diff;
	mu_assert("empty ns removed (diff)", !diff_str(a, b, &diff));
	mu_assert_streq(diff, "-NS emptyns\n", "empty ns removed diff");
	free(diff);

	mu_assert("empty ns added (no diff)", !diff_str(b, a, NULL));
	mu_assert("empty ns added (diff)", !diff_str(b, a, &diff));
	mu_assert_streq(diff, "+NS emptyns\n", "empty ns added diff");
	free(diff);

	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

bool test_sdb_diff_ns() {
	Sdb *a = test_sdb_new("ns_a.sdb");
	Sdb *b = test_sdb_new("ns_b.sdb");
	sdb_ns_unset(b, "test", NULL);

	mu_assert("ns removed (no diff)", !diff_str(a, b, NULL));
	char *diff;
	mu_assert("ns removed (diff)", !diff_str(a, b, &diff));
	mu_assert_streq(diff,
		"-NS test\n"
		"-NS test/subspace\n"
		"-   test/subspace/are=saved\n"
		"-   test/subspace/some=values\n"
		"-   test/subspace/here=lol\n"
		"-   test/b=test\n"
		"-   test/a=123\n"
		"-   test/c=hello\n",
		"ns removed diff");
	free(diff);

	mu_assert("ns added (no diff)", !diff_str(b, a, NULL));
	mu_assert("ns added (diff)", !diff_str(b, a, &diff));
	mu_assert_streq(diff,
		"+NS test\n"
		"+NS test/subspace\n"
		"+   test/subspace/are=saved\n"
		"+   test/subspace/some=values\n"
		"+   test/subspace/here=lol\n"
		"+   test/b=test\n"
		"+   test/a=123\n"
		"+   test/c=hello\n",
		"ns added diff");
	free(diff);

	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

bool test_sdb_diff_ns_sub() {
	Sdb *a = test_sdb_new("ns_sub_a.sdb");
	Sdb *b = test_sdb_new("ns_sub_b.sdb");
	sdb_ns_unset(sdb_ns(b, "test", 0), "subspace", NULL);

	mu_assert("sub ns removed (no diff)", !diff_str(a, b, NULL));
	char *diff;
	mu_assert("sub ns removed (diff)", !diff_str(a, b, &diff));
	mu_assert_streq(diff,
		"-NS test/subspace\n"
		"-   test/subspace/are=saved\n"
		"-   test/subspace/some=values\n"
		"-   test/subspace/here=lol\n",
		"sub ns removed diff");
	free(diff);

	mu_assert("sub ns added (no diff)", !diff_str(b, a, NULL));
	mu_assert("sub ns added (diff)", !diff_str(b, a, &diff));
	mu_assert_streq(diff,
		"+NS test/subspace\n"
		"+   test/subspace/are=saved\n"
		"+   test/subspace/some=values\n"
		"+   test/subspace/here=lol\n",
		"sub ns added diff");
	free(diff);

	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

bool test_sdb_diff_kv() {
	Sdb *a = test_sdb_new("kv_a.sdb");
	Sdb *b = test_sdb_new("kv_b.sdb");
	sdb_unset(b, "more");
	sdb_unset(sdb_ns(b, "test", false), "a");

	mu_assert("kv removed (no diff)", !diff_str(a, b, NULL));
	char *diff;
	mu_assert("kv removed (diff)", !diff_str(a, b, &diff));
	mu_assert_streq(diff,
		"-   test/a=123\n"
		"-   more=stuff\n",
		"ns removed diff");
	free(diff);

	mu_assert("kv added (no diff)", !diff_str(b, a, NULL));
	mu_assert("kv added (diff)", !diff_str(b, a, &diff));
	mu_assert_streq(diff,
		"+   test/a=123\n"
		"+   more=stuff\n",
		"ns added diff");
	free(diff);

	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

bool test_sdb_diff_kv_value() {
	Sdb *a = test_sdb_new("kv_value_a.sdb");
	Sdb *b = test_sdb_new("kv_value_b.sdb");
	sdb_set(b, "more", "cowbell");
	sdb_set(sdb_ns(b, "test", false), "a", "reaper");

	mu_assert("kv value changed (no diff)", !diff_str(a, b, NULL));
	char *diff;
	mu_assert("kv value changed (diff)", !diff_str(a, b, &diff));
	mu_assert_streq(diff,
		"-   test/a=123\n"
		"+   test/a=reaper\n"
		"-   more=stuff\n"
		"+   more=cowbell\n",
		"ns value changed diff");
	free(diff);

	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

static Sdb *sdb_with_empty_value(const char *file, const char *key, const char *value) {
	Sdb *db = sdb_new(NULL, file, 0);
	sdb_disk_create(db);
	sdb_disk_insert(db, "empty", "");
	sdb_disk_insert(db, key, value);
	sdb_disk_finish(db);
	unlink(file);
	return db;
}

bool test_sdb_diff_empty_value() {
	Sdb *a = sdb_with_empty_value(".empty_value_a.sdb", "key", "value");
	mu_assert("equal to itself (no diff)", diff_str(a, a, NULL));

	Sdb *b = sdb_new0();
	sdb_set(b, "key", "value");
	char *diff;
	mu_assert("empty value removed (no diff)", diff_str(a, b, NULL));
	mu_assert("empty value added (diff)", diff_str(b, a, &diff));
	mu_assert_streq(diff, "", "empty value is not reported");
	free(diff);

	sdb_set(b, "empty", "filled");
	mu_assert("value set (diff)", !diff_str(a, b, &diff));
	mu_assert_streq(diff, "+   empty=filled\n", "value is reported once");
	free(diff);
	mu_assert("value unset (diff)", !diff_str(b, a, &diff));
	mu_assert_streq(diff, "-   empty=filled\n", "value is reported once");
	free(diff);

	Sdb *with_ns = sdb_new0();
	Sdb *without_ns = sdb_new0();
	sdb_ns_set(with_ns, "ns", a);
	mu_assert("ns removed (diff)", !diff_str(with_ns, without_ns, &diff));
	mu_assert_streq(diff, "-NS ns\n-   ns/key=value\n", "empty value in a ns is not reported");
	free(diff);

	test_sdb_free(with_ns);
	test_sdb_free(without_ns);
	test_sdb_free(a);
	test_sdb_free(b);
	mu_end;
}

static Sdb *sdb_with_cycle(void) {
	Sdb *db = sdb_new0();
	Sdb *ns = sdb_ns(db, "ns", true);
	sdb_set(ns, "key", "value");
	sdb_ns_set(ns, "up", ns);
	return db;
}

bool test_sdb_diff_cycle() {
	Sdb *a = sdb_with_cycle();
	Sdb *b = sdb_with_cycle();
	Sdb *empty = sdb_new0();
	mu_assert("equal to itself (no diff)", diff_str(a, a, NULL));
	char *diff;
	mu_assert("equal cycles (diff)", diff_str(a, b, &diff));
	mu_assert_streq(diff, "", "equal cycles");
	free(diff);
	mu_assert("cycle removed (diff)", !diff_str(a, empty, &diff));
	mu_assert_streq(diff, "-NS ns\n-NS ns/up\n-   ns/key=value\n", "cycle is reported once");
	free(diff);
	mu_assert("cycle added (diff)", !diff_str(empty, b, &diff));
	mu_assert_streq(diff, "+NS ns\n+NS ns/up\n+   ns/key=value\n", "cycle is reported once");
	free(diff);
	sdb_ns_unset(sdb_ns(a, "ns", false), "up", NULL);
	sdb_ns_unset(sdb_ns(b, "ns", false), "up", NULL);
	test_sdb_free(a);
	test_sdb_free(b);
	test_sdb_free(empty);
	mu_end;
}

bool test_sdb_diff_format() {
	RzList *path = rz_list_newf(NULL);
	rz_list_append(path, "a");
	rz_list_append(path, "bc");
	const SdbDiff kv = { path, "key", "value", true };
	const SdbDiff ns = { path, "key", NULL, false };
	const char *expect = "+   a/bc/key=value";
	const int length = strlen(expect);
	char buf[32];
	for (int size = 0; size <= length + 2; size++) {
		memset(buf, 'x', sizeof(buf));
		mu_assert_eq(sdb_diff_format(buf, size, &kv), length, "full length is returned");
		int written = RZ_MIN(size - 1, length);
		if (size) {
			mu_assert_memeq((ut8 *)buf, (ut8 *)expect, written, "truncated text");
			mu_assert_eq(buf[written], '\0', "terminated");
		}
		mu_assert_eq(buf[size ? written + 1 : 0], 'x', "nothing is written behind the end");
	}
	mu_assert_eq(sdb_diff_format(NULL, 0, &kv), length, "only measure");
	buf[0] = 'x';
	mu_assert_eq(sdb_diff_format(buf, -1, &kv), length, "negative size");
	mu_assert_eq(buf[0], 'x', "nothing is written without space");
	mu_assert_eq(sdb_diff_format(buf, sizeof(buf), &ns), strlen("-NS a/bc/key"), "namespace");
	mu_assert_streq(buf, "-NS a/bc/key", "namespace");
	rz_list_free(path);
	mu_end;
}

bool test_sdb_layout() {
#if __SIZEOF_POINTER__ == 8
	mu_assert_eq(rz_offsetof(SdbDiff, path), 0, "SdbDiff.path");
	mu_assert_eq(rz_offsetof(SdbDiff, k), 8, "SdbDiff.k");
	mu_assert_eq(rz_offsetof(SdbDiff, v), 16, "SdbDiff.v");
	mu_assert_eq(rz_offsetof(SdbDiff, add), 24, "SdbDiff.add");
	mu_assert_eq(sizeof(SdbDiff), 32, "SdbDiff");
	mu_assert_eq(rz_offsetof(SdbNs, name), 0, "SdbNs.name");
	mu_assert_eq(rz_offsetof(SdbNs, hash), 8, "SdbNs.hash");
	mu_assert_eq(rz_offsetof(SdbNs, sdb), 16, "SdbNs.sdb");
	mu_assert_eq(sizeof(SdbNs), 24, "SdbNs");
#endif
	mu_end;
}

int all_tests() {
	mu_run_test(test_sdb_diff_equal_empty);
	mu_run_test(test_sdb_diff_equal);
	mu_run_test(test_sdb_diff_ns_empty);
	mu_run_test(test_sdb_diff_ns);
	mu_run_test(test_sdb_diff_ns_sub);
	mu_run_test(test_sdb_diff_kv);
	mu_run_test(test_sdb_diff_kv_value);
	mu_run_test(test_sdb_diff_empty_value);
	mu_run_test(test_sdb_diff_cycle);
	mu_run_test(test_sdb_diff_format);
	mu_run_test(test_sdb_layout);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	// Sdb *sdb = test_sdb_new();
	// sdb_query (sdb, "*");
	// sdb_query (sdb, "***");
	// test_sdb_free (sdb);
	// return 0;
	return all_tests();
}
