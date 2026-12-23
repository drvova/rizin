// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <sdb.h>
#include <rz_util/rz_file.h>
#include <rz_util/rz_mem.h>
#include <rz_util/rz_str.h>
#include <rz_util/rz_strbuf.h>
#include "minunit.h"
#if __UNIX__
#include <pthread.h>
#endif

#define assert_query(db, cmd, expected) \
	mu_assert_streq_free(sdb_querys(db, NULL, 0, cmd), expected, cmd)

#define assert_no_output(db, cmd) \
	mu_assert_null(sdb_querys(db, NULL, 0, cmd), cmd)

#define DISK_DB ".sdb_query_db"

static bool test_sdb_query_values(void) {
	Sdb *db = sdb_new0();
	assert_no_output(db, "a = b c");
	assert_query(db, "a", "b c\n");
	assert_no_output(db, "b=\"x;y\\\"z\";c=1");
	assert_query(db, "b; c", "x;y\"z\n1\n");
	assert_no_output(db, "d=$b");
	assert_query(db, "d", "x;y\"z\n");
	assert_no_output(db, "%e=hello");
	assert_query(db, "e;%e", "aGVsbG8=\nhello\n");
	assert_query(db, "?a;?c;?missing", "string\nnumber\nundefined\n");
	assert_query(db, "#a", "0x0002b5c4\n\n");
	assert_query(db, "*", "a=b c\nb=x;y\"z\nc=1\nd=x;y\"z\ne=aGVsbG8=\n");
	assert_no_output(db, "~^a");
	assert_no_output(db, "a");
	assert_no_output(db, "p=e;$p=f");
	assert_query(db, "e", "f\n");
	assert_no_output(db, "x=$missing;a=1");
	assert_no_output(db, "x=\"unterminated;a=1");
	assert_no_output(db, "a");
	mu_assert_null(sdb_querys(NULL, NULL, 0, "a"), "no database");
	mu_assert_null(sdb_querys(db, NULL, 0, NULL), "no query");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_query_arrays(void) {
	Sdb *db = sdb_new0();
	assert_no_output(db, "[]a=1,2,3");
	assert_query(db, "[]a", "1\n2\n3\n");
	assert_query(db, "[0]a;[2]a;[-1]a", "1\n3\n2\n");
	assert_query(db, "a", "1,3\n");
	assert_no_output(db, "[+1]a=x;[1]a=y;[+]a=z;[+]a=z;[-]a=1");
	assert_query(db, "a;[?]a", "y,3,z\n3\n");
	assert_no_output(db, "[++]a=top");
	assert_query(db, "[--]a;[+]a;[-]a;a", "top\ny\nz\n3\n");
	assert_no_output(db, "[]n=10,9,0x1;[#]n;[!+]s=b;[!+]s=a,c;[#+]n=5");
	assert_query(db, "n;s", "1,0x5,9,10\na,b,c\n");
	assert_no_output(db, "[]s=c,a,b;[!]s;[-b]s");
	assert_query(db, "s;+[0]n;+[1]n=3;n", "a,c\n2\n1,0x8,9,10\n");
	assert_no_output(db, "%[1]s=enc");
	assert_query(db, "s;%[1]s", "a,ZW5j\nenc\n");
	assert_no_output(db, "[-2147483648]s");
	assert_no_output(db, "[-2147483648]s=x");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_query_namespaces(void) {
	Sdb *db = sdb_new0();
	assert_no_output(db, "one/two/a=1;one/b=2;three/c=3");
	assert_query(db, "one/two/a;**;one/b", "1\none\nthree\n");
	assert_query(db, "**", "one\nthree\n");
	assert_query(db, "one/**", "two\n");
	assert_query(db, "one/*", "b=2\n");
	assert_query(db, "***", "one/b=2\none/two/a=1\nthree/c=3\n");
	assert_no_output(db, "missing/a");
	sdb_free(db);
	mu_end;
}

// More siblings and longer names than what fits into a path of 1024 bytes
static bool test_sdb_query_namespace_paths(void) {
	Sdb *db = sdb_new0();
	RzStrBuf *expected = rz_strbuf_new("");
	for (int i = 0; i < 300; i++) {
		sdb_queryf(db, "root/sibling%d/key=%d", i, i);
		rz_strbuf_appendf(expected, "root/sibling%d/key=%d\n", i, i);
	}
	assert_query(db, "***", rz_strbuf_get(expected));
	rz_strbuf_free(expected);
	sdb_free(db);

	db = sdb_new0();
	char *name = calloc(1, 3001);
	memset(name, 'n', 3000);
	sdb_queryf(db, "root/%s/sub/key=1", name);
	expected = rz_strbuf_new("");
	rz_strbuf_appendf(expected, "root/%s/sub/key=1\n", name);
	assert_query(db, "***", rz_strbuf_get(expected));
	rz_strbuf_free(expected);
	free(name);
	sdb_free(db);
	mu_end;
}

static bool test_sdb_query_namespace_cycle(void) {
	Sdb *a = sdb_new0();
	Sdb *b = sdb_new0();
	sdb_set(a, "ka", "1");
	sdb_set(b, "kb", "2");
	sdb_ns_set(a, "b", b);
	sdb_ns_set(b, "a", a);
	assert_query(a, "***", "b/kb=2\nb/a/ka=1\n");
	sdb_ns_lock(a, 1, -1);
	mu_assert_null(sdb_ns(b, "new", 1), "locked through the cycle");
	sdb_ns_unset(b, "a", NULL);
	sdb_free(b);
	sdb_free(a);
	mu_end;
}

static bool test_sdb_query_buffer(void) {
	Sdb *db = sdb_new0();
	struct {
		char buf[8];
		char guard[24];
	} s;
	memset(&s, 'g', sizeof(s));
	sdb_set(db, "n", "0x12345678");
	mu_assert_streq_free(sdb_querys(db, s.buf, sizeof(s.buf), "+n"), "0x12345679\n", "number");
	mu_assert_streq(s.buf, "0x12345", "truncated number in the buffer");
	mu_assert_true(s.guard[0] == 'g' && s.guard[1] == 'g' && s.guard[2] == 'g', "bytes behind the buffer");
	mu_assert_streq_free(sdb_querys(db, s.buf, 1, "-n"), "0x12345678\n", "number");
	mu_assert_streq(s.buf, "", "no room for the number");

	mu_assert_null(sdb_querys(db, s.buf, sizeof(s.buf), "k=v"), "no output");
	mu_assert_streq(s.buf, "", "emptied buffer");
	mu_assert_streq_free(sdb_querys(db, s.buf, sizeof(s.buf), "[]k"), "v\n", "value");
	mu_assert_streq(s.buf, "v", "value in the buffer");

	// the buffer is the query if there is none
	char query[] = "+n;q=1";
	mu_assert_streq_free(sdb_querys(db, query, sizeof(query), NULL), "0x12345679\n", "query in buffer");
	mu_assert_streq(sdb_const_get(db, "q"), "1", "second command");
	char query_only[] = "k";
	mu_assert_streq_free(sdb_querys(db, query_only, 0, NULL), "v\n", "query in buffer without length");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_query_result_length(void) {
	Sdb *db = sdb_new0();
	// the results of the second command do not depend on the length of the first one
	assert_no_output(db, "a=xxx;n=0x10");
	assert_query(db, "[0]a;+n", "xxx\n0x11\n");
	assert_no_output(db, "a=xx;l=1");
	for (int i = 2; i <= 100; i++) {
		sdb_array_append_num(db, "l", i);
	}
	assert_query(db, "[0]a;[?]l", "xx\n100\n");
	sdb_free(db);
	mu_end;
}

// A command without a value in front of one with a value
static bool test_sdb_query_separator(void) {
	Sdb *db = sdb_new0();
	assert_query(db, "a=1;a;b=2;b;[0]a;a=3", "1\n2\n1\n");
	assert_query(db, "a;b;*", "3\n2\na=3\nb=2\n");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_query_trim_own_value(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "a", "  value");
	assert_query(db, "a=$a;a", "value\n");
	assert_query(db, "a=$a;a", "value\n");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_query_numbers(void) {
	Sdb *db = sdb_new0();
	assert_query(db, "a=9;+a;-a;h=0xf;+h;-h", "10\n9\n0x10\n0xf\n");
	assert_query(db, "z=0x0;-z;m=18446744073709551614;+m", "0x0\n18446744073709551615\n");
	sdb_set(db, "a", "10");
	assert_no_output(db, "+a=0x100000005");
	assert_query(db, "a", "4294967311\n");
	assert_no_output(db, "-a=4294967301");
	assert_query(db, "a", "10\n");
	assert_no_output(db, "+a=0xffffffff");
	assert_query(db, "a", "4294967305\n");
	assert_no_output(db, "+a=-5;-a=-6;+a=1");
	assert_query(db, "a;+a;-a", "4294967307\n4294967308\n4294967307\n");
	assert_no_output(db, "s=ab;+s=cd;-s=b");
	assert_query(db, "s", "acd\n");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_num_octal(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "o", "017");
	mu_assert_eq(sdb_num_inc(db, "o", 1), 16, "increment");
	mu_assert_streq(sdb_const_get(db, "o"), "020", "octal");
	mu_assert_eq(sdb_num_get(db, "o"), 16, "stored number");
	sdb_num_set(db, "o", UT64_MAX);
	mu_assert_eq(sdb_num_get(db, "o"), UT64_MAX, "largest number");
	sdb_num_set(db, "o", 0);
	mu_assert_streq(sdb_const_get(db, "o"), "0", "zero");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_num(void) {
	Sdb *db = sdb_new0();
	mu_assert_false(sdb_num_exists(db, "a"), "missing");
	mu_assert_true(sdb_num_add(db, "a", 32), "add");
	mu_assert_false(sdb_num_add(db, "a", 33), "add existing");
	mu_assert_streq(sdb_const_get(db, "a"), "0x20", "hexadecimal by default");
	mu_assert_true(sdb_num_exists(db, "a"), "exists");
	mu_assert_eq(sdb_num_dec(db, "a", 33), 0, "underflow");
	mu_assert_streq(sdb_const_get(db, "a"), "0", "underflow stores 0");
	mu_assert_eq(sdb_num_min(db, "a", 1), 0, "not smaller");
	mu_assert_eq(sdb_num_max(db, "a", 7), 1, "larger");
	mu_assert_eq(sdb_num_get(db, "a"), 7, "maximum");
	mu_assert_eq(sdb_num_inc(db, "a", UT64_MAX), 0, "overflow");
	mu_assert_eq(sdb_num_get(db, "a"), 7, "overflow stores nothing");
	sdb_bool_set(db, "b", true);
	mu_assert_true(sdb_bool_get(db, "b"), "true");
	sdb_bool_set(db, "b", false);
	mu_assert_false(sdb_bool_get(db, "b"), "false");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_match(void) {
	mu_assert_true(sdb_match("foo", ""), "empty");
	mu_assert_true(sdb_match("foobar", "ooba"), "substring");
	mu_assert_false(sdb_match("foobar", "OOBA"), "case");
	mu_assert_true(sdb_match("foobar", "OOBA?i"), "ignored case");
	mu_assert_true(sdb_match("foobar", "^foo"), "start");
	mu_assert_false(sdb_match("foobar", "^bar"), "not at the start");
	mu_assert_true(sdb_match("foobar", "bar$"), "end");
	mu_assert_false(sdb_match("foobar", "foo$"), "not at the end");
	mu_assert_true(sdb_match("foobar", "^foobar$"), "whole");
	mu_assert_false(sdb_match("foobar", "^fooba$"), "not whole");
	mu_assert_true(sdb_match("Zm9vYmFy", "%^foobar$"), "base64");
	mu_assert_false(sdb_match("foobar", "%foobar"), "not base64");
	mu_assert_false(sdb_match(NULL, "a"), "no string");
	mu_assert_false(sdb_match("a", NULL), "no pattern");
	mu_end;
}

static bool test_sdb_match_repeated_prefix(void) {
	mu_assert_true(sdb_match("aab", "ab"), "restart in a partial match");
	mu_assert_true(sdb_match("ababac", "abac"), "restart inside of a partial match");
	mu_assert_true(sdb_match("aAB", "ab?i"), "restart with ignored case");
	mu_end;
}

static bool test_sdb_match_ignore_case_anchors(void) {
	mu_assert_true(sdb_match("FooBar", "^foo?i"), "start");
	mu_assert_false(sdb_match("FooBar", "^bar?i"), "not at the start");
	mu_assert_true(sdb_match("FooBar", "bar$?i"), "end");
	mu_assert_false(sdb_match("FooBar", "foo$?i"), "not at the end");
	mu_assert_true(sdb_match("FooBar", "^foobar$?i"), "whole");
	mu_assert_false(sdb_match("FooBar", "^fooba$?i"), "not whole");
	mu_end;
}

static bool test_sdb_fmt(void) {
	// each element of the format takes the size of a pointer
	void *data[4] = { NULL, NULL, "hi", (void *)(size_t)0x1234 };
	const ut8 byte = 200;
	const st16 half = -2;
	memcpy(&data[0], &byte, sizeof(byte));
	memcpy(&data[1], &half, sizeof(half));
	mu_assert_streq_free(sdb_fmt_tostr(data, "bhsp"), "200,18446744073709551614,aGk=,0x1234", "values");
	memcpy(&data[0], "abc", 4);
	data[2] = (void *)(size_t)0x10;
	mu_assert_streq_free(sdb_fmt_tostr(data, "z?p"), "abc,0x10", "string and unknown format");
	const ut64 number = UT64_MAX;
	const int word = -1;
	mu_assert_streq_free(sdb_fmt_tostr((void *)&number, "q"), "18446744073709551615", "64 bits");
	memcpy(&data[0], &word, sizeof(word));
	mu_assert_streq_free(sdb_fmt_tostr(data, "d"), "18446744073709551615", "sign-extended 32 bits");
	mu_assert_null(sdb_fmt_tostr(data, ""), "empty format");
	mu_assert_null(sdb_fmt_tostr(NULL, "b"), "no data");
	mu_end;
}

static bool test_sdb_fmt_array(void) {
	char **strings = sdb_fmt_array("a,,bcd,");
	mu_assert_streq(strings[0], "a", "first");
	mu_assert_streq(strings[1], "", "empty");
	mu_assert_streq(strings[2], "bcd", "third");
	mu_assert_streq(strings[3], "", "last");
	mu_assert_null(strings[4], "end");
	free(strings);
	ut64 *numbers = sdb_fmt_array_num("1,0x10,010,-1,x");
	const ut64 expected[] = { 5, 1, 16, 8, 0, 0 };
	mu_assert_memeq((ut8 *)numbers, (ut8 *)expected, sizeof(expected), "numbers");
	free(numbers);
	mu_assert_null(sdb_fmt_array(""), "no strings");
	mu_assert_null(sdb_fmt_array_num(NULL), "no numbers");
	mu_end;
}

static bool test_sdb_query_empty_value_on_disk(void) {
	Sdb *db = sdb_new(NULL, DISK_DB, 0);
	mu_assert_true(sdb_disk_create(db), "create");
	sdb_disk_insert(db, "empty", "");
	sdb_disk_insert(db, "full", "1");
	mu_assert_true(sdb_disk_finish(db), "finish");
	char *all = sdb_querys(db, NULL, 0, "*");
	sdb_free(db);
	rz_file_rm(DISK_DB);
	mu_assert_streq_free(all, "empty=\nfull=1\n", "all items");
	mu_end;
}

// A value of a damaged file is longer than what can be decoded
static bool test_sdb_query_decode_damaged_value(void) {
	Sdb *db = sdb_new(NULL, DISK_DB, 0);
	char value[256];
	memset(value, 'A', sizeof(value) - 1);
	memcpy(value, "YQ==", 4);
	value[sizeof(value) - 1] = '\0';
	sdb_set(db, "k", value);
	mu_assert_true(sdb_sync(db), "write");
	sdb_free(db);
	size_t size;
	char *content = rz_file_slurp(DISK_DB, &size);
	mu_assert_notnull(content, "read");
	ut8 *found = (ut8 *)rz_mem_mem((const ut8 *)content, size, (const ut8 *)"YQ==", 4);
	mu_assert_notnull(found, "value in the file");
	found[4] = 0;
	mu_assert_true(rz_file_dump(DISK_DB, (const ut8 *)content, size, false), "damage");
	free(content);

	db = sdb_new(NULL, DISK_DB, 0);
	char *all = sdb_querys(db, NULL, 0, "%*");
	sdb_free(db);
	rz_file_rm(DISK_DB);
	mu_assert_streq_free(all, "k=a\n", "decoded value");
	mu_end;
}

static bool test_sdb_query_file(void) {
	Sdb *db = sdb_new0();
	const char *path = ".sdb_query_file";
	const char *query = "a=1\n[]b=x,y;+a\n\nc=$a";
	mu_assert_true(rz_file_dump(path, (const ut8 *)query, strlen(query), false), "write");
	int result = sdb_query_file(db, path);
	mu_assert_true(rz_file_dump(path, (const ut8 *)"", 0, false), "write nothing");
	int empty = sdb_query_file(db, path);
	rz_file_rm(path);
	mu_assert_eq(result, 1, "executed");
	mu_assert_eq(empty, 1, "empty file");
	assert_query(db, "a;b;c", "2\nx,y\n2\n");
	mu_assert_eq(sdb_query_file(db, path), 0, "missing file");
	mu_assert_eq(sdb_query_file(db, "."), 0, "directory");
	mu_assert_eq(sdb_query_file(db, ""), 0, "empty path");
	mu_assert_eq(sdb_query_file(db, NULL), 0, "no path");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_ns_hash_collision(void) {
	Sdb *db = sdb_new0();
	mu_assert_eq(sdb_hash("bC"), sdb_hash("cb"), "colliding names");
	Sdb *first = sdb_ns(db, "bC", 1);
	mu_assert_null(sdb_ns(db, "cb", 0), "other name");
	Sdb *second = sdb_ns(db, "cb", 1);
	mu_assert_true(first && second && first != second, "separate namespaces");
	Sdb *third = sdb_new0();
	mu_assert_eq(sdb_ns_set(db, "cb", third), 1, "replace");
	mu_assert_ptreq(sdb_ns(db, "bC", 0), first, "first one is kept");
	mu_assert_ptreq(sdb_ns(db, "cb", 0), third, "second one is replaced");
	sdb_free(third);
	sdb_free(db);
	mu_end;
}

static bool test_sdb_ns_set_child(void) {
	Sdb *db = sdb_new0();
	Sdb *child = sdb_ns(sdb_ns(db, "parent", 1), "child", 1);
	sdb_set(child, "k", "v");
	mu_assert_eq(sdb_ns_set(db, "parent", child), 1, "replace the only owner");
	mu_assert_eq(sdb_ns_set(db, "parent", child), 0, "same database");
	assert_query(db, "parent/k", "v\n");
	sdb_free(db);
	mu_end;
}

static bool test_sdb_ns_after_free_all(void) {
	Sdb *db = sdb_new0();
	sdb_ns(db, "old", 1);
	sdb_ns_free_all(db);
	mu_assert_null(sdb_ns(db, "old", 0), "removed");
	Sdb *ns = sdb_ns(db, "new", 1);
	mu_assert_notnull(ns, "created");
	mu_assert_ptreq(sdb_ns(db, "new", 0), ns, "found again");
	sdb_ns_free_all(db);
	Sdb *other = sdb_new0();
	mu_assert_eq(sdb_ns_set(db, "other", other), 1, "set");
	mu_assert_ptreq(sdb_ns(db, "other", 0), other, "found");
	sdb_free(other);
	sdb_free(db);
	mu_end;
}

static bool test_sdb_ns(void) {
	Sdb *db = sdb_new0();
	mu_assert_ptreq(sdb_ns_path(db, "", 0), db, "empty path");
	mu_assert_null(sdb_ns_path(db, "a/b", 0), "missing");
	Sdb *b = sdb_ns_path(db, "a/b", 1);
	mu_assert_ptreq(sdb_ns(sdb_ns(db, "a", 0), "b", 0), b, "path");
	mu_assert_null(sdb_ns(db, "", 1), "empty name");
	sdb_ns_lock(db, 1, 1);
	mu_assert_null(sdb_ns(db, "c", 1), "locked");
	mu_assert_null(sdb_ns_path(db, "a/c", 1), "locked child");
	mu_assert_notnull(sdb_ns(b, "c", 1), "not locked at this depth");
	mu_assert_eq(sdb_ns_set(db, "c", b), 0, "locked set");
	mu_assert_false(sdb_ns_unset(db, "c", NULL), "unset missing");
	mu_assert_true(sdb_ns_unset(sdb_ns(db, "a", 0), NULL, b), "unset by database");
	mu_assert_null(sdb_ns_path(db, "a/b", 0), "removed");
	mu_assert_true(sdb_ns_unset(db, "a", NULL), "unset by name");
	sdb_free(db);
	mu_end;
}

#if __UNIX__
static void *free_db(void *db) {
	sdb_free(db);
	return NULL;
}

static bool test_sdb_ns_free_nested(void) {
	Sdb *db = sdb_new0();
	Sdb *shared = sdb_new0();
	Sdb *ns = db;
	for (int i = 0; i < 5000; i++) {
		ns = sdb_ns(ns, "n", 1);
	}
	sdb_ns_set(ns, "shared", shared);
	sdb_ns_set(db, "shared", shared);
	sdb_ns(shared, "kept", 1);

	pthread_t thread;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 256 * 1024);
	mu_assert_eq(pthread_create(&thread, &attr, free_db, db), 0, "thread with a small stack");
	pthread_join(thread, NULL);
	pthread_attr_destroy(&attr);

	mu_assert_eq(shared->refs, 1, "references to the shared database");
	mu_assert_notnull(sdb_ns(shared, "kept", 0), "namespace of the shared database");
	sdb_free(shared);
	mu_end;
}
#endif

int all_tests() {
	mu_run_test(test_sdb_query_values);
	mu_run_test(test_sdb_query_arrays);
	mu_run_test(test_sdb_query_namespaces);
	mu_run_test(test_sdb_query_namespace_paths);
	mu_run_test(test_sdb_query_namespace_cycle);
	mu_run_test(test_sdb_query_buffer);
	mu_run_test(test_sdb_query_result_length);
	mu_run_test(test_sdb_query_separator);
	mu_run_test(test_sdb_query_trim_own_value);
	mu_run_test(test_sdb_query_numbers);
	mu_run_test(test_sdb_query_empty_value_on_disk);
	mu_run_test(test_sdb_query_decode_damaged_value);
	mu_run_test(test_sdb_query_file);
	mu_run_test(test_sdb_num);
	mu_run_test(test_sdb_num_octal);
	mu_run_test(test_sdb_match);
	mu_run_test(test_sdb_match_repeated_prefix);
	mu_run_test(test_sdb_match_ignore_case_anchors);
	mu_run_test(test_sdb_fmt);
	mu_run_test(test_sdb_fmt_array);
	mu_run_test(test_sdb_ns);
	mu_run_test(test_sdb_ns_hash_collision);
	mu_run_test(test_sdb_ns_set_child);
	mu_run_test(test_sdb_ns_after_free_all);
#if __UNIX__
	mu_run_test(test_sdb_ns_free_nested);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
