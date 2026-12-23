// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

bool test_grep_parse_simple(void) {
	RzCons *cons = rz_cons_new();
	char *cmd = strdup("pd~mov");
	rz_cons_grep_parsecmd(cons, cmd, "");

	RzConsGrep *grep = &cons->context->grep;
	mu_assert_eq(grep->nstrings, 1, "nstrings is 1");
	mu_assert_streq(grep->strings[0], "mov", "string is mov");
	mu_assert_streq(cmd, "pd", "cmd trimmed");

	free(cmd);
	rz_cons_free(cons);
	mu_end;
}

bool test_grep_parse_multiple(void) {
	RzCons *cons = rz_cons_new();
	char *cmd = strdup("pd~mov,call");
	rz_cons_grep_parsecmd(cons, cmd, "");

	RzConsGrep *grep = &cons->context->grep;
	mu_assert_eq(grep->nstrings, 2, "nstrings is 2");
	mu_assert_streq(grep->strings[0], "mov", "string 0 is mov");
	mu_assert_streq(grep->strings[1], "call", "string 1 is call");

	free(cmd);
	rz_cons_free(cons);
	mu_end;
}

bool test_grep_parse_negation(void) {
	RzCons *cons = rz_cons_new();
	char *cmd = strdup("pd~!mov");
	rz_cons_grep_parsecmd(cons, cmd, "");

	RzConsGrep *grep = &cons->context->grep;
	mu_assert_eq(grep->neg, 1, "negation is set");
	mu_assert_eq(grep->nstrings, 1, "nstrings is 1");
	mu_assert_streq(grep->strings[0], "mov", "string is mov");

	free(cmd);
	rz_cons_free(cons);
	mu_end;
}

bool test_grep_parse_case_insensitive(void) {
	RzCons *cons = rz_cons_new();
	char *cmd = strdup("pd~+mov");
	rz_cons_grep_parsecmd(cons, cmd, "");

	RzConsGrep *grep = &cons->context->grep;
	mu_assert_eq(grep->icase, 1, "icase is set");
	mu_assert_eq(grep->nstrings, 1, "nstrings is 1");
	mu_assert_streq(grep->strings[0], "mov", "string is mov");

	free(cmd);
	rz_cons_free(cons);
	mu_end;
}

bool test_grep_parse_line(void) {
	RzCons *cons = rz_cons_new();
	char *cmd = strdup("pd~:5");
	rz_cons_grep_parsecmd(cons, cmd, "");

	RzConsGrep *grep = &cons->context->grep;
	mu_assert_eq(grep->line, 5, "line is 5");

	free(cmd);
	rz_cons_free(cons);
	mu_end;
}

bool test_grep_line(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_grep(cons, "mov");
	char line[] = "mov eax, 1";
	int len = rz_cons_grep_line(cons, line, strlen(line));
	mu_assert_eq(len, 10, "Grep line matches");

	char line2[] = "sub eax, 1";
	int len2 = rz_cons_grep_line(cons, line2, strlen(line2));
	mu_assert_eq(len2, 0, "Grep line does not match");

	rz_cons_free(cons);
	mu_end;
}

bool test_grep_json_path(void) {
	static const struct {
		const char *json;
		const char *grep;
		const char *expected;
		const char *message;
	} cases[] = {
		{
			"[{\"offset\":1,\"bytes\":\"aa\",\"opcode\":\"nop\",\"family\":\"cpu\",\"type\":\"nop\",\"jump\":2},{\"offset\":2,\"bytes\":\"bb\",\"opcode\":\"ret\",\"family\":\"cpu\",\"type\":\"ret\"}]",
			"{.[] | {offset, bytes, opcode, family, type, jump}}",
			"[{\"offset\":1,\"bytes\":\"aa\",\"opcode\":\"nop\",\"family\":\"cpu\",\"type\":\"nop\",\"jump\":2},{\"offset\":2,\"bytes\":\"bb\",\"opcode\":\"ret\",\"family\":\"cpu\",\"type\":\"ret\"}]\n",
			"json path array projection",
		},
		{
			"[{\"s\":\"alpha\",\"n\":1,\"b\":true,\"nil\":null,\"obj\":{\"x\":1},\"arr\":[1,2]},{\"s\":\"beta\",\"n\":2,\"b\":false,\"obj\":{\"y\":\"z\"}},{\"s\":\"gamma\",\"arr\":[]}]",
			"{.[]\\|{s,n,b,nil,obj,arr,missing}}",
			"[{\"s\":\"alpha\",\"n\":1,\"b\":true,\"nil\":null,\"obj\":{\"x\":1},\"arr\":[1,2]},{\"s\":\"beta\",\"n\":2,\"b\":false,\"obj\":{\"y\":\"z\"}},{\"s\":\"gamma\",\"arr\":[]}]\n",
			"json path array projection keeps existing typed values",
		},
		{
			"[{\"key1\":1,\"key2\":\"aa\",\"key3\":true}]",
			"{.[]\\|{key1, key2, key3}}",
			"[{\"key1\":1,\"key2\":\"aa\",\"key3\":true}]\n",
			"json path array projection with escaped pipe",
		},
		{
			"[]",
			"{ .[] \\| { key1, key2 } }",
			"[]\n",
			"json path array projection handles empty arrays",
		},
		{
			"[{\"k\":1}]",
			"{ . \t[ \t] \t| \t{ k } }",
			"[{\"k\":1}]\n",
			"json path array projection accepts whitespace between tokens",
		},
		{
			"[{\"k\":1}]",
			"{ . [ ] \t\\| \t{ k } }",
			"[{\"k\":1}]\n",
			"json path array projection accepts whitespace around escaped pipe",
		},
		{
			"[{\"a b\":1},{\"a\":2}]",
			"{.[]\\|{a b}}",
			"[{\"a b\":1},{}]\n",
			"json path array projection allows spaces in object keys",
		},
		{
			"[{\"k\":1},7,\"x\",null,true,[],{\"z\":2},{\"k\":3}]",
			"{.[] | {k}}",
			"[{\"k\":1},{},{\"k\":3}]\n",
			"json path array projection skips non-object array items and keeps empty objects",
		},
		{
			"[{\"a\":1,\"nested\":{\"x\":1},\"arr\":[1,2],\"s\":\"hi\"},{\"b\":2},{\"z\":3}]",
			"{.[] | {a, b, nested, arr}}",
			"[{\"a\":1,\"nested\":{\"x\":1},\"arr\":[1,2]},{\"b\":2},{}]\n",
			"json path array projection keeps partial objects and nested values",
		},
		{
			"[{\"arr\":[null,1]}]",
			"{.[]\\|{arr}}",
			"[{\"arr\":[null,1]}]\n",
			"json path array projection preserves null elements in nested arrays",
		},
		{
			"[{\"z\":1},{\"z\":2}]",
			"{.[]\\|{key1,key2}}",
			"[{},{}]\n",
			"json path array projection emits empty objects for missing keys",
		},
		{
			"[{\"offset2\":5},{\"offset\":7,\"offset2\":8}]",
			"{.[] | {offset}}",
			"[{},{\"offset\":7}]\n",
			"json path array projection matches object keys exactly",
		},
		{
			"{\"key1\":1}",
			"{.[]\\|{key1}}",
			"[]\n",
			"json path array projection returns empty array for non-array input",
		},
		{
			"[{\"opcode\":\"nop\"}]",
			"{[0].opcode}",
			"nop\n",
			"json path still extracts one node",
		},
		{
			"{\"a{b\":7}",
			"{.a{b}",
			"7\n",
			"json path preserves literal open brace in key",
		},
		{
			"{\"a\":1,\"b\":2}",
			"{.missing}",
			NULL,
			"json path miss clears buffer instead of returning raw json",
		},
		{
			"{\"ops\":[{\"offset\":1}]}",
			"{.ops[]\\|{offset}}",
			NULL,
			"malformed json path projection clears buffer instead of returning raw json",
		},
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCons *cons = rz_cons_new();
		rz_cons_print(cons, cases[i].json);
		rz_cons_grep(cons, cases[i].grep);
		if (cases[i].expected) {
			mu_assert_streq(rz_cons_get_buffer(cons), cases[i].expected, cases[i].message);
		} else {
			mu_assert_null(rz_cons_get_buffer(cons), cases[i].message);
			mu_assert_eq(rz_cons_get_buffer_len(cons), 0, cases[i].message);
		}
		rz_cons_free(cons);
	}
	mu_end;
}

static bool test_grep_filter(void) {
	static const struct {
		const char *input;
		const char *filter;
		const char *expected;
		const char *message;
	} cases[] = {
		// words at the end of a line
		{ "xa\nab\n", "a$", "xa\n", "a word of one char at the end" },
		{ "foo bar foo\nfoo bar\n", "foo$", "foo bar foo\n", "a word at the end and before" },
		{ "bar FOO\nbar foo x\n", "+foo$", "bar FOO\n", "ignore the case at the end" },
		{ "foo bar\nbar foo\nzzz\n", "!foo$", "foo bar\nzzz\n", "a word is not at the end" },
		{ "foo foo\n foo\nfoo\n", "^foo$", " foo\nfoo\n", "a line which is the word" },
		{ "b xx a\na b\nc a b\n", "^a,b", "b xx a\na b\n", "one of the words at the beginning" },
		{ "a b\nxa\nb\n", "!^a", "xa\nb\n", "a word is not at the beginning" },
		{ "a b\na\nb\n", "&a,b", "a b\n", "all words" },
		// columns
		{ "a b c\n", "[0-0]", "a\n", "a range of one column" },
		{ "a b c\n", "[1-1]", "b\n", "a range of one other column" },
		{ "a b c\n", "[1-]", "b c\n", "an open range" },
		{ "a:b c\nd e\n", "a\\:b[1]", "c\n", "an escaped colon before a column" },
		// up to 10 words
		{ "x\ny\nj\n", "a,b,c,d,e,f,g,h,i,j", "j\n", "ten words" },
		{ "x\ny\nk\n", "a,b,c,d,e,f,g,h,i,j,k", NULL, "the eleventh word is ignored" },
		// sort
		{ "b foo\nzzz\na foo\nyyy\n", "$0foo", "a foo\nb foo\n", "sort the matching lines" },
		{ "5\n4\n3\n2\n1\n9\n8\n7\n6\n5\n0\n1\n", "$0:10", "5\n4\n3\n2\n1\n9\n8\n7\n6\n5\n0\n1\n", "sort from row 10" },
		{ "3\n2\n1\n", "$0:", "1\n2\n3\n", "sort without a row" },
		{ "x 10\ny 9\nz 0x2\n", "$1", "z 0x2\ny 9\nx 10\n", "sort numbers of a column" },
		{ "3\n9\n1\n2\n", "$!", "9\n3\n2\n1\n", "sort in inverse order" },
		// expressions without words
		{ "a\nb\n", "{abc", "a\nb\n", "an invalid path keeps the output" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCons *cons = rz_cons_new();
		rz_cons_print(cons, cases[i].input);
		rz_cons_grep(cons, cases[i].filter);
		mu_assert_streq(rz_cons_get_buffer(cons), cases[i].expected, cases[i].message);
		mu_assert_eq(rz_cons_get_buffer_len(cons), cases[i].expected ? strlen(cases[i].expected) : 0, cases[i].message);
		rz_cons_free(cons);
	}
	mu_end;
}

static bool test_grep_too_long(void) {
	char filter[4200];
	memset(filter, 'a', sizeof(filter) - 1);
	filter[sizeof(filter) - 1] = '\0';
	RzCons *cons = rz_cons_new();
	rz_cons_print(cons, "x\n");
	rz_cons_grep(cons, filter);
	mu_assert_streq(rz_cons_get_buffer(cons), "x\n", "a filter which is too long keeps the output");
	rz_cons_free(cons);
	mu_end;
}

static bool test_grep_count(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_print(cons, "xa\nxb\ny\n");
	rz_cons_grep(cons, "?x");
	mu_assert_streq(rz_cons_get_buffer(cons), "2\n", "count without RzCons.num");

	// The count needs more bytes than the filtered output has
	rz_cons_reset(cons);
	free(cons->context->buffer);
	cons->context->buffer = strdup("\n");
	cons->context->buffer_len = 1;
	cons->context->buffer_sz = 2;
	rz_cons_grep(cons, "?");
	mu_assert_streq(rz_cons_get_buffer(cons), "0\n", "count in a small buffer");

	// Lines collected for the order must not leak
	rz_cons_reset(cons);
	rz_cons_print(cons, "b\na\n");
	rz_cons_grep(cons, "$0?");
	mu_assert_streq(rz_cons_get_buffer(cons), "2\n", "count of sorted lines");
	rz_cons_free(cons);
	mu_end;
}

static bool test_grep_without_output(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_grep(cons, "<2");
	mu_assert_null(rz_cons_get_buffer(cons), "zoom without output");

	// The help releases the buffer
	rz_cons_reset(cons);
	rz_cons_print(cons, "text\n");
	rz_cons_grep(cons, "??");
	cons->filter = false;
	rz_cons_reset(cons);
	rz_cons_grep(cons, "foo");
	mu_assert_null(rz_cons_get_buffer(cons), "filter without output");
	rz_cons_reset(cons);
	const char *text = "longer than the buffer which the filter has allocated";
	rz_cons_print(cons, text);
	mu_assert_streq(rz_cons_get_buffer(cons), text, "output after an empty filter");

	rz_cons_reset(cons);
	rz_cons_grep(cons, "?");
	mu_assert_streq(rz_cons_get_buffer(cons), "0\n", "count without output");
	rz_cons_free(cons);
	mu_end;
}

static bool test_grep_repeated(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_print(cons, "x y\nz\n");
	for (size_t i = 0; i < 3 * RZ_CONS_GREP_WORDS; i++) {
		rz_cons_grep(cons, "[0]");
	}
	mu_assert_true(cons->context->grep.nstrings <= RZ_CONS_GREP_WORDS, "the words stay inside of the table");
	mu_assert_streq(rz_cons_get_buffer(cons), "x\nz\n", "repeated filter");
	rz_cons_free(cons);
	mu_end;
}

static bool test_grep_escaped_twiddle(void) {
	RzCons *cons = rz_cons_new();
	char cmd[] = "echo a\\~~b";
	rz_cons_grep_parsecmd(cons, cmd, "\"");
	mu_assert_streq(cmd, "echo a~", "command with an escaped twiddle");
	mu_assert_eq(cons->context->grep.nstrings, 1, "one word");
	mu_assert_streq(cons->context->grep.strings[0], "b", "word behind the escaped twiddle");
	rz_cons_free(cons);
	mu_end;
}

static bool test_grep_json_hud(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_print(cons, "{\"a\":1}\n");
	// Selects a line, which must not leak
	cons->context->is_interactive = true;
	rz_cons_readpush(cons, "\n", 1);
	int fd = cons->fdout;
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);
	rz_cons_grep(cons, "{}...");
	cons->context->is_interactive = false;
	cons->fdout = fd;
	fclose(sink);
	mu_assert_false(cons->context->grep.hud, "hud was shown");
	rz_cons_free(cons);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_grep_parse_simple);
	mu_run_test(test_grep_parse_multiple);
	mu_run_test(test_grep_parse_negation);
	mu_run_test(test_grep_parse_case_insensitive);
	mu_run_test(test_grep_parse_line);
	mu_run_test(test_grep_line);
	mu_run_test(test_grep_json_path);
	mu_run_test(test_grep_filter);
	mu_run_test(test_grep_too_long);
	mu_run_test(test_grep_count);
	mu_run_test(test_grep_without_output);
	mu_run_test(test_grep_repeated);
	mu_run_test(test_grep_escaped_twiddle);
	mu_run_test(test_grep_json_hud);
	return tests_passed != tests_run;
}

mu_main(all_tests)
