// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#define main not_main
#include "../../binrz/rz-test/rz-test.c"
#include "../../binrz/rz-test/load.c"
#include "../../binrz/rz-test/run.c"
#undef main

#include "minunit.h"
#if __UNIX__
#include <sys/resource.h>
#include <sys/stat.h>
#endif

#define FILENAME "unit/rz_test_cmd_test"

bool test_rz_test_database_load_cmd(void) {
	RzTestDatabase *db = rz_test_test_database_new();
	database_load(db, FILENAME, 1);

	mu_assert_eq(rz_pvector_len(&db->tests), 4, "tests count");

	RzTest *test = rz_pvector_at(&db->tests, 0);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	RzCmdTest *cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "multiline0", "name");
	mu_assert_streq(cmd_test->file.value, "=", "file");
	mu_assert_streq(cmd_test->cmds.value, "rm -rf /\n", "cmds");
	mu_assert_streq(cmd_test->expect.value, "expected\noutput\n", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 6, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 10, "line begin");

	test = rz_pvector_at(&db->tests, 1);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "singleline0", "name");
	mu_assert_streq(cmd_test->expect.value, "", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 17, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 18, "line begin");

	test = rz_pvector_at(&db->tests, 2);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "multiline1", "name");
	mu_assert_streq(cmd_test->expect.value, "more\nexpected\noutput\n", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 25, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 30, "line begin");

	test = rz_pvector_at(&db->tests, 3);
	mu_assert_eq(test->type, RZ_TEST_TYPE_CMD, "test type");
	cmd_test = test->cmd_test;
	mu_assert_streq(cmd_test->name.value, "singleline1", "name");
	mu_assert_streq(cmd_test->expect.value, "", "expect");
	mu_assert_eq(cmd_test->expect.line_begin, 37, "line begin");
	mu_assert_eq(cmd_test->expect.line_end, 38, "line begin");

	rz_test_test_database_free(db);
	mu_end;
}

bool test_rz_test_fix(void) {
	RzTestDatabase *db = rz_test_test_database_new();
	database_load(db, FILENAME, 1);

	RzPVector *results = rz_pvector_new((RzPVectorFree)rz_test_test_result_info_free);

	RzTestResultInfo *result0 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result0);
	result0->test = rz_pvector_at(&db->tests, 0);
	result0->result = RZ_TEST_RESULT_FAILED;
	result0->proc_out = RZ_NEW0(RzSubprocessOutput);
	result0->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n0\n");
	result0->proc_out->out_len = strlen((char *)result0->proc_out->out);
	result0->proc_out->err = (ut8 *)strdup("");
	result0->proc_out->err_len = strlen((char *)result0->proc_out->err);

	RzTestResultInfo *result1 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result1);
	result1->test = rz_pvector_at(&db->tests, 1);
	result1->result = RZ_TEST_RESULT_FAILED;
	result1->proc_out = RZ_NEW0(RzSubprocessOutput);
	result1->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n1\n");
	result1->proc_out->out_len = strlen((char *)result1->proc_out->out);
	result1->proc_out->err = (ut8 *)strdup("");
	result1->proc_out->err_len = strlen((char *)result1->proc_out->err);

	RzTestResultInfo *result2 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result2);
	result2->test = rz_pvector_at(&db->tests, 2);
	result2->result = RZ_TEST_RESULT_FAILED;
	result2->proc_out = RZ_NEW0(RzSubprocessOutput);
	result2->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n2\n");
	result2->proc_out->out_len = strlen((char *)result2->proc_out->out);
	result2->proc_out->err = (ut8 *)strdup("");
	result2->proc_out->err_len = strlen((char *)result2->proc_out->err);

	RzTestResultInfo *result3 = RZ_NEW0(RzTestResultInfo);
	rz_pvector_push(results, result3);
	result3->test = rz_pvector_at(&db->tests, 3);
	result3->result = RZ_TEST_RESULT_FAILED;
	result3->proc_out = RZ_NEW0(RzSubprocessOutput);
	result3->proc_out->out = (ut8 *)strdup("fixed\nresult\nfor\n3\n");
	result3->proc_out->err = (ut8 *)strdup("");

	char *content = rz_file_slurp(FILENAME, NULL);
	mu_assert("test file", content);

	char *newc = replace_cmd_kv(result0->test->path, content, result0->test->cmd_test->expect.line_begin,
		result0->test->cmd_test->expect.line_end, "EXPECT", (char *)result0->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	newc = replace_cmd_kv(result1->test->path, content, result1->test->cmd_test->expect.line_begin,
		result1->test->cmd_test->expect.line_end, "EXPECT", (char *)result1->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	newc = replace_cmd_kv(result2->test->path, content, result2->test->cmd_test->expect.line_begin,
		result2->test->cmd_test->expect.line_end, "EXPECT", (char *)result2->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	newc = replace_cmd_kv(result3->test->path, content, result3->test->cmd_test->expect.line_begin,
		result3->test->cmd_test->expect.line_end, "EXPECT", (char *)result3->proc_out->out, results);
	mu_assert("fixed", newc);
	free(content);
	content = newc;

	rz_pvector_free(results);

	mu_assert_streq(content,
		"NAME=multiline0\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf /\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"0\n"
		"EOF\n"
		"RUN\n"
		"\n"
		"NAME=singleline0\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"1\n"
		"EOF\n"
		"RUN\n"
		"\n"
		"NAME=multiline1\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"2\n"
		"EOF\n"
		"RUN\n"
		"\n"
		"NAME=singleline1\n"
		"FILE==\n"
		"CMDS=<<EOF\n"
		"rm -rf\n"
		"EOF\n"
		"EXPECT=<<EOF\n"
		"fixed\n"
		"result\n"
		"for\n"
		"3\n"
		"EOF\n"
		"RUN",
		"fixed contents");

	free(content);

	rz_test_test_database_free(db);
	mu_end;
}

bool test_rz_test_check_json_test(void) {
	RzSubprocessOutput out = { 0 };
	out.out = (ut8 *)"{\"a\":1}\n[2,3]\n";
	out.out_len = (int)strlen((const char *)out.out);
	out.err = (ut8 *)"";
	out.ret = 0;
	mu_assert_true(rz_test_check_json_test(&out, NULL), "valid json stream accepted");

	out.out = (ut8 *)"this is not json lol";
	out.out_len = (int)strlen((const char *)out.out);
	mu_assert_false(rz_test_check_json_test(&out, NULL), "invalid json rejected");

	// Embedded NUL bytes in subprocess stdout must be rejected by rz_test_check_json_test().
	ut8 nul_out[] = { '{', '}', '\0', 'x' };
	out.out = nul_out;
	out.out_len = sizeof(nul_out);
	mu_assert_false(rz_test_check_json_test(&out, NULL), "embedded NUL byte rejected");
	mu_end;
}

bool test_rz_test_crlf2lf_buf(void) {
	// CRLF normalization must shrink out_len so rz_test_check_json_test() accepts the output.
	ut8 crlf_json[] = "{\"a\":1}\r\n[2,3]\r\n";
	int len = (int)strlen((const char *)crlf_json);
	rz_test_crlf2lf_buf(crlf_json, &len);
	mu_assert_streq((const char *)crlf_json, "{\"a\":1}\n[2,3]\n", "crlf normalized");
	mu_assert_eq(len, 14, "out_len updated after crlf strip");
	RzSubprocessOutput out = { 0 };
	out.out = crlf_json;
	out.out_len = len;
	out.err = (ut8 *)"";
	out.ret = 0;
	mu_assert_true(rz_test_check_json_test(&out, NULL), "normalized CRLF json accepted");

	// Embedded NUL bytes must be preserved across CRLF normalization and rejected.
	ut8 nul_crlf[] = { '{', '}', '\0', '\r', '\n', 'x', '\0' };
	int nul_len = 6;
	rz_test_crlf2lf_buf(nul_crlf, &nul_len);
	mu_assert_eq(nul_len, 5, "embedded NUL length updated");
	out.out = nul_crlf;
	out.out_len = nul_len;
	mu_assert_false(rz_test_check_json_test(&out, NULL), "embedded NUL still rejected after crlf");

	// Trailing bare CR and edge inputs must not read out of bounds.
	ut8 bare_cr[] = "a\r\r\nb\r";
	int cr_len = (int)strlen((const char *)bare_cr);
	rz_test_crlf2lf_buf(bare_cr, &cr_len);
	mu_assert_streq((const char *)bare_cr, "a\r\nb\r", "bare CR preserved");
	mu_assert_eq(cr_len, 5, "bare CR length");

	int zero = 0;
	mu_assert_null(rz_test_crlf2lf_buf(NULL, &zero), "NULL buffer returns NULL");
	ut8 str_crlf[] = "hello\r\nworld\r\n";
	mu_assert_streq((const char *)rz_test_crlf2lf_buf(str_crlf, NULL), "hello\nworld\n", "NULL len normalizes NUL-terminated string");
	mu_assert_eq(rz_test_crlf2lf_buf(bare_cr, &zero), bare_cr, "zero len returns buf unchanged");
	mu_end;
}

/**
 * \brief Create an empty temporary directory which has a db directory, and files in it.
 */
static char *make_test_root(void) {
	char *path = NULL;
	int fd = rz_file_mkstemp("rz-test-unit", &path);
	if (fd == -1) {
		return NULL;
	}
	close(fd);
	rz_file_rm(path);
	char *db = rz_file_path_join(path, "db");
	const char *kinds[] = { "cmd", "asm", "json" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(kinds); i++) {
		char *dir = rz_file_path_join(db, kinds[i]);
		rz_sys_mkdirp(dir);
		rz_sys_mkdir(dir);
		free(dir);
	}
	free(db);
	return path;
}

static char *write_file(const char *root, const char *name, const char *content) {
	char *path = rz_file_path_join(root, name);
	rz_file_dump(path, (const ut8 *)content, -1, false);
	return path;
}

static void remove_tree(const char *path) {
	if (rz_file_is_directory(path)) {
		RzList *names = rz_sys_dir(path);
		RzListIter *it;
		const char *name;
		rz_list_foreach (names, it, name) {
			if (strcmp(name, ".") && strcmp(name, "..")) {
				char *sub = rz_file_path_join(path, name);
				remove_tree(sub);
				free(sub);
			}
		}
		rz_list_free(names);
	}
	rz_file_rm(path);
}

static void remove_test_root(char *root) {
	remove_tree(root);
	free(root);
}

/// Add a failed result with the given output for each test of the database, in the order of the file.
static RzPVector *failed_results(RzTestDatabase *db, const char *output) {
	RzPVector *results = rz_pvector_new((RzPVectorFree)rz_test_test_result_info_free);
	void **it;
	rz_pvector_foreach (&db->tests, it) {
		RzTestResultInfo *result = RZ_NEW0(RzTestResultInfo);
		result->test = *it;
		result->result = RZ_TEST_RESULT_FAILED;
		result->proc_out = RZ_NEW0(RzSubprocessOutput);
		result->proc_out->out = (ut8 *)strdup(output);
		result->proc_out->err = (ut8 *)strdup("");
		rz_pvector_push(results, result);
	}
	return results;
}

bool test_rz_test_malformed_files(void) {
	char *root = make_test_root();
	mu_assert_notnull(root, "test root");
	// Leaks of the tests before the malformed one are found by the sanitizers.
	char *path = write_file(root, "cmd", "NAME=a\nCMDS=x\nEXPECT=y\nRUN\nNAME\n");
	mu_assert_null(rz_test_load_cmd_test_file(path), "no value");
	free(path);
	path = write_file(root, "cmd", "NAME=a\nCMDS=<<EOF");
	mu_assert_null(rz_test_load_cmd_test_file(path), "file ends before the text");
	free(path);

	RzStrConstPool pool;
	rz_str_constpool_init(&pool);
	path = write_file(root, "asm", "d \"nop\" 90\nd \"nop\" 90 0xzz\n");
	mu_assert_null(rz_test_load_asm_test_file(&pool, path), "invalid offset");
	free(path);
	rz_str_constpool_fini(&pool);
	remove_test_root(root);
	mu_end;
}

bool test_rz_test_load_asm_comment(void) {
	char *root = make_test_root();
	mu_assert_notnull(root, "test root");
	char *path = write_file(root, "x86_32",
		"d \"nop\" 90 # comment\n"
		"d \"nop\" 90  # comment\n"
		"d \"nop\" 90 0x10 # comment\n"
		"d \"nop\" 90 0x10 \n"
		"d \"nop\" 90 0x10 (nop) # comment\n");
	RzStrConstPool pool;
	rz_str_constpool_init(&pool);
	RzPVector *tests = rz_test_load_asm_test_file(&pool, path);
	mu_assert_notnull(tests, "tests");
	mu_assert_eq(rz_pvector_len(tests), 5, "tests count");
	for (size_t i = 0; i < 4; i++) {
		RzAsmTest *test = rz_pvector_at(tests, i);
		mu_assert_null(test->il, "no IL");
		mu_assert_eq(test->offset, i < 2 ? 0 : 0x10, "offset");
	}
	RzAsmTest *test = rz_pvector_at(tests, 4);
	mu_assert_eq(test->offset, 0x10, "offset");
	mu_assert_streq(test->il, "(nop)", "IL without the space before the comment");
	while (!rz_pvector_empty(tests)) {
		rz_test_asm_test_free(rz_pvector_pop(tests));
	}
	rz_pvector_free(tests);
	rz_str_constpool_fini(&pool);
	free(path);
	remove_test_root(root);
	mu_end;
}

bool test_rz_test_invalid_regex(void) {
	mu_assert_false(rz_test_cmp_cmd_output("foo", "", "(["), "invalid regex, nothing expected");
	mu_assert_false(rz_test_cmp_cmd_output("foo", "\n", "(["), "invalid regex, empty line expected");
	mu_assert_false(rz_test_cmp_cmd_output("foo", "foo", "(["), "invalid regex, text expected");
	mu_assert_true(rz_test_cmp_cmd_output("foo", "", "x+"), "nothing matches, nothing expected");
	mu_assert_true(rz_test_cmp_cmd_output("foo\nbar\n", "oo\n", "o+"), "match");
	mu_end;
}

bool test_rz_test_check_cmd_test_nul(void) {
	RzCmdTest test = { .expect.value = "a\n", .expect_err.value = "" };
	RzSubprocessOutput out = { .out = (ut8 *)"a\n\0b", .out_len = 2, .err = (ut8 *)"\0b", .err_len = 0 };
	mu_assert_true(rz_test_check_cmd_test(&out, &test), "no NUL");
	out.out_len = 4;
	mu_assert_false(rz_test_check_cmd_test(&out, &test), "output after a NUL in stdout");
	out.out_len = 2;
	out.err_len = 2;
	mu_assert_false(rz_test_check_cmd_test(&out, &test), "output after a NUL in stderr");
	test.expect_err.value = NULL;
	mu_assert_true(rz_test_check_cmd_test(&out, &test), "stderr is not checked");
	mu_end;
}

#define THREE_TESTS \
	"NAME=0\nCMDS=x\nEXPECT=<<EOF\nold\nEOF\nRUN\n" \
	"NAME=1\nBROKEN=0\nCMDS=x\nEXPECT=<<EOF\nold\nEOF\nRUN\n" \
	"NAME=2\nCMDS=x\nEXPECT=<<EOF\nold\nEOF\nRUN\n"

bool test_rz_test_interact_lines(void) {
	char *root = make_test_root();
	mu_assert_notnull(root, "test root");
	char *path = write_file(root, "cmd", THREE_TESTS);
	RzTestDatabase *db = rz_test_test_database_new();
	mu_assert_true(rz_test_test_database_load(db, path), "load");
	RzPVector *results = failed_results(db, "new\nlonger\n");
	mu_assert_eq(rz_pvector_len(results), 3, "results count");

	mu_assert_true(interact_fix(rz_pvector_at(results, 2), results), "fix the last one");
	interact_break(rz_pvector_at(results, 0), results);
	interact_break(rz_pvector_at(results, 1), results);
	mu_assert_true(interact_fix(rz_pvector_at(results, 0), results), "fix the first one");
	mu_assert_true(interact_fix(rz_pvector_at(results, 1), results), "fix the second one");

	char *content = rz_file_slurp(path, NULL);
	mu_assert_streq_free(content,
		"NAME=0\nCMDS=x\nEXPECT=<<EOF\nnew\nlonger\nEOF\nBROKEN=1\nRUN\n"
		"NAME=1\nBROKEN=1\nCMDS=x\nEXPECT=<<EOF\nnew\nlonger\nEOF\nRUN\n"
		"NAME=2\nCMDS=x\nEXPECT=<<EOF\nnew\nlonger\nEOF\nRUN\n",
		"changed file");
	rz_pvector_free(results);
	rz_test_test_database_free(db);
	free(path);
	remove_test_root(root);
	mu_end;
}

bool test_rz_test_interact_unstorable(void) {
	char *root = make_test_root();
	mu_assert_notnull(root, "test root");
	const char *outputs[] = { "two\nlines", "one\nEOF\ntwo\n", "EOF \n", "crlf\r\n", "cr\r", "<<EOF", "'quoted'" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(outputs); i++) {
		char *path = write_file(root, "cmd", THREE_TESTS);
		RzTestDatabase *db = rz_test_test_database_new();
		mu_assert_true(rz_test_test_database_load(db, path), "load");
		RzPVector *results = failed_results(db, outputs[i]);
		mu_assert_false(interact_fix(rz_pvector_at(results, 0), results), "output can't be expected");
		mu_assert_streq_free(rz_file_slurp(path, NULL), THREE_TESTS, "file is not changed");
		rz_pvector_free(results);
		rz_test_test_database_free(db);
		free(path);
	}

	char *path = write_file(root, "db/asm/x86", "d \"nop\" 90\n");
	RzTestDatabase *db = rz_test_test_database_new();
	mu_assert_true(rz_test_test_database_load(db, path), "load");
	RzAsmTestOutput out = { .disasm = "a \"b\"" };
	RzTestResultInfo result = { .test = rz_pvector_at(&db->tests, 0), .asm_out = &out };
	mu_assert_false(interact_fix(&result, NULL), "disassembly with quotes");
	result.asm_out = NULL;
	result.run_failed = true;
	mu_assert_false(interact_fix(&result, NULL), "rz-asm did not run");
	mu_assert_streq_free(rz_file_slurp(path, NULL), "d \"nop\" 90\n", "file is not changed");
	rz_test_test_database_free(db);
	free(path);
	remove_test_root(root);
	mu_end;
}

/// Run rz_test_main() with \p args after its name, and restore the working directory.
static int run_main(size_t count, const char **args) {
	const char *argv[16] = { "rz-test" };
	for (size_t i = 0; i < count; i++) {
		argv[i + 1] = args[i];
	}
	char *cwd = rz_sys_getdir();
	int ret = rz_test_main(count + 1, argv);
	rz_sys_chdir(cwd);
	free(cwd);
	return ret;
}

#define RUN_MAIN(...) run_main(RZ_ARRAY_SIZE(((const char *[]){ __VA_ARGS__ })), (const char *[]){ __VA_ARGS__ })

bool test_rz_test_main_invalid_count(void) {
	mu_assert_neq(RUN_MAIN("-n", "-s", "foo"), 0, "invalid number of successful tests");
	mu_assert_neq(RUN_MAIN("-n", "-x", "foo"), 0, "invalid number of failed tests");
	mu_end;
}

#if __UNIX__
static void write_tool(const char *root, const char *name, const char *script) {
	char *path = write_file(root, name, script);
	chmod(path, 0755);
	free(path);
}

bool test_rz_test_main(void) {
	char *root = make_test_root();
	mu_assert_notnull(root, "test root");
	const char **tools;
	size_t tools_count;
	rz_test_load_valid_tools(&tools, &tools_count);
	for (size_t i = 0; i < tools_count; i++) {
		write_tool(root, tools[i], "#!/bin/sh\necho out\n");
	}
	free(write_file(root, "db/cmd/ok", "CMDS=x\nEXPECT=<<EOF\nout\nEOF\nRUN\n"));
	free(write_file(root, "db/cmd/bad", "CMDS=x\nEXPECT=bad\nRUN\n"));
	free(write_file(root, "db/json/json", "x\n"));
	free(write_file(root, "db/asm/x86", "d \"out\" 90\n"));

	mu_assert_eq(RUN_MAIN("-r", root, "-C", root, "@cmd/ok"), 0, "success");
	mu_assert_eq(RUN_MAIN("-r", root, "-C", root, "@cmd/bad"), 1, "failure");
	mu_assert_eq(RUN_MAIN("-r", root, "-C", root, "-x", "1", "@cmd/bad"), 0, "expected failure");
	mu_assert_eq(RUN_MAIN("-r", root, "-C", root, "-x", "0", "@cmd/bad"), 1, "no failures expected");
	mu_assert_eq(RUN_MAIN("-r", root, "-C", root, "-s", "0", "@cmd/ok"), 1, "no successes expected");
	mu_assert_eq(RUN_MAIN("-r", root, "-n", "-C", root, "@json"), 0, "category relative to the test root");
	// rz-asm must be the one of the given directory, because the one in PATH prints something else
	mu_assert_eq(RUN_MAIN("-r", root, "-C", root, "@dasm"), 0, "rz-asm of the bin dir");
	char *missing = rz_file_path_join(root, "missing");
	mu_assert_neq(RUN_MAIN("-r", root, "-C", root, "-F", missing, "@fuzz"), 0, "missing fuzz dir");
	free(missing);
	remove_test_root(root);
	mu_end;
}

bool test_rz_test_run_asm_nul(void) {
	char *root = make_test_root();
	mu_assert_notnull(root, "test root");
	RzAsmTest test = { .bits = 32, .disasm = "nop", .bytes = (ut8 *)"\x90", .bytes_size = 1 };
	RzTestRunConfig config = { .bin_path = root, .timeout_ms = UT64_MAX };
	mu_assert_true(rz_subprocess_init(), "subprocess init");
	const struct {
		int mode;
		const char *il;
		const char *script;
		const char *script_nul;
	} cases[] = {
		{ RZ_ASM_TEST_MODE_ASSEMBLE, NULL, "#!/bin/sh\nprintf '90\\n'\n", "#!/bin/sh\nprintf '90\\n\\0ff'\n" },
		{ RZ_ASM_TEST_MODE_DISASSEMBLE, NULL, "#!/bin/sh\nprintf 'nop\\n'\n", "#!/bin/sh\nprintf 'nop\\n\\0ret'\n" },
		{ 0, "(nop)", "#!/bin/sh\nprintf '(nop)\\n'\n", "#!/bin/sh\nprintf '(nop)\\n\\0(bad)'\n" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		test.mode = cases[i].mode;
		test.il = (char *)cases[i].il;
		write_tool(root, "rz-asm", cases[i].script);
		RzAsmTestOutput *out = rz_test_run_asm_test(&config, &test);
		mu_assert_true(rz_test_check_asm_test(out, &test), "no NUL");
		rz_test_asm_test_output_free(out);
		write_tool(root, "rz-asm", cases[i].script_nul);
		out = rz_test_run_asm_test(&config, &test);
		mu_assert_false(rz_test_check_asm_test(out, &test), "output after a NUL");
		rz_test_asm_test_output_free(out);
	}
	rz_subprocess_fini();
	remove_test_root(root);
	mu_end;
}

bool test_rz_test_run_asm_failure(void) {
	RzAsmTest test = { .bits = 32, .disasm = "nop", .bytes = (ut8 *)"\x90", .bytes_size = 1, .il = "(nop)" };
	RzTestRunConfig config = { .timeout_ms = UT64_MAX };
	mu_assert_true(rz_subprocess_init(), "subprocess init");
	struct rlimit old;
	getrlimit(RLIMIT_NOFILE, &old);
	struct rlimit none = { .rlim_cur = 0, .rlim_max = old.rlim_max };
	const int modes[] = { RZ_ASM_TEST_MODE_ASSEMBLE, RZ_ASM_TEST_MODE_DISASSEMBLE, 0 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(modes); i++) {
		test.mode = modes[i];
		setrlimit(RLIMIT_NOFILE, &none);
		RzAsmTestOutput *out = rz_test_run_asm_test(&config, &test);
		setrlimit(RLIMIT_NOFILE, &old);
		mu_assert_null(out, "rz-asm can't be started");
	}
	rz_subprocess_fini();
	mu_end;
}
#endif

int all_tests() {
	mu_run_test(test_rz_test_database_load_cmd);
	mu_run_test(test_rz_test_fix);
	mu_run_test(test_rz_test_check_json_test);
	mu_run_test(test_rz_test_crlf2lf_buf);
	mu_run_test(test_rz_test_malformed_files);
	mu_run_test(test_rz_test_load_asm_comment);
	mu_run_test(test_rz_test_invalid_regex);
	mu_run_test(test_rz_test_check_cmd_test_nul);
	mu_run_test(test_rz_test_interact_lines);
	mu_run_test(test_rz_test_interact_unstorable);
	mu_run_test(test_rz_test_main_invalid_count);
#if __UNIX__
	mu_run_test(test_rz_test_main);
	mu_run_test(test_rz_test_run_asm_nul);
	mu_run_test(test_rz_test_run_asm_failure);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)