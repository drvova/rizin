// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

static char *write_file(const char *content) {
	char *path = NULL;
	int fd = rz_file_mkstemp("syscmd", &path);
	if (fd == -1) {
		return NULL;
	}
	close(fd);
	if (!rz_file_dump(path, (const ut8 *)content, strlen(content), false)) {
		rz_file_rm(path);
		RZ_FREE(path);
	}
	return path;
}

static bool test_sort(void) {
	mu_assert_null(rz_syscmd_sort_str(NULL), "NULL");
	mu_assert_null(rz_syscmd_sort_str(""), "empty");
	mu_assert_streq_free(rz_syscmd_sort_str("b\na\n"), "a\nb\n", "terminated lines");
	mu_assert_streq_free(rz_syscmd_sort_str("b\na"), "a\nb\n", "unterminated last line");
	mu_assert_streq_free(rz_syscmd_sort_str("a"), "a\n", "single unterminated line");
	mu_assert_streq_free(rz_syscmd_sort_str("\n"), "\n", "only a newline");

	int length = -1;
	char *sorted = rz_syscmd_sort_pipe("3\n1\n2", &length);
	mu_assert_streq_free(sorted, "1\n2\n3\n", "pipe");
	mu_assert_eq(length, 6, "length");
	length = -1;
	mu_assert_null(rz_syscmd_sort_pipe("", &length), "empty pipe");
	mu_assert_eq(length, -1, "length is not changed");
	mu_end;
}

static bool test_uniq(void) {
	mu_assert_null(rz_syscmd_uniq_str(NULL), "NULL");
	mu_assert_null(rz_syscmd_uniq_str(""), "empty");
	mu_assert_streq_free(rz_syscmd_uniq_str("b\na\nb\n"), "b\na\n", "terminated lines");
	mu_assert_streq_free(rz_syscmd_uniq_str("b\nb\na"), "b\na\n", "unterminated last line");
	mu_assert_streq_free(rz_syscmd_uniq_str("a\n\nb\n"), "a\n\nb\n", "empty line in between");
	mu_assert_streq_free(rz_syscmd_uniq_str("a"), "a\n", "single unterminated line");

	int length = -1;
	char *unique = rz_syscmd_uniq_pipe("1\n1\n2", &length);
	mu_assert_streq_free(unique, "1\n2\n", "pipe");
	mu_assert_eq(length, 4, "length");
	mu_end;
}

static bool test_files(void) {
	char *path = write_file("c\na\nb\na\n");
	mu_assert_notnull(path, "temporary file");
	char *command = rz_str_newf("command  %s ", path);
	mu_assert_streq_free(rz_syscmd_cat(path), "c\na\nb\na\n", "cat");
	mu_assert_streq_free(rz_syscmd_cat(command), "c\na\nb\na\n", "cat with command");
	mu_assert_streq_free(rz_syscmd_sort(command), "a\na\nb\nc\n", "sort");
	mu_assert_streq_free(rz_syscmd_uniq(command), "c\na\nb\n", "uniq");
	char *head = rz_syscmd_head(command, 2);
	mu_assert_notnull(head, "head");
	mu_assert_true(rz_str_startswith(head, "c\na"), "head");
	free(head);
	char *tail = rz_syscmd_tail(command, 2);
	mu_assert_notnull(tail, "tail");
	mu_assert_true(rz_str_startswith(tail, "b\na"), "tail");
	free(tail);
	rz_file_rm(path);

	mu_assert_null(rz_syscmd_cat(path), "missing file");
	mu_assert_null(rz_syscmd_sort(path), "missing file");
	mu_assert_null(rz_syscmd_uniq(path), "missing file");
	mu_assert_null(rz_syscmd_head(path, 2), "missing file");
	mu_assert_null(rz_syscmd_tail(path, 2), "missing file");
	mu_assert_null(rz_syscmd_cat("cat "), "no file");
	free(command);
	free(path);
	mu_end;
}

static bool test_join(void) {
	char *a = write_file("a first line of the file\nb 2\nc\nd 4\n");
	char *b = write_file("a another line of the other file\na 5\nab 6\nd\n");
	mu_assert_notnull(a, "temporary file");
	mu_assert_notnull(b, "temporary file");
	mu_assert_streq_free(rz_syscmd_join(a, b),
		"a first line of the file another line of the other file\n"
		"a first line of the file 5\n"
		"d 4 \n",
		"joined lines");
	rz_file_rm(b);
	mu_assert_null(rz_syscmd_join(a, b), "missing second file");
	mu_assert_null(rz_syscmd_join(b, a), "missing first file");
	mu_assert_null(rz_syscmd_join(b, b), "missing files");
	mu_assert_null(rz_syscmd_join("join ", a), "no file");
	rz_file_rm(a);
	free(a);
	free(b);
	mu_end;
}

static size_t log_count;

static void log_callback(const char *output, const char *funcname, const char *filename,
	ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	log_count++;
}

static bool test_mkdir(void) {
	const char *usage = "Usage: mkdir [-p] [directory]\n";
	rz_log_set_level(RZ_LOGLVL_WARN);
	rz_log_add_callback(log_callback);
	mu_assert_streq_free(rz_syscmd_mkdir("mkdir"), usage, "no arguments");
	rz_log_del_callback(log_callback);
	mu_assert_eq(log_count, 0, "no failed assertion");
	mu_assert_streq_free(rz_syscmd_mkdir("mkdir  -p"), usage, "no directory");

	char *path = write_file("");
	mu_assert_notnull(path, "temporary file");
	char *command = rz_str_newf("mkdir %s/sub", path);
	char *expected = rz_str_newf("Cannot create \"%s/sub\"\n", path);
	char *result = rz_syscmd_mkdir(command);
	mu_assert_streq(result, expected, "parent is a file");
	free(result);
	free(expected);
	free(command);

	rz_file_rm(path);
	command = rz_str_newf("mkdir -p %s/sub ", path);
	mu_assert_null(rz_syscmd_mkdir(command), "create");
	mu_assert_null(rz_syscmd_mkdir(command), "exists already");
	free(command);
	char *sub = rz_str_newf("%s/sub", path);
	mu_assert_true(rz_file_is_directory(sub), "directory");
	rz_file_rm(sub);
	rz_file_rm(path);
	free(sub);
	free(path);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_sort);
	mu_run_test(test_uniq);
	mu_run_test(test_files);
	mu_run_test(test_join);
	mu_run_test(test_mkdir);
	return tests_passed != tests_run;
}

mu_main(all_tests)
