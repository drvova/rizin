// SPDX-FileCopyrightText: 2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2026 Maijin <maijin21@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include <rz_util/rz_print.h>
#include "minunit.h"

bool test_rz_cons() {
	// NOTE: not initializing a value here results in UB
	ut8 r = 0, g = 0, b = 0, a = 0;

	rz_cons_rgb_init();

	// all these strdup are for asan/valgrind to have some exact bounds to work with

	char *foo = strdup("___"); // should crash in asan mode
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 0, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// old school
	foo = strdup("\x1b[32mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 127, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("[32mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 127, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("32mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 0, "red color");
	mu_assert_eq(g, 127, "green color");
	mu_assert_eq(b, 0, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// 256
	foo = strdup("\x1b[38;5;213mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 255, "red color");
	mu_assert_eq(g, 135, "green color");
	mu_assert_eq(b, 255, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("[38;5;213mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 255, "red color");
	mu_assert_eq(g, 135, "green color");
	mu_assert_eq(b, 255, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("38;5;213mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 255, "red color");
	mu_assert_eq(g, 135, "green color");
	mu_assert_eq(b, 255, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// 24 bit
	foo = strdup("\x1b[38;2;42;13;37mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 42, "red color");
	mu_assert_eq(g, 13, "green color");
	mu_assert_eq(b, 37, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("[38;2;42;13;37mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 42, "red color");
	mu_assert_eq(g, 13, "green color");
	mu_assert_eq(b, 37, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	foo = strdup("38;2;42;13;37mhello\x1b[0m");
	r = g = b = a = 0;
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);
	mu_assert_eq(r, 42, "red color");
	mu_assert_eq(g, 13, "green color");
	mu_assert_eq(b, 37, "blue color");
	mu_assert_eq(a, 0, "alpha color");

	// no over-read
	foo = strdup("38;2");
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	foo = strdup("38;5");
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	foo = strdup("3");
	rz_cons_rgb_parse(foo, &r, &g, &b, &a);
	free(foo);

	mu_end;
}

bool test_cons_justify(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_reset(cons);
	rz_cons_strcat_justify(cons, "Line1\nLine2", 2, '|');
	const char *buf = rz_cons_get_buffer(cons);
	const char *expected = "  | Line1\nLine2";

	mu_assert_streq(buf, expected, "Justify multiple lines");

	rz_cons_reset(cons);
	rz_cons_strcat_justify(cons, "A", 2, '|');
	buf = rz_cons_get_buffer(cons);
	mu_assert_streq(buf, "A", "Justify single char");

	rz_cons_free(cons);
	mu_end;
}

bool test_cons_at(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_reset(cons);
	rz_cons_strcat_at(cons, "Hello", 2, 0, 10, 1);
	const char *buf = rz_cons_get_buffer(cons);
	mu_assert_true(strstr(buf, "Hello") != NULL, "Buffer contains Hello");
	rz_cons_free(cons);
	mu_end;
}

bool test_cons_misc(void) {
	RzCons *cons = rz_cons_new();

	rz_interrupt_break_push(cons->intr, NULL, NULL);
	mu_assert_false(rz_interrupt_is_breaked(cons->intr), "Not breaked initially");
	rz_interrupt_break_pop(cons->intr);

#if __UNIX__
	// Test UTF-8 detection via environment
	const char *env_vars[] = { "LC_ALL", "LC_CTYPE", "LANG" };
	char *old_envs[3];
	for (int i = 0; i < 3; i++) {
		old_envs[i] = rz_sys_getenv(env_vars[i]);
		rz_sys_setenv(env_vars[i], NULL);
	}

	rz_sys_setenv("LANG", "en_US.UTF-8");
	mu_assert_true(rz_cons_is_utf8(), "UTF-8 detected with LANG=en_US.UTF-8");

	rz_sys_setenv("LANG", "C");
	mu_assert_false(rz_cons_is_utf8(), "UTF-8 NOT detected with LANG=C");

	rz_sys_setenv("LANG", "en_US.UTF-8");
	rz_sys_setenv("LC_ALL", "");
	mu_assert_true(rz_cons_is_utf8(), "empty LC_ALL is like an unset one");

	for (int i = 0; i < 3; i++) {
		rz_sys_setenv(env_vars[i], old_envs[i]);
		free(old_envs[i]);
	}
#endif

	// Interactive check
	mu_assert_false(rz_cons_is_interactive(cons), "Unit tests should not be interactive by default");
	rz_cons_set_interactive(cons, true);
	mu_assert_true(rz_cons_is_interactive(cons), "Manually set interactive to true");
	rz_cons_set_interactive(cons, false);
	mu_assert_false(rz_cons_is_interactive(cons), "Manually set interactive to false");

	rz_cons_free(cons);
	mu_end;
}

bool test_cons_highlight(void) {
	RzCons *cons = rz_cons_new();

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "foo bar");
	rz_cons_highlight(cons, "foo");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[7mfoo\x1b[27m bar", "highlight plain word");

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "foo foo");
	rz_cons_highlight(cons, "foo");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[7mfoo\x1b[27m \x1b[7mfoo\x1b[27m", "highlight all occurrences");

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "\x1b[32mfoo\x1b[0m bar");
	rz_cons_highlight(cons, "foo");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[32m\x1b[7mfoo\x1b[27m bar", "highlight word inside ansi");

	// A buffer with only ansi escapes has no visible text, but the word must
	// still be remembered, otherwise rz_cons_flush calls highlight nothing
	rz_cons_reset(cons);
	rz_cons_strcat(cons, "\x1b[32m\x1b[0m");
	rz_cons_highlight(cons, "bar");
	mu_assert_streq(cons->highlight, "bar", "word recorded for ansi-only buffer");
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[32m\x1b[0m", "ansi-only buffer unchanged");

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "foo bar");
	rz_cons_highlight(cons, "");
	mu_assert_streq(rz_cons_get_buffer(cons), "foo bar", "empty word does not change buffer");
	mu_assert_null(cons->highlight, "empty word clears highlight");

	rz_cons_reset(cons);
	rz_cons_highlight(cons, "foo");
	mu_assert_null(rz_cons_get_buffer(cons), "empty buffer stays empty");

	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_last_filtered(void) {
	static const struct {
		const char *input;
		const char *filter;
		const char *expected;
	} cases[] = {
		{ "one keep\nzero drop\ntwo keep\n", "keep", "one keep\ntwo keep\n" },
		{ "one keep\nzero drop\ntwo keep\n", "[0]", "one\nzero\ntwo\n" },
		{ "one\ntwo\nthree\n", ":1", "two\n" },
		{ "{\"value\":42}\n", "{.value}", "42\n" },
		{ "one\ntwo\n", "missing", NULL },
	};
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_cons_println(cons, "previous");
		rz_cons_flush(cons);
		rz_cons_print(cons, cases[i].input);
		rz_cons_grep_process(cons, rz_str_dup(cases[i].filter));
		rz_cons_flush(cons);
		rz_cons_last(cons);
		mu_assert_streq(rz_cons_get_buffer(cons), cases[i].expected, "replay filtered output");
		rz_cons_reset(cons);
	}

	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_last_capture(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);

	rz_cons_last(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "no output to replay initially");
	rz_cons_println(cons, "one keep\nzero drop\ntwo keep");
	rz_cons_flush(cons);
	rz_cons_last(cons);
	rz_cons_grep_process(cons, rz_str_dup("keep"));
	rz_cons_flush(cons);
	rz_cons_last(cons);
	rz_cons_grep_process(cons, rz_str_dup("two"));
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two keep\n", "successive filters replace saved output");
	rz_cons_flush(cons);
	rz_cons_flush(cons);

	rz_cons_push(cons);
	rz_cons_last(cons);
	rz_cons_grep_process(cons, rz_str_dup("[0]"));
	rz_cons_flush(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two keep\n", "nested flush is deferred");
	rz_cons_filter(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two\n", "nested capture can filter saved output");
	rz_cons_pop(cons);
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two keep\n", "capture and empty flush preserve saved output");
	rz_cons_reset(cons);
	rz_cons_println(cons, "replacement");
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "replacement\n", "capture does not suppress the next snapshot");
	rz_cons_reset(cons);

	cons->context->lastEnabled = false;
	rz_cons_println(cons, "not saved");
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "disabled cache cannot be replayed");
	cons->context->lastEnabled = true;
	rz_cons_last(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "replacement\n", "disabled cache preserves saved output");
	rz_cons_reset(cons);

	const char binary[] = { 'a', '\0', 'b', '\n' };
	rz_cons_memcat(cons, binary, sizeof(binary));
	rz_cons_flush(cons);
	rz_cons_last(cons);
	mu_assert_eq(rz_cons_get_buffer_len(cons), sizeof(binary), "replay preserves binary length");
	mu_assert_memeq((const ut8 *)rz_cons_get_buffer(cons), (const ut8 *)binary, sizeof(binary), "replay preserves binary output");

	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_last_sizes(void) {
	// Same, shorter and longer than the saved output, each checked by ASan
	static const char *outputs[] = { "abc\n", "xyz\n", "q\n", "longer\n" };
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);

	for (size_t i = 0; i < RZ_ARRAY_SIZE(outputs); i++) {
		rz_cons_print(cons, outputs[i]);
		rz_cons_flush(cons);
		rz_cons_last(cons);
		mu_assert_eq(rz_cons_get_buffer_len(cons), strlen(outputs[i]), "replay has the length of the output");
		mu_assert_streq(rz_cons_get_buffer(cons), outputs[i], "replay has the output");
		rz_cons_reset(cons);
	}

	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

// A redraw starts with RZ_CONS_CLEAR_SCREEN, whose carriage return takes no
// column: a line as wide as the console stays whole, a wider one keeps as many
// columns as a line without it.
static bool test_cons_visual_write_carriage_return(void) {
#define CLEAR Color_RESET RZ_CONS_CLEAR_SCREEN "\x1b[0;0H"
	// The line that fits is written twice, as every line homing the cursor;
	// the wider one is cut after 10 columns, as the line without the clear.
	static const char expect[] = CLEAR "0123456789" CLEAR "0123456789"
					   "\n" CLEAR "0123456789" RZ_CONS_CLEAR_FROM_CURSOR_TO_END Color_RESET
					   "\nabcdefghij" RZ_CONS_CLEAR_FROM_CURSOR_TO_END Color_RESET;
	char screen[] = CLEAR "0123456789\n" CLEAR "0123456789AB\nabcdefghijXY\n";
#undef CLEAR
	char *name = NULL;
	int fd = rz_file_mkstemp("rzcons", &name);
	mu_assert_neq((ut64)fd, (ut64)-1, "temporary output");
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "create console");
	cons->fdout = fd;
	cons->columns = 10;
	cons->rows = 3;
	cons->blankline = false;
	cons->break_lines = false;
	rz_cons_visual_write(cons, screen);
	cons->fdout = 1;
	close(fd);
	size_t size = 0;
	char *out = rz_file_slurp(name, &size);
	rz_file_rm(name);
	free(name);
	mu_assert_notnull(out, "read output");
	mu_assert_eq(size, sizeof(expect) - 1, "length of the output");
	mu_assert_memeq((const ut8 *)out, (const ut8 *)expect, size, "columns of the lines");
	free(out);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_print_is_interrupted(void) {
	RzCons *cons = rz_cons_new();
	mu_assert_notnull(cons, "console");
	mu_assert_false(rz_print_is_interrupted(), "without an interrupt");
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "interrupt");
	cons->intr = intr;
	mu_assert_false(rz_print_is_interrupted(), "not interrupted");
	rz_interrupt_raise(intr);
	mu_assert_true(rz_print_is_interrupted(), "interrupted");
	rz_cons_free(cons);
	mu_assert_false(rz_print_is_interrupted(), "after the console was freed");
	rz_interrupt_free(intr);
	mu_end;
}

static bool test_cons_justify_lines(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_strcat_justify(cons, "a\nb\n\nc\n", 1, 0);
	mu_assert_streq(rz_cons_get_buffer(cons), " a\n b\n \n c\n", "every line once");
	mu_assert_eq(rz_cons_get_buffer_len(cons), 11, "no NUL at the end");
	rz_cons_column(cons, 1);
	mu_assert_streq(rz_cons_get_buffer(cons), "  a\n  b\n  \n  c\n\x1b[0;0H", "justify the output");
	rz_cons_reset(cons);
	rz_cons_column(cons, 1);
	mu_assert_streq(rz_cons_get_buffer(cons), "\x1b[0;0H", "justify no output");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_at_lines(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_strcat_at(cons, "Hello\nabcdef\nx\ny", 2, 1, 5, 3);
	mu_assert_streq(rz_cons_get_buffer(cons),
		RZ_CONS_CURSOR_SAVE "\x1b[1;2HHello" Color_RESET "\x1b[2;2Habcde" Color_RESET "\x1b[3;2Hx" Color_RESET Color_RESET RZ_CONS_CURSOR_RESTORE,
		"lines are cropped to the width and the height");
	rz_cons_reset(cons);
	rz_cons_strcat_at(cons, "1\n2\n3\n4", 0, 0, 1, 4);
	mu_assert_notnull(strstr(rz_cons_get_buffer(cons), "\x1b[3;0H4"), "more lines than columns");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_stack(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_pop(cons); // nothing to restore
	rz_cons_strcat(cons, "one\ntwo\n");
	rz_cons_grep_process(cons, rz_str_dup(":1"));
	rz_cons_push(cons);
	mu_assert_null(rz_cons_get_buffer(cons), "empty output in the new level");
	rz_cons_strcat(cons, "inner\n");
	rz_cons_pop(cons);
	mu_assert_notnull(cons->context->grep.str, "restored filter");
	rz_cons_filter(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "two\n", "the restored filter works");
	rz_cons_push(cons);
	rz_cons_strcat(cons, "not restored");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_free_contexts(void) {
	// what both contexts own is freed, which is checked by LSan
	RzCons *cons = rz_cons_new();
	rz_cons_strcat(cons, "default");
	RzConsContext *context = rz_cons_context_new(cons->context);
	mu_assert_notnull(context, "context");
	rz_cons_context_load(cons, context);
	mu_assert_false(rz_cons_context_is_main(cons), "other context");
	rz_cons_strcat(cons, "other");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_reset_sorted(void) {
	// the lines of the filter are freed, which is checked by LSan
	RzCons *cons = rz_cons_new();
	RzConsGrep *grep = &cons->context->grep;
	grep->sorted_lines = rz_list_newf(free);
	grep->unsorted_lines = rz_list_newf(free);
	rz_list_append(grep->sorted_lines, rz_str_dup("foo"));
	rz_list_append(grep->unsorted_lines, rz_str_dup("bar"));
	rz_cons_reset(cons);
	mu_assert_null(grep->sorted_lines, "no sorted lines after a reset");
	mu_assert_null(grep->unsorted_lines, "no other lines after a reset");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_printf_error(void) {
	const wchar_t invalid[] = { 0x7fffffff, 0 };
	RzCons *cons = rz_cons_new();
	rz_cons_strcat(cons, "x");
	rz_cons_printf(cons, "%ls", invalid);
	mu_assert_eq(rz_cons_get_buffer_len(cons), 1, "a failure keeps the output");
	rz_cons_printf(cons, "%s%d", "yz", 1);
	mu_assert_streq(rz_cons_get_buffer(cons), "xyz1", "append after a failure");
	char *large = rz_str_repeat("0123456789", 10000);
	rz_cons_printf(cons, "<%s>", large);
	mu_assert_eq(rz_cons_get_buffer_len(cons), 4 + 2 + 100000, "output larger than the buffer");
	mu_assert_streq(rz_cons_get_buffer(cons) + 4 + 100000, "9>", "end of the large output");
	free(large);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_too_long(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_strcat(cons, "x");
	// more than an output can have, which must not change it
	rz_cons_memset(cons, 'a', INT_MAX);
	rz_cons_memset(cons, 'a', INT_MAX - 1);
	rz_cons_memset(cons, 'a', INT_MAX - 32768);
	mu_assert_streq(rz_cons_get_buffer(cons), "x", "output after a failure");
	rz_cons_memset(cons, '\xe4', 2);
	mu_assert_streq(rz_cons_get_buffer(cons), "x\xe4\xe4", "append after a failure");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_no_output(void) {
	RzCons *cons = rz_cons_new();
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);
	cons->rows = cons->columns = 2;
	mu_assert_null(cons->context->buffer, "no buffer yet");
	rz_cons_get_column(cons);
	rz_cons_visual_flush(cons);
	rz_cons_set_interactive(cons, true);
	cons->linesleep = 1;
	rz_cons_flush(cons);
	fclose(sink);
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_echo_lines(void) {
	RzCons *cons = rz_cons_new();
	rz_cons_echo(cons, NULL);
	mu_assert_null(rz_cons_get_buffer(cons), "no messages");
	rz_cons_echo(cons, "a");
	rz_cons_echo(cons, "b");
	rz_cons_echo(cons, "c");
	mu_assert_null(rz_cons_get_buffer(cons), "messages are collected");
	rz_cons_echo(cons, NULL);
	mu_assert_streq(rz_cons_get_buffer(cons), "a\nb\nc\n", "one message per line");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_cursor_position(void) {
	RzCons *cons = rz_cons_new();
	int row = -1;
	mu_assert_eq(rz_cons_get_cursor(cons, &row), 0, "column without output");
	mu_assert_eq(row, 0, "row without output");
	rz_cons_strcat(cons, "abc\nd\x1b[31me");
	mu_assert_eq(rz_cons_get_cursor(cons, &row), 2, "column");
	mu_assert_eq(row, 1, "row");
	rz_cons_strcat(cons, "f\n");
	mu_assert_eq(rz_cons_get_cursor(cons, &row), 0, "column after a newline");
	mu_assert_eq(row, 2, "row after a newline");
	rz_cons_drop(cons, 1);
	rz_cons_get_cursor(cons, &row);
	mu_assert_eq(row, 1, "row after the newline was dropped");
	rz_cons_free(cons);

	// fill the buffer completely, an escape sequence at its end must not be read further
	cons = rz_cons_new();
	rz_cons_strcat(cons, "a");
	size_t room = cons->context->buffer_sz - cons->context->buffer_len - 1;
	char *fill = rz_str_repeat("x", room);
	strcpy(fill + room - 2, "\x1b]");
	rz_cons_strcat(cons, fill);
	free(fill);
	mu_assert_eq(cons->context->buffer_len + 1, cons->context->buffer_sz, "full buffer");
	rz_cons_get_cursor(cons, &row);
	mu_assert_eq(row, 0, "row in a full buffer");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_lastline_chop(void) {
	static const struct {
		const char *output;
		const char *line;
		int visible;
	} cases[] = {
		{ "", "", 0 },
		{ "abc", "abc", 3 },
		{ "\nabc", "abc", 3 },
		{ "a\nb\n", "", 0 },
		{ "a\n\x1b[31mb\xc3\xa4\x1b[0m", "\x1b[31mb\xc3\xa4\x1b[0m", 2 },
		{ "\x1b[31mabc", "\x1b[31mabc", 3 },
	};
	RzCons *cons = rz_cons_new();
	rz_cons_strcat(cons, "allocate the buffer");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_cons_reset(cons);
		rz_cons_strcat(cons, cases[i].output);
		int len = -1;
		mu_assert_streq(rz_cons_lastline(cons, &len), cases[i].line, "last line");
		mu_assert_eq(len, strlen(cases[i].line), "length in bytes");
		mu_assert_streq(rz_cons_lastline_utf8_ansi_len(cons, &len), cases[i].line, "last line");
		mu_assert_eq(len, cases[i].visible, "visible length");
	}

	rz_cons_reset(cons);
	rz_cons_strcat(cons, "abc \n\n");
	rz_cons_drop(cons, 1);
	mu_assert_streq(rz_cons_get_buffer(cons), "abc \n", "dropped newline");
	rz_cons_chop(cons);
	mu_assert_streq(rz_cons_get_buffer(cons), "abc", "chopped whitespace");
	int len = -1;
	mu_assert_streq(rz_cons_lastline(cons, &len), "abc", "last line after a chop");
	mu_assert_eq(len, 3, "length after a chop");
	mu_assert_false(rz_cons_drop(cons, 4), "drop more than there is");
	mu_assert_null(rz_cons_get_buffer(cons), "nothing remains");
	rz_cons_free(cons);
	mu_end;
}

static bool test_cons_bind_breakword(void) {
	RzCons *cons = rz_cons_new();
	RzInterrupt *intr = rz_interrupt_new();
	RzConsBind bind = { 0 };
	rz_cons_bind(&bind);
	mu_assert_false(bind.is_breaked(cons), "no interrupt");
	cons->intr = intr;
	mu_assert_false(bind.is_breaked(cons), "not interrupted");
	rz_cons_breakword(cons, "stop");
	rz_cons_breakword(cons, cons->break_word);
	mu_assert_streq(cons->break_word, "stop", "the word can be set again");
	rz_cons_strcat(cons, "go on");
	mu_assert_false(bind.is_breaked(cons), "other output");
	rz_cons_strcat(cons, "do stop now");
	mu_assert_true(bind.is_breaked(cons), "interrupted by the word");

	// the last output is replaced by the flush, while it is searched for the word
	FILE *sink = rz_sys_fopen(RZ_SYS_DEVNULL, "w");
	mu_assert_notnull(sink, "open output sink");
	cons->fdout = fileno(sink);
	rz_cons_flush(cons);
	intr->is_breaked = false;
	cons->flush = true;
	rz_cons_last(cons);
	cons->flush = false;
	fclose(sink);
	mu_assert_true(bind.is_breaked(cons), "interrupted by the last output");

	rz_cons_breakword(cons, NULL);
	mu_assert_null(cons->break_word, "no word");
	rz_cons_free(cons);
	rz_interrupt_free(intr);
	mu_end;
}

/// The Odin version of the library in librz/cons/odin/abi.odin checks the same values.
/// They are the ones of 64-bit Linux, where the terminal state has 60 bytes.
bool test_cons_layout(void) {
	if (sizeof(void *) != 8) {
		mu_end;
	}
#if __linux__
	mu_assert_eq(rz_offsetof(RzConsGrep, str), 648, "RzConsGrep.str");
	mu_assert_eq(rz_offsetof(RzConsGrep, json_path), 680, "RzConsGrep.json_path");
	mu_assert_eq(rz_offsetof(RzConsGrep, tokens), 716, "RzConsGrep.tokens");
	mu_assert_eq(rz_offsetof(RzConsGrep, sorted_lines), 1008, "RzConsGrep.sorted_lines");
	mu_assert_eq(sizeof(RzConsGrep), 1024, "RzConsGrep");
	mu_assert_eq(sizeof(RzColor), 9, "RzColor");
	mu_assert_eq(sizeof(RzConsPalette), 675, "RzConsPalette");
	mu_assert_eq(rz_offsetof(RzConsPrintablePalette, rainbow), 608, "RzConsPrintablePalette.rainbow");
	mu_assert_eq(sizeof(RzConsPrintablePalette), 624, "RzConsPrintablePalette");
	mu_assert_eq(rz_offsetof(RzConsCanvas, b), 16, "RzConsCanvas.b");
	mu_assert_eq(rz_offsetof(RzConsCanvas, attrs), 48, "RzConsCanvas.attrs");
	mu_assert_eq(rz_offsetof(RzConsCanvas, cons), 80, "RzConsCanvas.cons");
	mu_assert_eq(sizeof(RzConsCanvas), 88, "RzConsCanvas");
	mu_assert_eq(sizeof(RzCanvasLineStyle), 12, "RzCanvasLineStyle");
	mu_assert_eq(sizeof(RzConsBind), 48, "RzConsBind");
	mu_assert_eq(sizeof(RzConsInputContext), 24, "RzConsInputContext");
	mu_assert_eq(rz_offsetof(RzConsContext, cons_stack), 1024, "RzConsContext.cons_stack");
	mu_assert_eq(rz_offsetof(RzConsContext, buffer), 1032, "RzConsContext.buffer");
	mu_assert_eq(rz_offsetof(RzConsContext, intr), 1056, "RzConsContext.intr");
	mu_assert_eq(rz_offsetof(RzConsContext, log_callback), 1072, "RzConsContext.log_callback");
	mu_assert_eq(rz_offsetof(RzConsContext, lastEnabled), 1092, "RzConsContext.lastEnabled");
	mu_assert_eq(rz_offsetof(RzConsContext, color_mode), 1100, "RzConsContext.color_mode");
	mu_assert_eq(rz_offsetof(RzConsContext, cpal), 1104, "RzConsContext.cpal");
	mu_assert_eq(rz_offsetof(RzConsContext, pal), 1784, "RzConsContext.pal");
	mu_assert_eq(rz_offsetof(RzConsContext, rowcol_calc_start), 2416, "RzConsContext.rowcol_calc_start");
	mu_assert_eq(sizeof(RzConsContext), 2424, "RzConsContext");
	mu_assert_eq(rz_offsetof(RzCons, default_context), 8, "RzCons.default_context");
	mu_assert_eq(rz_offsetof(RzCons, input), 2432, "RzCons.input");
	mu_assert_eq(rz_offsetof(RzCons, lines), 2444, "RzCons.lines");
	mu_assert_eq(rz_offsetof(RzCons, fdin), 2480, "RzCons.fdin");
	mu_assert_eq(rz_offsetof(RzCons, teefile), 2496, "RzCons.teefile");
	mu_assert_eq(rz_offsetof(RzCons, mouse_event), 2536, "RzCons.mouse_event");
	mu_assert_eq(rz_offsetof(RzCons, user), 2576, "RzCons.user");
	mu_assert_eq(rz_offsetof(RzCons, oldraw), 2584, "RzCons.oldraw");
	mu_assert_eq(rz_offsetof(RzCons, term_raw), 2588, "RzCons.term_raw");
	mu_assert_eq(rz_offsetof(RzCons, term_buf), 2648, "RzCons.term_buf");
	mu_assert_eq(rz_offsetof(RzCons, num), 2712, "RzCons.num");
	mu_assert_eq(rz_offsetof(RzCons, null), 2748, "RzCons.null");
	mu_assert_eq(rz_offsetof(RzCons, line), 2760, "RzCons.line");
	mu_assert_eq(rz_offsetof(RzCons, vtmode), 2780, "RzCons.vtmode");
	mu_assert_eq(rz_offsetof(RzCons, break_word), 2800, "RzCons.break_word");
	mu_assert_eq(rz_offsetof(RzCons, rgbstr), 2824, "RzCons.rgbstr");
	mu_assert_eq(rz_offsetof(RzCons, click_x), 2836, "RzCons.click_x");
	mu_assert_eq(rz_offsetof(RzCons, intr), 2856, "RzCons.intr");
	mu_assert_eq(sizeof(RzCons), 2864, "RzCons");
	mu_assert_eq(rz_offsetof(RzHistogramOptions, cols), 8, "RzHistogramOptions.cols");
	mu_assert_eq(rz_offsetof(RzHistogramOptions, value_scale), 56, "RzHistogramOptions.value_scale");
	mu_assert_eq(rz_offsetof(RzHistogramOptions, pal), 80, "RzHistogramOptions.pal");
	mu_assert_eq(sizeof(RzHistogramOptions), 88, "RzHistogramOptions");
	mu_assert_eq(rz_offsetof(RzBarOptions, curpos), 24, "RzBarOptions.curpos");
	mu_assert_eq(sizeof(RzBarOptions), 40, "RzBarOptions");
	mu_assert_eq(rz_offsetof(RzHistogramInteractive, blocksize), 16, "RzHistogramInteractive.blocksize");
	mu_assert_eq(rz_offsetof(RzHistogramInteractive, cursor_bytes), 48, "RzHistogramInteractive.cursor_bytes");
	mu_assert_eq(rz_offsetof(RzHistogramInteractive, opts), 64, "RzHistogramInteractive.opts");
	mu_assert_eq(sizeof(RzHistogramInteractive), 72, "RzHistogramInteractive");
	mu_assert_eq(sizeof(RzSelWidget), 32, "RzSelWidget");
	mu_assert_eq(rz_offsetof(RzLineHistory, top), 24, "RzLineHistory.top");
	mu_assert_eq(sizeof(RzLineHistory), 40, "RzLineHistory");
	mu_assert_eq(sizeof(RzLineBuffer), 4104, "RzLineBuffer");
	mu_assert_eq(sizeof(RzLineHud), 16, "RzLineHud");
	mu_assert_eq(rz_offsetof(RzLineCompletion, args), 24, "RzLineCompletion.args");
	mu_assert_eq(sizeof(RzLineCompletion), 96, "RzLineCompletion");
	mu_assert_eq(rz_offsetof(RzLineNSCompletionResult, start), 64, "RzLineNSCompletionResult.start");
	mu_assert_eq(sizeof(RzLineNSCompletionResult), 88, "RzLineNSCompletionResult");
	mu_assert_eq(sizeof(RzLineNSCompletion), 16, "RzLineNSCompletion");
	mu_assert_eq(rz_offsetof(RzLine, ns_completion), 104, "RzLine.ns_completion");
	mu_assert_eq(rz_offsetof(RzLine, buffer), 120, "RzLine.buffer");
	mu_assert_eq(rz_offsetof(RzLine, history), 4224, "RzLine.history");
	mu_assert_eq(rz_offsetof(RzLine, undo_vec), 4264, "RzLine.undo_vec");
	mu_assert_eq(rz_offsetof(RzLine, prompt), 4328, "RzLine.prompt");
	mu_assert_eq(rz_offsetof(RzLine, kill_ring_ptr), 4344, "RzLine.kill_ring_ptr");
	mu_assert_eq(rz_offsetof(RzLine, clipboard), 4360, "RzLine.clipboard");
	mu_assert_eq(rz_offsetof(RzLine, contents), 4400, "RzLine.contents");
	mu_assert_eq(rz_offsetof(RzLine, vi_mode), 4412, "RzLine.vi_mode");
	mu_assert_eq(rz_offsetof(RzLine, hud), 4432, "RzLine.hud");
	mu_assert_eq(rz_offsetof(RzLine, vtmode), 4456, "RzLine.vtmode");
	mu_assert_eq(sizeof(RzLine), 4464, "RzLine");
#endif
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_cons);
	mu_run_test(test_cons_layout);
	mu_run_test(test_cons_justify);
	mu_run_test(test_cons_at);
	mu_run_test(test_cons_misc);
	mu_run_test(test_cons_highlight);
	mu_run_test(test_cons_last_filtered);
	mu_run_test(test_cons_last_capture);
	mu_run_test(test_cons_last_sizes);
	mu_run_test(test_cons_visual_write_carriage_return);
	mu_run_test(test_cons_print_is_interrupted);
	mu_run_test(test_cons_justify_lines);
	mu_run_test(test_cons_at_lines);
	mu_run_test(test_cons_stack);
	mu_run_test(test_cons_free_contexts);
	mu_run_test(test_cons_reset_sorted);
	mu_run_test(test_cons_printf_error);
	mu_run_test(test_cons_too_long);
	mu_run_test(test_cons_no_output);
	mu_run_test(test_cons_echo_lines);
	mu_run_test(test_cons_cursor_position);
	mu_run_test(test_cons_lastline_chop);
	mu_run_test(test_cons_bind_breakword);
	return tests_passed != tests_run;
}

mu_main(all_tests)
