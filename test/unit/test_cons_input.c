// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_cons.h>
#include "minunit.h"

#if __UNIX__
#include <signal.h>

#define TEST_TIMEOUT 20 // seconds, for input that is read forever

typedef struct {
	RzCons *cons;
	int saved[2]; ///< stdin and stdout of the test
	int output; ///< what the console prints
} Fixture;

/// Replaces the input by \p len bytes followed by an EOF, and the output by a file.
static void fixture_init(Fixture *f, const char *input, size_t len) {
	fflush(stdout);
	int fds[2];
	f->saved[0] = dup(STDIN_FILENO);
	f->saved[1] = dup(STDOUT_FILENO);
	if (!pipe(fds)) {
		if (write(fds[1], input, len) != len) {
			perror("write");
		}
		close(fds[1]);
		dup2(fds[0], STDIN_FILENO);
		close(fds[0]);
	}
	FILE *file = tmpfile();
	f->output = file ? dup(fileno(file)) : -1;
	if (file) {
		fclose(file);
	}
	dup2(f->output, STDOUT_FILENO);
	f->cons = rz_cons_new();
	alarm(TEST_TIMEOUT);
}

static void restore(int saved, int fd) {
	if (saved < 0) {
		close(fd);
		return;
	}
	dup2(saved, fd);
	close(saved);
}

/// Returns the output, which has to be freed.
static char *fixture_fini(Fixture *f) {
	alarm(0);
	rz_cons_free(f->cons);
	fflush(stdout);
	restore(f->saved[0], STDIN_FILENO);
	restore(f->saved[1], STDOUT_FILENO);
	off_t size = lseek(f->output, 0, SEEK_END);
	char *text = calloc(1, size + 1);
	if (text && pread(f->output, text, size, 0) != size) {
		perror("pread");
	}
	close(f->output);
	return text;
}

static bool test_keys(void) {
	static const struct {
		const char *input;
		int key;
	} cases[] = {
		{ "", -1 },
		{ "x", 'x' },
		{ "\x0e", 'j' },
		{ "\x1b\x1b", 'q' },
		{ "\x1b", -1 },
		{ "\x1bOA", 'k' },
		{ "\x1bOP", 0xf1 },
		{ "\x1b[A", 'k' },
		{ "\x1b[5~", 'K' },
		{ "\x1b[15~", RZ_CONS_KEY_F5 },
		{ "\x1b[24~", RZ_CONS_KEY_F12 },
		{ "\x1b[1;2C", 'L' },
		{ "\x1b[96;1;1M", 'k' },
		{ "\x1b[97;1;1M", 'j' },
		{ "\x1b[<64;1;1M", 'k' },
		{ "\x1b[<2;1;1M", INT8_MAX },
		{ "\x1b[<2;1;1m", -INT8_MAX },
		// sequences which end too early
		{ "\x1b[<0;1", -1 },
		{ "\x1b[96", -1 },
		{ "\x1b[32;1;2Mx\x1b[", 0 },
		// longer than the buffer for a number
		{ "\x1b[<0123456789012345678901234567890;1;1M", 0 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		Fixture f;
		fixture_init(&f, cases[i].input, strlen(cases[i].input));
		int key = rz_cons_arrow_to_hjkl(f.cons, rz_cons_readchar(f.cons));
		free(fixture_fini(&f));
		mu_assert_eq(key, cases[i].key, cases[i].input + 1);
	}
	mu_end;
}

static bool test_click(void) {
	static const char input[] = "\x1b[<0;12;34M"
				    "\x1b[<0;12345678901234567890;7m";
	Fixture f;
	int x = 0, y = 0;
	fixture_init(&f, input, strlen(input));
	int key = rz_cons_arrow_to_hjkl(f.cons, rz_cons_readchar(f.cons));
	bool set = rz_cons_get_click(f.cons, &x, &y);
	MouseEvent event = f.cons->mouse_event;
	int x2 = 0, y2 = 0;
	rz_cons_arrow_to_hjkl(f.cons, rz_cons_readchar(f.cons));
	rz_cons_get_click(f.cons, &x2, &y2);
	MouseEvent event2 = f.cons->mouse_event;
	free(fixture_fini(&f));
	mu_assert_eq(key, 0, "a click is no key");
	mu_assert_true(set, "click");
	mu_assert_eq(x, 12, "x");
	mu_assert_eq(y, 34, "y");
	mu_assert_eq(event, LEFT_PRESS, "press");
	mu_assert_eq(x2, 1234567, "x with too many digits");
	mu_assert_eq(y2, 7, "y after it");
	mu_assert_eq(event2, LEFT_RELEASE, "release");
	mu_end;
}

static bool test_wheel(void) {
	static const struct {
		const char *input;
		int key;
		MouseEvent event;
	} cases[] = {
		{ "\x1b[<64;1;1M", 'k', MOUSE_DEFAULT },
		{ "\x1b[<65;1;1M", 'j', MOUSE_DEFAULT },
		{ "\x1b[96;1;1M", 'k', MOUSE_DEFAULT },
		{ "\x1b[97;1;1M", 'j', MOUSE_DEFAULT },
		{ "\x1b[A", 'k', MOUSE_NONE },
		{ "j", 'j', MOUSE_NONE },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		Fixture f;
		fixture_init(&f, cases[i].input, strlen(cases[i].input));
		int key = rz_cons_arrow_to_hjkl(f.cons, rz_cons_readchar(f.cons));
		MouseEvent event = f.cons->mouse_event;
		free(fixture_fini(&f));
		mu_assert_eq(key, cases[i].key, "key");
		mu_assert_eq(event, cases[i].event, "only the wheel sets an event");
	}
	mu_end;
}

static bool test_readbuffer(void) {
	Fixture f;
	fixture_init(&f, "z", 1);
	bool pushed = rz_cons_readpush(f.cons, "ab", 2) && rz_cons_readpush(f.cons, "c", 1);
	int keys[6];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(keys); i++) {
		keys[i] = i % 2 ? rz_cons_readchar(f.cons) : rz_cons_readchar_timeout(f.cons, 1);
	}
	rz_cons_readpush(f.cons, "d", 1);
	rz_cons_readflush(f.cons);
	int flushed = rz_cons_readchar(f.cons);
	free(fixture_fini(&f));
	mu_assert_true(pushed, "push");
	mu_assert_eq(keys[0], 'a', "first");
	mu_assert_eq(keys[1], 'b', "second");
	mu_assert_eq(keys[2], 'c', "third");
	mu_assert_eq(keys[3], 'z', "from stdin");
	mu_assert_eq(keys[4], -1, "EOF");
	mu_assert_eq(flushed, -1, "nothing after the flush");
	mu_end;
}

static bool test_long_timeout(void) {
	Fixture f;
	int fds[2];
	fixture_init(&f, "", 0);
	mu_assert_eq(pipe(fds), 0, "pipe");
	dup2(fds[0], STDIN_FILENO);
	pid_t pid = fork();
	if (!pid) {
		usleep(200 * 1000);
		_exit(write(fds[1], "x", 1) != 1);
	}
	// more milliseconds than fit into 32 bits as microseconds
	int key = rz_cons_readchar_timeout(f.cons, UT32_MAX / 1000 + 1);
	waitpid(pid, NULL, 0);
	close(fds[0]);
	close(fds[1]);
	free(fixture_fini(&f));
	mu_assert_eq(key, 'x', "a key before the timeout");
	mu_end;
}

static void *sleep_begin(void *user) {
	*(int *)user += 1;
	return user;
}

static void sleep_end(void *user, void *bed) {
	*(int *)user -= user == bed ? 1 : 0;
}

static bool test_no_stdin(void) {
	int sleeping = 0;
	Fixture f;
	fixture_init(&f, "x", 1);
	RzInterrupt *intr = rz_interrupt_new();
	intr->user = &sleeping;
	intr->sleep_begin = sleep_begin;
	intr->sleep_end = sleep_end;
	f.cons->intr = intr;
	int key = rz_cons_readchar(f.cons);
	int after_key = sleeping;
	close(STDIN_FILENO);
	int closed = rz_cons_readchar(f.cons);
	free(fixture_fini(&f));
	rz_interrupt_free(intr);
	mu_assert_eq(key, 'x', "key");
	mu_assert_eq(after_key, 0, "awake after a key");
	mu_assert_eq(closed, -1, "closed input");
	mu_assert_eq(sleeping, 0, "awake after a failure");
	mu_end;
}

static bool test_yesno(void) {
	static const struct {
		const char *input;
		int def;
		bool answer;
	} cases[] = {
		{ "y", 'n', true },
		{ "Y", 'n', true },
		{ "n", 'y', false },
		{ "\n", 'y', true },
		{ "\r", 'n', false },
		{ "", 'n', false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		Fixture f;
		fixture_init(&f, cases[i].input, strlen(cases[i].input));
		bool batch = rz_cons_yesno(f.cons, cases[i].def, "%s?", "not shown");
		rz_cons_set_interactive(f.cons, true);
		bool answer = rz_cons_yesno(f.cons, cases[i].def, "Question %d?", (int)i);
		int raw = f.cons->oldraw;
		free(fixture_fini(&f));
		mu_assert_eq(batch, cases[i].def == 'y', "default if not interactive");
		mu_assert_eq(answer, cases[i].answer, "answer");
		mu_assert_eq(raw, 0, "the terminal is not raw afterwards");
	}
	mu_end;
}

/// The lines of the page which was printed last.
static char *last_page(const char *output) {
	const char *page = output;
	const char *next;
	while ((next = strstr(page, RZ_CONS_CLEAR_SCREEN))) {
		page = next + 1;
	}
	return rz_str_dup(page);
}

static bool test_less_search(void) {
	static const char text[] = "foo 0\n1\n2\n3\n4 foo\n5\n6\n7 foo\n8\n9\n10\n11\n";
#define FOO Color_INVERT "foo" Color_INVERT_RESET
	static const struct {
		const char *keys;
		const char *first; ///< The first line of the last page
	} cases[] = {
		{ "q", "foo 0" },
		{ "/foo\nq", "4 " FOO },
		{ "/foo\nnq", "7 " FOO },
		{ "/foo\nnnq", "7 " FOO },
		{ "/foo\nnpq", "4 " FOO },
		{ "/foo\nppq", FOO " 0" },
		{ "/fo+\n/\nq", "7 " FOO },
		{ "/foo\n/bar\nggq", "foo 0" },
		{ "/", "foo 0" }, // EOF while the word is read
	};
#undef FOO
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		Fixture f;
		fixture_init(&f, cases[i].keys, strlen(cases[i].keys));
		rz_cons_set_interactive(f.cons, true);
		f.cons->force_rows = 4;
		f.cons->force_columns = 40;
		int ret = rz_cons_less_str(f.cons, text, NULL);
		char *output = fixture_fini(&f);
		char *page = last_page(output);
		free(output);
		mu_assert_eq(ret, 0, "result");
		mu_assert_true(strstr(page, cases[i].first) != NULL, cases[i].keys);
		mu_assert_true(strstr(page, cases[i].first) < strchr(page, '\n'), "in the first line");
		free(page);
	}
	mu_end;
}

static bool test_less_exit_keys(void) {
	Fixture f;
	fixture_init(&f, "/a\nx", 4);
	int batch = rz_cons_less_str(f.cons, "a\nb\n", "x");
	rz_cons_set_interactive(f.cons, true);
	int ret = rz_cons_less_str(f.cons, "a\nb\n", "yx");
	free(fixture_fini(&f));
	mu_assert_eq(batch, 0, "not interactive");
	mu_assert_eq(ret, 'x', "the key that ended it");
	mu_end;
}

static bool test_cursor_row(void) {
	static const struct {
		const char *answer;
		int row;
	} cases[] = {
		{ "\x1b[7;1R", 7 },
		{ "\x1b[24;80R", 24 },
		{ "\x1b[123;200R", 123 },
		{ "x", 0 },
	};
	Fixture f;
	fixture_init(&f, "", 0);
	mu_assert_eq(rz_cons_get_cur_line(), 0, "no terminal");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		int terminal = posix_openpt(O_RDWR | O_NOCTTY);
		mu_assert_true(terminal >= 0 && !grantpt(terminal) && !unlockpt(terminal), "open a terminal");
		int fd = open(ptsname(terminal), O_RDWR | O_NOCTTY);
		mu_assert_true(fd >= 0, "open the other end");
		dup2(fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		close(fd);
		struct termios before, after;
		tcgetattr(STDIN_FILENO, &before);
		pid_t pid = fork();
		if (!pid) {
			char query[sizeof(RZ_CONS_GET_CURSOR_POSITION) - 1];
			alarm(TEST_TIMEOUT);
			for (size_t n = 0; n < sizeof(query); n++) {
				if (read(terminal, query + n, 1) != 1) {
					_exit(1);
				}
			}
			ssize_t len = strlen(cases[i].answer);
			_exit(write(terminal, cases[i].answer, len) != len);
		}
		int row = rz_cons_get_cur_line();
		tcgetattr(STDIN_FILENO, &after);
		waitpid(pid, NULL, 0);
		close(terminal);
		mu_assert_eq(row, cases[i].row, "row of the cursor");
		mu_assert_eq(after.c_lflag, before.c_lflag, "terminal state");
	}
	free(fixture_fini(&f));
	mu_end;
}
#endif

bool all_tests() {
#if __UNIX__
	mu_run_test(test_keys);
	mu_run_test(test_click);
	mu_run_test(test_wheel);
	mu_run_test(test_readbuffer);
	mu_run_test(test_long_timeout);
	mu_run_test(test_no_stdin);
	mu_run_test(test_yesno);
	mu_run_test(test_less_search);
	mu_run_test(test_less_exit_keys);
	mu_run_test(test_cursor_row);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
