// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

#include <signal.h>

bool test_signal_from_string(void) {
	mu_assert_eq(rz_signal_from_string("SIGINT"), SIGINT, "first signal of the table");
	mu_assert_eq(rz_signal_from_string("SIGSEGV"), SIGSEGV, "SIGSEGV");
	mu_assert_eq(rz_signal_from_string("sigsegv"), 0, "names are case sensitive");
	mu_assert_eq(rz_signal_from_string("SIG"), 0, "unknown name");
	mu_assert_eq(rz_signal_from_string(""), 0, "empty name");
	mu_assert_eq(rz_signal_from_string(" 12abc"), 12, "number");
	mu_assert_eq(rz_signal_from_string("-3"), -3, "negative number");
#if __linux__
	mu_assert_eq(rz_signal_from_string("SIGWINCH"), SIGWINCH, "SIGWINCH");
	mu_assert_eq(rz_signal_from_string("SIGPWR"), SIGPWR, "SIGPWR");
	mu_assert_eq(rz_signal_from_string("SIGIO"), SIGIO, "SIGIO");
	mu_assert_eq(rz_signal_from_string("SIGPOLL"), SIGPOLL, "SIGPOLL");
#endif
	mu_end;
}

bool test_signal_to_string(void) {
	mu_assert_streq(rz_signal_to_string(SIGINT), "SIGINT", "first signal of the table");
	mu_assert_streq(rz_signal_to_string(SIGTERM), "SIGTERM", "SIGTERM");
	mu_assert_null(rz_signal_to_string(0), "no signal");
	mu_assert_null(rz_signal_to_string(-1), "no signal");
	mu_assert_null(rz_signal_to_string(4096), "no signal");
#if __linux__
	mu_assert_streq(rz_signal_to_string(SIGWINCH), "SIGWINCH", "SIGWINCH");
	mu_assert_streq(rz_signal_to_string(SIGPWR), "SIGPWR", "SIGPWR");
	mu_assert_streq(rz_signal_to_string(SIGPOLL), "SIGIO", "same number as SIGPOLL");
	for (int i = 1; i < 32; i++) {
		const char *name = rz_signal_to_string(i);
		mu_assert_notnull(name, "every standard signal has a name");
		mu_assert_eq(rz_signal_from_string(name), i, name);
	}
#endif
	mu_end;
}

#if __UNIX__ && HAVE_PTHREAD
bool test_signal_sigmask(void) {
	sigset_t set, old, now;
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	rz_signal_sigmask(SIG_BLOCK, &set, &old);
	mu_assert_false(sigismember(&old, SIGUSR1), "previous mask");
	rz_signal_sigmask(SIG_BLOCK, NULL, &now);
	mu_assert_true(sigismember(&now, SIGUSR1), "signal is blocked");
	rz_signal_sigmask(SIG_SETMASK, &old, NULL);
	rz_signal_sigmask(SIG_BLOCK, NULL, &now);
	mu_assert_false(sigismember(&now, SIGUSR1), "previous mask is restored");
	mu_end;
}
#endif

bool all_tests(void) {
	mu_run_test(test_signal_from_string);
	mu_run_test(test_signal_to_string);
#if __UNIX__ && HAVE_PTHREAD
	mu_run_test(test_signal_sigmask);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
