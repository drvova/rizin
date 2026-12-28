// SPDX-FileCopyrightText: 2026 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_interrupt.h>
#include "minunit.h"

static void dummy_callback(void *user) {
	int *count = (int *)user;
	if (count) {
		(*count)++;
	}
}

static void dummy_callback_2(void *user) {
	int *count = (int *)user;
	if (count) {
		*count += 10;
	}
}

bool test_rz_interrupt_new_free(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");
	rz_interrupt_free(intr);
	rz_interrupt_free(NULL);
	mu_end;
}

bool test_rz_interrupt_raise_and_callbacks(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");

	int counter = 0;
	rz_interrupt_break_push(intr, dummy_callback, &counter);
	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked initially");

	rz_interrupt_raise(intr);
	mu_assert_true(rz_interrupt_is_breaked(intr), "should be breaked after raise");
	mu_assert_eq(counter, 1, "callback should have executed once");

	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_raise_sigint(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");

	intr->hook_signals = true;
	rz_interrupt_break_push(intr, NULL, NULL);

	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked initially");

	rz_interrupt_raise_sigint();

	mu_assert_true(rz_interrupt_is_breaked(intr), "should be breaked after raise_sigint");

	rz_interrupt_break_pop(intr);
	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_push_pop(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");

	int count1 = 0;
	int count2 = 0;

	rz_interrupt_break_push(intr, dummy_callback, &count1);
	rz_interrupt_break_push(intr, dummy_callback_2, &count2);

	rz_interrupt_raise(intr);
	mu_assert_eq(count1, 0, "first callback should not run");
	mu_assert_eq(count2, 10, "second callback should run");

	rz_interrupt_break_pop(intr);

	rz_interrupt_raise(intr);
	mu_assert_eq(count1, 1, "first callback should now run");
	mu_assert_eq(count2, 10, "second callback should not run again");

	rz_interrupt_break_pop(intr);
	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_break_clear_and_end(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");

	rz_interrupt_raise(intr);
	mu_assert_true(rz_interrupt_is_breaked(intr), "should be breaked");

	rz_interrupt_break_clear(intr);
	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked after clear");

	int counter = 0;
	rz_interrupt_break_push(intr, dummy_callback, &counter);
	rz_interrupt_raise(intr);
	mu_assert_true(rz_interrupt_is_breaked(intr), "should be breaked");

	rz_interrupt_break_end(intr);
	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked after end");

	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_timeout(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");

	rz_interrupt_timeout(intr, 0);
	mu_assert_false(rz_interrupt_is_breaked(intr), "timeout 0 should not break immediately");

	rz_interrupt_break_timeout(intr, 0);
	mu_assert_false(rz_interrupt_is_breaked(intr), "break_timeout 0 should not break");

	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_null_inputs(void) {
	rz_interrupt_free(NULL);
	rz_interrupt_raise(NULL);
	rz_interrupt_raise_sigint();
	rz_interrupt_break_push(NULL, NULL, NULL);
	rz_interrupt_break_pop(NULL);
	rz_interrupt_timeout(NULL, 10);
	rz_interrupt_break_end(NULL);
	rz_interrupt_break_timeout(NULL, 10);
	mu_assert_false(rz_interrupt_is_breaked(NULL), "null intr is not breaked");
	mu_end;
}

bool test_rz_interrupt_layout(void) {
	const size_t p = sizeof(void *);
	mu_assert_eq(rz_offsetof(RzInterrupt, is_breaked), 0, "is_breaked");
	mu_assert_eq(rz_offsetof(RzInterrupt, hook_signals), 1, "hook_signals");
	const size_t timeout = rz_offsetof(RzInterrupt, timeout);
	mu_assert_true(timeout == 8 || timeout == 4, "timeout");
	mu_assert_eq(rz_offsetof(RzInterrupt, break_stack), timeout + 8, "break_stack");
	mu_assert_eq(rz_offsetof(RzInterrupt, current_cb), timeout + 8 + p, "current_cb");
	mu_assert_eq(rz_offsetof(RzInterrupt, current_user), timeout + 8 + 2 * p, "current_user");
	mu_assert_eq(rz_offsetof(RzInterrupt, user), timeout + 8 + 3 * p, "user");
	mu_assert_eq(rz_offsetof(RzInterrupt, sleep_begin), timeout + 8 + 4 * p, "sleep_begin");
	mu_assert_eq(rz_offsetof(RzInterrupt, sleep_end), timeout + 8 + 5 * p, "sleep_end");
	mu_assert_eq(rz_offsetof(RzInterrupt, cb_break), timeout + 8 + 6 * p, "cb_break");
	mu_assert_eq(rz_offsetof(RzInterrupt, task), timeout + 8 + 7 * p, "task");
	mu_assert_eq(rz_offsetof(RzInterrupt, task_hooked), timeout + 8 + 8 * p, "task_hooked");
	mu_assert_eq(sizeof(RzInterrupt), timeout + 8 + 9 * p, "size");
	mu_end;
}

bool test_rz_interrupt_clear_sigint(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");
	rz_interrupt_set_hook_signals(intr, true);
	rz_interrupt_break_push(intr, NULL, NULL);
	rz_interrupt_raise_sigint();
	mu_assert_true(rz_interrupt_is_breaked(intr), "should be breaked after raise_sigint");
	rz_interrupt_break_clear(intr);
	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked after clear");
	rz_interrupt_raise_sigint();
	mu_assert_true(rz_interrupt_is_breaked(intr), "should be breaked by the next signal");
	rz_interrupt_break_pop(intr);
	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked after pop");
	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_change_hook_signals(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");

	// The setting changes while signals are not hooked, and while they are.
	rz_interrupt_break_push(intr, NULL, NULL);
	rz_interrupt_set_hook_signals(intr, true);
	rz_interrupt_break_pop(intr);
	rz_interrupt_break_push(intr, NULL, NULL);
	rz_interrupt_raise_sigint();
	mu_assert_true(rz_interrupt_is_breaked(intr), "signals are hooked");
	rz_interrupt_set_hook_signals(intr, false);
	rz_interrupt_break_end(intr);

	rz_interrupt_set_hook_signals(intr, true);
	mu_assert_false(rz_interrupt_is_breaked(intr), "signals are not hooked anymore");
	rz_interrupt_break_push(intr, NULL, NULL);
	mu_assert_false(rz_interrupt_is_breaked(intr), "should not be breaked initially");
	rz_interrupt_raise_sigint();
	mu_assert_true(rz_interrupt_is_breaked(intr), "signals are hooked again");
	rz_interrupt_free(intr);
	mu_end;
}

bool test_rz_interrupt_set_task(void) {
	RzInterrupt *intr = rz_interrupt_new();
	RzInterrupt *task = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");
	mu_assert_notnull(task, "rz_interrupt_new failed");
	rz_interrupt_set_hook_signals(intr, true);
	rz_interrupt_break_push(intr, NULL, NULL);
	rz_interrupt_break_push(task, NULL, NULL);

	rz_interrupt_set_task(intr, task);
	rz_interrupt_raise(intr);
	mu_assert_true(rz_interrupt_is_breaked(intr), "the task is interrupted");
	rz_interrupt_set_task(intr, NULL);
	mu_assert_false(rz_interrupt_is_breaked(intr), "the main task is not");
	mu_assert_true(rz_interrupt_is_breaked(task), "the state is kept");

	rz_interrupt_set_breaked(intr, true);
	rz_interrupt_set_task(intr, task);
	rz_interrupt_set_breaked(intr, false);
	mu_assert_false(rz_interrupt_is_breaked(intr), "cleared for the task");
	rz_interrupt_set_task(intr, NULL);
	mu_assert_true(rz_interrupt_is_breaked(intr), "not cleared for the main task");
	rz_interrupt_break_clear(intr);

	// a signal belongs to the task which was running
	rz_interrupt_raise_sigint();
	rz_interrupt_set_task(intr, task);
	mu_assert_false(rz_interrupt_is_breaked(intr), "signal of the main task");
	rz_interrupt_set_task(intr, NULL);
	mu_assert_true(rz_interrupt_is_breaked(intr), "the main task got the signal");
	rz_interrupt_break_clear(intr);
	rz_interrupt_set_task(intr, task);
	rz_interrupt_raise_sigint();
	rz_interrupt_set_task(intr, NULL);
	mu_assert_false(rz_interrupt_is_breaked(intr), "signal of the task");
	mu_assert_true(rz_interrupt_is_breaked(task), "the task got the signal");

	rz_interrupt_set_task(intr, task);
	rz_interrupt_free(intr);
	rz_interrupt_free(task);
	mu_end;
}

bool test_rz_interrupt_timeout_expires(void) {
	RzInterrupt *intr = rz_interrupt_new();
	mu_assert_notnull(intr, "rz_interrupt_new failed");
	rz_interrupt_timeout(intr, 1000);
	mu_assert_true(intr->timeout > 0, "timeout is set");
	mu_assert_false(rz_interrupt_is_breaked(intr), "timeout did not expire");
	intr->timeout = 1;
	mu_assert_true(rz_interrupt_is_breaked(intr), "timeout expired");
	mu_assert_eq(intr->timeout, 0, "timeout is disabled");
	rz_interrupt_break_timeout(intr, 1000);
	mu_assert_true(intr->timeout > 0, "timeout is set");
	rz_interrupt_break_timeout(intr, 1000);
	mu_assert_eq(intr->timeout, 0, "a second call disables it");
	rz_interrupt_free(intr);
	mu_end;
}

bool all_tests(void) {
	mu_run_test(test_rz_interrupt_new_free);
	mu_run_test(test_rz_interrupt_raise_and_callbacks);
	mu_run_test(test_rz_interrupt_raise_sigint);
	mu_run_test(test_rz_interrupt_push_pop);
	mu_run_test(test_rz_interrupt_break_clear_and_end);
	mu_run_test(test_rz_interrupt_timeout);
	mu_run_test(test_rz_interrupt_null_inputs);
	mu_run_test(test_rz_interrupt_layout);
	mu_run_test(test_rz_interrupt_clear_sigint);
	mu_run_test(test_rz_interrupt_change_hook_signals);
	mu_run_test(test_rz_interrupt_set_task);
	mu_run_test(test_rz_interrupt_timeout_expires);
	return tests_passed != tests_run;
}

mu_main(all_tests);