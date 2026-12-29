// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static void *my_function(RzCore *core, void *user) {
	size_t val = (size_t)user;
	int i;
	for (i = 0; i < 5; i++) {
		rz_cons_printf(core->cons, "%u, %d\n", (unsigned int)val, i);
		rz_core_task_yield(&core->tasks);
	}
	return rz_cons_get_buffer_dup(core->cons);
}

static bool test_core_task(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	rz_cons_push(core->cons);

	RzCoreTask *a = rz_core_cmd_task_new(core, "echo hello; echo world; echo from; echo a; echo task", NULL, NULL);
	rz_core_task_enqueue(&core->tasks, a);

	RzCoreTask *b = rz_core_function_task_new(core, my_function, (void *)(size_t)1337);
	rz_core_task_enqueue(&core->tasks, b);

	rz_cons_printf(core->cons, "Hello\n");
	rz_cons_printf(core->cons, "this\n");
	rz_cons_printf(core->cons, "is\n");
	rz_cons_printf(core->cons, "the\n");
	rz_cons_printf(core->cons, "main\n");
	rz_cons_printf(core->cons, "task!\n");

	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), a->id);
	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), b->id);

	void *fcn_result = rz_core_function_task_get_result(a);
	mu_assert_null(fcn_result, "fcn result");
	const char *cmd_result = rz_core_cmd_task_get_result(a);
	mu_assert_streq(cmd_result, "hello\nworld\nfrom\na\ntask\n", "cmd result");

	fcn_result = rz_core_function_task_get_result(b);
	mu_assert_streq((const char *)fcn_result, "1337, 0\n1337, 1\n1337, 2\n1337, 3\n1337, 4\n", "fcn result");
	free(fcn_result);
	cmd_result = rz_core_cmd_task_get_result(b);
	mu_assert_null(cmd_result, "cmd result");

	rz_core_task_del(&core->tasks, a->id);
	rz_core_task_del(&core->tasks, b->id);

	mu_assert_streq(rz_cons_get_buffer(core->cons), "Hello\nthis\nis\nthe\nmain\ntask!\n", "main buffer");

	rz_cons_pop(core->cons);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static void *wait_for_main(RzCore *core, void *user) {
	bool *main_done = user;
	rz_cons_printf(core->cons, "task\n");
	while (!*main_done) {
		rz_core_task_yield(&core->tasks);
	}
	return NULL;
}

static bool test_core_task_main_context(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_ptreq(core->print->num, core->num, "number parser of the printer");
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	RzConsContext *main_context = core->cons->context;
	bool main_done = false;
	RzCoreTask *task = rz_core_function_task_new(core, wait_for_main, &main_done);
	rz_core_task_enqueue(&core->tasks, task);
	for (int i = 0; i < 3; i++) {
		rz_core_task_yield(&core->tasks);
		mu_assert_ptreq(core->cons->context, main_context, "console context of the main task");
	}
	main_done = true;
	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), task->id);
	mu_assert_ptreq(core->cons->context, main_context, "console context of the main task");
	rz_core_task_del(&core->tasks, task->id);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static void finished_cb(const char *res, void *user) {
	*(char **)user = strdup(res);
}

static bool test_core_task_finished_cb(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	char *res_indir = NULL; // finished_cb puts the result in here too
	RzCoreTask *a = rz_core_cmd_task_new(core, "echo amor; echo vincit; echo omnia", finished_cb, &res_indir);
	rz_core_task_enqueue(&core->tasks, a);

	RzCoreTaskJoinErr join_err = rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), a->id);
	mu_assert_eq(join_err, RZ_CORE_TASK_JOIN_ERR_SUCCESS, "task joined");

	const char *cmd_result = rz_core_cmd_task_get_result(a);
	mu_assert_streq(cmd_result, "amor\nvincit\nomnia\n", "cmd result");
	mu_assert_streq(res_indir, "amor\nvincit\nomnia\n", "cmd result");
	free(res_indir);

	rz_core_task_del(&core->tasks, a->id);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static bool test_core_task_break_before_start(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	RzConsContext *main_context = core->cons->context;
	RzCoreTask *task = rz_core_cmd_task_new(core, "s 0x42", NULL, NULL);
	rz_core_task_enqueue(&core->tasks, task);
	rz_core_task_break(&core->tasks, task->id);
	rz_core_task_sync_end(&core->tasks);

	rz_core_task_join(&core->tasks, NULL, task->id);
	mu_assert_eq(core->offset, 0, "the command did not run");
	mu_assert_ptreq(core->cons->context, main_context, "console context of the main task");
	rz_core_free(core);
	mu_end;
}

typedef struct {
	bool stop; ///< Ends the task without an interruption
	bool breaked; ///< The task was interrupted
	int interrupts; ///< Calls of the callback of the task
	int rounds;
} Loop;

static void loop_interrupted(void *user) {
	Loop *loop = user;
	loop->interrupts++;
}

static void *loop_until_break(RzCore *core, void *user) {
	Loop *loop = user;
	// as commands do, the inner one ends before the interruption
	rz_interrupt_break_push(core->intr, loop_interrupted, loop);
	while (!loop->stop && !loop->breaked) {
		rz_interrupt_break_push(core->intr, NULL, NULL);
		rz_interrupt_break_pop(core->intr);
		loop->rounds++;
		rz_core_task_yield(&core->tasks);
		loop->breaked = rz_interrupt_is_breaked(core->intr);
	}
	rz_interrupt_break_pop(core->intr);
	return NULL;
}

static bool test_core_task_break(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);
	RzCoreTask *self = rz_core_task_self(&core->tasks);
	Loop main_loop = { 0 };
	rz_interrupt_break_push(core->intr, loop_interrupted, &main_loop);

	Loop first = { 0 }, second = { 0 };
	RzCoreTask *a = rz_core_function_task_new(core, loop_until_break, &first);
	RzCoreTask *b = rz_core_function_task_new(core, loop_until_break, &second);
	rz_core_task_enqueue(&core->tasks, a);
	rz_core_task_enqueue(&core->tasks, b);
	while (first.rounds < 3 || second.rounds < 3) {
		rz_core_task_yield(&core->tasks);
	}

	// an interruption of the main task stays there
	rz_interrupt_raise(core->intr);
	mu_assert_true(rz_interrupt_is_breaked(core->intr), "main task interrupted");
	int rounds = first.rounds + second.rounds;
	while (first.rounds + second.rounds < rounds + 6 && !first.breaked && !second.breaked) {
		rz_core_task_yield(&core->tasks);
	}
	mu_assert_false(first.breaked || second.breaked, "tasks not interrupted by the main task");
	mu_assert_true(rz_interrupt_is_breaked(core->intr), "main task still interrupted");
	mu_assert_eq(main_loop.interrupts, 1, "callback of the main task");
	rz_interrupt_break_clear(core->intr);

	// and that of a task reaches only this one
	rz_core_task_break(&core->tasks, a->id);
	mu_assert_false(rz_interrupt_is_breaked(core->intr), "main task not interrupted");
	rounds = second.rounds;
	for (int i = 0; i < 1000 && !first.breaked; i++) {
		rz_core_task_yield(&core->tasks);
	}
	first.stop = true;
	rz_core_task_join(&core->tasks, self, a->id);
	mu_assert_true(first.breaked, "task interrupted");
	mu_assert_eq(first.interrupts, 1, "callback of the task");
	rz_core_task_del(&core->tasks, a->id);
	while (second.rounds < rounds + 3 && !second.breaked) {
		rz_core_task_yield(&core->tasks);
	}
	mu_assert_false(second.breaked, "other task not interrupted");
	mu_assert_false(rz_interrupt_is_breaked(core->intr), "main task not interrupted");

	// the main task cannot be broken
	rz_core_task_break(&core->tasks, self->id);
	mu_assert_false(rz_interrupt_is_breaked(core->intr), "main task not interrupted");

	rz_core_task_break_all(&core->tasks);
	for (int i = 0; i < 1000 && !second.breaked; i++) {
		rz_core_task_yield(&core->tasks);
	}
	second.stop = true;
	rz_core_task_join(&core->tasks, self, b->id);
	mu_assert_true(second.breaked, "task interrupted by break_all");
	mu_assert_eq(second.interrupts, 1, "callback of the other task");
	mu_assert_eq(main_loop.interrupts, 1, "callback of the main task");
	rz_core_task_del(&core->tasks, b->id);

	rz_interrupt_break_pop(core->intr);
	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

// This test is best served with helgrind
static int all_tests(void) {
	mu_run_test(test_core_task);
	mu_run_test(test_core_task_main_context);
	mu_run_test(test_core_task_finished_cb);
	mu_run_test(test_core_task_break_before_start);
	mu_run_test(test_core_task_break);
	return tests_passed != tests_run;
}

mu_main(all_tests)
