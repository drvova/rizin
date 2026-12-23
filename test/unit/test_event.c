// SPDX-FileCopyrightText: 2019 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

typedef struct {
	int count;
	int last_type;
	void *last_data;
} EventTestAcc;

static void callback_test(RzEvent *ev, int type, void *user, void *data) {
	EventTestAcc *acc = user;
	acc->count++;
	acc->last_type = type;
	acc->last_data = data;
}

bool test_rz_event(void) {
	RzEvent *ev = rz_event_new((void *)0x1337);
	mu_assert_notnull(ev, "rz_event_new ()");
	mu_assert_ptreq(ev->user, (void *)0x1337, "ev->user");

	EventTestAcc acc_all = { 0 };
	EventTestAcc acc_specific = { 0 };

	RzEventCallbackHandle handle_all = rz_event_hook(ev, RZ_EVENT_ALL, callback_test, &acc_all);
	RzEventCallbackHandle handle_specific = rz_event_hook(ev, RZ_EVENT_META_SET, callback_test, &acc_specific);

	rz_event_send(ev, RZ_EVENT_META_DEL, (void *)(size_t)0x4242);

	mu_assert_eq(acc_all.count, 1, "all count after event");
	mu_assert_eq(acc_all.last_type, RZ_EVENT_META_DEL, "all type after event");
	mu_assert_ptreq(acc_all.last_data, (void *)0x4242, "all type after event");
	mu_assert_eq(acc_specific.count, 0, "specific count after other event");

	rz_event_send(ev, RZ_EVENT_META_SET, (void *)(size_t)0xdeadbeef);

	mu_assert_eq(acc_all.count, 2, "all count after event");
	mu_assert_eq(acc_all.last_type, RZ_EVENT_META_SET, "all type after event");
	mu_assert_ptreq(acc_all.last_data, (void *)0xdeadbeef, "all type after event");

	mu_assert_eq(acc_specific.count, 1, "specific count after event");
	mu_assert_eq(acc_specific.last_type, RZ_EVENT_META_SET, "specific type after event");
	mu_assert_ptreq(acc_specific.last_data, (void *)0xdeadbeef, "specific type after event");

	rz_event_unhook(ev, handle_all);
	rz_event_send(ev, RZ_EVENT_META_SET, (void *)(size_t)0xc0ffee);

	mu_assert_eq(acc_all.count, 2, "all count after event after being removed");
	mu_assert_eq(acc_all.last_type, RZ_EVENT_META_SET, "all type after event after being removed");
	mu_assert_ptreq(acc_all.last_data, (void *)0xdeadbeef, "all type after event after being removed");

	mu_assert_eq(acc_specific.count, 2, "specific count after event");
	mu_assert_eq(acc_specific.last_type, RZ_EVENT_META_SET, "specific type after event");
	mu_assert_ptreq(acc_specific.last_data, (void *)0xc0ffee, "specific type after event");

	rz_event_unhook(ev, handle_specific);
	rz_event_send(ev, RZ_EVENT_META_SET, (void *)(size_t)0xc0ffee);

	mu_assert_eq(acc_specific.count, 2, "specific count after event after being removed");
	mu_assert_eq(acc_specific.last_type, RZ_EVENT_META_SET, "specific type after event after being removed");
	mu_assert_ptreq(acc_specific.last_data, (void *)0xc0ffee, "specific type after event after being removed");

	rz_event_free(ev);

	mu_end;
}

static void callback_inc(RzEvent *ev, int type, void *user, void *data) {
	(*(int *)user)++;
}

typedef struct {
	RzEventCallbackHandle handle;
	int counter;
} SelfUnhookCtx;

static void callback_inc_self_unhook(RzEvent *ev, int type, void *user, void *data) {
	SelfUnhookCtx *ctx = user;
	ctx->counter++;
	rz_event_unhook(ev, ctx->handle);
}

bool test_rz_event_self_unhook(int hook_type, int send_type) {
	// hook some counter-increasing callbacks and one in between that unhooks itself
	int counters[4] = { 0 };
	SelfUnhookCtx ctx = { 0 };
	RzEvent *ev = rz_event_new(NULL);
	rz_event_hook(ev, hook_type, callback_inc, &counters[0]);
	rz_event_hook(ev, hook_type, callback_inc, &counters[1]);
	ctx.handle = rz_event_hook(ev, hook_type, callback_inc_self_unhook, &ctx);
	rz_event_hook(ev, hook_type, callback_inc, &counters[2]);
	rz_event_hook(ev, hook_type, callback_inc, &counters[3]);

	rz_event_send(ev, send_type, NULL);
	// after the first event, all callbacks should have been triggered once
	mu_assert_eq(counters[0], 1, "persistently hooked counter 0");
	mu_assert_eq(counters[1], 1, "persistently hooked counter 1");
	mu_assert_eq(counters[2], 1, "persistently hooked counter 2");
	mu_assert_eq(counters[3], 1, "persistently hooked counter 3");
	mu_assert_eq(ctx.counter, 1, "now unhooked counter increased on first event");

	// at this point the self-unhooking should be unhooked already
	// but the others should still be there.
	rz_event_send(ev, send_type, NULL);
	mu_assert_eq(counters[0], 2, "persistently hooked counter 0");
	mu_assert_eq(counters[1], 2, "persistently hooked counter 1");
	mu_assert_eq(counters[2], 2, "persistently hooked counter 2");
	mu_assert_eq(counters[3], 2, "persistently hooked counter 3");
	mu_assert_eq(ctx.counter, 1, "unhooked counter is unhooked");

	rz_event_free(ev);
	mu_end;
}

typedef struct {
	int hook_type;
	int new_hooks;
	int counter;
} HookCtx;

static void callback_hook_more(RzEvent *ev, int type, void *user, void *data) {
	HookCtx *ctx = user;
	for (; ctx->new_hooks; ctx->new_hooks--) {
		rz_event_hook(ev, ctx->hook_type, callback_inc, &ctx->counter);
	}
}

bool test_rz_event_hook_in_callback(int hook_type, int send_type) {
	// enough new callbacks to move the elements of the vector during the iteration
	HookCtx ctx = { hook_type, 100, 0 };
	RzEvent *ev = rz_event_new(NULL);
	rz_event_hook(ev, hook_type, callback_hook_more, &ctx);
	rz_event_send(ev, send_type, NULL);
	mu_assert_eq(ctx.counter, 100, "new callbacks are called for the same event");
	rz_event_send(ev, send_type, NULL);
	mu_assert_eq(ctx.counter, 200, "new callbacks are called for the next event");
	rz_event_free(ev);
	mu_end;
}

// The Odin version relies on these layouts, see librz/util/odin/event.odin.
bool test_rz_event_layout(void) {
	mu_assert_eq(rz_offsetof(RzEvent, user), 0, "user");
	mu_assert_eq(rz_offsetof(RzEvent, incall), sizeof(void *), "incall");
	mu_assert_eq(rz_offsetof(RzEvent, callbacks), 2 * sizeof(void *), "callbacks");
	mu_assert_eq(rz_offsetof(RzEvent, all_callbacks), 3 * sizeof(void *), "all_callbacks");
	mu_assert_eq(rz_offsetof(RzEvent, pending_unhook), 3 * sizeof(void *) + sizeof(RzVector), "pending_unhook");
	mu_assert_eq(rz_offsetof(RzEvent, next_handle), 3 * sizeof(void *) + 2 * sizeof(RzVector), "next_handle");
	mu_assert_eq(sizeof(RzEvent), 4 * sizeof(void *) + 2 * sizeof(RzVector), "size of RzEvent");
	mu_assert_eq(rz_offsetof(RzEventCallbackHandle, handle), 0, "handle");
	mu_assert_eq(rz_offsetof(RzEventCallbackHandle, type), 4, "type");
	mu_assert_eq(sizeof(RzEventCallbackHandle), 8, "size of RzEventCallbackHandle");
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_event);
	mu_run_test(test_rz_event_self_unhook, RZ_EVENT_ALL, RZ_EVENT_META_SET);
	mu_run_test(test_rz_event_self_unhook, RZ_EVENT_META_SET, RZ_EVENT_META_SET);
	mu_run_test(test_rz_event_hook_in_callback, RZ_EVENT_ALL, RZ_EVENT_META_SET);
	mu_run_test(test_rz_event_hook_in_callback, RZ_EVENT_META_SET, RZ_EVENT_META_SET);
	mu_run_test(test_rz_event_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
