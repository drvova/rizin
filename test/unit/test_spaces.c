// SPDX-FileCopyrightText: 2019 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

bool test_space_basic(void) {
	RzSpaces *sps = rz_spaces_new("spacename");
	mu_assert_streq(sps->name, "spacename", "spacename should be the name");

	RzSpace *sp = rz_spaces_get(sps, "notexisting");
	mu_assert_null(sp, "NULL should be returned if not existing");
	sp = rz_spaces_current(sps);
	mu_assert_null(sp, "the current flagspace should not exist");

	sp = rz_spaces_set(sps, "firstspace");
	mu_assert_notnull(sp, "a flagspace should be created");
	mu_assert_streq(sp->name, "firstspace", "right flag space name");

	sp = rz_spaces_current(sps);
	mu_assert_notnull(sp, "the current flagspace should exist");
	mu_assert_streq(sp->name, "firstspace", "right flag space name");

	sp = rz_spaces_get(sps, "firstspace");
	mu_assert_notnull(sp, "a flagspace should be created");
	mu_assert_streq(sp->name, "firstspace", "right flag space name");

	rz_spaces_free(sps);
	mu_end;
}

bool test_space_stack(void) {
	RzSpaces *sps = rz_spaces_new("spacename");

	RzSpace *first = rz_spaces_set(sps, "firstspace");
	rz_spaces_set(sps, "secondspace");
	RzSpace *third = rz_spaces_set(sps, "thirdspace");
	rz_spaces_set(sps, NULL);

	rz_spaces_push(sps, "firstspace");
	rz_spaces_push(sps, "*");
	rz_spaces_push(sps, "thirdspace");

	RzSpace *s = rz_spaces_current(sps);
	mu_assert_ptreq(s, third, "third now set");
	rz_spaces_pop(sps);
	s = rz_spaces_current(sps);
	mu_assert_null(s, "all set");
	rz_spaces_pop(sps);
	s = rz_spaces_current(sps);
	mu_assert_ptreq(s, first, "first now set");
	rz_spaces_pop(sps);
	s = rz_spaces_current(sps);
	mu_assert_null(s, "nothing set");

	rz_spaces_push(sps, "fourthspace");
	s = rz_spaces_current(sps);
	mu_assert_streq(s->name, "fourthspace", "fourth created");

	s = rz_spaces_get(sps, "fourthspace");
	mu_assert_notnull(s, "fourth should exist");

	rz_spaces_free(sps);
	mu_end;
}

static void count_event(RzEvent *ev, int type, void *user, void *data) {
	RzSpaceEvent *spev = (RzSpaceEvent *)data;

	if (!strcmp(spev->data.count.space->name, "firstspace")) {
		spev->res = 1;
	} else if (!strcmp(spev->data.count.space->name, "secondspace")) {
		spev->res = 2;
	} else if (!strcmp(spev->data.count.space->name, "thirdspace")) {
		spev->res = 3;
	}
}

static bool test_event_called = false;

static void test_event(RzEvent *ev, int type, void *user, void *data) {
	test_event_called = true;
}

bool test_space_event(void) {
	RzSpaces *sps = rz_spaces_new("spacename");
	rz_spaces_add(sps, "firstspace");
	rz_spaces_add(sps, "secondspace");
	RzSpace *third = rz_spaces_add(sps, "thirdspace");

	rz_event_hook(sps->event, RZ_SPACE_EVENT_COUNT, count_event, NULL);
	rz_event_hook(sps->event, RZ_SPACE_EVENT_UNSET, test_event, NULL);
	rz_event_hook(sps->event, RZ_SPACE_EVENT_RENAME, test_event, NULL);

	int c = rz_spaces_count(sps, "firstspace");
	mu_assert_eq(c, 1, "first contain 1");
	c = rz_spaces_count(sps, "thirdspace");
	mu_assert_eq(c, 3, "third contain 3");

	test_event_called = false;
	rz_spaces_rename(sps, "thirdspace", "mynewname");
	mu_assert("rename_event has been called", test_event_called);

	RzSpace *s = rz_spaces_get(sps, "thirdspace");
	mu_assert_null(s, "thirdspace should not exist anymore");
	s = rz_spaces_get(sps, "mynewname");
	mu_assert_notnull(s, "mynewname should exist now");
	mu_assert_ptreq(s, third, "and it should be equal to thirdspace ptr");

	test_event_called = false;
	rz_spaces_unset(sps, "mynewname");
	mu_assert("unset_event has been called", test_event_called);

	rz_spaces_free(sps);
	mu_end;
}

bool test_space_stack_unset(void) {
	RzSpaces *sps = rz_spaces_new("spacename");
	rz_spaces_set(sps, "firstspace");
	rz_spaces_push(sps, "secondspace");
	rz_spaces_push(sps, "thirdspace");
	mu_assert_true(rz_spaces_unset(sps, "firstspace"), "unset");
	mu_assert_streq(rz_list_get_n(sps->spacestack, 0), "*", "deleted space on the stack");
	mu_assert_streq(rz_list_get_n(sps->spacestack, 1), "secondspace", "remaining space on the stack");
	mu_assert_true(rz_spaces_pop(sps), "pop");
	mu_assert_streq(rz_spaces_current_name(sps), "secondspace", "remaining space");
	mu_assert_true(rz_spaces_pop(sps), "pop");
	mu_assert_null(rz_spaces_current(sps), "deleted space");
	mu_assert_false(rz_spaces_pop(sps), "pop from an empty stack");

	rz_spaces_push(sps, "secondspace");
	rz_spaces_push(sps, "thirdspace");
	mu_assert_true(rz_spaces_unset(sps, NULL), "unset all");
	mu_assert_true(rz_spaces_pop(sps), "pop");
	mu_assert_null(rz_spaces_current(sps), "deleted space");
	rz_spaces_free(sps);
	mu_end;
}

bool test_space_stack_rename(void) {
	RzSpaces *sps = rz_spaces_new("spacename");
	RzSpace *first = rz_spaces_set(sps, "firstspace");
	rz_spaces_push(sps, "secondspace");
	mu_assert_true(rz_spaces_rename(sps, "firstspace", "newname"), "rename");
	mu_assert_streq(rz_list_get_n(sps->spacestack, 0), "newname", "renamed space on the stack");
	mu_assert_true(rz_spaces_pop(sps), "pop");
	mu_assert_ptreq(rz_spaces_current(sps), first, "renamed space");
	rz_spaces_free(sps);
	mu_end;
}

bool test_space_rename_names(void) {
	RzSpaces *sps = rz_spaces_new("spacename");
	RzSpace *first = rz_spaces_add(sps, "firstspace");
	rz_spaces_add(sps, "secondspace");
	mu_assert_false(rz_spaces_rename(sps, NULL, "newname"), "no current space");
	mu_assert_false(rz_spaces_rename(sps, "nospace", "newname"), "no such space");
	mu_assert_false(rz_spaces_rename(sps, "firstspace", "secondspace"), "name in use");
	mu_assert_false(rz_spaces_rename(sps, "firstspace", NULL), "NULL is reserved");
	mu_assert_false(rz_spaces_rename(sps, "firstspace", ""), "empty name is reserved");
	mu_assert_false(rz_spaces_rename(sps, "firstspace", "*"), "* is reserved");
	mu_assert_streq(first->name, "firstspace", "not renamed");

	mu_assert_true(rz_spaces_rename(sps, "firstspace", first->name + strlen("first")), "part of the old name");
	mu_assert_streq(first->name, "space", "renamed");
	mu_assert_ptreq(rz_spaces_get(sps, "space"), first, "renamed");
	rz_spaces_free(sps);
	mu_end;
}

static void add_new_name(RzEvent *ev, int type, void *user, void *data) {
	rz_spaces_add(user, ((RzSpaceEvent *)data)->data.rename.newname);
}

bool test_space_rename_name_taken_by_callback(void) {
	RzSpaces *sps = rz_spaces_new("spacename");
	rz_spaces_add(sps, "firstspace");
	rz_event_hook(sps->event, RZ_SPACE_EVENT_RENAME, add_new_name, sps);
	mu_assert_false(rz_spaces_rename(sps, "firstspace", "newname"), "name in use after the event");
	int count = 0;
	RBIter it;
	RzSpace *s;
	rz_spaces_foreach(sps, it, s) {
		mu_assert_streq(s->name, count ? "newname" : "firstspace", "name");
		count++;
	}
	mu_assert_eq(count, 2, "count");
	rz_spaces_free(sps);
	mu_end;
}

// The Odin version relies on these layouts, see librz/util/odin/spaces.odin.
bool test_spaces_layout(void) {
	mu_assert_eq(rz_offsetof(RzSpace, name), 0, "name");
	mu_assert_eq(rz_offsetof(RzSpace, rb), sizeof(void *), "rb");
	mu_assert_eq(sizeof(RzSpace), 4 * sizeof(void *), "size of RzSpace");
	mu_assert_eq(rz_offsetof(RzSpaceEvent, data.count.space), 0, "count.space");
	mu_assert_eq(rz_offsetof(RzSpaceEvent, data.unset.space), 0, "unset.space");
	mu_assert_eq(rz_offsetof(RzSpaceEvent, data.rename.space), 0, "rename.space");
	mu_assert_eq(rz_offsetof(RzSpaceEvent, data.rename.oldname), sizeof(void *), "rename.oldname");
	mu_assert_eq(rz_offsetof(RzSpaceEvent, data.rename.newname), 2 * sizeof(void *), "rename.newname");
	mu_assert_eq(rz_offsetof(RzSpaceEvent, res), 3 * sizeof(void *), "res");
	mu_assert_eq(sizeof(RzSpaceEvent), 4 * sizeof(void *), "size of RzSpaceEvent");
	mu_assert_eq(rz_offsetof(RzSpaces, name), 0, "name");
	mu_assert_eq(rz_offsetof(RzSpaces, current), sizeof(void *), "current");
	mu_assert_eq(rz_offsetof(RzSpaces, spaces), 2 * sizeof(void *), "spaces");
	mu_assert_eq(rz_offsetof(RzSpaces, spacestack), 3 * sizeof(void *), "spacestack");
	mu_assert_eq(rz_offsetof(RzSpaces, event), 4 * sizeof(void *), "event");
	mu_assert_eq(sizeof(RzSpaces), 5 * sizeof(void *), "size of RzSpaces");
	mu_end;
}

int all_tests() {
	mu_run_test(test_space_basic);
	mu_run_test(test_space_stack);
	mu_run_test(test_space_event);
	mu_run_test(test_space_stack_unset);
	mu_run_test(test_space_stack_rename);
	mu_run_test(test_space_rename_names);
	mu_run_test(test_space_rename_name_taken_by_callback);
	mu_run_test(test_spaces_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
