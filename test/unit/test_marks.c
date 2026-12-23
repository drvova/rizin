// SPDX-FileCopyrightText: 2025 PremadeS <emadsohail001@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_mark.h>
#include "minunit.h"

bool test_rz_mark_get_at() {
	RzMark *mark = rz_mark_new();

	RzMarkItem *foo = rz_mark_set(mark, "foo", 1024, 2048);

	RzMarkItem *bi;
	bi = rz_mark_get_start(mark, 1024);
	mu_assert_ptreq(bi, foo, "mark start at exact");
	bi = rz_mark_get_start(mark, 1023);
	mu_assert_null(bi, "no mark start at -1");
	bi = rz_mark_get_start(mark, 1025);
	mu_assert_null(bi, "no mark start at +1");

	bi = rz_mark_get_end(mark, 2048);
	mu_assert_ptreq(bi, foo, "mark end at exact");
	bi = rz_mark_get_start(mark, 2047);
	mu_assert_null(bi, "no mark end at -1");
	bi = rz_mark_get_start(mark, 2049);
	mu_assert_null(bi, "no mark end at +1");

	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_get_all_off() {
	RzMark *mark = rz_mark_new();

	RzMarkItem *a = rz_mark_set(mark, "a", 0x100, 0x120);
	RzMarkItem *b = rz_mark_set(mark, "b", 0x110, 0x130);

	RzList *list = rz_mark_get_all_off(mark, 0x110);
	mu_assert_eq(rz_list_length(list), 2, "2 marks overlap 0x110");

	RzMarkItem *item;
	RzListIter *it;
	int found = 0;
	rz_list_foreach (list, it, item) {
		if (item == a || item == b)
			found++;
	}
	mu_assert_eq(found, 2, "both overlapping items found");

	rz_mark_free(mark);
	rz_list_free(list);
	mu_end;
}

bool test_rz_mark_all_list() {
	RzMark *mark = rz_mark_new();

	rz_mark_set(mark, "a", 0x100, 0x120);
	rz_mark_set(mark, "b", 0x110, 0x130);
	rz_mark_set(mark, "c", 0x120, 0x140);

	RzList *all = rz_mark_all_list(mark);
	mu_assert_eq(rz_list_length(all), 3, "all marks listed");

	rz_list_free(all);
	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_unset() {
	RzMark *mark = rz_mark_new();
	RzMarkItem *a = rz_mark_set(mark, "a", 0, 10);
	rz_mark_set(mark, "b", 5, 15);

	bool res = rz_mark_unset(mark, a);
	mu_assert_true(res, "unset one mark");
	mu_assert_null(rz_mark_get(mark, "a"), "a no longer exists");

	bool res2 = rz_mark_unset_all_off(mark, 6);
	mu_assert_true(res2, "unset all at offset");
	mu_assert_null(rz_mark_get(mark, "b"), "b no longer exists");

	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_rename() {
	RzMark *mark = rz_mark_new();
	RzMarkItem *item = rz_mark_set(mark, "foo", 100, 200);
	mu_assert_notnull(item, "mark added");

	rz_mark_rename(mark, item, "bar");
	mu_assert_null(rz_mark_get(mark, "foo"), "old name no longer exists");

	RzMarkItem *renamed = rz_mark_get(mark, "bar");
	mu_assert_notnull(renamed, "new name exists");
	mu_assert_streq(renamed->name, "bar", "renamed mark name matches");

	mu_assert_true(item == renamed, "renamed item is same object");

	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_set_properties() {
	RzMark *mark = rz_mark_new();
	RzMarkItem *item = rz_mark_set(mark, "foo", 100, 200);
	mu_assert_notnull(item, "mark added");

	rz_mark_item_set_comment(item, "test comment");
	mu_assert_true(item->comment, "set comment works");
	mu_assert_streq(item->comment, "test comment", "comment matches");

	rz_mark_item_set_color(item, "0xFF00FF");
	mu_assert_true(item->color, "set color works");
	mu_assert_streq(item->color, "0xFF00FF", "color matches");

	rz_mark_item_set_realname(item, "real_foo");
	mu_assert_true(item->realname, "set realname works");
	mu_assert_streq(item->realname, "real_foo", "realname matches");

	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_count_and_starts_or_ends() {
	RzMark *mark = rz_mark_new();
	rz_mark_set(mark, "a", 0, 10);
	rz_mark_set(mark, "b", 5, 15);

	int c = rz_mark_count(mark, "*");
	mu_assert_eq(c, 2, "2 marks counted");

	bool so = rz_mark_starts_or_ends(mark, 0, 10);
	mu_assert_true(so, "a starts/ends at 0/10");

	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_layout() {
	mu_assert_eq(sizeof(RzMarkItem), 2 * sizeof(ut64) + 4 * sizeof(void *), "RzMarkItem size");
	mu_assert_eq(rz_offsetof(RzMarkItem, from), 0, "from");
	mu_assert_eq(rz_offsetof(RzMarkItem, to), sizeof(ut64), "to");
	mu_assert_eq(rz_offsetof(RzMarkItem, name), 2 * sizeof(ut64), "name");
	mu_assert_eq(rz_offsetof(RzMarkItem, realname), 2 * sizeof(ut64) + sizeof(void *), "realname");
	mu_assert_eq(rz_offsetof(RzMarkItem, comment), 2 * sizeof(ut64) + 2 * sizeof(void *), "comment");
	mu_assert_eq(rz_offsetof(RzMarkItem, color), 2 * sizeof(ut64) + 3 * sizeof(void *), "color");
	mu_assert_eq(rz_offsetof(RzMarksAtOffset, marks), sizeof(ut64), "marks");
	mu_assert_eq(sizeof(RzMark), 3 * sizeof(void *), "RzMark size");
	mu_assert_eq(rz_offsetof(RzMark, ht_name), 0, "ht_name");
	mu_assert_eq(rz_offsetof(RzMark, items), sizeof(void *), "items");
	mu_assert_eq(rz_offsetof(RzMark, by_off), 2 * sizeof(void *), "by_off");
	mu_assert_eq(sizeof(RzMarkMatchMode), sizeof(int), "RzMarkMatchMode size");
	mu_end;
}

bool test_rz_mark_free_null() {
	rz_mark_free(NULL);
	rz_mark_item_free(NULL);
	mu_end;
}

bool test_rz_mark_unset_all_off_result() {
	RzMark *mark = rz_mark_new();
	mu_assert_false(rz_mark_unset_all_off(mark, 6), "no marks at all");
	rz_mark_set(mark, "a", 0, 10);
	rz_mark_set(mark, "b", 5, 15);
	rz_mark_set(mark, "c", 7, 15);
	mu_assert_false(rz_mark_unset_all_off(mark, 16), "no mark contains the offset");
	mu_assert_eq(rz_mark_count(mark, NULL), 3, "all marks are left");
	mu_assert_true(rz_mark_unset_all_off(mark, 6), "two marks contain the offset");
	mu_assert_eq(rz_mark_count(mark, NULL), 1, "one mark is left");
	mu_assert_notnull(rz_mark_get(mark, "c"), "c is left");
	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_set_own_properties() {
	RzMark *mark = rz_mark_new();
	RzMarkItem *item = rz_mark_set(mark, "foo", 100, 200);

	rz_mark_item_set_comment(item, "a comment");
	rz_mark_item_set_comment(item, item->comment + 2);
	mu_assert_streq(item->comment, "comment", "part of the old comment");

	rz_mark_item_set_color(item, "dark red");
	mu_assert_streq(rz_mark_item_set_color(item, item->color + 5), "red", "part of the old color");

	rz_mark_item_set_realname(item, "a real name");
	rz_mark_item_set_realname(item, item->realname + 2);
	mu_assert_streq(item->realname, "real name", "part of the old real name");
	rz_mark_item_set_realname(item, item->name);
	mu_assert_streq(item->realname, "foo", "the name as real name");

	rz_mark_item_set_realname(item, "");
	mu_assert_null(item->realname, "no real name");
	mu_assert_streq(item->name, "foo", "the name is unchanged");
	rz_mark_item_set_comment(item, NULL);
	mu_assert_null(item->comment, "no comment");
	mu_assert_null(rz_mark_item_set_color(item, ""), "no color");

	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_names() {
	RzMark *mark = rz_mark_new();
	RzMarkItem *foo = rz_mark_set(mark, " foo bar ", 100, 200);
	mu_assert_streq(foo->name, "foo_bar", "filtered name");
	mu_assert_ptreq(foo->realname, foo->name, "the real name is shared");
	mu_assert_ptreq(rz_mark_get(mark, "foo_bar"), foo, "found by the filtered name");
	mu_assert_ptreq(rz_mark_set(mark, "foo bar", 300, 400), foo, "a known name moves the mark");
	mu_assert_null(rz_mark_get_list(mark, 100), "nothing at the old offset");
	mu_assert_eq(rz_list_length(rz_mark_get_list(mark, 300)), 1, "one mark at the new offset");

	RzMarkItem *other = rz_mark_set(mark, "other", 300, 350);
	mu_assert_false(rz_mark_rename(mark, other, "foo_bar"), "the name is used");
	mu_assert_false(rz_mark_rename(mark, other, "other"), "the name is the same");
	mu_assert_streq(other->name, "other", "the name is unchanged");
	mu_assert_eq(rz_mark_count(mark, "f*"), 1, "count by glob");
	mu_assert_eq(rz_mark_unset_glob(mark, "f*"), 1, "unset by glob");
	mu_assert_eq(rz_list_length(rz_mark_get_list(mark, 300)), 1, "the other mark is left");
	rz_mark_unset_all(mark);
	mu_assert_eq(rz_mark_count(mark, NULL), 0, "no marks are left");
	rz_mark_free(mark);
	mu_end;
}

bool test_rz_mark_blank_name() {
	RzMark *mark = rz_mark_new();
	mu_assert_null(rz_mark_set(mark, " \t", 100, 200), "nothing is left of the name");
	mu_assert_eq(rz_mark_count(mark, NULL), 0, "no mark is created");
	mu_assert_null(rz_mark_get_list(mark, 100), "no mark at the offset");
	RzMarkItem *item = rz_mark_set(mark, "foo", 100, 200);
	mu_assert_false(rz_mark_rename(mark, item, " "), "nothing is left of the new name");
	mu_assert_streq(item->name, "foo", "the name is unchanged");
	mu_assert_ptreq(rz_mark_get(mark, "foo"), item, "found by the old name");
	rz_mark_free(mark);
	mu_end;
}

int all_tests(void) {
	mu_run_test(test_rz_mark_blank_name);
	mu_run_test(test_rz_mark_layout);
	mu_run_test(test_rz_mark_free_null);
	mu_run_test(test_rz_mark_unset_all_off_result);
	mu_run_test(test_rz_mark_set_own_properties);
	mu_run_test(test_rz_mark_names);
	mu_run_test(test_rz_mark_get_at);
	mu_run_test(test_rz_mark_get_all_off);
	mu_run_test(test_rz_mark_all_list);
	mu_run_test(test_rz_mark_unset);
	mu_run_test(test_rz_mark_set_properties);
	mu_run_test(test_rz_mark_rename);
	mu_run_test(test_rz_mark_count_and_starts_or_ends);
	return tests_passed != tests_run;
}

mu_main(all_tests)
