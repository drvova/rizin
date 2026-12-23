// SPDX-FileCopyrightText: pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <sdb.h>
#include <rz_util/rz_file.h>
#include "minunit.h"

bool test_sdb_array_push_pop(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	char *p;

	sdb_array_push(db, "foo", "foo");
	sdb_array_push(db, "foo", "bar");
	sdb_array_push(db, "foo", "cow");

	mu_assert_streq(sdb_const_get(db, "foo"), "cow,bar,foo", "Not all items found");

	p = sdb_array_pop(db, "foo");
	mu_assert_streq(p, "cow", "cow was not at the top");
	free(p);

	p = sdb_array_pop(db, "foo");
	mu_assert_streq(p, "bar", "bar was not at the top");
	free(p);

	p = sdb_array_pop(db, "foo");
	mu_assert_streq(p, "foo", "foo was not at the top");
	free(p);

	p = sdb_array_pop(db, "foo");
	mu_assert_eq((int)(size_t)p, (int)(size_t)NULL, "there shouldn't be any element in the array");
	free(p);

	sdb_free(db);
	mu_end;
}

bool test_sdb_array_add_remove(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	sdb_array_add(db, "foo", "foo");
	sdb_array_add(db, "foo", "bar");
	sdb_array_add(db, "foo", "cow");

	mu_assert_streq(sdb_const_get(db, "foo"), "foo,bar,cow", "Not all items found");

	sdb_array_remove(db, "foo", "bar");
	mu_assert_streq(sdb_const_get(db, "foo"), "foo,cow", "bar was not deleted");
	sdb_array_remove(db, "foo", "nothing");
	mu_assert_streq(sdb_const_get(db, "foo"), "foo,cow", "nothing should be deleted");
	sdb_array_remove(db, "foo", "cow");
	sdb_array_remove(db, "foo", "foo");
	mu_assert_eq((int)(size_t)sdb_const_get(db, "foo"), (int)(size_t)NULL, "all elements should be deleted");

	sdb_free(db);
	mu_end;
}

bool test_sdb_array_get_num(void) {
	Sdb *db = sdb_new(NULL, NULL, false);
	ut64 num = 0;

	sdb_array_push(db, "foo", "10");
	sdb_array_push(db, "foo", "20");
	sdb_array_push(db, "foo", "30");
	mu_assert_true(sdb_array_get_num(db, "foo", 0, &num), "index 0");
	mu_assert_eq(num, 30, "index 0 should be 30");

	mu_assert_true(sdb_array_get_num(db, "foo", 1, &num), "index 1");
	mu_assert_eq(num, 20, "index 1 should be 20");

	mu_assert_false(sdb_array_get_num(db, "foo", 3, &num), "index out of range");

	mu_assert_false(sdb_array_get_num(db, "cow", 0, &num), "missing key");

	sdb_free(db);
	mu_end;
}

bool test_sdb_array_elements(void) {
	Sdb *db = sdb_new0();
	mu_assert_true(sdb_array_set(db, "a", 3, "a"), "the index is ignored for a new array");
	mu_assert_true(sdb_array_set(db, "a", 3, "d"), "set behind the end");
	mu_assert_streq(sdb_const_get(db, "a"), "a,,,d", "filled with empty elements");
	mu_assert_true(sdb_array_set(db, "a", 1, "long"), "set");
	mu_assert_true(sdb_array_insert(db, "a", 2, "x"), "insert");
	mu_assert_true(sdb_array_insert(db, "a", 0, "0"), "insert at the start");
	mu_assert_true(sdb_array_insert(db, "a", -1, "z"), "insert at the end");
	mu_assert_streq(sdb_const_get(db, "a"), "0,a,long,x,,d,z", "all elements");
	mu_assert_eq(sdb_array_size(db, "a"), 7, "size");
	mu_assert_eq(sdb_array_length(db, "a"), 6, "length without empty elements");
	mu_assert_eq(sdb_array_indexof(db, "a", "long"), 2, "index");
	mu_assert_eq(sdb_array_indexof(db, "a", "lon"), -1, "no index");
	mu_assert_true(sdb_array_contains(db, "a", "x"), "contains");
	mu_assert_false(sdb_array_contains(db, "a", "lon"), "does not contain");
	mu_assert_streq_free(sdb_array_get(db, "a", 0), "0", "first");
	mu_assert_streq_free(sdb_array_get(db, "a", 2), "long", "third");
	mu_assert_streq_free(sdb_array_get(db, "a", -1), "z", "last");
	mu_assert_streq_free(sdb_array_get(db, "a", -7), "0", "first from the end");
	mu_assert_null(sdb_array_get(db, "a", 7), "behind the end");
	mu_assert_null(sdb_array_get(db, "a", -8), "in front of the start");
	mu_assert_eq(sdb_array_delete(db, "a", 4), 1, "delete");
	mu_assert_eq(sdb_array_delete(db, "a", -1), 1, "delete the last one");
	mu_assert_eq(sdb_array_delete(db, "a", 5), 0, "delete behind the end");
	mu_assert_eq(sdb_array_unset(db, "a", 0), 1, "unset");
	mu_assert_streq(sdb_const_get(db, "a"), ",a,long,x,d", "remaining elements");
	sdb_free(db);
	mu_end;
}

bool test_sdb_array_sorted(void) {
	Sdb *db = sdb_new0();
	mu_assert_eq(sdb_array_add_sorted(db, "s", "b"), 0, "add to a new array");
	mu_assert_eq(sdb_array_add_sorted(db, "s", "d,a,c"), 0, "add several");
	mu_assert_streq(sdb_const_get(db, "s"), "a,b,c,d", "sorted strings");
	mu_assert_eq(sdb_array_add_sorted(db, "s", ""), 1, "add nothing");
	sdb_set(db, "s", "c,ab,a");
	sdb_array_sort(db, "s");
	mu_assert_streq(sdb_const_get(db, "s"), "a,ab,c", "sort strings");
	sdb_set(db, "n", "0x10,2,9");
	sdb_array_sort_num(db, "n");
	mu_assert_streq(sdb_const_get(db, "n"), "2,9,16", "sort numbers");
	sdb_array_add_sorted_num(db, "n", 10);
	sdb_array_add_sorted_num(db, "n", 20);
	mu_assert_streq(sdb_const_get(db, "n"), "2,9,0xa,16,0x14", "sorted numbers");
	mu_assert_eq(sdb_array_remove_num(db, "n", 10), 1, "remove");
	mu_assert_eq(sdb_array_remove_num(db, "n", 11), 0, "remove missing");
	sdb_array_add_num(db, "n", 2);
	sdb_array_add_num(db, "n", 300);
	mu_assert_streq(sdb_const_get(db, "n"), "2,9,16,0x14,0x12c", "added numbers");
	mu_assert_true(sdb_array_contains_num(db, "n", 300), "contains");
	mu_assert_eq(sdb_array_pop_num(db, "n"), 2, "pop");
	sdb_free(db);
	mu_end;
}

bool test_sdb_array_pop_tail(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "a", "1,2,");
	mu_assert_streq_free(sdb_array_pop_tail(db, "a"), "", "empty element");
	mu_assert_streq_free(sdb_array_pop_tail(db, "a"), "2", "second element");
	mu_assert_streq(sdb_const_get(db, "a"), "1", "first element is left");
	mu_assert_streq_free(sdb_array_pop_tail(db, "a"), "1", "only element");
	mu_assert_null(sdb_const_get(db, "a"), "no element is left");
	mu_assert_null(sdb_array_pop_tail(db, "a"), "nothing to pop");
	sdb_free(db);
	mu_end;
}

bool test_sdb_array_extreme_index(void) {
	Sdb *db = sdb_new0();
	sdb_set(db, "a", "1,2");
	mu_assert_null(sdb_array_get(db, "a", ST32_MIN), "lowest index");
	mu_assert_null(sdb_array_get(db, "a", ST32_MAX), "highest index");
	mu_assert_false(sdb_array_set(db, "a", ST32_MAX, "123456"), "value would be too long");
	mu_assert_streq(sdb_const_get(db, "a"), "1,2", "unchanged");
	sdb_free(db);
	mu_end;
}

bool test_sdb_array_on_disk(void) {
	const char *path = ".sdb_array_db";
	Sdb *db = sdb_new(NULL, path, 0);
	sdb_set(db, "append", "1,2");
	sdb_set(db, "prepend", "1,2");
	sdb_set(db, "sorted", "1,3");
	sdb_sync(db);
	sdb_free(db);

	db = sdb_new(NULL, path, 0);
	sdb_array_append(db, "append", "3");
	sdb_array_prepend(db, "prepend", "0");
	sdb_array_add_sorted(db, "sorted", "2,4");
	char *appended = sdb_get(db, "append");
	char *prepended = sdb_get(db, "prepend");
	char *sorted = sdb_get(db, "sorted");
	sdb_free(db);
	rz_file_rm(path);
	mu_assert_streq_free(appended, "1,2,3", "appended");
	mu_assert_streq_free(prepended, "0,1,2", "prepended");
	mu_assert_streq_free(sorted, "1,2,3,4", "sorted");
	mu_end;
}

int all_tests() {
	mu_run_test(test_sdb_array_push_pop);
	mu_run_test(test_sdb_array_add_remove);
	mu_run_test(test_sdb_array_get_num);
	mu_run_test(test_sdb_array_elements);
	mu_run_test(test_sdb_array_sorted);
	mu_run_test(test_sdb_array_pop_tail);
	mu_run_test(test_sdb_array_extreme_index);
	mu_run_test(test_sdb_array_on_disk);
	return tests_passed != tests_run;
}

int main(int argc, char **argv) {
	return all_tests();
}
