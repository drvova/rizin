// SPDX-FileCopyrightText: 2017 Lowly Worm <cutlassc91@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_skiplist.h>
#include <rz_util.h>
#include "minunit.h"

int cmp_int(int a, int b, void *user) {
	return (a > b) - (a < b);
}

bool test_empty(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	RzSkipListNode *it;
	void *data;

	rz_skiplist_foreach (list, it, data) {
		mu_fail("there shouldn't be any element in the list");
	}
	mu_assert_eq(rz_skiplist_length(list), 0, "No element in the list");
	rz_skiplist_free(list);
	mu_end;
}

bool test_oneelement(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	RzSkipListNode *it;
	void *data;

	rz_skiplist_insert(list, (void *)(intptr_t)(3));
	rz_skiplist_foreach (list, it, data) {
		if ((int)(intptr_t)data != 3) {
			mu_fail("there shouldn't be any element apart from 3");
		}
	}
	mu_assert_eq(rz_skiplist_length(list), 1, "Only one element in the list");
	rz_skiplist_free(list);
	mu_end;
}

bool test_insert(void) {
	int i;
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	RzSkipListNode *n;
	// Add 100 items.
	for (i = 0; i < 100; i++) {
		rz_skiplist_insert(list, (void *)(intptr_t)i);
	}

	n = rz_skiplist_find(list, (void *)(intptr_t)33);
	mu_assert_notnull(n, "33 should be in the list");
	mu_assert_eq((int)(intptr_t)n->data, 33, "33 should be the data");
	n = rz_skiplist_find(list, (void *)(intptr_t)50);
	mu_assert_notnull(n, "50 should be in the list");
	mu_assert_eq((int)(intptr_t)n->data, 50, "50 should be the data");
	// check first element
	n = rz_skiplist_find(list, (void *)(intptr_t)0);
	mu_assert_notnull(n, "0 should be in the list");
	mu_assert_eq((int)(intptr_t)n->data, 0, "0 should be the data");
	// check last element
	n = rz_skiplist_find(list, (void *)(intptr_t)99);
	mu_assert_notnull(n, "99 should be in the list");
	mu_assert_eq((int)(intptr_t)n->data, 99, "99 should be the data");
	mu_assert_eq(rz_skiplist_length(list), 100, "Four elements in the list");

	// check non existing items
	n = rz_skiplist_find(list, (void *)(intptr_t)150);
	mu_assert_null(n, "150 shouldn't be in the list");
	n = rz_skiplist_find(list, (void *)(intptr_t)(-10));
	mu_assert_null(n, "-10 shouldn't be in the list");

	rz_skiplist_free(list);
	mu_end;
}

bool test_insert_existing(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	int i;
	// Add 100 items.
	for (i = 0; i < 100; i++) {
		rz_skiplist_insert(list, (void *)(intptr_t)i);
	}

	mu_assert_eq(rz_skiplist_length(list), 100, "list should contain 100 elements");
	// try to insert again the element 0
	rz_skiplist_insert(list, (void *)(intptr_t)0);
	mu_assert_eq(rz_skiplist_length(list), 100, "list should still contain 100 elements");
	// try to insert again the element 50
	rz_skiplist_insert(list, (void *)(intptr_t)50);
	mu_assert_eq(rz_skiplist_length(list), 100, "list should still contain 100 elements");
	// try to insert again the element 99
	rz_skiplist_insert(list, (void *)(intptr_t)99);
	mu_assert_eq(rz_skiplist_length(list), 100, "list should still contain 100 elements");

	rz_skiplist_free(list);
	mu_end;
}

bool test_purge(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	rz_skiplist_insert(list, (void *)(intptr_t)3);
	rz_skiplist_insert(list, (void *)(intptr_t)1);
	rz_skiplist_insert(list, (void *)(intptr_t)30);
	rz_skiplist_insert(list, (void *)(intptr_t)40);
	mu_assert_eq(rz_skiplist_length(list), 4, "the list should contain four elements");
	rz_skiplist_purge(list);
	mu_assert_eq(rz_skiplist_length(list), 0, "the list should be empty at this point");
	rz_skiplist_insert(list, (void *)(intptr_t)4);
	rz_skiplist_insert(list, (void *)(intptr_t)2);
	mu_assert_eq(rz_skiplist_length(list), 2, "the list should contain two new elements");
	rz_skiplist_free(list);
	mu_end;
}

bool test_delete(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	rz_skiplist_insert(list, (void *)(intptr_t)3);
	rz_skiplist_insert(list, (void *)(intptr_t)1);
	rz_skiplist_insert(list, (void *)(intptr_t)30);
	rz_skiplist_insert(list, (void *)(intptr_t)40);

	// remove an element in the middle of the list
	rz_skiplist_delete(list, (void *)(intptr_t)3);
	mu_assert_eq(rz_skiplist_length(list), 3, "element 3 should be deleted");
	// remove last element of the list
	rz_skiplist_delete(list, (void *)(intptr_t)40);
	mu_assert_eq(rz_skiplist_length(list), 2, "element 40 should be deleted");
	// remove first element of the list
	rz_skiplist_delete(list, (void *)(intptr_t)1);
	mu_assert_eq(rz_skiplist_length(list), 1, "element 1 should be deleted");

	rz_skiplist_insert(list, (void *)(intptr_t)50);
	mu_assert_eq(rz_skiplist_length(list), 2, "element 50 should be inserted after deleting other elements");

	// remove non existing element
	rz_skiplist_delete(list, (void *)(intptr_t)200);
	mu_assert_eq(rz_skiplist_length(list), 2, "no element should be deleted");

	rz_skiplist_free(list);
	mu_end;
}

bool test_join(void) {
	RzSkipList *l1 = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	rz_skiplist_insert(l1, (void *)(intptr_t)3);
	rz_skiplist_insert(l1, (void *)(intptr_t)1);
	rz_skiplist_insert(l1, (void *)(intptr_t)30);
	rz_skiplist_insert(l1, (void *)(intptr_t)40);

	RzSkipList *l2 = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	rz_skiplist_insert(l2, (void *)(intptr_t)10);
	rz_skiplist_insert(l2, (void *)(intptr_t)4);
	rz_skiplist_insert(l2, (void *)(intptr_t)1);

	rz_skiplist_join(l1, l2);
	mu_assert("10 is in l1", rz_skiplist_find(l1, (void *)(intptr_t)10));
	mu_assert("4 is in l1", rz_skiplist_find(l1, (void *)(intptr_t)4));
	mu_assert("1 is in l1", rz_skiplist_find(l1, (void *)(intptr_t)1));
	mu_assert("3 is still in l1", rz_skiplist_find(l1, (void *)(intptr_t)3));
	mu_assert_eq(rz_skiplist_length(l1), 6, "no double elements when joining");

	rz_skiplist_free(l1);
	rz_skiplist_free(l2);
	mu_end;
}

bool test_delete_node(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	mu_assert_false(rz_skiplist_delete_node(list, NULL), "NULL is not in the list");
	mu_assert_false(rz_skiplist_delete_node(list, list->head), "the header can't be deleted");
	for (int i = 0; i < 100; i++) {
		rz_skiplist_insert(list, (void *)(intptr_t)i);
	}
	RzSkipList *other = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	RzSkipListNode *foreign = rz_skiplist_insert(other, (void *)(intptr_t)50);
	mu_assert_false(rz_skiplist_delete_node(list, foreign), "a node of another list must not be deleted");
	mu_assert_eq(rz_skiplist_length(list), 100, "nothing is deleted");
	for (int i = 1; i < 100; i += 2) {
		RzSkipListNode *n = rz_skiplist_find(list, (void *)(intptr_t)i);
		mu_assert_true(rz_skiplist_delete_node(list, n), "the node should be deleted");
	}
	mu_assert_eq(rz_skiplist_length(list), 50, "half of the elements are left");
	RzSkipListNode *it;
	void *data;
	int expected = 0;
	rz_skiplist_foreach (list, it, data) {
		mu_assert_eq((int)(intptr_t)data, expected, "the even elements are left in order");
		expected += 2;
	}
	mu_assert_eq(expected, 100, "all even elements are left");
	rz_skiplist_free(list);
	rz_skiplist_free(other);
	mu_end;
}

static int freed_count;

static void count_free(void *data) {
	freed_count++;
	free(data);
}

static int cmp_str(const void *a, const void *b, void *user) {
	return strcmp(a, b);
}

bool test_join_ownership(void) {
	freed_count = 0;
	RzSkipList *l1 = rz_skiplist_new(count_free, cmp_str);
	RzSkipList *l2 = rz_skiplist_new(count_free, cmp_str);
	rz_skiplist_insert(l1, rz_str_dup("a"));
	rz_skiplist_insert(l1, rz_str_dup("c"));
	rz_skiplist_insert(l2, rz_str_dup("a"));
	rz_skiplist_insert(l2, rz_str_dup("b"));

	rz_skiplist_join(l1, l2);
	mu_assert_eq(freed_count, 1, "only the duplicate is freed");
	mu_assert_true(rz_skiplist_empty(l2), "l2 is empty");
	mu_assert_eq(rz_skiplist_length(l1), 3, "l1 has all elements");
	mu_assert_streq((char *)rz_skiplist_get_n(l1, 0), "a", "1st element");
	mu_assert_streq((char *)rz_skiplist_get_n(l1, 1), "b", "moved element");
	mu_assert_streq((char *)rz_skiplist_get_n(l1, 2), "c", "3rd element");

	rz_skiplist_join(l1, l1);
	mu_assert_eq(freed_count, 1, "joining a list with itself does not free its elements");
	mu_assert_eq(rz_skiplist_length(l1), 3, "joining a list with itself keeps its elements");

	rz_skiplist_free(l1);
	rz_skiplist_free(l2);
	mu_assert_eq(freed_count, 4, "every element is freed once");
	mu_end;
}

bool test_lookup(void) {
	RzSkipList *list = rz_skiplist_new(NULL, (RzListComparator)cmp_int);
	mu_assert_true(rz_skiplist_empty(list), "new list is empty");
	mu_assert_null(rz_skiplist_get_first(list), "no first element");
	mu_assert_null(rz_skiplist_get_first(NULL), "no list");
	mu_assert_null(rz_skiplist_get_n(NULL, 0), "no list");
	for (int i = 10; i <= 50; i += 10) {
		rz_skiplist_insert(list, (void *)(intptr_t)i);
	}
	mu_assert_false(rz_skiplist_empty(list), "list is not empty");
	mu_assert_eq((intptr_t)rz_skiplist_get_first(list), 10, "first");
	mu_assert_eq((intptr_t)rz_skiplist_get_n(list, 4), 50, "last");
	mu_assert_null(rz_skiplist_get_n(list, 5), "past the end");
	mu_assert_null(rz_skiplist_get_n(list, -1), "negative index");
	mu_assert_eq((intptr_t)rz_skiplist_get_geq(list, (void *)(intptr_t)20), 20, "equal");
	mu_assert_eq((intptr_t)rz_skiplist_get_geq(list, (void *)(intptr_t)21), 30, "greater");
	mu_assert_null(rz_skiplist_get_geq(list, (void *)(intptr_t)51), "none greater");
	mu_assert_eq((intptr_t)rz_skiplist_get_leq(list, (void *)(intptr_t)20), 20, "equal");
	mu_assert_eq((intptr_t)rz_skiplist_get_leq(list, (void *)(intptr_t)19), 10, "less");
	mu_assert_null(rz_skiplist_get_leq(list, (void *)(intptr_t)9), "none less");

	RzList *copy = rz_skiplist_to_list(list);
	mu_assert_eq(rz_list_length(copy), 5, "all elements in the list");
	mu_assert_eq((intptr_t)rz_list_get_n(copy, 0), 10, "first in list");
	mu_assert_eq((intptr_t)rz_list_get_n(copy, 4), 50, "last in list");
	rz_list_free(copy);
	rz_skiplist_free(list);
	mu_end;
}

// The Odin port accesses the same structures.
bool test_skiplist_layout(void) {
	mu_assert_eq(rz_offsetof(RzSkipListNode, data), 0, "data");
	mu_assert_eq(rz_offsetof(RzSkipListNode, forward), sizeof(void *), "forward");
	mu_assert_eq(sizeof(RzSkipListNode), 2 * sizeof(void *), "size");
	mu_assert_eq(rz_offsetof(RzSkipList, head), 0, "head");
	mu_assert_eq(rz_offsetof(RzSkipList, list_level), sizeof(void *), "list_level");
	mu_assert_eq(rz_offsetof(RzSkipList, size), sizeof(void *) + 4, "size");
	mu_assert_eq(rz_offsetof(RzSkipList, freefn), sizeof(void *) + 8, "freefn");
	mu_assert_eq(rz_offsetof(RzSkipList, compare), 2 * sizeof(void *) + 8, "compare");
	mu_assert_eq(sizeof(RzSkipList), 3 * sizeof(void *) + 8, "size");
	mu_end;
}

int all_tests() {
	mu_run_test(test_empty);
	mu_run_test(test_oneelement);
	mu_run_test(test_insert);
	mu_run_test(test_insert_existing);
	mu_run_test(test_purge);
	mu_run_test(test_delete);
	mu_run_test(test_join);
	mu_run_test(test_delete_node);
	mu_run_test(test_join_ownership);
	mu_run_test(test_lookup);
	mu_run_test(test_skiplist_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
