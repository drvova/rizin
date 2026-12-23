// SPDX-FileCopyrightText: 2020 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

static bool test_rz_id_storage_toomany(void) {
	bool r;
	ut32 id0, id1, id2;
	RzIDStorage *ids = rz_id_storage_new(20, 22);
	r = rz_id_storage_add(ids, "aaa", &id0);
	mu_assert_true(r, "id0");
	r = rz_id_storage_add(ids, "bbb", &id1);
	mu_assert_true(r, "id1");
	r = rz_id_storage_add(ids, "ccc", &id2);
	mu_assert_false(r, "id2");
	rz_id_storage_free(ids);
	mu_end;
}

static bool test_rz_id_storage_wrong(void) {
	bool r;
	ut32 id0;
	RzIDStorage *ids = rz_id_storage_new(20, 10);
	r = rz_id_storage_add(ids, "aaa", &id0);
	mu_assert_false(r, "id0");
	rz_id_storage_free(ids);
	mu_end;
}

static bool test_rz_id_storage_prev_next_eq_0(void) {
	// test if next reverts prev
	bool r;
	ut32 id0, id1, id2;
	RzIDStorage *ids = rz_id_storage_new(1, 15);
	r = rz_id_storage_add(ids, "aaa", &id0);
	mu_assert_true(r, "id0");
	mu_assert_eq(id0, 1, "id0");
	r = rz_id_storage_add(ids, "bbb", &id1);
	mu_assert_true(r, "id1");
	mu_assert_eq(id1, 2, "id1");
	r = rz_id_storage_add(ids, "ccc", &id2);
	mu_assert_true(r, "id2");
	mu_assert_eq(id2, 3, "id2");
	ut32 id = id1;
	rz_id_storage_get_prev(ids, &id);
	rz_id_storage_get_next(ids, &id);
	rz_id_storage_free(ids);

	mu_assert_eq(id, id1, "rz_id_storage_{next/prev} reversal 0");
	mu_end;
}

static bool test_rz_id_storage_prev_next_eq_1(void) {
	// test if next reverts prev (modulo wrap 1)
	bool r;
	ut32 id, id0, id1, id2;
	RzIDStorage *ids = rz_id_storage_new(0, 15);
	rz_id_storage_add(ids, "bbb", &id0);
	rz_id_storage_add(ids, "aaa", &id1);
	rz_id_storage_add(ids, "ccc", &id2);
	id = id0;
	r = rz_id_storage_get_prev(ids, &id);
	mu_assert_false(r, "get_prev(0) doesnt exist");
	id = id1;
	r = rz_id_storage_get_prev(ids, &id);
	mu_assert_true(r, "get_prev(1) must exist");
	r = rz_id_storage_get_next(ids, &id);
	mu_assert_true(r, "get_prev(1) must exist");
	rz_id_storage_free(ids);

	mu_assert_eq(id, id1, "rz_id_storage_{next/prev} reversal 1");
	mu_end;
}

static bool test_rz_id_storage_prev_next_min(void) {
	// test if next reverts prev (modulo wrap 1)
	bool r;
	ut32 id, id0, id1, id2;
	RzIDStorage *ids = rz_id_storage_new(3, 15);
	rz_id_storage_add(ids, "bbb", &id0);
	rz_id_storage_add(ids, "aaa", &id1);
	rz_id_storage_add(ids, "ccc", &id2);
	id = id0;
	r = rz_id_storage_get_prev(ids, &id);
	mu_assert_false(r, "get_prev(0) doesnt exist");
	id = id1;
	r = rz_id_storage_get_prev(ids, &id);
	mu_assert_true(r, "get_prev(1) must exist");
	r = rz_id_storage_get_next(ids, &id);
	mu_assert_true(r, "get_prev(1) must exist");
	rz_id_storage_free(ids);
	mu_assert_eq(id, id1, "rz_id_storage_{next/prev} reversal 1");
	mu_end;
}

static bool test_rz_id_storage_empty(void) {
	// test if next reverts prev (modulo wrap 2)
	ut32 _id = 0;
	RzIDStorage *ids = rz_id_storage_new(0, 15);
	bool r = rz_id_storage_get_prev(ids, &_id);
	mu_assert_false(r, "get prev from none");
	r = rz_id_storage_get_next(ids, &_id);
	mu_assert_false(r, "get next from none");
	r = rz_id_storage_get_highest(ids, &_id);
	mu_assert_false(r, "get high from none");
	r = rz_id_storage_get_lowest(ids, &_id);
	mu_assert_false(r, "get low from none");
	rz_id_storage_free(ids);

	mu_end;
}

static bool test_rz_id_storage_prev_next_eq_2(void) {
	// test if next reverts prev (modulo wrap 2)
	ut32 id, _id;
	RzIDStorage *ids = rz_id_storage_new(0, 15);
	rz_id_storage_add(ids, "aaa", &_id);
	rz_id_storage_add(ids, "ccc", &_id);
	rz_id_storage_add(ids, "bbb", &id);
	_id = id;
	rz_id_storage_get_prev(ids, &_id);
	rz_id_storage_get_next(ids, &_id);
	rz_id_storage_free(ids);

	mu_assert_eq(id, _id, "rz_id_storage_{next/prev} reversal 2");
	mu_end;
}

static bool test_prevnext(void) {
	RzIDStorage *ids = rz_id_storage_new(5, 10);
	ut32 id[3];
	rz_id_storage_add(ids, "a", &id[0]);
	rz_id_storage_add(ids, "b", &id[1]);
	rz_id_storage_add(ids, "c", &id[2]);

	RzList *ids_list = rz_id_storage_list(ids);
	const char *val0list = rz_list_get_n(ids_list, 0);
	ut32 id0list = id[*val0list - 'a'];
	const char *val1list = rz_list_get_n(ids_list, 1);
	ut32 id1list = id[*val1list - 'a'];
	const char *val2list = rz_list_get_n(ids_list, 2);
	ut32 id2list = id[*val2list - 'a'];

	bool idw;
	ut32 idi = id0list;
	rz_id_storage_get_next(ids, &idi);
	mu_assert_eq(idi, id1list, "next of id0 should be id1");
	rz_id_storage_get_next(ids, &idi);
	mu_assert_eq(idi, id2list, "next of id1 should be id2");
	idw = rz_id_storage_get_next(ids, &idi);
	mu_assert_eq(idw, false, "next of id2 (last) should not exist (-1)");

	rz_id_storage_get_prev(ids, &idi);
	mu_assert_eq(idi, id1list, "prev of id2 should be id1");
	rz_id_storage_get_prev(ids, &idi);
	mu_assert_eq(idi, id0list, "prev of id1 should be id0");
	idw = rz_id_storage_get_prev(ids, &id0list);
	mu_assert_eq(idw, false, "prev of id0 (first) should not exist (-1)");

	ut32 lowid;
	bool l = rz_id_storage_get_lowest(ids, &lowid);
	mu_assert_true(l, "get-lowest must return true");
	mu_assert_eq(lowid, id0list, "lowest should be id0");

	bool h = rz_id_storage_get_highest(ids, &lowid);
	mu_assert_true(h, "get-highest must return true");
	mu_assert_eq(lowid, id2list, "highest should be id2");

	rz_list_free(ids_list);
	rz_id_storage_free(ids);

	mu_end;
}

static bool test_rz_id_storage_power_of_two(void) {
	// the first id is stored in an empty storage whose limit is a power of two
	RzIDStorage *ids = rz_id_storage_new(0, 1);
	ut32 id;
	mu_assert_true(rz_id_storage_add(ids, "a", &id), "add");
	mu_assert_eq(id, 0, "id");
	mu_assert_streq(rz_id_storage_get(ids, id), "a", "get");
	rz_id_storage_free(ids);

	ids = rz_id_storage_new(7, 8);
	mu_assert_true(rz_id_storage_add(ids, "b", &id), "add");
	mu_assert_eq(id, 7, "id");
	mu_assert_streq(rz_id_storage_get(ids, id), "b", "get");
	rz_id_storage_free(ids);
	mu_end;
}

static bool test_rz_id_storage_grow_after_shrink(void) {
	// half of the limit is 13, which is no power of two
	RzIDStorage *ids = rz_id_storage_new(0, 26);
	ut32 id;
	for (ut32 i = 0; i < 20; i++) {
		mu_assert_true(rz_id_storage_add(ids, "a", &id), "add");
	}
	for (ut32 i = 19; i > 3; i--) {
		rz_id_storage_delete(ids, i);
	}
	mu_assert_eq(ids->size, 13, "size");
	for (ut32 i = 4; i < 20; i++) {
		mu_assert_true(rz_id_storage_add(ids, "b", &id), "add");
		mu_assert_eq(id, i, "id");
		mu_assert_streq(rz_id_storage_get(ids, id), "b", "get");
	}
	rz_id_storage_free(ids);
	mu_end;
}

static bool test_rz_id_storage_delete_twice(void) {
	RzIDStorage *ids = rz_id_storage_new(0, 15);
	ut32 id;
	rz_id_storage_add(ids, "a", &id);
	rz_id_storage_add(ids, "b", &id);
	rz_id_storage_add(ids, "c", &id);
	rz_id_storage_delete(ids, 1);
	rz_id_storage_delete(ids, 1);
	// not in use yet
	rz_id_storage_delete(ids, 3);
	mu_assert_true(rz_id_storage_add(ids, "d", &id), "add");
	mu_assert_eq(id, 1, "freed id");
	mu_assert_true(rz_id_storage_add(ids, "e", &id), "add");
	mu_assert_eq(id, 3, "new id");
	mu_assert_streq(rz_id_storage_get(ids, 1), "d", "not overwritten");
	rz_id_storage_free(ids);
	mu_end;
}

static bool delete_all_storage_cb(void *user, void *data, ut32 id) {
	RzIDStorage *ids = user;
	ut32 highest;
	while (rz_id_storage_get_highest(ids, &highest)) {
		rz_id_storage_delete(ids, highest);
	}
	return true;
}

static bool test_rz_id_storage_foreach_delete(void) {
	RzIDStorage *ids = rz_id_storage_new(0, 100);
	ut32 id;
	for (ut32 i = 0; i < 5; i++) {
		rz_id_storage_add(ids, "a", &id);
	}
	mu_assert_true(rz_id_storage_foreach(ids, delete_all_storage_cb, ids), "foreach");
	mu_assert_eq(ids->size, 0, "empty");
	mu_assert_false(rz_id_storage_foreach(ids, delete_all_storage_cb, ids), "foreach on empty storage");
	rz_id_storage_free(ids);
	mu_end;
}

static bool cmp_first_char(void *in, void *incoming, void *user, int *cmp_res) {
	if (user) {
		return false;
	}
	*cmp_res = *(const char *)in - *(const char *)incoming;
	return true;
}

static bool append_cb(void *user, void *data, ut32 id) {
	rz_strbuf_appendf(user, "%s%" PFMT32u " ", (const char *)data, id);
	return true;
}

static void assert_order(ROIDStorage *st, const char *expected, bool *ok) {
	RzStrBuf sb;
	rz_strbuf_init(&sb);
	rz_oids_foreach_prev(st, append_cb, &sb);
	*ok = !strcmp(rz_strbuf_get(&sb), expected);
	rz_strbuf_fini(&sb);
}

static bool test_rz_oids_order(void) {
	bool ok;
	ut32 id, od;
	ROIDStorage *st = rz_oids_new(0, 100);
	st->cmp = cmp_first_char;
	const char *names[] = { "d", "b", "e", "a", "c", "f" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		mu_assert_true(rz_oids_insert(st, (void *)names[i], &id, &od, NULL), "insert");
		mu_assert_eq(id, i, "id");
	}
	assert_order(st, "a3 b1 c4 d0 e2 f5 ", &ok);
	mu_assert_true(ok, "sorted");
	mu_assert_eq(rz_oids_find(st, "c", NULL), 2, "find");
	mu_assert_streq(rz_oids_last(st), "a", "last");
	mu_assert_streq(rz_oids_first(st), "f", "first");

	mu_assert_true(rz_oids_to_front(st, 1), "to front");
	mu_assert_true(rz_oids_to_rear(st, 5), "to rear");
	assert_order(st, "f5 a3 c4 d0 e2 b1 ", &ok);
	mu_assert_true(ok, "moved");
	mu_assert_true(rz_oids_get_od(st, 4, &od), "get order");
	mu_assert_eq(od, 2, "order");
	mu_assert_true(rz_oids_get_id(st, 3, &id), "get id");
	mu_assert_eq(id, 0, "id");

	mu_assert_true(rz_oids_sort(st, NULL), "sort");
	assert_order(st, "a3 b1 c4 d0 e2 f5 ", &ok);
	mu_assert_true(ok, "sorted again");
	mu_assert_streq(rz_oids_otake(st, 1), "b", "take by order");
	mu_assert_streq(rz_oids_take(st, 2), "e", "take by id");
	assert_order(st, "a3 c4 d0 f5 ", &ok);
	mu_assert_true(ok, "taken");
	rz_oids_free(st);
	mu_end;
}

static bool test_rz_oids_insert_fail(void) {
	ut32 id, od;
	ROIDStorage *st = rz_oids_new(0, 100);
	st->cmp = cmp_first_char;
	mu_assert_true(rz_oids_insert(st, "a", &id, &od, NULL), "insert");
	mu_assert_false(rz_oids_insert(st, "b", &id, &od, st), "insert with failing comparison");
	mu_assert_null(rz_oids_get(st, 1), "not stored");
	mu_assert_true(rz_oids_insert(st, "c", &id, &od, NULL), "insert");
	mu_assert_eq(id, 1, "id is free again");
	rz_oids_free(st);
	mu_end;
}

static bool delete_all_oids_cb(void *user, void *data, ut32 id) {
	ROIDStorage *st = user;
	while (st->ptop) {
		rz_oids_odelete(st, 0);
	}
	return true;
}

static bool test_rz_oids_foreach_delete(void) {
	ut32 id, od;
	ROIDStorage *st = rz_oids_new(0, 100);
	for (ut32 i = 0; i < 5; i++) {
		rz_oids_add(st, "a", &id, &od);
	}
	mu_assert_true(rz_oids_foreach(st, delete_all_oids_cb, st), "foreach");
	mu_assert_eq(st->ptop, 0, "empty");
	rz_oids_free(st);
	mu_end;
}

// The Odin version relies on these layouts, see librz/util/odin/idpool.odin.
static bool test_rz_id_storage_layout(void) {
	mu_assert_eq(rz_offsetof(RzIDStorage, pool), 0, "pool");
	mu_assert_eq(rz_offsetof(RzIDStorage, data), sizeof(void *), "data");
	mu_assert_eq(rz_offsetof(RzIDStorage, top_id), 2 * sizeof(void *), "top_id");
	mu_assert_eq(rz_offsetof(RzIDStorage, size), 2 * sizeof(void *) + 4, "size");
	mu_assert_eq(sizeof(RzIDStorage), 2 * sizeof(void *) + 8, "size of RzIDStorage");
	mu_assert_eq(rz_offsetof(ROIDStorage, permutation), 0, "permutation");
	mu_assert_eq(rz_offsetof(ROIDStorage, psize), sizeof(void *), "psize");
	mu_assert_eq(rz_offsetof(ROIDStorage, ptop), sizeof(void *) + 4, "ptop");
	mu_assert_eq(rz_offsetof(ROIDStorage, data), sizeof(void *) + 8, "data");
	mu_assert_eq(rz_offsetof(ROIDStorage, cmp), 2 * sizeof(void *) + 8, "cmp");
	mu_assert_eq(sizeof(ROIDStorage), 3 * sizeof(void *) + 8, "size of ROIDStorage");
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_rz_id_storage_prev_next_eq_0);
	mu_run_test(test_rz_id_storage_prev_next_eq_1);
	mu_run_test(test_rz_id_storage_prev_next_eq_2);
	mu_run_test(test_rz_id_storage_prev_next_min);
	mu_run_test(test_rz_id_storage_toomany);
	mu_run_test(test_prevnext);
	mu_run_test(test_rz_id_storage_empty);
	mu_run_test(test_rz_id_storage_wrong);
	mu_run_test(test_rz_id_storage_power_of_two);
	mu_run_test(test_rz_id_storage_grow_after_shrink);
	mu_run_test(test_rz_id_storage_delete_twice);
	mu_run_test(test_rz_id_storage_foreach_delete);
	mu_run_test(test_rz_oids_order);
	mu_run_test(test_rz_oids_insert_fail);
	mu_run_test(test_rz_oids_foreach_delete);
	mu_run_test(test_rz_id_storage_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
