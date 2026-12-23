// SPDX-FileCopyrightText: 2020 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include "minunit.h"

static bool test_rz_id_pool_broken_parameters(void) {
	mu_assert_ptreq(rz_id_pool_new(42, 3), NULL, "broken parameters");
	mu_end;
}

static bool test_rz_id_pool_start_id(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 grabbed;
	rz_id_pool_grab_id(pool, &grabbed);
	rz_id_pool_free(pool);
	mu_assert_eq(grabbed, 3, "start_id");
	mu_end;
}

static bool test_rz_id_pool_id_reuse0(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 grabbed[3];
	rz_id_pool_grab_id(pool, &grabbed[0]);
	rz_id_pool_grab_id(pool, &grabbed[1]);
	rz_id_pool_kick_id(pool, grabbed[0]);
	rz_id_pool_grab_id(pool, &grabbed[2]);
	rz_id_pool_free(pool);
	mu_assert_eq(grabbed[0], grabbed[2], "id_reuse0");
	mu_end;
}

static bool test_rz_id_pool_id_reuse1(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 grabbed[3];
	rz_id_pool_grab_id(pool, &grabbed[0]);
	rz_id_pool_grab_id(pool, &grabbed[1]);
	rz_id_pool_kick_id(pool, grabbed[1]);
	rz_id_pool_grab_id(pool, &grabbed[2]);
	rz_id_pool_free(pool);
	mu_assert_eq(grabbed[1], grabbed[2], "id_reuse1");
	mu_end;
}

static bool test_rz_id_pool_id_unique(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 grabbed[2];
	rz_id_pool_grab_id(pool, &grabbed[0]);
	rz_id_pool_grab_id(pool, &grabbed[1]);
	rz_id_pool_free(pool);
	mu_assert_neq(grabbed[0], grabbed[1], "id_unique");
	mu_end;
}

static bool test_rz_id_pool_id_end_of_pool(void) {
	RzIDPool *pool = rz_id_pool_new(0, 1);
	ut32 grabbed;
	rz_id_pool_grab_id(pool, &grabbed);
	rz_id_pool_grab_id(pool, &grabbed);
	const bool result = rz_id_pool_grab_id(pool, &grabbed);
	rz_id_pool_free(pool);
	mu_assert_false(result, "id_end_of_pool");
	mu_end;
}

static bool test_rz_id_pool_initial_pattern(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 grabbed[3];
	rz_id_pool_grab_id(pool, &grabbed[0]);
	rz_id_pool_grab_id(pool, &grabbed[1]);
	rz_id_pool_grab_id(pool, &grabbed[2]);
	rz_id_pool_free(pool);
	mu_assert_true(grabbed[0] < grabbed[1] && grabbed[1] < grabbed[2], "initial_pattern");
	mu_end;
}

static bool test_rz_id_pool_kick_twice(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 grabbed[4];
	for (size_t i = 0; i < 4; i++) {
		mu_assert_true(rz_id_pool_grab_id(pool, &grabbed[i]), "grab");
	}
	mu_assert_true(rz_id_pool_kick_id(pool, grabbed[1]), "first kick");
	mu_assert_false(rz_id_pool_kick_id(pool, grabbed[1]), "second kick");
	mu_assert_true(rz_id_pool_kick_id(pool, grabbed[3]), "first kick of the last id");
	mu_assert_false(rz_id_pool_kick_id(pool, grabbed[3]), "second kick of the last id");

	ut32 id;
	mu_assert_true(rz_id_pool_grab_id(pool, &id), "grab");
	mu_assert_eq(id, 4, "freed id");
	mu_assert_true(rz_id_pool_grab_id(pool, &id), "grab");
	mu_assert_eq(id, 6, "next id");
	mu_assert_true(rz_id_pool_grab_id(pool, &id), "grab");
	mu_assert_eq(id, 7, "next id");
	rz_id_pool_free(pool);
	mu_end;
}

static bool test_rz_id_pool_kick_unused(void) {
	RzIDPool *pool = rz_id_pool_new(3, 42);
	ut32 id;
	mu_assert_true(rz_id_pool_grab_id(pool, &id), "grab");
	mu_assert_false(rz_id_pool_kick_id(pool, 2), "below the first id");
	mu_assert_false(rz_id_pool_kick_id(pool, 4), "not grabbed yet");
	mu_assert_false(rz_id_pool_kick_id(pool, 100), "above the last id");
	mu_assert_true(rz_id_pool_grab_id(pool, &id), "grab");
	mu_assert_eq(id, 4, "next id");
	rz_id_pool_free(pool);
	mu_end;
}

// The Odin version relies on this layout, see librz/util/odin/idpool.odin.
static bool test_rz_id_pool_layout(void) {
	mu_assert_eq(rz_offsetof(RzIDPool, start_id), 0, "start_id");
	mu_assert_eq(rz_offsetof(RzIDPool, last_id), 4, "last_id");
	mu_assert_eq(rz_offsetof(RzIDPool, next_id), 8, "next_id");
	mu_assert_eq(rz_offsetof(RzIDPool, freed_ids), 8 + sizeof(void *), "freed_ids");
	mu_assert_eq(sizeof(RzIDPool), 8 + 2 * sizeof(void *), "size");
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_rz_id_pool_broken_parameters);
	mu_run_test(test_rz_id_pool_start_id);
	mu_run_test(test_rz_id_pool_id_reuse0);
	mu_run_test(test_rz_id_pool_id_reuse1);
	mu_run_test(test_rz_id_pool_id_unique);
	mu_run_test(test_rz_id_pool_id_end_of_pool);
	mu_run_test(test_rz_id_pool_initial_pattern);
	mu_run_test(test_rz_id_pool_kick_twice);
	mu_run_test(test_rz_id_pool_kick_unused);
	mu_run_test(test_rz_id_pool_layout);
	return tests_passed != tests_run;
}

mu_main(all_tests)
