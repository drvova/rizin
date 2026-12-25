// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_platform.h>
#include <rz_util.h>
#include "minunit.h"

static bool write_sdb(const char *directory, const char *file, const char *pairs[][2], size_t count) {
	char *path = rz_file_path_join(directory, file);
	Sdb *sdb = sdb_new(NULL, path, 0);
	for (size_t i = 0; i < count; i++) {
		sdb_set(sdb, pairs[i][0], pairs[i][1]);
	}
	const bool ok = sdb_sync(sdb);
	sdb_free(sdb);
	free(path);
	return ok;
}

bool test_platform_target_index(void) {
	char *directory = rz_file_tmpdir();
	const char *first[][2] = {
		{ "SHARED", "name" }, { "SHARED.address", "0x1000" }, { "SHARED.comment", "of the first" },
		{ "OLD", "name" }, { "OLD.address", "0x2000" }
	};
	const char *second[][2] = {
		{ "NEW", "name" }, { "NEW.address", "0x1000" }, { "NEW.comment", "of the second" }
	};
	const char *broken[][2] = { { "BROKEN", "name" } };
	char *prefix = rz_str_newf("test%d", rz_sys_getpid());
	char *names[3];
	for (size_t i = 0; i < 3; i++) {
		names[i] = rz_str_newf("%s-cpu-p%u.sdb", prefix, (ut32)i);
	}
	mu_assert_true(write_sdb(directory, names[0], first, RZ_ARRAY_SIZE(first)), "first file");
	mu_assert_true(write_sdb(directory, names[1], second, RZ_ARRAY_SIZE(second)), "second file");
	mu_assert_true(write_sdb(directory, names[2], broken, RZ_ARRAY_SIZE(broken)), "broken file");

	RzPlatformTargetIndex *index = rz_platform_target_index_new();
	mu_assert_true(rz_platform_target_index_init(index, prefix, "cpu", "p0", directory), "load");
	mu_assert_eq(ht_up_size(index->platforms), 2, "items");
	RzPlatformItem *item = ht_up_find(index->platforms, 0x1000, NULL);
	mu_assert_notnull(item, "item");
	mu_assert_streq(item->name, "SHARED", "name");
	mu_assert_streq(item->comment, "of the first", "comment");
	// The items which exist already are kept, and the new ones do not leak.
	mu_assert_true(rz_platform_target_index_load_sdb(index, index->path), "load again");
	mu_assert_eq(ht_up_size(index->platforms), 2, "items");

	mu_assert_true(rz_platform_target_index_init(index, prefix, "cpu", "p1", directory), "load");
	mu_assert_eq(ht_up_size(index->platforms), 1, "only items of the second platform");
	item = ht_up_find(index->platforms, 0x1000, NULL);
	mu_assert_notnull(item, "item");
	mu_assert_streq(item->name, "NEW", "name");

	mu_assert_false(rz_platform_target_index_init(index, prefix, "cpu", "p2", directory), "item without address");
	rz_platform_target_index_free(index);

	for (size_t i = 0; i < 3; i++) {
		char *path = rz_file_path_join(directory, names[i]);
		rz_file_rm(path);
		free(path);
		free(names[i]);
	}
	free(prefix);
	free(directory);
	mu_end;
}

// The names can be the ones which the target has already.
bool test_platform_profiles_init_own_names(void) {
	RzPlatformTarget *target = rz_platform_target_new();
	mu_assert_true(rz_platform_profiles_init(target, "cpu_with_a_long_name", "arch_with_a_long_name", "nosuch"), "init");
	mu_assert_true(rz_platform_profiles_init(target, target->cpu, "other", "nosuch"), "other architecture");
	mu_assert_streq(target->cpu, "cpu_with_a_long_name", "cpu");
	mu_assert_streq(target->arch, "other", "architecture");
	mu_assert_true(rz_platform_profiles_init(target, "x", target->arch, "nosuch"), "other cpu");
	mu_assert_streq(target->cpu, "x", "cpu");
	mu_assert_streq(target->arch, "other", "architecture");
	rz_platform_target_free(target);
	mu_end;
}

int all_tests() {
	mu_run_test(test_platform_profiles_init_own_names);
	mu_run_test(test_platform_target_index);
	return tests_passed != tests_run;
}

mu_main(all_tests)
