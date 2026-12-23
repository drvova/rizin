// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_util/rz_path.h>
#include "minunit.h"

#define TEST_HOME RZ_SYS_DIR "test" RZ_SYS_DIR "home"

static bool test_path_layout(void) {
	mu_assert_eq(rz_offsetof(RzPath, prefix), 0, "prefix");
	mu_assert_eq(rz_offsetof(RzPath, prefix_searched), sizeof(void *), "prefix_searched");
	mu_assert_eq(rz_offsetof(RzPath, prefix_mutex), 2 * sizeof(void *), "prefix_mutex");
	mu_assert_eq(sizeof(RzPath), 3 * sizeof(void *), "size");
	mu_end;
}

static bool test_path_system(void) {
	RzPath *path = rz_path_new();
	mu_assert_notnull(path, "new");
	mu_assert_null(path->prefix, "prefix");
	mu_assert_false(path->prefix_searched, "prefix_searched");
	mu_assert_notnull(path->prefix_mutex, "prefix_mutex");
#if RZ_IS_PORTABLE
	rz_path_set_prefix(path, TEST_HOME);
	mu_assert_streq(rz_path_prefix(path), TEST_HOME, "prefix");
	const char *prefix = TEST_HOME;
#else
	mu_assert_streq(rz_path_prefix(path), RZ_PREFIX, "prefix");
	const char *prefix = RZ_PREFIX;
#endif
	char *expect = rz_file_path_join(prefix, RZ_BINDIR);
	mu_assert_streq_free(rz_path_bindir(path), expect, "bindir");
	free(expect);
	expect = rz_file_path_join(prefix, RZ_LIBDIR);
	mu_assert_streq_free(rz_path_libdir(path), expect, "libdir");
	free(expect);
	expect = rz_file_path_join(prefix, RZ_INCDIR);
	mu_assert_streq_free(rz_path_incdir(path), expect, "incdir");
	free(expect);
	expect = rz_file_path_join(prefix, RZ_GLOBAL_RC);
	mu_assert_streq_free(rz_path_system_rc(path), expect, "system rc");
	free(expect);
	expect = rz_file_path_join(prefix, "sub");
	mu_assert_streq_free(rz_path_system(path, "sub"), expect, "system");
	free(expect);
	mu_assert_streq_free(rz_path_system(path, NULL), prefix, "system without path");
	const char *extra = RZ_EXTRA_PREFIX;
	expect = extra ? rz_file_path_join(extra, "sub") : NULL;
	char *actual = rz_path_extra("sub");
	mu_assert_true(RZ_STR_EQ(actual, expect) || (!actual && !expect), "extra");
	free(actual);
	free(expect);
	rz_path_free(path);
	rz_path_free(NULL);
	mu_end;
}

static bool test_path_home(void) {
	char *old = rz_sys_getenv(RZ_SYS_HOME);
	rz_sys_setenv(RZ_SYS_HOME, TEST_HOME);
#define IN_HOME(path) TEST_HOME RZ_SYS_DIR path
	mu_assert_streq_free(rz_path_home(NULL), TEST_HOME, "home");
	mu_assert_streq_free(rz_path_home("sub"), IN_HOME("sub"), "path in home");
	mu_assert_streq_free(rz_path_home_prefix("sub"), IN_HOME(RZ_HOME_PREFIX) RZ_SYS_DIR "sub", "home prefix with path");
	mu_assert_streq_free(rz_path_home_prefix(NULL), IN_HOME(RZ_HOME_PREFIX), "home prefix");
	mu_assert_streq_free(rz_path_home_config(), IN_HOME(RZ_HOME_CONFIGDIR), "config");
	mu_assert_streq_free(rz_path_home_cache(), IN_HOME(RZ_HOME_CACHEDIR), "cache");
	mu_assert_streq_free(rz_path_home_history(), IN_HOME(RZ_HOME_HISTORY), "history");
	mu_assert_streq_free(rz_path_home_rc(), IN_HOME(RZ_HOME_RC), "rc");
	mu_assert_streq_free(rz_path_home_config_rc(), IN_HOME(RZ_HOME_CONFIG_RC), "config rc");
	mu_assert_streq_free(rz_path_home_config_rcdir(), IN_HOME(RZ_HOME_CONFIG_RC_DIR), "config rc dir");
#undef IN_HOME
	rz_sys_setenv(RZ_SYS_HOME, old);
	free(old);
	mu_end;
}

static bool test_path_expand(void) {
	char *old = rz_sys_getenv(RZ_SYS_HOME);
	rz_sys_setenv(RZ_SYS_HOME, TEST_HOME);
	mu_assert_streq_free(rz_path_home_expand("~"), TEST_HOME RZ_SYS_DIR, "home");
	mu_assert_streq_free(rz_path_home_expand("~name"), "~name", "tilde in a name");
	mu_assert_streq_free(rz_path_home_expand("a~"), "a~", "no tilde at the start");
	mu_assert_streq_free(rz_path_home_expand(""), "", "empty path");
	mu_assert_null(rz_path_home_expand(NULL), "no path");
	mu_assert_null(rz_path_realpath(NULL), "real path of no path");

	mu_assert_streq_free(rz_path_normalize_expand(NULL, 0), ".", "no input");
	mu_assert_streq_free(rz_path_normalize_expand("abc", 0), ".", "empty input");
	mu_assert_streq_free(rz_path_normalize_expand("abc", 2), "." RZ_SYS_DIR "ab", "relative input");
	mu_assert_streq_free(rz_path_normalize_expand("..", 2), "..", "parent directory");
	mu_assert_streq_free(rz_path_normalize_expand("~name", 5), "." RZ_SYS_DIR "~name", "tilde in a name");
#if __UNIX__
	mu_assert_streq_free(rz_path_normalize_expand("/abc", 4), "/abc", "absolute input");
	mu_assert_streq_free(rz_path_normalize_expand("~/abc", 5), TEST_HOME "//abc", "input in the home directory");
	mu_assert_streq_free(rz_path_normalize_expand("~", 1), TEST_HOME "/", "home directory");
#endif
	rz_sys_setenv(RZ_SYS_HOME, old);
	free(old);
	mu_end;
}

int all_tests() {
	mu_run_test(test_path_layout);
	mu_run_test(test_path_system);
	mu_run_test(test_path_home);
	mu_run_test(test_path_expand);
	return tests_passed != tests_run;
}

mu_main(all_tests)
