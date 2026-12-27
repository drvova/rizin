// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

/* Runs the panels, which read `keys` from the read buffer and then `answer` from the standard input */
static bool run_panels(RzCore *core, const char *keys, const char *answer) {
	int fds[2];
	if (pipe(fds)) {
		return false;
	}
	const int stdin_copy = dup(0);
	const size_t length = strlen(answer);
	bool ok = stdin_copy >= 0 && write(fds[1], answer, length) == (ssize_t)length && dup2(fds[0], 0) == 0;
	close(fds[0]);
	close(fds[1]);
	if (ok) {
		char *cmd = rz_str_newf("< %s; v", keys);
		rz_core_cmd0(core, cmd);
		free(cmd);
	}
	if (stdin_copy >= 0) {
		dup2(stdin_copy, 0);
		close(stdin_copy);
	}
	return ok;
}

static bool test_insert_asks_for_io_cache(void) {
	static const struct {
		const char *answer;
		bool cache;
	} cases[] = {
		{ "\n", true }, // the default is yes
		{ "y", true },
		{ "n", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		mu_assert_notnull(rz_core_file_open(core, "malloc://512", RZ_PERM_RW, 0), "open");
		rz_config_set_b(core->config, "scr.interactive", true);
		rz_config_set_i(core->config, "scr.columns", 90);
		rz_config_set_i(core->config, "scr.rows", 14);
		rz_config_set_b(core->config, "io.cache", false);
		mu_assert_true(run_panels(core, "ci", cases[i].answer), "run");
		mu_assert_eq(rz_config_get_b(core->config, "io.cache"), cases[i].cache, "io.cache");
		rz_core_free(core);
	}
	mu_end;
}

static bool test_delete_saved_layouts(void) {
	char *home = rz_file_temp("panels");
	mu_assert_notnull(home, "home");
	char *dir = rz_file_path_join(home, ".local/share/rizin/.RzPanelsTab");
	char *old_home = rz_sys_getenv("HOME");
	rz_sys_setenv("HOME", home);
	static const char *names[] = { "one", "two" };
	mu_assert_true(rz_sys_mkdirp(dir), "mkdir");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(names); i++) {
		char *path = rz_file_path_join(dir, names[i]);
		mu_assert_true(rz_file_dump(path, (const ut8 *)"[]\n", 3, false), "write");
		free(path);
	}
	static const struct {
		const char *answer;
		bool exists;
	} cases[] = {
		{ "\n", true }, // the default is no
		{ "y", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		mu_assert_notnull(rz_core_file_open(core, "malloc://512", RZ_PERM_RW, 0), "open");
		rz_config_set_b(core->config, "scr.interactive", true);
		rz_config_set_i(core->config, "scr.columns", 90);
		rz_config_set_i(core->config, "scr.rows", 14);
		mu_assert_true(run_panels(core, "mjjjjjjj\\n", cases[i].answer), "run");
		mu_assert_eq(rz_file_is_directory(dir), cases[i].exists, "directory of the layouts");
		rz_core_free(core);
	}
	rz_sys_setenv("HOME", old_home);
	free(old_home);
	free(dir);
	static const char *parents[] = { ".local/share/rizin", ".local/share", ".local", "" };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(parents); i++) {
		char *path = rz_file_path_join(home, parents[i]);
		mu_assert_true(rz_file_rm(path), "remove the home directory");
		free(path);
	}
	free(home);
	mu_end;
}

static int all_tests(void) {
	mu_run_test(test_insert_asks_for_io_cache);
	mu_run_test(test_delete_saved_layouts);
	return tests_passed != tests_run;
}

mu_main(all_tests)
