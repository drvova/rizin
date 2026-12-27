// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include "minunit.h"

static RzCore *core_new(void) {
	RzCore *core = rz_core_new();
	rz_config_set_b(core->config, "scr.interactive", false);
	return core;
}

static bool test_diff_sort(void) {
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	RzAnalysisFunction *zero = rz_analysis_create_function(core->analysis, "longest_name", 0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *other = rz_analysis_create_function(core->analysis, "short", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(zero, "function at 0");
	mu_assert_notnull(other, "function at 0x100");

	mu_assert_notnull(rz_config_set(core->config, "diff.sort", "namelen"), "sort by the length of the name");
	RzListComparator compare = rz_analysis_get_column_sort(core->analysis);
	mu_assert_eq(compare(zero, other, NULL), 1, "longer name");
	mu_assert_eq(compare(other, zero, NULL), -1, "shorter name");
	mu_assert_eq(compare(other, other, NULL), 0, "same name");

	mu_assert_notnull(rz_config_set(core->config, "diff.sort", "addr"), "sort by the address");
	compare = rz_analysis_get_column_sort(core->analysis);
	mu_assert_eq(compare(zero, other, NULL), -1, "address 0 is the lowest");
	mu_assert_eq(compare(other, zero, NULL), 1, "address 0 is the lowest");

	mu_assert_notnull(rz_config_set(core->config, "diff.sort", "name"), "sort by the name");
	compare = rz_analysis_get_column_sort(core->analysis);
	mu_assert_true(compare(zero, other, NULL) < 0, "name");

	mu_assert_notnull(rz_config_set(core->config, "diff.sort", "size"), "sort by the size");
	compare = rz_analysis_get_column_sort(core->analysis);
	mu_assert_eq(compare(zero, other, NULL), 0, "both are empty");

	mu_assert_null(rz_config_set(core->config, "diff.sort", "dist"), "not supported");
	mu_assert_ptreq(rz_analysis_get_column_sort(core->analysis), compare, "unchanged");
	rz_core_free(core);
	mu_end;
}

static bool test_borrowed_values(void) {
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "dbg.malloc", "jemalloc");
	mu_assert_streq(core->dbg->malloc, "jemalloc", "parser of the heap");
	rz_config_set(core->config, "dbg.malloc", "glibc");
	mu_assert_streq(core->dbg->malloc, "glibc", "parser of the heap");
	rz_config_set(core->config, "dbg.malloc", "another one");
	mu_assert_streq(core->dbg->malloc, "glibc", "an unknown value does not change the parser");
	rz_config_set(core->config, "cmd.times", "pd 1");
	mu_assert_streq(core->cmdtimes, "pd 1", "repeated command");

	// the old arguments are freed, which a sanitizer for leaks checks
	rz_config_set(core->config, "dbg.args", "first");
	rz_config_set(core->config, "dbg.args", "second");
	mu_assert_streq(core->io->args, "second", "arguments");
	rz_config_set(core->config, "dbg.args", "");
	mu_assert_null(core->io->args, "no arguments");
	rz_core_free(core);
	mu_end;
}

static bool test_spaces(void) {
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	RzList *spaces = rz_core_config_in_space(core, NULL);
	mu_assert_notnull(spaces, "spaces");
	mu_assert_notnull(rz_list_find(spaces, "asm", (RzListComparator)strcmp, NULL), "asm");
	mu_assert_ptreq(spaces->free, free, "the list owns the names");
	rz_list_free(spaces);

	spaces = rz_core_config_in_space(core, "zoom");
	mu_assert_eq(rz_list_length(spaces), 5, "variables of zoom");
	mu_assert_streq(rz_list_get_n(spaces, 0), "byte", "zoom.byte");
	rz_list_free(spaces);

	spaces = rz_core_config_in_space(core, "nothing");
	mu_assert_eq(rz_list_length(spaces), 0, "unknown space");
	rz_list_free(spaces);
	rz_core_free(core);
	mu_end;
}

static bool test_environment(void) {
	rz_sys_setenv("RZ_HTTP_AUTHFILE", "/some/file");
	rz_sys_setenv("RZ_LOGLEVEL", "4");
	rz_sys_setenv("EDITOR", "someeditor");
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	mu_assert_streq(rz_config_get(core->config, "http.authfile"), "/some/file", "http.authfile");
	mu_assert_eq(rz_config_get_i(core->config, "log.level"), 4, "log.level");
	mu_assert_streq(rz_config_get(core->config, "cfg.editor"), "someeditor", "cfg.editor");
	rz_core_free(core);
	rz_sys_setenv("RZ_HTTP_AUTHFILE", NULL);
	rz_sys_setenv("RZ_LOGLEVEL", NULL);
	rz_sys_setenv("EDITOR", NULL);
	rz_log_set_level(RZ_DEFAULT_LOGLVL);
	mu_end;
}

static bool test_strings_rule(void) {
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	const ut64 rules = core->bin->filter_rules;
	rz_config_set(core->config, "bin.strings", "false");
	mu_assert_eq(core->bin->filter_rules, rules & ~(ut64)RZ_BIN_REQ_STRINGS, "all rules except strings are kept");
	rz_config_set(core->config, "bin.strings", "true");
	mu_assert_eq(core->bin->filter_rules, rules | RZ_BIN_REQ_STRINGS, "with strings");
	rz_core_free(core);
	mu_end;
}

/**
 * Adding a variable moves the others, so the options must not end up at another one.
 */
static bool test_asm_options(void) {
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	RzConfigNode *arch = rz_config_node_get(core->config, "asm.arch");
	mu_assert_true(rz_set_s_contains(arch->options, "x86"), "architectures");
	mu_assert_true(rz_set_s_contains(arch->options, "arm"), "architectures");
	RzConfigNode *comments = rz_config_node_get(core->config, "asm.comments");
	mu_assert_eq(rz_set_s_size(comments->options), 0, "asm.comments has no options");

	const char *cpus = rz_asm_get_plugin_cpus(core->rasm);
	RzList *expected = RZ_STR_ISEMPTY(cpus) ? NULL : rz_str_split_duplist(cpus, ",", true);
	RzConfigNode *cpu = rz_config_node_get(core->config, "asm.cpu");
	mu_assert_eq(rz_set_s_size(cpu->options), expected ? rz_list_length(expected) : 0, "CPUs");
	rz_list_free(expected);
	rz_core_free(core);
	mu_end;
}

#if __UNIX__
static size_t logged_scripts;

static void count_logged_scripts(const char *output, const char *funcname, const char *filename, ut32 lineno, RzLogLevel level, const char *tag, const char *fmtstr, ...) {
	if (strstr(output, "USER CONFIG loaded from")) {
		logged_scripts++;
	}
}

/**
 * Whether the names of the scripts are logged does not change while they run.
 */
static bool test_scripts_of_the_user(void) {
	RzCore *core = core_new();
	mu_assert_notnull(core, "core");
	char *home = rz_file_temp("rz_home");
	char *old_home = rz_sys_getenv("HOME");
	mu_assert_true(rz_sys_mkdir(home), "home directory");
	rz_sys_setenv("HOME", home);
	rz_sys_setenv("RZ_RCFILE", NULL);
	rz_sys_setenv("RZ_DEBUG", NULL);
	char *first = rz_path_home_rc();
	char *second = rz_path_home_config_rc();
	char *directory = rz_file_dirname(second);
	mu_assert_true(rz_sys_mkdirp(directory), "directory of the second script");
	const char *script = "env RZ_DEBUG=true\ne zoom.byte=p\n";
	mu_assert_true(rz_file_dump(first, (const ut8 *)script, strlen(script), false), "first script");
	script = "e hex.cols=24\n";
	mu_assert_true(rz_file_dump(second, (const ut8 *)script, strlen(script), false), "second script");

	rz_log_set_level(RZ_LOGLVL_INFO);
	rz_log_add_callback(count_logged_scripts);
	logged_scripts = 0;
	rz_core_parse_rizinrc(core);
	mu_assert_eq(logged_scripts, 0, "RZ_DEBUG was not set at the start");
	mu_assert_streq(rz_config_get(core->config, "zoom.byte"), "p", "the first script ran");
	mu_assert_eq(rz_config_get_i(core->config, "hex.cols"), 24, "the second script ran");
	rz_core_parse_rizinrc(core);
	mu_assert_eq(logged_scripts, 2, "RZ_DEBUG was set at the start");

	rz_log_del_callback(count_logged_scripts);
	rz_log_set_level(RZ_DEFAULT_LOGLVL);
	rz_sys_setenv("RZ_DEBUG", NULL);
	rz_sys_setenv("HOME", old_home);
	char *parent = rz_file_dirname(directory);
	rz_file_rm(second);
	rz_file_rm(directory);
	rz_file_rm(parent);
	rz_file_rm(first);
	mu_assert_true(rz_file_rm(home), "nothing else was created");
	free(parent);
	free(directory);
	free(second);
	free(first);
	free(old_home);
	free(home);
	rz_core_free(core);
	mu_end;
}
#endif

static bool all_tests(void) {
	mu_run_test(test_diff_sort);
	mu_run_test(test_borrowed_values);
	mu_run_test(test_spaces);
	mu_run_test(test_environment);
	mu_run_test(test_strings_rule);
	mu_run_test(test_asm_options);
#if __UNIX__
	mu_run_test(test_scripts_of_the_user);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
