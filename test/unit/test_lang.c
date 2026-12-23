// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lang.h>
#include <rz_lib.h>
#include <rz_util.h>
#include "minunit.h"

#if __UNIX__
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#endif

static bool test_rz_lang_layout(void) {
	const size_t word = sizeof(void *);
	mu_assert_eq(rz_offsetof(RzLang, defs), 2 * word, "defs");
	mu_assert_eq(rz_offsetof(RzLang, cb_printf), 4 * word, "cb_printf");
	mu_assert_eq(rz_offsetof(RzLang, cmd_str), 5 * word, "cmd_str");
	mu_assert_eq(rz_offsetof(RzLang, sys_path), 7 * word, "sys_path");
	mu_assert_eq(rz_offsetof(RzLang, intr), 8 * word, "intr");
	mu_assert_eq(rz_offsetof(RzLang, argc), 9 * word, "argc");
	mu_assert_eq(rz_offsetof(RzLang, argv), 10 * word, "argv");
	mu_assert_eq(sizeof(RzLang), 11 * word, "size of RzLang");
	mu_assert_eq(rz_offsetof(RzLangPlugin, help), 4 * word, "help");
	mu_assert_eq(rz_offsetof(RzLangPlugin, ext), 5 * word, "ext");
	mu_assert_eq(rz_offsetof(RzLangPlugin, init), 6 * word, "init");
	mu_assert_eq(rz_offsetof(RzLangPlugin, setup), 7 * word, "setup");
	mu_assert_eq(rz_offsetof(RzLangPlugin, fini), 8 * word, "fini");
	mu_assert_eq(rz_offsetof(RzLangPlugin, prompt), 9 * word, "prompt");
	mu_assert_eq(rz_offsetof(RzLangPlugin, run), 10 * word, "run");
	mu_assert_eq(rz_offsetof(RzLangPlugin, run_file), 11 * word, "run_file");
	mu_assert_eq(rz_offsetof(RzLangPlugin, set_argv), 12 * word, "set_argv");
	mu_assert_eq(sizeof(RzLangPlugin), 13 * word, "size of RzLangPlugin");
	mu_assert_eq(rz_offsetof(RzLangDef, type), word, "type");
	mu_assert_eq(rz_offsetof(RzLangDef, value), 2 * word, "value");
	mu_assert_eq(sizeof(RzLangDef), 3 * word, "size of RzLangDef");
	mu_end;
}

static bool test_rz_lang_new(void) {
	static const char *const names[] = {
		"lib",
		"pipe",
#if __UNIX__
		"c",
		"cpipe",
#endif
	};
	RzLang *lang = rz_lang_new();
	mu_assert_notnull(lang, "new");
	mu_assert_null(lang->cur, "no plugin is used");
	mu_assert_null(lang->user, "user");
	mu_assert_notnull(lang->sys_path, "sys_path");
	mu_assert_ptreq(lang->cb_printf, rz_cb_default_printf, "cb_printf");
	mu_assert_eq(rz_list_length(lang->defs), 0, "no definitions");
	mu_assert_eq(rz_list_length(lang->langs), RZ_ARRAY_SIZE(names), "number of plugins");
	RzListIter *it;
	RzLangPlugin *plugin;
	size_t i = 0;
	rz_list_foreach (lang->langs, it, plugin) {
		mu_assert_streq(plugin->name, names[i++], "name of the plugin");
		mu_assert_streq(plugin->license, "LGPL", "license");
	}
	int user;
	rz_lang_set_user_ptr(lang, &user);
	mu_assert_ptreq(lang->user, &user, "user");
	rz_lang_free(lang);
	rz_lang_free(NULL);
	mu_end;
}

static bool test_rz_lang_find(void) {
	RzLang *lang = rz_lang_new();
	RzLangPlugin aliased = { .name = "long name", .alias = "Short", .ext = "ext" };
	RzLangPlugin same_name = { .name = "SHORT" };
	RzLangPlugin without_extension = { .name = "other" };
	mu_assert_true(rz_lang_plugin_add(lang, &aliased), "add");
	mu_assert_false(rz_lang_plugin_add(lang, &aliased), "add it again");
	mu_assert_false(rz_lang_plugin_add(lang, &same_name), "the name is an alias");
	mu_assert_true(rz_lang_plugin_add(lang, &without_extension), "add");

	mu_assert_ptreq(rz_lang_get_by_name(lang, "LONG name"), &aliased, "name");
	mu_assert_ptreq(rz_lang_get_by_name(lang, "short"), &aliased, "alias");
	mu_assert_null(rz_lang_get_by_name(lang, "shor"), "part of an alias");
	mu_assert_null(rz_lang_get_by_name(lang, NULL), "no name");
	mu_assert_ptreq(rz_lang_get_by_extension(lang, "ext"), &aliased, "extension");
	mu_assert_ptreq(rz_lang_get_by_extension(lang, "/a.b/c.d.EXT"), &aliased, "path");
	mu_assert_null(rz_lang_get_by_extension(lang, "a.ext/b"), "extension of a directory");
	mu_assert_null(rz_lang_get_by_extension(lang, "a."), "empty extension");
	mu_assert_streq(rz_lang_get_by_extension(lang, "a.pipe")->name, "pipe", "own plugin");

	mu_assert_false(rz_lang_use(lang, "unknown"), "use an unknown plugin");
	mu_assert_null(lang->cur, "still none");
	mu_assert_true(rz_lang_use(lang, "short"), "use");
	mu_assert_ptreq(lang->cur, &aliased, "current plugin");
	mu_assert_false(rz_lang_use(lang, "unknown"), "use an unknown plugin");
	mu_assert_ptreq(lang->cur, &aliased, "still the current plugin");
	rz_lang_free(lang);
	mu_end;
}

static bool test_rz_lang_define(void) {
	RzLang *lang = rz_lang_new();
	int values[3];
	mu_assert_true(rz_lang_define(lang, "RzCore", "core", &values[0]), "define");
	mu_assert_true(rz_lang_define(lang, "RzBin", "bin", &values[1]), "define");
	mu_assert_true(rz_lang_define(lang, "Ignored", "CORE", &values[2]), "define again");
	mu_assert_eq(rz_list_length(lang->defs), 2, "number of definitions");
	RzLangDef *def = rz_list_first_val(lang->defs);
	mu_assert_streq(def->name, "core", "name");
	mu_assert_streq(def->type, "RzCore", "type");
	mu_assert_ptreq(def->value, &values[2], "value");

	rz_lang_undef(lang, "unknown");
	mu_assert_eq(rz_list_length(lang->defs), 2, "unknown name");
	rz_lang_undef(lang, "Core");
	mu_assert_eq(rz_list_length(lang->defs), 1, "one is left");
	def = rz_list_first_val(lang->defs);
	mu_assert_streq(def->name, "bin", "name");

	rz_lang_undef(lang, NULL);
	mu_assert_eq(rz_list_length(lang->defs), 0, "all are removed");
	mu_assert_true(rz_lang_define(lang, "RzCore", "core", &values[0]), "define after removing all");
	mu_assert_eq(rz_list_length(lang->defs), 1, "it is defined");
	rz_lang_undef(lang, "");
	mu_assert_eq(rz_list_length(lang->defs), 0, "all are removed");
	rz_lang_free(lang);
	mu_end;
}

typedef struct {
	int inits;
	int finis;
	int fini_result;
	int runs;
	int len;
	char code[64];
	char file[64];
	int argc;
} Calls;

static int count_init(RzLang *lang) {
	((Calls *)lang->user)->inits++;
	return true;
}

static int count_fini(RzLang *lang) {
	Calls *calls = lang->user;
	calls->finis++;
	return calls->fini_result;
}

static bool setup_ok(RzLang *lang) {
	return true;
}

static int store_code(RzLang *lang, const char *code, int len) {
	Calls *calls = lang->user;
	calls->runs++;
	calls->len = len;
	rz_str_ncpy(calls->code, code, sizeof(calls->code));
	return 42;
}

static int store_file(RzLang *lang, const char *file) {
	rz_str_ncpy(((Calls *)lang->user)->file, file, sizeof(((Calls *)lang->user)->file));
	return 43;
}

static int store_argc(RzLang *lang, int argc, char **argv) {
	((Calls *)lang->user)->argc = argc;
	return argc;
}

static bool test_rz_lang_plugin_del(void) {
	Calls calls = { .fini_result = false };
	RzLang *lang = rz_lang_new();
	rz_lang_set_user_ptr(lang, &calls);
	RzLangPlugin plugin = { .name = "test", .init = count_init, .fini = count_fini, .run = store_code };
	RzLangPlugin other = { .name = "other", .run = store_code };
	mu_assert_true(rz_lang_plugin_add(lang, &plugin), "add");
	mu_assert_true(rz_lang_plugin_add(lang, &other), "add");
	mu_assert_eq(calls.inits, 1, "init");
	mu_assert_true(rz_lang_use(lang, "test"), "use");
	mu_assert_false(rz_lang_plugin_del(lang, &plugin), "a plugin that can't be finished");
	mu_assert_ptreq(lang->cur, &plugin, "it is still used");
	mu_assert_ptreq(rz_lang_get_by_name(lang, "test"), &plugin, "it is still there");

	calls.fini_result = true;
	mu_assert_true(rz_lang_plugin_del(lang, &plugin), "delete");
	mu_assert_eq(calls.finis, 2, "fini");
	mu_assert_null(rz_lang_get_by_name(lang, "test"), "it is gone");
	mu_assert_null(lang->cur, "a deleted plugin is not used");
	mu_assert_eq(rz_lang_run_string(lang, "code"), 0, "run without a plugin");
	mu_assert_eq(calls.runs, 0, "a deleted plugin is not called");

	mu_assert_true(rz_lang_use(lang, "other"), "use");
	mu_assert_false(rz_lang_plugin_del(lang, &plugin), "delete it again");
	mu_assert_ptreq(lang->cur, &other, "another plugin is still used");
	rz_lang_free(lang);
	mu_end;
}

static bool test_rz_lang_run(void) {
	Calls calls = { .fini_result = true };
	RzLang *lang = rz_lang_new();
	rz_lang_set_user_ptr(lang, &calls);
	char *argv[] = { "a", "b" };
	mu_assert_false(rz_lang_setup(NULL), "setup without lang");
	mu_assert_false(rz_lang_setup(lang), "setup without a plugin");
	mu_assert_eq(rz_lang_run(lang, "code", 4), 0, "run without a plugin");
	mu_assert_eq(rz_lang_run_file(lang, "file"), 0, "run a file without a plugin");
	mu_assert_false(rz_lang_set_argv(lang, 2, argv), "arguments without a plugin");

	RzLangPlugin empty = { .name = "empty" };
	RzLangPlugin run = { .name = "run", .run = store_code };
	RzLangPlugin all = { .name = "all", .fini = count_fini, .setup = setup_ok, .run = store_code, .run_file = store_file, .set_argv = store_argc };
	rz_lang_plugin_add(lang, &empty);
	rz_lang_plugin_add(lang, &run);
	rz_lang_plugin_add(lang, &all);
	mu_assert_true(rz_lang_use(lang, "empty"), "use");
	mu_assert_false(rz_lang_setup(lang), "setup");
	mu_assert_eq(rz_lang_run(lang, "code", 4), 0, "run");
	mu_assert_eq(rz_lang_run_file(lang, "file"), 0, "run_file");
	mu_assert_false(rz_lang_set_argv(lang, 2, argv), "set_argv");

	mu_assert_true(rz_lang_use(lang, "run"), "use");
	mu_assert_eq(rz_lang_run(lang, "code", 2), 42, "run");
	mu_assert_eq(calls.len, 2, "length");
	mu_assert_eq(rz_lang_run_string(lang, "string"), 42, "run_string");
	mu_assert_eq(calls.len, 6, "length");
	mu_assert_streq(calls.code, "string", "code");
	mu_assert_eq(rz_lang_run_file(lang, "/missing/file"), 0, "run a missing file");
	char *path = NULL;
	int fd = rz_file_mkstemp("test_lang", &path);
	mu_assert_neq(fd, -1, "temporary file");
	close(fd);
	mu_assert_true(rz_file_dump(path, (const ut8 *)"from file", 9, false), "write");
	mu_assert_eq(rz_lang_run_file(lang, path), 42, "run the content of a file");
	mu_assert_streq(calls.code, "from file", "code");
	mu_assert_eq(calls.len, 9, "length");
	rz_file_rm(path);
	free(path);

	mu_assert_true(rz_lang_use(lang, "all"), "use");
	mu_assert_true(rz_lang_setup(lang), "setup");
	mu_assert_eq(rz_lang_run_file(lang, "file"), 43, "run_file");
	mu_assert_streq(calls.file, "file", "file");
	mu_assert_true(rz_lang_set_argv(lang, 2, argv), "set_argv");
	mu_assert_eq(calls.argc, 2, "argc");
	rz_lang_free(lang);
	mu_assert_eq(calls.finis, 1, "fini");
	mu_end;
}

#if __UNIX__

#define LONG_SIZE (300 * 1000)

typedef struct {
	RzLang *lang;
	RzStrBuf commands; ///< Each one in <>
	const char *reply; ///< NULL to answer with the command
	size_t long_command;
	int opened;
	bool interrupts;
} Core;

static char *cmd_str(void *user, const char *command) {
	Core *core = user;
	core->long_command = RZ_MAX(core->long_command, strlen(command));
	if (strlen(command) < 100) {
		rz_strbuf_appendf(&core->commands, "<%s>", command);
	} else {
		rz_strbuf_append(&core->commands, "<long>");
	}
	if (!strcmp(command, "null")) {
		return NULL;
	}
	if (!strcmp(command, "open")) {
		core->opened = open("/dev/null", O_RDONLY);
	}
	if (core->interrupts) {
		rz_interrupt_raise(core->lang->intr);
	}
	return rz_str_dup(core->reply ? core->reply : command);
}

static void core_init(Core *core, const char *plugin) {
	*core = (Core){ .opened = -1 };
	rz_strbuf_init(&core->commands);
	core->lang = rz_lang_new();
	core->lang->cmd_str = cmd_str;
	core->lang->intr = rz_interrupt_new();
	rz_lang_set_user_ptr(core->lang, core);
	rz_lang_use(core->lang, plugin);
}

static void core_fini(Core *core) {
	rz_interrupt_free(core->lang->intr);
	rz_lang_free(core->lang);
	rz_strbuf_fini(&core->commands);
}

static int count_files(void) {
	int count = 0;
	for (int fd = 0; fd < 256; fd++) {
		count += fcntl(fd, F_GETFD) != -1;
	}
	return count;
}

static bool has_children(void) {
	return waitpid(-1, NULL, WNOHANG) != -1;
}

#define SEND(text) "printf \"" text "\" >&$RZ_PIPE_OUT; "
#define RECEIVE    "dd bs=4096 count=1 <&$RZ_PIPE_IN 2>/dev/null | tr -d '\\000'"

static bool test_pipe_commands(void) {
	Core core;
	core_init(&core, "pipe");
	int files = count_files();
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("first") "reply=$(" RECEIVE "); " SEND("got $reply") RECEIVE " >/dev/null"), 1, "run");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<first><got first>", "commands");
	rz_strbuf_set(&core.commands, "");
	mu_assert_eq(rz_lang_run_file(core.lang, SEND("null") "reply=$(" RECEIVE "); " SEND("got ($reply)")), 1, "run_file");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<null><got ()>", "command without a reply");
	rz_strbuf_set(&core.commands, "");
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("\\000") "sleep 0.3; " SEND("next\\n\\000")), 1, "run");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<next\n>", "an empty command is ignored");
	mu_assert_eq(rz_lang_run_string(core.lang, "exit 3"), 1, "a program that fails");
	mu_assert_eq(count_files(), files, "no file is left open");
	mu_assert_false(has_children(), "no process is left");
	core_fini(&core);
	mu_end;
}

static bool test_pipe_environment(void) {
	Core core;
	core_init(&core, "pipe");
	rz_sys_setenv("RZ_PIPE_IN", "previous");
	rz_sys_setenv("RZ_PIPE_OUT", NULL);
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("command")), 1, "run");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<command>", "the program has the files");
	mu_assert_streq_free(rz_sys_getenv("RZ_PIPE_IN"), "previous", "closed file is not in the environment");
	mu_assert_null(rz_sys_getenv("RZ_PIPE_OUT"), "closed file is not in the environment");
	rz_sys_setenv("RZ_PIPE_IN", NULL);
	core_fini(&core);
	mu_end;
}

static bool test_pipe_file_opened_by_command(void) {
	Core core;
	core_init(&core, "pipe");
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("open")), 1, "run");
	mu_assert_neq(core.opened, -1, "the command opened a file");
	mu_assert_neq(fcntl(core.opened, F_GETFD), -1, "the file is still open");
	close(core.opened);
	core_fini(&core);
	mu_end;
}

static bool test_pipe_long_command(void) {
	Core core;
	core_init(&core, "pipe");
	core.reply = "";
	mu_assert_eq(rz_lang_run_string(core.lang, "head -c 20000 /dev/zero | tr '\\000' x | dd bs=20000 iflag=fullblock >&$RZ_PIPE_OUT 2>/dev/null"), 1, "run");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<long>", "it is one command");
	mu_assert_eq(core.long_command, 20000, "length");
	core_fini(&core);
	mu_end;
}

static bool test_pipe_long_reply(void) {
	Core core;
	core_init(&core, "pipe");
	char *reply = malloc(LONG_SIZE + 1);
	mu_assert_notnull(reply, "reply");
	memset(reply, 'x', LONG_SIZE);
	reply[LONG_SIZE] = 0;
	core.reply = reply;
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("a") "size=$(head -c 300001 <&$RZ_PIPE_IN | wc -c); " SEND("$size")), 1, "run");
	char *commands = rz_str_dup(rz_strbuf_get(&core.commands));
	rz_str_remove_char(commands, ' ');
	mu_assert_streq_free(commands, "<a><300001>", "the whole reply with its terminator");
	// The program ends without reading a reply which does not fit into the pipe
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("b")), 1, "run");
	mu_assert_false(has_children(), "no process is left");
	free(reply);
	core_fini(&core);
	mu_end;
}

static void ignore_signal(int sig) {
}

static bool test_pipe_signal(void) {
	Core core;
	core_init(&core, "pipe");
	struct sigaction action = { 0 }, previous;
	action.sa_handler = ignore_signal;
	sigaction(SIGUSR1, &action, &previous);
	char *code = rz_str_newf("sleep 0.2; kill -USR1 %d; sleep 0.2; " SEND("after"), (int)getpid());
	mu_assert_eq(rz_lang_run_string(core.lang, code), 1, "run");
	sigaction(SIGUSR1, &previous, NULL);
	mu_assert_streq(rz_strbuf_get(&core.commands), "<after>", "a signal does not end the program");
	free(code);
	core_fini(&core);
	mu_end;
}

static bool test_pipe_interrupt(void) {
	Core core;
	core_init(&core, "pipe");
	core.interrupts = true;
	char *path = NULL;
	int fd = rz_file_mkstemp("test_lang", &path);
	mu_assert_neq(fd, -1, "temporary file");
	close(fd);
	rz_sys_setenv("TEST_LANG_FILE", path);
	int files = count_files();
	mu_assert_eq(rz_lang_run_string(core.lang, SEND("a") "cat <&$RZ_PIPE_IN >/dev/null; echo end >\"$TEST_LANG_FILE\""), 1, "run");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<a>", "commands");
	mu_assert_eq(count_files(), files, "no file is left open");
	mu_assert_false(has_children(), "no process is left");
	char *content = NULL;
	for (int i = 0; i < 100 && RZ_STR_ISEMPTY(content); i++) {
		free(content);
		rz_sys_usleep(50 * 1000);
		content = rz_file_slurp(path, NULL);
	}
	mu_assert_streq_free(content, "end\n", "the program sees the end of the replies");
	rz_sys_setenv("TEST_LANG_FILE", NULL);
	rz_file_rm(path);
	free(path);
	core_fini(&core);
	mu_end;
}

static bool test_pipe_buffered_output(void) {
	Core core;
	core_init(&core, "pipe");
	char *path = NULL;
	int fd = rz_file_mkstemp("test_lang", &path);
	mu_assert_neq(fd, -1, "temporary file");
	fflush(stdout);
	int saved = dup(STDOUT_FILENO);
	dup2(fd, STDOUT_FILENO);
	close(fd);
	printf("before ");
	int result = rz_lang_run_string(core.lang, "echo program");
	fflush(stdout);
	dup2(saved, STDOUT_FILENO);
	close(saved);
	mu_assert_eq(result, 1, "run");
	mu_assert_streq_free(rz_file_slurp(path, NULL), "before program\n", "output is written once");
	rz_file_rm(path);
	free(path);
	core_fini(&core);
	mu_end;
}

static bool test_pipe_too_many_files(void) {
	Core core;
	core_init(&core, "pipe");
	int next = dup(STDIN_FILENO);
	mu_assert_neq(next, -1, "stdin is open");
	close(next);
	int files = count_files();
	struct rlimit old, limit;
	mu_assert_eq(getrlimit(RLIMIT_NOFILE, &old), 0, "get limit");
	limit = old;
	limit.rlim_cur = next + 3;
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &limit), 0, "set limit");
	int result = rz_lang_run_string(core.lang, "true");
	mu_assert_eq(setrlimit(RLIMIT_NOFILE, &old), 0, "restore limit");
	mu_assert_eq(result, 0, "the second pipe fails");
	mu_assert_eq(count_files(), files, "no file is left open");
	core_fini(&core);
	mu_end;
}

// A compiler that appends its arguments to the file "arguments". The result is a program which sends
// the directory of the source.
static const char fake_compiler[] =
	"#!/bin/sh\n"
	"for a in \"$@\"; do\n"
	"	printf '%s|' \"$a\" >>\"$TEST_LANG_DIR/arguments\"\n"
	"	if [ \"$last\" = -o ]; then out=$a; fi\n"
	"	last=$a\n"
	"done\n"
	"printf '#!/bin/sh\\nprintf built >&$RZ_PIPE_OUT\\n' >\"$out\"\n"
	"chmod +x \"$out\"\n";

/**
 * Changes to a new directory with the fake compiler and with files which a script must not change.
 */
static char *enter_directory(void) {
	char *tmp = rz_file_tmpdir();
	char *dir = rz_str_newf("%s/test_lang.XXXXXX", tmp);
	free(tmp);
	if (!mkdtemp(dir) || chdir(dir) != 0) {
		free(dir);
		return NULL;
	}
	rz_sys_setenv("TEST_LANG_DIR", dir);
	rz_sys_setenv("CC", "sh \"$TEST_LANG_DIR/cc\"");
	rz_file_dump("cc", (const ut8 *)fake_compiler, strlen(fake_compiler), false);
	rz_file_dump(".tmp.c", (const ut8 *)"mine", 4, false);
	rz_file_dump("libx." RZ_LIB_EXT, (const ut8 *)"mine", 4, false);
	rz_file_dump("binx", (const ut8 *)"mine", 4, false);
	rz_file_dump("x.c", (const ut8 *)"", 0, false);
	rz_file_dump("-x.c", (const ut8 *)"", 0, false);
	rz_file_dump("y.c2", (const ut8 *)"", 0, false);
	rz_file_dump("a$(touch injected)b.c", (const ut8 *)"", 0, false);
	rz_sys_mkdir("d.config");
	rz_file_dump("d.config/z.c", (const ut8 *)"", 0, false);
	return dir;
}

static void leave_directory(char *dir) {
	static const char *const files[] = {
		"cc", ".tmp.c", "libx." RZ_LIB_EXT, "binx", "x.c", "-x.c", "y.c2", "a$(touch injected)b.c",
		"d.config/z.c", "d.config", "arguments", "injected"
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(files); i++) {
		rz_file_rm(files[i]);
	}
	rz_sys_setenv("CC", NULL);
	rz_sys_setenv("TEST_LANG_DIR", NULL);
	if (chdir("/") == 0) {
		rz_file_rm(dir);
	}
	free(dir);
}

/**
 * Returns whether the compiler was called with this argument since the last call.
 */
static bool was_compiled(const char *argument) {
	char *arguments = rz_file_slurp("arguments", NULL);
	rz_file_rm("arguments");
	char *wanted = rz_str_newf("|%s|", argument);
	bool found = arguments && strstr(arguments, wanted);
	free(wanted);
	free(arguments);
	return found;
}

static bool test_lib_file(void) {
	char *start = rz_sys_getdir();
	char *dir = enter_directory();
	mu_assert_notnull(dir, "temporary directory");
	Core core;
	core_init(&core, "lib");
	mu_assert_eq(rz_lang_run_file(core.lang, NULL), -1, "no file");
	mu_assert_eq(rz_lang_run_file(core.lang, "missing"), -1, "missing file");
	mu_assert_eq(rz_lang_run_file(core.lang, "d.config"), -1, "directory");
	// These files exist, but are not libraries
	char *path = rz_file_path_join(dir, "libx");
	mu_assert_eq(rz_lang_run_file(core.lang, "libx." RZ_LIB_EXT), 0, "name");
	mu_assert_eq(rz_lang_run_file(core.lang, "libx"), 0, "name without its extension");
	mu_assert_eq(rz_lang_run_file(core.lang, "./libx"), 0, "relative path without its extension");
	mu_assert_eq(rz_lang_run_file(core.lang, path), 0, "absolute path without its extension");
	free(path);
	core_fini(&core);
	leave_directory(dir);
	mu_assert_eq(chdir(start), 0, "go back");
	free(start);
	mu_end;
}

static bool test_cpipe_file(void) {
	char *start = rz_sys_getdir();
	char *dir = enter_directory();
	mu_assert_notnull(dir, "temporary directory");
	Core core;
	core_init(&core, "cpipe");
	rz_sys_setenv("LD_LIBRARY_PATH", "previous");

	rz_lang_run_file(core.lang, "x.c");
	was_compiled("");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<built>", "the program ran");
	mu_assert_streq_free(rz_file_slurp("binx", NULL), "mine", "an existing file is not changed");
	mu_assert_streq_free(rz_sys_getenv("LD_LIBRARY_PATH"), "previous", "environment");
	rz_sys_setenv("LD_LIBRARY_PATH", NULL);

	rz_strbuf_set(&core.commands, "");
	rz_lang_run_file(core.lang, "a$(touch injected)b.c");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<built>", "the program ran");
	mu_assert_false(rz_file_exists("injected"), "the name of a file is not executed");
	was_compiled("");

	rz_strbuf_set(&core.commands, "");
	rz_lang_run_file(core.lang, "y.c2");
	char *arguments = rz_file_slurp("arguments", NULL);
	mu_assert_notnull(arguments, "arguments");
	mu_assert_notnull(strstr(arguments, "-x|c|y.c2|-x|none|"), "language of the extension of cpipe");
	free(arguments);
	mu_assert_streq(rz_strbuf_get(&core.commands), "<built>", "the program ran");

	rz_strbuf_set(&core.commands, "");
	mu_assert_eq(rz_lang_run_string(core.lang, "code"), 1, "run code");
	mu_assert_streq(rz_strbuf_get(&core.commands), "<built>", "the program ran");
	mu_assert_streq_free(rz_file_slurp(".tmp.c", NULL), "mine", "an existing file is not changed");
	mu_assert_false(has_children(), "no process is left");
	core_fini(&core);
	leave_directory(dir);
	mu_assert_eq(chdir(start), 0, "go back");
	free(start);
	mu_end;
}

static bool test_c_file(void) {
	char *start = rz_sys_getdir();
	char *dir = enter_directory();
	mu_assert_notnull(dir, "temporary directory");
	Core core;
	core_init(&core, "c");
	char *argv[] = { "x.c" };

	mu_assert_true(rz_lang_set_argv(core.lang, 1, argv), "set_argv");
	mu_assert_eq(core.lang->argc, 1, "argc");
	rz_lang_run_file(core.lang, "missing");
	mu_assert_eq(core.lang->argc, 0, "the arguments are only valid for one run");
	mu_assert_null(core.lang->argv, "the arguments are only valid for one run");

	// The result of the compiler is not a library
	rz_lang_set_argv(core.lang, 1, argv);
	rz_lang_run_file(core.lang, "x");
	mu_assert_true(was_compiled("x.c"), "source without its extension");
	mu_assert_null(core.lang->argv, "the arguments are only valid for one run");
	mu_assert_streq_free(rz_file_slurp("libx." RZ_LIB_EXT, NULL), "mine", "an existing file is not changed");
	rz_lang_run_file(core.lang, "d.config/z");
	mu_assert_true(was_compiled("d.config/z.c"), "the extension is not in the name of the directory");
	rz_lang_run_file(core.lang, "-x.c");
	mu_assert_true(was_compiled("./-x.c"), "the name is not an option");

	mu_assert_eq(rz_lang_run_string(core.lang, "code"), 1, "run code");
	mu_assert_streq_free(rz_file_slurp(".tmp.c", NULL), "mine", "an existing file is not changed");
	core_fini(&core);
	leave_directory(dir);
	mu_assert_eq(chdir(start), 0, "go back");
	free(start);
	mu_end;
}

#endif

static int all_tests(void) {
	mu_run_test(test_rz_lang_layout);
	mu_run_test(test_rz_lang_new);
	mu_run_test(test_rz_lang_find);
	mu_run_test(test_rz_lang_define);
	mu_run_test(test_rz_lang_plugin_del);
	mu_run_test(test_rz_lang_run);
#if __UNIX__
	// A program that does not end must not block the tests
	alarm(120);
	mu_run_test(test_pipe_commands);
	mu_run_test(test_pipe_environment);
	mu_run_test(test_pipe_file_opened_by_command);
	mu_run_test(test_pipe_long_command);
	mu_run_test(test_pipe_long_reply);
	mu_run_test(test_pipe_signal);
	mu_run_test(test_pipe_interrupt);
	mu_run_test(test_pipe_buffered_output);
	mu_run_test(test_pipe_too_many_files);
	mu_run_test(test_lib_file);
	mu_run_test(test_cpipe_file);
	mu_run_test(test_c_file);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
