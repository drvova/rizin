// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_util.h>
#include "minunit.h"

#define PLUGIN_NAME "test_lib_plugin"
#define PLUGIN_FILE PLUGIN_NAME "." RZ_LIB_EXT

static size_t constructed;
static size_t destructed;
static char *last_data;

static bool constructor(RzLibPlugin *plugin, void *user, void *data) {
	constructed++;
	last_data = data;
	return *(bool *)user;
}

static bool destructor(RzLibPlugin *plugin, void *user, void *data) {
	destructed++;
	last_data = data;
	return *(bool *)user;
}

// The build puts the plugin into the directory of this program.
static char *plugin_directory(void) {
	char *program = rz_sys_pid_to_path(rz_sys_getpid());
	char *directory = program ? rz_file_dirname(program) : NULL;
	free(program);
	return directory;
}

static char *plugin_path(void) {
	char *directory = plugin_directory();
	char *path = directory ? rz_file_path_join(directory, PLUGIN_FILE) : NULL;
	free(directory);
	return path;
}

static bool test_lib_layout(void) {
	mu_assert_eq(rz_offsetof(RzLibPlugin, type), 0, "type");
	mu_assert_eq(rz_offsetof(RzLibPlugin, file), sizeof(void *), "file");
	mu_assert_eq(rz_offsetof(RzLibPlugin, data), 2 * sizeof(void *), "data");
	mu_assert_eq(rz_offsetof(RzLibPlugin, handler), 3 * sizeof(void *), "handler");
	mu_assert_eq(rz_offsetof(RzLibPlugin, author), 4 * sizeof(void *), "author");
	mu_assert_eq(rz_offsetof(RzLibPlugin, version), 5 * sizeof(void *), "version");
	mu_assert_eq(rz_offsetof(RzLibPlugin, free), 6 * sizeof(void *), "free");
	mu_assert_eq(sizeof(RzLibPlugin), 7 * sizeof(void *), "RzLibPlugin");

	const size_t user = RZ_ROUND(4 + 128, sizeof(void *));
	mu_assert_eq(rz_offsetof(RzLibHandler, type), 0, "type");
	mu_assert_eq(rz_offsetof(RzLibHandler, desc), 4, "desc");
	mu_assert_eq(rz_offsetof(RzLibHandler, user), user, "user");
	mu_assert_eq(rz_offsetof(RzLibHandler, constructor), user + sizeof(void *), "constructor");
	mu_assert_eq(rz_offsetof(RzLibHandler, destructor), user + 2 * sizeof(void *), "destructor");
	mu_assert_eq(sizeof(RzLibHandler), user + 3 * sizeof(void *), "RzLibHandler");

	mu_assert_eq(rz_offsetof(RzLibStruct, type), 0, "type");
	mu_assert_eq(rz_offsetof(RzLibStruct, data), sizeof(void *), "data");
	mu_assert_eq(rz_offsetof(RzLibStruct, version), 2 * sizeof(void *), "version");
	mu_assert_eq(rz_offsetof(RzLibStruct, free), 3 * sizeof(void *), "free");
	mu_assert_eq(sizeof(RzLibStruct), 4 * sizeof(void *), "RzLibStruct");

	mu_assert_eq(rz_offsetof(RzLib, symname), 0, "symname");
	mu_assert_eq(rz_offsetof(RzLib, symnamefunc), sizeof(void *), "symnamefunc");
	mu_assert_eq(rz_offsetof(RzLib, plugins), 2 * sizeof(void *), "plugins");
	mu_assert_eq(rz_offsetof(RzLib, handlers), 3 * sizeof(void *), "handlers");
	mu_assert_eq(rz_offsetof(RzLib, opened_dirs), 4 * sizeof(void *), "opened_dirs");
	mu_assert_eq(sizeof(RzLib), 5 * sizeof(void *), "RzLib");
	mu_end;
}

static bool test_lib_new(void) {
	RzLib *lib = rz_lib_new(NULL, NULL);
	mu_assert_streq(lib->symname, RZ_LIB_SYMNAME, "default symbol");
	mu_assert_streq(lib->symnamefunc, RZ_LIB_SYMFUNC, "default function");
	rz_lib_free(lib);
	rz_lib_free(NULL);
	mu_assert_streq(rz_lib_version(), RZ_VERSION, "version");
	mu_end;
}

static bool test_lib_add_handler(void) {
	RzLib *lib = rz_lib_new(NULL, NULL);
	char description[200];
	memset(description, 'a', sizeof(description) - 1);
	description[sizeof(description) - 1] = '\0';
	mu_assert_true(rz_lib_add_handler(lib, RZ_LIB_TYPE_IO, description, constructor, NULL, lib), "add");
	mu_assert_eq(rz_list_length(lib->handlers), 1, "one handler");
	RzLibHandler *handler = rz_list_get_n(lib->handlers, 0);
	mu_assert_eq(strlen(handler->desc), sizeof(handler->desc) - 1, "description is truncated");
	mu_assert_ptreq(handler->constructor, constructor, "constructor");
	mu_assert_ptreq(handler->user, lib, "user");

	mu_assert_true(rz_lib_add_handler(lib, RZ_LIB_TYPE_IO, "io", NULL, destructor, NULL), "replace");
	mu_assert_eq(rz_list_length(lib->handlers), 1, "handler of the same type is replaced");
	mu_assert_streq(handler->desc, "io", "description");
	mu_assert_null(handler->constructor, "constructor");
	mu_assert_ptreq(handler->destructor, destructor, "destructor");
	mu_assert_null(handler->user, "user");
	mu_assert_true(rz_lib_add_handler(lib, RZ_LIB_TYPE_ASM, "asm", NULL, NULL, NULL), "add another type");
	mu_assert_eq(rz_list_length(lib->handlers), 2, "two handlers");
	rz_lib_free(lib);
	mu_end;
}

static bool test_lib_open_failure(void) {
	RzLib *lib = rz_lib_new(NULL, NULL);
	mu_assert_false(rz_lib_open(lib, "/nonexistent/plugin.txt"), "wrong extension");
	mu_assert_false(rz_lib_open(lib, "/nonexistent/plugin." RZ_LIB_EXT), "missing file");
	mu_assert_false(rz_lib_close(lib, "/nonexistent/plugin." RZ_LIB_EXT), "not loaded");
	mu_assert_true(rz_lib_close(lib, NULL), "nothing to close");
	mu_assert_false(rz_lib_opendir(lib, "/nonexistent", false), "missing directory");
	mu_assert_false(rz_lib_opendir(lib, "/nonexistent", false), "missing directory is not remembered");
	rz_lib_free(lib);

	char *path = plugin_path();
	mu_assert_true(rz_file_exists(path), "plugin was built");
	bool accept = true;
	lib = rz_lib_new("plugin_missing", "plugin_missing_function");
	rz_lib_add_handler(lib, RZ_LIB_TYPE_IO, "io", constructor, destructor, &accept);
	mu_assert_false(rz_lib_open(lib, path), "library without the symbols");
	rz_lib_free(lib);

	lib = rz_lib_new("plugin_other_version", NULL);
	rz_lib_add_handler(lib, RZ_LIB_TYPE_IO, "io", constructor, destructor, &accept);
	mu_assert_false(rz_lib_open(lib, path), "plugin for another version");
	rz_lib_free(lib);

	lib = rz_lib_new("plugin_static", NULL);
	rz_lib_add_handler(lib, RZ_LIB_TYPE_ASM, "asm", constructor, destructor, &accept);
	mu_assert_false(rz_lib_open(lib, path), "no handler for the type");
	mu_assert_eq(constructed, 0, "no plugin was accepted");
	accept = false;
	rz_lib_add_handler(lib, RZ_LIB_TYPE_IO, "io", constructor, destructor, &accept);
	mu_assert_false(rz_lib_open(lib, path), "constructor fails");
	mu_assert_eq(constructed, 1, "constructor was called");
	mu_assert_eq(rz_list_length(lib->plugins), 0, "plugin is not kept");
	rz_lib_free(lib);
	mu_assert_eq(destructed, 0, "nothing to destruct");
	free(path);
	mu_end;
}

static bool test_lib_open_static(void) {
	constructed = destructed = 0;
	char *path = plugin_path();
	void *handle = rz_sys_dlopen(path);
	mu_assert_notnull(handle, "plugin was built");
	int (*freed_count)(void) = rz_sys_dlsym(handle, "plugin_freed_count");
	mu_assert_notnull(freed_count, "function of the plugin");

	bool accept = true;
	// The function does not return a plugin, so the variable is used, which must not be freed.
	RzLib *lib = rz_lib_new("plugin_static", "plugin_fail");
	rz_lib_add_handler(lib, RZ_LIB_TYPE_IO, "io", constructor, destructor, &accept);
	mu_assert_true(rz_lib_open(lib, path), "open");
	mu_assert_eq(constructed, 1, "constructed");
	mu_assert_streq(last_data, "static", "data of the plugin");
	RzLibPlugin *plugin = rz_list_get_n(lib->plugins, 0);
	mu_assert_notnull(plugin, "plugin");
	mu_assert_eq(plugin->type, RZ_LIB_TYPE_IO, "type");
	mu_assert_streq(plugin->file, path, "file");
	mu_assert_ptreq(plugin->handler, rz_list_get_n(lib->handlers, 0), "handler");

	mu_assert_false(rz_lib_open(lib, path), "already loaded");
	mu_assert_false(rz_lib_open(lib, "/nonexistent/" PLUGIN_FILE), "already loaded from elsewhere");
	mu_assert_eq(constructed, 1, "constructed once");

	mu_assert_true(rz_lib_close(lib, path), "close");
	mu_assert_eq(destructed, 1, "destructed");
	mu_assert_eq(freed_count(), 1, "data was freed");
	mu_assert_eq(rz_list_length(lib->plugins), 0, "plugin was removed");

	mu_assert_true(rz_lib_open(lib, path), "open again");
	accept = false;
	mu_assert_false(rz_lib_close(lib, path), "result of the destructor");
	mu_assert_eq(freed_count(), 2, "data was freed anyway");
	rz_lib_free(lib);
	rz_sys_dlclose(handle);
	free(path);
	mu_end;
}

static bool test_lib_opendir(void) {
	constructed = destructed = 0;
	char *directory = plugin_directory();
	bool accept = true;
	RzLib *lib = rz_lib_new("plugin_static", "plugin_allocate");
	rz_lib_add_handler(lib, RZ_LIB_TYPE_ASM, "asm", constructor, destructor, &accept);
	mu_assert_true(rz_lib_opendir(lib, directory, false), "open the directory");
	mu_assert_eq(constructed, 1, "constructed");
	mu_assert_streq(last_data, "allocated", "structure of the function is preferred");
	mu_assert_false(rz_lib_opendir(lib, directory, false), "directory was already opened");
	mu_assert_true(rz_lib_opendir(lib, directory, true), "open it again");
	mu_assert_eq(constructed, 1, "plugin was already loaded");
	rz_lib_free(lib);
	mu_assert_eq(destructed, 1, "destructed");
	free(directory);
	mu_end;
}

static bool all_tests() {
	mu_run_test(test_lib_layout);
	mu_run_test(test_lib_new);
	mu_run_test(test_lib_add_handler);
	mu_run_test(test_lib_open_failure);
	mu_run_test(test_lib_open_static);
	mu_run_test(test_lib_opendir);
	return tests_passed != tests_run;
}

mu_main(all_tests)
