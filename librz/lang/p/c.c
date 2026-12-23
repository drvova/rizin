// SPDX-FileCopyrightText: 2011-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * A plugin allowing to run "scripts" written in C language
 */

#include <rz_lib.h>
#include <rz_core.h>
#include <rz_lang.h>
#include "pipe_helper.h"

#if __UNIX__
static int lang_c_set_argv(RzLang *lang, int argc, char **argv) {
	lang->argc = argc;
	lang->argv = (const char **)argv;
	return true;
}

static void call_entry(RzLang *lang, const char *path) {
	void *lib = rz_sys_dlopen(path);
	if (!lib) {
		eprintf("Cannot open library\n");
		return;
	}
	void (*entry)(RzCore *, int argc, const char **argv) = rz_sys_dlsym(lib, "entry");
	if (entry) {
		entry(lang->user, lang->argc, lang->argv);
	} else {
		eprintf("Cannot find 'entry' symbol in library\n");
	}
	rz_sys_dlclose(lib);
}

static void build_and_call(RzLang *lang, const char *file, const char *options) {
	char *library = lang_c_build(lang, file, options, "rz_core");
	if (library) {
		call_entry(lang, library);
	}
	// The arguments belong to the caller of set_argv and are only valid for one run
	lang->argc = 0;
	lang->argv = NULL;
	lang_c_remove(library);
}

static int lang_c_file(RzLang *lang, const char *file) {
	build_and_call(lang, file, "-fPIC -shared");
	return 0;
}

static int lang_c_init(RzLang *lang) {
	// TODO: check if C compiler is found in path
	return true;
}

static int lang_c_run(RzLang *lang, const char *code, int len) {
	char *source = lang_c_write_source("#include <rz_core.h>\n\nvoid entry(RzCore *core, int argc, const char **argv) {\n", code);
	if (!source) {
		return false;
	}
	// Files of the working directory can be included
	build_and_call(lang, source, "-fPIC -shared -iquote .");
	lang_c_remove(source);
	return true;
}

RzLangPlugin rz_lang_plugin_c = {
	.name = "c",
	.ext = "c",
	.desc = "C language extension",
	.license = "LGPL",
	.run = lang_c_run,
	.init = lang_c_init,
	.run_file = lang_c_file,
	.set_argv = lang_c_set_argv,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_LANG,
	.data = &rz_lang_plugin_c,
	.version = RZ_VERSION
};
#endif

#else
#ifdef _MSC_VER
#pragma message("Warning: C RzLangPlugin is not implemented on this platform")
#else
#warning C RzLangPlugin is not implemented on this platform
#endif
#endif
