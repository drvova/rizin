// SPDX-FileCopyrightText: 2011-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

/** \file
 * A plugin allowing to run rz-pipe "scripts" written in C language
 */

#include <rz_lib.h>
#include <rz_core.h>
#include <rz_lang.h>
#include "pipe_helper.h"

#if __UNIX__
static void build_and_run(RzLang *lang, const char *file, const char *options) {
	char *program = lang_c_build(lang, file, options, "rz_socket");
	if (!program) {
		return;
	}
	char *previous_path = rz_sys_getenv("LD_LIBRARY_PATH");
	char *libdir = rz_path_libdir(lang->sys_path);
	rz_sys_setenv("LD_LIBRARY_PATH", libdir);
	free(libdir);
	char *program_esc = rz_str_escape_sh(program);
	char *command = rz_str_newf("\"%s\"", program_esc);
	lang_pipe_run(lang, command, -1);
	free(command);
	free(program_esc);
	rz_sys_setenv("LD_LIBRARY_PATH", previous_path);
	free(previous_path);
	lang_c_remove(program);
}

static int lang_cpipe_file(RzLang *lang, const char *file) {
	build_and_run(lang, file, "");
	return 0;
}

static int lang_cpipe_init(RzLang *lang) {
	// TODO: check if C compiler is found in path
	return true;
}

static int lang_cpipe_run(RzLang *lang, const char *code, int len) {
	char *source = lang_c_write_source("#include <rz_socket.h>\n\n"
					   "#define RZP(x,y...) rzpipe_cmdf(rzp,x,##y)\n"
					   "int main() {\n"
					   "  RzPipe *rzp = rzpipe_open(NULL);",
		code);
	if (!source) {
		return false;
	}
	// Files of the working directory can be included
	build_and_run(lang, source, "-iquote .");
	lang_c_remove(source);
	return true;
}

RzLangPlugin rz_lang_plugin_cpipe = {
	.name = "cpipe",
	.ext = "c2",
	.desc = "rzpipe scripting in C",
	.license = "LGPL",
	.run = lang_cpipe_run,
	.init = lang_cpipe_init,
	.fini = NULL,
	.run_file = lang_cpipe_file,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_LANG,
	.data = &rz_lang_plugin_cpipe,
	.version = RZ_VERSION
};
#endif

#else
#ifdef _MSC_VER
#pragma message("Warning: cpipe RzLangPlugin is not implemented on this platform")
#else
#warning cpipe RzLangPlugin is not implemented on this platform
#endif
#endif
