// SPDX-FileCopyrightText: 2015-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lang.h>
#include <rz_types.h>

RZ_IPI int lang_pipe_run(RzLang *lang, const char *code, int len);
#if __UNIX__
RZ_IPI RZ_OWN char *lang_c_build(RzLang *lang, const char *file, const char *options, const char *package);
RZ_IPI RZ_OWN char *lang_c_write_source(const char *prologue, const char *code);
RZ_IPI void lang_c_remove(RZ_OWN RZ_NULLABLE char *path);
#endif
