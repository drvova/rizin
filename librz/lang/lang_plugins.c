// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lang.h>

// Odin cannot hide a symbol. The linker hides the plugins that are written in
// Odin, because they are hidden here.
#pragma GCC visibility push(hidden)
#include "rz_lang_plugins.h"
#pragma GCC visibility pop

/**
 * \brief The configured plugins, for the Odin version. lang.c has its own table.
 */
RZ_IPI RzLangPlugin *const rz_lang_static_plugins[] = { RZ_LANG_STATIC_PLUGINS };
RZ_IPI const size_t rz_lang_static_plugins_count = RZ_ARRAY_SIZE(rz_lang_static_plugins);
