// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_debug.h>

// Odin cannot hide a symbol. The linker hides the plugins that are written in
// Odin, because they are hidden here.
#pragma GCC visibility push(hidden)
#include "rz_debug_plugins.h"
#pragma GCC visibility pop

/**
 * \brief The configured plugins, for the Odin version. plugin.c has its own table.
 */
RZ_IPI RzDebugPlugin *const rz_debug_static_plugins[] = { RZ_DEBUG_STATIC_PLUGINS };
RZ_IPI const size_t rz_debug_static_plugins_count = RZ_ARRAY_SIZE(rz_debug_static_plugins);
