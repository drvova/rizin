// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_bin.h>

// Odin cannot hide a symbol. The linker hides the plugins that are written in
// Odin, because they are hidden here.
#pragma GCC visibility push(hidden)
#include "rz_bin_plugins.h"
#include "rz_bin_xtr_plugins.h"
#pragma GCC visibility pop

/**
 * \brief The configured plugins, for the Odin version. bin.c has its own tables.
 */
RZ_IPI RzBinPlugin *const rz_bin_static_plugins[] = { RZ_BIN_STATIC_PLUGINS };
RZ_IPI const size_t rz_bin_static_plugins_count = RZ_ARRAY_SIZE(rz_bin_static_plugins);
RZ_IPI RzBinXtrPlugin *const rz_bin_xtr_static_plugins[] = { RZ_BIN_XTR_STATIC_PLUGINS };
RZ_IPI const size_t rz_bin_xtr_static_plugins_count = RZ_ARRAY_SIZE(rz_bin_xtr_static_plugins);
