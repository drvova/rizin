// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>

// Odin cannot hide a symbol. The linker hides the plugins that are written in
// Odin, because they are hidden here.
#pragma GCC visibility push(hidden)
#include "rz_crypto_plugins.h"
#pragma GCC visibility pop

/**
 * \brief The configured plugins, for the Odin version. crypto.c has its own table.
 */
RZ_IPI RzCryptoPlugin *const rz_crypto_static_plugins[] = { RZ_CRYPTO_STATIC_PLUGINS };
RZ_IPI const size_t rz_crypto_static_plugins_count = RZ_ARRAY_SIZE(rz_crypto_static_plugins);
