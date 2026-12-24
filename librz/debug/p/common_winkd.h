// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <winkd.h>

void winkd_build_profile(WindCtx *ctx, RzTypeDB *db);
/**
 * \brief Download the executable of a module and its debug information
 *
 * On success \p exepath is the path of the executable. \p pdbpath is the path of the debug
 * information, or NULL if only that could not be downloaded.
 */
bool winkd_download_module_and_pdb(WindModule *module, const char *symserver, const char *symstore, char **exepath, char **pdbpath);
