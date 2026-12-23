// SPDX-FileCopyrightText: 2021 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util/rz_path.h>

/**
 * \brief The install directories in rz_userconf.h, for odin/path.odin.
 *
 * Mirrored by Path_Config there. Not needed by path.c, which uses the macros.
 */
typedef struct {
	const char *prefix;
	const char *extra_prefix; ///< can be NULL
	const char *bindir;
	const char *libdir;
	const char *incdir;
	const char *global_rc;
	const char *home_prefix;
	const char *home_config_dir;
	const char *home_cache_dir;
	const char *home_history;
	const char *home_rc;
	const char *home_config_rc;
	const char *home_config_rc_dir;
	int bindir_depth;
	int is_portable;
} PathConfig;

RZ_IPI const PathConfig rz_path_config = {
	.prefix = RZ_PREFIX,
	.extra_prefix = RZ_EXTRA_PREFIX,
	.bindir = RZ_BINDIR,
	.libdir = RZ_LIBDIR,
	.incdir = RZ_INCDIR,
	.global_rc = RZ_GLOBAL_RC,
	.home_prefix = RZ_HOME_PREFIX,
	.home_config_dir = RZ_HOME_CONFIGDIR,
	.home_cache_dir = RZ_HOME_CACHEDIR,
	.home_history = RZ_HOME_HISTORY,
	.home_rc = RZ_HOME_RC,
	.home_config_rc = RZ_HOME_CONFIG_RC,
	.home_config_rc_dir = RZ_HOME_CONFIG_RC_DIR,
	.bindir_depth = RZ_BINDIR_DEPTH,
	.is_portable = RZ_IS_PORTABLE,
};
