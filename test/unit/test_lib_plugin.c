// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Dynamic library which test_lib.c loads as a plugin.

#include <rz_lib.h>
#include <stdlib.h>

#if __WINDOWS__
#define EXPORTED __declspec(dllexport)
#else
#define EXPORTED __attribute__((visibility("default")))
#endif

static int freed_count;

static void count_free(void *data) {
	freed_count++;
}

EXPORTED int plugin_freed_count(void) {
	return freed_count;
}

EXPORTED RzLibStruct plugin_static = {
	.type = RZ_LIB_TYPE_IO,
	.data = "static",
	.free = count_free,
};

EXPORTED RzLibStruct plugin_other_version = {
	.type = RZ_LIB_TYPE_IO,
	.data = "other version",
	.version = "0.0.1",
};

EXPORTED RzLibStruct *plugin_allocate(void) {
	RzLibStruct *plugin = calloc(1, sizeof(RzLibStruct));
	if (plugin) {
		plugin->type = RZ_LIB_TYPE_ASM;
		plugin->data = "allocated";
		plugin->version = RZ_VERSION;
	}
	return plugin;
}

EXPORTED RzLibStruct *plugin_fail(void) {
	return NULL;
}
