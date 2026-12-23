// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef MEMORY_LIMIT_H
#define MEMORY_LIMIT_H

#include <stdbool.h>
#include <stdio.h>

#if defined(__SANITIZE_ADDRESS__)
#define HAVE_MEMORY_LIMIT 0
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(memory_sanitizer)
#define HAVE_MEMORY_LIMIT 0
#endif
#endif
#if !defined(HAVE_MEMORY_LIMIT)
#define HAVE_MEMORY_LIMIT __linux__
#endif

#if HAVE_MEMORY_LIMIT
#include <sys/resource.h>
#include <unistd.h>

#define MEMORY_LIMIT_SPARE (1024 * 1024)

// Let every large allocation fail until the old limit is restored.
static bool limit_memory(struct rlimit *old) {
	unsigned long pages = 0;
	FILE *f = fopen("/proc/self/statm", "r");
	if (!f) {
		return false;
	}
	bool ok = fscanf(f, "%lu", &pages) == 1;
	fclose(f);
	if (!ok || getrlimit(RLIMIT_AS, old)) {
		return false;
	}
	struct rlimit limit = *old;
	limit.rlim_cur = pages * sysconf(_SC_PAGESIZE) + MEMORY_LIMIT_SPARE;
	return !setrlimit(RLIMIT_AS, &limit);
}
#endif

#endif
