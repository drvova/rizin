// SPDX-FileCopyrightText: 2015-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include "sdb.h"
#include <ctype.h>

static inline bool haveSuffix(const char *glob, int glob_len, const char *sfx) {
	const int sfx_len = strlen(sfx);
	return glob_len > sfx_len && !memcmp(glob + glob_len - sfx_len, sfx, sfx_len);
}

static inline bool havePrefix(const char *glob, int glob_len, const char *pfx) {
	const int pfx_len = strlen(pfx);
	return pfx_len < glob_len && !strncmp(glob, pfx, pfx_len);
}

enum MatchFlag {
	SDB_LIKE_NONE = 0,
	SDB_LIKE_ICASE = 1, // ?i
	SDB_LIKE_START = 2, // ^
	SDB_LIKE_END = 4, // $
	SDB_LIKE_BASE64 = 8 // %
};

static inline bool equal(const char *a, const char *b, int n, bool ignore_case) {
	if (!ignore_case) {
		return !memcmp(a, b, n);
	}
	for (int i = 0; i < n; i++) {
		if (tolower((const ut8)a[i]) != tolower((const ut8)b[i])) {
			return false;
		}
	}
	return true;
}

static inline bool contains(const char *a, const char *b, int n, bool ignore_case) {
	const int alen = strlen(a);
	for (int i = 0; i <= alen - n; i++) {
		if (equal(a + i, b, n, ignore_case)) {
			return true;
		}
	}
	return false;
}

static inline bool compareString(const char *a, const char *b, int blen, int flags) {
	const int start = flags & SDB_LIKE_START;
	const int end = flags & SDB_LIKE_END;
	const bool ignore_case = flags & SDB_LIKE_ICASE;
	char *aa = NULL;
	int alen;
	bool ret = false;
	if (!a || !b || blen < 0) {
		return 0;
	}
	if (flags & SDB_LIKE_BASE64) {
		aa = (char *)sdb_decode(a, &alen);
		if (!aa) {
			return 0;
		}
		a = (const char *)aa;
	} else {
		alen = strlen(a);
	}
	if (blen <= alen) {
		if (start && end) {
			ret = alen == blen && equal(a, b, blen, ignore_case);
		} else if (start) {
			ret = equal(a, b, blen, ignore_case);
		} else if (end) {
			ret = equal(a + (alen - blen), b, blen, ignore_case);
		} else {
			ret = contains(a, b, blen, ignore_case);
		}
	}
	free(aa);
	return ret;
}

/**
 * \brief Check if a string contains a pattern.
 * \param str String to check.
 * \param glob Text to find. A leading '^' matches it only at the start, a trailing '$' only at the
 * end. A trailing "?i", after the '$', ignores the case. If the first character is '%', in front of
 * the '^', then \p str is decoded from base64 first.
 */
RZ_API bool sdb_match(const char *str, const char *glob) {
	int glob_len, flags = SDB_LIKE_NONE;
	if (!str || !glob) {
		return false;
	}
	glob_len = strlen(glob);
	if (haveSuffix(glob, glob_len, "?i")) {
		glob_len -= 2;
		flags |= SDB_LIKE_ICASE;
	}
	if (havePrefix(glob, glob_len, "%")) {
		glob++;
		glob_len--;
		flags |= SDB_LIKE_BASE64;
	}
	if (havePrefix(glob, glob_len, "^")) {
		glob++;
		glob_len--;
		flags |= SDB_LIKE_START;
	}
	if (haveSuffix(glob, glob_len, "$")) {
		glob_len--;
		flags |= SDB_LIKE_END;
	}
	return compareString(str, glob, glob_len, flags);
}
