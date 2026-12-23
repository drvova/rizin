// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>

RZ_API RzStrpool *rz_strpool_new(int sz) {
	RzStrpool *p = RZ_NEW(RzStrpool);
	if (!p) {
		eprintf("Malloc failed!\n");
		return NULL;
	}
	if (sz < 1) {
		sz = 1024;
	}
	p->str = malloc(sz);
	if (!p->str) {
		eprintf("Malloc failed!\n");
		free(p);
		return NULL;
	}
	p->size = sz;
	p->len = 0;
	p->str[0] = 0;
	return p;
}

RZ_API char *rz_strpool_empty(RzStrpool *p) {
	p->len = 0;
	p->str[0] = 0;
	if (p->size > 1) {
		p->str[1] = 0;
	}
	return p->str;
}

/**
 * \brief Make room for \p l bytes at the end of the pool.
 * \param l Number of bytes. A negative number removes bytes from the end.
 * \return The uninitialized bytes, or NULL if the pool can't be resized, which leaves it unchanged.
 *
 * There is always room for a NUL after the returned bytes. Pointers into the pool
 * are invalid after the call.
 */
RZ_API char *rz_strpool_alloc(RzStrpool *p, int l) {
	const st64 len = (st64)p->len + l;
	if (len < 0) {
		return NULL;
	}
	if (len >= p->size) {
		const st64 size = (st64)p->size + RZ_STRPOOL_INC + (l >= RZ_STRPOOL_INC ? l : 0);
		if (size > ST32_MAX) {
			eprintf("Underflow!\n");
			return NULL;
		}
		char *str = realloc(p->str, size);
		if (!str) {
			eprintf("Realloc failed!\n");
			return NULL;
		}
		p->str = str;
		p->size = size;
	}
	char *ret = p->str + p->len;
	p->len = len;
	return ret;
}

/**
 * \brief Append \p len bytes.
 * \param s The bytes, which may be a part of the pool.
 * \return The index of the appended bytes, or -1 on failure.
 */
RZ_API int rz_strpool_memcat(RzStrpool *p, const char *s, int len) {
	if (len < 0) {
		return -1;
	}
	const size_t offset = (size_t)s - (size_t)p->str;
	const bool is_own = offset < p->size;
	char *ptr = rz_strpool_alloc(p, len);
	if (!ptr) {
		return -1;
	}
	memcpy(ptr, is_own ? p->str + offset : s, len);
	return (size_t)(ptr - p->str);
}

RZ_API int rz_strpool_append(RzStrpool *p, const char *s) {
	int l = strlen(s) + 1;
	return rz_strpool_memcat(p, s, l);
}

RZ_API int rz_strpool_ansi_chop(RzStrpool *p, int n) {
	// The result is terminated, and there is no room for that after rz_strpool_fit().
	if (p->str && !rz_strpool_alloc(p, 0)) {
		return p->len;
	}
	/* p->str need not be a c-string */
	int i = rz_str_ansi_trim(p->str, p->len, n);
	p->len = i;
	return i;
}

RZ_API void rz_strpool_free(RzStrpool *p) {
	free(p->str);
	free(p);
}

/**
 * \brief Release the unused memory of the pool.
 * \return true if the pool was resized. Pointers into the pool are invalid in this case.
 *
 * The buffer of an empty pool shrinks to a single byte.
 */
RZ_API int rz_strpool_fit(RzStrpool *p) {
	const int size = RZ_MAX(p->len, 1);
	if (size == p->size) {
		return false;
	}
	char *s = realloc(p->str, size);
	if (!s) {
		eprintf("Realloc failed!\n");
		return false;
	}
	p->str = s;
	p->size = size;
	return true;
}

RZ_API char *rz_strpool_get(RzStrpool *p, int index) {
	if (!p || !p->str || index < 0 || index >= p->len) {
		return NULL;
	}
	return p->str + index;
}

/**
 * \brief Get the string with the number \p index.
 * \return A pointer into the pool, or NULL if there are not that many strings in front of an empty one.
 */
RZ_API char *rz_strpool_get_i(RzStrpool *p, int index) {
	int i, n = 0;
	if (index < 0 || index >= p->len) {
		return NULL;
	}
	for (i = 0; i < index; i++) {
		char *s = rz_strpool_next(p, n);
		if (!s) {
			return NULL;
		}
		n = rz_strpool_get_index(p, s);
	}
	return p->str + n;
}

RZ_API int rz_strpool_get_index(RzStrpool *p, const char *s) {
	if (!s) {
		return 0;
	}
	int ret = (size_t)(s - p->str);
	return (ret > 0) ? ret : 0;
}

/**
 * \brief Get the string after the one which contains the byte at \p index.
 * \return A pointer into the pool, or NULL if there is no such string or if it is empty.
 */
RZ_API char *rz_strpool_next(RzStrpool *p, int index) {
	char *ptr = rz_strpool_get(p, index);
	if (!ptr) {
		return NULL;
	}
	const char *end = p->str + p->len;
	// The last string may have no terminator.
	char *q = memchr(ptr, 0, end - ptr);
	if (!q || q + 1 == end || !q[1]) {
		return NULL;
	}
	return q + 1;
}

RZ_API char *rz_strpool_slice(RzStrpool *p, int index) {
	int idx, len;
	if (index >= p->len) {
		return NULL;
	}
	char *o, *x = rz_strpool_get_i(p, index + 1);
	if (!x || !*x) {
		return NULL;
	}
	idx = (size_t)(x - p->str);
	len = p->len - idx;
	o = malloc(len + 128);
	if (!o) {
		return NULL;
	}
	memcpy(o, x, len);
	free(p->str);
	p->str = o;
	p->size = len + 128;
	p->len = len;
	return o;
}

#if TEST
int main() {
	RzStrpool *p = rz_strpool_new(1024);
	printf("%d\n", rz_strpool_append(p, "Hello World"));
	printf("%d\n", rz_strpool_append(p, "Patata Barata"));
	printf("%s\n", rz_strpool_get(p, 12));
	rz_strpool_fit(p);
	rz_strpool_free(p);
	return 0;
}
#endif
