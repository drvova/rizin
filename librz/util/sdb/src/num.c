// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include "sdb.h"
#include <rz_types.h>

// check if key exists and if it's a number.. rename?
RZ_API bool sdb_num_exists(Sdb *s, const char *key) {
	const char *o = sdb_const_get(s, key);
	return o ? (*o >= '0' && *o <= '9') : false;
}

RZ_API ut64 sdb_num_get(Sdb *s, const char *key) {
	const char *v = sdb_const_get(s, key);
	return (!v || *v == '-') ? 0LL : sdb_atoi(v);
}

/**
 * \brief Format a number in the base of the value which \p key has now.
 *
 * sdb_itoa() writes no prefix for octal numbers. Without it, the result would
 * be read as a decimal number.
 */
static const char *format_like_value(Sdb *s, const char *key, ut64 v, char buf[SDB_NUM_BUFSZ]) {
	int base = sdb_num_base(sdb_const_get(s, key));
	if (base != 8 || !v) {
		return sdb_itoa(v, buf, base);
	}
	*buf = '0';
	snprintf(buf + 1, SDB_NUM_BUFSZ - 1, "%" PFMT64o, v);
	return buf;
}

RZ_API bool sdb_num_add(Sdb *s, const char *key, ut64 v) {
	char b[SDB_NUM_BUFSZ];
	return sdb_add(s, key, format_like_value(s, key, v, b));
}

RZ_API bool sdb_num_set(Sdb *s, const char *key, ut64 v) {
	char b[SDB_NUM_BUFSZ];
	return sdb_set(s, key, format_like_value(s, key, v, b));
}

RZ_API ut64 sdb_num_inc(Sdb *s, const char *key, ut64 n2) {
	ut64 n = sdb_num_get(s, key);
	ut64 res = n + n2;
	if (res < n) {
		return 0LL;
	}
	sdb_num_set(s, key, res);
	return res;
}

RZ_API ut64 sdb_num_dec(Sdb *s, const char *key, ut64 n2) {
	ut64 n = sdb_num_get(s, key);
	if (n2 > n) {
		sdb_set(s, key, "0");
		return 0LL; // XXX must be -1LL?
	}
	n -= n2;
	sdb_num_set(s, key, n);
	return n;
}

RZ_API int sdb_num_min(Sdb *db, const char *k, ut64 n) {
	const char *a = sdb_const_get(db, k);
	return (!a || n < sdb_atoi(a))
		? sdb_num_set(db, k, n)
		: 0;
}

RZ_API int sdb_num_max(Sdb *db, const char *k, ut64 n) {
	const char *a = sdb_const_get(db, k);
	return (!a || n > sdb_atoi(a))
		? sdb_num_set(db, k, n)
		: 0;
}

RZ_API bool sdb_bool_set(Sdb *db, const char *str, bool v) {
	return sdb_set(db, str, v ? "true" : "false");
}

RZ_API bool sdb_bool_get(Sdb *db, const char *str) {
	const char *b = sdb_const_get(db, str);
	return b && (!strcmp(b, "1") || !strcmp(b, "true"));
}
