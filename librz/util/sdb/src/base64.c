// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <rz_util/rz_base64.h>
#include "sdb.h"

RZ_API void sdb_encode_raw(char *bout, const ut8 *bin, int len) {
	rz_base64_encode(bout, bin, len);
}

RZ_API int sdb_decode_raw(ut8 *bout, const char *bin, int len) {
	return rz_base64_decode(bout, bin, len);
}

/**
 * \brief Encode data as Base64.
 * \param bin Data to encode
 * \param len Size of \p bin, or a negative number if it is a NUL-terminated string
 * \return A new string to release with free(), or NULL if \p bin is NULL or the allocation fails
 */
RZ_API char *sdb_encode(const ut8 *bin, int len) {
	char *out;
	size_t size = len;
	if (!bin) {
		return NULL;
	}
	if (len < 0) {
		size = strlen((const char *)bin);
	}
	if (!size) {
		return strdup("");
	}
	out = calloc(8 + (size * 2), sizeof(char));
	if (!out) {
		return NULL;
	}
	rz_base64_encode(out, bin, size);
	return out;
}

/**
 * \brief Decode Base64 data.
 * \param in String to decode
 * \param len Set to the size of the decoded data, or to 0 on failure. May be NULL.
 * \return Decoded data, which is followed by a NUL, to release with free(), or NULL
 * if \p in is NULL, malformed or longer than INT_MAX, or if there is nothing to decode
 */
RZ_API ut8 *sdb_decode(const char *in, int *len) {
	ut8 *out;
	size_t ilen;
	int olen;
	if (len) {
		*len = 0;
	}
	if (!in) {
		return NULL;
	}
	ilen = strlen(in);
	if (!ilen || ilen > INT_MAX) {
		return NULL;
	}
	out = calloc(1, ilen + 16);
	if (!out) {
		return NULL;
	}
	olen = sdb_decode_raw(out, in, ilen);
	if (olen < 1) {
		free(out);
		return NULL;
	}
	out[olen] = 0;
	if (len) {
		*len = olen;
	}
	return out;
}
