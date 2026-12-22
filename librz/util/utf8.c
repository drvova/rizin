// SPDX-FileCopyrightText: 2014-2018 LemonBoy <thatlemon@gmail.com>
// SPDX-FileCopyrightText: 2014-2018 kazarmy <kazarmy@gmail.com>
// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_types.h>
#include <rz_util.h>
#include <rz_windows.h>
#include "unicode_blocks.h"

RZ_API const char *rz_utf_block_name(int idx) {
	if (idx < 0 || idx >= RZ_UNICODE_BLOCKS_COUNT) {
		return NULL;
	}
	return rz_unicode_blocks[idx].name;
}

/**
 * \brief Decodes an UTF-8 encoded Unicode code point form the buffer \p buf
 *
 * \param buf The buffer to read from.
 * \param The buffer length in bytes.
 * \param cp The decoded code point.
 * \param check_is_def If true, checks the code point against the defined
 *        Unicode table. It will not write \p cp and return 0 if the decoded code
 *        point is undefined.
 *        If false, it won't perform any checks and just decode.
 *        Be aware, the check has a runtime of O(log n).
 *        Where n: number of undefined Unicode ranges.
 *
 * \return The number of bytes decoded. Is always between 0-4.
 */
RZ_API size_t rz_utf8_decode(RZ_NONNULL const ut8 *buf, size_t buf_len, RZ_NULLABLE RZ_OUT RzCodePoint *cp, bool check_is_def) {
	rz_return_val_if_fail(buf, 0);
	if (buf_len < 1) {
		return 0;
	}
	RzCodePoint code_point = RZ_UNICODE_LAST_CODE_POINT + 1;
	size_t bytes_used = 0;
	if (buf[0] < 0x80) {
		code_point = (RzCodePoint)buf[0];
		bytes_used = 1;
	} else if (buf_len > 1 && (buf[0] & 0xe0) == 0xc0 && (buf[1] & 0xc0) == 0x80) {
		code_point = (buf[0] & 0x1f) << 6 | (buf[1] & 0x3f);
		if (code_point < RZ_UNICODE_FIRST_2BYTE_CODE_POINT) {
			return 0;
		}
		bytes_used = 2;
	} else if (buf_len > 2 && (buf[0] & 0xf0) == 0xe0 && (buf[1] & 0xc0) == 0x80 && (buf[2] & 0xc0) == 0x80) {
		code_point = (buf[0] & 0xf) << 12 | (buf[1] & 0x3f) << 6 | (buf[2] & 0x3f);
		if (code_point < RZ_UNICODE_FIRST_3BYTE_CODE_POINT) {
			return 0;
		}
		bytes_used = 3;
	} else if (buf_len > 3 && (buf[0] & 0xf8) == 0xf0 && (buf[1] & 0xc0) == 0x80 && (buf[2] & 0xc0) == 0x80 && (buf[3] & 0xc0) == 0x80) {
		code_point = (buf[0] & 7) << 18 | (buf[1] & 0x3f) << 12 | (buf[2] & 0x3f) << 6 | (buf[3] & 0x3f);
		if (code_point < RZ_UNICODE_FIRST_4BYTE_CODE_POINT) {
			return 0;
		}
		bytes_used = 4;
	}
	if (check_is_def && !rz_unicode_code_point_is_legal_decode(code_point)) {
		return 0;
	}
	if (cp) {
		*cp = code_point;
	}
	return bytes_used;
}

/* Convert an MUTF-8 buf into a unicode RzCodePoint */
RZ_API int rz_mutf8_decode(const ut8 *ptr, int ptrlen, RzCodePoint *ch) {
	if (ptrlen < 1) {
		return 0;
	}
	if (ptrlen > 1 && ptr[0] == 0xc0 && ptr[1] == 0x80) {
		if (ch) {
			*ch = 0;
		}
		return 2;
	}
	return rz_utf8_decode(ptr, ptrlen, ch, false);
}

/**
 * \brief Encodes the Unicode code point \p ch in UTF-8 and
 * writes it to the buffer \p ptr;
 * The buffer must be at least 4 bytes large!
 *
 * \param ptr The buffer of at least 4 bytes to write the UTF-8 encoded code point.
 * \param ch The Unicode code point to encode.
 *
 * \return The number of bytes written to \p ptr.
 * 0 if the Unicode code point is larger than RZ_UNICODE_LAST_CODE_POINT.
 */
RZ_API size_t rz_utf8_encode(RZ_OUT RZ_NONNULL ut8 *ptr, const RzCodePoint ch) {
	rz_return_val_if_fail(ptr, 0);
	if (ch > RZ_UNICODE_LAST_CODE_POINT) {
		return 0;
	}
	if (ch < 0x80) {
		ptr[0] = (ut8)ch;
		return 1;
	} else if (ch < 0x800) {
		ptr[0] = 0xc0 | (ch >> 6);
		ptr[1] = 0x80 | (ch & 0x3f);
		return 2;
	} else if (ch < 0x10000) {
		ptr[0] = 0xe0 | (ch >> 12);
		ptr[1] = 0x80 | ((ch >> 6) & 0x3f);
		ptr[2] = 0x80 | (ch & 0x3f);
		return 3;
	} else if (ch <= RZ_UNICODE_LAST_CODE_POINT) {
		ptr[0] = 0xf0 | (ch >> 18);
		ptr[1] = 0x80 | ((ch >> 12) & 0x3f);
		ptr[2] = 0x80 | ((ch >> 6) & 0x3f);
		ptr[3] = 0x80 | (ch & 0x3f);
		return 4;
	}
	return 0;
}

/**
 * \brief Converts a zero-terminated string of code points to UTF-8.
 *
 * Stops before the first code point which does not fit, and skips code points
 * larger than RZ_UNICODE_LAST_CODE_POINT.
 *
 * \param str The code points.
 * \param dst The buffer for the NUL-terminated output.
 * \param dst_length The size of \p dst in bytes.
 * \return The number of bytes written, including the NUL. Or -1 on invalid arguments.
 */
RZ_API int rz_utf8_encode_str(const RzCodePoint *str, ut8 *dst, const int dst_length) {
	if (!str || !dst || dst_length < 1) {
		return -1;
	}

	int pos = 0;
	for (; *str; str++) {
		ut8 encoded[RZ_UNICODE_MAX_BYTES_PER_CHAR];
		int size = rz_utf8_encode(encoded, *str);
		if (size >= dst_length - pos) {
			break;
		}
		memcpy(dst + pos, encoded, size);
		pos += size;
	}

	dst[pos++] = '\0';
	return pos;
}

/* Returns the size in bytes of the utf-8 encoded char */
RZ_API int rz_utf8_size(const ut8 *ptr) {
	const int utf8_size[] = {
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 0xC0-0xCF
		2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 0xD0-0xDF
		3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, // 0xE0-0xEF
		4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, // 0xF0-0xFF
	};
	return (ptr[0] & 0x80) ? utf8_size[ptr[0] ^ 0x80] : 1;
}

/**
 * \brief Returns the length of a string in UTF8 code points.
 *
 * \param str The UTF8 string.
 * \return The length of \p str in UTF8 code points.
 */
RZ_API size_t rz_utf8_strlen(const ut8 *str) {
	size_t len = 0;

	for (size_t i = 0; str[i]; i++) {
		if ((str[i] & 0xc0) != 0x80) {
			len++;
		}
	}

	return len;
}

/**
 * \brief Returns the length of a string in UTF8 code points.
 *
 * \param str The UTF8 string.
 * \param maxlen Maximum number of characters to look at.
 * \return The length of \p str in UTF8 code points.
 *
 * NOTE: If `maxlen` cuts a multi-byte character, that character is counted as long
 * as its leading byte is within `maxlen`.
 */
RZ_API size_t rz_utf8_strnlen(RZ_NULLABLE const ut8 *str, size_t maxlen) {
	if (RZ_STR_ISEMPTY(str)) {
		return 0;
	}

	size_t len = 0;
	for (size_t i = 0; i < maxlen && str[i]; i++) {
		if ((str[i] & 0xc0) != 0x80) {
			len++;
		}
	}
	return len;
}

#if __WINDOWS__
RZ_API char *rz_utf16_to_utf8_l(const wchar_t *wc, int len) {
	// -1 is allowed on purpose.
	if (!wc || !len || len < -1) {
		return NULL;
	}
	char *rutf8 = NULL;
	int csize;

	if ((csize = WideCharToMultiByte(CP_UTF8, 0, wc, len, NULL, 0, NULL, NULL))) {
		++csize;
		if ((rutf8 = malloc(csize))) {
			WideCharToMultiByte(CP_UTF8, 0, wc, len, rutf8, csize, NULL, NULL);
			if (len != -1) {
				rutf8[csize - 1] = '\0';
			}
		}
	}
	return rutf8;
}

RZ_API wchar_t *rz_utf8_to_utf16_l(const char *cstring, int len) {
	// -1 is allowed on purpose.
	if (!cstring || !len || len < -1) {
		return NULL;
	}
	wchar_t *rutf16 = NULL;
	int wcsize;

	if ((wcsize = MultiByteToWideChar(CP_UTF8, 0, cstring, len, NULL, 0))) {
		++wcsize;
		if ((rutf16 = (wchar_t *)calloc(wcsize, sizeof(wchar_t)))) {
			MultiByteToWideChar(CP_UTF8, 0, cstring, len, rutf16, wcsize);
			if (len != -1) {
				rutf16[wcsize - 1] = L'\0';
			}
		}
	}
	return rutf16;
}

RZ_API char *rz_utf8_to_acp_l(const char *str, int len) {
	// -1 is allowed on purpose.
	if (!str || !len || len < -1) {
		return NULL;
	}
	char *acp = NULL;
	int wcsize = 0, csize = 0;
	if ((wcsize = MultiByteToWideChar(CP_UTF8, 0, str, len, NULL, 0))) {
		wchar_t *rutf16 = NULL;
		++wcsize;
		if ((rutf16 = (wchar_t *)calloc(wcsize, sizeof(wchar_t)))) {
			MultiByteToWideChar(CP_UTF8, 0, str, len, rutf16, wcsize);
			if (len != -1) {
				rutf16[wcsize - 1] = L'\0';
			}
			if ((csize = WideCharToMultiByte(CP_ACP, 0, rutf16, wcsize, NULL, 0, NULL, NULL))) {
				++csize;
				if ((acp = malloc(csize))) {
					WideCharToMultiByte(CP_ACP, 0, rutf16, wcsize, acp, csize, NULL, NULL);
					if (len != -1) {
						acp[csize - 1] = '\0';
					}
				}
			}
			free(rutf16);
		}
	}
	return acp;
}

RZ_API char *rz_acp_to_utf8_l(const char *str, int len) {
	// -1 is allowed on purpose.
	if (!str || !len || len < -1) {
		return NULL;
	}
	int wcsize = 0;
	if ((wcsize = MultiByteToWideChar(CP_ACP, 0, str, len, NULL, 0))) {
		wchar_t *rutf16 = NULL;
		++wcsize;
		if ((rutf16 = (wchar_t *)calloc(wcsize, sizeof(wchar_t)))) {
			MultiByteToWideChar(CP_ACP, 0, str, len, rutf16, wcsize);
			if (len != -1) {
				rutf16[wcsize - 1] = L'\0';
			}
			char *ret = rz_utf16_to_utf8_l(rutf16, wcsize);
			free(rutf16);
			return ret;
		}
	}
	return NULL;
}

#endif // __WINDOWS__

RZ_API int rz_utf_block_idx(RzCodePoint ch) {
	const int last = RZ_UNICODE_BLOCKS_COUNT;
	int low = 0, hi = last - 1, mid = 0;

	do {
		mid = (low + hi) >> 1;
		if (ch >= rz_unicode_blocks[mid].from && ch <= rz_unicode_blocks[mid].to) {
			return mid;
		}
		if (mid < last && ch > rz_unicode_blocks[mid].to) {
			low = mid + 1;
		}
		if (mid < last && ch < rz_unicode_blocks[mid].from) {
			hi = mid - 1;
		}
	} while (low <= hi);

	return RZ_UNICODE_BLOCKS_COUNT - 1; /* index for "No_Block" */
}

/* str must be UTF8-encoded */
RZ_API int *rz_utf_block_list(const ut8 *str, int len, int **freq_list) {
	if (!str) {
		return NULL;
	}
	if (len < 0) {
		len = strlen((const char *)str);
	}
	int block_freq[RZ_UNICODE_BLOCKS_COUNT] = { 0 };
	int *list = RZ_NEWS0(int, len + 1);
	if (!list) {
		return NULL;
	}
	int *freq_list_ptr = NULL;
	if (freq_list) {
		*freq_list = RZ_NEWS0(int, len + 1);
		if (!*freq_list) {
			free(list);
			return NULL;
		}
		freq_list_ptr = *freq_list;
	}
	int *list_ptr = list;
	const ut8 *str_ptr = str;
	const ut8 *str_end = str + len;
	RzCodePoint ch = 0;
	while (str_ptr < str_end) {
		int block_idx;
		int ch_bytes = rz_utf8_decode(str_ptr, str_end - str_ptr, &ch, true);
		if (!ch_bytes) {
			block_idx = RZ_UNICODE_BLOCKS_COUNT - 1;
			ch_bytes = 1;
		} else {
			block_idx = rz_utf_block_idx(ch);
		}
		if (!block_freq[block_idx]) {
			*list_ptr = block_idx;
			list_ptr++;
		}
		block_freq[block_idx]++;
		str_ptr += ch_bytes;
	}
	*list_ptr = -1;
	if (freq_list_ptr) {
		for (list_ptr = list; *list_ptr != -1; list_ptr++) {
			*freq_list_ptr = block_freq[*list_ptr];
			freq_list_ptr++;
		}
		*freq_list_ptr = -1;
	}
	for (list_ptr = list; *list_ptr != -1; list_ptr++) {
		block_freq[*list_ptr] = 0;
	}
	return list;
}

/**
 * \brief Find the byte length of a unicode code point.
 *
 * \param c The unicode code point.
 * \return Byte length of \p c, always between 1 and 4.
 *
 * NOTE: This method does not check for illegal (surrogate/undefined) code points.
 * See the `rz_unicode_code_point_is_*` methods in `rz_unicode.h`.
 */
RZ_API size_t rz_utf8_byte_length(RzCodePoint c) {
	if (c < RZ_UNICODE_FIRST_2BYTE_CODE_POINT) {
		return 1;
	}
	if (c < RZ_UNICODE_FIRST_3BYTE_CODE_POINT) {
		return 2;
	}
	if (c < RZ_UNICODE_FIRST_4BYTE_CODE_POINT) {
		return 3;
	}
	return 4;
}
