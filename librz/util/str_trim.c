// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_types.h"
#include "rz_util.h"
#include "rz_cons.h"
#include "rz_bin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>

static inline bool is_path_component(const char *component, size_t length, const char *expected) {
	return length == strlen(expected) && !memcmp(component, expected, length);
}

/**
 * \brief Resolves `.`, `..` and repeated slashes in a path without looking at the file system.
 * The string is changed in place.
 *
 * A trailing slash is removed. `..` in the root directory is ignored, while a relative path
 * keeps those which leave its start, and also a `.` at its start. If a relative path
 * leads back to its start, the result is `.`.
 *
 * \param s The path to simplify.
 */
RZ_API void rz_str_trim_path(char *s) {
	if (!s || !*s) {
		return;
	}
	const bool is_absolute = *s == '/';
	char *start = is_absolute ? s + 1 : s;
	char *dst = start;
	const char *src = s;
	while (*src) {
		const size_t length = strcspn(src, "/");
		const char *component = src;
		src += length;
		if (*src) {
			src++;
		}
		const bool is_kept_dot = !is_absolute && component == s;
		if (!length || (is_path_component(component, length, ".") && !is_kept_dot)) {
			continue;
		}
		if (is_path_component(component, length, "..")) {
			char *last = dst;
			while (last > start && *(last - 1) != '/') {
				last--;
			}
			const size_t last_length = dst - last;
			const bool is_parent = is_path_component(last, last_length, "..");
			if (last_length && !is_parent) {
				dst = last > start ? last - 1 : start;
			}
			const bool leaves_start = !last_length || is_parent || is_path_component(last, last_length, ".");
			if (is_absolute || !leaves_start) {
				continue;
			}
		}
		if (dst > start) {
			*dst++ = '/';
		}
		memmove(dst, component, length);
		dst += length;
	}
	if (!is_absolute && dst == start) {
		*dst++ = '.';
	}
	*dst = '\0';
}

RZ_API char *rz_str_trim_lines(char *str) {
	RzList *list = rz_str_split_list(str, "\n", 0);
	char *s;
	RzListIter *iter;
	RzStrBuf *sb = rz_strbuf_new("");
	rz_list_foreach (list, iter, s) {
		// rz_str_ansi_trim (s, -1, 99999);
		rz_str_ansi_filter(s, NULL, NULL, -1);
		rz_str_trim(s);
		if (*s) {
			rz_strbuf_appendf(sb, "%s\n", s);
		}
	}
	rz_list_free(list);
	free(str);
	return rz_strbuf_drain(sb);
}

RZ_API char *rz_str_trim_dup(const char *str) {
	char *a = rz_str_dup(str);
	rz_str_trim(a);
	return a;
}

/* \brief Returns a pointer to the first non-whitespace character of \p str
 *
 * It considers space, TAB, and newline characters as the whitespace
 */
RZ_API const char *rz_str_trim_head_ro(RZ_NONNULL const char *str) {
	rz_return_val_if_fail(str, NULL);
	for (; *str && IS_WHITECHAR(*str); str++) {
		;
	}
	return str;
}

/* \brief Returns a pointer to the first whitespace character of \p str
 *
 * It considers only space and TAB as the whitespace
 */
RZ_API const char *rz_str_trim_head_wp(RZ_NONNULL const char *str) {
	rz_return_val_if_fail(str, NULL);
	for (; *str && !IS_WHITESPACE(*str); str++) {
		;
	}
	return str;
}

/**
 * \brief Removes whitespace characters (space, tab, newline etc.)
 * from the beginning of a string.
 * The string is changed in place.
 *
 * \param str The string to trim.
 */
RZ_API void rz_str_trim_head(RZ_NONNULL RZ_INOUT char *str) {
	rz_return_if_fail(str);
	char *p = (char *)rz_str_trim_head_ro(str);
	if (p) {
		memmove(str, p, strlen(p) + 1);
	}
}

/**
 * \brief Removes whitespace characters (space, tab, newline etc.)
 * from the end of a string and replaces them with '\0' characters.
 * The string is changed in place.
 *
 * \param str The string to trim.
 * \return The `str` pointer.
 */
RZ_API RZ_INOUT char *rz_str_trim_tail(RZ_NONNULL RZ_INOUT char *str) {
	rz_return_val_if_fail(str, NULL);
	size_t length = strlen(str);
	while (length-- > 0) {
		if (IS_WHITECHAR(str[length])) {
			str[length] = '\0';
		} else {
			break;
		}
	}
	return str;
}

/**
 * \brief Removes the the character \p c from the beginning of a string.
 *
 * \param str The string.
 * \param c The character to be removed.
 */
RZ_API void rz_str_trim_head_char(RZ_NONNULL RZ_INOUT char *str, const char c) {
	rz_return_if_fail(str);
	char *p = str;
	for (; *p && (*p == c); p++) {
		;
	}
	if (p) {
		memmove(str, p, strlen(p) + 1);
	}
}

/**
 * \brief Removes the the character \p c from the end of a string.
 *
 * \param str The string.
 * \param c The character to be removed.
 */
RZ_API void rz_str_trim_tail_char(RZ_NONNULL RZ_INOUT char *str, const char c) {
	rz_return_if_fail(str);
	size_t length = strlen(str);
	while (length-- > 0) {
		if (str[length] == c) {
			str[length] = '\0';
		} else {
			break;
		}
	}
}

/**
 * \brief Removes the character \p c from the beginning and end of a string.
 *
 * \param str The string to trim.
 * \param c The character to remove.
 */
RZ_API void rz_str_trim_char(RZ_NONNULL RZ_INOUT char *str, const char c) {
	rz_str_trim_head_char(str, c);
	rz_str_trim_tail_char(str, c);
}

/**
 * \brief Removes whitespace characters (space, tab, newline etc.)
 * from the beginning and end of a string.
 *
 * \param str The string to trim.
 */
RZ_API void rz_str_trim(RZ_NONNULL RZ_INOUT char *str) {
	rz_return_if_fail(str);
	rz_str_trim_head(str);
	rz_str_trim_tail(str);
}

// no copy, like trim_head+tail but with trim_head_ro, beware heap issues
// TODO: rename to rz_str_trim_weak() ?
RZ_API char *rz_str_trim_nc(char *str) {
	char *s = (char *)rz_str_trim_head_ro(str);
	rz_str_trim_tail(s);
	return s;
}

static inline bool is_utf8_continuation(char ch) {
	return (ch & 0xc0) == 0x80;
}

/* Format of the OSC sequence for a color: "\x1b]4;NN;rgb:RR/GG/BB", ended by "\x1b\\". */
#define ANSI_OSC_RGB_OFFSET 7
#define ANSI_OSC_RGB_LENGTH 19

/**
 * \brief Truncates a string with ANSI sequences to at most \p n visible characters.
 * The string is changed in place.
 *
 * Sequences and UTF-8 encoded characters are not split.
 *
 * \param str The string to truncate. `str[str_len]` must be writable.
 * \param str_len The length of \p str in bytes or a negative value if it is NUL-terminated.
 * \param n The maximum number of characters.
 * \return The new length in bytes.
 */
RZ_API int rz_str_ansi_trim(char *str, int str_len, int n) {
	rz_return_val_if_fail(str, 0);
	char ch, ch2;
	int back = 0, i = 0, len = 0;
	/* simple case - no need to cut */
	if (str_len < 0) {
		str_len = strlen(str);
	}
	if (n >= str_len) {
		str[str_len] = 0;
		return str_len;
	}
	while ((i < str_len) && str[i] && len < n && n > 0) {
		ch = str[i];
		ch2 = str[i + 1];
		if (ch == 0x1b) {
			if (ch2 == '\\') {
				i++;
			} else if (ch2 == ']') {
				if (str_len - i >= ANSI_OSC_RGB_LENGTH && !strncmp(str + i + ANSI_OSC_RGB_OFFSET, "rgb:", 4)) {
					i += ANSI_OSC_RGB_LENGTH - 1;
				}
			} else if (ch2 == '[') {
				for (++i; (i < str_len) && str[i] && str[i] != 'J' && str[i] != 'm' && str[i] != 'H' && str[i] != 'K';
					i++) {
					;
				}
			}
		} else {
			if (!is_utf8_continuation(ch)) {
				len++;
			}
			while (i + 1 < str_len && is_utf8_continuation(str[i + 1])) {
				i++;
			}
		}
		// A sequence without its last character ends with the string.
		i = RZ_MIN(i + 1, str_len);
		back = i; /* index in the original array */
	}
	str[back] = 0;
	return back;
}
