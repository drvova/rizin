// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz_types.h"
#include "rz_util.h"
#include <stdio.h>
#include <ctype.h>

/**
 * \brief Lookup table for decoding a hexadecimal character to its nibble value.
 *
 * The value is 0xff for every character which is not a hexadecimal digit.
 * A table avoids character classification and conversion calls for
 * every nibble in bulk decoding.
 */
// clang-format off
static const ut8 hextoint[256] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};
// clang-format on

static const char hextochr[16] = "0123456789abcdef";

/**
 * \brief Returns the byte value for a hexadecimal nibble.
 *
 * \param The hexadecimal nibble to get the raw byte value for.
 *
 * \param The byte value of the nibble.
 * Or UT8_MAX if the nibble is no hexadecimal character.
 *
 * \return The byte value of the hex digit.
 * Or UT8_MAX if the character was not a hexadecimal character.
 *
 * Example:
 * ```c
 *    assert(rz_hex_nibble_to_byte('1') == 1);
 *    assert(rz_hex_nibble_to_byte('A') == 10);
 *    assert(rz_hex_nibble_to_byte('b') == 11);
 *    assert(rz_hex_nibble_to_byte('S') == UT8_MAX);
 *    assert(rz_hex_nibble_to_byte('\0') == UT8_MAX);
 * ```
 */
RZ_API ut8 rz_hex_digit_to_byte(const char c) {
	return hextoint[(ut8)c];
}

/**
 * \brief Returns the byte value for a hexadecimal nibble pair.
 * It stops parsing at the first non hex digit.
 *
 * \param The string to parse as hex digit pair.
 *
 * \return The byte value of the nibble pair.
 * Or UT16_MAX if the first nibble is no hexadecimal character.
 *
 * Example:
 * ```c
 *    assert(rz_hex_nibble_pair_to_byte("1") == 1);
 *    assert(rz_hex_nibble_pair_to_byte("11") == 17);
 *    assert(rz_hex_nibble_pair_to_byte("fe") == 254);
 *
 *    assert(rz_hex_nibble_pair_to_byte("ff01") == 255);
 *    assert(rz_hex_nibble_pair_to_byte("F@") == 15);
 *    assert(rz_hex_nibble_pair_to_byte("p1") == UT16_MAX);
 *    assert(rz_hex_nibble_pair_to_byte("") == UT16_MAX);
 * ```
 */
RZ_API ut16 rz_hex_digit_pair_to_byte(const char *npair) {
	ut8 n0 = hextoint[(ut8)npair[0]];
	if (n0 == UT8_MAX) {
		return UT16_MAX;
	}
	ut8 n1 = hextoint[(ut8)npair[1]];
	if (n1 == UT8_MAX) {
		return n0;
	}
	return (n0 << 4 | n1);
}

/* int c = 0; ret = hex_to_byte(&c, 'c'); */
RZ_API bool rz_hex_to_byte(ut8 *val, ut8 c) {
	if (IS_DIGIT(c)) {
		*val = (ut8)(*val) * 16 + (c - '0');
	} else if (c >= 'A' && c <= 'F') {
		*val = (ut8)(*val) * 16 + (c - 'A' + 10);
	} else if (c >= 'a' && c <= 'f') {
		*val = (ut8)(*val) * 16 + (c - 'a' + 10);
	} else {
		return 1;
	}
	return 0;
}

/**
 * \brief Returns the first character after the comment at the start of \p code.
 *
 * Returns \p code if it does not start with a comment.
 */
typedef const char *(*SkipComment)(const char *code);

static const char *skip_comment_py(const char *code) {
	return *code == '#' ? code + strcspn(code, "\n") : code;
}

static const char *skip_comment_c(const char *code) {
	if (!strncmp(code, "/*", 2)) {
		const char *end = strstr(code, "*/");
		if (!end) {
			RZ_LOG_ERROR("hex: missing closing comment\n");
			return code + strlen(code);
		}
		return end + 2;
	} else if (!strncmp(code, "//", 2)) {
		return code + strcspn(code, "\n");
	}
	return code;
}

/**
 * \brief Finds the first of \p chars or the end of \p code, ignoring comments.
 */
static const char *find_outside_comments(const char *code, const char *chars, SkipComment skip_comment) {
	while (*code && !strchr(chars, *code)) {
		const char *next = skip_comment(code);
		code = next == code ? code + 1 : next;
	}
	return code;
}

static const char *skip_blank(const char *code, SkipComment skip_comment) {
	const char *next;
	while ((next = skip_comment(code + strspn(code, " \t\r\n"))) != code) {
		code = next;
	}
	return code;
}

/**
 * \brief Finds the start of the next string after the one ending at \p code.
 */
static const char *next_string(const char *code) {
	return *code ? strchr(code + 1, '"') : NULL;
}

/**
 * \brief Writes the numbers of the array at \p code to \p out as hex.
 *
 * Elements which do not start with a digit are ignored.
 *
 * \param code The array, starting with its opening bracket.
 * \param close The closing bracket.
 */
static char *hex_from_array(char *out, const char *code, char close, SkipComment skip_comment) {
	const char separators[] = { ',', close, '\0' };
	do {
		code = skip_blank(code + 1, skip_comment);
		if (IS_DIGIT(*code)) {
			const char *end = code;
			while (*end && !strchr(separators, *end) && skip_comment(end) == end) {
				end++;
			}
			char *word = rz_str_ndup(code, end - code);
			ut8 n = (ut8)rz_num_math(NULL, word);
			free(word);
			*out++ = hextochr[n >> 4];
			*out++ = hextochr[n & 0xf];
			code = end;
		}
		code = find_outside_comments(code, separators, skip_comment);
	} while (*code == ',');
	return out;
}

RZ_API char *rz_hex_from_py_str(char *out, const char *code) {
	if (!strncmp(code, "'''", 3)) {
		const char *s = code + 2;
		return rz_hex_from_c_str(out, &s);
	}
	return rz_hex_from_c_str(out, &code);
}

RZ_API char *rz_hex_from_py_array(char *out, const char *code) {
	if (*code != '[' || !strchr(code, ']')) {
		return NULL;
	}
	return hex_from_array(out, code, ']', skip_comment_py);
}

RZ_API char *rz_hex_from_py(const char *code) {
	if (!code) {
		return NULL;
	}
	char *const ret = malloc(strlen(code) * 2 + 1);
	if (!ret) {
		return NULL;
	}
	*ret = '\0';
	char *out = ret;
	const char *tmp_code = (const char *)strchr(code, '=');
	if (tmp_code) {
		code = tmp_code;
	}
	code = find_outside_comments(code, "['\"", skip_comment_py);
	if (*code == '[') {
		out = rz_hex_from_py_array(out, code);
	} else if (*code == '"' || *code == '\'') {
		out = rz_hex_from_py_str(out, code);
	}
	if (!out) {
		free(ret);
		return NULL;
	}
	*out = '\0';
	return ret;
}

/**
 * \brief Writes the quoted string at \p code to \p out as hex.
 *
 * \param out Buffer with space for two characters per input character.
 * \param code Is set to the closing quote, or to the terminating NUL if there is none.
 * \return The end of the output, which is not NUL-terminated, or NULL if there
 *         is no string or it has an unsupported escape sequence.
 */
RZ_API char *rz_hex_from_c_str(char *out, const char **code) {
	const char *iter = *code;
	if (*iter != '\'' && *iter != '"') {
		return NULL;
	}
	const char end_char = *iter;
	iter++;
	for (; *iter && *iter != end_char; iter++) {
		if (*iter == '\\') {
			iter++;
			switch (iter[0]) {
			case 'e':
				*out++ = '1';
				*out++ = 'b';
				break;
			case 'r':
				*out++ = '0';
				*out++ = 'd';
				break;
			case 'n':
				*out++ = '0';
				*out++ = 'a';
				break;
			case 'x': {
				ut8 c1 = iter[1];
				ut8 c2 = c1 ? iter[2] : '\0';
				if (!IS_HEXCHAR(c1) || !IS_HEXCHAR(c2)) {
					return NULL;
				}
				iter += 2;
				*out++ = tolower(c1);
				*out++ = tolower(c2);
				break;
			}
			default:
				if (*iter != end_char) {
					return NULL;
				}
				*out++ = hextochr[end_char >> 4];
				*out++ = hextochr[end_char & 0xf];
			}
		} else {
			ut8 x = *iter;
			*out++ = hextochr[x >> 4];
			*out++ = hextochr[x & 0xf];
		}
	}
	*code = iter;
	return out;
}

RZ_API char *rz_hex_from_c_array(char *out, const char *code) {
	if (!code) {
		return NULL;
	}
	if (*code != '{' || !strchr(code, '}')) {
		return NULL;
	}
	return hex_from_array(out, code, '}', skip_comment_c);
}

/* convert:
 *    char *foo = "\x41\x23\x42\x1b";
 * into:
 *    4123421b
 */
RZ_API char *rz_hex_from_c(const char *code) {
	if (!code) {
		return NULL;
	}
	char *const ret = malloc(strlen(code) * 2 + 1);
	if (!ret) {
		return NULL;
	}
	*ret = '\0';
	char *out = ret;
	const char *tmp_code = (const char *)strchr(code, '=');
	if (tmp_code) {
		code = tmp_code;
	}
	code = find_outside_comments(code, "{\"", skip_comment_c);
	if (*code == '{') {
		out = rz_hex_from_c_array(out, code);
	} else if (*code == '"') {
		const char *s1, *s2;
		s1 = code;
		do {
			code = s1;
			out = rz_hex_from_c_str(out, &code);
			if (!out) {
				break;
			}
			s1 = next_string(code);
			s2 = strchr(code, ';');
		} while (s1 && s2 && (s1 <= s2));
	}
	if (!out) {
		free(ret);
		return NULL;
	}
	*out = '\0';
	return ret;
}

/* convert
 * "\x41\x23\x42\x1b"
 * "\x41\x23\x42\x1b"
 * into
 * 4123421b4123421b
 */
RZ_API char *rz_hex_no_code(const char *code) {
	if (!code) {
		return NULL;
	}
	char *const ret = calloc(1, strlen(code) * 2 + 1);
	if (!ret) {
		return NULL;
	}
	char *out = rz_hex_from_c_str(ret, &code);
	if (!out) {
		free(ret);
		return NULL;
	}
	while (out && (code = next_string(code))) {
		out = rz_hex_from_c_str(out, &code);
	}
	return ret;
}

RZ_API char *rz_hex_from_code(const char *code) {
	if (!strchr(code, '=')) {
		return rz_hex_no_code(code);
	}
	/* C language */
	if (strstr(code, "char") || strstr(code, "int")) {
		return rz_hex_from_c(code);
	}
	/* Python */
	return rz_hex_from_py(code);
}

/* int byte = hexpair2bin("A0"); */
// (0A) => 10 || -1 (on error)
RZ_API int rz_hex_pair2bin(const char *arg) {
	ut8 *ptr, c = 0, d = 0;
	ut32 j = 0;

	for (ptr = (ut8 *)arg;; ptr = ptr + 1) {
		if (!*ptr || *ptr == ' ' || j == 2) {
			break;
		}
		d = c;
		if (*ptr != '.' && rz_hex_to_byte(&c, *ptr)) {
			RZ_LOG_ERROR("hex: invalid hexadecimal char '%c' (%s).\n",
				*ptr, arg);
			return -1;
		}
		c |= d;
		if (j++ == 0) {
			c <<= 4;
		}
	}
	return (int)c;
}

/**
 * \brief Convert binary data to a lowercase hexadecimal string.
 * \param[in]  in   Pointer to the binary input.
 * \param[in]  len  Number of bytes in \p in. Must be non-negative.
 * \param[out] out  Buffer to receive NUL-terminated hexadecimal output.
 *                  Must have at least \c (2 × len) + 1 bytes.
 * \return Number of bytes processed (same as \p len), or \c 0 if \p len
 *         is negative.
 *
 * This function encodes each input byte as two lowercase hexadecimal
 * characters (e.g., \c 0xAF becomes "af") by looking the characters up
 * in a table and writes them sequentially to the output buffer, followed
 * by a NUL terminator.
 */
RZ_API int rz_hex_bin2str(const ut8 *in, int len, char *out) {
	int i, idx;
	if (len < 0) {
		return 0;
	}
	for (idx = i = 0; i < len; i++, idx += 2) {
		out[idx] = hextochr[in[i] >> 4];
		out[idx + 1] = hextochr[in[i] & 0xf];
	}
	out[idx] = 0;
	return len;
}

/**
 * \brief Takes an unsigned 32bit integer with MSB set to 1 and returns the signed integer in hex format as string.
 * E.g.: 0xffffffff -> "-0x1"
 *
 * \param in The integer to convert to the signed string.
 * \param out The buffer to write the signed hex string to.
 * \param len Length of the out buffer.
 * \return char* The signed integer as hex string.
 */
RZ_API void rz_hex_ut2st_str(const ut32 in, RZ_INOUT char *out, const int len) {
	if (len < (int)sizeof("-0xffffffff")) {
		RZ_LOG_FATAL("Output buffer too small for negative 32bit value.\n");
		return;
	}
	snprintf(out, len, "-0x%" PFMT32x, ~in + 1);
}

/**
 * \brief Same as rz_hex_bin2str(), but allocates the output.
 *
 * \return The string, to be freed by the caller, or NULL if \p len is negative.
 */
RZ_API char *rz_hex_bin2strdup(const ut8 *in, int len) {
	if (len < 0) {
		return NULL;
	}
	char *out = malloc((size_t)len * 2 + 1);
	if (!out) {
		return NULL;
	}
	rz_hex_bin2str(in, len, out);
	return out;
}

/**
 * \brief Convert an input string \p in into the binary form in \p out.
 * For odd number of nibbles, the MSB side is extended with a 0 nibble.
 *
 * If \p in contains non-hexadecimal digits, the result is undefined.
 *
 * Convert an input string in the hexadecimal form (e.g. "41424344") into the
 * raw binary form (e.g. "\x41\x42\x43\x44" or "ABCD").
 *
 * Note: If an odd number of nibbles is given, the buffer is extended on the side of the MSB with a 0 nibble.
 * So, "444" becomes "\x04\x44".
 * Use rz_hex_str2bin() if you need to extend it on the LSB side.
 *
 * \param in Input string in hexadecimal form. An optional "0x" prefix may be present.
 * \param out Output buffer having at least strlen(in) / 2 bytes available
 * \return Number of bytes written into \p out. The number is negative if an odd number of nibbles was parsed.
 */
RZ_API int rz_hex_str2bin_msb(RZ_NONNULL const char *in, RZ_NONNULL RZ_OUT ut8 *out) {
	rz_return_val_if_fail(in && out, 0);

	if (!in[0]) {
		return 0;
	}

	size_t i = 0, j = 0;
	if (in[0] == '0' && in[1] == 'x') {
		i += 2;
	}

	ut16 byte = 0;
	size_t nibbles = rz_str_ansi_len(in + i);
	// Passing strlen(in) in the loop condition below would make the function
	// O(n^2), because strlen() is called for every iteration.
	const size_t in_len = strlen(in);

	bool odd_nibble = (nibbles % 2) == 1;
	if (odd_nibble) {
		byte = rz_hex_digit_to_byte(in[i]);
		if (byte >= UT8_MAX) {
			return 0;
		}
		out[j] = byte;
		i++;
		j++;
	}

	for (byte = rz_hex_digit_pair_to_byte(in + i); i < in_len && byte <= UT8_MAX; j++, i += 2, byte = rz_hex_digit_pair_to_byte(in + i)) {
		out[j] = byte;
	}

	return odd_nibble ? -j : j;
}

/**
 * \brief Convert an input string \p in into the binary form in \p out
 * For odd number of nibbles, the LSB side is extended with a 0 nibble.
 *
 * If \p in contains non-hexadecimal digits, the result is undefined.
 *
 * Convert an input string in the hexadecimal form (e.g. "41424344") into the
 * raw binary form (e.g. "\x41\x42\x43\x44" or "ABCD").
 *
 * Note: If an odd number of nibbles is given, the buffer is extended on the side of the LSB with a 0 nibble.
 * So, "444" becomes "\x44\x40".
 * Use rz_hex_str2bin_msb() if you need to extend it on the MSB side.
 *
 * \param in Input string in hexadecimal form. An optional "0x" prefix may be present.
 * \param out Output buffer having at least (strlen(in) / 2) + 1 bytes available.
 *
 * \return Number of bytes written into \p out. The number is negative if an odd number of nibbles was parsed.
 */
RZ_API int rz_hex_str2bin(RZ_NONNULL const char *in, RZ_NONNULL RZ_OUT ut8 *out) {
	rz_return_val_if_fail(in && out, 0);

	long nibbles = 0;

	while (in && *in) {
		ut8 tmp;
		/* skip hex prefix */
		if (*in == '0' && in[1] == 'x') {
			in += 2;
		}
		/* read hex digits */
		while (hextoint[(ut8)*in] != 0xff) {
			ut8 *acc = out ? &out[nibbles / 2] : &tmp;
			*acc = (ut8)(*acc) * 16 + hextoint[(ut8)*in];
			nibbles++;
			in++;
		}
		if (*in == '\0') {
			break;
		}
		/* comments */
		if (*in == '#' || (*in == '/' && in[1] == '/')) {
			if ((in = strchr(in, '\n'))) {
				in++;
			}
			continue;
		} else if (*in == '/' && in[1] == '*') {
			if ((in = strstr(in, "*/"))) {
				in += 2;
			}
			continue;
		} else if (!IS_WHITESPACE(*in) && *in != '\n') {
			/* this is not a valid string */
			return 0;
		}
		/* ignore character */
		in++;
	}

	if (nibbles % 2) {
		if (out) {
			rz_hex_to_byte(&out[nibbles / 2], '0');
		}
		return -(nibbles + 1) / 2;
	}

	return nibbles / 2;
}

/**
 * \brief Transforms an input hex string to its byte array eqivalent and a mask for it.
 * The hex string is allowed to contain '.' characters as wildcard.
 * Wildcards in \p in are set to '0' in the mask and \p out.
 * It stops at the first invalid character and returns.
 *
 * If \p in contains non-hexadecimal digits, the result is undefined.
 *
 * The input string may be prefixed with a "0x".
 *
 * \param in The hex string to parse and transform.
 * \param out The output buffer. It must be the same size as \p strlen(in) / 2.
 * \param mask The output buffer for the mask. It must be the same size as \p out.
 * Can be NULL, if no mask is required.
 * \param lsb_extend If set and \p in has an odd number hex digits,
 * it extends the byte buffer with a wildcard nibble at the LSB (right) side.
 * If unset and with an odd digit count, it extends on the MSB (left) side.
 *
 * \return The number of bytes written to \p out and \p mask. In case of failure it returns less then 0.
 * Note: In case of failure the content of \p out and \p mask are undefined.
 *
 * Example:
 * ```c
 *   rz_hex_str2bin_mask("ffe4", out, mask, false);
 *   assert_mem_eq(out, { 0xff, 0xe4 });
 *   assert_mem_eq(mask, { 0xff, 0xff });
 *
 *   rz_hex_str2bin_mask("ff.4", out, mask, false);
 *   assert_mem_eq(out, { 0xff, 0x04 });
 *   assert_mem_eq(mask, { 0xff, 0x0f });
 *
 *   // Extend on MSB side
 *   rz_hex_str2bin_mask("ffee4", out, mask, false);
 *   assert_mem_eq(out, { 0x0f, 0xfe, 0xe4 });
 *   assert_mem_eq(mask, { 0x0f, 0xff, 0xff });
 *
 *   // Extend on LSB side
 *   rz_hex_str2bin_mask("ee4", out, mask, true);
 *   assert_mem_eq(out, { 0xee, 0x40 });
 *   assert_mem_eq(mask, { 0xff, 0xf0 });
 * ```
 */
RZ_API size_t rz_hex_str2bin_mask(RZ_NONNULL const char *in, RZ_NONNULL RZ_OUT ut8 *out, RZ_NULLABLE RZ_OUT ut8 *mask, bool lsb_extend) {
	rz_return_val_if_fail(in && out, 0);

	if (in[0] == '\0') {
		return 0;
	}

	char *nibbles = strdup(in);
	if (!nibbles) {
		return 0;
	}
	for (size_t i = 0; in[i]; i++) {
		if (in[i] == '.') {
			nibbles[i] = '0';
		}
	}
	int size = lsb_extend ? rz_hex_str2bin(nibbles, out) : rz_hex_str2bin_msb(nibbles, out);

	if (mask) {
		// Convert the mask in the same way as the data, so that they are aligned
		// whatever the prefix, whitespace or number of nibbles is.
		for (size_t i = 0; in[i]; i++) {
			bool prefix = in[i] == '0' && in[i + 1] == 'x';
			if (IS_HEXCHAR(in[i]) && !prefix) {
				nibbles[i] = 'f';
			}
		}
		if (lsb_extend) {
			rz_hex_str2bin(nibbles, mask);
		} else {
			rz_hex_str2bin_msb(nibbles, mask);
		}
	}
	free(nibbles);
	return RZ_ABS(size);
}

RZ_API st64 rz_hex_bin_truncate(ut64 in, int n) {
	switch (n) {
	case 1:
		if ((in & UT8_GT0)) {
			return UT64_8U | in;
		}
		return in & UT8_MAX;
	case 2:
		if ((in & UT16_GT0)) {
			return UT64_16U | in;
		}
		return in & UT16_MAX;
	case 4:
		if ((in & UT32_GT0)) {
			return UT64_32U | in;
		}
		return in & UT32_MAX;
	case 8:
		return in & UT64_MAX;
	}
	return in;
}

/**
 * \brief Check if \p str contains only hexadecimal characters
 *
 * Check that the input string is in the hexadecimal form (e.g. "41424344", with whitespace ignored), and return the number of bytes of its raw binary form (4 for the previous example), or an error if non-hexadecimal characters were found
 *
 * \param str Input string in hexadecimal form.
 * \param allow_prefix Whether an optional "0x" prefix may be present at the start of \p str.
 * \return number of bytes in the raw binary form of \p str, or -1 if invalid characters were found
 */
RZ_API int rz_hex_str_is_valid(const char *str, bool allow_prefix) {
	int i;
	int len = 0;
	if (allow_prefix && !strncmp(str, "0x", 2)) {
		str += 2;
	}
	for (i = 0; str[i] != '\0'; i++) {
		if (IS_HEXCHAR(str[i])) {
			len++;
		}
		if (IS_HEXCHAR(str[i]) || IS_WHITESPACE(str[i])) {
			continue;
		}
		return -1; // if we're here, then str isn't valid
	}
	return len;
}
