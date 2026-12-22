// SPDX-FileCopyrightText: 2012-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

#include <rz_util.h>

// Written for an input character besides indentation and color: at most two
// characters, a separator and the terminating NUL.
#define MAX_CHARS_PER_INPUT 10

static void doIndent(int idt, char **o, const char *tab) {
	int i;
	char *x;
	for (i = 0; i < idt; i++) {
		for (x = (char *)tab; *x; x++) {
			*(*o)++ = *x;
		}
	}
}

static void emit_color(char **o, const char *code) {
	for (; code && *code; code++) {
		*(*o)++ = *code;
	}
}

/**
 * \brief Make room for \p needed more bytes in a growing output buffer.
 * \param out Start of the buffer, freed and set to NULL on failure
 * \param size Size of the buffer
 * \param pos Current position in the buffer
 * \param needed Number of bytes which must fit behind \p pos
 * \return false if the allocation failed
 */
static bool reserve_output(char **out, size_t *size, char **pos, size_t needed) {
	size_t used = *pos - *out;
	if (*size - used >= needed) {
		return true;
	}
	size_t new_size = *size + *size / 2 + needed;
	char *tmp = realloc(*out, new_size);
	if (!tmp) {
		RZ_FREE(*out);
		return false;
	}
	*out = tmp;
	*size = new_size;
	*pos = tmp + used;
	return true;
}

// The quote or backslash after the first character belongs to the string.
static inline bool is_escaped_delimiter(const char *s) {
	return s[0] == '\\' && (s[1] == '"' || s[1] == '\\');
}

enum {
	JC_FALSE, // 31m
	JC_TRUE, // 32m
	JC_KEY, // 33m
	JC_VAL, // 34m
	JC_RESET,
};

static const char *no_colors[JC_RESET + 1] = { NULL };

/**
 * \brief Default colors for json printing.
 */
static const char *default_colors[] = {
	"\x1b[31m",
	"\x1b[32m",
	"\x1b[33m",
	"\x1b[34m",
	"\x1b[0m",
};

RZ_API char *rz_print_json_human(const char *s) {
	int indent = 0;
	const char *tab = "  ";
	const size_t indentSize = strlen(tab);
	int instr = 0;
	char *o;
	if (!s) {
		return NULL;
	}
	size_t osz = strlen(s) + MAX_CHARS_PER_INPUT;
	char *O = malloc(osz);
	if (!O) {
		return NULL;
	}
	for (o = O; *s; s++) {
		if (!reserve_output(&O, &osz, &o, (indent * indentSize) + MAX_CHARS_PER_INPUT)) {
			return NULL;
		}
		if (instr) {
			if (s[0] == '"') {
				instr = 0;
				continue;
			}
			if (is_escaped_delimiter(s)) {
				*o++ = *s++;
			}
			*o++ = *s;
			continue;
		}
		if (indent <= 0) {
			// non-JSON part
			if (s[0] != '{' && s[0] != '[') {
				*o++ = *s;
				continue;
			}
		}

		if (s[0] == '"') {
			instr = 1;
		}
		if (*s == '\n' || *s == '\r' || *s == '\t' || *s == ' ') {
			continue;
		}
		switch (*s) {
		case ':':
			*o++ = *s;
			*o++ = ' ';
			break;
		case ',':
			*o++ = '\n';
			doIndent(indent - 1, &o, tab);
			break;
		case '{':
		case '[':
			if (indent > 0) {
				*o++ = (indent != -1) ? '\n' : ' ';
			}
			if (indent > 128) {
				eprintf("JSON indentation is too deep\n");
				indent = 0;
			} else {
				indent++;
			}
			doIndent(indent - 1, &o, tab);
			break;
		case '}':
		case ']':
			indent--;
			doIndent(indent - 1, &o, tab);
			break;
		default:
			if (!instr) {
				*o++ = *s;
			}
		}
	}
	*o = 0;
	return O;
}

/**
 * \brief Formats the JSON string at \p s with indentation.
 *
 * \param s The JSON string to format.
 * \param color Format with color?
 * \param tab The string to use as indentation tab.
 * \param palette The color palette to use. If NULL and \p color == true, a default color palatte is used.
 *                Entries which are NULL leave their token without a color.
 *
 * \return The formatted JSON string or NULL in case of failure.
 */
RZ_API RZ_OWN char *rz_print_json_indent(RZ_NULLABLE const char *s, bool color, const char *tab, RZ_NULLABLE const char **palette) {
	rz_return_val_if_fail(tab, NULL);
	int indent = 0;
	const size_t indentSize = strlen(tab);
	int instr = 0;
	bool isValue = false;
	char *o;
	if (!s) {
		return NULL;
	}
	const char **colors = no_colors;
	if (color) {
		colors = palette ? palette : default_colors;
	}
	// One input character can emit up to one color escape sequence plus
	// (indent + 1) tabs and a few more characters. Reserve that much.
	size_t max_esc = 0;
	for (size_t i = 0; i <= JC_RESET; i++) {
		size_t esc_len = colors[i] ? strlen(colors[i]) : 0;
		max_esc = RZ_MAX(max_esc, esc_len);
	}
	size_t osz = strlen(s) + MAX_CHARS_PER_INPUT;
	char *O = malloc(osz);
	if (!O) {
		return NULL;
	}
	for (o = O; *s; s++) {
		if (!reserve_output(&O, &osz, &o, ((indent + 1) * indentSize) + max_esc + MAX_CHARS_PER_INPUT)) {
			return NULL;
		}
		if (instr) {
			if (s[0] == '"') {
				instr = 0;
				emit_color(&o, colors[JC_RESET]);
			} else {
				// TODO: do not emit color in every char
				emit_color(&o, colors[isValue ? JC_VAL : JC_KEY]);
				if (is_escaped_delimiter(s)) {
					*o++ = *s++;
				}
			}
			*o++ = *s;
			continue;
		}
		if (indent <= 0) {
			// non-JSON part, skip it
			if (s[0] != '{' && s[0] != '[') {
				if (*s == '\n' || *s == '\r' || *s == '\t' || *s == ' ') {
					*o++ = *s;
				}
				continue;
			}
		}

		if (s[0] == '"') {
			instr = 1;
		}
		if (*s == '\n' || *s == '\r' || *s == '\t' || *s == ' ' || !IS_PRINTABLE(*s)) {
			continue;
		}
		switch (*s) {
		case ':':
			*o++ = *s;
			*o++ = ' ';
			s = rz_str_trim_head_ro(s + 1);
			if (!strncmp(s, "true", 4)) {
				emit_color(&o, colors[JC_TRUE]);
			} else if (!strncmp(s, "false", 5)) {
				emit_color(&o, colors[JC_FALSE]);
			}
			s--;
			isValue = true;
			break;
		case ',':
			emit_color(&o, colors[JC_RESET]);
			*o++ = *s;
			*o++ = '\n';
			isValue = false;
			doIndent(indent, &o, tab);
			break;
		case '{':
		case '[':
			isValue = false;
			*o++ = *s;
			*o++ = (indent != -1) ? '\n' : ' ';
			if (indent > 128) {
				eprintf("JSON indentation is too deep\n");
				indent = 0;
			} else {
				indent++;
			}
			doIndent(indent, &o, tab);
			break;
		case '}':
		case ']':
			emit_color(&o, colors[JC_RESET]);
			isValue = false;
			*o++ = '\n';
			indent--;
			doIndent(indent, &o, tab);
			*o++ = *s;
			break;
		default:
			*o++ = *s;
		}
	}
	*o = 0;
	return O;
}
