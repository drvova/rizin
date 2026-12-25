// SPDX-FileCopyrightText: 2012 Karl Hobley <turbodog10@yahoo.co.uk>
// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

/* this code has been modified to be integrated into r2 */
/* pancake // nopcode.org */

/* dcpu16asm.c - Assembler for the DCPU-16 CPU
   version 4.1, 5 April 2012

   Copyright (C) 2012 Karl Hobley

   Permission is hereby granted, free of charge, to any person
   obtaining a copy of this software and associated documentation
   files (the "Software"), to deal in the Software without
   restriction, including without limitation the rights to use, copy,
   modify, merge, publish, distribute, sublicense, and/or sell copies
   of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be
   included in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
   OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
   NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
   BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
   ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
   CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

   Karl Hobley <turbodog10@yahoo.co.uk>
*/

#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <rz_endian.h>
#include <rz_util.h>
#include "dcpu16.h"

#define PARAM_SHORT_LITERAL 0x20
#define PARAM_REGISTER      0x00
#define PARAM_AT_REGISTER   0x08
#define PARAM_AT_REG_OFFSET 0x10
#define PARAM_PEEK          0x19 // also [SP]
#define PARAM_SP            0x1b
#define PARAM_AT_WORD       0x1e
#define PARAM_WORD          0x1f

// The number of a register, or -1 if there is none with that name
static int get_register_id(const char *name) {
	const char *regs = "ABCXYZIJ";
	if (!name[0] || name[1]) {
		return -1;
	}
	const char *p = strchr(regs, name[0]);
	return p ? (int)(p - regs) : -1;
}

// Copy the line without blanks and in upper case. Returns false if it does not fit.
static bool clean_line(char *oline, size_t size, const char *line) {
	size_t cn = 0, n = 0;

	while (line[cn] != 0 && line[cn] != '\n' && line[cn] != ';') {
		if (line[cn] >= '!' && line[cn] <= '~') {
			char current_char = line[cn];

			/* Convert to upper case */
			if (current_char >= 'a' && current_char <= 'z')
				current_char = toupper((unsigned char)current_char);

			if (n + 1 >= size) {
				return false;
			}
			/* Place in cleaned line */
			oline[n] = current_char;
			n++;
		}
		cn++;
	}
	oline[n] = 0;
	return true;
}

// Parse a decimal number, or a hexadecimal one after 0X
static bool parse_literal(const char *text, ut16 *value) {
	int base = 10;
	if (text[0] == '0' && text[1] == 'X') {
		base = 16;
		text += 2;
	}
	if (!*text) {
		return false;
	}
	ut32 result = 0;
	for (; *text; text++) {
		int digit = base;
		if (IS_DIGIT(*text)) {
			digit = *text - '0';
		} else if (*text >= 'A' && *text <= 'F') {
			digit = *text - 'A' + 10;
		}
		if (digit >= base) {
			return false;
		}
		result = result * base + digit;
		if (result > UT16_MAX) {
			return false;
		}
	}
	*value = result;
	return true;
}

/**
 * \brief Convert a parameter like A, 0X1234, [0X1234], [A] or [0X1234+A] into its 6 bits.
 * \param param The text, which is modified
 * \param extra_word_needed Set to true if the instruction needs \p extra_word_value
 * \return -1 if the parameter is malformed
 */
static int decode_parameter(char *param, bool *extra_word_needed, ut16 *extra_word_value) {
	static const struct {
		const char *name;
		ut8 value;
	} words[] = {
		{ "POP", 0x18 }, { "PEEK", PARAM_PEEK }, { "PUSH", 0x1a }, { "SP", PARAM_SP }, { "PC", 0x1c }, { "O", 0x1d }
	};
	size_t len = strlen(param);
	bool first_sqbracket = len && param[0] == '[';
	bool last_sqbracket = len && param[len - 1] == ']';
	if (first_sqbracket != last_sqbracket) {
		RZ_LOG_ERROR("dcpu16: missing %s square bracket\n", first_sqbracket ? "last" : "first");
		return -1;
	}
	if (first_sqbracket) {
		param[len - 1] = 0;
		param++;
	}
	if (!*param) {
		RZ_LOG_ERROR("dcpu16: missing parameter\n");
		return -1;
	}

	int reg = get_register_id(param);
	if (reg >= 0) {
		return (first_sqbracket ? PARAM_AT_REGISTER : PARAM_REGISTER) + reg;
	}

	char *plus = first_sqbracket ? strchr(param, '+') : NULL;
	if (plus) {
		/* the register is on one side and the literal on the other */
		*plus++ = 0;
		reg = get_register_id(plus);
		const char *literal = param;
		if (reg < 0) {
			reg = get_register_id(param);
			literal = plus;
		}
		if (reg < 0 || !parse_literal(literal, extra_word_value)) {
			RZ_LOG_ERROR("dcpu16: invalid register or literal\n");
			return -1;
		}
		*extra_word_needed = true;
		return PARAM_AT_REG_OFFSET + reg;
	}

	if (IS_DIGIT(param[0])) {
		if (!parse_literal(param, extra_word_value)) {
			RZ_LOG_ERROR("dcpu16: invalid literal\n");
			return -1;
		}
		if (*extra_word_value < PARAM_SHORT_LITERAL && !first_sqbracket) {
			return PARAM_SHORT_LITERAL + *extra_word_value;
		}
		*extra_word_needed = true;
		return first_sqbracket ? PARAM_AT_WORD : PARAM_WORD;
	}

	for (size_t i = 0; i < RZ_ARRAY_SIZE(words); i++) {
		if (strcmp(words[i].name, param)) {
			continue;
		}
		if (!first_sqbracket) {
			return words[i].value;
		}
		if (words[i].value == PARAM_SP) {
			return PARAM_PEEK;
		}
		RZ_LOG_ERROR("dcpu16: cannot dereference a special register\n");
		return -1;
	}

	/* Must be a label, the word is where its address will be stored at link stage */
	*extra_word_needed = true;
	*extra_word_value = 0;
	return first_sqbracket ? PARAM_AT_WORD : PARAM_WORD;
}

/**
 * \brief Assemble one instruction.
 * \param out The bytes, only set if the result is positive
 * \return The number of bytes, 0 for a line without an instruction, or -1 on failure
 */
int dcpu16_assemble(ut8 out[DCPU16_MAX_SIZE], const char *unoline) {
	static const char *basic_ops[] = {
		"SET", "ADD", "SUB", "MUL", "DIV", "MOD", "SHL", "SHR", "AND", "BOR", "XOR", "IFE", "IFN", "IFG", "IFB"
	};
	char line[256];
	if (!clean_line(line, sizeof(line), unoline)) {
		RZ_LOG_ERROR("dcpu16: the line is too long\n");
		return -1;
	}
	if (strlen(line) < 4) {
		return 0;
	}
	char *param = line + 3; /* Cut off first 3 characters */
	char *params[2] = { param, NULL };
	size_t n_params = 1;
	ut16 first_word = 0;
	size_t shift = 10; /* the position of the first parameter */

	for (size_t i = 0; i < RZ_ARRAY_SIZE(basic_ops); i++) {
		if (!strncmp(basic_ops[i], line, 3)) {
			first_word = i + 1;
			break;
		}
	}
	if (first_word) {
		char *comma = strchr(param, ',');
		if (!comma) {
			RZ_LOG_ERROR("dcpu16: missing comma\n");
			return -1;
		}
		*comma = 0;
		params[n_params++] = comma + 1;
		shift = 4;
	} else if (!strncmp("JSR", line, 3)) {
		first_word = 0x1 << 4;
	} else {
		RZ_LOG_ERROR("dcpu16: unknown instruction\n");
		return -1;
	}

	int size = sizeof(ut16);
	for (size_t i = 0; i < n_params; i++) {
		bool extra = false;
		ut16 word = 0;
		int bits = decode_parameter(params[i], &extra, &word);
		if (bits < 0) {
			return -1;
		}
		first_word |= bits << (shift + 6 * i);
		if (extra) {
			rz_write_le16(out + size, word);
			size += sizeof(ut16);
		}
	}
	rz_write_le16(out, first_word);
	return size;
}
