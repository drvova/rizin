// SPDX-FileCopyrightText: 2019 Vasilij Schneidermann <mail@vasilij.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_util.h>
#include <rz_flag.h>
#include <rz_analysis.h>
#include <rz_parse.h>

// The mnemonic and up to three operands
#define MAXARGS 4

static void concat(RzStrBuf *sb, char **args) {
	for (char **arg = args; *arg; arg++) {
		rz_strbuf_append(sb, *arg);
	}
}

static bool replace(char *argv[], RzStrBuf *sb) {
	struct {
		char *op;
		char **res;
	} ops[] = {
		{ "add", (char *[]){ argv[1], " += ", argv[2], NULL } },
		{ "and", (char *[]){ argv[1], " &= ", argv[2], NULL } },
		{ "cls", (char *[]){ "clear_screen()", NULL } },
		{ "drw", (char *[]){ "draw(", argv[1], ", ", argv[2], ", ", argv[3], ")", NULL } },
		{ "exit", (char *[]){ "exit()", NULL } },
		{ "high", (char *[]){ "high_res()", NULL } },
		{ "jp", (char *[]){ "goto ", argv[1], NULL } },
		{ "ld", (char *[]){ argv[1], " = ", argv[2], NULL } },
		{ "low", (char *[]){ "low_res()", NULL } },
		{ "or", (char *[]){ argv[1], " |= ", argv[2], NULL } },
		{ "rnd", (char *[]){ argv[1], " = random(256) & ", argv[2], NULL } },
		{ "scd", (char *[]){ "scroll_down(", argv[1], ")", NULL } },
		{ "scl", (char *[]){ "scroll_left()", NULL } },
		{ "scr", (char *[]){ "scroll_right()", NULL } },
		{ "se", (char *[]){ "skip_next_instr if ", argv[1], " == ", argv[2], NULL } },
		{ "shl", (char *[]){ argv[1], " <<= 1", NULL } },
		{ "shr", (char *[]){ argv[1], " >>= 1", NULL } },
		{ "sknp", (char *[]){ "skip_next_instr if !key_pressed(", argv[1], ")", NULL } },
		{ "skp", (char *[]){ "skip_next_instr if key_pressed(", argv[1], ")", NULL } },
		{ "sne", (char *[]){ "skip_next_instr if ", argv[1], " != ", argv[2], NULL } },
		{ "sub", (char *[]){ argv[1], " -= ", argv[2], NULL } },
		{ "subn", (char *[]){ argv[1], " = ", argv[2], " - ", argv[1], NULL } },
		{ "xor", (char *[]){ argv[1], " ^= ", argv[2], NULL } },
		{ NULL }
	};

	if (!argv[0]) {
		return false;
	}
	if (!strcmp(argv[0], "jp") && argv[2]) {
		// the only jump with two operands adds v0 to the address
		concat(sb, (char *[]){ "goto ", argv[1], " + ", argv[2], NULL });
		return true;
	}
	for (size_t i = 0; ops[i].op; i++) {
		if (!strcmp(ops[i].op, argv[0])) {
			concat(sb, ops[i].res);
			return true;
		}
	}

	return false;
}

/**
 * \brief Split \p in at commas and spaces into at most MAXARGS strings, which the caller frees.
 * \return false if there are more of them, which no instruction has, or if out of memory
 */
static bool tokenize(const char *in, char *out[MAXARGS]) {
	const char *separators = ", \t\n";
	for (size_t count = 0; *in; count++) {
		if (count >= MAXARGS) {
			return false;
		}
		size_t len = strcspn(in, separators);
		out[count] = rz_str_ndup(in, len);
		if (!out[count]) {
			return false;
		}
		in += len;
		in += strspn(in, separators);
	}
	return true;
}

static bool parse(RzParse *p, const char *data, RzStrBuf *sb) {
	char *argv[MAXARGS] = { NULL };
	rz_strbuf_set(sb, "");
	if (!tokenize(data, argv) || !replace(argv, sb)) {
		rz_strbuf_set(sb, data);
	}
	for (size_t i = 0; i < MAXARGS; i++) {
		free(argv[i]);
	}
	return true;
}

RzParsePlugin rz_parse_plugin_chip8_pseudo = {
	.name = "chip8.pseudo",
	.desc = "chip8 pseudo syntax",
	.parse = parse,
};
