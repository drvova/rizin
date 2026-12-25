// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_lib.h>
#include <rz_flag.h>
#include <rz_analysis.h>
#include <rz_parse.h>

// https://www.renesas.com/us/en/doc/products/mpumcu/doc/v850/r01us0037ej0100_v850e2.pdf

#include "parse_helper.h"

static RzList /*<char *>*/ *v850_tokenize(const char *assembly, size_t length);

static const RzPseudoGrammar v850_lexicon[] = {
	RZ_PSEUDO_DEFINE_GRAMMAR("add", "2 += 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("addi", "3 = 2 + 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("and", "2 &= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("andi", "3 = 2 & 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("clr1", "*(3 + 2) &= ~(#1 << 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("cmov", "4 = 1 ? 2 : 3"),
	RZ_PSEUDO_DEFINE_GRAMMAR("cmp", "2 == 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("di", "disable-interrupts"),
	RZ_PSEUDO_DEFINE_GRAMMAR("divh", "2 /= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ei", "enable-interrupts"),
	RZ_PSEUDO_DEFINE_GRAMMAR("jarl", "call 1 # 2"),
	RZ_PSEUDO_DEFINE_GRAMMAR("jmp", "goto (2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("jr", "goto 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ld.b", "3 = (byte) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ld.bu", "3 = (unsigned byte) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ld.h", "3 = (half) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ld.hu", "3 = (unsigned half) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ld.w", "3 = (word) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ldsr", "2 = 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("mov", "2 = 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("movea", "3 = 2 + 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("movhi", "3 = (1 << #16) + 2"),
	RZ_PSEUDO_DEFINE_GRAMMAR("mul", "3:2 = 2 * 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("mulf.s", "3 = 2 * 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("mulh", "2 *= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("not", "2 = ~1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("or", "2 |= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("ori", "3 = 2 | 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("reti", "return"),
	RZ_PSEUDO_DEFINE_GRAMMAR("set1", "*(3 + 2) |= (#1 << 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("shl", "2 <<= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("shr", "2 >>= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sld.b", "3 = (byte) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sld.h", "3 = (half) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sld.w", "3 = (word) *(2 + 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sst.b", "*(3 + 2) = (byte) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sst.h", "*(3 + 2) = (half) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sst.w", "*(3 + 2) = (word) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("st.b", "*(3 + 2) = (byte) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("st.h", "*(3 + 2) = (half) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("st.w", "*(3 + 2) = (word) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("stsr", "2 = 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("sub", "2 -= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("tst", "2 & 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("tst1", "*(3 + 2) & (#1 << 1)"),
	RZ_PSEUDO_DEFINE_GRAMMAR("xor", "2 ^= 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("xori", "3 = 1 ^ 2"),
	RZ_PSEUDO_DEFINE_GRAMMAR("zxb", "1 = (unsigned byte) 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("zxh", "1 = (unsigned half) 1"),
};

// The shifts to a third register have the names of those with two operands
static const RzPseudoGrammar v850_shift_lexicon[] = {
	RZ_PSEUDO_DEFINE_GRAMMAR("shl", "3 = 2 << 1"),
	RZ_PSEUDO_DEFINE_GRAMMAR("shr", "3 = 2 >> 1"),
};

static const RzPseudoReplace v850_replace[] = {
	RZ_PSEUDO_DEFINE_REPLACE(" + 0)", ")", 0),
	RZ_PSEUDO_DEFINE_REPLACE("+ -", "- ", 1),
	RZ_PSEUDO_DEFINE_REPLACE(",", "", 1),
};

static const RzPseudoConfig v850_config = RZ_PSEUDO_DEFINE_CONFIG_NO_DIRECT(v850_lexicon, v850_replace, 5, v850_tokenize);
static const RzPseudoConfig v850_shift_config = RZ_PSEUDO_DEFINE_CONFIG_NO_DIRECT(v850_shift_lexicon, v850_replace, 5, v850_tokenize);

RzList /*<char *>*/ *v850_tokenize(const char *assembly, size_t length) {
	size_t i, p;
	char *buf = NULL;
	bool insert_zero = false;
	RzList *tokens = NULL;

	buf = rz_str_ndup(assembly, length);
	if (!buf) {
		return NULL;
	}

	for (i = 0, p = 0; p < length; ++i, ++p) {
		if (buf[p] == ',') {
			p++;
		} else if (buf[p] == '[') {
			buf[p] = ' ';
			if (!IS_HEXCHAR(buf[p - 1])) {
				p++;
				insert_zero = true;
			}
		} else if (buf[p] == ']') {
			buf[p] = ' ';
			if (buf[p + 1] == ',') {
				p++;
				insert_zero = false;
			}
		}
		if (p > i) {
			buf[i] = buf[p];
		}
	}
	buf[i] = 0;
	// A bracket at the end is not followed by a token
	rz_str_trim_tail(buf);

	tokens = rz_str_split_duplist(buf, " ", true);
	free(buf);
	if (!tokens) {
		return NULL;
	}

	// The last operand is an address without a displacement
	if (insert_zero) {
		rz_list_insert(tokens, rz_list_length(tokens) - 1, rz_str_dup("0"));
	}

	return tokens;
}

static bool parse(RzParse *parse, const char *assembly, RzStrBuf *sb) {
	const bool is_shift = rz_str_startswith(assembly, "shl ") || rz_str_startswith(assembly, "shr ");
	const char *second = strchr(assembly, ',');
	const bool has_third = second && strchr(second + 1, ',');
	return rz_pseudo_convert(is_shift && has_third ? &v850_shift_config : &v850_config, assembly, sb);
}

RzParsePlugin rz_parse_plugin_v850_pseudo = {
	.name = "v850.pseudo",
	.desc = "v850 pseudo syntax",
	.parse = parse,
};
