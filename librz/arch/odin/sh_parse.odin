// SPDX-FileCopyrightText: 2017-2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of the SuperH.
package rz_arch

import "core:c"
import util "rz:util/odin"

// A digit from 1 to 3 is an operand, but not in the text from a # to the next space.
@(rodata, private = "file")
LEXICON := [?]Pseudo_Grammar {
	{"add", 3, "2 += 1"},
	{"addc", 4, "2 += 1 + t"},
	{"addv", 4, "2 += 1; t = int_overflow (2)"},
	{"and", 3, "2 &= 1"},
	{"and.b", 5, "2 &= 1"},
	{"bf", 2, "if (!t) goto 1"},
	{"bf/s", 4, "if (!t) goto 1"},
	{"bra", 3, "goto 1"},
	{"brk", 3, "_break_exception ()"},
	{"bsr", 3, "1 ()"},
	{"bsrf", 4, "1 ()"},
	{"bt", 2, "if (t) goto 1"},
	{"bt/s", 4, "if (t) goto 1"},
	{"clrmac", 6, "_clrmac ()"},
	{"clrs", 4, "_clrs ()"},
	{"clrt", 4, "_clrt ()"},
	{"cmp/eq", 6, "t = 2 == 1 ? #1 : 0"},
	{"cmp/ge", 6, "t = 2 >= 1 ? #1 : 0"},
	{"cmp/gt", 6, "t = 2 > 1 ? #1 : 0"},
	{"cmp/hi", 6, "t = (unsigned) 2 > (unsigned) 1 ? #1 : 0"},
	{"cmp/hs", 6, "t = (unsigned) 2 >= (unsigned) 1 ? #1 : 0"},
	{"cmp/pl", 6, "t = 1 > 0 ? #1 : 0"},
	{"cmp/pz", 6, "t = 1 >= 0 ? #1 : 0"},
	{"cmp/str", 7, "t = has_zero_byte (1 ^ 2) ? #1 : 0"},
	{"div1", 4, "2 /= 1"},
	{"dmuls.l", 7, "mac = 2 * 1"},
	{"dmulu.l", 7, "mac = (unsigned) 2 * (unsigned) 1"},
	{"dt", 2, "1--; t = !1 ? #1 : 0"},
	{"exts.b", 6, "2 = (int) 1"},
	{"exts.w", 6, "2 = (int) 1"},
	{"extu.b", 6, "2 = (unsigned int) 1"},
	{"extu.w", 6, "2 = (unsigned int) 1"},
	{"fabs", 4, "1 = abs (1)"},
	{"fadd", 4, "2 += 1"},
	{"fcmp/eq", 7, "t = 2 == 1 ? #1 : 0"},
	{"fcmp/gt", 7, "t = 2 > 1 ? #1 : 0"},
	{"fcnvds", 6, "2 = 1"},
	{"fdiv", 4, "2 /= 1"},
	{"fldi0", 5, "1 = 0.0f"},
	{"fldi1", 5, "1 = #1.0f"},
	{"flds", 4, "2 = 1"},
	{"float", 5, "2 = 1"},
	{"fmac", 4, "3 += 1 * 2"},
	{"fmov", 4, "2 = 1"},
	{"fmov.s", 6, "2 = 1"},
	{"fmul", 4, "2 *= 1"},
	{"fneg", 4, "1 = -1"},
	{"fsqrt", 5, "1 = sqrt (1)"},
	{"fsts", 4, "2 = 1"},
	{"fsub", 4, "2 -= 1"},
	{"ftrc", 4, "2 = trunc (1)"},
	{"ftrv", 4, "2 *= 1"},
	{"jmp", 3, "goto 1"},
	{"jsr", 3, "1 ()"},
	{"ldc", 3, "2 = 1"},
	{"ldc.l", 5, "2 = 1"},
	{"lds", 3, "2 = 1"},
	{"lds.l", 5, "2 = 1"},
	{"mov", 3, "2 = 1"},
	{"mov.b", 5, "2 = 1"},
	{"mov.l", 5, "2 = 1"},
	{"mov.w", 5, "2 = 1"},
	{"movca.l", 7, "2 = 1"},
	{"movt", 4, "1 = t"},
	{"muls.w", 6, "macl = 1 * 2"},
	{"mulu.w", 6, "macl = (unsigned) 1 * (unsigned) 2"},
	{"neg", 3, "2 = -1"},
	{"negc", 4, "2 = (-1) - t"},
	{"nop", 3, ""},
	{"not", 3, "2 = ~1"},
	{"or", 2, "2 |= 1"},
	{"rotcl", 5, "msb = 1 >> #31; 1 = (1 << #1) | t; t = msb"},
	{"rotl", 4, "1 = (1 << #1) | (1 >> #31)"},
	{"rotr", 4, "1 = (1 << #31) | (1 >> #1)"},
	{"rte", 3, "_rte ()"},
	{"rts", 3, "return"},
	{"sets", 4, "s = #1"},
	{"sett", 4, "t = #1"},
	{"shad", 4, "2 = 1 >= 0 ? 2 << 1 : 2 >> -1"},
	{"shal", 4, "1 <<= #1"},
	{"shar", 4, "1 >>= #1"},
	{"shld", 4, "2 = 1 >= 0 ? 2 << 1 : 2 >> -1"},
	{"shll", 4, "1 <<= #1"},
	{"shll16", 6, "1 <<= #16"},
	{"shll2", 5, "1 <<= #2"},
	{"shll8", 5, "1 <<= #8"},
	{"shlr", 4, "1 >>= #1"},
	{"shlr16", 6, "1 >>= #16"},
	{"shlr2", 5, "1 >>= #2"},
	{"shlr8", 5, "1 >>= #8"},
	{"sleep", 5, "_halt ()"},
	{"stc", 3, "2 = 1"},
	{"stc.l", 5, "2 = 1"},
	{"sts", 3, "2 = 1"},
	{"sts.l", 5, "2 = 1"},
	{"sub", 3, "2 -= 1"},
	{"subc", 4, "2 -= 1 + t"},
	{"subv", 4, "2 -= 1; t = int_underflow (2)"},
	{"swap.b", 6, "swap_byte (2, 1)"},
	{"swap.w", 6, "swap_word (2, 1)"},
	{"tas.b", 5, "test_and_set (1)"},
	{"trapa", 5, "trap (1)"},
	{"tst", 3, "t = 2 & 1 ? 0 : #1"},
	{"xor", 3, "2 ^= 1"},
	{"xor.b", 5, "2 ^= 1"},
}

@(rodata, private = "file")
REPLACEMENTS := [?]Pseudo_Replace{{"+ -", "- ", 1}}

// The comma between two operands is removed, and the one inside of an address
// becomes a plus sign.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	is_address := false
	write := 0
	for read := 0; read < int(length); read += 1 {
		switch text[read] {
		case ',':
			if !is_address {
				read += 1
			}
		case '(':
			is_address = true
		case ')':
			is_address = false
		}
		text[write] = text[read]
		write += 1
	}
	text[write] = 0
	tokens := util.rz_str_split_duplist(cstring(text), " ", true)
	util.free(text)
	if tokens == nil {
		return nil
	}
	for node := tokens.head; node != nil; node = node.next {
		node.val = util.rz_str_replace(([^]u8)(node.val), ",", " + ", 1)
	}
	return tokens
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := Pseudo_Config {
		replace        = raw_data(&REPLACEMENTS),
		replace_length = len(REPLACEMENTS),
		lexicon        = raw_data(&LEXICON),
		lexicon_length = len(LEXICON),
		max_args       = 4,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_sh_pseudo: Parse_Plugin = {
	name  = "sh.pseudo",
	desc  = "SH-4 pseudo syntax",
	parse = parse,
}
