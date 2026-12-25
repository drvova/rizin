// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of the V850. See
// https://www.renesas.com/us/en/doc/products/mpumcu/doc/v850/r01us0037ej0100_v850e2.pdf
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
MAX_ARGUMENTS :: 5

// A digit is an operand, but not in the text from a # to the next space.
@(private = "file")
lexicon := [?]Pseudo_Grammar {
	{"add", 3, "2 += 1"},
	{"addi", 4, "3 = 2 + 1"},
	{"and", 3, "2 &= 1"},
	{"andi", 4, "3 = 2 & 1"},
	{"clr1", 4, "*(3 + 2) &= ~(#1 << 1)"},
	{"cmov", 4, "4 = 1 ? 2 : 3"},
	{"cmp", 3, "2 == 1"},
	{"di", 2, "disable-interrupts"},
	{"divh", 4, "2 /= 1"},
	{"ei", 2, "enable-interrupts"},
	{"jarl", 4, "call 1 # 2"},
	{"jmp", 3, "goto (2 + 1)"},
	{"jr", 2, "goto 1"},
	{"ld.b", 4, "3 = (byte) *(2 + 1)"},
	{"ld.bu", 5, "3 = (unsigned byte) *(2 + 1)"},
	{"ld.h", 4, "3 = (half) *(2 + 1)"},
	{"ld.hu", 5, "3 = (unsigned half) *(2 + 1)"},
	{"ld.w", 4, "3 = (word) *(2 + 1)"},
	{"ldsr", 4, "2 = 1"},
	{"mov", 3, "2 = 1"},
	{"movea", 5, "3 = 2 + 1"},
	{"movhi", 5, "3 = (1 << #16) + 2"},
	{"mul", 3, "3:2 = 2 * 1"},
	{"mulf.s", 6, "3 = 2 * 1"},
	{"mulh", 4, "2 *= 1"},
	{"not", 3, "2 = ~1"},
	{"or", 2, "2 |= 1"},
	{"ori", 3, "3 = 2 | 1"},
	{"reti", 4, "return"},
	{"set1", 4, "*(3 + 2) |= (#1 << 1)"},
	{"shl", 3, "2 <<= 1"},
	{"shr", 3, "2 >>= 1"},
	{"sld.b", 5, "3 = (byte) *(2 + 1)"},
	{"sld.h", 5, "3 = (half) *(2 + 1)"},
	{"sld.w", 5, "3 = (word) *(2 + 1)"},
	{"sst.b", 5, "*(3 + 2) = (byte) 1"},
	{"sst.h", 5, "*(3 + 2) = (half) 1"},
	{"sst.w", 5, "*(3 + 2) = (word) 1"},
	{"st.b", 4, "*(3 + 2) = (byte) 1"},
	{"st.h", 4, "*(3 + 2) = (half) 1"},
	{"st.w", 4, "*(3 + 2) = (word) 1"},
	{"stsr", 4, "2 = 1"},
	{"sub", 3, "2 -= 1"},
	{"tst", 3, "2 & 1"},
	{"tst1", 4, "*(3 + 2) & (#1 << 1)"},
	{"xor", 3, "2 ^= 1"},
	{"xori", 4, "3 = 1 ^ 2"},
	{"zxb", 3, "1 = (unsigned byte) 1"},
	{"zxh", 3, "1 = (unsigned half) 1"},
}

// The shifts to a third register have the names of those with two operands.
@(private = "file")
shift_lexicon := [?]Pseudo_Grammar {
	{"shl", 3, "3 = 2 << 1"},
	{"shr", 3, "3 = 2 >> 1"},
}

@(private = "file")
replacements := [?]Pseudo_Replace {
	{" + 0)", ")", 0},
	{"+ -", "- ", 1},
	{",", "", 1},
}

// Split "8[r1], r2" into its operands. An address without a displacement gets
// a zero.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	defer util.free(rawptr(text))
	has_no_displacement := false
	written, read := 0, 0
	for read < int(length) {
		switch text[read] {
		case ',':
			read += 1
		case '[':
			text[read] = ' '
			switch text[read - 1] {
			case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
			case:
				read += 1
				has_no_displacement = true
			}
		case ']':
			text[read] = ' '
			if text[read + 1] == ',' {
				read += 1
				has_no_displacement = false
			}
		}
		text[written] = text[read]
		written += 1
		read += 1
	}
	text[written] = 0
	// A bracket at the end is not followed by an operand
	util.rz_str_trim_tail(text)

	tokens := util.rz_str_split_duplist(cstring(text), " ", true)
	if tokens != nil && has_no_displacement {
		util.rz_list_insert(tokens, tokens.length - 1, rawptr(util.rz_str_dup("0")))
	}
	return tokens
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := Pseudo_Config {
		replace        = raw_data(replacements[:]),
		replace_length = len(replacements),
		lexicon        = raw_data(lexicon[:]),
		lexicon_length = len(lexicon),
		max_args       = MAX_ARGUMENTS,
		tokenize       = tokenize,
	}
	is_shift := util.rz_str_startswith(assembly, "shl ") || util.rz_str_startswith(assembly, "shr ")
	separators := 0
	for character in transmute([]u8)string(assembly) {
		separators += int(character == ',')
	}
	if is_shift && separators > 1 {
		config.lexicon = raw_data(shift_lexicon[:])
		config.lexicon_length = len(shift_lexicon)
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_v850_pseudo: Parse_Plugin = {
	name  = "v850.pseudo",
	desc  = "v850 pseudo syntax",
	parse = parse,
}
