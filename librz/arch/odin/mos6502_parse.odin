// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of the MOS 6502.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// A digit from 1 to 3 is an operand, but not in the text from a # to the next space.
@(rodata, private = "file")
lexicon := [?]Pseudo_Grammar {
	{"adc", 3, "a += (1 + 2)"},
	{"and", 3, "a &= (1 + 2)"},
	{"asl", 3, "a = 1 << #1"},
	{"bcc", 3, "if (carry == 0) goto 1"},
	{"bcs", 3, "if (carry != 0) goto 1"},
	{"beq", 3, "if (eq) goto 1"},
	{"bmi", 3, "if (lt) goto 1"},
	{"bne", 3, "if (ne) goto 1"},
	{"bpl", 3, "if (gt) goto 1"},
	{"brk", 3, "break"},
	{"clc", 3, "carry = 0"},
	{"cld", 3, "decimal = 0"},
	{"cli", 3, "interrupt = 0"},
	{"clv", 3, "overflow = 0"},
	{"cmp", 3, "cmp (1, 2)"},
	{"cpx", 3, "cmp (x, 1)"},
	{"cpy", 3, "cmp (y, 1)"},
	{"dcx", 3, "x--"},
	{"dcy", 3, "y--"},
	{"dec", 3, "(1 + 2)--"},
	{"dex", 3, "x--"},
	{"dey", 3, "y--"},
	{"eor", 3, "a ^= (1 + 2)"},
	{"inc", 3, "(1 + 2)++"},
	{"inx", 3, "x++"},
	{"iny", 3, "y++"},
	{"jmp", 3, "goto 1"},
	{"jsr", 3, "1 ()"},
	{"lda", 3, "a = (1 + 2)"},
	{"ldx", 3, "x = (1 + 2)"},
	{"ldy", 3, "y = (1 + 2)"},
	{"nop", 3, ""},
	{"ora", 3, "a |= (1 + 2)"},
	{"pha", 3, "push a"},
	{"rti", 3, "return"},
	{"rts", 3, "return"},
	{"sbc", 3, "a -= (1 + 2)"},
	{"sec", 3, "carry = #1"},
	{"sed", 3, "decimal = #1"},
	{"sei", 3, "interrupt = #1"},
	{"sta", 3, "[1 + 2] = a"},
	{"stx", 3, "[1 + 2] = x"},
	{"sty", 3, "[1 + 2] = y"},
	{"tax", 3, "x = a"},
	{"tay", 3, "y = a"},
	{"tsx", 3, "x = s"},
	{"txa", 3, "a = x"},
	{"txs", 3, "s = x"},
	{"tya", 3, "a = y"},
}

// The operands without the characters around them. The first one of a pointer in
// the zero page is 0, because the grammars add two operands.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := util.rz_str_ndup(([^]u8)(assembly), int(length))
	if text == nil {
		return nil
	}
	defer util.free(rawptr(text))
	input := ([^]u8)(text)[:length + 1]
	used := 0
	is_pointer := false
	for i := 0; i < int(length); i += 1 {
		character := input[i]
		switch character {
		case ',':
			character = ' '
		case '#':
			i += 1
			character = input[i]
		case '(':
			if i > 0 && libc.isxdigit(c.int(input[i - 1])) != 0 {
				character = ' '
			} else {
				i += 1
				character = input[i]
				is_pointer = true
			}
		case ')':
			character = 0
		}
		input[used] = character
		used += 1
	}
	input[used] = 0
	tokens := util.rz_str_split_duplist(text, " ", true)
	if tokens != nil && is_pointer {
		util.rz_list_insert(tokens, tokens.length - 1, rawptr(util.rz_str_dup("0")))
	}
	return tokens
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := Pseudo_Config {
		lexicon        = raw_data(lexicon[:]),
		lexicon_length = len(lexicon),
		max_args       = 3,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_6502_pseudo: Parse_Plugin = {
	name  = "6502.pseudo",
	desc  = "6502 pseudo syntax",
	parse = parse,
}
