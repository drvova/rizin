// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of m68k instructions
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
lexicon := [?]Pseudo_Grammar {
	{"add", 3, "2 += 1"},
	{"adda", 4, "2 += 1"},
	{"addi", 4, "2 += 1"},
	{"addq", 4, "2 += 1"},
	{"andi", 4, "2 &= 1"},
	{"bcc", 3, "if (cc) goto 1"},
	{"bcs", 3, "if (cs) goto 1"},
	{"bne", 3, "if (!=) goto 1"},
	{"beq", 3, "if (==) goto 1"},
	{"bge", 3, "if (>=) goto 1"},
	{"bgt", 3, "if (>) goto 1"},
	{"ble", 3, "if (<=) goto 1"},
	{"blt", 3, "if (<) goto 1"},
	{"bra", 3, "goto 1"},
	{"bsr", 3, "call 1"},
	{"btst", 4, "1 == 2"},
	{"cmp", 3, "1 == 2"},
	{"cmpi", 4, "2 == 1"},
	{"jmp", 3, "goto 1"},
	{"jsr", 3, "call 1"},
	{"lea", 3, "2 = 1"},
	{"lsl", 3, "2 <<= 1"},
	{"lsr", 3, "2 >>= 1"},
	{"move", 4, "2 = 1"},
	{"movea", 5, "2 = 1"},
	{"movem", 5, "2 = 1"},
	{"moveq", 5, "2 = 1"},
	{"nop", 3, ""},
	{"or", 2, "2 |= 1"},
	{"ori", 3, "2 |= 1"},
	{"rts", 3, "ret"},
	{"sub", 3, "2 -= 1"},
	{"subq", 4, "2 -= 1"},
	{"tst", 3, "1 == 0"},
	{"clr", 3, "1 = 0"},
}

@(private = "file")
replacements := [?]Pseudo_Replace{{"+ -", "- ", 1}}

@(rodata, private = "file")
SIZE_SUFFIXES := [?]cstring{".l", ".w", ".d", ".b"}

// Splits the text at spaces. Commas are dropped.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	defer util.free(text)
	written := 0
	for index := 0; index < int(length); index += 1 {
		if text[index] == ',' {
			index += 1
		}
		text[written] = text[index]
		written += 1
	}
	text[written] = 0
	return util.rz_str_split_duplist(cstring(text), " ", true)
}

@(private = "file")
parse :: proc "c" (_: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	text := ([^]u8)(util.rz_str_dup(assembly))
	defer util.free(text)
	for suffix in SIZE_SUFFIXES {
		text = util.rz_str_replace(text, suffix, "", 0)
	}
	config := Pseudo_Config {
		replace        = raw_data(replacements[:]),
		replace_length = len(replacements),
		lexicon        = raw_data(lexicon[:]),
		lexicon_length = len(lexicon),
		max_args       = 4,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, cstring(text), output)
}

@(export)
rz_parse_plugin_m68k_cs_pseudo: Parse_Plugin = {
	name  = "m68k.pseudo",
	desc  = "M68K pseudo syntax",
	parse = parse,
}
