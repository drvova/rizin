// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of the C6000 and C28x instructions. The operands of the former are
// in SPRU732.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(rodata, private = "file")
C6X_LEXICON := [?]Pseudo_Grammar {
	{"add", 3, "3 = 1 + 2"},
	{"addab", 5, "3 = 1 + 2"},
	{"addah", 5, "3 = 1 + 2"},
	{"addaw", 5, "3 = 1 + 2"},
	{"addk", 4, "2 += 1"},
	{"addu", 4, "3 = 1 + 2"},
	{"addw", 4, "3 = 1 + 2"},
	{"andn", 4, "3 = 1 ~ 2"},
	{"avg2", 4, "3 = 1 avg 2"},
	{"b", 1, "goto 1"},
	{"band", 4, "3 = 1 & 2"},
	{"clr", 3, "4 = 1 .bitclear 2 .. 3"},
	{"cmpeq", 5, "3 = 1 == 2"},
	{"cmpge", 5, "3 = 1 >= 2"},
	{"cmpgtu", 6, "3 = 1 > 2"},
	{"cmplt", 5, "3 = 1 < 2"},
	{"ext", 3, "4 = 1 ext 2 .. 3"},
	{"extu", 4, "4 = 1 ext 2 .. 3"},
	{"ldb", 3, "2 = (byte) 1"},
	{"ldbu", 4, "2 = (byte) 1"},
	{"lddw", 4, "2 = (word) 1"},
	{"ldh", 3, "2 = (half) 1"},
	{"ldhu", 4, "2 = (half) 1"},
	{"ldndw", 5, "2 = 1"},
	{"ldnw", 4, "2 = 1"},
	{"ldw", 3, "2 = (word) 1"},
	{"max2", 4, "3 = max(1, 2)"},
	{"mpy", 3, "3 = 1 * 2"},
	{"mpy2", 4, "3 = 1 * 2"},
	{"mpyh", 4, "3 = 1 * 2"},
	{"mpyhi", 5, "3 = 1 * 2"},
	{"mpyhir", 6, "3 = 1 * 2"},
	{"mpyhl", 5, "3 = 1 * 2"},
	{"mpyhlu", 6, "3 = 1 * 2"},
	{"mpyhslu", 7, "3 = 1 * 2"},
	{"mpyhsu", 6, "3 = 1 * 2"},
	{"mpyhu", 5, "3 = 1 * 2"},
	{"mpyhul", 6, "3 = 1 * 2"},
	{"mpyhuls", 7, "3 = 1 * 2"},
	{"mpyhus", 6, "3 = 1 * 2"},
	{"mpylh", 5, "3 = 1 * 2"},
	{"mpyli", 5, "3 = 1 * 2"},
	{"mpylir", 6, "3 = 1 * 2"},
	{"mpyluhs", 7, "3 = 1 * 2"},
	{"mpysu", 5, "3 = 1 * 2"},
	{"mpyu", 4, "3 = 1 * 2"},
	{"mpyu4", 5, "3 = 1 * 2"},
	{"mv", 2, "2 = 1"},
	{"mvk", 3, "2 = 1"},
	{"mvklh", 5, "2 = (half) 1"},
	{"nop", 3, ""},
	{"or", 2, "3 = 2 | 1"},
	{"pack2", 5, "3 = 1 pack 2"},
	{"reti", 4, "return"},
	{"sadd", 4, "3 = 1 + 2"},
	{"sadd2", 5, "3 = 1 + 2"},
	{"set", 3, "4 = 1 .bitset 2 .. 3"},
	{"shl", 3, "3 = 1 << 2"},
	{"shlmb", 5, "3 = (2 << #8) | (1 >> #24)"},
	{"shr", 3, "3 = 1 >> 2"},
	{"smpy", 4, "3 = 1 * 2"},
	{"smpyh", 5, "3 = 1 * 2"},
	{"smpyhl", 6, "3 = 1 * 2"},
	{"smpylh", 6, "3 = 1 * 2"},
	{"ssub", 4, "3 = 1 - 2"},
	{"stb", 3, "2 = (byte) 1"},
	{"stdw", 4, "2 = (half) 1"},
	{"sth", 3, "2 = (half) 1"},
	{"stndw", 5, "2 = (half) 1"},
	{"stnw", 4, "2 = (word) 1"},
	{"stw", 3, "2 = (word) 1"},
	{"sub", 3, "3 = 1 - 2"},
	{"sub2", 4, "3 = 1 - 2"},
	{"subab", 5, "3 = 1 - 2"},
	{"subu", 4, "3 = 1 - 2"},
	{"zero", 4, "1 = 0"},
}

// Many mnemonics of the C28x are also those of the C6000, but have other operands: add
// has two instead of three.
@(rodata, private = "file")
C28X_LEXICON := [?]Pseudo_Grammar {
	{"add", 3, "1 += 2"},
	{"addb", 4, "1 += 2"},
	{"addl", 4, "1 += 2"},
	{"addu", 4, "1 += 2"},
	{"and", 3, "1 &= 2"},
	{"andb", 4, "1 &= 2"},
	{"asr", 3, "1 >>= 2"},
	{"b", 1, "goto 1"},
	{"cmp", 3, "cmp(1, 2)"},
	{"cmpb", 4, "cmp(1, 2)"},
	{"cmpl", 4, "cmp(1, 2)"},
	{"dec", 3, "1--"},
	{"inc", 3, "1++"},
	{"lb", 2, "goto 1"},
	{"lc", 2, "1 ()"},
	{"lcr", 3, "1 ()"},
	{"lretr", 5, "return"},
	{"lsl", 3, "1 <<= 2"},
	{"lsr", 3, "1 >>= 2"},
	{"mov", 3, "1 = 2"},
	{"movb", 4, "1 = 2"},
	{"movl", 4, "1 = 2"},
	{"movw", 4, "1 = 2"},
	{"movz", 4, "1 = 2"},
	{"mpy", 3, "1 = 2 * 3"},
	{"mpyb", 4, "1 = 2 * 3"},
	{"neg", 3, "1 = -1"},
	{"not", 3, "1 = ~1"},
	{"or", 2, "1 |= 2"},
	{"orb", 3, "1 |= 2"},
	{"pop", 3, "1 = pop()"},
	{"push", 4, "push(1)"},
	{"sb", 2, "goto 1"},
	{"sub", 3, "1 -= 2"},
	{"subb", 4, "1 -= 2"},
	{"subl", 4, "1 -= 2"},
	{"subu", 4, "1 -= 2"},
	{"tbit", 4, "test(1, 2)"},
	{"xor", 3, "1 ^= 2"},
	{"xorb", 4, "1 ^= 2"},
}

// Split the text into the mnemonic and the operands, which commas separate.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	defer util.free(text)
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == ' ' {
			text[i] = ','
			break
		}
	}
	return util.rz_str_split_duplist(cstring(text), ",", true)
}

@(private = "file")
parse :: proc "c" (parser: ^Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	lexicon, max_args := C6X_LEXICON[:], c.int(5)
	if parser != nil && parser.analb.analysis != nil && tms320_cpu(rz_analysis_get_cpu(parser.analb.analysis)) == .C28x {
		lexicon, max_args = C28X_LEXICON[:], 4
	}
	config := Pseudo_Config {
		lexicon        = raw_data(lexicon),
		lexicon_length = len(lexicon),
		max_args       = max_args,
		tokenize       = tokenize,
	}
	return rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_tms320_pseudo: Parse_Plugin = {
	name  = "tms320.pseudo",
	desc  = "tms320 pseudo syntax",
	parse = parse,
}
