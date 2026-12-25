// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of AVR instructions.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
lexicon := [?]Pseudo_Grammar {
	{"adc", 3, "1 += 2 + carry"},
	{"add", 3, "1 += 2"},
	{"adiw", 4, "1+#1:1 += 2"},
	{"and", 3, "1 &= 2"},
	{"andi", 4, "1 &= 2"},
	{"asr", 3, "1 >>= #1"},
	{"breq", 4, "if(!var) goto 1"},
	{"brge", 4, "if(var >= 0) goto 1"},
	{"brlo", 4, "if(var < 0) goto 1"},
	{"brlt", 4, "if(var < 0) goto 1"},
	{"brmi", 4, "if(var < 0) goto 1"},
	{"brne", 4, "if(var) goto 1"},
	{"brpl", 4, "if(var > 0) goto 1"},
	{"brsh", 4, "if(var >= 0) goto 1"},
	{"call", 4, "goto 1"},
	{"cbr", 3, "1 &= (#0xff - 2)"},
	{"clc", 3, "c = #0"},
	{"clh", 3, "h = #0"},
	{"cli", 3, "i = #0"},
	{"cln", 3, "n = #0"},
	{"clr", 3, "1 ^= 1"},
	{"cls", 3, "s = #0"},
	{"clt", 3, "t = #0"},
	{"clv", 3, "v = #0"},
	{"clz", 3, "z = #0"},
	{"com", 3, "1 = #0xff - 1"},
	{"cp", 2, "var = 1 - 2"},
	{"cpc", 3, "var = 1 - 2 - carry"},
	{"cpi", 3, "var = 1 - 2"},
	{"cpse", 4, "if(1 != 2)"},
	{"dec", 3, "1--"},
	{"eor", 3, "1 ^= 2"},
	{"halt", 4, "_halt()"},
	{"icall", 5, "goto z"},
	{"ijmp", 4, "goto z"},
	{"in", 2, "1 = 2"},
	{"inc", 3, "1++"},
	{"iret", 4, "return_interrupt()"},
	{"jmp", 3, "goto 1"},
	{"ld", 2, "1 = *(2)"},
	{"ldd", 3, "1 = *(2)"},
	{"ldi", 3, "1 = 2"},
	{"lds", 3, "1 = *(2)"},
	{"lpm", 3, "r0 = z"},
	{"lsl", 3, "1 <<= #1"},
	{"lsr", 3, "1 >>= #1"},
	{"mov", 3, "1 = 2"},
	{"movw", 4, "1+#1:1 = 2+#1:2"},
	{"mul", 3, "#r1:r0 = 1 * 2"},
	{"neg", 3, "1 = -1"},
	{"nop", 3, ""},
	{"or", 2, "1 |= 2"},
	{"ori", 3, "1 |= 2"},
	{"out", 3, "1 = 2"},
	{"pop", 3, "1 = pop()"},
	{"push", 4, "push(1)"},
	{"rcall", 5, "goto 1"},
	{"ret", 3, "return"},
	{"rjmp", 4, "goto 1"},
	{"rol", 3, "1 = (1 << #1) | (1 >> #7)"},
	{"ror", 3, "1 = (1 << #7) | (1 >> #1)"},
	{"sbc", 3, "1 -= (2 + carry)"},
	{"sbci", 4, "1 -= (2 + carry)"},
	{"sbiw", 4, "1+#1:1 -= 2"},
	{"sbrc", 4, "if((1 & (#1 << 2)) != #0)"},
	{"sbrs", 4, "if((1 & (#1 << 2)) == #0)"},
	{"sbr", 3, "1 |= 2"},
	{"sec", 3, "c = #1"},
	{"seh", 3, "h = #1"},
	{"sei", 3, "i = #1"},
	{"sen", 3, "n = #1"},
	{"ser", 3, "1 = #0xff"},
	{"ses", 3, "s = #1"},
	{"set", 3, "t = #1"},
	{"sev", 3, "v = #1"},
	{"sez", 3, "z = #1"},
	{"st", 2, "*(1) = 2"},
	{"std", 3, "*(1) = 2"},
	{"sts", 3, "*(1) = 2"},
	{"sub", 3, "1 -= 2"},
	{"subi", 4, "1 -= 2"},
	{"swap", 4, "1 = ((1 & #0xf0) >> #4) | ((1 & #0x0f) << #4)"},
	{"tst", 3, "1 &= 1"},
	{"wdr", 3, "_watchdog_reset()"},
}

@(private = "file")
is_hex_digit :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		return true
	}
	return false
}

// Splits the text at spaces. Commas are dropped, and the text ends at a closing
// bracket. An opening one separates tokens after a hexadecimal digit. Otherwise it
// is dropped, and "0" is inserted before the last token.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	defer util.free(text)
	inserts_zero := false
	written := 0
	for index := 0; index < int(length); index += 1 {
		switch text[index] {
		case ',':
			index += 1
		case '(':
			text[index] = ' '
			if index == 0 || !is_hex_digit(text[index - 1]) {
				index += 1
				inserts_zero = true
			}
		case ')':
			text[index] = 0
		}
		text[written] = text[index]
		written += 1
	}
	text[written] = 0
	tokens := util.rz_str_split_duplist(cstring(text), " ", true)
	if tokens != nil && inserts_zero {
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
rz_parse_plugin_avr_pseudo: Parse_Plugin = {
	name  = "avr.pseudo",
	desc  = "AVR pseudo syntax",
	parse = parse,
}
