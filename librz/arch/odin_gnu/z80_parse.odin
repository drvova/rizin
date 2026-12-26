// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudo code of the Z80. See
// https://wikiti.brandonw.net/index.php?title=Z80_Instruction_Set
package rz_arch_gnu

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private = "file")
MAX_ARGUMENTS :: 3

// A digit is an operand, but not in the text from a # to the next space.
@(private = "file", rodata)
lexicon := [?]arch.Pseudo_Grammar {
	{"adc", 3, "1 += 2 + cf"},
	{"add", 3, "1 += 2"},
	{"and", 3, "1 &= 2"},
	{"bit", 3, "tmp = 2 & (#1 << 1)"},
	{"call", 4, "call 1"},
	{"cpl", 3, "1 = ~1"},
	{"dec", 3, "1--"},
	{"ex", 2, "swap(1, 2)"},
	{"in", 2, "1 = [2]"},
	{"inc", 3, "1++"},
	{"jp", 2, "goto 1"},
	{"jp", 2, "goto [1]"},
	{"jr", 2, "goto +1"},
	{"ld", 2, "1 = 2"},
	{"ldd", 3, "1 = 2--"},
	{"neg", 3, "1 = -1"},
	{"nop", 3, ""},
	{"or", 2, "1 |= 2"},
	{"out", 3, "1 = 2"},
	{"pop", 3, "pop 1"},
	{"push", 4, "push 1"},
	{"ret", 3, "return"},
	{"reti", 4, "return"},
	{"retn", 4, "return"},
	{"rr", 2, "1 <<= 2"},
	{"rst", 3, "call 1"},
	{"sbc", 3, "1 -= 2"},
	{"sla", 3, "1 <<= 2"},
	{"sra", 3, "1 >>= 2"},
	{"srl", 3, "1 >>= 2"},
	{"sub", 3, "1 -= 2"},
	{"xor", 3, "1 ^= 2"},
}

// Remove the commas between the operands, but keep those in parentheses.
@(private = "file")
tokenize :: proc "c" (assembly: cstring, length: c.size_t) -> ^util.List {
	text := ([^]u8)(util.rz_str_ndup(([^]u8)(assembly), int(length)))
	if text == nil {
		return nil
	}
	defer util.free(rawptr(text))
	is_nested, has_parentheses := false, false
	written := 0
	for read := 0; read < int(length); read += 1 {
		switch text[read] {
		case ',':
			if !is_nested {
				read += 1
			} else if text[read + 1] == ' ' {
				// The space would separate the operand, it is added again below.
				text[written] = ','
				written += 1
				read += 1
				continue
			}
		case '(':
			is_nested = true
			has_parentheses = true
		case ')':
			is_nested = false
		}
		text[written] = text[read]
		written += 1
	}
	text[written] = 0

	tokens := util.rz_str_split_duplist(cstring(text), " ", true)
	if tokens == nil {
		return nil
	}
	if tokens.length == 3 && cstring(tokens.head.val) == "call" {
		// The condition is in front of the target, but the grammar expects the
		// target first.
		condition, target := tokens.head.next, tokens.tail
		condition.val, target.val = target.val, condition.val
	}
	if has_parentheses {
		for node := tokens.head; node != nil; node = node.next {
			node.val = util.rz_str_replace(([^]u8)(node.val), ",", ", ", 1)
		}
	}
	return tokens
}

@(private = "file")
parse :: proc "c" (_: ^arch.Parse, assembly: cstring, output: ^util.String_Buffer) -> c.bool {
	config := arch.Pseudo_Config {
		lexicon        = raw_data(lexicon[:]),
		lexicon_length = len(lexicon),
		max_args       = MAX_ARGUMENTS,
		tokenize       = tokenize,
	}
	return arch.rz_pseudo_convert(&config, assembly, output)
}

@(export)
rz_parse_plugin_z80_gnu_pseudo: arch.Parse_Plugin = {
	name  = "z80.pseudo",
	desc  = "z80 pseudo syntax",
	parse = parse,
}
