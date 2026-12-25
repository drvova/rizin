// SPDX-FileCopyrightText: 2019 Vasilij Schneidermann <mail@vasilij.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The pseudocode of CHIP-8 instructions.
package rz_arch

import "core:c"
import util "rz:util/odin"

// The mnemonic and up to three operands
@(private = "file")
MAX_TOKENS :: 4

@(private = "file")
Rule :: struct {
	mnemonic: string,
	// $1 to $3 are the operands. The text ends in front of a missing one.
	template: string,
}

@(rodata, private = "file")
RULES := [?]Rule {
	{"add", "$1 += $2"},
	{"and", "$1 &= $2"},
	{"cls", "clear_screen()"},
	{"drw", "draw($1, $2, $3)"},
	{"exit", "exit()"},
	{"high", "high_res()"},
	{"jp", "goto $1"},
	{"ld", "$1 = $2"},
	{"low", "low_res()"},
	{"or", "$1 |= $2"},
	{"rnd", "$1 = random(256) & $2"},
	{"scd", "scroll_down($1)"},
	{"scl", "scroll_left()"},
	{"scr", "scroll_right()"},
	{"se", "skip_next_instr if $1 == $2"},
	{"shl", "$1 <<= 1"},
	{"shr", "$1 >>= 1"},
	{"sknp", "skip_next_instr if !key_pressed($1)"},
	{"skp", "skip_next_instr if key_pressed($1)"},
	{"sne", "skip_next_instr if $1 != $2"},
	{"sub", "$1 -= $2"},
	{"subn", "$1 = $2 - $1"},
	{"xor", "$1 ^= $2"},
}

// The only jump with two operands adds v0 to the address.
@(private = "file")
JUMP_OFFSET_TEMPLATE :: "goto $1 + $2"

// Splits the text at commas and spaces. Fails if there are more tokens than any
// instruction has. A separator at the beginning is after an empty token.
@(private = "file")
tokenize :: proc "contextless" (text: string, tokens: ^[MAX_TOKENS]string) -> (count: int, ok: bool) {
	is_separator :: proc "contextless" (character: u8) -> bool {
		return character == ',' || character == ' ' || character == '\t' || character == '\n'
	}
	for start := 0; start < len(text); count += 1 {
		if count >= MAX_TOKENS {
			return count, false
		}
		end := start
		for end < len(text) && !is_separator(text[end]) {
			end += 1
		}
		tokens[count] = text[start:end]
		for end < len(text) && is_separator(text[end]) {
			end += 1
		}
		start = end
	}
	return count, true
}

@(private = "file")
append_string :: proc "contextless" (output: ^util.String_Buffer, text: string) {
	util.rz_strbuf_appendf(output, "%.*s", c.int(len(text)), raw_data(text))
}

@(private = "file")
append_template :: proc "contextless" (output: ^util.String_Buffer, template: string, tokens: []string) {
	start := 0
	for index := 0; index < len(template); index += 1 {
		if template[index] != '$' {
			continue
		}
		append_string(output, template[start:index])
		operand := int(template[index + 1] - '0')
		if operand >= len(tokens) {
			return
		}
		append_string(output, tokens[operand])
		index += 1
		start = index + 1
	}
	append_string(output, template[start:])
}

@(private = "file")
find_template :: proc "contextless" (tokens: []string) -> (template: string, ok: bool) {
	if len(tokens) == 0 {
		return
	}
	if tokens[0] == "jp" && len(tokens) > 2 {
		return JUMP_OFFSET_TEMPLATE, true
	}
	for rule in RULES {
		if rule.mnemonic == tokens[0] {
			return rule.template, true
		}
	}
	return
}

@(private = "file")
parse :: proc "c" (parser: ^Parse, text: cstring, output: ^util.String_Buffer) -> c.bool {
	tokens: [MAX_TOKENS]string
	count, ok := tokenize(string(text), &tokens)
	template: string
	if ok {
		template, ok = find_template(tokens[:count])
	}
	if !ok {
		util.rz_strbuf_set(output, text)
		return true
	}
	util.rz_strbuf_set(output, "")
	append_template(output, template, tokens[:count])
	return true
}

@(export)
rz_parse_plugin_chip8_pseudo: Parse_Plugin = {
	name  = "chip8.pseudo",
	desc  = "chip8 pseudo syntax",
	parse = parse,
}
