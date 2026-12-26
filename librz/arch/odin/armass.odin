// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the 32-bit ARM architecture: the parts which the instruction
// sets ARM and Thumb share.
package rz_arch

import "core:c"

// The value of armass_assemble() for a text which is not an instruction.
ARMASS_INVALID :: max(u32)

// One less than in the text of a line, for the NUL of the C version.
@(private = "file")
ARMASS_MAX_LENGTH :: 127

@(private = "file")
ARMASS_MAX_OPERANDS :: 15

ARMASS_PC :: 15

// Bits of a condition which is always true.
ARMASS_ALWAYS :: 14

// The slices refer to the text, so a line must not be copied.
Armass_Line :: struct {
	text:     [ARMASS_MAX_LENGTH]u8,
	mnemonic: string,
	operands: [ARMASS_MAX_OPERANDS]string,
	count:    int,
}

Armass_Condition :: struct {
	name: string,
	code: u8,
}

@(rodata)
armass_conditions := [18]Armass_Condition {
	{"eq", 0},
	{"ne", 1},
	{"cs", 2},
	{"hs", 2},
	{"cc", 3},
	{"lo", 3},
	{"mi", 4},
	{"pl", 5},
	{"vs", 6},
	{"vc", 7},
	{"hi", 8},
	{"ls", 9},
	{"ge", 10},
	{"lt", 11},
	{"gt", 12},
	{"le", 13},
	{"al", ARMASS_ALWAYS},
	{"nv", 15},
}

armass_condition :: proc "contextless" (name: string) -> (code: u8, ok: bool) {
	for &condition in armass_conditions {
		if condition.name == name {
			return condition.code, true
		}
	}
	return
}

@(private = "file")
is_space :: proc "contextless" (character: u8) -> bool {
	switch character {
	case ' ', '\t' ..= '\r':
		return true
	}
	return false
}

@(private = "file")
is_blank :: proc "contextless" (character: u8) -> bool {
	switch character {
	case ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

armass_trim_head :: proc "contextless" (text: string) -> string {
	start := 0
	for start < len(text) && is_blank(text[start]) {
		start += 1
	}
	return text[start:]
}

armass_trim_tail :: proc "contextless" (text: string) -> string {
	end := len(text)
	for end > 0 && is_blank(text[end - 1]) {
		end -= 1
	}
	return text[:end]
}

armass_trim_spaces :: proc "contextless" (text: string) -> string {
	start := 0
	for start < len(text) && text[start] == ' ' {
		start += 1
	}
	return text[start:]
}

armass_index :: proc "contextless" (text: string, character: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == character {
			return i
		}
	}
	return -1
}

// Removes the character at the end.
armass_cut_tail :: proc "contextless" (text: string, character: u8) -> (rest: string, ok: bool) {
	if len(text) == 0 || text[len(text) - 1] != character {
		return
	}
	return text[:len(text) - 1], true
}

// Reads the text without '#', in lower case, up to the greatest length.
@(private = "file")
read_line :: proc "contextless" (line: ^Armass_Line, source: cstring) {
	input := string(source)
	length := 0
	for i in 0 ..< len(input) {
		if input[i] == '#' {
			continue
		}
		if length == len(line.text) {
			break
		}
		character := input[i]
		line.text[length] = character + ('a' - 'A') if character >= 'A' && character <= 'Z' else character
		length += 1
	}
	line.mnemonic, line.count = "", 0
	if length == len(line.text) {
		return
	}
	rest := string(line.text[:length])
	space := armass_index(rest, ' ')
	if space < 0 {
		line.mnemonic = rest
		return
	}
	line.mnemonic = rest[:space]
	rest = rest[space:]
	for line.count < len(line.operands) {
		rest = armass_trim_spaces(rest)
		if len(rest) == 0 {
			return
		}
		end := 0
		for end < len(rest) && rest[end] != ',' {
			if rest[end] == '{' {
				// The commas in a list of registers do not separate operands.
				close := armass_index(rest[end:], '}')
				if close < 0 {
					line.operands[line.count] = rest
					line.count += 1
					return
				}
				end += close
			}
			end += 1
		}
		line.operands[line.count] = armass_trim_tail(rest[:end])
		line.count += 1
		if end == len(rest) {
			return
		}
		rest = rest[end + 1:]
	}
}

// Parses a number like strtoull() with base 0. It must fill the text and fit in
// 32 bits, as signed, sign extended or unsigned number.
armass_number :: proc "contextless" (text: string) -> (number: i64, ok: bool) {
	rest := text
	for len(rest) > 0 && (rest[0] == '$' || rest[0] == '#') {
		rest = rest[1:]
	}
	for len(rest) > 0 && is_space(rest[0]) {
		rest = rest[1:]
	}
	is_negative := false
	if len(rest) > 0 && (rest[0] == '-' || rest[0] == '+') {
		is_negative = rest[0] == '-'
		rest = rest[1:]
	}
	base: u64 = 10
	if len(rest) > 0 && rest[0] == '0' {
		base = 8
		if len(rest) > 2 {
			switch rest[1] {
			case 'x', 'X':
				base, rest = 16, rest[2:]
			case 'b', 'B':
				base, rest = 2, rest[2:]
			}
		}
	}
	if len(rest) == 0 {
		return
	}
	magnitude: u64
	for i in 0 ..< len(rest) {
		digit: u64
		switch character := rest[i]; character {
		case '0' ..= '9':
			digit = u64(character - '0')
		case 'a' ..= 'f':
			digit = u64(character - 'a') + 10
		case 'A' ..= 'F':
			digit = u64(character - 'A') + 10
		case:
			return
		}
		if digit >= base || magnitude > (max(u64) - digit) / base {
			return
		}
		magnitude = magnitude * base + digit
	}
	number = i64(-magnitude if is_negative else magnitude)
	if number < i64(min(i32)) || number > i64(max(u32)) {
		return 0, false
	}
	return number, true
}

// Parses the number behind the letter of a register, a coprocessor etc.
armass_register_index :: proc "contextless" (text: string, letter: u8) -> (index: u32, ok: bool) {
	if len(text) < 2 || text[0] != letter {
		return
	}
	for i in 1 ..< len(text) {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
		index = min(index * 10 + u32(text[i] - '0'), 16)
	}
	return index, index < 16
}

@(rodata, private = "file")
register_aliases := [7]string{"sb", "sl", "fp", "ip", "sp", "lr", "pc"}

armass_register :: proc "contextless" (text: string) -> (register: u32, ok: bool) {
	if len(text) > 0 && text[0] == 'r' {
		return armass_register_index(text, 'r')
	}
	for &alias, i in register_aliases {
		if alias == text {
			return u32(9 + i), true
		}
	}
	return
}

// Parses "[r0", the start of an address which has more operands.
armass_address_start :: proc "contextless" (text: string) -> (register: u32, ok: bool) {
	if len(text) == 0 || text[0] != '[' {
		return
	}
	return armass_register(text[1:])
}

// Parses "[r0]".
armass_address :: proc "contextless" (text: string) -> (register: u32, ok: bool) {
	if len(text) < 2 || text[0] != '[' {
		return
	}
	return armass_register(armass_cut_tail(text[1:], ']') or_return)
}

// Parses "{r0, r4-r7}". A comma at the end is allowed.
armass_register_list :: proc "contextless" (text: string) -> (registers: u32, ok: bool) {
	if len(text) < 2 || text[0] != '{' {
		return
	}
	rest := armass_cut_tail(text[1:], '}') or_return
	for len(rest) > 0 {
		rest = armass_trim_spaces(rest)
		comma := armass_index(rest, ',')
		item := rest if comma < 0 else rest[:comma]
		rest = "" if comma < 0 else rest[comma + 1:]
		dash := armass_index(item, '-')
		first := armass_register(item if dash < 0 else item[:dash]) or_return
		last := first
		if dash >= 0 {
			last = armass_register(item[dash + 1:]) or_return
			if first > last {
				return 0, false
			}
		}
		registers |= u32(2) << last - u32(1) << first
	}
	return registers, true
}

// Parses the interrupts of cps: a, i and f.
armass_interrupts :: proc "contextless" (text: string) -> (interrupts: u32, ok: bool) {
	for i in 0 ..< len(text) {
		switch text[i] {
		case 'a':
			interrupts |= 4
		case 'i':
			interrupts |= 2
		case 'f':
			interrupts |= 1
		case:
			return 0, false
		}
	}
	return interrupts, interrupts != 0
}

// Returns the bytes of the instruction in the order of the memory, as big endian
// number of 16 or 32 bits, or ARMASS_INVALID. thumb is 0 for ARM and 1 for Thumb.
@(export)
armass_assemble :: proc "c" (source: cstring, address: u64, thumb: c.int) -> u32 {
	if thumb < 0 || thumb > 1 {
		return ARMASS_INVALID
	}
	line: Armass_Line = ---
	read_line(&line, source)
	if thumb == 1 {
		return armass_assemble_thumb(&line, u32(address))
	}
	return armass_assemble_arm(&line, u32(address))
}
