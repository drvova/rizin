// SPDX-FileCopyrightText: 2012-2020 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the CPU of the Game Boy. It only knows some forms of ld.
//
// The text of the instruction is normalized in place. This is the text which the
// caller gets.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
MAX_SIZE :: 3

// Instead of the number of a register
@(private = "file")
NO_REGISTER :: -1

// The number of [hl] in the place of a register
@(private = "file")
MEMORY_HL :: 6

@(private = "file")
Simple :: struct {
	mnemonic: string,
	opcode:   u8,
}

@(rodata, private = "file")
SIMPLE := [?]Simple {
	{"nop", 0x00},
	{"rlca", 0x07},
	{"rrca", 0x0f},
	{"stop", 0x10},
	{"rla", 0x17},
	{"rra", 0x1f},
	{"daa", 0x27},
	{"cpl", 0x2f},
	{"scf", 0x37},
	{"ccf", 0x3f},
	{"halt", 0x76},
	{"reti", 0xd9},
	{"di", 0xf3},
	{"ei", 0xfb},
}

@(private = "file")
Arithmetic :: struct {
	mnemonic:            string,
	register, immediate: u8,
}

@(rodata, private = "file")
ARITHMETIC := [?]Arithmetic {
	{"add", 0x80, 0xc6},
	{"adc", 0x88, 0xce},
	{"sub", 0x90, 0xd6},
	{"sbc", 0x98, 0xde},
	{"and", 0xa0, 0xe6},
	{"xor", 0xa8, 0xee},
	{"or", 0xb0, 0xf6},
	{"cp", 0xb8, 0xfe},
}

// With the prefix. The opcode is the one for b.
@(rodata, private = "file")
SHIFTS := [?]Simple {
	{"rlc", 0x00},
	{"rrc", 0x08},
	{"rl", 0x10},
	{"rr", 0x18},
	{"sla", 0x20},
	{"sra", 0x28},
	{"swap", 0x30},
	{"srl", 0x38},
}

// With the prefix. The opcode is the one for the bit 0 of b.
@(rodata, private = "file")
BITS := [?]Simple{{"bit", 0x40}, {"res", 0x80}, {"set", 0xc0}}

@(private = "file")
Pair :: struct {
	name:        string,
	inc, dec:    u8,
	immediate:   u8,
	add_to_hl:   u8,
	// 0 if there is none
	push, pop:   u8,
}

@(rodata, private = "file")
PAIRS := [?]Pair {
	{"bc", 0x03, 0x0b, 0x01, 0x09, 0xc5, 0xc1},
	{"de", 0x13, 0x1b, 0x11, 0x19, 0xd5, 0xd1},
	{"hl", 0x23, 0x2b, 0x21, 0x29, 0xe5, 0xe1},
	{"sp", 0x33, 0x3b, 0x31, 0x39, 0x00, 0x00},
}

@(private = "file")
Jump :: struct {
	mnemonic:    string,
	opcode:      u8,
	// The one for nz. The others are 8 apart.
	conditional: u8,
	size:        c.int,
	min_length:  int,
	// Where the target is searched if there is no condition
	target:      int,
}

@(rodata, private = "file")
JUMPS := [?]Jump {
	{"jp", 0xc3, 0xc2, 3, 4, 3},
	{"jr", 0x18, 0x20, 2, 4, 3},
	{"call", 0xcd, 0xc4, 3, 6, 4},
}

@(private = "file")
lower :: proc "c" (character: [^]u8) {
	if 'A' <= character[0] && character[0] <= 'Z' {
		character[0] += 'a' - 'A'
	}
}

@(private = "file")
has_prefix :: proc "contextless" (text: [^]u8, prefix: string) -> bool {
	for i in 0 ..< len(prefix) {
		if text[i] != prefix[i] {
			return false
		}
	}
	return true
}

// The replacement must not be longer.
@(private = "file")
replace_all :: proc "contextless" (text: [^]u8, old, new: cstring) {
	util.rz_str_replace_in(text, u32(len(cstring(text))), old, new, 1)
}

@(private = "file")
trim_brackets :: proc "contextless" (text: [^]u8) {
	length := u32(len(cstring(text)))
	util.rz_str_replace_in(text, length, "[ ", "[", 1)
	util.rz_str_replace_in(text, length, " ]", "]", 1)
}

// The number of the 8 bit register that is the complete operand
@(private = "file")
register_number :: proc "contextless" (operand: [^]u8) -> int {
	if operand[0] == 0 || operand[1] != 0 && operand[1] != ' ' {
		return NO_REGISTER
	}
	switch operand[0] {
	case 'b':
		return 0
	case 'c':
		return 1
	case 'd':
		return 2
	case 'e':
		return 3
	case 'h':
		return 4
	case 'l':
		return 5
	case 'a':
		return 7
	}
	return NO_REGISTER
}

@(private = "file")
register_or_memory :: proc "contextless" (operand: [^]u8) -> int {
	return MEMORY_HL if has_prefix(operand, "[hl]") else register_number(operand)
}

// The operand must start like a number or an expression in parentheses. An operand in
// the memory or an unknown name is refused, because rz_num_get() returns 0 for it.
@(private = "file")
parse_number :: proc "contextless" (operand: [^]u8) -> (number: u64, ok: bool) {
	start := operand[libc.strspn(cstring(operand), " +-~!("):]
	digits := libc.strspn(cstring(start), "0123456789abcdefABCDEF")
	has_hex_suffix := digits > 0 && (start[digits] == 'h' || start[digits] == 'H')
	if (start[0] < '0' || '9' < start[0]) && !has_hex_suffix {
		return 0, false
	}
	return util.rz_num_get(nil, cstring(operand)), true
}

@(private = "file")
put_word :: proc "contextless" (code: ^[MAX_SIZE]u8, number: u64) {
	code[1] = u8(number & 0xff)
	code[2] = u8(number >> 8 & 0xff)
}

@(private = "file")
assemble_step :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, decrement: bool) -> c.int {
	if len(cstring(text)) < 5 {
		return 0
	}
	trim_brackets(text)
	operand := text[4:]
	util.rz_str_do_until_token(lower, operand, 0)
	for &pair in PAIRS {
		if has_prefix(operand, pair.name) {
			code[0] = pair.dec if decrement else pair.inc
			return 1
		}
	}
	number := MEMORY_HL
	if !has_prefix(operand, "[hl]") {
		// Text after the name is ignored.
		name := [2]u8{operand[0], 0}
		number = register_number(raw_data(&name))
		if number == NO_REGISTER {
			return 0
		}
	}
	code[0] = (0x05 if decrement else 0x04) + u8(number) * 8
	return 1
}

@(private = "file")
assemble_arithmetic :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, entry: ^Arithmetic) -> c.int {
	start := len(entry.mnemonic) + 1
	if len(cstring(text)) <= start {
		return 0
	}
	operand := text[start:]
	trim_brackets(operand)
	if register := register_or_memory(operand); register != NO_REGISTER {
		code[0] = entry.register | u8(register)
		return 1
	}
	number, ok := parse_number(operand)
	if !ok {
		return 0
	}
	code[0] = entry.immediate
	code[1] = u8(number & 0xff)
	return 2
}

@(private = "file")
assemble_add :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, entry: ^Arithmetic) -> c.int {
	replace_all(text, ", ", ",")
	if len(cstring(text)) < 5 {
		return 0
	}
	if has_prefix(text[4:], "sp,") && text[7] != 0 {
		number, ok := parse_number(text[7:])
		if !ok {
			return 0
		}
		code[0] = 0xe8
		code[1] = u8(number & 0xff)
		return 2
	}
	if has_prefix(text[4:], "hl,") {
		for &pair in PAIRS {
			if string(cstring(text[7:])) == pair.name {
				code[0] = pair.add_to_hl
				return 1
			}
		}
	}
	return assemble_arithmetic(code, text, entry)
}

@(private = "file")
assemble_shift :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, entry: ^Simple) -> c.int {
	start := len(entry.mnemonic) + 1
	if len(cstring(text)) <= start {
		return 0
	}
	operand := text[start:]
	trim_brackets(operand)
	register := register_or_memory(operand)
	if register == NO_REGISTER {
		return 0
	}
	code[0] = 0xcb
	code[1] = entry.opcode | u8(register)
	return 2
}

@(private = "file")
find :: proc "contextless" (text: [^]u8, character: u8) -> int {
	for i := 0; text[i] != 0; i += 1 {
		if text[i] == character {
			return i
		}
	}
	return -1
}

@(private = "file")
assemble_bit :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, entry: ^Simple) -> c.int {
	if len(cstring(text)) < 6 {
		return 0
	}
	trim_brackets(text)
	replace_all(text, ", ", ",")
	space := find(text, ' ')
	if space < 0 {
		return 0
	}
	number := text[space + 1:]
	length := find(number, ',')
	comma := space + 1 + length
	if length <= 0 || text[comma + 1] == 0 {
		return 0
	}
	text[comma] = 0
	bit, ok := parse_number(number)
	text[comma] = ','
	register := register_or_memory(text[comma + 1:])
	if !ok || bit > 7 || register == NO_REGISTER {
		return 0
	}
	code[0] = 0xcb
	code[1] = entry.opcode + u8(bit) * 8 | u8(register)
	return 2
}

@(private = "file")
assemble_load :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8) -> c.int {
	trim_brackets(text)
	replace_all(text, ", ", ",")
	if len(cstring(text)) < 6 {
		return 0
	}
	util.rz_str_do_until_token(lower, text, 0)
	destination := text[3:]
	register := NO_REGISTER
	source: [^]u8
	if text[4] == ',' {
		text[4] = 0
		register = register_number(destination)
		text[4] = ','
		source = text[5:]
	} else if has_prefix(destination, "[hl],") {
		register = MEMORY_HL
		source = text[8:]
	}
	if register != NO_REGISTER {
		from := register_or_memory(source)
		if from != NO_REGISTER && !(register == MEMORY_HL && from == MEMORY_HL) {
			code[0] = 0x40 + u8(register) * 8 | u8(from)
			return 1
		}
		number, ok := parse_number(source)
		if !ok {
			return 0
		}
		code[0] = 0x06 + u8(register) * 8
		code[1] = u8(number & 0xff)
		return 2
	}
	if len(cstring(text)) < 7 || text[5] != ',' {
		return 0
	}
	for &pair in PAIRS {
		if !has_prefix(destination, pair.name) {
			continue
		}
		number, ok := parse_number(text[6:])
		if !ok {
			return 0
		}
		code[0] = pair.immediate
		put_word(code, number)
		return 3
	}
	return 0
}

// Returns the distance to the opcode for nz.
@(private = "file")
condition_offset :: proc "contextless" (name: u8, negated: bool) -> (offset: u8, ok: bool) {
	switch name {
	case 'z':
		return 0 if negated else 0x08, true
	case 'c':
		return 0x10 if negated else 0x18, true
	}
	return 0, false
}

@(private = "file")
assemble_return :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8) -> c.int {
	length := len(cstring(text))
	if length < 5 {
		code[0] = 0xc9
		return 1
	}
	negated := length > 5
	lower(text[4:])
	if negated {
		if text[4] != 'n' {
			return 0
		}
		lower(text[5:])
	}
	offset, ok := condition_offset(text[5] if negated else text[4], negated)
	if !ok {
		return 0
	}
	code[0] = 0xc0 + offset
	return 1
}

@(private = "file")
assemble_jump :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, entry: ^Jump) -> c.int {
	if len(cstring(text)) < entry.min_length {
		return 0
	}
	target := text[entry.target:]
	comma := find(text, ',')
	if comma < 0 {
		code[0] = entry.opcode
		if entry.mnemonic == "jp" {
			lower(text[3:])
			lower(text[4:])
			if has_prefix(text[3:], "hl") {
				code[0] = 0xe9
				return 1
			}
		}
	} else {
		condition := text[comma - 2:]
		lower(condition)
		lower(condition[1:])
		negated := condition[0] == 'n'
		offset, ok := condition_offset(condition[1], negated)
		if !ok || !negated && condition[0] != ' ' {
			return 0
		}
		replace_all(text[comma:], ", ", ",")
		target = text[comma + 1:]
		if target[0] == 0 {
			return 0
		}
		code[0] = entry.conditional + offset
	}
	number := util.rz_num_get(nil, cstring(target))
	put_word(code, number)
	return entry.size
}

@(private = "file")
assemble_restart :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8) -> c.int {
	if len(cstring(text)) < 5 {
		return 0
	}
	number, ok := parse_number(text[4:])
	if !ok || number & 7 != 0 || number > 0x38 {
		return 0
	}
	code[0] = 0xc7 + u8(number)
	return 1
}

@(private = "file")
assemble_stack :: proc "contextless" (code: ^[MAX_SIZE]u8, text: [^]u8, is_push: bool) -> c.int {
	start := len("push ") if is_push else len("pop ")
	if len(cstring(text)) < start + 2 {
		return 0
	}
	operand := text[start:]
	lower(operand)
	lower(operand[1:])
	if has_prefix(operand, "af") {
		code[0] = 0xf5 if is_push else 0xf1
		return 1
	}
	for &pair in PAIRS {
		if pair.push != 0 && has_prefix(operand, pair.name) {
			code[0] = pair.push if is_push else pair.pop
			return 1
		}
	}
	return 0
}

// Returns the size, or 0 if the text is no known instruction.
@(private = "file")
assemble_text :: proc "contextless" (code: ^[MAX_SIZE]u8, mnemonic: string, text: [^]u8) -> c.int {
	switch mnemonic {
	case "inc":
		return assemble_step(code, text, false)
	case "dec":
		return assemble_step(code, text, true)
	case "add":
		return assemble_add(code, text, &ARITHMETIC[0])
	case "ld":
		return assemble_load(code, text)
	case "push":
		return assemble_stack(code, text, true)
	case "pop":
		return assemble_stack(code, text, false)
	case "ret":
		return assemble_return(code, text)
	case "rst":
		return assemble_restart(code, text)
	}
	for &entry in SIMPLE {
		if entry.mnemonic == mnemonic {
			code[0] = entry.opcode
			return 1
		}
	}
	for &entry in ARITHMETIC {
		if entry.mnemonic == mnemonic {
			return assemble_arithmetic(code, text, &entry)
		}
	}
	for &entry in SHIFTS {
		if entry.mnemonic == mnemonic {
			return assemble_shift(code, text, &entry)
		}
	}
	for &entry in BITS {
		if entry.mnemonic == mnemonic {
			return assemble_bit(code, text, &entry)
		}
	}
	for &entry in JUMPS {
		if entry.mnemonic == mnemonic {
			return assemble_jump(code, text, &entry)
		}
	}
	return 0
}

gb_assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, input: cstring) -> c.int {
	if a == nil || op == nil || input == nil {
		return 0
	}
	util.rz_strbuf_set(&op.buf_asm, input)
	text := util.rz_strbuf_get(&op.buf_asm)
	length := u32(len(input))
	for libc.strstr(cstring(text), "  ") != nil {
		util.rz_str_replace_in(text, length, "  ", " ", 1)
	}
	util.rz_str_replace_in(text, length, " ,", ",", 1)
	mnemonic_length := util.rz_str_do_until_token(lower, text, ' ')
	if mnemonic_length < 2 || mnemonic_length > 4 {
		return 0
	}
	code: [MAX_SIZE]u8
	op.size = assemble_text(&code, string(text[:mnemonic_length]), text)
	copy(([^]u8)(util.rz_strbuf_get(&op.buf))[:op.size], code[:])
	return op.size
}
