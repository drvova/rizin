// SPDX-FileCopyrightText: 2008-2020 pancake
// SPDX-FileCopyrightText: 2008-2020 unlogic
// SPDX-FileCopyrightText: 2008-2020 emvivre
// SPDX-License-Identifier: LGPL-3.0-only

// The parser of the x86 assembler: from text to operands.
package rz_arch

import "core:c"
import util "rz:util/odin"

X86nz_Register_Class :: enum u8 {
	General,
	Segment,
	Control,
	Debug,
	Fpu,
}

X86nz_Register :: struct {
	class:  X86nz_Register_Class,
	// As in the encoding
	number: int,
	// In bytes, 0 if there is only one
	size:   int,
}

X86nz_Immediate :: struct {
	magnitude: u64,
	negative:  bool,
	// In bytes, as given by a keyword like dword, or 0
	size:      int,
}

X86nz_Memory :: struct {
	// Registers, or X86NZ_NO_REGISTER. The base can also be X86NZ_IP.
	base, index:  int,
	scale:        int,
	displacement: i64,
	// Bytes of the registers in the address, 0 without any
	address_size: int,
	// An explicit segment, or X86NZ_NO_REGISTER
	segment:      int,
	// In bytes, as given by a keyword like dword, or 0
	size:         int,
}

X86nz_Operand :: union {
	X86nz_Immediate,
	X86nz_Memory,
	X86nz_Register,
}

X86NZ_NO_REGISTER :: -1

// General purpose registers with a fixed role
X86NZ_ACC :: 0
X86NZ_CX :: 1
X86NZ_DX :: 2
X86NZ_BX :: 3
X86NZ_SP :: 4
X86NZ_BP :: 5
X86NZ_SI :: 6
X86NZ_DI :: 7
X86NZ_IP :: 16

X86NZ_ES :: 0
X86NZ_CS :: 1
X86NZ_DS :: 3
X86NZ_FS :: 4
X86NZ_GS :: 5

X86NZ_ABSOLUTE :: X86nz_Memory {
	base    = X86NZ_NO_REGISTER,
	index   = X86NZ_NO_REGISTER,
	scale   = 1,
	segment = X86NZ_NO_REGISTER,
}

@(private = "file")
Named_Size :: struct {
	name: cstring,
	size: int,
}

@(rodata, private = "file")
SIZES := [?]Named_Size {
	{"byte", 1},
	{"word", 2},
	{"dword", 4},
	{"qword", 8},
	{"tbyte", 10},
	{"oword", 16},
}

// By the logarithm of the size, in the order of the encoding. Empty names never match.
@(rodata, private = "file")
GENERAL_REGISTERS := [4][16]cstring {
	{0 = "al", 1 = "cl", 2 = "dl", 3 = "bl", 4 = "ah", 5 = "ch", 6 = "dh", 7 = "bh", 8 ..< 16 = ""},
	{0 = "ax", 1 = "cx", 2 = "dx", 3 = "bx", 4 = "sp", 5 = "bp", 6 = "si", 7 = "di", 8 ..< 16 = ""},
	{
		"eax",
		"ecx",
		"edx",
		"ebx",
		"esp",
		"ebp",
		"esi",
		"edi",
		"r8d",
		"r9d",
		"r10d",
		"r11d",
		"r12d",
		"r13d",
		"r14d",
		"r15d",
	},
	{"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"},
}

@(rodata, private = "file")
SEGMENT_REGISTERS := [6]cstring{"es", "cs", "ss", "ds", "fs", "gs"}

@(private = "file")
is_letter :: proc "contextless" (character: u8) -> bool {
	switch character {
	case 'a' ..= 'z', 'A' ..= 'Z':
		return true
	}
	return false
}

@(private = "file")
is_letter_or_digit :: proc "contextless" (character: u8) -> bool {
	return is_letter(character) || (character >= '0' && character <= '9')
}

x86nz_is_space :: proc "contextless" (character: u8) -> bool {
	switch character {
	case ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

@(private = "file")
to_lower :: proc "contextless" (character: u8) -> u8 {
	return character | 0x20 if is_letter(character) else character
}

// Compares without regard to the case. A word is never empty.
x86nz_word_is :: proc "contextless" (word: string, name: cstring) -> bool {
	characters := ([^]u8)(name)
	for i in 0 ..< len(word) {
		if to_lower(word[i]) != characters[i] {
			return false
		}
	}
	return len(word) > 0 && characters[len(word)] == 0
}

// The functions below read from the start of a text and remove what they have
// read.

x86nz_skip_space :: proc "contextless" (text: ^string) {
	for len(text) > 0 && x86nz_is_space(text[0]) {
		text^ = text[1:]
	}
}

x86nz_at_end :: proc "contextless" (text: ^string) -> bool {
	x86nz_skip_space(text)
	return len(text) == 0
}

@(private = "file")
accept :: proc "contextless" (text: ^string, wanted: u8) -> bool {
	x86nz_skip_space(text)
	if len(text) == 0 || text[0] != wanted {
		return false
	}
	text^ = text[1:]
	return true
}

// Letters and digits. The word is empty if the next character is another one.
@(private = "file")
read_word :: proc "contextless" (text: ^string) -> string {
	x86nz_skip_space(text)
	size := 0
	for size < len(text) && is_letter_or_digit(text[size]) {
		size += 1
	}
	word := text[:size]
	text^ = text[size:]
	return word
}

x86nz_accept_word :: proc "contextless" (text: ^string, name: cstring) -> bool {
	rest := text^
	if !x86nz_word_is(read_word(&rest), name) {
		return false
	}
	text^ = rest
	return true
}

// Reads the text up to an end which is not in brackets.
x86nz_read_until :: proc "contextless" (text: ^string, end: u8) -> (part: string, found: bool) {
	whole := text^
	depth := 0
	for i in 0 ..< len(whole) {
		if depth == 0 && whole[i] == end {
			text^ = whole[i + 1:]
			return whole[:i], true
		}
		switch whole[i] {
		case '(', '[':
			depth += 1
		case ')', ']':
			depth -= 1
		}
	}
	text^ = whole[len(whole):]
	return whole, false
}

// Reads any number of signs.
@(private = "file")
read_signs :: proc "contextless" (text: ^string) -> (negative: bool) {
	for {
		if accept(text, '-') {
			negative = !negative
		} else if !accept(text, '+') {
			return
		}
	}
}

// Whether an expression contains a name. Only numbers and quoted characters have a value.
@(private = "file")
has_name :: proc "contextless" (text: string) -> bool {
	previous: u8
	for i in 0 ..< len(text) {
		if is_letter(text[i]) && !is_letter_or_digit(previous) && previous != '"' {
			return true
		}
		previous = text[i]
	}
	return false
}

// Names of targets consist of letters, digits, dots and underscores, and do not
// start with a digit.
@(private = "file")
is_name :: proc "contextless" (text: string) -> bool {
	if len(text) > 0 && text[0] >= '0' && text[0] <= '9' {
		return false
	}
	rest := text
	for len(rest) > 0 && (is_letter_or_digit(rest[0]) || rest[0] == '.' || rest[0] == '_') {
		rest = rest[1:]
	}
	return x86nz_at_end(&rest)
}

// The first number can have a $ in front of it. A number wider than 64 bits
// saturates: "mov rax, 0x112233445566778899" is the same as "mov rax, -1".
@(private = "file")
evaluate :: proc "contextless" (text: string) -> (magnitude: u64, negative: bool, ok: bool) {
	rest := text
	starts_negative := read_signs(&rest)
	accept(&rest, '$')
	if x86nz_at_end(&rest) {
		return
	}
	sign: cstring = "-" if starts_negative else ""
	expression := util.rz_str_newf("%s%.*s", sign, c.int(len(rest)), cstring(raw_data(rest)))
	if expression == nil {
		return
	}
	defer util.free(rawptr(expression))
	error: cstring
	defer util.free(rawptr(error))
	value: util.Num_Value
	defer util.num_value_fini(&value)
	if !util.rz_num_math_value(nil, expression, &value, &error) {
		return
	}
	if value.kind == .Big {
		return max(u64), false, !starts_negative
	}
	magnitude = util.num_value_to_u64(&value)
	negative = bool(value.negative) if value.kind == .Ut64 else starts_negative && i64(magnitude) < 0
	return -magnitude if negative else magnitude, negative, true
}

@(private = "file")
find_name :: proc "contextless" (names: []cstring, word: string) -> (index: int, ok: bool) {
	for name, i in names {
		if x86nz_word_is(word, name) {
			return i, true
		}
	}
	return
}

@(private = "file")
find_register :: proc "contextless" (word: string) -> (register: X86nz_Register, ok: bool) {
	for &names, i in GENERAL_REGISTERS {
		if number, found := find_name(names[:], word); found {
			return {.General, number, 1 << uint(i)}, true
		}
	}
	if number, found := find_name(SEGMENT_REGISTERS[:], word); found {
		return {.Segment, number, 2}, true
	}
	if len(word) != 3 || word[2] < '0' || word[2] > '7' {
		return
	}
	register.number = int(word[2] - '0')
	switch {
	case x86nz_word_is(word[:2], "cr"):
		register.class = .Control
	case x86nz_word_is(word[:2], "dr"):
		register.class = .Debug
	case x86nz_word_is(word[:2], "st"):
		register.class = .Fpu
	case:
		return
	}
	return register, true
}

@(private = "file")
find_address_register :: proc "contextless" (word: string) -> (number, size: int, ok: bool) {
	if x86nz_word_is(word, "rip") {
		return X86NZ_IP, 8, true
	}
	if x86nz_word_is(word, "eip") {
		return X86NZ_IP, 4, true
	}
	register := find_register(word) or_return
	return register.number, register.size, register.class == .General && register.size > 1
}

// Reads one summand of an address: factors, of which one can be a register.
@(private = "file")
read_term :: proc "contextless" (text: ^string, negative: bool, m: ^X86nz_Memory) -> (ok: bool) {
	product: i64 = -1 if negative else 1
	register, size := X86NZ_NO_REGISTER, 0
	for {
		x86nz_skip_space(text)
		if len(text) > 0 && is_letter(text[0]) {
			word := read_word(text)
			if register != X86NZ_NO_REGISTER {
				return false
			}
			register, size = find_address_register(word) or_return
		} else {
			start := text^
			if accept(text, '(') {
				x86nz_read_until(text, ')')
			} else {
				accept(text, '$')
				if read_word(text) == "" {
					return false
				}
			}
			number := start[:len(start) - len(text)]
			if has_name(number) {
				return false
			}
			magnitude, is_negative := evaluate(number) or_return
			product *= i64(-magnitude if is_negative else magnitude)
		}
		if !accept(text, '*') {
			break
		}
	}
	if register == X86NZ_NO_REGISTER {
		m.displacement += product
		return true
	}
	if m.address_size != 0 && m.address_size != size {
		return false
	}
	m.address_size = size
	if product == 1 && m.base == X86NZ_NO_REGISTER {
		m.base = register
		return true
	}
	if m.index != X86NZ_NO_REGISTER || register == X86NZ_IP {
		return false
	}
	switch product {
	case 1, 2, 4, 8:
		m.index, m.scale = register, int(product)
		return true
	}
	return false
}

@(private = "file")
parse_address :: proc "contextless" (text: string, m: ^X86nz_Memory) -> (ok: bool) {
	rest := text
	for {
		negative := read_signs(&rest)
		read_term(&rest, negative, m) or_return
		x86nz_skip_space(&rest)
		if len(rest) == 0 {
			break
		}
		if rest[0] != '+' && rest[0] != '-' {
			return false
		}
	}
	if m.index == X86NZ_SP && m.scale == 1 {
		// esp can not be the index
		m.base, m.index = m.index, m.base
	}
	return true
}

// Reads "fs:" in front of an address.
@(private = "file")
accept_segment :: proc "contextless" (text: ^string) -> (segment: int) {
	rest := text^
	register, ok := find_register(read_word(&rest))
	if !ok || register.class != .Segment || !accept(&rest, ':') {
		return X86NZ_NO_REGISTER
	}
	text^ = rest
	return register.number
}

@(private = "file")
parse_memory :: proc "contextless" (text: string, segment, size: int) -> (m: X86nz_Memory, ok: bool) {
	m = X86NZ_ABSOLUTE
	m.segment, m.size = segment, size
	rest := text
	if !accept(&rest, '[') {
		// fs:0x30 is the same as fs:[0x30]
		parse_address(rest, &m) or_return
		return m, true
	}
	address, is_closed := x86nz_read_until(&rest, ']')
	if !is_closed || !x86nz_at_end(&rest) {
		return
	}
	if segment == X86NZ_NO_REGISTER {
		m.segment = accept_segment(&address)
	}
	parse_address(address, &m) or_return
	return m, true
}

@(private = "file")
read_size :: proc "contextless" (text: ^string) -> int {
	for size in SIZES {
		if x86nz_accept_word(text, size.name) {
			return size.size
		}
	}
	return 0
}

// Reads the number of st(3) after its name.
@(private = "file")
read_fpu_register :: proc "contextless" (text: ^string) -> (register: X86nz_Register, ok: bool) {
	if !accept(text, '(') {
		return
	}
	number := read_word(text)
	if len(number) != 1 || number[0] < '0' || number[0] > '7' || !accept(text, ')') {
		return
	}
	return {class = .Fpu, number = int(number[0] - '0')}, true
}

// Parses one operand, which takes the whole text. If it is the target of a
// branch, a name which is no register is an address. It counts as 0, like in
// all expressions.
x86nz_parse_operand :: proc "contextless" (text: string, is_target: bool) -> (operand: X86nz_Operand, ok: bool) {
	rest := text
	size := read_size(&rest)
	x86nz_accept_word(&rest, "ptr")
	if x86nz_at_end(&rest) {
		return
	}
	segment := accept_segment(&rest)
	if segment != X86NZ_NO_REGISTER || rest[0] == '[' {
		return parse_memory(rest, segment, size)
	}
	if !is_letter(rest[0]) {
		if has_name(rest) && !(is_target && is_name(rest)) {
			return
		}
		magnitude, negative := evaluate(rest) or_return
		return X86nz_Immediate{magnitude, negative, size}, true
	}
	name := rest
	word := read_word(&rest)
	register: X86nz_Register
	if x86nz_word_is(word, "st") {
		register = read_fpu_register(&rest) or_return
	} else {
		found: bool
		register, found = find_register(word)
		if !found {
			if !is_target || !is_name(name) {
				return
			}
			magnitude, negative := evaluate(name) or_return
			return X86nz_Immediate{magnitude, negative, size}, true
		}
	}
	return register, x86nz_at_end(&rest) && (size == 0 || size == register.size)
}
