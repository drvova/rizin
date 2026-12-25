// SPDX-FileCopyrightText: 2019 hmht
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the 8051. It compares the source with the texts of the
// instruction table. Symbols are already resolved, so that every number is
// hexadecimal, and a bit has the form <byte>.<number>.
package rz_arch

@(private = "file")
is_blank :: proc "contextless" (character: u8) -> bool {
	return character == ' ' || character == '\t'
}

@(private = "file")
is_space :: proc "contextless" (character: u8) -> bool {
	return character == ' ' || character >= '\t' && character <= '\r'
}

@(private = "file")
is_letter :: proc "contextless" (character: u8) -> bool {
	return lower(character) >= 'a' && lower(character) <= 'z'
}

@(private = "file")
lower :: proc "contextless" (character: u8) -> u8 {
	return character + ('a' - 'A') if character >= 'A' && character <= 'Z' else character
}

@(private = "file")
trim :: proc "contextless" (text: string) -> string {
	first, last := 0, len(text)
	for first < last && is_blank(text[first]) {
		first += 1
	}
	for last > first && is_blank(text[last - 1]) {
		last -= 1
	}
	return text[first:last]
}

// The text in front of a separator, and the text behind it.
@(private = "file")
split :: proc "contextless" (text: string, separator: u8) -> (first, rest: string, found: bool) {
	for i in 0 ..< len(text) {
		if text[i] == separator {
			return text[:i], text[i + 1:], true
		}
	}
	return text, "", false
}

@(private = "file")
equal :: proc "contextless" (a, b: string) -> bool {
	if len(a) != len(b) {
		return false
	}
	for i in 0 ..< len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// Compare an indirect operand like "@a+dptr" with a source like "[ A + DPTR ]".
@(private = "file")
equal_indirect :: proc "contextless" (source, operand: string) -> bool {
	position, matched := 0, 0
	brackets := false
	for position < len(source) {
		character := lower(source[position])
		switch {
		case matched == len(operand) + int(brackets):
			return false
		case is_space(character):
		case matched == 0:
			if character != '@' && character != '[' {
				return false
			}
			brackets = character == '['
			matched = 1
		case matched == len(operand):
			if character != ']' {
				return false
			}
			matched += 1
		case character != operand[matched]:
			return false
		case:
			matched += 1
		}
		position += 1
	}
	return matched == len(operand) + int(brackets)
}

@(private = "file")
parse_number :: proc "contextless" (text: string) -> (value: u16, ok: bool) {
	if len(text) < 2 || len(text) > 6 || text[0] != '0' || lower(text[1]) != 'x' {
		return 0, false
	}
	for character in transmute([]u8)text[2:] {
		switch lower(character) {
		case '0' ..= '9':
			value = value << 4 | u16(character - '0')
		case 'a' ..= 'f':
			value = value << 4 | u16(lower(character) - 'a' + 10)
		case:
			return 0, false
		}
	}
	return value, true
}

@(private = "file")
parse_bit :: proc "contextless" (text: string) -> (bit: u8, ok: bool) {
	if len(text) < 2 || text[len(text) - 2] != '.' {
		return 0, false
	}
	byte := parse_number(text[:len(text) - 2]) or_return
	number := text[len(text) - 1]
	if number < '0' || number > '7' {
		return 0, false
	}
	switch byte {
	case 0x20 ..= 0x2f:
		return u8(byte - 0x20) << 3 | (number - '0'), true
	case 0x80 ..= 0xff:
		if byte & 7 == 0 {
			return u8(byte) | (number - '0'), true
		}
	}
	return 0, false
}

@(private = "file")
Encoder :: struct {
	instruction: ^I8051_Instruction,
	// Of the next instruction
	next:        u16,
	code:        [3]u8,
	size:        int,
}

@(private = "file")
append_byte :: proc "contextless" (e: ^Encoder, byte: u8) {
	e.code[e.size] = byte
	e.size += 1
}

// The number of a register behind an "r". The mask of the instruction is the highest one.
@(private = "file")
encode_register :: proc "contextless" (e: ^Encoder, text: string) -> bool {
	if len(text) != 2 || lower(text[0]) != 'r' || text[1] < '0' || text[1] - '0' > e.instruction.mask {
		return false
	}
	e.code[0] |= text[1] - '0'
	return true
}

@(private = "file")
encode_target :: proc "contextless" (e: ^Encoder, kind: I8051_Operand_Kind, text: string) -> bool {
	target := parse_number(text) or_return
	#partial switch kind {
	case .Page_Target:
		if (target ~ e.next) & 0xf800 != 0 {
			return false
		}
		e.code[0] |= u8(target >> 3) & 0xe0
	case .Long_Target:
		append_byte(e, u8(target >> 8))
	case .Relative_Target:
		target -= e.next
		if distance := i16(target); distance < -0x80 || distance > 0x7f {
			return false
		}
	}
	append_byte(e, u8(target))
	return true
}

// Compare an operand of the source with an operand of the instruction text.
@(private = "file")
encode_operand :: proc "contextless" (e: ^Encoder, kind: I8051_Operand_Kind, operand, source: string) -> bool {
	source := source
	if operand[len(operand) - 1] != '%' {
		return equal_indirect(source, operand) if operand[0] == '@' else equal(source, operand)
	}
	// The prefix of a number
	if operand[0] == '#' || operand[0] == '/' {
		if source[0] != operand[0] {
			return false
		}
		source = source[1:]
	}
	switch kind {
	case .None:
		return false
	case .Indirect:
		if source[0] == '@' {
			return encode_register(e, source[1:])
		}
		return len(source) == 4 && source[0] == '[' && source[3] == ']' && encode_register(e, source[1:3])
	case .Register:
		return encode_register(e, source)
	case .Page_Target, .Long_Target, .Relative_Target:
		return encode_target(e, kind, source)
	case .Direct:
		value := parse_number(source) or_return
		if value > 0xff {
			return false
		}
		append_byte(e, u8(value))
	case .Bit:
		append_byte(e, parse_bit(source) or_return)
	case .Immediate:
		append_byte(e, u8(parse_number(source) or_return))
	case .Immediate16:
		value := parse_number(source) or_return
		append_byte(e, u8(value >> 8))
		append_byte(e, u8(value))
	}
	return true
}

// The operands are separated by commas and not empty.
@(private = "file")
encode :: proc "contextless" (
	instruction: ^I8051_Instruction,
	operands: string,
	sources: []string,
	address: u16,
) -> (
	code: [3]u8,
	size: int,
) {
	e := Encoder {
		instruction = instruction,
		next        = address + u16(instruction.size),
		code        = {0 = instruction.opcode},
		size        = 1,
	}
	rest, more := operands, operands != ""
	kind := 0
	for source in sources {
		if !more {
			return {}, 0
		}
		operand: string
		operand, rest, more = split(rest, ',')
		operand = trim(operand)
		if !encode_operand(&e, instruction.operands[kind], operand, source) {
			return {}, 0
		}
		if operand[len(operand) - 1] == '%' {
			kind += 1
		}
	}
	if more {
		return {}, 0
	}
	if instruction.opcode == I8051_MOV_DIRECT_DIRECT {
		e.code[1], e.code[2] = e.code[2], e.code[1]
	}
	return e.code, e.size
}

// "jmp" stands for the shortest jump which reaches the target.
@(rodata, private = "file")
JUMPS := [?]string{"jmp", "sjmp", "ajmp", "ljmp"}

// The size is 0 if there is no such instruction.
i8051_assemble :: proc "contextless" (source: string, address: u16) -> (code: [3]u8, size: int) {
	line := source
	for character, i in transmute([]u8)source {
		if character == '\n' || character == '\r' || character == ';' {
			line = source[:i]
			break
		}
	}
	line = trim(line)
	length := 0
	for length < len(line) && is_letter(line[length]) {
		length += 1
	}
	if length == 0 {
		return {}, 0
	}
	mnemonic := line[:length]
	// Operands behind an empty one are ignored.
	sources: [3]string
	count := 0
	rest, more := line[length:], true
	for more {
		operand: string
		operand, rest, more = split(rest, ',')
		operand = trim(operand)
		if operand == "" {
			break
		}
		if count == len(sources) {
			return {}, 0
		}
		sources[count] = operand
		count += 1
	}

	names := JUMPS[:] if equal(mnemonic, JUMPS[0]) else ([]string{mnemonic})
	for name in names {
		first := lower(name[0])
		for &instruction in I8051_INSTRUCTIONS[:len(I8051_INSTRUCTIONS) - 1] {
			if instruction.text[0] != first {
				continue
			}
			expected, operands, _ := split(instruction.text, ' ')
			if !equal(name, expected) {
				continue
			}
			code, size = encode(&instruction, operands, sources[:count], address)
			if size > 0 {
				return
			}
		}
	}
	return {}, 0
}
