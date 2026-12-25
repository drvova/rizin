// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the DCPU-16.
package rz_arch

import "base:intrinsics"
import "core:c"
import "core:strings"
import util "rz:util/odin"

@(private = "file")
MAX_LINE_LENGTH :: 255

@(private = "file")
MNEMONIC_LENGTH :: 3

@(private = "file")
report :: proc "contextless" (message: cstring, location := #caller_location) {
	util.rz_log("dcpu16_assemble", #file, u32(location.line), .Error, nil, "dcpu16: %s\n", message)
}

// Copies the text without blanks and in lower case, up to the end of the line
// or a comment. Fails if it is too long.
@(private = "file")
clean_line :: proc "contextless" (buffer: ^[MAX_LINE_LENGTH]u8, text: cstring) -> (line: string, ok: bool) {
	length := 0
	line_text := string(text)
	for i in 0 ..< len(line_text) {
		character := line_text[i]
		if character == '\n' || character == ';' {
			break
		}
		if character < '!' || character > '~' {
			continue
		}
		if length == len(buffer) {
			return
		}
		is_upper := character >= 'A' && character <= 'Z'
		buffer[length] = character | (0x20 if is_upper else 0)
		length += 1
	}
	return string(buffer[:length]), true
}

@(private = "file")
find_register :: proc "contextless" (name: string) -> (register: u8, ok: bool) {
	for candidate, i in DCPU16_REGISTERS {
		if string(candidate) == name {
			return u8(i), true
		}
	}
	return
}

// Parses a decimal number, or a hexadecimal one after 0x.
@(private = "file")
parse_literal :: proc "contextless" (text: string) -> (value: u16, ok: bool) {
	digits := text
	base: u32 = 10
	if len(text) > 1 && text[:2] == "0x" {
		digits = text[2:]
		base = 16
	}
	result: u32
	for i in 0 ..< len(digits) {
		digit := base
		switch character := digits[i]; character {
		case '0' ..= '9':
			digit = u32(character - '0')
		case 'a' ..= 'f':
			digit = u32(character - 'a') + 10
		}
		if digit >= base {
			return
		}
		result = result * base + digit
		if result > u32(max(u16)) {
			return
		}
	}
	return u16(result), len(digits) > 0
}

@(private = "file")
Operand :: struct {
	// The field of the instruction
	bits:     u8,
	has_word: bool,
	word:     u16,
}

// Parses an operand like a, 0x1234, [0x1234], [a] or [0x1234+a].
@(private = "file")
parse_operand :: proc "contextless" (text: string) -> (operand: Operand, ok: bool) {
	name := text
	if text == "" {
		report("missing parameter")
		return
	}
	is_memory := text[0] == '['
	if is_memory != (text[len(text) - 1] == ']') {
		report("missing last square bracket" if is_memory else "missing first square bracket")
		return
	}
	if is_memory {
		name = text[1:len(text) - 1]
	}
	if name == "" {
		report("missing parameter")
		return
	}
	if register, is_register := find_register(name); is_register {
		return {bits = (DCPU16_MEMORY if is_memory else DCPU16_REGISTER) + register}, true
	}
	if is_memory {
		if plus := strings.index_byte(name, '+'); plus >= 0 {
			return parse_offset(name[:plus], name[plus + 1:])
		}
	}
	if name[0] >= '0' && name[0] <= '9' {
		word, is_literal := parse_literal(name)
		if !is_literal {
			report("invalid literal")
			return
		}
		if is_memory {
			return {DCPU16_MEMORY_WORD, true, word}, true
		}
		if word < DCPU16_LITERAL {
			return {bits = DCPU16_LITERAL + u8(word)}, true
		}
		return {DCPU16_WORD, true, word}, true
	}
	for special, i in DCPU16_SPECIAL_OPERANDS {
		if string(special) != name {
			continue
		}
		bits := DCPU16_SPECIAL + u8(i)
		if !is_memory {
			return {bits = bits}, true
		}
		if bits == DCPU16_SP {
			return {bits = DCPU16_PEEK}, true
		}
		report("cannot dereference a special register")
		return
	}
	// It must be a label. Its address is unknown until the program is linked.
	return {DCPU16_MEMORY_WORD if is_memory else DCPU16_WORD, true, 0}, true
}

// Parses the register and the literal of a sum, which are in any order.
@(private = "file")
parse_offset :: proc "contextless" (left, right: string) -> (operand: Operand, ok: bool) {
	literal := left
	register, is_register := find_register(right)
	if !is_register {
		literal = right
		register, is_register = find_register(left)
	}
	word, is_literal := parse_literal(literal)
	if !is_register || !is_literal {
		report("invalid register or literal")
		return
	}
	return {DCPU16_MEMORY_OFFSET + register, true, word}, true
}

@(private = "file")
find_basic_instruction :: proc "contextless" (name: string) -> (opcode: u8, ok: bool) {
	for i in 1 ..< len(DCPU16_BASIC_INSTRUCTIONS) {
		if string(DCPU16_BASIC_INSTRUCTIONS[i]) == name {
			return u8(i), true
		}
	}
	return
}

// Returns 0 for a line without an instruction, and -1 on failure.
dcpu16_assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, source: cstring) -> c.int {
	buffer: [MAX_LINE_LENGTH]u8
	line, fits := clean_line(&buffer, source)
	if !fits {
		report("the line is too long")
		return -1
	}
	if len(line) <= MNEMONIC_LENGTH {
		return 0
	}
	name, parameters := line[:MNEMONIC_LENGTH], line[MNEMONIC_LENGTH:]

	bytes: [DCPU16_MAX_SIZE]u8
	size: c.int = size_of(u16)
	append_word :: proc "contextless" (bytes: ^[DCPU16_MAX_SIZE]u8, size: ^c.int, operand: Operand) {
		if operand.has_word {
			intrinsics.unaligned_store((^u16le)(&bytes[size^]), u16le(operand.word))
			size^ += size_of(u16)
		}
	}

	first: u16
	if opcode, is_basic := find_basic_instruction(name); is_basic {
		comma := strings.index_byte(parameters, ',')
		if comma < 0 {
			report("missing comma")
			return -1
		}
		operand_a, is_valid_a := parse_operand(parameters[:comma])
		if !is_valid_a {
			return -1
		}
		operand_b, is_valid_b := parse_operand(parameters[comma + 1:])
		if !is_valid_b {
			return -1
		}
		first = u16(Dcpu16_Basic{opcode = opcode, a = operand_a.bits, b = operand_b.bits})
		append_word(&bytes, &size, operand_a)
		append_word(&bytes, &size, operand_b)
	} else if name == "jsr" {
		operand, is_valid := parse_operand(parameters)
		if !is_valid {
			return -1
		}
		first = u16(Dcpu16_Extended{opcode = DCPU16_JSR, a = operand.bits})
		append_word(&bytes, &size, operand)
	} else {
		report("unknown instruction")
		return -1
	}
	intrinsics.unaligned_store((^u16le)(&bytes[0]), u16le(first))
	rz_asm_op_set_buf(op, &bytes[0], size)
	return size
}
