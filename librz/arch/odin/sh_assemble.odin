// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the SuperH.
package rz_arch

import util "rz:util/odin"

// The mnemonic and two operands
@(private = "file")
MAX_TOKENS :: 3

@(private = "file")
Operand :: struct {
	text:        string,
	// Without a difference between those which look the same, see kind_of().
	mode:        Sh_Mode,
	register:    Sh_Register,
	// The register is only encoded by some of the instructions.
	is_specific: bool,
}

@(private = "file")
is_space :: proc "contextless" (character: u8) -> bool {
	return character == ' ' || character >= '\t' && character <= '\r'
}

@(private = "file")
has_prefix :: proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

@(private = "file")
has_suffix :: proc "contextless" (text, suffix: string) -> bool {
	return len(text) >= len(suffix) && text[len(text) - len(suffix):] == suffix
}

@(private = "file")
log_error :: proc "contextless" (message: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "%s", message)
}

@(private = "file")
trim :: proc "contextless" (text: string) -> string {
	is_trimmed :: proc "contextless" (character: u8) -> bool {
		return is_space(character) && character != '\v' && character != '\f'
	}
	start, end := 0, len(text)
	for start < end && is_trimmed(text[start]) {
		start += 1
	}
	for end > start && is_trimmed(text[end - 1]) {
		end -= 1
	}
	return text[start:end]
}

@(private = "file")
is_blank :: proc "contextless" (text: string) -> bool {
	for i in 0 ..< len(text) {
		if !is_space(text[i]) {
			return false
		}
	}
	return true
}

// Splits at spaces, and at commas which are not in parentheses. count includes
// the tokens which don't fit into the result.
@(private = "file")
tokenize :: proc "contextless" (text: string) -> (tokens: [MAX_TOKENS]string, count: int) {
	is_inside := false
	start := 0
	for i in 0 ..= len(text) {
		if i < len(text) {
			switch text[i] {
			case '(':
				is_inside = true
				continue
			case ')':
				is_inside = false
				continue
			case ',':
				if is_inside {
					continue
				}
			case ' ':
			case:
				continue
			}
		}
		token := trim(text[start:i])
		start = i + 1
		if is_blank(token) {
			continue
		}
		if count < MAX_TOKENS {
			tokens[count] = token
		}
		count += 1
	}
	return
}

@(private = "file")
find_register :: proc "contextless" (name: string) -> (register: Sh_Register, ok: bool) {
	for candidate, i in sh_register_names {
		if string(candidate) == name {
			return i, true
		}
	}
	return
}

// Only the syntax is checked. The rest of an operand which is not valid is found
// when it is encoded, or not at all.
@(private = "file")
parse_operand :: proc "contextless" (text: string) -> Operand {
	operand := Operand {
		text = text,
	}
	if register, ok := find_register(text); ok {
		operand.mode = .Register
		operand.register = register
		operand.is_specific = register >= .Pc
		return operand
	}
	if text[0] != '@' {
		operand.mode = .Unsigned_Immediate
		return operand
	}
	switch text[1] if len(text) > 1 else 0 {
	case 'r':
		operand.mode = .Post_Increment if has_suffix(text, "+") else .Indirect
	case '-':
		operand.mode = .Pre_Decrement
	case '(':
		switch {
		case text == "@(r0,gbr)":
			operand.mode = .Gbr_Indexed
		case has_prefix(text, "@(r0,"):
			operand.mode = .Indexed
		case has_suffix(text, ",gbr)"):
			operand.mode = .Gbr_Displacement
		case has_suffix(text, ",pc)"):
			operand.mode = .Pc_Displacement
		case:
			operand.mode = .Displacement
		}
	}
	return operand
}

// The mode which parse_operand() returns for an operand with the given mode.
@(private = "file")
kind_of :: proc "contextless" (mode: Sh_Mode) -> Sh_Mode {
	#partial switch mode {
	case .Branch_Register:
		return .Register
	case .Branch_8, .Branch_12, .Signed_Immediate:
		return .Unsigned_Immediate
	}
	return mode
}

@(private = "file")
fits :: proc "contextless" (format: Sh_Format, operand: Operand) -> bool {
	if operand.mode != kind_of(format.mode) {
		return false
	}
	if !operand.is_specific {
		return true
	}
	if operand.register >= .R0b {
		return format.field == .Bank
	}
	return format.field == .None && format.register == operand.register
}

// The bits of the register, not shifted. It is an error if there is none with
// this name, which is encoded as R0.
@(private = "file")
encode_register :: proc "contextless" (name: string) -> u32 {
	register, ok := find_register(name)
	if !ok {
		log_error("SuperH: Invalid register encountered by the assembler\n")
		return 0
	}
	return u32(register) - (u32(Sh_Register.R0b) if register >= .R0b else 0)
}

// The first word of text, or if there is none, all of the operand.
@(private = "file")
first_word :: proc "contextless" (text, operand: string) -> string {
	start := 0
	for start < len(text) && is_space(text[start]) {
		start += 1
	}
	end := start
	for end < len(text) && !is_space(text[end]) {
		end += 1
	}
	return text[start:end] if end > start else operand
}

@(private = "file")
index_of :: proc "contextless" (text: string, character: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == character {
			return i
		}
	}
	return -1
}

@(private = "file")
evaluate :: proc "contextless" (expression: string) -> u64 {
	copy := util.rz_str_ndup(raw_data(expression), len(expression))
	defer util.free(rawptr(copy))
	return util.rz_num_get(nil, copy)
}

@(private = "file")
encode :: proc "contextless" (format: Sh_Format, text: string, size: Sh_Size, pc: u64) -> u16 {
	shift: uint = 8 if format.field == .N else 4
	bytes := u64(sh_bytes[size])
	comma := index_of(text, ',')
	#partial switch format.mode {
	case .Register, .Branch_Register:
		return 0 if format.field == .None else u16(encode_register(text) << shift)
	case .Indirect:
		return u16(encode_register(first_word(text[1:], text)) << shift)
	case .Post_Increment:
		return u16(encode_register(first_word(text[1:index_of(text, '+')], text)) << shift)
	case .Pre_Decrement:
		return u16(encode_register(first_word(text[2:], text)) << shift)
	case .Displacement:
		if comma < 0 {
			return 0
		}
		register := text[comma + 1:]
		end := index_of(register, ')')
		if end < 0 {
			return 0
		}
		displacement := u16(evaluate(first_word(text[2:comma], text)) / bytes & 0xf)
		return displacement | u16(encode_register(register[:end]) << shift)
	case .Indexed:
		end := index_of(text, ')')
		return 0 if end < 0 else u16(encode_register(text[len("@(r0,"):end]) << shift)
	case .Gbr_Indexed:
		return 0
	case .Gbr_Displacement, .Pc_Displacement:
		return u16(u8(evaluate(first_word(text[2:comma], text)) / bytes))
	case .Branch_8:
		return u16(u8(i16(evaluate(text) - pc - 4) / 2))
	case .Branch_12:
		return u16(i16(evaluate(text) - pc - 4) / 2) & 0xfff
	case .Unsigned_Immediate, .Signed_Immediate:
		return u16(u8(evaluate(text)))
	}
	log_error("SuperH: Invalid addressing mode encountered by the assembler\n")
	return 0
}

sh_assemble :: proc "contextless" (text: cstring, pc: u64, cpu: Sh_Cpu) -> (opcode: u16, ok: bool) {
	if !util.precondition(text != nil) {
		return
	}
	tokens, count := tokenize(string(text))
	if count == 0 || count > MAX_TOKENS {
		log_error("SuperH: Invalid number of operands in the instruction\n")
		return
	}
	operands: [MAX_TOKENS - 1]Operand
	for token, i in tokens[1:count] {
		operands[i] = parse_operand(token)
	}
	for &definition in sh_definitions {
		if cpu not_in definition.cpus ||
		   string(definition.name) != tokens[0] ||
		   !fits(definition.operands[0], operands[0]) ||
		   !fits(definition.operands[1], operands[1]) {
			continue
		}
		opcode = definition.opcode
		for operand, i in operands[:count - 1] {
			opcode |= encode(definition.operands[i], operand.text, definition.size, pc)
		}
		return opcode, true
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "SuperH: Failed to assemble: \"%s\"\n", text)
	return
}
