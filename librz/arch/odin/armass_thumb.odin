// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The parser of the assembler for Thumb: the mnemonics with their suffixes, and
// the operands with their kinds.
package rz_arch

import "base:intrinsics"

// One more than in a line, for the first operand which was left out.
ARMASS_THUMB_MAX_OPERANDS :: 16

Armass_Thumb_Operand :: struct {
	text:     string,
	register: u32, // also the number of a coprocessor or of its register
	// The constant, the bits of the encoded shift, or a mask of the registers.
	value:    i64,
}

Armass_Thumb_Line :: struct {
	operands:         [ARMASS_THUMB_MAX_OPERANDS]Armass_Thumb_Operand,
	// The kind of each operand as one character:
	//   r  register               r4
	//   #  constant               4
	//   s  shift                  lsl 4
	//   p  coprocessor            p4
	//   c  coprocessor register   c4
	//   [  start of an address    [r4
	//   m  complete address       [r4]
	//   ]  end with a constant    4]
	//   !  as before, writeback   4]!
	//   w  register, writeback    r4!
	//   l  list of registers      {r4, r5}
	//   e  end with a register    r4]
	//   t  end with a shift       lsl 2]
	//   k  constant, writeback    4!
	//   ?  anything else
	kinds:            [ARMASS_THUMB_MAX_OPERANDS]u8,
	count:            int,
	address:          u32,
	condition:        u32,
	sets_flags:       bool,
	// There is the suffix ".w", which demands the encoding with 32 bits.
	is_wide:          bool,
}

@(private = "file")
Size :: enum u8 {
	Any,
	Narrow,
	Wide,
}

// The type is lsl, lsr, asr or ror. The amount 0 is encoded as lsl for all types,
// because a zero has another meaning in the encodings of the other ones.
armass_thumb_shift_bits :: proc "contextless" (type, amount: u32) -> u32 {
	if amount == 0 {
		return 0
	}
	return (amount >> 2 & 7) << 12 | (amount & 3) << 6 | type << 4
}

// Parses "lsl 4" or "rrx" and returns its bits in the instruction.
@(private = "file")
parse_shift :: proc "contextless" (text: string) -> (bits: i64, ok: bool) {
	if text == "rrx" {
		return 3 << 4, true
	}
	space := armass_index(text, ' ')
	if space < 0 {
		return
	}
	type, limit: u32
	switch text[:space] {
	case "lsl":
		type, limit = 0, 31
	case "lsr":
		type, limit = 1, 32
	case "asr":
		type, limit = 2, 32
	case "ror":
		type, limit = 3, 31
	case:
		return
	}
	amount := u32(armass_number(text[space + 1:]) or_return)
	return i64(armass_thumb_shift_bits(type, amount)), amount <= limit
}

@(private = "file")
parse_operand :: proc "contextless" (text: string) -> (operand: Armass_Thumb_Operand, kind: u8) {
	operand.text = text
	ok: bool
	if operand.register, ok = armass_register(text); ok {
		return operand, 'r'
	}
	if operand.value, ok = armass_number(text); ok {
		return operand, '#'
	}
	if operand.value, ok = parse_shift(text); ok {
		return operand, 's'
	}
	if operand.register, ok = armass_register_index(text, 'p'); ok {
		return operand, 'p'
	}
	if operand.register, ok = armass_register_index(text, 'c'); ok {
		return operand, 'c'
	}
	if operand.register, ok = armass_address_start(text); ok {
		return operand, '['
	}
	if operand.register, ok = armass_address(text); ok {
		return operand, 'm'
	}
	if rest, is_end := armass_cut_tail(text, ']'); is_end {
		if operand.value, ok = armass_number(rest); ok {
			return operand, ']'
		}
		if operand.register, ok = armass_register(rest); ok {
			return operand, 'e'
		}
		if operand.value, ok = parse_shift(rest); ok {
			return operand, 't'
		}
		return operand, '?'
	}
	if rest, is_end := armass_cut_tail(text, '!'); is_end {
		if address, is_address := armass_cut_tail(rest, ']'); is_address {
			operand.value, ok = armass_number(address)
			return operand, '!' if ok else '?'
		}
		if operand.register, ok = armass_register(rest); ok {
			return operand, 'w'
		}
		operand.value, ok = armass_number(rest)
		return operand, 'k' if ok else '?'
	}
	if registers, is_list := armass_register_list(text); is_list {
		operand.value = i64(registers)
		return operand, 'l'
	}
	return operand, '?'
}

// Parses an optional condition and an optional size, which must be the whole text.
@(private = "file")
parse_suffix :: proc "contextless" (text: string) -> (condition: u32, size: Size, ok: bool) {
	rest := text
	condition = ARMASS_ALWAYS
	if len(rest) >= 2 {
		if code, found := armass_condition(rest[:2]); found {
			condition = u32(code)
			rest = rest[2:]
		}
	}
	switch rest {
	case "":
		return condition, .Any, true
	case ".n":
		return condition, .Narrow, true
	case ".w":
		return condition, .Wide, true
	}
	return
}

@(private = "file")
find_instruction :: proc "contextless" (
	line: ^Armass_Thumb_Line,
	mnemonic: string,
) -> (
	instruction: ^Armass_Thumb_Instruction,
	size: Size,
) {
	for &candidate in armass_thumb_instructions {
		length := len(candidate.name)
		if len(mnemonic) < length || mnemonic[0] != candidate.name[0] || mnemonic[:length] != candidate.name {
			continue
		}
		suffix := mnemonic[length:]
		ok: bool
		if line.condition, size, ok = parse_suffix(suffix); ok {
			line.sets_flags = false
			return &candidate, size
		}
		if candidate.sets_flags && suffix[0] == 's' {
			if line.condition, size, ok = parse_suffix(suffix[1:]); ok {
				line.sets_flags = true
				return &candidate, size
			}
		}
	}
	return nil, .Any
}

// Encodes the instructions it, itt, ite, ittt etc.
@(private = "file")
encode_if_then :: proc "contextless" (line: ^Armass_Line) -> (code: u32, ok: bool) {
	others := line.mnemonic[2:]
	if len(others) > 3 || line.count != 1 {
		return
	}
	condition := u32(armass_condition(line.operands[0]) or_return)
	code = 0xbf00 | condition << 4 | 1 << uint(3 - len(others))
	for i in 0 ..< len(others) {
		switch others[i] {
		case 't':
			code |= (condition & 1) << uint(3 - i)
		case 'e':
			code |= (condition & 1 ~ 1) << uint(3 - i)
		case:
			return 0, false
		}
	}
	return code, true
}

armass_assemble_thumb :: proc "contextless" (line: ^Armass_Line, address: u32) -> u32 {
	code: u32
	ok: bool
	if len(line.mnemonic) >= 2 && line.mnemonic[:2] == "it" {
		code, ok = encode_if_then(line)
	} else {
		thumb: Armass_Thumb_Line = ---
		instruction, size := find_instruction(&thumb, line.mnemonic)
		if instruction == nil {
			return ARMASS_INVALID
		}
		thumb.address = address
		thumb.is_wide = size == .Wide
		thumb.count = line.count
		for i in 0 ..< line.count {
			thumb.operands[i], thumb.kinds[i] = parse_operand(line.operands[i])
		}
		code, ok = armass_thumb_encode(instruction, &thumb)
		has_32_bits := code >> 16 != 0
		ok = ok && size != (.Narrow if has_32_bits else .Wide)
	}
	if !ok {
		return ARMASS_INVALID
	}
	if code >> 16 == 0 {
		return u32(intrinsics.byte_swap(u16(code)))
	}
	return u32(intrinsics.byte_swap(u16(code >> 16))) << 16 | u32(intrinsics.byte_swap(u16(code)))
}
