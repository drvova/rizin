// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The fields of the instructions of Lua 5.0 to 5.5, and text with a limited size.
package rz_arch

import "base:intrinsics"

Luac_Field :: struct {
	position: u32,
	width:    u32,
}

Luac_Layout :: struct {
	opcode, a, b, c, bx, ax: Luac_Field,
	// Only since 5.4.
	k:                       Luac_Field,
	// Subtracted from bx for a signed value.
	bx_bias:                 i32,
}

@(rodata, private = "file")
layout_50 := Luac_Layout {
	opcode  = {0, 6},
	c       = {6, 9},
	b       = {15, 9},
	a       = {24, 8},
	bx      = {6, 18},
	bx_bias = 131071,
}

// 5.1 to 5.3, ax does not exist in 5.1.
@(rodata, private = "file")
layout_51 := Luac_Layout {
	opcode  = {0, 6},
	a       = {6, 8},
	c       = {14, 9},
	b       = {23, 9},
	bx      = {14, 18},
	ax      = {6, 26},
	bx_bias = 131071,
}

@(rodata, private = "file")
layout_54 := Luac_Layout {
	opcode  = {0, 7},
	a       = {7, 8},
	k       = {15, 1},
	b       = {16, 8},
	c       = {24, 8},
	bx      = {15, 17},
	ax      = {7, 25},
	bx_bias = 65535,
}

// The sizes of a table in 5.5.
@(rodata, private = "file")
layout_55_table := Luac_Layout {
	opcode  = {0, 7},
	a       = {7, 8},
	k       = {15, 1},
	b       = {16, 6},
	c       = {22, 10},
	bx      = {15, 17},
	ax      = {7, 25},
	bx_bias = 65535,
}

// Subtracted from b, c and ax of 5.4 and 5.5 for a signed value.
LUAC_BYTE_BIAS :: 127
LUAC_JUMP_BIAS :: 16777215

// The bit of b and c for a constant in 5.1 to 5.3.
LUAC_CONSTANT_BIT :: 0x100

Luac_Instruction :: struct {
	mnemonic:              Luac_Mnemonic,
	operands:              [4]Luac_Operand,
	k:                     bool,
	a, b, c, bx, s_bx, ax: i32,
}

luac_layout :: proc "contextless" (version: Luac_Version, mnemonic: Luac_Mnemonic) -> ^Luac_Layout {
	switch version {
	case .V50:
		return &layout_50
	case .V51, .V51_TPLink, .V52, .V53:
		return &layout_51
	case .V54:
		return &layout_54
	case .V55:
		if mnemonic == .Newtable || mnemonic == .Setlist {
			return &layout_55_table
		}
		return &layout_54
	}
	return nil
}

luac_field :: #force_inline proc "contextless" (word: u32, field: Luac_Field) -> i32 {
	return i32(word >> field.position & (1 << field.width - 1))
}

// The mnemonic is .Invalid if the number of the opcode does not exist.
luac_decode :: proc "contextless" (version: Luac_Version, word: u32) -> Luac_Instruction {
	opcode := luac_opcode(version, u32(luac_field(word, luac_layout(version, .Invalid).opcode)))
	if opcode == nil {
		return {}
	}
	layout := luac_layout(version, opcode.mnemonic)
	bx := luac_field(word, layout.bx)
	return {
		mnemonic = opcode.mnemonic,
		operands = opcode.operands,
		k = luac_field(word, layout.k) != 0,
		a = luac_field(word, layout.a),
		b = luac_field(word, layout.b),
		c = luac_field(word, layout.c),
		bx = bx,
		s_bx = bx - layout.bx_bias,
		ax = luac_field(word, layout.ax),
	}
}

luac_read_word :: #force_inline proc "contextless" (data: [^]u8) -> u32 {
	return u32(intrinsics.unaligned_load((^u32le)(data)))
}

// The number of a constant for the values of b and c of 5.0 to 5.3, other values
// are not changed. In 5.0 only the disassembler and the comments of additions and
// so on see the constants this way.
luac_constant_index :: #force_inline proc "contextless" (value: i32) -> i32 {
	return -1 - (value &~ LUAC_CONSTANT_BIT) if value & LUAC_CONSTANT_BIT != 0 else value
}

// Text which is cut off at the size of the buffer, like by snprintf().
Luac_Text :: struct {
	bytes:  [128]u8,
	length: int,
}

// A number with the prefix r.
Luac_Register :: distinct i32
// A number with the prefix 0x, in hexadecimal.
Luac_Address :: distinct u64

Luac_Piece :: union {
	string,
	i32,
	i64,
	u64,
	Luac_Register,
	Luac_Address,
}

luac_write :: proc "contextless" (text: ^Luac_Text, pieces: ..Luac_Piece) {
	for piece in pieces {
		switch value in piece {
		case string:
			write_string(text, value)
		case i32:
			write_number(text, i64(value))
		case i64:
			write_number(text, value)
		case u64:
			write_digits(text, value, 10)
		case Luac_Register:
			write_string(text, "r")
			write_number(text, i64(value))
		case Luac_Address:
			write_string(text, "0x")
			write_digits(text, u64(value), 16)
		}
	}
}

// The text is valid until text changes.
luac_cstring :: proc "contextless" (text: ^Luac_Text) -> cstring {
	text.bytes[text.length] = 0
	return cstring(&text.bytes[0])
}

@(private = "file")
write_string :: proc "contextless" (text: ^Luac_Text, source: string) {
	text.length += copy(text.bytes[text.length:len(text.bytes) - 1], source)
}

@(private = "file")
write_number :: proc "contextless" (text: ^Luac_Text, value: i64) {
	if value < 0 {
		write_string(text, "-")
	}
	write_digits(text, u64(value) if value >= 0 else -u64(value), 10)
}

@(private = "file")
write_digits :: proc "contextless" (text: ^Luac_Text, value: u64, base: u64) {
	digits: [20]u8
	first := len(digits)
	rest := value
	for {
		first -= 1
		digit := u8(rest % base)
		digits[first] = '0' + digit if digit < 10 else 'a' + digit - 10
		rest /= base
		if rest == 0 {
			break
		}
	}
	write_string(text, string(digits[first:]))
}
