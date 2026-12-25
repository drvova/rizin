// SPDX-FileCopyrightText: 2021 Heersin <teablearcher@gmail.com>
// SPDX-FileCopyrightText: 2025-2026 Sergey Sharshunov <s.sharshunov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for compiled Lua code.
package rz_arch

import "core:c"
import util "rz:util/odin"

// No operand has more bits.
@(private = "file")
LARGEST_NUMBER :: 1 << 26 - 1

@(private = "file")
is_digit :: #force_inline proc "contextless" (text: string, position: int) -> bool {
	return position < len(text) && '0' <= text[position] && text[position] <= '9'
}

// Puts the decimal numbers of text into numbers until it is full. A register is
// its number, and other text is skipped. Returns the count of the numbers, 0 if
// one of them is larger than each operand.
@(private = "file")
read_numbers :: proc "contextless" (text: string, numbers: []i32) -> int {
	count := 0
	for position := 0; position < len(text) && count < len(numbers); {
		is_negative := text[position] == '-'
		digit := position + 1 if is_negative || text[position] == 'r' else position
		if !is_digit(text, digit) {
			position += 1
			continue
		}
		value: i32
		for ; is_digit(text, digit); digit += 1 {
			value = value * 10 + i32(text[digit] - '0')
			if value > LARGEST_NUMBER {
				return 0
			}
		}
		numbers[count] = -value if is_negative else value
		count += 1
		position = digit
	}
	return count
}

@(private = "file")
set_field :: proc "contextless" (word: ^u32, field: Luac_Field, value: i32) {
	word^ |= u32(value) & (1 << field.width - 1) << field.position
}

// The value of b or c for an operand. Until 5.3 a negative number is a constant.
@(private = "file")
register_or_constant :: proc "contextless" (version: Luac_Version, value: i32) -> i32 {
	return LUAC_CONSTANT_BIT - 1 - value if value < 0 && version < .V54 else value
}

@(private = "file")
encode :: proc "contextless" (version: Luac_Version, number: u32, text: string) -> (word: u32, ok: bool) {
	opcode := luac_opcode(version, number)
	layout := luac_layout(version, opcode.mnemonic)
	word = number
	if opcode.operands[0] == .None {
		return word, true
	}

	numbers: [4]i32
	count := read_numbers(text, numbers[:4 if version >= .V54 else 3])
	if count == 0 {
		return
	}
	// A k at the end sets the flag, also if the instruction has no use for it,
	// but not if a wider field has its place.
	has_flag := version >= .V54 && text[len(text) - 1] == 'k'
	next := 0
	for operand in opcode.operands {
		value := numbers[next] if next < len(numbers) else 0
		switch operand {
		case .None, .K_Suffix:
			continue
		case .K:
			// The number is not required.
			set_field(&word, layout.k, i32(value != 0))
			continue
		case .A, .A_Reg:
			set_field(&word, layout.a, value)
		case .B, .B_Reg, .RK_B, .B_Index, .B_Index_Reg:
			set_field(&word, layout.b, register_or_constant(version, value))
		case .C, .C_Reg, .RK_C, .C_Index, .C_Index_Reg, .K_C:
			set_field(&word, layout.c, register_or_constant(version, value))
		case .Bx:
			has_flag = false
			set_field(&word, layout.bx, value)
		case .Bx_Index:
			set_field(&word, layout.bx, -1 - value)
		case .S_Bx:
			has_flag = false
			set_field(&word, layout.bx, value + layout.bx_bias)
		case .Ax:
			has_flag = false
			set_field(&word, layout.ax, value)
		case .Ax_Index:
			set_field(&word, layout.ax, -1 - value)
		case .S_J:
			has_flag = false
			set_field(&word, layout.ax, value + LUAC_JUMP_BIAS)
		case .S_B:
			set_field(&word, layout.b, value + LUAC_BYTE_BIAS)
		case .S_C:
			set_field(&word, layout.c, value + LUAC_BYTE_BIAS)
		}
		next += 1
	}
	if has_flag {
		set_field(&word, layout.k, 1)
	}
	return word, next <= count
}

luac_assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	if !util.precondition(!util.str_is_empty(text)) {
		return 0
	}
	if a.cpu == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: lua: no version info, specify it with `asm.cpu` option\n",
		)
		return -1
	}
	if util.rz_str_startswith(a.cpu, "luajit") {
		return 0
	}
	version, is_known := luac_version_of_cpu(a.cpu)
	if !is_known {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: lua: version %s is not supported\n",
			a.cpu,
		)
		return -1
	}

	line := string(text)
	end := len(line)
	for i in 0 ..< len(line) {
		if line[i] == ' ' {
			end = i
			break
		}
	}
	number, is_mnemonic := luac_opcode_by_name(version, line[:end])
	if !is_mnemonic {
		return -1
	}
	word, is_complete := encode(version, number, line[end:])
	if !is_complete {
		return -1
	}
	bytes := transmute([4]u8)u32le(word)
	util.rz_strbuf_setbin(&op.buf, &bytes[0], len(bytes))
	return len(bytes)
}
