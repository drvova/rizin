// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The parser of the assembler for AArch64.
package rz_arch

import "base:intrinsics"
import util "rz:util/odin"

ARMASS64_MAX_OPERANDS :: 7

Armass64_Operand_Type :: enum u8 {
	None,
	Constant,
	Register,
	Barrier, // option of dmb, dsb and isb
	System_Register,
	Shift,
	Extend,
}

// The order is the one of the encodings.
Armass64_Shift :: enum u8 {
	LSL,
	LSR,
	ASR,
	ROR,
}

// The order is the one of the encodings.
Armass64_Extend :: enum u8 {
	UXTB,
	UXTH,
	UXTW,
	UXTX,
	SXTB,
	SXTH,
	SXTW,
	SXTX,
}

Armass64_Operand :: struct {
	type:             Armass64_Operand_Type,
	follows_bracket:  bool, // '['
	precedes_bracket: bool, // ']'
	is_64:            bool, // x instead of w
	// The register 31 is the stack pointer, not the zero register.
	is_sp:            bool,
	has_amount:       bool, // of a shift or an extension
	shift:            Armass64_Shift,
	extend:           Armass64_Extend,
	register:         u32,
	// The constant, option, encoding of the system register or amount
	value:            u64,
}

Armass64_Line :: struct {
	mnemonic:     string,
	is_writeback: bool, // there is a '!' after the ']'
	count:        int,
	operands:     [ARMASS64_MAX_OPERANDS]Armass64_Operand,
}

@(rodata, private = "file")
shift_names := [Armass64_Shift]string {
	.LSL = "lsl",
	.LSR = "lsr",
	.ASR = "asr",
	.ROR = "ror",
}

@(rodata, private = "file")
extend_names := [Armass64_Extend]string {
	.UXTB = "uxtb",
	.UXTH = "uxth",
	.UXTW = "uxtw",
	.UXTX = "uxtx",
	.SXTB = "sxtb",
	.SXTH = "sxth",
	.SXTW = "sxtw",
	.SXTX = "sxtx",
}

@(private = "file")
Barrier_Option :: struct {
	name: string,
	code: u8,
}

@(rodata, private = "file")
barrier_options := [12]Barrier_Option {
	{"sy", 15},
	{"st", 14},
	{"ld", 13},
	{"ish", 11},
	{"ishst", 10},
	{"ishld", 9},
	{"nsh", 7},
	{"nshst", 6},
	{"nshld", 5},
	{"osh", 3},
	{"oshst", 2},
	{"oshld", 1},
}

@(private = "file")
equals_ignoring_case :: proc "contextless" (a, b: string) -> bool {
	if len(a) != len(b) {
		return false
	}
	for i in 0 ..< len(a) {
		x, y := a[i], b[i]
		if x == y {
			continue
		}
		lower := x | 0x20
		if lower != y | 0x20 || lower < 'a' || lower > 'z' {
			return false
		}
	}
	return true
}

// Parses a number which makes up the whole token. The token is a part of a buffer
// which can be modified, and the character behind it is not needed any more.
@(private = "file")
parse_number :: proc "contextless" (token: string) -> (value: u64, ok: bool) {
	digits := token
	if len(digits) > 0 && digits[0] == '#' {
		digits = digits[1:]
	}
	if len(digits) == 0 {
		return
	}
	text := raw_data(digits)
	text[len(digits)] = 0
	rest: cstring
	value = util.rz_num_get_leading(nil, cstring(text), &rest)
	return value, rawptr(rest) == rawptr(text[len(digits):])
}

@(private = "file")
parse_register :: proc "contextless" (token: string) -> (operand: Armass64_Operand, ok: bool) {
	operand.type = .Register
	operand.is_64 = true
	switch {
	case equals_ignoring_case(token, "sp"):
		operand.register = 31
		operand.is_sp = true
		return operand, true
	case token == "fp":
		operand.register = 29
		return operand, true
	case token == "lr":
		operand.register = 30
		return operand, true
	case len(token) < 2 || token[0] != 'x' && token[0] != 'w':
		return
	}
	operand.is_64 = token[0] == 'x'
	name := token[1:]
	if name == "zr" || name == "sp" && !operand.is_64 {
		operand.register = 31
		operand.is_sp = name == "sp"
		return operand, true
	}
	if len(name) > 2 {
		return
	}
	for i in 0 ..< len(name) {
		if name[i] < '0' || name[i] > '9' {
			return
		}
		operand.register = operand.register * 10 + u32(name[i] - '0')
	}
	return operand, operand.register < 31
}

// Parses a shift or an extension. Only the latter can do without an amount.
@(private = "file")
parse_modifier :: proc "contextless" (token: string) -> (operand: Armass64_Operand, ok: bool) {
	amount: string
	for &name, shift in shift_names {
		if len(token) >= len(name) && token[:len(name)] == name {
			operand.type = .Shift
			operand.shift = shift
			amount = token[len(name):]
		}
	}
	for &name, extend in extend_names {
		if len(token) >= len(name) && token[:len(name)] == name {
			operand.type = .Extend
			operand.extend = extend
			amount = token[len(name):]
		}
	}
	if operand.type == .None {
		return
	}
	amount = armass_trim_head(amount)
	operand.has_amount = len(amount) > 0
	if !operand.has_amount {
		return operand, operand.type == .Extend
	}
	operand.value = parse_number(amount) or_return
	return operand, operand.value < 64
}

@(private = "file")
parse_barrier :: proc "contextless" (token: string) -> (operand: Armass64_Operand, ok: bool) {
	for &option in barrier_options {
		if equals_ignoring_case(token, option.name) {
			return {type = .Barrier, value = u64(option.code)}, true
		}
	}
	return
}

@(private = "file")
parse_system_register :: proc "contextless" (token: string) -> (operand: Armass64_Operand, ok: bool) {
	operand.type = .System_Register
	for &register in armass64_system_registers {
		if equals_ignoring_case(token, register.name) {
			operand.value = u64(register.code)
			return operand, true
		}
	}
	operand.value = parse_number(token) or_return
	return operand, operand.value <= u64(max(u16))
}

// Parses the text of the operand with the given index, which has no comma.
@(private = "file")
parse_operand :: proc "contextless" (
	line: ^Armass64_Line,
	index: int,
	text: string,
	pc: u64,
) -> (
	operand: Armass64_Operand,
	ok: bool,
) {
	token := armass_trim_tail(armass_trim_head(text))
	follows_bracket := len(token) > 0 && token[0] == '['
	if follows_bracket {
		token = token[1:]
	}
	if length := len(token) - 2; length >= 0 && token[length:] == "]!" {
		line.is_writeback = true
		token = token[:len(token) - 1]
	}
	precedes_bracket: bool
	if rest, is_end := armass_cut_tail(token, ']'); is_end {
		precedes_bracket = true
		token = rest
	}
	token = armass_trim_tail(armass_trim_head(token))
	switch {
	case line.mnemonic == "msr" && index == 0, line.mnemonic == "mrs" && index == 1:
		operand, ok = parse_system_register(token)
	case token == ".":
		operand, ok = {type = .Constant, value = pc}, true
	case:
		if value, is_number := parse_number(token); is_number {
			operand, ok = {type = .Constant, value = value}, true
		} else if operand, ok = parse_register(token); ok {
		} else if operand, ok = parse_modifier(token); ok {
		} else {
			operand, ok = parse_barrier(token)
		}
	}
	operand.follows_bracket = follows_bracket
	operand.precedes_bracket = precedes_bracket
	return operand, ok
}

@(private = "file")
parse_operands :: proc "contextless" (line: ^Armass64_Line, text: string, pc: u64) -> bool {
	rest := text
	for {
		comma := armass_index(rest, ',')
		if line.count >= len(line.operands) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"assembler: arm64: maximum number of operands reached.\n",
			)
			return false
		}
		line.operands[line.count] = parse_operand(line, line.count, rest if comma < 0 else rest[:comma], pc) or_return
		line.count += 1
		if comma < 0 {
			return true
		}
		rest = rest[comma + 1:]
	}
}

// Assembles one instruction, whose mnemonic is separated by a space from the
// operands. op receives its four bytes as big endian number, or the greatest number
// if the result is false.
@(export)
arm64ass :: proc "c" (source: cstring, address: u64, op: ^u32) -> bool {
	op^ = ARMASS_INVALID
	if source == nil {
		return false
	}
	buffer := util.rz_str_dup(source)
	if buffer == nil {
		return false
	}
	defer util.free(rawptr(buffer))
	text := armass_trim_tail(string(buffer))
	line := Armass64_Line {
		mnemonic = text,
	}
	if space := armass_index(text, ' '); space >= 0 {
		line.mnemonic = text[:space]
		if !parse_operands(&line, text[space + 1:], address) {
			return false
		}
	}
	code := armass64_encode(&line, address) or_return
	op^ = intrinsics.byte_swap(code)
	return op^ != ARMASS_INVALID
}
