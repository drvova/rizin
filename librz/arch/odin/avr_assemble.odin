// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler of the 8-bit AVR.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

@(private = "file")
MAX_TOKENS :: 6

@(private = "file")
Tokens :: struct {
	texts: [MAX_TOKENS]cstring,
	count: int,
	// Owns the texts
	arena: [^]u8,
}

// The operands and where they are in the instruction. The formats with the names of
// Avr_Format are the same ones.
@(private = "file")
Format :: enum u8 {
	None,
	Flag,
	Registers,
	Register,
	// Both registers are the same.
	Same_Register,
	High_Register,
	Multiply_Registers,
	High_Registers,
	Register_Pairs,
	Register_Immediate,
	// The complement of the immediate is encoded.
	Register_Mask,
	Pair_Immediate,
	Register_Bit,
	Port_Bit,
	Register_Port,
	Port_Register,
	Branch,
	Flag_Branch,
	Relative_Jump,
	Long_Jump,
	Round,
	// "z" and a register
	Exchange,
	Load,
	Store,
	Load_Displaced,
	Store_Displaced,
	Load_Direct,
	Store_Direct,
	Load_Program,
	Load_Extended_Program,
	Store_Program,
}

@(private = "file")
Token_Range :: struct {
	low, high: u8,
}

// The number of tokens with the mnemonic
@(rodata, private = "file")
TOKEN_RANGES := [Format]Token_Range {
	.Registers = {3, 3},
	.Pair_Immediate = {3, 3},
	.Register_Immediate = {3, 3},
	.Register = {2, 2},
	.Flag = {2, 2},
	.Register_Bit = {3, 3},
	.Flag_Branch = {3, 3},
	.Branch = {2, 2},
	.None = {1, 1},
	.Long_Jump = {2, 2},
	.Port_Bit = {3, 3},
	.Register_Mask = {3, 3},
	.Same_Register = {2, 2},
	.Round = {2, 2},
	.Load_Extended_Program = {1, 5},
	.Multiply_Registers = {3, 3},
	.Register_Port = {3, 3},
	.Exchange = {3, 3},
	.Load = {3, 5},
	.Load_Displaced = {5, 5},
	.Load_Direct = {3, 3},
	.Load_Program = {1, 5},
	.Register_Pairs = {3, 3},
	.High_Registers = {3, 3},
	.Port_Register = {3, 3},
	.Relative_Jump = {2, 2},
	.High_Register = {2, 2},
	.Store_Program = {1, 5},
	.Store = {3, 5},
	.Store_Displaced = {4, 5},
	.Store_Direct = {3, 3},
}

@(private = "file")
Rule :: struct {
	mnemonic: cstring,
	// Without the operands. 0 if it depends on them.
	bits:     u16,
	format:   Format,
}

@(rodata, private = "file")
RULES := [?]Rule {
	{"adc", 0x1c00, .Registers},
	{"add", 0x0c00, .Registers},
	{"adiw", 0x9600, .Pair_Immediate},
	{"and", 0x2000, .Registers},
	{"andi", 0x7000, .Register_Immediate},
	{"asr", 0x9405, .Register},
	{"bclr", 0x9488, .Flag},
	{"bld", 0xf800, .Register_Bit},
	{"brbc", 0xf400, .Flag_Branch},
	{"brbs", 0xf000, .Flag_Branch},
	{"brcc", 0xf400, .Branch},
	{"brcs", 0xf000, .Branch},
	{"break", 0x9598, .None},
	{"breq", 0xf001, .Branch},
	{"brge", 0xf404, .Branch},
	{"brhc", 0xf405, .Branch},
	{"brhs", 0xf005, .Branch},
	{"brid", 0xf407, .Branch},
	{"brie", 0xf007, .Branch},
	{"brlo", 0xf000, .Branch},
	{"brlt", 0xf004, .Branch},
	{"brmi", 0xf002, .Branch},
	{"brne", 0xf401, .Branch},
	{"brpl", 0xf402, .Branch},
	{"brsh", 0xf400, .Branch},
	{"brtc", 0xf406, .Branch},
	{"brts", 0xf006, .Branch},
	{"brvc", 0xf403, .Branch},
	{"brvs", 0xf003, .Branch},
	{"bset", 0x9408, .Flag},
	{"bst", 0xfa00, .Register_Bit},
	{"call", 0x940e, .Long_Jump},
	{"cbi", 0x9800, .Port_Bit},
	{"cbr", 0x7000, .Register_Mask},
	{"clc", 0x9488, .None},
	{"clh", 0x94d8, .None},
	{"cli", 0x94f8, .None},
	{"cln", 0x94a8, .None},
	{"clr", 0x2400, .Same_Register},
	{"cls", 0x94c8, .None},
	{"clt", 0x94e8, .None},
	{"clv", 0x94b8, .None},
	{"clz", 0x9498, .None},
	{"com", 0x9400, .Register},
	{"cp", 0x1400, .Registers},
	{"cpc", 0x0400, .Registers},
	{"cpi", 0x3000, .Register_Immediate},
	{"cpse", 0x1000, .Registers},
	{"dec", 0x940a, .Register},
	{"des", 0x940b, .Round},
	{"eicall", 0x9519, .None},
	{"eijmp", 0x9419, .None},
	{"elpm", 0x0000, .Load_Extended_Program},
	{"eor", 0x2400, .Registers},
	{"fmul", 0x0308, .Multiply_Registers},
	{"fmuls", 0x0380, .Multiply_Registers},
	{"fmulsu", 0x0388, .Multiply_Registers},
	{"icall", 0x9509, .None},
	{"ijmp", 0x9409, .None},
	{"in", 0xb000, .Register_Port},
	{"inc", 0x9403, .Register},
	{"jmp", 0x940c, .Long_Jump},
	{"lac", 0x9206, .Exchange},
	{"las", 0x9205, .Exchange},
	{"lat", 0x9207, .Exchange},
	{"ld", 0x0000, .Load},
	{"ldd", 0x0000, .Load_Displaced},
	{"ldi", 0xe000, .Register_Immediate},
	{"lds", 0x0000, .Load_Direct},
	{"lpm", 0x0000, .Load_Program},
	{"lsl", 0x0c00, .Same_Register},
	{"lsr", 0x9406, .Register},
	{"mov", 0x2c00, .Registers},
	{"movw", 0x0100, .Register_Pairs},
	{"mul", 0x9c00, .Registers},
	{"muls", 0x0200, .High_Registers},
	{"mulsu", 0x0300, .Multiply_Registers},
	{"neg", 0x9401, .Register},
	{"nop", 0x0000, .None},
	{"or", 0x2800, .Registers},
	{"ori", 0x6000, .Register_Immediate},
	{"out", 0xb800, .Port_Register},
	{"pop", 0x900f, .Register},
	{"push", 0x920f, .Register},
	{"rcall", 0xd000, .Relative_Jump},
	{"ret", 0x9508, .None},
	{"reti", 0x9518, .None},
	{"rjmp", 0xc000, .Relative_Jump},
	{"rol", 0x1c00, .Same_Register},
	{"ror", 0x9407, .Register},
	{"sbc", 0x0800, .Registers},
	{"sbci", 0x4000, .Register_Immediate},
	{"sbi", 0x9a00, .Port_Bit},
	{"sbic", 0x9900, .Port_Bit},
	{"sbis", 0x9b00, .Port_Bit},
	{"sbiw", 0x9700, .Pair_Immediate},
	{"sbr", 0x6000, .Register_Immediate},
	{"sbrc", 0xfc00, .Register_Bit},
	{"sbrs", 0xfe00, .Register_Bit},
	{"sec", 0x9408, .None},
	{"seh", 0x9458, .None},
	{"sei", 0x9478, .None},
	{"sen", 0x9428, .None},
	{"ser", 0xef0f, .High_Register},
	{"ses", 0x9448, .None},
	{"set", 0x9468, .None},
	{"sev", 0x9438, .None},
	{"sez", 0x9418, .None},
	{"sleep", 0x9588, .None},
	{"spm", 0x0000, .Store_Program},
	{"st", 0x0000, .Store},
	{"std", 0x0000, .Store_Displaced},
	{"sts", 0x0000, .Store_Direct},
	{"sub", 0x1800, .Registers},
	{"subi", 0x5000, .Register_Immediate},
	{"swap", 0x9402, .Register},
	{"tst", 0x2000, .Same_Register},
	{"wdr", 0x95a8, .None},
	{"xch", 0x9204, .Exchange},
}

@(private = "file")
Assembler :: struct {
	tokens: ^Tokens,
	pc:     u64,
	cpu:    cstring,
}

@(private = "file")
Words :: struct {
	first, second: u16,
	is_long:       bool,
}

@(private = "file")
is_hex_digit :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		return true
	}
	return false
}

// Same as strtoull() in C, which accepts the prefix 0b with base 0. Fails if there
// is no number or if it does not fit.
@(private = "file")
read_unsigned :: proc "contextless" (text: cstring, base: c.int) -> (value: u64, rest: cstring, ok: bool) {
	end: [^]u8
	posix.set_errno(.NONE)
	digits: cstring
	is_negative: bool
	if base == 0 {
		digits, is_negative = util.binary_digits(text)
	}
	if digits != nil {
		value = u64(libc.strtoull(digits, &end, 2))
	} else {
		value = u64(libc.strtoull(text, &end, base))
	}
	is_in_range := posix.get_errno() != .ERANGE
	if is_negative && is_in_range {
		value = 0 - value
	}
	rest = cstring(end)
	return value, rest, rawptr(rest) != rawptr(text) && is_in_range
}

// Like read_unsigned(), but the text must start with a digit.
@(private = "file")
read_number :: proc "contextless" (text: cstring, base: c.int) -> (value: u64, rest: cstring, ok: bool) {
	if !is_hex_digit(([^]u8)(text)[0]) {
		return 0, text, false
	}
	return read_unsigned(text, base)
}

@(private = "file")
is_end :: proc "contextless" (text: cstring) -> bool {
	return ([^]u8)(text)[0] == 0
}

@(private = "file")
report_invalid_register :: proc "contextless" (token: cstring) {
	util.rz_log(#procedure, #file, #line, .Error, nil, "[!] avr_assembler: invalid register '%s'.\n", token)
}

// Reads the register at the beginning of text, up to the end or a colon.
@(private = "file")
read_register :: proc "contextless" (text, token: cstring, low, high: u16) -> (register: u16, rest: cstring, ok: bool) {
	bytes := ([^]u8)(text)
	if bytes[0] == 'r' {
		bytes = bytes[1:]
	}
	value: u64
	value, rest, ok = read_number(cstring(bytes), 0)
	if !ok || !is_end(rest) && ([^]u8)(rest)[0] != ':' {
		report_invalid_register(token)
		return 0, rest, false
	}
	if value < u64(low) || value > u64(high) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected register %u <= reg <= %u (parsed %llu).\n",
			c.uint(low),
			c.uint(high),
			c.ulonglong(value),
		)
		return 0, rest, false
	}
	return u16(value), rest, true
}

@(private = "file")
parse_register :: proc "contextless" (token: cstring, low: u16 = 0, high: u16 = 31) -> (register: u16, ok: bool) {
	rest: cstring
	register, rest, ok = read_register(token, token, low, high)
	if ok && !is_end(rest) {
		report_invalid_register(token)
		return 0, false
	}
	return
}

// Returns the lower register of "r25:r24", or the only one.
@(private = "file")
parse_register_pair :: proc "contextless" (token: cstring) -> (register: u16, ok: bool) {
	rest: cstring
	register, rest, ok = read_register(token, token, 0, 31)
	if !ok || is_end(rest) {
		return
	}
	high := register
	register, ok = parse_register(cstring(([^]u8)(rest)[1:]))
	if ok && high != register + 1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: register pair r%u:r%u invalid: %u != %u + 1.\n",
			c.uint(high),
			c.uint(register),
			c.uint(high),
			c.uint(register),
		)
		return 0, false
	}
	return
}

// '$' is a prefix of hexadecimal numbers.
@(private = "file")
parse_unsigned :: proc "contextless" (token: cstring, limit: u32) -> (number: u32, ok: bool) {
	is_hex := ([^]u8)(token)[0] == '$'
	value, rest, is_number := read_number(cstring(([^]u8)(token)[int(is_hex):]), 16 if is_hex else 0)
	if !is_number || !is_end(rest) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] avr_assembler: invalid unsigned number '%s'.\n", token)
		return 0, false
	}
	if value > u64(limit) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: unsigned number '%s' >= %u.\n",
			token,
			c.uint(limit),
		)
		return 0, false
	}
	return u32(value), true
}

@(private = "file")
parse_field :: proc "contextless" (token: cstring, limit: u32) -> (field: u16, ok: bool) {
	number: u32
	number, ok = parse_unsigned(token, limit)
	return u16(number), ok
}

@(private = "file")
expect :: proc "contextless" (token, expected: cstring) -> bool {
	if token != expected {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected '%s' but got '%s'.\n",
			expected,
			token,
		)
		return false
	}
	return true
}

// Accepts an absolute target or the form ".offset" of rz-asm.
@(private = "file")
parse_target :: proc "contextless" (assembler: ^Assembler, token: cstring, bits: uint) -> (field: u16, ok: bool) {
	is_relative := ([^]u8)(token)[0] == '.'
	value, rest, is_number := read_unsigned(cstring(([^]u8)(token)[int(is_relative):]), 0)
	if !is_number || !is_end(rest) {
		return 0, false
	}
	base := 0 if is_relative else assembler.pc
	mask := max(u64)
	// Within half of the smallest flash bank, every model uses the same signed displacement.
	if !is_relative && base ~ value >= AVR_MIN_FLASH_SIZE / 2 {
		mask = avr_pc_mask(assembler.cpu)
	}
	delta := (value - base - 2) & mask
	// Pick the shorter displacement when the program counter wraps before the field does.
	if delta > mask >> 1 {
		delta |= ~mask
	}
	field = u16(delta >> 1 & (u64(1) << bits - 1))
	if avr_wrap(base, base + u64(avr_relative_offset(field, bits)), mask) != value {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"avr: relative branch target is out of range or unaligned.\n",
		)
		return 0, false
	}
	return field, true
}

@(private = "file")
encode_displacement :: proc "contextless" (displacement: u16) -> u16 {
	return displacement & 7 | displacement << 7 & 0x0c00 | displacement << 8 & 0x2000
}

@(private = "file")
encode_port :: proc "contextless" (port: u16) -> u16 {
	return port & 0xf | port << 5 & 0x0600
}

@(private = "file")
encode_immediate :: proc "contextless" (immediate: u16) -> u16 {
	return immediate & 0xf | immediate << 4 & 0x0f00
}

// The instructions with a pointer, without the register. A store has this bit more
// than a load.
@(private = "file")
STORE_BIT :: 0x0200

@(private = "file")
encode_pointer :: proc "contextless" (pointer: cstring) -> (bits: u16, ok: bool) {
	switch pointer {
	case "x":
		return 0x900c, true
	case "y":
		return 0x8008, true
	case "z":
		return 0x8000, true
	case "-x":
		return 0x900e, true
	case "-y":
		return 0x900a, true
	case "-z":
		return 0x9002, true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"[!] avr_assembler: expected 'X' or 'Y' or 'Z' or '-X' or '-Y' or '-Z', but got '%s'\n",
		pointer,
	)
	return
}

@(private = "file")
encode_incremented_pointer :: proc "contextless" (pointer: cstring) -> (bits: u16, ok: bool) {
	switch pointer {
	case "x":
		return 0x900d, true
	case "y":
		return 0x9009, true
	case "z":
		return 0x9001, true
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"[!] avr_assembler: expected 'X+' or 'Y+' or 'Z+', but got '%s+'\n",
		pointer,
	)
	return
}

@(private = "file")
encode_load :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	register := parse_register(tokens.texts[1]) or_return
	if tokens.count == 3 {
		word = encode_pointer(tokens.texts[2]) or_return
	} else if tokens.count == 4 && tokens.texts[3] == "+" {
		word = encode_incremented_pointer(tokens.texts[2]) or_return
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected ld Rd, M | 0 <= d <= 31 | M = {X,Y,Z,X+,Y+,Z+,-X,-Y,-Z}\n",
		)
		return 0, false
	}
	return word | register << 4, true
}

@(private = "file")
encode_store :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	register := parse_register(tokens.texts[tokens.count - 1]) or_return
	if tokens.count == 3 {
		word = encode_pointer(tokens.texts[1]) or_return
	} else if tokens.texts[2] == "+" && (tokens.count == 4 || tokens.texts[3] == "1") {
		word = encode_incremented_pointer(tokens.texts[1]) or_return
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected st M, Rr | 0 <= r <= 31 | M = {X,Y,Z,X+,Y+,Z+,-X,-Y,-Z}\n",
		)
		return 0, false
	}
	return word | STORE_BIT | register << 4, true
}

@(private = "file")
encode_load_displaced :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	register := parse_register(tokens.texts[1]) or_return
	displacement := parse_field(tokens.texts[4], 63) or_return
	if tokens.texts[3] != "+" {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected ldd Rd, M + q | 0 <= d <= 31 | M = {Y,Z} | 0 <= q <= 63\n",
		)
		return 0, false
	}
	switch tokens.texts[2] {
	case "y":
		word = 0x8008
	case "z":
		word = 0x8000
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected 'Y+' or 'Z+', but got '%s+'\n",
			tokens.texts[2],
		)
		return 0, false
	}
	return word | encode_displacement(displacement) | register << 4, true
}

@(private = "file")
encode_store_displaced :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	expect(tokens.texts[2], "+") or_return
	if tokens.count == 4 {
		register := parse_register(tokens.texts[3]) or_return
		word = encode_incremented_pointer(tokens.texts[1]) or_return
		return word | STORE_BIT | register << 4, true
	}
	displacement := parse_field(tokens.texts[3], 63) or_return
	register := parse_register(tokens.texts[4]) or_return
	switch tokens.texts[1] {
	case "y":
		word = 0x8208
	case "z":
		word = 0x8200
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: expected 'Y' or 'Z', but got '%s'\n",
			tokens.texts[1],
		)
		return 0, false
	}
	return word | encode_displacement(displacement) | register << 4, true
}

// implied is the instruction without operands and loaded the one with "rd, z".
@(private = "file")
encode_load_program :: proc "contextless" (tokens: ^Tokens, implied, loaded: u16) -> (word: u16, ok: bool) {
	switch tokens.count {
	case 1:
		return implied, true
	case 3, 4:
		register := parse_register(tokens.texts[1]) or_return
		expect(tokens.texts[2], "z") or_return
		word = loaded
		if tokens.count == 4 {
			expect(tokens.texts[3], "+") or_return
			word |= 1
		}
		return word | register << 4, true
	}
	name: cstring = "lpm" if implied == 0x95c8 else "elpm"
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"[!] avr_assembler: expected '%s' or '%s Rd, M' | 0 <= d <= 31 | M = {Z,Z+}\n",
		name,
		name,
	)
	return 0, false
}

@(private = "file")
encode_store_program :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	switch tokens.count {
	case 1:
		return 0x95e8, true
	case 3:
		expect(tokens.texts[1], "z") or_return
		expect(tokens.texts[2], "+") or_return
		return 0x95f8, true
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "[!] avr_assembler: expected 'spm' or 'spm Z+'\n")
	return 0, false
}

@(private = "file")
encode_register_pairs :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	destination := parse_register(tokens.texts[1]) or_return
	source := parse_register(tokens.texts[2]) or_return
	if destination & 1 != 0 || source & 1 != 0 {
		is_destination := destination & 1 != 0
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: register must be even, %s = {0,2,...,30} (parsed r%u)\n",
			cstring("Rd") if is_destination else cstring("Rr"),
			c.uint(destination if is_destination else source),
		)
		return 0, false
	}
	return source / 2 | destination / 2 << 4, true
}

@(private = "file")
encode_pair_immediate :: proc "contextless" (tokens: ^Tokens) -> (word: u16, ok: bool) {
	register := parse_register_pair(tokens.texts[1]) or_return
	immediate := parse_field(tokens.texts[2], 63) or_return
	if register < 24 || register & 1 != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"[!] avr_assembler: register must be Rd = {24,26,28,30} (parsed r%u)\n",
			c.uint(register),
		)
		return 0, false
	}
	return immediate & 0xf | immediate << 2 & 0xc0 | (register - 24) / 2 << 4, true
}

// The operands are checked in the order of the text.
@(private = "file")
encode :: proc "contextless" (assembler: ^Assembler, rule: ^Rule) -> (words: Words, ok: bool) {
	tokens := assembler.tokens
	bits: u16
	switch rule.format {
	case .None:
	case .Flag:
		bits = (parse_field(tokens.texts[1], 7) or_return) << 4
	case .Registers:
		destination := parse_register(tokens.texts[1]) or_return
		source := parse_register(tokens.texts[2]) or_return
		bits = destination << 4 | source & 0xf | source << 5 & 0x0200
	case .Register:
		bits = (parse_register(tokens.texts[1]) or_return) << 4
	case .Same_Register:
		register := parse_register(tokens.texts[1]) or_return
		bits = register << 4 | register & 0xf | register << 5 & 0x0200
	case .High_Register:
		bits = ((parse_register(tokens.texts[1], 16) or_return) - 16) << 4
	case .Multiply_Registers:
		destination := parse_register(tokens.texts[1], 16, 23) or_return
		source := parse_register(tokens.texts[2], 16, 23) or_return
		bits = (destination - 16) << 4 | (source - 16)
	case .High_Registers:
		destination := parse_register(tokens.texts[1], 16) or_return
		source := parse_register(tokens.texts[2], 16) or_return
		bits = (destination - 16) << 4 | (source - 16)
	case .Register_Pairs:
		bits = encode_register_pairs(tokens) or_return
	case .Register_Immediate, .Register_Mask:
		register := parse_register(tokens.texts[1], 16) or_return
		immediate := parse_field(tokens.texts[2], 0xff) or_return
		if rule.format == .Register_Mask {
			immediate = 0xff - immediate
		}
		bits = (register - 16) << 4 | encode_immediate(immediate)
	case .Pair_Immediate:
		bits = encode_pair_immediate(tokens) or_return
	case .Register_Bit:
		register := parse_register(tokens.texts[1]) or_return
		bits = register << 4 | (parse_field(tokens.texts[2], 7) or_return)
	case .Port_Bit:
		port := parse_field(tokens.texts[1], 31) or_return
		bits = port << 3 | (parse_field(tokens.texts[2], 7) or_return)
	case .Register_Port:
		register := parse_register(tokens.texts[1]) or_return
		bits = register << 4 | encode_port(parse_field(tokens.texts[2], 63) or_return)
	case .Port_Register:
		port := parse_field(tokens.texts[1], 63) or_return
		bits = encode_port(port) | (parse_register(tokens.texts[2]) or_return) << 4
	case .Branch:
		bits = (parse_target(assembler, tokens.texts[1], 7) or_return) << 3
	case .Flag_Branch:
		flag := parse_field(tokens.texts[1], 7) or_return
		bits = flag | (parse_target(assembler, tokens.texts[2], 7) or_return) << 3
	case .Relative_Jump:
		bits = parse_target(assembler, tokens.texts[1], 12) or_return
	case .Long_Jump:
		target := (parse_unsigned(tokens.texts[1], 0x7ffffe) or_return) / 2
		high := u16(target >> 16)
		bits = high & 1 | high << 3 & 0x01f0
		words.second = u16(target)
		words.is_long = true
	case .Round:
		bits = (parse_field(tokens.texts[1], 0xf) or_return) << 4
	case .Exchange:
		expect(tokens.texts[1], "z") or_return
		bits = (parse_register(tokens.texts[2]) or_return) << 4
	case .Load:
		bits = encode_load(tokens) or_return
	case .Store:
		bits = encode_store(tokens) or_return
	case .Load_Displaced:
		bits = encode_load_displaced(tokens) or_return
	case .Store_Displaced:
		bits = encode_store_displaced(tokens) or_return
	case .Load_Direct:
		register := parse_register(tokens.texts[1]) or_return
		words.second = parse_field(tokens.texts[2], 0xffff) or_return
		words.is_long = true
		bits = 0x9000 | register << 4
	case .Store_Direct:
		words.second = parse_field(tokens.texts[1], 0xffff) or_return
		words.is_long = true
		bits = 0x9200 | (parse_register(tokens.texts[2]) or_return) << 4
	case .Load_Program:
		bits = encode_load_program(tokens, 0x95c8, 0x9004) or_return
	case .Load_Extended_Program:
		bits = encode_load_program(tokens, 0x95d8, 0x9006) or_return
	case .Store_Program:
		bits = encode_store_program(tokens) or_return
	}
	words.first = rule.bits | bits
	return words, true
}

// Splits the text at commas and white space. A word with a '+', as "x+1", is split
// into single characters up to its last '+'. The tokens after the last one which
// fits are ignored.
@(private = "file")
tokenize :: proc "contextless" (text: cstring) -> (tokens: Tokens, ok: bool) {
	length := len(text)
	// Each token gets a NUL.
	tokens.arena = ([^]u8)(util.malloc(c.size_t(length + MAX_TOKENS)))
	if tokens.arena == nil {
		return tokens, false
	}
	is_space :: proc "contextless" (character: u8) -> bool {
		return character == ' ' || character == '\t' || character == ','
	}
	bytes := ([^]u8)(text)[:length]
	written, index := 0, 0
	for tokens.count < MAX_TOKENS {
		for index < length && (is_space(bytes[index]) || bytes[index] == '\n' || bytes[index] == '\r') {
			index += 1
		}
		if index >= length {
			break
		}
		start := index
		has_plus := false
		for index < length && !is_space(bytes[index]) {
			has_plus ||= bytes[index] == '+'
			index += 1
		}
		if has_plus {
			index = start + 1
		}
		token := tokens.arena[written:]
		copy(token[:index - start], bytes[start:index])
		token[index - start] = 0
		written += index - start + 1
		tokens.texts[tokens.count] = cstring(token)
		tokens.count += 1
	}
	return tokens, true
}

@(private = "file")
assemble_tokens :: proc "contextless" (assembler: ^Assembler) -> (words: Words, ok: bool) {
	tokens := assembler.tokens
	if tokens.count == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] avr_assembler: invalid assembly.\n")
		return
	}
	for &rule in RULES {
		if util.rz_str_casecmp(tokens.texts[0], rule.mnemonic) != 0 {
			continue
		}
		range := TOKEN_RANGES[rule.format]
		if tokens.count < int(range.low) || tokens.count > int(range.high) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"[!] avr_assembler: '%s' requires %u <= ntokens <= %u, but %u tokens was provided.\n",
				tokens.texts[0],
				c.uint(range.low),
				c.uint(range.high),
				c.uint(tokens.count),
			)
			return
		}
		return encode(assembler, &rule)
	}
	return
}

avr_assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	if util.str_is_empty(text) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] avr_assembler: the input is empty.\n")
		return -1
	}
	tokens, ok := tokenize(text)
	defer util.free(tokens.arena)
	words: Words
	if ok {
		assembler := Assembler{&tokens, a.pc, a.cpu}
		words, ok = assemble_tokens(&assembler)
	}
	if !ok {
		return -1
	}
	output: [4]u8
	size := 4 if words.is_long else 2
	for word, index in ([2]u16{words.first, words.second}) {
		avr_write_word(output[index * 2:], word, a.big_endian != 0)
	}
	util.rz_strbuf_setbin(&op.buf, raw_data(&output), c.size_t(size))
	return c.int(size)
}
