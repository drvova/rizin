// SPDX-FileCopyrightText: 2002-2009 Bas Wijnen <wijnen@debian.org>
// SPDX-FileCopyrightText: 2005 Jan Wilmans <jw@dds.nl>
// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: GPL-3.0-or-later

// The assembler for the Z80, from z80asm. It assembles one line without labels,
// files and macros.
package rz_arch_gnu

import util "rz:util/odin"

// The numbers of the registers in the opcodes
@(private = "file")
REGISTER_H :: 4
@(private = "file")
REGISTER_L :: 5
@(private = "file")
REGISTER_A :: 7

// The numbers of the pairs of registers in the opcodes
@(private = "file")
PAIR_DE :: 1
@(private = "file")
PAIR_HL :: 2
@(private = "file")
PAIR_SP :: 3

// Added to the opcode of an arithmetic instruction with a number
@(private = "file")
ARITHMETIC_IMMEDIATE :: 0x40

@(private = "file")
RESTART_MAX :: 0x38

@(private = "file")
Operand_Kind :: enum u8 {
	Register, // Also [hl], [ix + d] and [iy + d], which are Z80_MEMORY
	Immediate, // Used in place of Z80_MEMORY
	Pair, // Also ix and iy, which are PAIR_HL
	Pair_Memory, // [bc] and [de]
	Port, // [c]
	Address, // [n]
	Special, // i and r
	Condition,
	Accumulator_2, // af
}

// In a pattern, a space stands for any number of spaces, + for the distance from
// an index register and * for an expression. Both end at the character after
// them.
@(private = "file")
Operand :: struct {
	pattern: string,
	kind:    Operand_Kind,
	number:  u8,
	prefix:  u8, // For the index register, or 0
}

@(private = "file")
Expression :: struct {
	text:      string,
	delimiter: u8,
}

@(private = "file")
Assembler :: struct {
	text:         string, // What is left to read
	output:       ^util.String_Buffer,
	address:      u32,
	// The bytes around the opcode
	prefix:       u8,
	displacement: Maybe(Expression),
	byte:         Maybe(Expression),
	word:         Maybe(Expression),
	// How many names and operands were read. The third one needs a comma in front
	// of it.
	matches:      int,
	has_failed:   bool,
}

@(private = "file", rodata)
registers := [?]Operand {
	{"ixl", .Register, REGISTER_L, Z80_PREFIX_IX},
	{"ixh", .Register, REGISTER_H, Z80_PREFIX_IX},
	{"iyl", .Register, REGISTER_L, Z80_PREFIX_IY},
	{"iyh", .Register, REGISTER_H, Z80_PREFIX_IY},
	{"b", .Register, 0, 0},
	{"c", .Register, 1, 0},
	{"d", .Register, 2, 0},
	{"e", .Register, 3, 0},
	{"h", .Register, REGISTER_H, 0},
	{"l", .Register, REGISTER_L, 0},
	{"( hl )", .Register, Z80_MEMORY, 0},
	{"a", .Register, REGISTER_A, 0},
	{"( ix +)", .Register, Z80_MEMORY, Z80_PREFIX_IX},
	{"( iy +)", .Register, Z80_MEMORY, Z80_PREFIX_IY},
	{"*", .Immediate, Z80_MEMORY, 0},
}

// The register is read as the last operand, so it cannot be an expression.
@(private = "file", rodata)
bit_registers := [?]Operand {
	{"b", .Register, 0, 0},
	{"c", .Register, 1, 0},
	{"d", .Register, 2, 0},
	{"e", .Register, 3, 0},
	{"h", .Register, REGISTER_H, 0},
	{"l", .Register, REGISTER_L, 0},
	{"( hl )", .Register, Z80_MEMORY, 0},
	{"a", .Register, REGISTER_A, 0},
	{"( ix +)", .Register, Z80_MEMORY, Z80_PREFIX_IX},
	{"( iy +)", .Register, Z80_MEMORY, Z80_PREFIX_IY},
}

@(private = "file", rodata)
index_pairs := [?]Operand {
	{"hl", .Pair, PAIR_HL, 0},
	{"ix", .Pair, PAIR_HL, Z80_PREFIX_IX},
	{"iy", .Pair, PAIR_HL, Z80_PREFIX_IY},
}

@(private = "file", rodata)
other_pairs := [?]Operand{{"bc", .Pair, 0, 0}, {"de", .Pair, PAIR_DE, 0}, {"sp", .Pair, PAIR_SP, 0}}

@(private = "file", rodata)
stack_pairs := [?]Operand {
	{"bc", .Pair, 0, 0},
	{"de", .Pair, PAIR_DE, 0},
	{"hl", .Pair, PAIR_HL, 0},
	{"af", .Pair, 3, 0},
	{"ix", .Pair, PAIR_HL, Z80_PREFIX_IX},
	{"iy", .Pair, PAIR_HL, Z80_PREFIX_IY},
}

@(private = "file", rodata)
accumulator := [?]Operand{{"a", .Register, REGISTER_A, 0}}

@(private = "file", rodata)
accumulator_or_hl := [?]Operand{{"a", .Register, REGISTER_A, 0}, {"hl", .Pair, PAIR_HL, 0}}

@(private = "file", rodata)
pair_memories := [?]Operand{{"( bc )", .Pair_Memory, 0, 0}, {"( de )", .Pair_Memory, PAIR_DE, 0}}

@(private = "file", rodata)
specials := [?]Operand{{"i", .Special, 0, 0}, {"r", .Special, 1, 0}}

@(private = "file", rodata)
address_operand := [?]Operand{{"(*)", .Address, 0, 0}}

// What can be loaded into a pair of registers
@(private = "file", rodata)
words := [?]Operand{{"(*)", .Address, 0, 0}, {"*", .Immediate, 0, 0}}

@(private = "file", rodata)
exchanged := [?]Operand{{"( sp )", .Pair_Memory, 0, 0}, {"de", .Pair, PAIR_DE, 0}, {"af", .Accumulator_2, 0, 0}}

@(private = "file", rodata)
exchanged_hl := [?]Operand{{"hl", .Pair, PAIR_HL, 0}}

@(private = "file", rodata)
other_accumulator := [?]Operand{{"af'", .Accumulator_2, 0, 0}}

// The first operand of in, where f stands for only setting the flags
@(private = "file", rodata)
input_registers := [?]Operand {
	{"b", .Register, 0, 0},
	{"c", .Register, 1, 0},
	{"d", .Register, 2, 0},
	{"e", .Register, 3, 0},
	{"h", .Register, REGISTER_H, 0},
	{"l", .Register, REGISTER_L, 0},
	{"f", .Register, 6, 0},
	{"a", .Register, REGISTER_A, 0},
	{"( c )", .Port, 0, 0},
}

// The second operand of out, where only 0 is possible as a number
@(private = "file", rodata)
output_registers := [?]Operand {
	{"b", .Register, 0, 0},
	{"c", .Register, 1, 0},
	{"d", .Register, 2, 0},
	{"e", .Register, 3, 0},
	{"h", .Register, REGISTER_H, 0},
	{"l", .Register, REGISTER_L, 0},
	{"0", .Register, 6, 0},
	{"a", .Register, REGISTER_A, 0},
}

@(private = "file", rodata)
ports := [?]Operand{{"( c )", .Port, 0, 0}, {"( bc )", .Port, 0, 0}}

@(private = "file", rodata)
port_numbers := [?]Operand{{"( c )", .Port, 0, 0}, {"(*)", .Immediate, 0, 0}, {"a , (*)", .Immediate, 0, 0}}

@(private = "file", rodata)
conditions := [?]Operand {
	{"nz", .Condition, 0, 0},
	{"z", .Condition, 1, 0},
	{"nc", .Condition, 2, 0},
	{"c", .Condition, 3, 0},
	{"po", .Condition, 4, 0},
	{"pe", .Condition, 5, 0},
	{"p", .Condition, 6, 0},
	{"m", .Condition, 7, 0},
}

// The conditions that jr has
@(private = "file")
NEAR_CONDITIONS :: 4

@(private = "file", rodata)
jump_memories := [?]Operand {
	{"( ix )", .Register, Z80_MEMORY, Z80_PREFIX_IX},
	{"( iy )", .Register, Z80_MEMORY, Z80_PREFIX_IY},
	{"( hl )", .Register, Z80_MEMORY, 0},
}

@(private = "file", rodata)
interrupt_modes := [?]Operand{{"0", .Special, 0, 0}, {"1", .Special, 2, 0}, {"2", .Special, 3, 0}}

@(private = "file")
Operation :: enum u8 {
	Simple,
	Simple_Extended, // Behind the prefix for these
	Arithmetic,
	Arithmetic_Accumulator, // Arithmetic, where the accumulator can be named
	Add,
	Add_With_Carry, // The opcode for hl is in second.
	Increment, // The opcode for a pair is in second.
	Rotate,
	Bit,
	Stack,
	Call,
	Jump,
	Jump_Near,
	Decrement_Jump,
	Restart,
	Return,
	Exchange,
	Interrupt_Mode,
	In,
	Out,
	Load,
	Define_Bytes,
	Define_Words,
	Define_Space,
	Else,
	End_If,
	Seek,
}

@(private = "file")
Mnemonic :: struct {
	name:           string,
	operation:      Operation,
	opcode, second: u8,
}

@(private = "file", rodata)
mnemonics := [?]Mnemonic {
	{"adc", .Add_With_Carry, 0x88, 0x4a},
	{"add", .Add, 0x80, 0x09},
	{"and", .Arithmetic, 0xa0, 0},
	{"bit", .Bit, 0x40, 0},
	{"call", .Call, 0xcd, 0xc4},
	{"ccf", .Simple, 0x3f, 0},
	{"cp", .Arithmetic, 0xb8, 0},
	{"cpd", .Simple_Extended, 0xa9, 0},
	{"cpdr", .Simple_Extended, 0xb9, 0},
	{"cpi", .Simple_Extended, 0xa1, 0},
	{"cpir", .Simple_Extended, 0xb1, 0},
	{"cpl", .Simple, 0x2f, 0},
	{"daa", .Simple, 0x27, 0},
	{"db", .Define_Bytes, 0, 0},
	{"dec", .Increment, 0x05, 0x0b},
	{"defb", .Define_Bytes, 0, 0},
	{"defm", .Define_Bytes, 0, 0},
	{"defs", .Define_Space, 0, 0},
	{"defw", .Define_Words, 0, 0},
	{"di", .Simple, 0xf3, 0},
	{"djnz", .Decrement_Jump, 0x10, 0},
	{"dm", .Define_Bytes, 0, 0},
	{"ds", .Define_Space, 0, 0},
	{"dw", .Define_Words, 0, 0},
	{"ei", .Simple, 0xfb, 0},
	{"else", .Else, 0, 0},
	{"endif", .End_If, 0, 0},
	{"ex", .Exchange, 0, 0},
	{"exx", .Simple, 0xd9, 0},
	{"halt", .Simple, 0x76, 0},
	{"im", .Interrupt_Mode, 0x46, 0},
	{"in", .In, 0x40, 0xdb},
	{"inc", .Increment, 0x04, 0x03},
	{"ind", .Simple_Extended, 0xaa, 0},
	{"indr", .Simple_Extended, 0xba, 0},
	{"ini", .Simple_Extended, 0xa2, 0},
	{"inir", .Simple_Extended, 0xb2, 0},
	{"jp", .Jump, 0xc3, 0xc2},
	{"jr", .Jump_Near, 0x18, 0},
	{"ld", .Load, 0, 0},
	{"ldd", .Simple_Extended, 0xa8, 0},
	{"lddr", .Simple_Extended, 0xb8, 0},
	{"ldi", .Simple_Extended, 0xa0, 0},
	{"ldir", .Simple_Extended, 0xb0, 0},
	{"neg", .Simple_Extended, 0x44, 0},
	{"nop", .Simple, 0x00, 0},
	{"or", .Arithmetic, 0xb0, 0},
	{"otdr", .Simple_Extended, 0xbb, 0},
	{"otir", .Simple_Extended, 0xb3, 0},
	{"out", .Out, 0x41, 0xd3},
	{"outd", .Simple_Extended, 0xab, 0},
	{"outi", .Simple_Extended, 0xa3, 0},
	{"pop", .Stack, 0xc1, 0},
	{"push", .Stack, 0xc5, 0},
	{"res", .Bit, 0x80, 0},
	{"ret", .Return, 0xc9, 0xc0},
	{"reti", .Simple_Extended, 0x4d, 0},
	{"retn", .Simple_Extended, 0x45, 0},
	{"rl", .Rotate, 0x10, 0},
	{"rla", .Simple, 0x17, 0},
	{"rlc", .Rotate, 0x00, 0},
	{"rlca", .Simple, 0x07, 0},
	{"rld", .Simple_Extended, 0x6f, 0},
	{"rr", .Rotate, 0x18, 0},
	{"rra", .Simple, 0x1f, 0},
	{"rrc", .Rotate, 0x08, 0},
	{"rrca", .Simple, 0x0f, 0},
	{"rrd", .Simple_Extended, 0x67, 0},
	{"rst", .Restart, 0xc7, 0},
	{"sbc", .Add_With_Carry, 0x98, 0x42},
	{"scf", .Simple, 0x37, 0},
	{"seek", .Seek, 0, 0},
	{"set", .Bit, 0xc0, 0},
	{"sla", .Rotate, 0x20, 0},
	{"sli", .Rotate, 0x30, 0},
	{"sll", .Rotate, 0x30, 0},
	{"sra", .Rotate, 0x28, 0},
	{"srl", .Rotate, 0x38, 0},
	{"sub", .Arithmetic_Accumulator, 0x90, 0},
	{"xor", .Arithmetic, 0xa8, 0},
}

@(private = "file")
fail :: proc "contextless" (a: ^Assembler, message: cstring) {
	a.has_failed = true
	z80_log_error(message)
}

@(private = "file")
skip_space :: proc "contextless" (a: ^Assembler) {
	a.text = z80_skip_space(a.text)
}

@(private = "file")
write_byte :: proc "contextless" (a: ^Assembler, value: u8) {
	value := value
	if !util.rz_strbuf_append_n(a.output, &value, 1) {
		a.has_failed = true
	}
}

// Skip an expression, which is computed later, and return it.
@(private = "file")
take_expression :: proc "contextless" (a: ^Assembler, delimiter: u8) -> Expression {
	expression := Expression{a.text, delimiter}
	value: Z80_Value
	value, a.text = z80_evaluate(a.text, delimiter, a.address, false)
	a.has_failed |= value.is_too_deep
	return expression
}

// Compute an expression. The value has to be in the range.
@(private = "file")
evaluate :: proc "contextless" (a: ^Assembler, expression: Expression, low, high: i32) -> i32 {
	value, _ := z80_evaluate(expression.text, expression.delimiter, a.address, true)
	if !value.is_valid {
		// Without a message, because this is the normal case for a label that is
		// only defined in one of the following lines.
		a.has_failed = true
		return 0
	}
	if value.number < low || value.number > high {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: z80: %d is not between %d and %d\n",
			value.number,
			low,
			high,
		)
		a.has_failed = true
		return 0
	}
	return value.number
}

@(private = "file")
evaluate_byte :: proc "contextless" (a: ^Assembler, expression: Expression) -> u8 {
	return u8(evaluate(a, expression, i32(min(i8)), i32(max(u8))))
}

@(private = "file")
write_word :: proc "contextless" (a: ^Assembler, expression: Expression) {
	value := evaluate(a, expression, i32(min(i16)), i32(max(u16)))
	write_byte(a, u8(value))
	write_byte(a, u8(value >> 8))
}

// Write a byte of the opcode. The first one gets the prefix for the index register
// in front of it and the distance from this register behind it.
@(private = "file")
write_opcode :: proc "contextless" (a: ^Assembler, opcode: u8) {
	if a.prefix != 0 {
		write_byte(a, a.prefix)
		a.prefix = 0
	}
	write_byte(a, opcode)
	if displacement, ok := a.displacement.?; ok {
		write_byte(a, evaluate_byte(a, displacement))
		a.displacement = nil
	}
}

@(private = "file")
write_extended :: proc "contextless" (a: ^Assembler, opcode: u8) {
	write_opcode(a, Z80_PREFIX_EXTENDED)
	write_opcode(a, opcode)
}

@(private = "file")
expect_comma :: proc "contextless" (a: ^Assembler) {
	skip_space(a)
	if z80_peek(a.text) != ',' {
		a.has_failed = true
		z80_log_error("assembler: z80: `,' expected. Remainder of line: %s\n", a.text)
		return
	}
	a.text = z80_skip_space(a.text[1:])
}

// Compare the text with a pattern. Returns what is behind it, and the expression
// if there is one in the pattern.
@(private = "file")
match_pattern :: proc "contextless" (
	a: ^Assembler,
	pattern: string,
) -> (
	rest: string,
	expression: Expression,
	ok: bool,
) {
	saved := a.text
	defer a.text = saved
	has_expression := false
	for i in 0 ..< len(pattern) {
		next := z80_peek(a.text)
		switch character := pattern[i]; character {
		case ' ':
			skip_space(a)
		case '*':
			expression = take_expression(a, z80_peek(pattern, i + 1))
			has_expression = true
		case '+':
			delimiter := z80_peek(pattern, i + 1)
			if next == '+' || next == '-' {
				expression = take_expression(a, delimiter)
			} else {
				expression = {"0)", delimiter} // [ix] is [ix + 0].
			}
		case:
			if next == 0 || z80_to_lower(next) != character {
				return
			}
			a.text = a.text[1:]
		}
	}
	// A name must not go on.
	if z80_is_alphanumeric(pattern[len(pattern) - 1]) && z80_is_alphanumeric(z80_peek(a.text)) {
		return
	}
	if has_expression {
		skip_space(a)
		if len(a.text) > 0 && a.text[0] != ',' {
			return
		}
	}
	return a.text, expression, true
}

@(private = "file")
Match :: struct {
	using operand: Operand,
	expression:    Expression,
}

// Read the first of the operands that fits, without using it. It is an error if
// there is none at the end of the line and one is required.
@(private = "file")
read_operand :: proc "contextless" (
	a: ^Assembler,
	is_required: bool,
	groups: ..[]Operand,
) -> (
	match: Match,
	ok: bool,
) {
	skip_space(a)
	if len(a.text) == 0 {
		if is_required {
			z80_log_error("assembler: z80: unexpected end of line\n")
		}
		return
	}
	if a.matches > 1 {
		expect_comma(a)
	}
	for group in groups {
		for &operand in group {
			if rest, expression, fits := match_pattern(a, operand.pattern); fits {
				a.text = rest
				a.matches += 1
				return {operand, expression}, true
			}
		}
	}
	return
}

// Remember what the operand needs in addition to the opcode.
@(private = "file")
use_operand :: proc "contextless" (a: ^Assembler, match: ^Match) {
	if match.prefix != 0 {
		a.prefix = match.prefix
	}
	#partial switch match.kind {
	case .Register:
		if len(match.expression.text) > 0 {
			a.displacement = match.expression
		}
	case .Immediate:
		a.byte = match.expression
	case .Address:
		a.word = match.expression
	}
}

@(private = "file")
take_operand :: proc "contextless" (
	a: ^Assembler,
	is_required: bool,
	groups: ..[]Operand,
) -> (
	match: Match,
	ok: bool,
) {
	match, ok = read_operand(a, is_required, ..groups)
	if ok {
		use_operand(a, &match)
	}
	return
}

@(private = "file")
has_argument :: proc "contextless" (a: ^Assembler) -> bool {
	return z80_peek(z80_skip_space(a.text)) == ','
}

@(private = "file")
write_arithmetic :: proc "contextless" (a: ^Assembler, opcode: u8, operand: ^Match) {
	write_opcode(a, opcode + operand.number + (ARITHMETIC_IMMEDIATE if operand.kind == .Immediate else 0))
}

// Write the arithmetic instruction with the operand, or with the next one if the
// first one is the accumulator.
@(private = "file")
assemble_accumulator :: proc "contextless" (a: ^Assembler, opcode: u8, first: Match) {
	operand := first
	if has_argument(a) {
		if operand.kind != .Register || operand.number != REGISTER_A {
			z80_log_error("assembler: z80: parse error before: %s\n", a.text)
			return
		}
		ok: bool
		if operand, ok = take_operand(a, false, registers[:]); !ok {
			return
		}
	}
	write_arithmetic(a, opcode, &operand)
}

@(private = "file")
assemble_add :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	// The expression is the last one of the registers, so the pairs are first.
	operand, ok := take_operand(a, false, index_pairs[:], registers[:])
	if !ok {
		return
	}
	if operand.kind != .Pair {
		assemble_accumulator(a, mnemonic.opcode, operand)
		return
	}
	// Only the same index register can be added.
	same := index_pairs[0:1]
	switch a.prefix {
	case Z80_PREFIX_IX:
		same = index_pairs[1:2]
	case Z80_PREFIX_IY:
		same = index_pairs[2:3]
	}
	if pair, found := take_operand(a, true, other_pairs[:], same); found {
		write_opcode(a, mnemonic.second + 0x10 * pair.number)
	}
}

@(private = "file")
assemble_add_with_carry :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	target, ok := take_operand(a, true, accumulator_or_hl[:])
	if !ok {
		return
	}
	if target.kind == .Pair {
		if pair, found := take_operand(a, true, other_pairs[:], index_pairs[0:1]); found {
			write_extended(a, mnemonic.second + 0x10 * pair.number)
		}
		return
	}
	if operand, found := take_operand(a, false, registers[:]); found {
		write_arithmetic(a, mnemonic.opcode, &operand)
	}
}

@(private = "file")
assemble_increment :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	operand, ok := take_operand(a, true, index_pairs[:], other_pairs[:], registers[:len(registers) - 1])
	if !ok {
		return
	}
	if operand.kind == .Pair {
		write_opcode(a, mnemonic.second + 0x10 * operand.number)
	} else {
		write_opcode(a, mnemonic.opcode + 8 * operand.number)
	}
}

@(private = "file")
assemble_bit :: proc "contextless" (a: ^Assembler, opcode: u8) {
	skip_space(a)
	if len(a.text) == 0 {
		return
	}
	number := take_expression(a, ',')
	expect_comma(a)
	operand, ok := take_operand(a, true, bit_registers[:])
	if !ok {
		return
	}
	write_opcode(a, Z80_PREFIX_BITS)
	write_opcode(a, opcode + u8(evaluate(a, number, 0, 7)) << 3 + operand.number)
}

// Read the address at the end of a jump or a call.
@(private = "file")
take_address :: proc "contextless" (a: ^Assembler) {
	skip_space(a)
	if len(a.text) == 0 {
		a.has_failed = true
		return
	}
	a.word = take_expression(a, 0)
}

@(private = "file")
assemble_far_jump :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	if condition, ok := take_operand(a, false, conditions[:]); ok {
		write_opcode(a, mnemonic.second + 8 * condition.number)
		expect_comma(a)
	} else {
		write_opcode(a, mnemonic.opcode)
	}
	take_address(a)
}

// Write the distance from the next instruction to the target.
@(private = "file")
write_distance :: proc "contextless" (a: ^Assembler) {
	INSTRUCTION_SIZE :: 2
	take_address(a)
	target, ok := a.word.?
	a.word = nil
	if !ok {
		return
	}
	number := evaluate(a, target, min(i32), max(i32))
	if a.has_failed {
		return
	}
	distance := i32(u32(number) - (a.address + INSTRUCTION_SIZE))
	if distance < i32(min(i8)) || distance > i32(max(i8)) {
		fail(a, "assembler: z80: the target of the relative jump is too far away\n")
	}
	write_byte(a, u8(distance))
}

@(private = "file")
assemble_near_jump :: proc "contextless" (a: ^Assembler, opcode: u8) {
	opcode := opcode
	if condition, ok := take_operand(a, false, conditions[:NEAR_CONDITIONS]); ok {
		expect_comma(a)
		opcode += 8 * (condition.number + 1)
	}
	write_opcode(a, opcode)
	write_distance(a)
}

@(private = "file")
assemble_restart :: proc "contextless" (a: ^Assembler, opcode: u8) {
	skip_space(a)
	target := evaluate(a, {a.text, 0}, 0, RESTART_MAX)
	if target & 7 != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "assembler: z80: %d is not a multiple of 8\n", target)
		a.has_failed = true
	}
	write_opcode(a, opcode + u8(target))
	a.text = ""
}

@(private = "file")
assemble_exchange :: proc "contextless" (a: ^Assembler) {
	first, ok := take_operand(a, true, exchanged[:])
	if !ok {
		return
	}
	#partial switch first.kind {
	case .Pair:
		if _, found := take_operand(a, true, exchanged_hl[:]); found {
			write_opcode(a, 0xeb)
		}
	case .Accumulator_2:
		if _, found := take_operand(a, true, other_accumulator[:]); found {
			write_opcode(a, 0x08)
		}
	case:
		if _, found := take_operand(a, true, index_pairs[:]); found {
			write_opcode(a, 0xe3)
		}
	}
}

@(private = "file")
assemble_in :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	target, ok := take_operand(a, true, input_registers[:])
	if !ok {
		return
	}
	number := target.number
	switch {
	case target.kind == .Port:
		number = Z80_MEMORY
	case number == REGISTER_A:
		port, found := take_operand(a, true, port_numbers[:])
		if !found {
			return
		}
		if port.kind != .Port {
			write_opcode(a, mnemonic.second)
			return
		}
	case:
		if _, found := take_operand(a, true, ports[:]); !found {
			return
		}
	}
	write_extended(a, mnemonic.opcode + 8 * number)
}

@(private = "file")
assemble_out :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	port, ok := take_operand(a, true, port_numbers[:])
	if !ok {
		return
	}
	if port.kind == .Port {
		if source, found := take_operand(a, true, output_registers[:]); found {
			write_extended(a, mnemonic.opcode + 8 * source.number)
		}
		return
	}
	if _, found := take_operand(a, true, accumulator[:]); found {
		write_opcode(a, mnemonic.second)
	}
}

@(private = "file")
load_accumulator :: proc "contextless" (a: ^Assembler) {
	source, ok := take_operand(
		a,
		false,
		pair_memories[:],
		specials[:],
		registers[:len(registers) - 1],
		address_operand[:],
		registers[len(registers) - 1:],
	)
	if !ok {
		return
	}
	#partial switch source.kind {
	case .Pair_Memory:
		write_opcode(a, 0x0a + 0x10 * source.number)
	case .Special:
		write_extended(a, 0x57 + 8 * source.number)
	case .Address:
		write_opcode(a, 0x3a)
	case .Immediate:
		write_opcode(a, 0x3e)
	case:
		write_opcode(a, 0x78 + source.number)
	}
}

// Load one of b, c, d, e, h, l and the halves of ix and iy. These have the
// numbers of h and l and cannot be used together with them or with a place in the
// memory that needs the prefix.
@(private = "file")
load_register :: proc "contextless" (a: ^Assembler, target: u8) {
	source, ok := read_operand(a, false, registers[:])
	if !ok {
		return
	}
	is_allowed := true
	uses_hl := source.number == REGISTER_H || source.number == REGISTER_L || source.number == Z80_MEMORY
	switch {
	case source.kind == .Immediate:
	case source.prefix != 0 && source.number != Z80_MEMORY:
		if a.prefix != 0 {
			is_allowed = a.prefix == source.prefix
		} else {
			is_allowed = target != REGISTER_H && target != REGISTER_L
		}
	case uses_hl:
		is_allowed = a.prefix == 0
	}
	if !is_allowed {
		fail(a, "assembler: z80: illegal use of index registers\n")
		return
	}
	use_operand(a, &source)
	if source.kind == .Immediate {
		write_opcode(a, 0x06 + 8 * target)
	} else {
		write_opcode(a, 0x40 + 8 * target + source.number)
	}
}

@(private = "file")
load_memory :: proc "contextless" (a: ^Assembler) {
	source, ok := read_operand(a, false, registers[4:10], accumulator[:], registers[len(registers) - 1:])
	if !ok {
		return
	}
	use_operand(a, &source)
	write_opcode(a, 0x36 if source.kind == .Immediate else 0x70 + source.number)
}

@(private = "file")
store_word :: proc "contextless" (a: ^Assembler) {
	source, ok := take_operand(a, true, other_pairs[:], index_pairs[:], accumulator[:])
	if !ok {
		return
	}
	switch {
	case source.kind == .Register:
		write_opcode(a, 0x32)
	case source.number == PAIR_HL:
		write_opcode(a, 0x22)
	case:
		write_extended(a, 0x43 + 0x10 * source.number)
	}
}

@(private = "file")
load_pair :: proc "contextless" (a: ^Assembler, target: u8) {
	source: Match
	ok: bool
	if target == PAIR_SP {
		source, ok = read_operand(a, false, index_pairs[:], words[:])
	} else {
		source, ok = read_operand(a, false, words[:])
	}
	if !ok {
		a.has_failed = true
		if target != PAIR_SP && len(a.text) > 0 {
			// Something follows the number, whose own errors are reported too.
			source.expression = {a.text, 0}
		} else {
			return
		}
	}
	#partial switch source.kind {
	case .Pair:
		use_operand(a, &source)
		write_opcode(a, 0xf9)
		return
	case .Address:
		if target == PAIR_HL {
			write_opcode(a, 0x2a)
		} else {
			write_extended(a, 0x4b + 0x10 * target)
		}
	case:
		write_opcode(a, 0x01 + 0x10 * target)
	}
	a.word = source.expression
}

@(private = "file")
assemble_load :: proc "contextless" (a: ^Assembler) {
	target, ok := take_operand(
		a,
		true,
		index_pairs[:],
		other_pairs[:],
		registers[:len(registers) - 1],
		specials[:],
		pair_memories[:],
		address_operand[:],
	)
	if !ok {
		return
	}
	#partial switch target.kind {
	case .Pair_Memory:
		if _, found := take_operand(a, true, accumulator[:]); found {
			write_opcode(a, 0x02 + 0x10 * target.number)
		}
	case .Special:
		if _, found := take_operand(a, true, accumulator[:]); found {
			write_extended(a, 0x47 + 8 * target.number)
		}
	case .Address:
		store_word(a)
	case .Pair:
		load_pair(a, target.number)
	case:
		switch target.number {
		case REGISTER_A:
			load_accumulator(a)
		case Z80_MEMORY:
			load_memory(a)
		case:
			load_register(a, target.number)
		}
	}
}

@(private = "file")
define_string :: proc "contextless" (a: ^Assembler) {
	quote := a.text[0]
	a.text = a.text[1:]
	for z80_peek(a.text) != quote {
		if len(a.text) == 0 {
			fail(a, "assembler: z80: end of line in quoted string\n")
			return
		}
		character, error := z80_read_character(&a.text)
		if error != nil {
			z80_log_error(error)
		}
		write_byte(a, character)
	}
	a.text = a.text[1:]
}

@(private = "file")
define_bytes :: proc "contextless" (a: ^Assembler) {
	skip_space(a)
	for {
		first := z80_peek(a.text)
		if first == '"' || first == '\'' {
			define_string(a)
		} else {
			value := evaluate_byte(a, {a.text, ','})
			write_byte(a, value)
			take_expression(a, ',')
		}
		skip_space(a)
		if z80_peek(a.text) != ',' {
			break
		}
		a.text = a.text[1:]
	}
	if len(a.text) > 0 {
		a.has_failed = true
	}
}

@(private = "file")
define_words :: proc "contextless" (a: ^Assembler) {
	skip_space(a)
	if len(a.text) == 0 {
		z80_log_error("assembler: z80: No data for word definition\n")
		return
	}
	for {
		write_word(a, take_expression(a, ','))
		skip_space(a)
		if z80_peek(a.text) != ',' {
			return
		}
		a.text = z80_skip_space(a.text[1:])
		if len(a.text) == 0 {
			fail(a, "assembler: z80: Missing expression in defw\n")
			return
		}
	}
}

// The number of bytes and optionally their value
@(private = "file")
define_space :: proc "contextless" (a: ^Assembler) {
	skip_space(a)
	count := evaluate(a, {a.text, ','}, 0, i32(max(u16)))
	take_expression(a, ',')
	skip_space(a)
	value: u8
	if len(a.text) > 0 {
		expect_comma(a)
		value = evaluate_byte(a, {a.text, 0})
		take_expression(a, 0)
	}
	for _ in 0 ..< count {
		write_byte(a, value)
	}
}

// Skip a label, which ends at the first colon of the first word.
@(private = "file")
skip_label :: proc "contextless" (a: ^Assembler) {
	for i in 0 ..< len(a.text) {
		switch a.text[i] {
		case ' ', '\t', ';':
			return
		case ':':
			if i == 0 {
				z80_log_error("assembler: z80: `:' found without a label\n")
				return
			}
			a.text = z80_skip_space(a.text[i + 1:])
			return
		}
	}
}

@(private = "file")
take_mnemonic :: proc "contextless" (a: ^Assembler) -> ^Mnemonic {
	length := 0
	for z80_is_alphanumeric(z80_peek(a.text, length)) {
		length += 1
	}
	names: for &mnemonic in mnemonics {
		if len(mnemonic.name) != length {
			continue
		}
		for i in 0 ..< length {
			if z80_to_lower(a.text[i]) != mnemonic.name[i] {
				continue names
			}
		}
		a.text = a.text[length:]
		a.matches = 1
		return &mnemonic
	}
	return nil
}

@(private = "file")
assemble_mnemonic :: proc "contextless" (a: ^Assembler, mnemonic: ^Mnemonic) {
	opcode := mnemonic.opcode
	switch mnemonic.operation {
	case .Simple:
		write_opcode(a, opcode)
	case .Simple_Extended:
		write_extended(a, opcode)
	case .Arithmetic:
		if operand, ok := take_operand(a, false, registers[:]); ok {
			write_arithmetic(a, opcode, &operand)
		}
	case .Arithmetic_Accumulator:
		if operand, ok := take_operand(a, false, registers[:]); ok {
			assemble_accumulator(a, opcode, operand)
		}
	case .Add:
		assemble_add(a, mnemonic)
	case .Add_With_Carry:
		assemble_add_with_carry(a, mnemonic)
	case .Increment:
		assemble_increment(a, mnemonic)
	case .Rotate:
		if operand, ok := take_operand(a, true, bit_registers[:]); ok {
			write_opcode(a, Z80_PREFIX_BITS)
			write_opcode(a, opcode + operand.number)
		}
	case .Bit:
		assemble_bit(a, opcode)
	case .Stack:
		if pair, ok := take_operand(a, true, stack_pairs[:]); ok {
			write_opcode(a, opcode + 0x10 * pair.number)
		}
	case .Call:
		assemble_far_jump(a, mnemonic)
	case .Jump:
		if _, ok := take_operand(a, false, jump_memories[:]); ok {
			write_opcode(a, 0xe9)
		} else {
			assemble_far_jump(a, mnemonic)
		}
	case .Jump_Near:
		assemble_near_jump(a, opcode)
	case .Decrement_Jump:
		write_opcode(a, opcode)
		write_distance(a)
	case .Restart:
		assemble_restart(a, opcode)
	case .Return:
		if condition, ok := take_operand(a, false, conditions[:]); ok {
			write_opcode(a, mnemonic.second + 8 * condition.number)
		} else {
			write_opcode(a, opcode)
		}
	case .Exchange:
		assemble_exchange(a)
	case .Interrupt_Mode:
		if mode, ok := take_operand(a, true, interrupt_modes[:]); ok {
			write_extended(a, opcode + 8 * mode.number)
		}
	case .In:
		assemble_in(a, mnemonic)
	case .Out:
		assemble_out(a, mnemonic)
	case .Load:
		assemble_load(a)
	case .Define_Bytes:
		define_bytes(a)
	case .Define_Words:
		define_words(a)
	case .Define_Space:
		define_space(a)
	case .Else:
		z80_log_error("assembler: z80: else without if\n")
	case .End_If:
		z80_log_error("assembler: z80: endif without if\n")
	case .Seek:
		z80_log_error("assembler: z80: seek error\n")
	}
}

// The disassembler writes [hl] instead of (hl), and a line can end anywhere.
@(private = "file")
normalize :: proc "contextless" (text: []u8) {
	quote: u8 = 0
	for &character in text {
		if character == '\n' || character == '\r' {
			character = ' '
		} else if quote != 0 {
			quote = 0 if character == quote else quote
		} else {
			switch character {
			case '"', '\'':
				quote = character
			case '[':
				character = '('
			case ']':
				character = ')'
			}
		}
	}
}

// Assemble one instruction or definition at the address to the empty buffer.
// Returns the number of bytes, or 0 if this is not possible.
z80_assemble :: proc "contextless" (output: ^util.String_Buffer, line: cstring, address: u32) -> int {
	copy := util.rz_str_dup(line)
	if copy == nil {
		return 0
	}
	defer util.free(rawptr(copy))
	normalize(transmute([]u8)string(copy))

	a := Assembler {
		text    = z80_skip_space(string(copy)),
		output  = output,
		address = address,
	}
	skip_label(&a)
	if mnemonic := take_mnemonic(&a); mnemonic != nil {
		assemble_mnemonic(&a, mnemonic)
	}
	if !util.rz_strbuf_is_empty(output) {
		if word, ok := a.word.?; ok {
			write_word(&a, word)
		} else if byte, found := a.byte.?; found {
			write_byte(&a, evaluate_byte(&a, byte))
		}
		if !a.has_failed && len(z80_skip_space(a.text)) > 0 {
			a.has_failed = true
			z80_log_error("assembler: z80: junk at the end of the line: %s\n", a.text)
		}
	}
	if a.has_failed {
		util.rz_strbuf_set(output, "")
	}
	return int(util.rz_strbuf_length(output))
}
