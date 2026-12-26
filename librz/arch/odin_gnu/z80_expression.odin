// SPDX-FileCopyrightText: 2002-2009 Bas Wijnen <wijnen@debian.org>
// SPDX-FileCopyrightText: 2005 Jan Wilmans <jw@dds.nl>
// SPDX-License-Identifier: GPL-3.0-or-later

// The expressions of the assembler for the Z80. The operators are, with
// the ones that bind the least first:
//
//	expression ? expression : expression
//	|
//	^
//	&
//	== !=
//	>= <= > <
//	<< >>
//	+ - with two operands
//	* /
//	~ + - with one operand
//
// All numbers have 32 bits. There are no labels, so an expression with a name is
// not valid.
package rz_arch_gnu

import util "rz:util/odin"

// The limit for expressions in expressions, because each one needs a part of the
// stack
@(private = "file")
MAX_NESTING :: 200

@(private = "file")
MAX_BASE :: 36

@(private = "file")
SHIFT_LIMIT :: 31

// What is left to read is in text. An error does not stop it, so that the end of
// an expression is known even if it has no value.
@(private = "file")
Reader :: struct {
	text:        string,
	address:     u32, // Value of $
	depth:       int,
	is_valid:    bool,
	is_enclosed: bool, // Whether only parentheses were read up to now
	is_too_deep: bool,
	reports:     bool,
}

Z80_Value :: struct {
	number:      i32,
	is_valid:    bool,
	is_too_deep: bool,
}

z80_log_error :: proc "contextless" (format: cstring, text: string = "", location := #caller_location) {
	// The rest of a line always has a zero at its end.
	rest := cstring(raw_data(text)) if len(text) > 0 else ""
	util.rz_log(#procedure, #file, u32(location.line), .Error, nil, format, rest)
}

// The character at the offset, or 0 behind the end
z80_peek :: #force_inline proc "contextless" (text: string, offset := 0) -> u8 {
	return text[offset] if offset < len(text) else 0
}

z80_is_alphanumeric :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z':
		return true
	}
	return false
}

z80_to_lower :: proc "contextless" (character: u8) -> u8 {
	return character + ('a' - 'A') if character >= 'A' && character <= 'Z' else character
}

// Skip spaces, and everything if a comment follows.
z80_skip_space :: proc "contextless" (text: string) -> string {
	for i in 0 ..< len(text) {
		switch text[i] {
		case ' ', '\t' ..= '\r':
		case ';':
			return ""
		case:
			return text[i:]
		}
	}
	return ""
}

@(private = "file")
skip :: proc "contextless" (reader: ^Reader, count := 0) {
	reader.text = z80_skip_space(reader.text[min(count, len(reader.text)):])
}

@(private = "file")
digit_value :: proc "contextless" (character: u8) -> u32 {
	switch character {
	case '0' ..= '9':
		return u32(character - '0')
	case 'a' ..= 'z':
		return u32(character - 'a') + 10
	case 'A' ..= 'Z':
		return u32(character - 'A') + 10
	}
	return MAX_BASE
}

// Returns the number and how many digits it has.
@(private = "file")
scan_number :: proc "contextless" (text: string, base: u32) -> (number: u32, count: int) {
	for count < len(text) {
		digit := digit_value(text[count])
		if digit >= base {
			break
		}
		number = number * base + digit
		count += 1
	}
	return
}

@(private = "file")
read_number :: proc "contextless" (reader: ^Reader, base: u32) -> u32 {
	skip(reader)
	number, count := scan_number(reader.text, base)
	if count == 0 {
		reader.is_valid = false
	}
	skip(reader, count)
	return number
}

// The base is given by its highest digit: @1 is base 2 and @f base 16.
@(private = "file")
read_number_with_base :: proc "contextless" (reader: ^Reader) -> u32 {
	reader.text = reader.text[1:]
	digit := digit_value(z80_peek(reader.text))
	if digit == 0 || digit == MAX_BASE {
		reader.is_valid = false
		return 0
	}
	reader.text = reader.text[1:]
	return read_number(reader, digit + 1)
}

// Whether the text has the prefix 0b and not the suffix of another base
@(private = "file")
is_prefixed_binary :: proc "contextless" (text: string) -> bool {
	if z80_peek(text) != '0' || z80_to_lower(z80_peek(text, 1)) != 'b' {
		return false
	}
	_, count := scan_number(text[2:], 2)
	return count > 0 && !z80_is_alphanumeric(z80_peek(text, 2 + count))
}

// A number that starts with a digit. The base is given by the prefix or by the
// suffix.
@(private = "file")
read_decimal :: proc "contextless" (reader: ^Reader) -> u32 {
	is_zero := reader.text[0] == '0'
	if is_zero && z80_to_lower(z80_peek(reader.text, 1)) == 'x' {
		reader.text = reader.text[2:]
		return read_number(reader, 16)
	}
	if is_prefixed_binary(reader.text) {
		reader.text = reader.text[2:]
		return read_number(reader, 2)
	}
	_, length := scan_number(reader.text, MAX_BASE)
	base: u32 = 8 if is_zero else 10
	has_suffix := true
	switch z80_to_lower(reader.text[length - 1]) {
	case 'h':
		base = 16
	case 'b':
		base = 2
	case 'o', 'q':
		base = 8
	case 'd':
		base = 10
	case:
		has_suffix = false
	}
	number, count := scan_number(reader.text, base)
	// A suffix can be a digit of its base.
	if count != length - int(has_suffix) {
		reader.is_valid = false
	}
	skip(reader, length)
	return number
}

@(private = "file")
is_octal :: proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '7'
}

// Read a character of a string, which can be written with a backslash. Returns
// the message for an error in error.
z80_read_character :: proc "contextless" (text: ^string) -> (character: u8, error: cstring) {
	if len(text) == 0 {
		return 0, "assembler: z80: unexpected end of line in string constant\n"
	}
	character = text[0]
	text^ = text[1:]
	if character != '\\' {
		return
	}
	character = z80_peek(text^)
	switch character {
	case 0:
		return 0, "assembler: z80: unexpected end of line after backslash in string constant\n"
	case '\'':
		return 0, "assembler: z80: empty literal character\n"
	case '0' ..= '7':
		// Three digits only if they fit into a byte
		limit := 3 if character <= '3' else 2
		value, count: u8
		for int(count) < limit && is_octal(z80_peek(text^, int(count))) {
			value = value * 8 + text^[count] - '0'
			count += 1
		}
		text^ = text[count:]
		return value, nil
	case 'n':
		character = '\n'
	case 'r':
		character = '\r'
	case 't':
		character = '\t'
	case 'a':
		character = '\a'
	}
	text^ = text[1:]
	return
}

@(private = "file")
read_quoted :: proc "contextless" (reader: ^Reader) -> (character: u32, ok: bool) {
	quote := reader.text[0]
	reader.text = reader.text[1:]
	value, error := z80_read_character(&reader.text)
	if error != nil {
		reader.is_valid = false
	}
	if z80_peek(reader.text) != quote {
		reader.is_valid = false
		return 0, false
	}
	reader.text = reader.text[1:]
	return u32(value), true
}

// Whether one more level is allowed. leave() has to follow if so.
@(private = "file")
enter :: proc "contextless" (reader: ^Reader) -> bool {
	if reader.depth >= MAX_NESTING {
		reader.is_too_deep = true
		reader.is_valid = false
		return false
	}
	reader.depth += 1
	return true
}

@(private = "file")
leave :: proc "contextless" (reader: ^Reader) {
	reader.depth -= 1
}

@(private = "file")
read_parentheses :: proc "contextless" (reader: ^Reader) -> (value: u32, ok: bool) {
	reader.text = reader.text[1:]
	was_enclosed := reader.is_enclosed
	if enter(reader) {
		value = u32(read_expression(reader, ')'))
		leave(reader)
	}
	reader.is_enclosed = was_enclosed
	if z80_peek(reader.text) != ')' {
		reader.is_valid = false
		return 0, false
	}
	reader.text = reader.text[1:]
	return value, true
}

@(private = "file")
read_value :: proc "contextless" (reader: ^Reader) -> i32 {
	// The operators in front of the value multiply it and add to it. The one next
	// to it is applied first.
	factor, summand: u32 = 1, 0
	skip(reader)
	operators: for {
		switch z80_peek(reader.text) {
		case '~': // -x - 1
			summand -= factor
			factor = -factor
		case '-':
			factor = -factor
		case '+':
		case:
			break operators
		}
		skip(reader, 1)
	}

	value: u32
	first := z80_peek(reader.text)
	if first != '(' {
		reader.is_enclosed = false
	}
	switch first {
	case '(':
		ok: bool
		if value, ok = read_parentheses(reader); !ok {
			return 0
		}
	case '0' ..= '9':
		value = read_decimal(reader)
	case '$':
		skip(reader, 1)
		number, count := scan_number(reader.text, 16)
		value = number if count > 0 else reader.address
		reader.text = reader.text[count:]
	case '%':
		reader.text = reader.text[1:]
		value = read_number(reader, 2)
	case '\'', '"':
		ok: bool
		if value, ok = read_quoted(reader); !ok {
			return 0
		}
	case '@':
		value = read_number_with_base(reader)
	case '?':
		// Whether the label exists that would follow. It is not read, so that this
		// is also the operator with three operands.
	case '&':
		reader.text = reader.text[1:]
		base: u32
		switch z80_to_lower(z80_peek(reader.text)) {
		case 'h':
			base = 16
		case 'o':
			base = 8
		case 'b':
			base = 2
		case:
			reader.is_valid = false
			return 0
		}
		reader.text = reader.text[1:]
		value = read_number(reader, base)
	case:
		reader.is_valid = false
	}
	return i32(factor * value + summand)
}

@(private = "file")
read_factor :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_value(reader)
	skip(reader)
	for {
		operator := z80_peek(reader.text)
		if operator != '*' && operator != '/' {
			return result
		}
		reader.is_enclosed = false
		reader.text = reader.text[1:]
		value := read_value(reader)
		if operator == '*' {
			result *= value
		} else if value == 0 {
			reader.is_valid = false
			if reader.reports {
				z80_log_error("assembler: z80: division by zero\n")
			}
			return -1
		} else {
			// The smallest number divided by -1 is itself.
			result = -result if value == -1 else result / value
		}
		skip(reader)
	}
}

@(private = "file")
read_term :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_factor(reader)
	skip(reader)
	for {
		operator := z80_peek(reader.text)
		if operator != '+' && operator != '-' {
			return result
		}
		reader.is_enclosed = false
		reader.text = reader.text[1:]
		value := read_factor(reader)
		result += value if operator == '+' else -value
		skip(reader)
	}
}

@(private = "file")
read_shift :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_term(reader)
	skip(reader)
	for {
		operator := z80_peek(reader.text)
		if operator != '<' && operator != '>' || z80_peek(reader.text, 1) != operator {
			return result
		}
		reader.is_enclosed = false
		reader.text = reader.text[2:]
		count := read_term(reader)
		is_possible := count >= 0 && count <= SHIFT_LIMIT
		if operator == '<' {
			result = i32(u32(result) << u32(count)) if is_possible else 0
		} else {
			result >>= u32(count) if is_possible else SHIFT_LIMIT
		}
		skip(reader)
	}
}

// The part behind a comparison, which is read from the right: a < b < c is
// a < (b < c)
@(private = "file")
read_right :: proc "contextless" (reader: ^Reader, length: int, read: proc "contextless" (reader: ^Reader) -> i32) -> i32 {
	reader.is_enclosed = false
	reader.text = reader.text[length:]
	if !enter(reader) {
		return 0
	}
	value := read(reader)
	leave(reader)
	return value
}

@(private = "file")
read_order :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_shift(reader)
	skip(reader)
	operator, second := z80_peek(reader.text), z80_peek(reader.text, 1)
	switch operator {
	case '<':
		if second == '=' {
			return i32(result <= read_right(reader, 2, read_order))
		}
		return i32(result < read_right(reader, 1, read_order))
	case '>':
		if second == '=' {
			return i32(result >= read_right(reader, 2, read_order))
		}
		return i32(result > read_right(reader, 1, read_order))
	}
	return result
}

@(private = "file")
read_equality :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_order(reader)
	skip(reader)
	operator, second := z80_peek(reader.text), z80_peek(reader.text, 1)
	if operator == '=' {
		return i32(result == read_right(reader, 2 if second == '=' else 1, read_equality))
	}
	if operator == '!' && second == '=' {
		return i32(result != read_right(reader, 2, read_equality))
	}
	return result
}

@(private = "file")
read_and :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_equality(reader)
	skip(reader)
	for z80_peek(reader.text) == '&' {
		reader.is_enclosed = false
		reader.text = reader.text[1:]
		result &= read_equality(reader)
		skip(reader)
	}
	return result
}

@(private = "file")
read_xor :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_and(reader)
	skip(reader)
	for z80_peek(reader.text) == '^' {
		reader.is_enclosed = false
		reader.text = reader.text[1:]
		result ~= read_and(reader)
		skip(reader)
	}
	return result
}

@(private = "file")
read_or :: proc "contextless" (reader: ^Reader) -> i32 {
	result := read_xor(reader)
	skip(reader)
	for z80_peek(reader.text) == '|' {
		reader.is_enclosed = false
		reader.text = reader.text[1:]
		result |= read_xor(reader)
		skip(reader)
	}
	return result
}

// Read up to the delimiter, which is 0 for the end of the line.
@(private = "file")
read_expression :: proc "contextless" (reader: ^Reader, delimiter: u8) -> i32 {
	if !enter(reader) {
		return 0
	}
	leave(reader)
	skip(reader)
	if len(reader.text) == 0 || reader.text[0] == delimiter {
		reader.is_valid = false
		return 0
	}
	result := read_or(reader)
	skip(reader)
	if z80_peek(reader.text) == '?' {
		reader.is_enclosed = false
		reader.text = reader.text[1:]
		reader.depth += 1
		first := read_expression(reader, ':')
		if len(reader.text) > 0 {
			reader.text = reader.text[1:]
		}
		second := read_expression(reader, delimiter)
		reader.depth -= 1
		result = first if result != 0 else second
	}
	skip(reader)
	if len(reader.text) > 0 && reader.text[0] != delimiter {
		reader.is_valid = false
	}
	return result
}

// Compute the expression at the start of text. Returns the text from the delimiter
// on, or where the expression stops to make sense.
z80_evaluate :: proc "contextless" (
	text: string,
	delimiter: u8,
	address: u32,
	reports: bool,
) -> (
	value: Z80_Value,
	rest: string,
) {
	reader := Reader {
		text        = text,
		address     = address,
		is_valid    = true,
		is_enclosed = true,
		reports     = reports,
	}
	number := read_expression(&reader, delimiter)
	if reports && reader.is_valid && reader.is_enclosed {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "assembler: z80: expression fully enclosed in parenthesis\n")
	}
	return {number, reader.is_valid, reader.is_too_deep}, reader.text
}
