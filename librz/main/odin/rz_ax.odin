// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-ax: options, input from stdin and the evaluation of expressions.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

// The conversions come first, in the order of their precedence: if several are
// selected, only the first one is used.
@(private = "file")
Ax_Option :: enum {
	Hex_To_Raw,
	Raw_To_Hex,
	Bits_To_Text,
	Djb2,
	Keep_Base,
	Keep_Fraction,
	Hex_Pairs,
	Text_To_Bits,
	Set_Bits,
	Signed_Word,
	Escaped_Bytes,
	Units,
	Unix_Time,
	Dos_Time,
	Windows_Time,
	Base64_Encode,
	Base64_Decode,
	Code_To_Hex,
	All_Formats,
	Bits_To_Hex,
	C_Array,
	Octal_To_Text,
	Ip_Address,
	// Modifiers of the output.
	Swap_Endian,
	Decimal,
}

@(private = "file")
Ax_Options :: bit_set[Ax_Option]

// The operand is all of stdin, newlines included, instead of one expression per line.
@(private = "file")
RAW_INPUT_OPTIONS :: Ax_Options {
	.Raw_To_Hex,
	.Base64_Encode,
	.Base64_Decode,
	.Djb2,
	.C_Array,
	.Text_To_Bits,
	.Code_To_Hex,
}

@(private = "file")
Ax_State :: struct {
	num:     ^util.Num,
	options: Ax_Options,
	// The base of "=N", which replaces the one that depends on the expression.
	forced:  Ax_Format,
}

@(private = "file")
STDIN_CAPACITY :: 354096

@(private = "file")
option_of_letter :: proc "contextless" (letter: u8) -> (option: Ax_Option, ok: bool) {
	switch letter {
	case 'b':
		return .Bits_To_Text, true
	case 'B':
		return .Text_To_Bits, true
	case 'd':
		return .Decimal, true
	case 'D':
		return .Base64_Decode, true
	case 'e':
		return .Swap_Endian, true
	case 'E':
		return .Base64_Encode, true
	case 'f':
		return .Keep_Fraction, true
	case 'F':
		return .Code_To_Hex, true
	case 'i':
		return .C_Array, true
	case 'I':
		return .Ip_Address, true
	case 'k':
		return .Keep_Base, true
	case 'L':
		return .Bits_To_Hex, true
	case 'm':
		return .Dos_Time, true
	case 'n':
		return .Hex_Pairs, true
	case 'N':
		return .Escaped_Bytes, true
	case 'o':
		return .Octal_To_Text, true
	case 'p':
		return .Set_Bits, true
	case 'r':
		return .All_Formats, true
	case 's':
		return .Hex_To_Raw, true
	case 'S':
		return .Raw_To_Hex, true
	case 't':
		return .Unix_Time, true
	case 'u':
		return .Units, true
	case 'w':
		return .Signed_Word, true
	case 'W':
		return .Windows_Time, true
	case 'x':
		return .Djb2, true
	}
	return
}

// Converts the lines of text, up to one which is "q". Newlines are dropped: with one
// at its end, `0xff` would be a compound expression instead of a literal, and be
// printed in the wrong base. Returns whether to read on.
@(private = "file")
convert_input :: proc "contextless" (state: ^Ax_State, text: [^]u8, length: int) -> bool {
	if state.options & RAW_INPUT_OPTIONS != {} {
		process_argument(state, text, length, false)
		return true
	}
	line := text
	for uintptr(line) < uintptr(&text[length]) {
		newline := libc.strchr(cstring(line), '\n')
		if newline != nil {
			newline[0] = 0
		}
		if cstring(line) == "q" {
			return false
		}
		if line[0] != 0 {
			process_argument(state, line, len(cstring(line)), false)
		}
		if newline == nil {
			break
		}
		line = newline[1:]
	}
	return true
}

@(private = "file")
convert_stdin :: proc "contextless" (state: ^Ax_State) {
	buffer := ([^]u8)(util.calloc(1, STDIN_CAPACITY + 1))
	if buffer == nil {
		return
	}
	defer util.free(buffer)
	if .Code_To_Hex in state.options {
		// The conversion reads stdin on its own.
		convert_input(state, buffer, 1)
		return
	}
	// The result of a raw conversion must not depend on how much of a pipe one read
	// returns. A terminal still gets the result of each line.
	is_collected := state.options & RAW_INPUT_OPTIONS != {} && !posix.isatty(posix.STDIN_FILENO)
	length := 0
	for {
		count := int(posix.read(posix.STDIN_FILENO, buffer[length:], c.size_t(STDIN_CAPACITY - length)))
		if count < 1 {
			break
		}
		length += count
		buffer[length] = 0
		if length < STDIN_CAPACITY && (is_collected || buffer[length - 1] == 0) {
			// More may follow a NUL byte.
			continue
		}
		if input := cstring(buffer); !is_collected && (input == "q" || input == "q\n") {
			return
		}
		if !convert_input(state, buffer, length) {
			return
		}
		length = 0
	}
	if length > 0 {
		convert_input(state, buffer, length)
	}
}

// Takes the base of "=N" for the following expressions.
@(private = "file")
set_base :: proc "contextless" (state: ^Ax_State, base: cstring) {
	switch libc.atoi(base) {
	case 2:
		state.forced = .Binary
	case 3:
		state.forced = .Ternary
	case 8:
		state.forced = .Octal
	case 10:
		state.forced = .Decimal
	case 16:
		state.forced = .Hexadecimal
	case 0:
		state.forced = Ax_Format(i8(([^]u8)(base)[0]))
	case:
		// The following expressions must not be printed in another base.
		libc.fprintf(libc.stderr, "rz-ax: invalid output base '%s' (use =2, =3, =8, =10, or =16)\n", base)
		state.forced = .Invalid
	}
}

// Converts a negative number like "-5", "-0x5" or "-5f".
@(private = "file")
convert_negative :: proc "contextless" (state: ^Ax_State, options: Ax_Options, text: [^]u8) -> bool {
	format := Ax_Format.Decimal if options == {.Keep_Base} else Ax_Format.Hexadecimal
	if text[2] == 'x' {
		format = .Decimal
	} else if util.rz_str_endswith(cstring(text), "f") && ax_has_number_suffix(cstring(text)) {
		format = .Float_To_Bits
	}
	return ax_print_expression(state.num, cstring(text), format, state.forced, .Swap_Endian in options)
}

// The first byte of text is '-' and is_last tells that nothing follows, so that the
// operand comes from stdin. Options are switched, not set, and only kept if all
// letters are known.
@(private = "file")
process_options :: proc "contextless" (state: ^Ax_State, text: [^]u8, is_last: bool) -> bool {
	options := state.options
	rest := text
	for ; rest[1] != 0 && rest[1] != ' '; rest = rest[1:] {
		letter := rest[1]
		if option, ok := option_of_letter(letter); ok {
			options ~= {option}
			continue
		}
		switch letter {
		case 'l':
		// Has no effect.
		case 'H':
			ax_print_help(true)
			return true
		case 'a':
			libc.printf("%s", util.rz_get_ascii_table())
			return true
		case 'v':
			print_tool_version("rz-ax")
			return true
		case '0' ..= '9':
			return convert_negative(state, options, rest)
		case:
			ax_print_help(false)
			return true
		}
	}
	state.options = options
	if is_last {
		convert_stdin(state)
	}
	return true
}

// Prints text as the selected conversion. If none is, returns false for is_selected
// and leaves text to be evaluated.
@(private = "file")
convert_selected :: proc "contextless" (
	state: ^Ax_State,
	text: [^]u8,
	length: int,
) -> (
	is_selected, ok: bool,
) {
	expression := cstring(text)
	num := state.num
	for option in Ax_Option {
		if option not_in state.options {
			continue
		}
		is_selected, ok = true, true
		switch option {
		case .Hex_To_Raw:
			ax_print_raw(expression)
		case .Raw_To_Hex:
			ax_print_hex(text[:length])
		case .Bits_To_Text:
			ax_print_bits_as_text(expression)
		case .Djb2:
			libc.printf("0x%x\n", c.uint(util.rz_str_djb2_hash(expression)))
		case .Hex_Pairs:
			ok = ax_print_hex_pairs(num, expression)
		case .Text_To_Bits:
			ax_print_bits(text[:length])
		case .Set_Bits:
			ok = ax_print_set_bits(num, expression)
		case .Signed_Word:
			ok = ax_print_signed_word(num, expression)
		case .Escaped_Bytes:
			ok = ax_print_escaped_bytes(num, expression)
		case .Units:
			ok = ax_print_units(num, expression)
		case .Unix_Time:
			ok = ax_print_time(num, text, .Unix)
		case .Dos_Time:
			ok = ax_print_time(num, text, .Dos)
		case .Windows_Time:
			ok = ax_print_time(num, text, .Windows)
		case .Base64_Encode:
			ax_print_base64(text[:length])
		case .Base64_Decode:
			ax_print_decoded_base64(expression)
		case .Code_To_Hex:
			ax_print_code_from_stdin()
			ok = false
		case .All_Formats:
			ok = ax_print_all_formats(num, expression)
		case .Bits_To_Hex:
			ax_print_bits_as_hex(expression)
		case .C_Array:
			ax_print_c_array(text[:length])
		case .Octal_To_Text:
			ok = ax_print_octal_as_text(num, expression)
		case .Ip_Address:
			ok = ax_print_ip_address(num, expression)
		case .Keep_Base, .Keep_Fraction, .Swap_Endian, .Decimal:
			is_selected = false
		}
		return
	}
	return
}

@(private = "file")
is_digit :: proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

// Whether text is a prefix like "0x" with digits of its base only.
@(private = "file")
is_literal_with_prefix :: proc "contextless" (text: cstring) -> bool {
	prefix_length: c.size_t
	base: u32 = 10
	if util.rz_num_base_prefix(text, &base, &prefix_length) == .None {
		return false
	}
	digits := string(text)[prefix_length:]
	for i in 0 ..< len(digits) {
		value: u8
		if util.rz_hex_to_byte(&value, digits[i]) || u32(value) >= base {
			return false
		}
	}
	return len(digits) > 0
}

// Chooses the format of the output by the prefix or suffix of the expression, which is
// changed to one that the evaluation knows. Returns the start of the expression, or nil
// after an error.
@(private = "file")
choose_format :: proc "contextless" (
	text: [^]u8,
	options: Ax_Options,
) -> (
	expression: [^]u8,
	format: Ax_Format,
) {
	expression = text
	format = .Decimal if .Decimal in options else .Hexadecimal
	if options & {.Keep_Base, .Keep_Fraction} != {} {
		format = .Decimal if .Keep_Base in options else .Fraction
	}
	name := cstring(text)
	has_suffix :: proc "contextless" (name, suffix: cstring) -> bool {
		return is_digit(([^]u8)(name)[0]) && util.rz_str_endswith(name, suffix) && ax_has_number_suffix(name)
	}
	switch {
	case is_literal_with_prefix(name):
		// A literal shows the value in the other base. The result of a compound
		// expression is always hexadecimal, so that scripts can rely on it.
		format = .Hexadecimal if .Keep_Base in options else .Decimal
	case text[0] == 'b' || text[0] == 't':
		format = .Binary if text[0] == 'b' else .Ternary
		if text[1] == 0 {
			libc.fprintf(libc.stderr, "rz-ax: missing value after '%s'\n", name)
			return nil, format
		}
		expression = text[1:]
	case text[0] != 0 && text[1] == 'x' && prefix_format(text[0]) != .None:
		format = prefix_format(text[0])
		text[0] = '0'
	case has_suffix(name, "d"):
		format = .Decimal
		text[len(name) - 1] = 'b'
	case has_suffix(name, "f"):
		format = .Float_To_Bits
	case has_suffix(name, "dt"):
		format = .Decimal
		length := len(name)
		text[length - 2] = 't'
		text[length - 1] = 0
	}
	return
}

// The format which a letter in place of the 0 in "0x" selects.
@(private = "file")
prefix_format :: proc "contextless" (letter: u8) -> Ax_Format {
	switch letter {
	case 'F':
		return .Bits_To_Float
	case 'B':
		return .Binary
	case 'T':
		return .Ternary
	case 'O':
		return .Octal
	}
	return .None
}

// Whether each part of text between spaces is an expression.
@(private = "file")
are_all_expressions :: proc "contextless" (num: ^util.Num, text: cstring) -> bool {
	copied := ([^]u8)(util.rz_str_dup(text))
	if copied == nil {
		return true
	}
	defer util.free(copied)
	for part := copied; part != nil; {
		space := libc.strchr(cstring(part), ' ')
		if space != nil {
			space[0] = 0
		}
		if part[0] != 0 {
			value: util.Num_Value
			message: cstring
			ok := util.rz_num_math_value(num, cstring(part), &value, &message)
			util.num_value_fini(&value)
			util.free(rawptr(message))
			if !ok {
				return false
			}
		}
		part = space[1:] if space != nil else nil
	}
	return true
}

// Spaces are part of an expression if all of text is one. Otherwise they separate
// expressions, but only if each of them is valid: the error of "1 + + 2" is more useful
// than one for each of its parts.
@(private = "file")
evaluate_argument :: proc "contextless" (state: ^Ax_State, text: [^]u8) -> bool {
	expression, format := choose_format(text, state.options)
	if expression == nil {
		return false
	}
	swap_endian := .Swap_Endian in state.options
	if libc.strchr(cstring(expression), ' ') != nil {
		value: util.Num_Value
		message: cstring
		is_whole := bool(util.rz_num_math_value(state.num, cstring(expression), &value, &message))
		util.num_value_fini(&value)
		defer util.free(rawptr(message))
		if is_whole {
			return ax_print_expression(state.num, cstring(expression), format, state.forced, swap_endian)
		}
		if !are_all_expressions(state.num, cstring(expression)) {
			libc.fprintf(
				libc.stderr,
				"rz-ax: %s\n",
				message if message != nil else cstring("evaluation failed"),
			)
			return false
		}
	}
	all_ok := true
	for part := expression; part != nil; {
		space := libc.strchr(cstring(part), ' ')
		if space != nil {
			space[0] = 0
		}
		if part[0] != 0 && !ax_print_expression(state.num, cstring(part), format, state.forced, swap_endian) {
			all_ok = false
		}
		part = space[1:] if space != nil else nil
	}
	return all_ok
}

// Handles an argument of the command line, for which input_length is 0, or input from
// stdin. That can have NUL bytes, and is never an option if the conversion is raw.
// Returns false after an error, which was printed.
@(private = "file")
process_argument :: proc "contextless" (
	state: ^Ax_State,
	text: [^]u8,
	input_length: int,
	is_last: bool,
) -> bool {
	is_raw := .Raw_To_Hex in state.options || input_length > 0 && state.options & RAW_INPUT_OPTIONS != {}
	if !is_raw {
		if text[0] == '=' {
			set_base(state, cstring(text[1:]))
			return true
		}
		if text[0] == '-' {
			return process_options(state, text, is_last)
		}
		if state.options == {} && text[0] != 0 && text[1] == 0 {
			switch text[0] {
			case 'h', '?':
				ax_print_help(false)
				return true
			case 'H':
				ax_print_help(true)
				return true
			}
		}
	}
	length := input_length if input_length > 0 else len(cstring(text))
	if is_selected, ok := convert_selected(state, text, length); is_selected {
		return ok
	}
	return evaluate_argument(state, text)
}

@(export)
rz_main_rz_ax :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	state := Ax_State {
		num = util.rz_num_new(nil, nil, nil),
	}
	defer util.rz_num_free(state.num)
	if argc == 1 {
		convert_stdin(&state)
		return 0
	}
	ok := true
	for i in 1 ..< argc {
		argument := ([^]u8)(util.rz_str_dup(argv[i]))
		util.rz_str_unescape(argument)
		if !process_argument(&state, argument, 0, i == argc - 1) {
			ok = false
		}
		util.free(argument)
	}
	return 0 if ok else 1
}
