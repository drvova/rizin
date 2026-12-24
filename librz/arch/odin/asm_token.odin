// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Splits the text of an instruction into tokens, which have a color each.
package rz_arch

import "base:intrinsics"
import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RzAsmParseParam.
Asm_Parse_Param :: struct {
	// Of regs.TYPE_COUNT elements. Used to look up the names of registers.
	reg_sets:    [^]regs.Register_Set,
	// Type of the instruction, which gives the color of the mnemonic.
	ana_op_type: u32,
}

// Mirrors RzAsmTokenPattern.
Asm_Token_Pattern :: struct {
	type:    util.Asm_Token_Type,
	pattern: cstring,
	// nil until the pattern is compiled
	regex:   rawptr,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Asm_Parse_Param) == 16)
	#assert(size_of(Asm_Token_Pattern) == 24)
}

@(private = "file")
Character_Class :: enum u8 {
	Letter,
	Hex_Digit,
	Operator,
	Separator,
	// Is a separator if the next character is the same one, or '=' for '<'
	Pair,
	Not_Ascii,
}

@(private = "file")
Character_Classes :: bit_set[Character_Class;u8]

@(private = "file")
ALPHANUMERIC :: Character_Classes{.Letter, .Hex_Digit}

@(private = "file", rodata)
character_classes := #partial [256]Character_Classes {
	'0' ..= '9' = {.Hex_Digit},
	'a' ..= 'f' = {.Letter, .Hex_Digit},
	'A' ..= 'F' = {.Letter, .Hex_Digit},
	'g' ..= 'z' = {.Letter},
	'G' ..= 'Z' = {.Letter},
	'+' = {.Operator},
	'-' = {.Operator},
	'/' = {.Operator},
	'>' = {.Operator},
	'*' = {.Operator},
	'%' = {.Operator},
	'&' = {.Operator},
	'!' = {.Operator},
	'<' = {.Operator, .Pair},
	'|' = {.Operator, .Pair},
	'=' = {.Operator, .Pair},
	'(' = {.Separator},
	')' = {.Separator},
	'[' = {.Separator},
	']' = {.Separator},
	'{' = {.Separator},
	'}' = {.Separator},
	',' = {.Separator},
	'.' = {.Separator},
	'#' = {.Separator},
	':' = {.Separator},
	' ' = {.Separator},
	0x80 ..= 0xff = {.Not_Ascii},
}

@(private = "file")
has_class :: #force_inline proc "contextless" (character: u8, classes: Character_Classes) -> bool {
	return character_classes[character] & classes != {}
}

@(private = "file")
is_separator_at :: #force_inline proc "contextless" (text: [^]u8, index: int) -> bool {
	character := text[index]
	classes := character_classes[character]
	if .Separator in classes {
		return true
	}
	return .Pair in classes && text[index + 1] == ('=' if character == '<' else character)
}

@(private = "file")
is_delimiter_at :: #force_inline proc "contextless" (text: [^]u8, index: int) -> bool {
	return has_class(text[index], {.Operator}) || is_separator_at(text, index)
}

@(private = "file")
is_hex_prefix_at :: #force_inline proc "contextless" (text: [^]u8, index: int) -> bool {
	return text[index] == '0' && text[index + 1] == 'x'
}

@(export)
rz_asm_token_string_new :: proc "c" (text: cstring) -> ^util.Asm_Token_String {
	tokens := (^util.Asm_Token_String)(util.calloc(1, size_of(util.Asm_Token_String)))
	if tokens == nil {
		return nil
	}
	tokens.tokens = util.rz_pvector_new(util.free)
	tokens.str = util.rz_strbuf_new(text)
	if tokens.tokens == nil || tokens.str == nil {
		rz_asm_token_string_free(tokens)
		return nil
	}
	return tokens
}

@(export)
rz_asm_token_string_free :: proc "c" (tokens: ^util.Asm_Token_String) {
	if tokens == nil {
		return
	}
	util.rz_strbuf_free(tokens.str)
	util.rz_pvector_free(tokens.tokens)
	util.free(tokens)
}

@(private = "file")
clone_token :: proc "c" (destination, source: rawptr) {
	(^rawptr)(destination)^ = util.rz_mem_dup((^rawptr)(source)^, size_of(util.Asm_Token))
}

// Copy tokens with the string and all tokens.
@(export)
rz_asm_token_string_clone :: proc "c" (tokens: ^util.Asm_Token_String) -> ^util.Asm_Token_String {
	if !util.precondition(tokens != nil) {
		return nil
	}
	clone := (^util.Asm_Token_String)(util.calloc(1, size_of(util.Asm_Token_String)))
	if clone == nil {
		return nil
	}
	clone.tokens = (^util.Pointer_Vector)(util.rz_vector_clonef(&tokens.tokens.v, clone_token))
	clone.str = util.rz_strbuf_new(cstring(util.rz_strbuf_get(tokens.str)))
	clone.op_type = tokens.op_type
	if clone.tokens == nil || clone.str == nil {
		rz_asm_token_string_free(clone)
		return nil
	}
	return clone
}

@(export)
rz_asm_token_pattern_free :: proc "c" (pointer: rawptr) {
	if pointer == nil {
		return
	}
	pattern := (^Asm_Token_Pattern)(pointer)
	util.free(rawptr(pattern.pattern))
	util.rz_regex_free(pattern.regex)
	util.free(pattern)
}

// number is only used if type is Number.
@(private = "file")
add_token :: proc "contextless" (
	tokens: ^util.Asm_Token_String,
	start, length: int,
	type: util.Asm_Token_Type,
	number: u64 = 0,
) {
	token: ^util.Asm_Token
	if util.precondition(length > 0) {
		token = (^util.Asm_Token)(util.malloc(size_of(util.Asm_Token)))
	}
	if token == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Failed to create token. Asm strings will be flawed.\n",
		)
		util.warn_if_reached()
		return
	}
	token^ = {
		start  = c.size_t(start),
		len    = c.size_t(length),
		type   = type,
		number = number if type == .Number else 0,
	}
	pointer := rawptr(token)
	util.rz_vector_push(&tokens.tokens.v, &pointer)
}

@(private = "file")
overlaps_with_token :: proc "contextless" (tokens: ^util.Asm_Token_String, start, end: c.size_t) -> bool {
	for element in util.pointers(tokens.tokens) {
		token := (^util.Asm_Token)(element)
		if start <= token.start + token.len - 1 && end >= token.start {
			return true
		}
	}
	return false
}

@(private = "file")
compare_tokens :: proc "c" (a, b, _: rawptr) -> c.int {
	start_a, start_b := (^util.Asm_Token)(a).start, (^util.Asm_Token)(b).start
	return c.int(start_a > start_b) - c.int(start_a < start_b)
}

@(private = "file")
token_type_name :: proc "contextless" (token: ^util.Asm_Token) -> cstring {
	if token == nil {
		return nil
	}
	switch token.type {
	case .Mnemonic:
		return "MNEMONIC"
	case .Operator:
		return "OPERATOR"
	case .Number:
		return "NUMBER"
	case .Register:
		return "REGISTER"
	case .Separator:
		return "SEPARATOR"
	case .Meta:
		return "META"
	case .Unknown:
	}
	return "UNKNOWN"
}

// Returns whether the sorted tokens cover the string without a gap or an
// overlap, and logs each one of these.
@(private = "file")
check_coverage :: proc "contextless" (tokens: ^util.Asm_Token_String) -> bool {
	elements := util.pointers(tokens.tokens)
	if len(elements) == 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "No tokens given.\n")
		return false
	}
	ok := true
	previous: ^util.Asm_Token
	position: c.int
	for element in elements {
		token := (^util.Asm_Token)(element)
		defer {
			position = c.int(token.start + token.len)
			previous = token
		}
		if c.size_t(position) == token.start {
			continue
		}
		ok = false
		start, end := u32(token.start), u32(token.start + token.len)
		previous_start, previous_end: u32
		if previous != nil {
			previous_start, previous_end = u32(previous.start), u32(previous.start + previous.len)
		}
		if c.size_t(position) > token.start {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"i = %d Token at %d:%d overlaps with token %d:%d\n",
				position,
				previous_start,
				previous_end,
				start,
				end,
			)
			continue
		}
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"i = %d, Part of asm string is not covered by a token. Empty range between token[%s] %d:%d and token[%s] %d:%d\n",
			position,
			token_type_name(previous),
			previous_start,
			previous_end,
			token_type_name(token),
			start,
			end,
		)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"This can happen if two token patterns match the same characters and overlap.\n",
		)
	}
	if !ok {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Parsing errors in asm str: %s\n",
			util.rz_strbuf_get(tokens.str),
		)
	}
	return ok
}

// Compile the regular expressions of all patterns which do not have one yet.
@(export)
rz_asm_compile_token_patterns :: proc "c" (patterns: ^util.Pointer_Vector) {
	if !util.precondition(patterns != nil) {
		return
	}
	for element in util.pointers(patterns) {
		pattern := (^Asm_Token_Pattern)(element)
		if pattern.regex != nil {
			continue
		}
		pattern.regex = util.rz_regex_new(pattern.pattern, util.REGEX_EXTENDED, 0, nil)
		if pattern.regex == nil {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Did not compile regex pattern %s.\n",
				pattern.pattern,
			)
			util.warn_if_reached()
		}
	}
}

// Split asm_string into tokens. The patterns, Asm_Token_Pattern, are in the
// order of their priority. Returns nil if there is text which none of them
// matches.
@(export)
rz_asm_tokenize_asm_regex :: proc "c" (
	asm_string: ^util.String_Buffer,
	patterns: ^util.Pointer_Vector,
) -> ^util.Asm_Token_String {
	if !util.precondition(asm_string != nil && patterns != nil) {
		return nil
	}
	text := util.rz_strbuf_get(asm_string)
	tokens := rz_asm_token_string_new(cstring(text))
	if tokens == nil {
		return nil
	}
	for element in util.pointers(patterns) {
		pattern := (^Asm_Token_Pattern)(element)
		if pattern == nil {
			rz_asm_token_string_free(tokens)
			return nil
		}
		if pattern.regex == nil {
			rz_asm_compile_token_patterns(patterns)
			if pattern.regex == nil {
				rz_asm_token_string_free(tokens)
				util.warn_if_reached()
				return nil
			}
		}
		matches := util.rz_regex_match_all(pattern.regex, cstring(text), util.REGEX_ZERO_TERMINATED, 0, 0)
		if matches == nil {
			continue
		}
		defer util.rz_pvector_free(matches)
		for groups in util.pointers(matches) {
			group := (^util.Pointer_Vector)(groups)
			if group.v.len == 0 {
				continue
			}
			match := (^util.Regex_Match)(util.pointers(group)[0])
			// A pattern which was matched before has a higher priority.
			if overlaps_with_token(tokens, match.start, match.start + match.length - 1) {
				continue
			}
			number: u64
			if has_class(text[match.start], {.Hex_Digit}) {
				number = util.sdb_atoi(cstring(text[match.start:]))
			}
			add_token(tokens, int(match.start), int(match.length), pattern.type, number)
		}
	}
	util.rz_pvector_sort(tokens.tokens, compare_tokens, nil)
	if !check_coverage(tokens) {
		rz_asm_token_string_free(tokens)
		return nil
	}
	return tokens
}

// These return the end of a token which starts at index and has at least one
// character of the type.

@(private = "file")
end_of_class :: #force_inline proc "contextless" (text: [^]u8, index: int, classes: Character_Classes) -> int {
	end := index + 1
	for has_class(text[end], classes) {
		end += 1
	}
	return end
}

@(private = "file")
end_of_number :: proc "contextless" (text: [^]u8, index: int) -> int {
	end := index
	for {
		end += 2 if is_hex_prefix_at(text, end) else 1
		if !has_class(text[end], {.Hex_Digit}) {
			return end
		}
	}
}

@(private = "file")
end_of_separator :: proc "contextless" (text: [^]u8, index: int) -> int {
	end := index + 1
	for is_separator_at(text, end) {
		end += 1
	}
	return end
}

@(private = "file")
is_register :: proc "contextless" (text: [^]u8, start, end: int, param: ^Asm_Parse_Param) -> bool {
	if param == nil || param.reg_sets == nil {
		return false
	}
	// The names of registers are short, but the text can be anything.
	buffer: [64]u8
	name := raw_data(buffer[:])
	length := end - start
	is_long := length >= len(buffer)
	if is_long {
		name = ([^]u8)(util.malloc(c.size_t(length) + 1))
		if name == nil {
			return false
		}
	}
	defer if is_long {
		util.free(name)
	}
	intrinsics.mem_copy_non_overlapping(name, text[start:], length)
	name[length] = 0
	for set in param.reg_sets[:regs.TYPE_COUNT] {
		if set.by_name == nil {
			continue
		}
		found: c.bool
		util.ht_sp_find(set.by_name, cstring(name), &found)
		if found {
			return true
		}
	}
	return false
}

// Split a register, a number or an identifier. Returns its end.
@(private = "file")
add_operand :: proc "contextless" (
	tokens: ^util.Asm_Token_String,
	text: [^]u8,
	start: int,
	param: ^Asm_Parse_Param,
) -> int {
	// An operand inside of a longer name, like "foo_bar_0x80", is none.
	is_after_delimiter := is_delimiter_at(text, start - 1)
	is_number := false
	if is_after_delimiter && has_class(text[start], {.Hex_Digit}) {
		end := end_of_number(text, start)
		if text[end] == 0 || is_delimiter_at(text, end) {
			if is_hex_prefix_at(text, start) {
				add_token(tokens, start, end - start, .Number, util.sdb_atoi(cstring(text[start:])))
				return end
			}
			// A register like "ac0" has only hexadecimal digits.
			is_number = true
		}
	}
	end := end_of_class(text, start, ALPHANUMERIC)
	is_delimited := is_after_delimiter && (text[end] == 0 || is_delimiter_at(text, end))
	switch {
	case is_delimited && is_register(text, start, end, param):
		add_token(tokens, start, end - start, .Register)
	case is_number:
		add_token(tokens, start, end - start, .Number, util.sdb_atoi(cstring(text[start:])))
	case:
		add_token(tokens, start, end - start, .Unknown)
	}
	return end
}

// The first word is the mnemonic, words after it are operands, and all other
// characters are operators or separators. Mnemonics which have only hexadecimal
// digits and are not at the start are not found.
@(private = "file")
tokenize :: proc "contextless" (text: [^]u8, param: ^Asm_Parse_Param) -> ^util.Asm_Token_String {
	tokens := rz_asm_token_string_new(cstring(text))
	if tokens == nil {
		return nil
	}
	has_mnemonic := false
	for start := 0; text[start] != 0; {
		end: int
		type: util.Asm_Token_Type
		classes := character_classes[text[start]]
		switch {
		case classes & ALPHANUMERIC != {}:
			if has_mnemonic {
				start = add_operand(tokens, text, start, param)
				continue
			}
			has_mnemonic = true
			type = .Mnemonic
			end = end_of_class(text, start, ALPHANUMERIC)
			if text[end] != 0 && text[end] != ' ' {
				// A mnemonic can contain one separator, like "adc.w".
				end = end_of_class(text, end, ALPHANUMERIC)
			}
		case .Operator in classes:
			type = .Operator
			end = end_of_class(text, start, {.Operator})
		case .Separator in classes:
			type = .Separator
			end = end_of_separator(text, start)
		case:
			// One other ASCII character, or a sequence of UTF-8.
			type = .Unknown
			end = end_of_class(text, start, {.Not_Ascii})
		}
		add_token(tokens, start, end - start, type)
		start = end
	}
	return tokens
}

// Split asm_string without knowledge of the architecture. Operands are only
// registers if param, which may be nil, has them, otherwise they are unknown.
@(export)
rz_asm_tokenize_asm_string :: proc "c" (
	asm_string: ^util.String_Buffer,
	param: ^Asm_Parse_Param,
) -> ^util.Asm_Token_String {
	if !util.precondition(asm_string != nil) {
		return nil
	}
	if util.rz_strbuf_is_empty(asm_string) {
		return nil
	}
	return tokenize(util.rz_strbuf_get(asm_string), param)
}

// Returns asm_string with colors. tokens and param may be nil. If tokens is, the
// string is split by rz_asm_tokenize_asm_string().
@(export)
rz_asm_colorize_asm_str :: proc "c" (
	asm_string: ^util.String_Buffer,
	print: ^util.Print,
	param: ^Asm_Parse_Param,
	tokens: ^util.Asm_Token_String,
) -> ^util.String_Buffer {
	if tokens != nil {
		return util.rz_print_colorize_asm_str(print, tokens)
	}
	own_tokens := rz_asm_tokenize_asm_string(asm_string, param)
	if own_tokens == nil {
		return nil
	}
	defer rz_asm_token_string_free(own_tokens)
	own_tokens.op_type = param.ana_op_type if param != nil else 0
	return util.rz_print_colorize_asm_str(print, own_tokens)
}

@(export)
rz_asm_parse_param_free :: proc "c" (param: ^Asm_Parse_Param) {
	util.free(param)
}

// The result refers to the registers of reg.
@(export)
rz_asm_get_parse_param :: proc "c" (reg: ^regs.Reg, op_type: u32) -> ^Asm_Parse_Param {
	if reg == nil {
		return nil
	}
	param := (^Asm_Parse_Param)(util.malloc(size_of(Asm_Parse_Param)))
	if param != nil {
		param^ = {raw_data(reg.sets[:]), op_type}
	}
	return param
}
