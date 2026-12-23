// SPDX-FileCopyrightText: 2015 Nicholas Marriott <nicm@openbsd.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_magic

import "core:c"
import "core:c/libc"
import "core:strings"
import util "rz:util/odin"

// Longer lines are split.
@(private = "file")
LINE_SIZE :: 4092

@(private = "file")
STRENGTH_MULTIPLIER :: 10

@(private = "file")
MAX_CONVERSION_LENGTH :: 32

// A position in a line, which ends with a NUL.
@(private = "file")
Cursor :: [^]u8

@(private = "file")
is_space :: #force_inline proc "contextless" (character: u8) -> bool {
	return libc.isspace(c.int(character)) != 0
}

@(private = "file")
skip_space :: proc "contextless" (cursor: ^Cursor) {
	for is_space(cursor[0]) {
		cursor^ = cursor[1:]
	}
}

// Returns the word at the cursor behind spaces and ends it with a NUL, which
// replaces the space behind it.
@(private = "file")
take_word :: proc "contextless" (cursor: ^Cursor) -> [^]u8 {
	skip_space(cursor)
	word := cursor^
	for cursor[0] != 0 && !is_space(cursor[0]) {
		cursor^ = cursor[1:]
	}
	if cursor[0] != 0 {
		cursor[0] = 0
		cursor^ = cursor[1:]
	}
	return word
}

@(private = "file")
is_one_of :: #force_inline proc "contextless" (character: u8, set: string) -> bool {
	return strings.index_byte(set, character) >= 0
}

@(private = "file")
index_any :: proc "contextless" (text, set: string) -> int {
	for character, i in transmute([]u8)text {
		if is_one_of(character, set) {
			return i
		}
	}
	return -1
}

@(private = "file")
has_prefix :: proc "contextless" (text, prefix: string) -> bool {
	return len(text) >= len(prefix) && text[:len(prefix)] == prefix
}

@(private = "file")
hex_digit :: proc "contextless" (character: u8) -> (value: u8, ok: bool) {
	switch character {
	case '0' ..= '9':
		return character - '0', true
	case 'a' ..= 'f':
		return character - 'a' + 10, true
	case 'A' ..= 'F':
		return character - 'A' + 10, true
	}
	return 0, false
}

// Replace the escape sequences of the word at the cursor, which may contain
// escaped spaces. output needs as much space as the rest of the line. Returns
// false for an incomplete sequence.
@(private = "file")
take_string :: proc "contextless" (cursor: ^Cursor, output: [^]u8) -> (length: int, ok: bool) {
	input := cursor^
	for ; input[0] != 0 && !is_space(input[0]); input = input[1:] {
		value := input[0]
		if value == '\\' {
			input = input[1:]
			value = input[0]
			switch value {
			case 0:
				return 0, false
			case '0' ..= '7':
				value -= '0'
				for _ in 0 ..< 2 {
					if input[1] < '0' || input[1] > '7' {
						break
					}
					value = value << 3 | (input[1] - '0')
					input = input[1:]
				}
			case 'x':
				value = hex_digit(input[1]) or_return
				input = input[1:]
				if low, is_digit := hex_digit(input[1]); is_digit {
					value = value << 4 | low
					input = input[1:]
				}
			case 'a':
				value = '\a'
			case 'b':
				value = '\b'
			case 't':
				value = '\t'
			case 'f':
				value = '\f'
			case 'n':
				value = '\n'
			case 'r':
				value = '\r'
			}
		}
		output[length] = value
		length += 1
	}
	output[length] = 0
	cursor^ = input
	return length, true
}

// Parse "[&]offset" or "([&]offset[.type][operator[operand]])".
@(private = "file")
parse_offset :: proc "contextless" (rule: ^Rule, cursor: ^Cursor) -> bool {
	text := take_word(cursor)
	rule.indirect_type = ' '
	rule.indirect_operator = ' '

	if text[0] == '&' {
		rule.offset_relative = 1
		text = text[1:]
	}
	if text[0] != '(' {
		end := parse_signed(text, &rule.offset)
		if end == nil || end[0] != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "missing closing bracket\n")
			return false
		}
		if rule.offset < 0 && rule.offset_relative == 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "negative absolute offset\n")
			return false
		}
		return true
	}
	text = text[1:]

	if text[0] == '&' {
		rule.indirect_relative = 1
		text = text[1:]
	}
	end := parse_signed(text, &rule.indirect_offset)
	if end == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "can't parse offset: %s\n", cstring(text))
		return false
	}
	text = end
	if text[0] == ')' {
		return true
	}
	if text[0] == '.' {
		text = text[1:]
		if !is_one_of(text[0], "bslBSL") {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "unknown offset type: %c\n", c.int(text[0]))
			return false
		}
		rule.indirect_type = text[0]
		text = text[1:]
		if text[0] == ')' {
			return true
		}
	}
	if !is_one_of(text[0], "+-*") {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "unknown offset operator: %c\n", c.int(text[0]))
		return false
	}
	rule.indirect_operator = text[0]
	text = text[1:]
	if text[0] == ')' {
		return true
	}
	is_nested := text[0] == '('
	if is_nested {
		text = text[1:]
	}
	end = parse_signed(text, &rule.indirect_operand)
	if end != nil && end[0] == ')' && is_nested {
		end = end[1:]
	}
	if end == nil || end[0] != ')' {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "missing closing bracket\n")
		return false
	}
	return true
}

// The rule and its parents are not for text.
@(private = "file")
mark_binary :: proc "contextless" (rule: ^Rule) {
	for ancestor := rule; ancestor != nil; ancestor = ancestor.parent {
		ancestor.text = 0
	}
}

@(private = "file")
Type_Name :: struct {
	name: string,
	type: Rule_Type,
}

// Types whose options follow the name. A 'u' in front of the name is ignored.
@(private = "file", rodata)
prefixes := [?]Type_Name{{"string", .String}, {"pstring", .Pstring}, {"search", .Search}, {"regex", .Regex}}

@(private = "file", rodata)
type_names := [?]Type_Name {
	{"byte", .Byte},
	{"short", .Short},
	{"long", .Long},
	{"quad", .Quad},
	{"ubyte", .U_Byte},
	{"ushort", .U_Short},
	{"ulong", .U_Long},
	{"uquad", .U_Quad},
	{"float", .Float},
	{"ufloat", .Float},
	{"double", .Double},
	{"udouble", .Double},
	{"date", .Date},
	{"qdate", .Q_Date},
	{"ldate", .L_Date},
	{"qldate", .QL_Date},
	{"udate", .U_Date},
	{"uqdate", .UQ_Date},
	{"uldate", .UL_Date},
	{"uqldate", .UQL_Date},
	{"beshort", .BE_Short},
	{"belong", .BE_Long},
	{"bequad", .BE_Quad},
	{"ubeshort", .UBE_Short},
	{"ubelong", .UBE_Long},
	{"ubequad", .UBE_Quad},
	{"befloat", .BE_Float},
	{"ubefloat", .BE_Float},
	{"bedouble", .BE_Double},
	{"ubedouble", .BE_Double},
	{"bedate", .BE_Date},
	{"beqdate", .BE_Q_Date},
	{"beldate", .BE_L_Date},
	{"beqldate", .BE_QL_Date},
	{"ubedate", .UBE_Date},
	{"ubeqdate", .UBE_Q_Date},
	{"ubeldate", .UBE_L_Date},
	{"ubeqldate", .UBE_QL_Date},
	{"bestring16", .BE_String16},
	{"ubestring16", .BE_String16},
	{"leshort", .LE_Short},
	{"lelong", .LE_Long},
	{"lequad", .LE_Quad},
	{"uleshort", .ULE_Short},
	{"ulelong", .ULE_Long},
	{"ulequad", .ULE_Quad},
	{"lefloat", .LE_Float},
	{"ulefloat", .LE_Float},
	{"ledouble", .LE_Double},
	{"uledouble", .LE_Double},
	{"ledate", .LE_Date},
	{"leqdate", .LE_Q_Date},
	{"leldate", .LE_L_Date},
	{"leqldate", .LE_QL_Date},
	{"uledate", .ULE_Date},
	{"uleqdate", .ULE_Q_Date},
	{"uleldate", .ULE_L_Date},
	{"uleqldate", .ULE_QL_Date},
	{"lestring16", .LE_String16},
	{"ulestring16", .LE_String16},
	{"melong", .ME_Long},
	{"umelong", .ME_Long},
	{"medate", .ME_Date},
	{"umedate", .ME_Date},
	{"meldate", .ME_L_Date},
	{"umeldate", .ME_L_Date},
	{"default", .Default},
	{"udefault", .Default},
	{"clear", .Clear},
	{"uclear", .Clear},
}

// Parse "type[operator operand]", or "type[/options]" for strings.
@(private = "file")
parse_type :: proc "contextless" (rule: ^Rule, cursor: ^Cursor) -> bool {
	word := take_word(cursor)
	text := string(cstring(word))
	rule.type_operator = ' '

	switch text {
	case "name", "use":
		rule.type = .Name if text == "name" else .Use
		rule.type_string = util.rz_str_dup(cstring(word))
		return true
	}
	is_unsigned := word[0] == 'u'
	for prefix in prefixes {
		if has_prefix(text[int(is_unsigned):], prefix.name) {
			rule.type = prefix.type
			rule.type_string = util.rz_str_dup(cstring(word[int(is_unsigned):]))
			if prefix.type == .String || prefix.type == .Pstring {
				mark_binary(rule)
			}
			return true
		}
	}
	rule.type_string = util.rz_str_dup(cstring(word))

	if index := index_any(text, "+-&/%*"); index >= 0 {
		rule.type_operator = text[index]
		operand := word[index + 1:]
		end := parse_unsigned(operand, (^u64)(&rule.type_operand))
		if end == nil || end[0] != 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "can't parse operand: %s\n", cstring(operand))
			return false
		}
		word[index] = 0
		text = text[:index]
	}
	for entry in type_names {
		if entry.name == text {
			rule.type = entry.type
			mark_binary(rule)
			return true
		}
	}
	util.rz_log(#procedure, #file, #line, .Warn, nil, "unknown type: %s\n", cstring(word))
	return false
}

@(private = "file")
parse_name :: proc "contextless" (rule: ^Rule, cursor: ^Cursor) -> bool {
	name := ([^]u8)(util.malloc(util.strlen(cstring(cursor^)) + 1))
	if name == nil {
		return false
	}
	length, ok := take_string(cursor, name)
	if !ok || length == 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "can't parse string\n")
		util.free(name)
		return false
	}
	if name[0] == 0 || cstring(name) == "^" {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "invalid name\n")
		util.free(name)
		return false
	}
	rule.name = cstring(name)
	return true
}

@(private = "file")
parse_string :: proc "contextless" (rule: ^Rule, cursor: ^Cursor) -> bool {
	if rule.type != .Regex && is_one_of(cursor[0], "<>=") {
		rule.test_operator = cursor[0]
		cursor^ = cursor[1:]
	}
	if cursor[0] == '=' {
		cursor^ = cursor[1:]
	}
	text := ([^]u8)(util.malloc(util.strlen(cstring(cursor^)) + 1))
	if text == nil {
		return false
	}
	length, ok := take_string(cursor, text)
	if !ok {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "can't parse string\n")
		util.free(text)
		return false
	}
	rule.test_string_size = c.size_t(length)
	rule.test_string = text
	return true
}

@(private = "file")
parse_number :: proc "contextless" (rule: ^Rule, cursor: ^Cursor) -> bool {
	skip_space(cursor)
	if (cursor[0] == '<' || cursor[0] == '>') && cursor[1] == '=' {
		rule.test_operator = '[' if cursor[0] == '<' else ']'
		cursor^ = cursor[2:]
	} else if is_one_of(cursor[0], "=<>&^") {
		rule.test_operator = cursor[0]
		cursor^ = cursor[1:]
	}
	word := take_word(cursor)
	end: [^]u8
	if type_infos[rule.type].family == .Float {
		libc.errno()^ = 0
		rule.test_double = f64(libc.strtod(cstring(word), &end))
		if libc.errno()^ == libc.ERANGE {
			end = nil
		}
	} else if ([^]u8)(rule.type_string)[0] == 'u' {
		end = parse_unsigned(word, &rule.test_unsigned)
	} else {
		end = parse_signed(word, &rule.test_signed)
		// Large numbers can be written as unsigned ones.
		if end == nil || end[0] != 0 {
			value: u64
			end = parse_unsigned(word, &value)
			if end != nil && end[0] == 0 {
				rule.test_signed = i64(value)
			}
		}
	}
	if end == nil || end[0] != 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "can't parse number: %s\n", cstring(word))
		return false
	}
	return true
}

// Parse the value which the data is compared with, "[!][operator]value" or "x"
// for any value.
@(private = "file")
parse_value :: proc "contextless" (rule: ^Rule, cursor: ^Cursor) -> bool {
	skip_space(cursor)
	rule.test_operator = '='
	has_name := rule.type == .Name || rule.type == .Use

	if cursor[0] == 0 {
		if has_name {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "missing name\n")
		}
		return !has_name
	}
	if !has_name && cursor[0] == 'x' && (cursor[1] == 0 || is_space(cursor[1])) {
		cursor^ = cursor[1:]
		rule.test_operator = 'x'
		return true
	}
	if rule.type == .Default || rule.type == .Clear {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "test specified for default or clear\n")
		}
		rule.test_operator = 'x'
		return true
	}
	if cursor[0] == '!' {
		rule.test_not = 1
		cursor^ = cursor[1:]
	}
	#partial switch rule.type {
	case .Name, .Use:
		return parse_name(rule, cursor)
	case .String, .Pstring, .Search, .Regex:
		return parse_string(rule, cursor)
	}
	return parse_number(rule, cursor)
}

@(private = "file")
compile_format :: proc "contextless" (regex: ^rawptr, name, pattern: cstring) -> bool {
	util.rz_regex_free(regex^)
	regex^ = util.rz_regex_new(pattern, util.REGEX_EXTENDED, 0, nil)
	if regex^ == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "bad %s pattern\n", name)
		return false
	}
	return true
}

@(private = "file")
compile_formats :: proc "contextless" (magic: ^Magic) -> bool {
	if magic.compiled != 0 {
		return true
	}
	integer :: "^-?[0-9]*(\\.[0-9]*)?(c|(l|h|hh)?[iduxX])$"
	compile_format(&magic.format_short, "short", integer) or_return
	compile_format(&magic.format_long, "long", integer) or_return
	compile_format(&magic.format_quad, "quad", "^-?[0-9]*(\\.[0-9]*)?ll[iduxX]$") or_return
	compile_format(&magic.format_float, "float", "^-?[0-9]*(\\.[0-9]*)?[eEfFgG]$") or_return
	compile_format(&magic.format_string, "string", "^-?[0-9]*(\\.[0-9]*)?s$") or_return
	magic.compiled = 1
	return true
}

// Set the result to the rest of the line. It is a format from a file which is
// not trusted, so it must have at most one conversion, and one which is allowed
// for the type.
@(private = "file")
parse_result :: proc "contextless" (rule: ^Rule, cursor: Cursor) -> bool {
	cursor := cursor
	skip_space(&cursor)
	if cursor[0] == 0 {
		return true
	}
	rule.result = util.rz_str_dup(cstring(cursor))

	text := string(cstring(cursor))
	conversion := -1
	for i := 0; i < len(text); i += 1 {
		if text[i] != '%' {
			continue
		}
		if i + 1 < len(text) && text[i + 1] == '%' {
			i += 1
		} else if conversion >= 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "multiple formats\n")
			return false
		} else {
			conversion = i + 1
		}
	}
	if conversion < 0 {
		return true
	}
	text = text[conversion:]
	last := index_any(text, "diouxXeEfFgGsc")
	if last < 0 {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "unterminated format\n")
		return false
	}
	text = text[:last + 1]
	if len(text) > MAX_CONVERSION_LENGTH {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "format too long\n")
		return false
	}

	info := type_infos[rule.type]
	class := info.format
	if text[last] == 's' && !info.is_text {
		rule.stringify = 1
		class = .String
	}
	magic := rule.root
	compile_formats(magic) or_return
	regex: rawptr
	switch class {
	case .None:
		return true
	case .Short:
		regex = magic.format_short
	case .Long:
		regex = magic.format_long
	case .Quad:
		regex = magic.format_quad
	case .Float:
		regex = magic.format_float
	case .String:
		regex = magic.format_string
	}
	if util.rz_regex_match(regex, cstring(raw_data(text)), c.size_t(len(text)), 0, 0) <= 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"bad format for %s: %%%.*s\n",
			rule.type_string,
			c.int(len(text)),
			raw_data(text),
		)
		return false
	}
	return true
}

// Rules which are more specific are stronger. "!:strength" is not considered,
// because it follows the rule, whose place in the tree is fixed by then.
@(private = "file")
rule_strength :: proc "contextless" (rule: ^Rule) -> u32 {
	if rule.type == .None {
		return 0
	}
	if rule.test_not != 0 || rule.test_operator == 'x' {
		return 1
	}
	strength := (2 + int(type_infos[rule.type].weight)) * STRENGTH_MULTIPLIER
	size := int(rule.test_string_size)
	#partial switch rule.type {
	case .Default:
		return 0
	case .String, .Pstring:
		strength += size * STRENGTH_MULTIPLIER
	case .Regex, .Search:
		if size > 0 {
			strength += size * max(STRENGTH_MULTIPLIER / size, 1)
		}
	}
	switch rule.test_operator {
	case '=':
		strength += STRENGTH_MULTIPLIER
	case '<', '>', '[', ']':
		strength -= 2 * STRENGTH_MULTIPLIER
	case '^', '&':
		strength -= STRENGTH_MULTIPLIER
	}
	return u32(max(strength, 1))
}

@(private = "file")
cut_comment :: proc "contextless" (text: [^]u8) {
	if comment := libc.strchr(cstring(text), '#'); comment != nil {
		comment[0] = 0
	}
}

@(private = "file")
set_strength :: proc "contextless" (rule: ^Rule, line: Cursor) {
	if rule == nil {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "stray strength: %s\n", cstring(line))
		}
		return
	}
	cursor := line[len("!:strength"):]
	skip_space(&cursor)
	cut_comment(cursor)
	when BUILD_DEBUG {
		text := cstring(cursor)
	}
	if !is_one_of(cursor[0], "+-*/") {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "invalid strength operator: %s\n", text)
		}
		return
	}
	rule.strength_operator = cursor[0]
	cursor = cursor[1:]
	skip_space(&cursor)
	value: i64
	end := parse_signed(cursor, &value)
	if end != nil {
		skip_space(&end)
	}
	if end == nil || end[0] != 0 || value < 0 || value > 255 {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "invalid strength value: %s\n", text)
		}
		return
	}
	rule.strength_value = u32(value)
}

@(private = "file")
is_mime_type :: proc "contextless" (text: string) -> bool {
	for character in transmute([]u8)text {
		if libc.isalnum(c.int(character)) == 0 && !is_one_of(character, "/-.+") {
			return false
		}
	}
	return text != ""
}

@(private = "file")
set_mime_type :: proc "contextless" (rule: ^Rule, line: Cursor) {
	cursor := line[len("!:mime"):]
	skip_space(&cursor)
	cut_comment(cursor)
	length := util.strlen(cstring(cursor))
	for length > 1 && is_space(cursor[length - 1]) {
		length -= 1
	}
	cursor[length] = 0
	text := cstring(cursor)
	if !is_mime_type(string(text)) {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "invalid MIME type: %s\n", text)
		}
		return
	}
	if rule == nil {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "stray MIME type: %s\n", text)
		}
		return
	}
	util.free(rawptr(rule.mimetype))
	rule.mimetype = util.rz_str_dup(text)
}

// Add the rules of a file. Rules with '>' in front are children of the last rule
// which has one less.
load_file :: proc "contextless" (magic: ^Magic, file: ^libc.FILE) -> bool {
	buffer: [LINE_SIZE]u8 = ---
	// The last rule, the last one of the level above, and the last valid level.
	rule, parent, previous: ^Rule
	level, line_number: u32

	for libc.fgets(raw_data(&buffer), LINE_SIZE, file) != nil {
		line_number += 1
		line := Cursor(raw_data(&buffer))
		skip_space(&line)
		if line[0] == 0 || line[0] == '#' {
			continue
		}
		if newline := libc.strchr(cstring(line), '\n'); newline != nil {
			newline[0] = 0
		}
		text := string(cstring(line))
		if has_prefix(text, "!:mime") {
			set_mime_type(rule, line)
			continue
		}
		if has_prefix(text, "!:strength") {
			set_strength(rule, line)
			continue
		}
		if has_prefix(text, "!:") {
			when BUILD_DEBUG {
				length: c.int
				for length < 64 && line[length] != 0 && !is_space(line[length]) {
					length += 1
				}
				util.rz_log(#procedure, #file, #line, .Debug, nil, "%.*s not supported\n", length, cstring(line))
			}
			continue
		}

		wanted: u32
		for ; line[0] == '>'; line = line[1:] {
			wanted += 1
		}
		if wanted > level + 1 {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "level skipped (%u->%u)\n", level, wanted)
			}
			rule = nil
			continue
		}
		rule = new_rule()
		if rule == nil {
			return false
		}
		rule.root = magic
		rule.line = line_number
		rule.text = 1

		if wanted == level + 1 {
			parent = previous
		}
		for ; level > wanted && parent != nil; level -= 1 {
			parent = parent.parent
		}
		rule.parent = parent
		level = wanted

		// An invalid rule is kept, because it may have children.
		if !parse_offset(rule, &line) ||
		   !parse_type(rule, &line) ||
		   !parse_value(rule, &line) ||
		   !parse_result(rule, line) {
			rule.type = .None
		}
		rule.strength = rule_strength(rule)
		switch {
		case parent != nil:
			util.rz_list_append(parent.children, rule)
		// The type of an invalid rule is not known anymore.
		case rule.name != nil && rule.type_string == "name":
			util.rz_rbtree_insert(&magic.named_rules, rule, &rule.node, compare_name, nil)
		case:
			util.rz_rbtree_insert(&magic.rules, rule, &rule.node, compare_strength, nil)
		}
		previous = rule
	}
	return true
}
