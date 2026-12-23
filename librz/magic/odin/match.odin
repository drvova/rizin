// SPDX-FileCopyrightText: 2015 Nicholas Marriott <nicm@openbsd.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_magic

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Size of the description, including the NUL. The rest is cut off.
@(private = "file")
OUTPUT_SIZE :: 4096

// Size of a formatted result. A longer one does not fit into the description,
// even if it starts with "\b", which is removed.
@(private = "file")
RESULT_SIZE :: OUTPUT_SIZE + 2

// At most this many bytes of a string are added to the description.
@(private = "file")
STRING_SIZE :: 31

// Rules nested deeper than this are not tested. Named rules can use themselves.
@(private = "file")
MAX_DEPTH :: 512

// The type char, which C compares strings with.
when ODIN_ARCH == .amd64 || ODIN_ARCH == .i386 {
	@(private = "file")
	Char :: i8
} else {
	@(private = "file")
	Char :: u8
}

@(private = "file")
State :: struct {
	output:        [OUTPUT_SIZE]u8,
	data:          []u8,
	// The current offset, at most len(data). Rules with a result or a string move
	// it behind the value for their children.
	offset:        int,
	// Offset which absolute offsets are relative to, in named rules.
	start:         int,
	is_reversed:   bool,
	// A previous rule with the same parent matched, for the type Default.
	has_match:     bool,
}

@(private = "file")
Outcome :: enum {
	No_Match,
	Match,
	// The rule is not valid for the data, so it does not match even if negated.
	Failed,
	Unsupported,
}

@(private = "file")
Progress :: enum {
	Next,
	// The rule matches and has a result, so no other one without parent is tested.
	Found,
	// The rules are nested too deeply.
	Aborted,
}

@(private = "file")
outcome_of :: #force_inline proc "contextless" (ok: bool) -> Outcome {
	return .Match if ok else .No_Match
}

@(private = "file")
is_accepted :: #force_inline proc "contextless" (rule: ^Rule, outcome: Outcome) -> bool {
	return outcome == .Match if rule.test_not == 0 else outcome == .No_Match
}

// Add the result of the rule to the description. The type of value must fit to
// default_format and to the conversion which parse_result() allows.
@(private = "file")
add_result :: #force_no_inline proc "contextless" (
	state: ^State,
	rule: ^Rule,
	default_format: cstring,
	value: $T,
) {
	text: [RESULT_SIZE]u8 = ---
	if rule.stringify != 0 {
		formatted: [RESULT_SIZE]u8 = ---
		if util.snprintf(raw_data(&formatted), RESULT_SIZE, default_format, value) < 0 ||
		   util.snprintf(raw_data(&text), RESULT_SIZE, rule.result, raw_data(&formatted)) < 0 {
			return
		}
	} else if util.snprintf(raw_data(&text), RESULT_SIZE, rule.result, value) < 0 {
		return
	}
	added := raw_data(&text)
	if added[0] == '\\' && added[1] == 'b' {
		added = added[2:]
	} else if state.output[0] != 0 {
		util.rz_str_ncat(raw_data(&state.output), " ", OUTPUT_SIZE)
	}
	util.rz_str_ncat(raw_data(&state.output), cstring(added), OUTPUT_SIZE)
}

// Returns the conversion which follows an "l" modifier in a format, or 0.
@(private = "file")
long_conversion :: proc "contextless" (format: string) -> u8 {
	for i := 0; i + 1 < len(format); i += 1 {
		if format[i] != '%' {
			continue
		}
		i += 1
		if format[i] == '%' {
			continue
		}
		rest := format[i:]
		for len(rest) > 1 {
			switch rest[0] {
			case '-', '.', '0' ..= '9':
				rest = rest[1:]
				continue
			case 'l':
				return rest[1]
			}
			break
		}
		return 0
	}
	return 0
}

@(private = "file")
add_integer :: proc "contextless" (state: ^State, rule: ^Rule, size: u8, is_signed: bool, value: u64) {
	if size == 8 {
		add_result(state, rule, "%lld" if is_signed else "%llu", c.longlong(value))
		return
	}
	if rule.stringify == 0 {
		switch long_conversion(string(rule.result)) {
		case 0:
		case 'd', 'i':
			add_result(state, rule, nil, c.long(value))
			return
		case:
			// Only 32 bits are shown, although the sign is extended.
			add_result(state, rule, nil, c.long(u32(value)))
			return
		}
	}
	format: cstring
	switch size {
	case 1:
		format = "%c"
	case 2:
		format = "%hd" if is_signed else "%hu"
	case:
		format = "%d" if is_signed else "%u"
	}
	add_result(state, rule, format, c.int(value))
}

@(private = "file")
add_string :: proc "contextless" (state: ^State, rule: ^Rule, text: []u8) {
	printable: [STRING_SIZE + 1]u8
	for character, i in text[:min(len(text), STRING_SIZE)] {
		if character == 0 || libc.isprint(c.int(character)) == 0 {
			break
		}
		printable[i] = character
	}
	options := util.Escape_Options {
		show_asciidot     = true,
		esc_bslash        = true,
		esc_double_quotes = true,
		dot_nl            = true,
		keep_printable    = true,
	}
	escaped := util.rz_str_escape_utf8(cstring(raw_data(&printable)), &options)
	defer util.free(escaped)
	add_result(state, rule, "%s", cstring(escaped))
}

@(private = "file")
is_big_endian :: #force_inline proc "contextless" (order: Byte_Order, is_reversed: bool) -> bool {
	if order == .Native {
		return ODIN_ENDIAN == .Big
	}
	return (order == .Big) != is_reversed
}

// Read an unsigned value of 1, 2, 4 or 8 bytes.
@(private = "file")
read_value :: #force_inline proc "contextless" (
	state: ^State,
	offset: int,
	size: u8,
	is_big: bool,
) -> (
	value: u64,
	ok: bool,
) {
	#no_bounds_check {
		if len(state.data) - offset < int(size) {
			return 0, false
		}
		data := &state.data[offset]
		switch size {
		case 1:
			value = u64(data^)
		case 2:
			raw := intrinsics.unaligned_load((^u16)(data))
			value = u64(u16(transmute(u16be)raw) if is_big else u16(transmute(u16le)raw))
		case 4:
			raw := intrinsics.unaligned_load((^u32)(data))
			value = u64(u32(transmute(u32be)raw) if is_big else u32(transmute(u32le)raw))
		case 8:
			raw := intrinsics.unaligned_load((^u64)(data))
			value = u64(transmute(u64be)raw) if is_big else u64(transmute(u64le)raw)
		}
		return value, true
	}
}

// Truncate value to size bytes and extend it again.
@(private = "file")
narrow :: #force_inline proc "contextless" (value: u64, size: u8, is_signed: bool) -> u64 {
	unused := 64 - 8 * u64(size)
	shifted := value << unused
	return u64(i64(shifted) >> unused) if is_signed else shifted >> unused
}

// Apply the operator of the type. Returns false if the result is not defined.
@(private = "file")
modify :: proc "contextless" (
	operator: u8,
	value, operand: u64,
	is_signed, is_date: bool,
) -> (
	result: u64,
	ok: bool,
) {
	switch operator {
	case ' ':
		return value, true
	case '&':
		return value & operand, true
	case '-':
		return value - operand, true
	case '+':
		return value + operand, true
	}
	if is_date {
		return 0, false
	}
	if operator == '*' {
		return value * operand, true
	}
	if operand == 0 {
		return 0, false
	}
	// The quotient of the lowest value and -1 does not fit.
	is_negation := is_signed && operand == max(u64)
	switch operator {
	case '/':
		if is_negation {
			return -value, true
		}
		return u64(i64(value) / i64(operand)) if is_signed else value / operand, true
	case '%':
		if is_negation {
			return 0, true
		}
		return u64(i64(value) % i64(operand)) if is_signed else value % operand, true
	}
	return 0, false
}

@(private = "file")
compare_values :: #force_inline proc "contextless" (operator: u8, value, wanted: $T) -> Outcome {
	switch operator {
	case 'x':
		return .Match
	case '<':
		return outcome_of(value < wanted)
	case '[':
		return outcome_of(value <= wanted)
	case '>':
		return outcome_of(value > wanted)
	case ']':
		return outcome_of(value >= wanted)
	case '=':
		return outcome_of(value == wanted)
	case '&':
		return outcome_of(value & wanted == wanted)
	case '^':
		return outcome_of(~value & wanted == wanted)
	}
	return .Failed
}

// Add the date in the format of asctime(). Returns false if it has none.
@(private = "file")
add_date :: proc "contextless" (state: ^State, rule: ^Rule, value: u64, is_signed, is_local: bool) -> bool {
	time := c.long(value)
	if i64(time) != i64(value) || (!is_signed && time < 0) {
		return false
	}
	date: libc.tm
	text: [64]u8
	is_known := (util.rz_localtime_r(&time, &date) if is_local else util.rz_gmtime_r(&time, &date)) != nil
	if !is_known || util.rz_asctime_r(&date, raw_data(&text)) == nil {
		return false
	}
	for &character in text {
		if character == '\n' {
			character = 0
			break
		}
	}
	add_result(state, rule, "%s", cstring(raw_data(&text)))
	return true
}

@(private = "file")
test_integer :: proc "contextless" (state: ^State, rule: ^Rule, info: Type_Info) -> Outcome {
	size := info.size
	is_signed := info.family == .Signed || info.family == .Signed_Date
	is_date := info.family == .Signed_Date || info.family == .Unsigned_Date
	value, is_read := read_value(state, state.offset, size, is_big_endian(info.order, state.is_reversed))
	if !is_read {
		return .No_Match
	}
	value = narrow(value, size, is_signed)
	if rule.type_operator != ' ' {
		operand := narrow(u64(rule.type_operand), size, is_signed)
		modified, ok := modify(rule.type_operator, value, operand, is_signed, is_date)
		if !ok {
			return .Failed
		}
		value = narrow(modified, size, is_signed)
	}
	outcome: Outcome
	if is_signed {
		outcome = compare_values(rule.test_operator, i64(value), i64(narrow(u64(rule.test_signed), size, true)))
	} else {
		outcome = compare_values(rule.test_operator, value, narrow(rule.test_unsigned, size, false))
	}
	if is_accepted(rule, outcome) && rule.result != nil {
		if !is_date {
			add_integer(state, rule, size, is_signed, value)
		} else if !add_date(state, rule, value, is_signed, info.is_local) {
			return .No_Match
		}
		state.offset += int(size)
	}
	return outcome
}

@(private = "file")
test_float :: proc "contextless" (state: ^State, rule: ^Rule, info: Type_Info) -> Outcome {
	raw, is_read := read_value(state, state.offset, info.size, is_big_endian(info.order, state.is_reversed))
	if !is_read {
		return .No_Match
	}
	if rule.type_operator != ' ' {
		return .Failed
	}
	value, wanted: f64
	if info.size == 4 {
		value = f64(transmute(f32)u32(raw))
		wanted = f64(f32(rule.test_double))
	} else {
		value = transmute(f64)raw
		wanted = rule.test_double
	}
	outcome: Outcome
	switch rule.test_operator {
	case 'x':
		outcome = .Match
	case '=':
		outcome = outcome_of(value == wanted)
	case:
		return .Failed
	}
	if is_accepted(rule, outcome) && rule.result != nil {
		add_result(state, rule, "%g", value)
		state.offset += int(info.size)
	}
	return outcome
}

@(private = "file")
String_Options :: struct {
	// Lower case characters of the rule match both cases.
	ignores_case:    bool,
	// Spaces of the rule are optional.
	optional_spaces: bool,
	// Spaces of the data match at least as many spaces of the rule.
	compact_spaces:  bool,
}

@(private = "file")
parse_string_options :: proc "contextless" (text: string) -> (options: String_Options, ok: bool) {
	for character in transmute([]u8)text {
		switch character {
		case 'B', 'W':
			options.compact_spaces = true
		case 'b', 'w':
			options.optional_spaces = true
		case 'c':
			options.ignores_case = true
		case 't':
		case:
			return options, false
		}
	}
	return options, true
}

@(private = "file")
is_space :: #force_inline proc "contextless" (character: u8) -> bool {
	return libc.isspace(c.int(character)) != 0
}

// Compare the start of data with text. Returns a negative number, 0 or a
// positive one. The end of one of them is equal to everything.
@(private = "file")
compare_strings :: proc "contextless" (data, text: []u8, options: String_Options) -> int {
	i, j: int
	for i < len(data) && j < len(text) {
		a, b := data[i], text[j]
		if options.compact_spaces && is_space(a) {
			first_i, first_j := i, j
			for i < len(data) && is_space(data[i]) {
				i += 1
			}
			for j < len(text) && is_space(text[j]) {
				j += 1
			}
			if j - first_j < i - first_i {
				return 1
			}
			continue
		}
		if a == b ||
		   (options.ignores_case && libc.islower(c.int(b)) != 0 && libc.tolower(c.int(a)) == c.int(b)) {
			i += 1
			j += 1
			continue
		}
		if options.optional_spaces && is_space(b) {
			j += 1
			continue
		}
		return -1 if Char(a) < Char(b) else 1
	}
	return 0
}

// Returns the options behind the name of the type and a slash. ok is false if
// something else follows the name.
@(private = "file")
options_of :: proc "contextless" (rule: ^Rule, name: string) -> (options: string, has_options, ok: bool) {
	rest := string(rule.type_string)[len(name):]
	if rest == "" {
		return "", false, true
	}
	return rest[1:], true, rest[0] == '/'
}

@(private = "file")
test_string :: proc "contextless" (state: ^State, rule: ^Rule) -> Outcome {
	text, _, has_slash := options_of(rule, "string")
	options, is_known := parse_string_options(text)
	if !has_slash || !is_known {
		return .Failed
	}
	data := state.data[state.offset:]
	wanted := rule.test_string[:rule.test_string_size]
	if len(data) < len(wanted) {
		return .No_Match
	}
	order := compare_strings(data, wanted, options)
	outcome: Outcome
	switch rule.test_operator {
	case 'x':
		outcome = .Match
	case '<':
		outcome = outcome_of(order < 0)
	case '>':
		outcome = outcome_of(order > 0)
	case '=':
		outcome = outcome_of(order == 0)
		data = data[:len(wanted)]
	case:
		return .Failed
	}
	if is_accepted(rule, outcome) {
		if rule.result != nil {
			add_string(state, rule, data)
		}
		if outcome == .Match && rule.test_operator == '=' {
			state.offset += len(wanted)
		}
	}
	return outcome
}

// Test a string which starts with its length.
@(private = "file")
test_pstring :: proc "contextless" (state: ^State, rule: ^Rule) -> Outcome {
	if text, _, has_slash := options_of(rule, "pstring"); !has_slash || text != "" {
		return .Failed
	}
	data := state.data[state.offset:]
	if len(data) < 1 || int(data[0]) + 1 > len(data) {
		return .Failed
	}
	data = data[1:][:data[0]]
	wanted := rule.test_string[:rule.test_string_size]
	order := len(data) - len(wanted)
	if order == 0 {
		order = int(util.memcmp(raw_data(data), raw_data(wanted), rule.test_string_size))
	}
	outcome: Outcome
	switch rule.test_operator {
	case 'x':
		outcome = .Match
	case '<':
		outcome = outcome_of(order < 0)
	case '>':
		outcome = outcome_of(order > 0)
	case '=':
		outcome = outcome_of(order == 0)
	case:
		return .Failed
	}
	if is_accepted(rule, outcome) {
		if rule.result != nil {
			add_string(state, rule, data)
		}
		if outcome == .Match && rule.test_operator == '=' {
			state.offset += len(data) + 1
		}
	}
	return outcome
}

@(private = "file")
test_regex :: proc "contextless" (state: ^State, rule: ^Rule) -> Outcome {
	options, _, has_slash := options_of(rule, "regex")
	if !has_slash {
		return .Failed
	}
	flags: u32 = util.REGEX_EXTENDED | util.REGEX_MULTILINE
	stays_at_start := false
	for character in transmute([]u8)options {
		switch character {
		case 's':
			stays_at_start = true
		case 'c':
			flags |= util.REGEX_CASELESS
		case:
			return .Failed
		}
	}
	if rule.test_string == nil {
		return .Failed
	}
	regex := util.rz_regex_new(cstring(rule.test_string), flags, 0, nil)
	if regex == nil {
		return .Failed
	}
	defer util.rz_regex_free(regex)
	matches := util.rz_regex_match_first(
		regex,
		cstring(raw_data(state.data)),
		c.size_t(len(state.data)),
		c.size_t(state.offset),
		0,
	)
	if matches == nil {
		return .No_Match
	}
	defer util.rz_pvector_free(matches)
	if matches.v.len == 0 {
		return .No_Match
	}
	if rule.test_not == 0 {
		match := (^util.Regex_Match)(util.pointers(matches)[0])
		start, end := int(match.start), int(match.start + match.length)
		if rule.result != nil {
			add_string(state, rule, state.data[start:end])
		}
		state.offset = start if stays_at_start else end
	}
	return .Match
}

@(private = "file")
test_search :: proc "contextless" (state: ^State, rule: ^Rule) -> Outcome {
	text, has_options, has_slash := options_of(rule, "search")
	if !has_slash {
		return .Failed
	}
	data := state.data[state.offset:]
	reach := len(data)
	options: String_Options
	if has_options {
		value: u64
		rest := parse_unsigned(raw_data(text), &value)
		if rest == nil || (rest[0] != '/' && rest[0] != 0) {
			return .Failed
		}
		if rest[0] == '/' {
			is_known: bool
			options, is_known = parse_string_options(string(cstring(rest[1:])))
			if !is_known {
				return .Failed
			}
		}
		reach = int(min(value, u64(reach)))
	}
	wanted := rule.test_string[:rule.test_string_size]
	// The number of offsets which are searched.
	count := 0
	if len(wanted) <= len(data) {
		count = min(reach + len(wanted), len(data) - len(wanted) + 1)
	}

	// Only an exact string can be searched at more than one offset.
	found := -1
	switch {
	case count == 0:
	case rule.test_operator == 'x':
		found = 0
	case reach == 1:
		order := compare_strings(data, wanted, options)
		switch rule.test_operator {
		case '<':
			found = 0 if order < 0 else -1
		case '>':
			found = 0 if order > 0 else -1
		case '=':
			found = 0 if order == 0 else -1
		}
	case rule.test_operator != '=':
		return .Unsupported
	case:
		is_exact := options == {}
		#no_bounds_check for i in 0 ..< count {
			if is_exact && len(wanted) > 0 && data[i] != wanted[0] {
				continue
			}
			if compare_strings(data[i:], wanted, options) == 0 {
				found = i
				break
			}
		}
	}
	if found >= 0 && rule.test_not == 0 {
		if rule.result != nil {
			add_string(state, rule, data[found:])
		}
		if rule.test_operator == '=' {
			state.offset += found + len(wanted)
		}
	}
	return outcome_of(found >= 0)
}

@(private = "file")
test_rule :: proc "contextless" (state: ^State, rule: ^Rule) -> Outcome {
	info := type_infos[rule.type]
	switch info.family {
	case .None:
		return .No_Match
	case .Signed, .Unsigned, .Signed_Date, .Unsigned_Date:
		return test_integer(state, rule, info)
	case .Float:
		return test_float(state, rule, info)
	case .String:
		return test_string(state, rule)
	case .Pstring:
		return test_pstring(state, rule)
	case .Regex:
		return test_regex(state, rule)
	case .Search:
		return test_search(state, rule)
	case .Default:
		if state.has_match {
			return .No_Match
		}
		if rule.result != nil {
			add_result(state, rule, "%s", cstring(""))
		}
		return .Match
	case .Clear:
		if rule.result != nil {
			add_result(state, rule, "%s", cstring(""))
		}
		return .Match
	case .Name:
		return .Failed
	case .Use:
		return .Match
	case .Unsupported:
		return .Unsupported
	}
	return .Failed
}

// Returns false if the test must stop.
@(private = "file")
match_children :: proc "contextless" (state: ^State, rule: ^Rule, start: int, is_reversed: bool, depth: int) -> bool {
	saved_start, saved_reversed, saved_offset := state.start, state.is_reversed, state.offset
	is_completed := true
	// The caller sets it again.
	state.has_match = false
	for item := rule.children.head; item != nil; item = item.next {
		state.start = start
		state.is_reversed = is_reversed
		state.offset = saved_offset
		if match_rule(state, (^Rule)(item.val), depth) == .Aborted {
			is_completed = false
			break
		}
	}
	state.start, state.is_reversed, state.offset = saved_start, saved_reversed, saved_offset
	return is_completed
}

// Returns the sum of the current offset and value if it is inside of the data.
@(private = "file")
relative_offset :: #force_inline proc "contextless" (state: ^State, value: i64) -> (offset: i64, ok: bool) {
	current := i64(state.offset)
	if value < -current || value > i64(len(state.data)) - current {
		return 0, false
	}
	return current + value, true
}

// Returns the offset of the value which the rule tests.
@(private = "file")
rule_offset :: proc "contextless" (state: ^State, rule: ^Rule) -> (offset: int, ok: bool) {
	wanted: i64
	if rule.indirect_type == ' ' {
		wanted = i64(state.start) + rule.offset
	} else {
		pointer := rule.indirect_offset
		if rule.indirect_relative != 0 {
			pointer = relative_offset(state, pointer) or_return
		}
		// A negative absolute offset stands for the current one.
		if pointer < 0 {
			pointer = i64(state.offset)
		}
		if pointer > i64(len(state.data)) {
			return 0, false
		}
		value: u64
		switch rule.indirect_type {
		case 'b', 'B':
			value = read_value(state, int(pointer), 1, false) or_return
		case 's':
			value = read_value(state, int(pointer), 2, false) or_return
		case 'S':
			value = read_value(state, int(pointer), 2, true) or_return
		case 'l':
			value = read_value(state, int(pointer), 4, false) or_return
		case 'L':
			value = read_value(state, int(pointer), 4, true) or_return
		}
		wanted = i64(value)
		switch rule.indirect_operator {
		case '+':
			wanted += rule.indirect_operand
		case '-':
			wanted -= rule.indirect_operand
		case '*':
			wanted *= rule.indirect_operand
		}
	}
	if rule.offset_relative != 0 {
		wanted = relative_offset(state, wanted) or_return
	}
	if wanted < 0 || wanted > i64(len(state.data)) {
		return 0, false
	}
	return int(wanted), true
}

@(private = "file")
find_named :: proc "contextless" (magic: ^Magic, name: cstring) -> ^Rule {
	key := Rule {
		name = name,
	}
	return (^Rule)(util.rz_rbtree_find(magic.named_rules, &key, compare_name, nil))
}

// Test the rule at its offset and then its children.
@(private = "file")
match_rule :: proc "contextless" (state: ^State, rule: ^Rule, depth: int) -> Progress {
	if depth > MAX_DEPTH {
		when BUILD_DEBUG {
			util.rz_log(#procedure, #file, #line, .Debug, nil, "rules are nested too deeply\n")
		}
		return .Aborted
	}
	offset, is_inside := rule_offset(state, rule)
	if !is_inside {
		return .Next
	}
	state.offset = offset
	outcome := test_rule(state, rule)
	when BUILD_DEBUG {
		if outcome == .Failed || outcome == .Unsupported {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"test %s/%c failed\n" if outcome == .Failed else "test %s/%c not implemented\n",
				rule.type_string,
				c.int(rule.test_operator),
			)
		}
	}
	if !is_accepted(rule, outcome) {
		return .Next
	}
	when BUILD_DEBUG {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Debug,
			nil,
			"test %s/%c matched at offset %lld (now %zu): '%s'\n",
			rule.type_string,
			c.int(rule.test_operator),
			c.longlong(offset),
			c.size_t(state.offset),
			rule.result if rule.result != nil else "",
		)
	}
	if rule.type == .Use {
		// "^name" uses the rules with reversed byte orders.
		name := ([^]u8)(rule.name)
		is_reversed := name[0] == '^'
		named := find_named(rule.root, cstring(name[1:] if is_reversed else name))
		if named == nil {
			when BUILD_DEBUG {
				util.rz_log(#procedure, #file, #line, .Debug, nil, "no name found for use %s\n", rule.name)
			}
			return .Next
		}
		when BUILD_DEBUG {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Debug,
				nil,
				"use %s at offset %lld\n",
				rule.name,
				c.longlong(offset),
			)
		}
		if !match_children(state, named, offset, is_reversed, depth + 1) {
			return .Aborted
		}
	}
	if !match_children(state, rule, state.start, state.is_reversed, depth + 1) {
		return .Aborted
	}
	state.has_match = rule.type != .Clear
	return .Found if rule.result != nil else .Next
}

// Returns the description of data, which the caller frees, or nil if there is
// none. Only considers the rules which are for text or those which are not.
match_data :: proc "contextless" (magic: ^Magic, data: []u8, is_text: bool) -> cstring {
	state: State = ---
	state.output[0] = 0
	state.data = data
	state.start = 0
	state.is_reversed = false
	state.has_match = false
	iterator := util.rz_rbtree_first(magic.rules)
	for iterator.length > 0 {
		rule := (^Rule)(iterator.path[iterator.length - 1])
		util.rz_rbtree_iter_next(&iterator)
		state.offset = 0
		if (rule.text != 0) == is_text && match_rule(&state, rule, 0) != .Next {
			break
		}
	}
	if state.output[0] == 0 {
		return nil
	}
	return util.rz_str_dup(cstring(raw_data(&state.output)))
}
