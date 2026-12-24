// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Replaces a number in the text of an instruction by a name or by another
// notation.
package rz_arch

import "core:c"
import "core:c/libc"
import flag "rz:flag/odin"
import regs "rz:reg/odin"
import syscall "rz:syscall/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
ESCAPE :: 0x1b

@(private = "file")
COLOR_RESET :: "\x1b[0m"

// Mirrors RZ_REG_NAME_PC.
@(private = "file")
ROLE_PC :: 0

// Mirrors the values of Analysis_Hint.immbase which are no base.
@(private = "file")
Notation :: enum c.int {
	Unchanged      = 0,
	Characters     = 1,
	Binary         = 2,
	Port           = 3,
	Octal          = 8,
	Decimal        = 10,
	Unsigned       = 11,
	IPv4_Address   = 32,
	Syscall        = 80,
}

@(private = "file")
Number_Text :: [256]u8

@(private = "file")
Architecture_Traits :: struct {
	is_x86, is_arm, is_c166: bool,
}

// The arguments of rz_parse_filter(), and the operand.
@(private = "file")
Filter :: struct {
	p:          ^Parse,
	address:    u64,
	flags:      ^flag.Flag,
	hint:       ^Analysis_Hint,
	// On the heap, because it is allocated again when it becomes longer.
	operand:    [^]u8,
	output:     [^]u8,
	size:       c.int,
	big_endian: bool,
	using traits: Architecture_Traits,
}

@(private = "file")
Outcome :: enum {
	// Continue with the next number.
	Skipped,
	// The output is written.
	Written,
	// There is no name for the number.
	Unknown,
}

@(private = "file")
contains :: #force_inline proc "contextless" (text, part: cstring) -> bool {
	return util.strstr(text, part) != nil
}

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character >= '0' && character <= '9'
}

@(private = "file")
is_hex_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		return true
	}
	return false
}

@(private = "file")
is_ascii :: proc "contextless" (text: [^]u8) -> bool {
	for index := 0; text[index] != 0; index += 1 {
		if text[index] >= 0x80 {
			return false
		}
	}
	return true
}

// Returns the length of the color at the start of text, "ESC[<digits and ;>m",
// or 0.
@(private = "file")
color_length :: proc "contextless" (text: [^]u8) -> int {
	if text[0] != ESCAPE || text[1] != '[' {
		return 0
	}
	length := 2
	for is_digit(text[length]) || text[length] == ';' {
		length += 1
	}
	return length + 1 if text[length] == 'm' else 0
}

// A number which follows one of these belongs to a name.
@(private = "file")
is_name_character :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z', '_', '.', '*':
		return true
	}
	return false
}

// Same as find_number(), for text which is not ASCII. The regular expressions
// know which characters are letters or digits.
@(private = "file")
find_number_unicode :: proc "contextless" (text: [^]u8) -> int {
	is_colored := util.rz_regex_contains(
		"\x1b\\[[0-9;]*m",
		cstring(text),
		util.REGEX_ZERO_TERMINATED,
		util.REGEX_EXTENDED,
		0,
	)
	pattern: cstring = "(([^\\w.*]|^)(?<number>(0x[a-fA-F0-9]+)|\\d+))"
	if is_colored {
		pattern = "((?:[^\\w.*\x1b]|^)(?:\x1b\\[[0-9;]*m)+(?<number>(0x[a-fA-F0-9]+)|\\d+))"
	}
	regex := util.rz_regex_new(pattern, util.REGEX_EXTENDED, 0, nil)
	if regex == nil {
		return -1
	}
	defer util.rz_regex_free(regex)
	matches := util.rz_regex_match_first(regex, cstring(text), util.REGEX_ZERO_TERMINATED, 0, 0)
	if matches == nil {
		return -1
	}
	defer util.rz_pvector_free(matches)
	group := util.rz_regex_get_group_idx_by_name(regex, "number")
	groups := util.pointers(matches)
	if group < 0 || int(group) >= len(groups) {
		return -1
	}
	return int((^util.Regex_Match)(groups[group]).start)
}

// Returns the index of the first number in text, or -1. Numbers in names and in
// colors are ignored. If text has colors, the number must have one, too.
@(private = "file")
find_number :: proc "contextless" (text: [^]u8) -> int {
	is_colored := false
	for index := 0; text[index] != 0; index += 1 {
		if text[index] >= 0x80 {
			return find_number_unicode(text)
		}
		is_colored ||= color_length(text[index:]) > 0
	}
	is_after_name := false
	for index := 0; text[index] != 0; {
		character := text[index]
		if !is_colored {
			if is_digit(character) && !is_after_name {
				return index
			}
		} else if character == ESCAPE && !is_after_name {
			end := index
			for {
				length := color_length(text[end:])
				if length == 0 {
					break
				}
				end += length
			}
			if end > index && is_digit(text[end]) {
				return end
			}
			// A color must not follow an escape character, which is no color.
			is_after_name = true
			index += 1
			continue
		}
		is_after_name = is_name_character(character) || (is_colored && character == ESCAPE)
		index += 1
	}
	return -1
}

// Returns whether text is the instruction "lea" of x86, which can be colored.
@(private = "file")
is_lea :: proc "contextless" (text: [^]u8) -> bool {
	if text[0] != ESCAPE {
		return bool(util.rz_str_startswith_icase(cstring(text), "lea")) && text[3] == ' ' && text[4] != 0
	}
	if !is_ascii(text) {
		regex := util.rz_regex_new(
			"(^\x1b\\[\\d{1,3}mlea\x1b\\[0m.+)",
			util.REGEX_EXTENDED | util.REGEX_CASELESS,
			0,
			nil,
		)
		if regex == nil {
			return false
		}
		defer util.rz_regex_free(regex)
		return(
			util.rz_regex_match(regex, cstring(text), util.REGEX_ZERO_TERMINATED, 0, 0) !=
			util.REGEX_ERROR_NOMATCH \
		)
	}
	if text[1] != '[' {
		return false
	}
	length := 2
	for length < 5 && is_digit(text[length]) {
		length += 1
	}
	NAME :: "mlea\x1b[0m"
	if length == 2 || !util.rz_str_startswith_icase(cstring(text[length:]), NAME) {
		return false
	}
	next := text[length + len(NAME)]
	return next != 0 && next != '\n'
}

// Flags of the plugins of binaries, whose names contain no '.', are only used if
// they are an entry point.
@(private = "file")
is_shown_flag :: proc "contextless" (item: ^flag.Flag_Item) -> bool {
	return(
		item != nil &&
		(contains(item.name, "main") || contains(item.name, "entry") || contains(item.name, ".")) \
	)
}

// Returns the length of the number at the start of text, which is hexadecimal
// with the prefix "0x" or the suffix 'h', or decimal.
@(private = "file")
number_length :: proc "contextless" (text: [^]u8) -> int {
	length := 0
	if text[0] == '0' && text[1] == 'x' {
		length = 2
	}
	for is_hex_digit(text[length]) {
		length += 1
	}
	if text[1] != 'x' || text[0] != '0' {
		switch text[length] {
		case 'h', 'H':
			length += 1
		}
	}
	return length
}

// Replace the names of all registers in the operand by their roles.
@(private = "file")
replace_registers :: proc "contextless" (state: ^Filter, with_32_bits: bool) {
	reg := state.p.analb.analysis.reg
	for id in c.int(0) ..< 64 {
		name := regs.rz_reg_get_name(reg, id)
		if name == nil || id == ROLE_PC {
			continue
		}
		role := regs.rz_reg_get_role(id)
		if role == nil {
			return
		}
		state.operand = util.rz_str_replace(state.operand, name, role, 1)
		if with_32_bits && state.operand != nil && ([^]u8)(name)[0] == 'r' {
			half := ([^]u8)(util.rz_str_dup(name))
			if half != nil {
				half[0] = 'e'
				state.operand = util.rz_str_replace(state.operand, cstring(half), role, 1)
				util.free(half)
			}
		}
		if state.operand == nil {
			return
		}
	}
}

// Write the operand with the text from start to end replaced by value. The
// operand is cut at start.
@(private = "file")
write_output :: proc "contextless" (state: ^Filter, start, end: int, value: cstring) {
	rest := cstring(state.operand[end:]) if start != end else ""
	state.operand[start] = 0
	util.snprintf(state.output, c.size_t(state.size), "%s%s%s", state.operand, value, rest)
}

// Shorten name, which is on the heap, to its last part if it is longer than the
// limit.
@(private = "file")
shorten_name :: proc "contextless" (name: cstring, limit: c.int) -> cstring {
	length := util.strlen(name) if name != nil else 0
	if limit <= 0 || length <= c.size_t(limit) {
		return name
	}
	defer util.free(rawptr(name))
	underscores := util.rz_str_rstr(name, "__")
	colons := util.rz_str_rstr(name, "::")
	if underscores != nil || colons != nil {
		part := cstring(rawptr(max(uintptr(rawptr(underscores)), uintptr(rawptr(colons)))))
		return util.rz_str_newf("%s%s", cstring("(cxx)") if colons != nil else "(...)", part)
	}
	part := util.rz_str_rstr(name, "_")
	if part == nil {
		return util.rz_str_newf("..%s", ([^]u8)(name)[length - c.size_t(limit):])
	}
	return util.rz_str_newf("..%s", ([^]u8)(part)[1:])
}

// The address in "lea reg, [flag]" was calculated already, so remove the
// brackets around the flag, which starts at start in the output.
@(private = "file")
remove_lea_brackets :: proc "contextless" (output: [^]u8, start, length: int) {
	is_colored := false
	right := start + length
	for output[right] == ESCAPE {
		right += int(libc.strcspn(cstring(output[right:]), "m"))
		if output[right] != 0 {
			right += 1
		}
		is_colored = true
	}
	if output[right] != ']' {
		return
	}
	left := start - 1
	for left >= 0 && (output[left] != '[' || (left > 0 && output[left - 1] == ESCAPE)) {
		left -= 1
	}
	if left < 0 {
		return
	}
	// Keep the color of the flag.
	source := start - 1
	for source > left && output[source] != ESCAPE {
		source -= 1
	}
	if source == left {
		source = start
	}
	end := left + start + length - source
	libc.memmove(output[left:], output[source:], c.size_t(start + length - source))
	if is_colored && right - (start + length) + 2 >= len(COLOR_RESET) {
		end += copy(output[end:][:len(COLOR_RESET)], COLOR_RESET)
	}
	rest := output[right + 1:]
	libc.memmove(output[end:], rest, util.strlen(cstring(rest)) + 1)
}

@(private = "file")
show_function :: proc "contextless" (state: ^Filter, function: ^Analysis_Function, start, end: int) {
	name := function.name
	if state.flags != nil && state.flags.realnames {
		item := state.p.flag_get(state.flags, function.addr)
		if item != nil && item.realname != nil {
			name = item.realname
		}
	}
	write_output(state, start, end, name)
}

// Replace the number by the label of function, which may be nil, or by a flag.
@(private = "file")
show_flag :: proc "contextless" (
	state: ^Filter,
	function: ^Analysis_Function,
	number: u64,
	start, end: int,
) -> Outcome {
	p, flags := state.p, state.flags
	is_lea := state.is_x86 && is_lea(state.operand)
	has_no_brackets := false
	item := p.flag_get(flags, number)
	if (item == nil || state.is_arm) && p.subrel_addr != 0 {
		has_no_brackets = is_lea || state.is_arm
		item = p.flag_get(flags, p.subrel_addr)
	}
	if item != nil && util.rz_str_startswith(item.name, "section.") {
		item = flag.rz_flag_get_i(flags, number)
	}
	label := p.label_get(function, number) if function != nil else nil
	if label == nil && !is_shown_flag(item) {
		return .Unknown
	}
	// A label has no flag space.
	space := item.space if item != nil else nil
	if p.notin_flagspace != nil {
		if p.flagspace == space {
			return .Skipped
		}
	} else if p.flagspace != nil && p.flagspace != space {
		return .Skipped
	}
	start, end := start, end
	if has_no_brackets && start != end && state.operand[end] == ']' {
		end += 1
		bracket := start - 1
		for bracket > 0 && state.operand[bracket] != '[' {
			bracket -= 1
		}
		if bracket > 0 {
			start = bracket
		}
	}
	name: cstring
	if label != nil {
		name = util.rz_str_newf(".%s", label)
	} else {
		name = util.rz_str_dup(item.realname if flags.realnames else item.name)
	}
	name = shorten_name(name, p.maxflagnamelen)
	defer util.free(rawptr(name))
	write_output(state, start, end, name if name != nil else "")
	length := int(util.strlen(name)) if name != nil else 0
	if p.subrel_addr == 0 || !is_lea || length == 0 {
		return .Written
	}
	output := cstring(state.output)
	// The brackets are needed if there is another term.
	if libc.strchr(output, '[') != nil && (libc.strchr(output, '+') != nil || libc.strchr(output, '*') != nil) {
		return .Written
	}
	if start + length <= int(util.strlen(output)) {
		remove_lea_brackets(state.output, start, length)
	}
	return .Written
}

// Replace an address by its distance to the one of the instruction in the
// operand. Returns the end of the replacement, or false if there is no memory.
@(private = "file")
replace_near_address :: proc "contextless" (state: ^Filter, number: u64, start, end: int) -> (new_end: int, ok: bool) {
	if number == max(u64) {
		return end, true
	}
	relative: [32]u8
	length := 2
	if number == state.address {
		relative[0], relative[1] = '$', '$'
	} else {
		tail := util.rz_num_tail_base(nil, state.address, number)
		if tail == max(u64) {
			return end, true
		}
		length = int(util.snprintf(raw_data(relative[:]), len(relative), "..%llx", c.ulonglong(tail)))
	}
	rest := start
	for state.operand[rest] == 'x' || is_hex_digit(state.operand[rest]) {
		rest += 1
	}
	state.operand[start] = 0
	joined := util.rz_str_newf("%s%s%s", state.operand, raw_data(relative[:]), state.operand[rest:])
	if joined == nil {
		return 0, false
	}
	util.free(state.operand)
	state.operand = ([^]u8)(joined)
	return start + length, true
}

// Replace the number by the member of the enum of the hint, or by several ones
// which are combined with OR.
@(private = "file")
show_enum :: proc "contextless" (state: ^Filter, number: u64, start, end: int) -> bool {
	analysis := state.p.analb.analysis
	name := state.hint.enum_name
	if util.str_is_empty(name) || analysis == nil || analysis.typedb == nil {
		return false
	}
	value: cstring
	if member := types.rz_type_db_enum_member_by_val(analysis.typedb, name, number); member != nil {
		value = util.rz_str_newf("%s.%s", name, member)
	} else {
		value = types.rz_type_db_enum_get_bitfield(analysis.typedb, name, number)
	}
	if value == nil {
		return false
	}
	defer util.free(rawptr(value))
	write_output(state, start, end, value)
	return true
}

@(private = "file")
is_in_brackets :: proc "contextless" (state: ^Filter, end: int) -> bool {
	depth := 0
	for index := 0; index < end; index += 1 {
		switch state.operand[index] {
		case ESCAPE:
			for index < end - 1 && state.operand[index] != 'm' {
				index += 1
			}
		case '[':
			depth += 1
		case ']':
			depth -= 1
		}
	}
	return depth > 0
}

// Write the bytes of number in quotes, without the leading ones which are 0.
@(private = "file")
format_characters :: proc "contextless" (text: ^Number_Text, number: u64, big_endian: bool) {
	text^ = {}
	text[0] = '\''
	length := 1
	for rest := number; rest != 0; {
		character: u8
		if big_endian {
			character = u8(rest)
			rest >>= 8
		} else {
			character = u8(rest >> 56)
			rest <<= 8
		}
		switch {
		case length == 1 && character == 0:
		case character >= ' ' && character <= '~':
			text[length] = character
			length += 1
		case:
			length += int(util.snprintf(raw_data(text[length:]), 5, "\\x%2.2x", c.uint(character)))
		}
	}
	text[length] = '\''
}

// The bytes of the port are swapped, because it is a big endian number.
@(private = "file")
port_number :: proc "contextless" (number: u64, big_endian: bool) -> u16 {
	switch {
	case big_endian:
		return u16(number)
	case number >> 32 != 0:
		return u16(number >> 56) | u16(number >> 40) & 0xff00
	case number >> 16 != 0:
		return u16(number >> 24) & 0xff | u16(number >> 8) & 0xff00
	}
	return u16(number >> 8) & 0xff | u16(number << 8)
}

// Returns whether the operand has the name of a general purpose register with 32
// bits.
@(private = "file")
has_32_bit_register :: proc "contextless" (state: ^Filter) -> bool {
	if state.p.analb.analysis == nil {
		return false
	}
	list := regs.rz_reg_get_list(state.p.analb.analysis.reg, c.int(regs.Register_Type.Gpr))
	if list == nil {
		return false
	}
	for node := list.head; node != nil; node = node.next {
		item := (^regs.Item)(node.val)
		if item.size == 32 && util.rz_str_casestr(cstring(state.operand), item.name) != nil {
			return true
		}
	}
	return false
}

// Write the number in the notation of the hint. text has the number as it is in
// the operand.
@(private = "file")
format_number :: proc "contextless" (state: ^Filter, text: ^Number_Text, number: u64) {
	output := raw_data(text[:])
	switch Notation(state.hint.immbase) {
	case .Unchanged:
	case .Characters:
		format_characters(text, number, state.big_endian)
	case .Binary:
		util.rz_num_to_bits(output, number)
		length := util.strlen(cstring(output))
		text[length] = 'b'
		text[length + 1] = 0
	case .Port:
		util.snprintf(output, len(text), "htons (%d)", c.int(port_number(number, state.big_endian)))
	case .Octal:
		util.snprintf(output, len(text), "0%o", c.int(number))
	case .Decimal:
		if has_32_bit_register(state) {
			util.snprintf(output, len(text), "%d", i32(number))
		} else {
			util.snprintf(output, len(text), "%lld", c.longlong(number))
		}
	case .Unsigned:
		util.snprintf(output, len(text), "%llu", c.ulonglong(number))
	case .IPv4_Address:
		util.snprintf(
			output,
			len(text),
			"%d.%d.%d.%d",
			c.int(number & 0xff),
			c.int(number >> 8 & 0xff),
			c.int(number >> 16 & 0xff),
			c.int(number >> 24 & 0xff),
		)
	case .Syscall:
		if state.p.analb.analysis == nil || state.p.analb.analysis.syscall == nil {
			return
		}
		item := syscall.rz_syscall_get(state.p.analb.analysis.syscall, c.int(number), -1)
		if item == nil {
			util.snprintf(output, len(text), "unknown()")
			return
		}
		util.snprintf(output, len(text), "%s()", item.name)
		syscall.rz_syscall_item_free(item)
	case:
		util.snprintf(output, len(text), "0x%llx", c.ulonglong(number))
	}
}

// Replace the number as the hint requires. index is the one of the number in the
// operand.
@(private = "file")
show_hint :: proc "contextless" (state: ^Filter, number: u64, start, end, index: int) -> Outcome {
	hint := state.hint
	if index != int(hint.nword) {
		return .Skipped
	}
	if hint.offset != nil {
		write_output(state, start, end, hint.offset)
		return .Written
	}
	if show_enum(state, number, start, end) {
		return .Written
	}
	if hint.immbase == c.int(Notation.Characters) && is_in_brackets(state, start) {
		return .Skipped
	}
	text: Number_Text
	digits := state.operand[start:]
	length := min(number_length(digits), len(text) - 2)
	copy(text[:length], digits[:length])
	format_number(state, &text, number)
	write_output(state, start, end, cstring(raw_data(text[:])))
	return .Written
}

@(private = "file")
end_of_operand :: proc "contextless" (state: ^Filter, start: int) -> int {
	end := start
	for {
		switch state.operand[end] {
		case 0, ' ', '\t', '\n', '\r', ',', ';', ']', '(', ')', '{', '}', '[', ESCAPE:
			return end
		case ':':
			if !state.is_x86 {
				return end
			}
		}
		end += 1
	}
}

// Returns the end of the number with a fraction at start, or start if there is
// none.
@(private = "file")
end_of_fraction :: proc "contextless" (text: [^]u8, start: int) -> int {
	end := start
	for is_digit(text[end]) {
		end += 1
	}
	if text[end] != '.' || !is_digit(text[end + 1]) {
		return start
	}
	end += 1
	for is_digit(text[end]) {
		end += 1
	}
	return end
}

// Substitute one number. Returns whether the output is written.
@(private = "file")
substitute :: proc "contextless" (state: ^Filter) -> bool {
	p := state.p
	if p.subreg {
		replace_registers(state, false)
		if state.is_x86 && state.operand != nil {
			replace_registers(state, true)
		}
		if state.operand == nil {
			return false
		}
	}
	position := 0
	for index := 0; ; index += 1 {
		offset := find_number(state.operand[position:])
		if offset < 0 {
			return false
		}
		start := position + offset
		if fraction_end := end_of_fraction(state.operand, start); fraction_end != start {
			position = fraction_end
			continue
		}
		end := end_of_operand(state, start)
		// Only the number is evaluated, not the text after it.
		separator := state.operand[end]
		state.operand[end] = 0
		number := util.rz_num_math_ut64(nil, cstring(state.operand[start:]))
		state.operand[end] = separator
		position = end
		if number >= u64(p.minval) {
			function := p.analb.get_fcn_in(p.analb.analysis, number, 0)
			if function != nil && function.addr == number {
				show_function(state, function, start, end)
				return true
			}
			if state.flags != nil {
				#partial switch show_flag(state, function, number, start, end) {
				case .Written:
					return true
				case .Skipped:
					continue
				}
				if p.subtail {
					ok: bool
					end, ok = replace_near_address(state, number, start, end)
					if !ok {
						return false
					}
					position = end
				}
			}
		}
		if state.hint != nil && !state.is_c166 {
			if show_hint(state, number, start, end, index) == .Written {
				return true
			}
		}
	}
}

@(private = "file")
architecture_traits :: proc "contextless" (p: ^Parse) -> (traits: Architecture_Traits) {
	analysis := p.analb.analysis
	if analysis != nil && analysis.cur != nil && analysis.cur.arch != nil {
		traits.is_c166 = contains(analysis.cur.arch, "c166")
	}
	if p.cur != nil && p.cur.name != nil {
		traits.is_x86 = contains(p.cur.name, "x86") || contains(p.cur.name, "m68k")
		traits.is_arm = contains(p.cur.name, "arm")
	}
	return
}

// Write operand to output, which has size bytes, and replace one number by the
// name of a function, label or flag, or as hint requires. flags and hint may be
// nil. operand is not changed and must not overlap with output. Returns the
// result of the plugin, which can change the output, or false.
@(export)
rz_parse_filter :: proc "c" (
	p: ^Parse,
	address: u64,
	flags: ^flag.Flag,
	hint: ^Analysis_Hint,
	operand, output: cstring,
	size: c.int,
	big_endian: c.bool,
) -> c.bool {
	state := Filter {
		p          = p,
		address    = address,
		flags      = flags,
		hint       = hint,
		operand    = ([^]u8)(util.rz_str_dup(operand)),
		output     = ([^]u8)(output),
		size       = size,
		big_endian = bool(big_endian),
		traits     = architecture_traits(p),
	}
	if state.operand != nil && !substitute(&state) && state.operand != nil {
		// The cut can be inside of a color, whose rest must not be shown.
		if util.rz_str_ncpy(state.output, cstring(state.operand), c.size_t(size)) >= c.size_t(size) {
			util.rz_str_ansi_trim(state.output, -1, c.int(util.rz_str_ansi_len(output)))
		}
	}
	util.free(state.operand)
	if p.cur == nil || p.cur.filter == nil {
		return false
	}
	return p.cur.filter(p, address, flags, operand, output, size, big_endian) != 0
}

// Same as rz_parse_filter() without flags and a hint. Returns the output.
@(export)
rz_parse_filter_dup :: proc "c" (p: ^Parse, address: u64, operand: cstring) -> cstring {
	SIZE :: 256
	if operand == nil {
		return nil
	}
	output := cstring(util.calloc(SIZE, 1))
	if output != nil {
		rz_parse_filter(p, address, nil, nil, operand, output, SIZE, false)
	}
	return output
}
