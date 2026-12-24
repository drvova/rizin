// SPDX-FileCopyrightText: 2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Strings with at least this percentage of the same character are ignored.
@(private = "file")
MAX_CHARACTER_PERCENTAGE :: 60

@(private = "file")
IPV4_SEGMENTS :: 4

@(private = "file")
is_digit :: #force_inline proc "contextless" (character: u8) -> bool {
	return character - '0' < 10
}

@(private = "file")
is_lower :: #force_inline proc "contextless" (character: u8) -> bool {
	return character - 'a' < 26
}

@(private = "file")
is_upper :: #force_inline proc "contextless" (character: u8) -> bool {
	return character - 'A' < 26
}

// Whether the string is too short or has too few letters for a real one.
@(private = "file")
is_false_positive :: proc "contextless" (text: string) -> bool {
	if len(text) <= 2 || text[0] == '_' {
		return false
	}
	if len(text) < 10 {
		return true
	}
	lower, upper, digits, others: int
	for character in transmute([]u8)text {
		switch {
		case is_digit(character):
			digits += 1
		case is_lower(character):
			lower += 1
		case is_upper(character):
			upper += 1
		case character == '\\':
			// It counts twice for the escape sequence.
			others += 2
		case:
			others += 1
		}
	}
	return others >= digits + lower + upper || lower < 3
}

// Whether the comma separated rules in bin.strpurge remove the string at the
// address. A rule is `true` for likely false positives, `all`, an address or a
// range of addresses. The last matching rule counts, and those with a leading
// `!` keep the string.
@(export)
rz_bin_strpurge :: proc "c" (bin: ^Bin, text: cstring, address: u64) -> c.bool {
	if bin.strpurge == nil {
		return false
	}
	rules := ([^]u8)(util.rz_str_dup(bin.strpurge))
	if rules == nil {
		return false
	}
	defer util.free(rules)
	count := util.rz_str_split(rules, ',')
	purge := false
	rule := rules
	for _ in 0 ..< count {
		length := int(util.strlen(cstring(rule)))
		next := rule[length + 1:]
		purge = apply_purge_rule(cstring(rule), text, address, purge)
		rule = next
	}
	return purge
}

@(private = "file")
apply_purge_rule :: proc "contextless" (rule, text: cstring, address: u64, purge: bool) -> bool {
	rule := rule
	if string(rule) == "true" && is_false_positive(string(text)) {
		return true
	}
	matching := true
	if ([^]u8)(rule)[0] == '!' {
		matching = false
		rule = cstring(([^]u8)(rule)[1:])
	}
	if string(rule) == "all" {
		return matching
	}
	if separator := libc.strchr(rule, '-'); separator != nil {
		separator[0] = 0
		from := util.rz_num_get(nil, rule)
		rule = cstring(separator[1:])
		if address >= from && address <= util.rz_num_get(nil, rule) {
			return matching
		}
	}
	// An expression without a value is 0.
	value := util.rz_num_get(nil, rule)
	if (value != 0 || ([^]u8)(rule)[0] == '0') && address == value {
		return matching
	}
	return purge
}

@(private = "file")
character_percentage :: proc "contextless" (character: u8, text: string) -> int {
	count := 0
	for other in transmute([]u8)text {
		count += int(other == character)
	}
	return count * 100 / len(text)
}

@(private = "file")
is_upper_case :: proc "contextless" (text: string) -> bool {
	found, escaped := false, false
	for character in transmute([]u8)text {
		switch {
		case character == ' ', escaped && (character == 't' || character == 'n' || character == 'r'):
		case character >= 0x80, is_lower(character):
			return false
		case is_upper(character):
			found = true
		}
		escaped = !escaped && character == '\\'
	}
	if !found || character_percentage(text[0], text) >= MAX_CHARACTER_PERCENTAGE {
		return false
	}
	// There is a second character, because a single one is all of the text.
	return character_percentage(text[1], text) < MAX_CHARACTER_PERCENTAGE
}

@(private = "file")
has_ipv4_address :: proc "contextless" (text: string) -> bool {
	segment, value := 0, 0
	digit := false
	for character in transmute([]u8)text {
		switch {
		case is_digit(character):
			if segment == IPV4_SEGMENTS - 1 {
				return true
			}
			// Every larger value is invalid as well.
			value = min(value * 10 + int(character - '0'), 256)
			digit = true
			continue
		case character == '.' && digit && value < 256:
			segment += 1
		case:
			segment = 0
		}
		value = 0
		digit = false
	}
	return false
}

@(private = "file")
contains_after_first :: proc "contextless" (text: cstring, character: u8) -> bool {
	return !util.str_is_empty(text) && libc.strchr(cstring(([^]u8)(text)[1:]), c.int(character)) != nil
}

@(private = "file")
matches_kind :: proc "contextless" (kind: u8, text: cstring) -> bool {
	switch kind {
	case 'U':
		return is_upper_case(string(text))
	case 'a':
		for character in transmute([]u8)string(text) {
			if character < ' ' || character > '~' {
				return false
			}
		}
	case 'e':
		return contains_after_first(text, '@') && contains_after_first(text, '.')
	case 'f':
		return contains_after_first(text, '%')
	case 'u':
		return util.strstr(text, "://") != nil
	case 'i':
		return has_ipv4_address(string(text))
	case 'p':
		return ([^]u8)(text)[0] == '/'
	case '8':
		for character in transmute([]u8)string(text) {
			if character >= 0x80 {
				return true
			}
		}
		return false
	}
	return true
}

// Whether to keep the string according to bin.strpurge and bin.strfilter,
// which selects e.g. only URLs.
@(export)
rz_bin_string_filter :: proc "c" (bin: ^Bin, text: cstring, address: u64) -> c.bool {
	return !rz_bin_strpurge(bin, text, address) && matches_kind(u8(bin.strfilter), text)
}
