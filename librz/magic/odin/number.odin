// SPDX-FileCopyrightText: 2015 Nicholas Marriott <nicm@openbsd.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_magic

import "core:c/libc"
import util "rz:util/odin"

// Parse a number with the prefix of its base, or a hexadecimal one without. An
// 'L' behind it is skipped. Returns the rest of text, which is text itself if
// there is no number, or nil if text is empty or negative or the number is too
// large.
parse_unsigned :: proc "contextless" (text: [^]u8, value: ^u64) -> [^]u8 {
	if text[0] == '-' || text[0] == 0 {
		return nil
	}
	end: [^]u8
	libc.errno()^ = 0
	if digits, _ := util.binary_digits(cstring(text)); digits != nil {
		value^ = u64(libc.strtoull(digits, &end, 2))
	} else {
		value^ = u64(libc.strtoull(cstring(text), &end, 0))
		if end == text {
			value^ = u64(libc.strtoull(cstring(text), &end, 16))
		}
	}
	if libc.errno()^ == libc.ERANGE && value^ == max(u64) {
		return nil
	}
	return end[1:] if end[0] == 'L' else end
}

// Same as parse_unsigned(), but accepts a sign. Numbers which are too low are
// replaced by the lowest one.
parse_signed :: proc "contextless" (text: [^]u8, value: ^i64) -> [^]u8 {
	if text[0] == 0 {
		return nil
	}
	end: [^]u8
	libc.errno()^ = 0
	if digits, is_negative := util.binary_digits(cstring(text)); digits != nil {
		// The sign is in front of the prefix.
		magnitude := u64(libc.strtoull(digits, &end, 2))
		limit := u64(max(i64)) + u64(is_negative)
		if magnitude > limit {
			libc.errno()^ = libc.ERANGE
			magnitude = limit
		}
		value^ = i64(-magnitude if is_negative else magnitude)
	} else {
		value^ = i64(libc.strtoll(cstring(text), &end, 0))
		if end == text {
			value^ = i64(libc.strtoll(cstring(text), &end, 16))
		}
	}
	if libc.errno()^ == libc.ERANGE && value^ == max(i64) {
		return nil
	}
	return end[1:] if end[0] == 'L' else end
}
