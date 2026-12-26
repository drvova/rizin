// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_core

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The shortcut of a jump at a position: either its number, or letters like ABCd, which are digits
// of base 26. The last one is in lower case, the others are omitted if they are 0.
@(export)
rz_core_set_asmqjmps :: proc "c" (core: ^Core, text: [^]u8, size: c.size_t, position: c.int) {
	if !core.is_asmqjmps_letter {
		libc.snprintf(text, size, "%d", position)
		return
	}
	// C divides by an unsigned number, so the positions below 1 become huge.
	rest := u64(i64(position - 1))
	divisor := u64(ASMQJMPS_MAX_LETTERS / ASMQJMPS_LETTERS)
	length: c.size_t
	for _ in 0 ..< ASMQJMPS_LEN_LETTERS - 1 {
		digit := i32(rest / divisor)
		rest %= divisor
		if digit > 0 && length < size {
			text[length] = u8(digit + 'A' - 1)
			length += 1
		}
		divisor /= ASMQJMPS_LETTERS
	}
	if length < size {
		text[length] = 'a' + u8(rest % ASMQJMPS_LETTERS)
		length += 1
	}
	text[length] = 0
}

@(private = "file")
position_of_letters :: proc "contextless" (text: string) -> (position: int, ok: bool) {
	if len(text) < 1 || len(text) > ASMQJMPS_LEN_LETTERS {
		return 0, false
	}
	last := len(text) - 1
	for i in 0 ..< last {
		if libc.isupper(c.int(text[i])) == 0 {
			return 0, false
		}
		position = position * ASMQJMPS_LETTERS + int(text[i]) - 'A' + 1
	}
	if libc.islower(c.int(text[last])) == 0 {
		return 0, false
	}
	return position * ASMQJMPS_LETTERS + int(text[last]) - 'a' + 1, true
}

// The address of a shortcut, or max(u64).
@(export)
rz_core_get_asmqjmps :: proc "c" (core: ^Core, text: cstring) -> u64 {
	if core.asmqjmps == nil {
		return max(u64)
	}
	position: int
	if core.is_asmqjmps_letter {
		ok: bool
		if position, ok = position_of_letters(string(text)); !ok {
			return max(u64)
		}
	} else {
		bytes := ([^]i8)(rawptr(text))
		if bytes[0] <= '0' || bytes[1] > '9' {
			return max(u64)
		}
		position = int(bytes[0]) - '0'
	}
	return core.asmqjmps[position] if position <= int(core.asmqjmps_count) else max(u64)
}

// Returns an owned shortcut for the address, which is added unless it has one, or nil if there are
// too many. Only the shortcuts of letters can grow.
@(export)
rz_core_add_asmqjmp :: proc "c" (core: ^Core, addr: u64) -> cstring {
	if core.asmqjmps == nil {
		return nil
	}
	if core.is_asmqjmps_letter {
		if core.asmqjmps_count >= ASMQJMPS_MAX_LETTERS {
			return nil
		}
		if core.asmqjmps_count >= core.asmqjmps_size - 2 {
			size := core.asmqjmps_size * 2
			grown := util.realloc(core.asmqjmps, c.size_t(size) * size_of(u64))
			if grown == nil {
				return nil
			}
			core.asmqjmps = ([^]u64)(grown)
			core.asmqjmps_size = size
		}
	}
	if core.asmqjmps_count >= core.asmqjmps_size - 1 {
		return nil
	}
	position: c.int
	for position <= core.asmqjmps_count && core.asmqjmps[position] != addr {
		position += 1
	}
	if position > core.asmqjmps_count {
		core.asmqjmps_count = position
		core.asmqjmps[position] = addr
	}
	// The first element is unused.
	if position < 1 {
		return nil
	}
	text: [ASMQJMPS_LEN_LETTERS + 1]u8
	rz_core_set_asmqjmps(core, raw_data(&text), len(text), position)
	return util.rz_str_dup(cstring(raw_data(&text)))
}
