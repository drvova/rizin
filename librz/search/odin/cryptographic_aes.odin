// SPDX-FileCopyrightText: 2024-2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024-2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2007 Victor Muñoz
// SPDX-License-Identifier: CC0-1.0

// Finds expanded AES keys in memory.
//
// The algorithm was discovered and developed by Victor Muñoz, who published its
// source at 24c3 in December 2007.
package rz_search

import "base:intrinsics"

// The expanded key has to be followed by this many bytes of round keys.
AES_CHECKED_SIZE :: 8

@(private = "file", rodata)
s_box := AES_SBOX

// Checks if data starts with a key of KEY_SIZE bytes and the first two words
// which follow from it. Performance critical.
is_aes_key :: #force_inline proc "contextless" (data: []u8, $KEY_SIZE: int) -> bool #no_bounds_check {
	if len(data) < KEY_SIZE + AES_CHECKED_SIZE {
		return false
	}
	key := raw_data(data)
	word :: #force_inline proc "contextless" (bytes: [^]u8) -> u32 {
		return intrinsics.unaligned_load((^u32)(bytes))
	}
	first := word(key[KEY_SIZE:])
	if word(key[KEY_SIZE + 4:]) != word(key[4:]) ~ first {
		return false
	}
	substituted := [4]u8 {
		s_box[key[KEY_SIZE - 3]] ~ 1,
		s_box[key[KEY_SIZE - 2]],
		s_box[key[KEY_SIZE - 1]],
		s_box[key[KEY_SIZE - 4]],
	}
	return first == word(key) ~ transmute(u32)substituted
}
