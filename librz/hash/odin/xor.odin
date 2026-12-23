// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:encoding/endian"

@(private = "file")
Xor8 :: Algorithm(u8, 1, 0, xor8_init, xor8_update, xor8_final)

@(private = "file")
xor8_init :: proc "contextless" (state: rawptr) -> bool {
	(^u8)(state)^ = 0
	return true
}

@(private = "file")
xor8_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	value := (^u8)(state)^
	for byte in data {
		value ~= byte
	}
	(^u8)(state)^ = value
	return true
}

@(private = "file")
xor8_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	digest[0] = (^u8)(state)^
	return true
}

@(private = "file")
Xor16_State :: struct {
	value:        u16,
	// The last one or two bytes of the input, which are not added as a word.
	pending:      [2]u8,
	pending_size: int,
}

@(private = "file")
Xor16 :: Algorithm(Xor16_State, 2, 0, xor16_init, xor16_update, xor16_final)

@(private = "file")
xor16_init :: proc "contextless" (state: rawptr) -> bool {
	(^Xor16_State)(state)^ = {}
	return true
}

@(private = "file")
xor16_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	state := (^Xor16_State)(state)
	copied := copy(state.pending[state.pending_size:], data)
	state.pending_size += copied
	rest := data[copied:]
	if len(rest) == 0 {
		return true
	}
	value := state.value ~ endian.unchecked_get_u16le(state.pending[:])
	words := (len(rest) - 1) / 2
	#no_bounds_check for i in 0 ..< words {
		value ~= endian.unchecked_get_u16le(rest[2 * i:])
	}
	state.value = value
	state.pending_size = copy(state.pending[:], rest[2 * words:])
	return true
}

// The high byte of the last word does not count. If the input has an odd
// length, the last byte is the high byte of its word.
@(private = "file")
xor16_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	state := (^Xor16_State)(state)
	value := state.value
	if state.pending_size > 0 {
		value ~= u16(state.pending[0]) << 8
	}
	return endian.put_u16(digest, .Little, value)
}

@(export)
rz_hash_plugin_xor8: Plugin(Xor8) = {
	info = {"xor8", "LGPL3", "deroad", "XOR-8 checksum", false},
	procs = {
		proc "c" () -> ^Xor8 {return plugin_new(Xor8)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_xor16: Plugin(Xor16) = {
	info = {"xor16", "LGPL3", "deroad", "XOR-16 checksum", false},
	procs = {
		proc "c" () -> ^Xor16 {return plugin_new(Xor16)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
