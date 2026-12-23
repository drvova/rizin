// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:encoding/endian"

// Number of values that can be added before the sums have to be reduced.
@(private = "file")
FLETCHER16_BLOCK :: 5802
@(private = "file")
FLETCHER32_BLOCK :: 180

@(private = "file")
Sums :: struct {
	low, high: u32,
}

@(private = "file")
sums_init :: proc "contextless" (state: rawptr) -> bool {
	(^Sums)(state)^ = {}
	return true
}

@(private = "file")
add :: #force_inline proc "contextless" (sums: ^Sums, value: u32) {
	sums.low += value
	sums.high += sums.low
}

@(private = "file")
reduce :: #force_inline proc "contextless" (sums: ^Sums, modulus: u32) {
	sums.low %= modulus
	sums.high %= modulus
}

@(private = "file")
Fletcher8 :: Algorithm(Sums, 1, 0, sums_init, fletcher8_update, fletcher8_final)

@(private = "file")
fold :: #force_inline proc "contextless" (sum: u32) -> u32 {
	return (sum & 0xff) + (sum >> 8)
}

@(private = "file")
fletcher8_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	sums := (^Sums)(state)^
	for byte in data {
		sums.low = fold(sums.low + u32(byte))
		sums.high = fold(sums.high + sums.low)
	}
	(^Sums)(state)^ = sums
	return true
}

@(private = "file")
fletcher8_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	digest[0] = u8((^Sums)(state).low)
	return true
}

@(private = "file")
Fletcher16 :: Algorithm(Sums, 2, 0, sums_init, fletcher16_update, fletcher16_final)

@(private = "file")
fletcher16_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	sums := (^Sums)(state)^
	rest := data
	for len(rest) > 0 {
		count := min(len(rest), FLETCHER16_BLOCK)
		for byte in rest[:count] {
			add(&sums, u32(byte))
		}
		reduce(&sums, 0xff)
		rest = rest[count:]
	}
	(^Sums)(state)^ = sums
	return true
}

@(private = "file")
fletcher16_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	sums := (^Sums)(state)
	return endian.put_u16(digest, .Little, u16(sums.high << 8 | sums.low))
}

@(private = "file")
Fletcher32_State :: struct {
	sums:        Sums,
	// First byte of an incomplete word.
	pending:     u8,
	has_pending: bool,
}

@(private = "file")
Fletcher32 :: Algorithm(Fletcher32_State, 4, 0, fletcher32_init, fletcher32_update, fletcher32_final)

@(private = "file")
fletcher32_init :: proc "contextless" (state: rawptr) -> bool {
	(^Fletcher32_State)(state)^ = {}
	return true
}

@(private = "file")
fletcher32_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	state := (^Fletcher32_State)(state)
	sums := state.sums
	rest := data
	if state.has_pending && len(rest) > 0 {
		add(&sums, u32(rest[0]) << 8 | u32(state.pending))
		reduce(&sums, 0xffff)
		state.has_pending = false
		rest = rest[1:]
	}
	for len(rest) >= 2 {
		count := min(len(rest) / 2, FLETCHER32_BLOCK)
		#no_bounds_check for i in 0 ..< count {
			add(&sums, u32(endian.unchecked_get_u16le(rest[2 * i:])))
		}
		reduce(&sums, 0xffff)
		rest = rest[2 * count:]
	}
	if len(rest) > 0 {
		state.pending = rest[0]
		state.has_pending = true
	}
	state.sums = sums
	return true
}

@(private = "file")
fletcher32_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	state := (^Fletcher32_State)(state)
	sums := state.sums
	if state.has_pending {
		add(&sums, u32(state.pending))
		reduce(&sums, 0xffff)
	}
	return endian.put_u32(digest, .Little, sums.high << 16 | sums.low)
}

@(private = "file")
Fletcher64_State :: struct {
	sums:         Sums,
	// An incomplete word.
	pending:      [4]u8,
	pending_size: int,
}

@(private = "file")
Fletcher64 :: Algorithm(Fletcher64_State, 8, 0, fletcher64_init, fletcher64_update, fletcher64_final)

@(private = "file")
fletcher64_init :: proc "contextless" (state: rawptr) -> bool {
	(^Fletcher64_State)(state)^ = {}
	return true
}

@(private = "file")
fletcher64_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	state := (^Fletcher64_State)(state)
	sums := state.sums
	rest := data
	if state.pending_size > 0 {
		copied := copy(state.pending[state.pending_size:], rest)
		state.pending_size += copied
		if state.pending_size < len(state.pending) {
			return true
		}
		add(&sums, endian.unchecked_get_u32le(state.pending[:]))
		rest = rest[copied:]
	}
	words := len(rest) / 4
	#no_bounds_check for i in 0 ..< words {
		add(&sums, endian.unchecked_get_u32le(rest[4 * i:]))
	}
	state.pending_size = copy(state.pending[:], rest[4 * words:])
	state.sums = sums
	return true
}

// The sums are not reduced modulo 2^32 - 1, they overflow.
@(private = "file")
fletcher64_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	state := (^Fletcher64_State)(state)
	sums := state.sums
	if state.pending_size > 0 {
		word: [4]u8
		copy(word[:], state.pending[:state.pending_size])
		add(&sums, endian.unchecked_get_u32le(word[:]))
	}
	return endian.put_u64(digest, .Little, u64(sums.high) << 32 | u64(sums.low))
}

@(export)
rz_hash_plugin_fletcher8: Plugin(Fletcher8) = {
	info = {"fletcher8", "LGPL3", "deroad", "Fletcher8 checksum", false},
	procs = {
		proc "c" () -> ^Fletcher8 {return plugin_new(Fletcher8)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_fletcher16: Plugin(Fletcher16) = {
	info = {"fletcher16", "LGPL3", "deroad", "Fletcher16 checksum", false},
	procs = {
		proc "c" () -> ^Fletcher16 {return plugin_new(Fletcher16)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_fletcher32: Plugin(Fletcher32) = {
	info = {"fletcher32", "LGPL3", "deroad", "Fletcher32 checksum", false},
	procs = {
		proc "c" () -> ^Fletcher32 {return plugin_new(Fletcher32)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_fletcher64: Plugin(Fletcher64) = {
	info = {"fletcher64", "LGPL3", "deroad", "Fletcher64 checksum", false},
	procs = {
		proc "c" () -> ^Fletcher64 {return plugin_new(Fletcher64)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
