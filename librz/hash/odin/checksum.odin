// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "base:intrinsics"
import "core:encoding/endian"

@(private = "file")
Adler32_State :: struct {
	low, high: u32,
}

@(private = "file")
Adler32 :: Algorithm(Adler32_State, 4, 0, adler32_init, adler32_update, adler32_final)

@(private = "file")
ADLER32_MODULUS :: 65521

// Number of bytes that can be added before the sums have to be reduced.
@(private = "file")
ADLER32_BLOCK :: 5552

@(private = "file")
adler32_init :: proc "contextless" (state: rawptr) -> bool {
	(^Adler32_State)(state)^ = {low = 1}
	return true
}

@(private = "file")
adler32_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	state := (^Adler32_State)(state)
	low, high := state.low, state.high
	rest := data
	for len(rest) > 0 {
		count := min(len(rest), ADLER32_BLOCK)
		for byte in rest[:count] {
			low += u32(byte)
			high += low
		}
		low %= ADLER32_MODULUS
		high %= ADLER32_MODULUS
		rest = rest[count:]
	}
	state^ = {low, high}
	return true
}

@(private = "file")
adler32_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	state := (^Adler32_State)(state)
	return endian.put_u32(digest, .Little, state.high << 16 | state.low)
}

@(private = "file")
Mod255 :: Algorithm(u32, 4, 0, mod255_init, mod255_update, mod255_final)

@(private = "file")
mod255_init :: proc "contextless" (state: rawptr) -> bool {
	(^u32)(state)^ = 0
	return true
}

@(private = "file")
mod255_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	sum := u64((^u32)(state)^)
	for byte in data {
		sum += u64(byte)
	}
	(^u32)(state)^ = u32(sum % 255)
	return true
}

@(private = "file")
mod255_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return endian.put_u32(digest, .Little, (^u32)(state)^)
}

// The state is the number of ones.
@(private = "file")
Parity :: Algorithm(u32, 1, 0, parity_init, parity_update, parity_final)

@(private = "file")
parity_init :: proc "contextless" (state: rawptr) -> bool {
	(^u32)(state)^ = 0
	return true
}

@(private = "file")
parity_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	ones := (^u32)(state)^
	for byte in data {
		ones += u32(intrinsics.count_ones(byte))
	}
	(^u32)(state)^ = ones
	return true
}

@(private = "file")
parity_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	digest[0] = u8((^u32)(state)^ & 1)
	return true
}

@(export)
rz_hash_plugin_adler32: Plugin(Adler32) = {
	info = {"adler32", "LGPL3", "deroad", "Adler-32 checksum", false},
	procs = {
		proc "c" () -> ^Adler32 {return plugin_new(Adler32)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_mod255: Plugin(Mod255) = {
	info = {"mod255", "LGPL3", "deroad", "Modulo 255 checksum", false},
	procs = {
		proc "c" () -> ^Mod255 {return plugin_new(Mod255)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_parity: Plugin(Parity) = {
	info = {"parity", "LGPL3", "deroad", "Parity checksum", false},
	procs = {
		proc "c" () -> ^Parity {return plugin_new(Parity)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
