// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:c"

@(private = "file")
BLOCK_SIZE :: 64
@(private = "file")
DIGEST_SIZE :: 32
@(private = "file")
MAX_DEPTH :: 54

@(private = "file")
Blake3_Chunk :: struct {
	chaining_value:    [8]u32,
	counter:           u64,
	buffer:            [BLOCK_SIZE]u8,
	buffer_length:     u8,
	blocks_compressed: u8,
	flags:             u8,
}

// Mirrors blake3_hasher in c/blake3.h of the subproject blake3, which has no
// function to allocate it. test_blake3_layout checks the C side of the same
// size.
@(private = "file")
Blake3_State :: struct {
	key:          [8]u32,
	chunk:        Blake3_Chunk,
	stack_length: u8,
	stack:        [(MAX_DEPTH + 1) * DIGEST_SIZE]u8,
}

when size_of(rawptr) == 8 {
	#assert(size_of(Blake3_State) == 1912)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	blake3_hasher_init :: proc(state: rawptr) ---
	blake3_hasher_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) ---
	blake3_hasher_finalize :: proc(state: rawptr, digest: [^]u8, size: c.size_t) ---
}

@(private = "file")
Blake3 :: Algorithm(Blake3_State, DIGEST_SIZE, BLOCK_SIZE, blake3_init, blake3_update, blake3_final)

@(private = "file")
blake3_init :: proc "contextless" (state: rawptr) -> bool {
	blake3_hasher_init(state)
	return true
}

@(private = "file")
blake3_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	blake3_hasher_update(state, raw_data(data), len(data))
	return true
}

@(private = "file")
blake3_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	blake3_hasher_finalize(state, raw_data(digest), len(digest))
	return true
}

@(export)
rz_hash_plugin_blake3: Plugin(Blake3) = {
	info = {"blake3", "CC0", "Samuel Neves,Jack O'Connor", "BLAKE3 cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake3 {return plugin_new(Blake3)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
