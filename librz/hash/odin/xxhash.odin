// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2026 cheese-cakee
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:c"
import "core:encoding/endian"
import util "rz:util/odin"

// The states of xxhash, which only xxhash allocates.
@(private = "file")
XXH32_State :: struct {}
@(private = "file")
XXH64_State :: struct {}

@(private = "file", default_calling_convention = "c")
foreign _ {
	XXH32 :: proc(data: [^]u8, size: c.size_t, seed: u32) -> u32 ---
	XXH32_createState :: proc() -> ^Xxhash32 ---
	XXH32_freeState :: proc(state: ^Xxhash32) -> c.int ---
	XXH32_reset :: proc(state: rawptr, seed: u32) -> c.int ---
	XXH32_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	XXH32_digest :: proc(state: rawptr) -> u32 ---
	XXH64 :: proc(data: [^]u8, size: c.size_t, seed: u64) -> u64 ---
	XXH64_createState :: proc() -> ^Xxhash64 ---
	XXH64_freeState :: proc(state: ^Xxhash64) -> c.int ---
	XXH64_reset :: proc(state: rawptr, seed: u64) -> c.int ---
	XXH64_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	XXH64_digest :: proc(state: rawptr) -> u64 ---
}

@(private = "file")
Xxhash32 :: Algorithm(XXH32_State, 4, 0, xxhash32_init, xxhash32_update, xxhash32_final)

// The state can be updated without a call to init.
@(private = "file")
xxhash32_new :: proc "c" () -> ^Xxhash32 {
	state := XXH32_createState()
	if state != nil {
		XXH32_reset(state, 0)
	}
	return state
}

@(private = "file")
xxhash32_free :: proc "c" (state: ^Xxhash32) {
	XXH32_freeState(state)
}

@(private = "file")
xxhash32_init :: proc "contextless" (state: rawptr) -> bool {
	XXH32_reset(state, 0)
	return true
}

@(private = "file")
xxhash32_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	XXH32_update(state, raw_data(data), len(data))
	return true
}

@(private = "file")
xxhash32_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	endian.unchecked_put_u32le(digest, XXH32_digest(state))
	return true
}

@(private = "file")
xxhash32_small_block :: proc "c" (
	data: [^]u8,
	size: u64,
	digest: ^Digest_Output(Xxhash32),
	digest_size: ^u32,
) -> c.bool {
	if !util.precondition(data != nil && digest != nil) {
		return false
	}
	output := ([^]u8)(util.malloc(c.size_t(Xxhash32.DIGEST_SIZE)))
	if output == nil {
		return false
	}
	endian.unchecked_put_u32le(output[:Xxhash32.DIGEST_SIZE], XXH32(data, c.size_t(size), 0))
	digest.data = output
	if digest_size != nil {
		digest_size^ = Xxhash32.DIGEST_SIZE
	}
	return true
}

@(export)
rz_hash_plugin_xxhash32: Plugin(Xxhash32) = {
	info = {"xxhash32", "LGPL3", "deroad", "xxHash32 non-cryptographic hash", false},
	procs = {
		xxhash32_new,
		xxhash32_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, xxhash32_small_block,
	},
}

@(private = "file")
Xxhash64 :: Algorithm(XXH64_State, 8, 0, xxhash64_init, xxhash64_update, xxhash64_final)

// The state can be updated without a call to init.
@(private = "file")
xxhash64_new :: proc "c" () -> ^Xxhash64 {
	state := XXH64_createState()
	if state != nil {
		XXH64_reset(state, 0)
	}
	return state
}

@(private = "file")
xxhash64_free :: proc "c" (state: ^Xxhash64) {
	XXH64_freeState(state)
}

@(private = "file")
xxhash64_init :: proc "contextless" (state: rawptr) -> bool {
	XXH64_reset(state, 0)
	return true
}

@(private = "file")
xxhash64_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	XXH64_update(state, raw_data(data), len(data))
	return true
}

@(private = "file")
xxhash64_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	endian.unchecked_put_u64be(digest, XXH64_digest(state))
	return true
}

@(private = "file")
xxhash64_small_block :: proc "c" (
	data: [^]u8,
	size: u64,
	digest: ^Digest_Output(Xxhash64),
	digest_size: ^u32,
) -> c.bool {
	if !util.precondition(data != nil && digest != nil) {
		return false
	}
	output := ([^]u8)(util.malloc(c.size_t(Xxhash64.DIGEST_SIZE)))
	if output == nil {
		return false
	}
	endian.unchecked_put_u64be(output[:Xxhash64.DIGEST_SIZE], XXH64(data, c.size_t(size), 0))
	digest.data = output
	if digest_size != nil {
		digest_size^ = Xxhash64.DIGEST_SIZE
	}
	return true
}

@(export)
rz_hash_plugin_xxhash64: Plugin(Xxhash64) = {
	info = {"xxhash64", "LGPL3", "cheese-cakee", "xxHash64 non-cryptographic hash", false},
	procs = {
		xxhash64_new,
		xxhash64_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, xxhash64_small_block,
	},
}
