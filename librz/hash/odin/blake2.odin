// SPDX-FileCopyrightText: 2026 Farhan-25 <shadowfinder1799@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:c"

@(private = "file")
BLAKE2B_BLOCK_SIZE :: 128
@(private = "file")
BLAKE2B_DIGEST_SIZE :: 64
@(private = "file")
BLAKE2S_BLOCK_SIZE :: 64
@(private = "file")
BLAKE2S_DIGEST_SIZE :: 32

// The states mirror the types in ref/blake2.h of the subproject blake2, which
// has no function to allocate them. test_blake2_layout checks the C side of the
// same sizes.
@(private = "file")
Blake2_State :: struct($Word: typeid, $BLOCK_SIZE: int) {
	hash:          [8]Word,
	counter:       [2]Word,
	flags:         [2]Word,
	buffer:        [BLOCK_SIZE]u8,
	buffer_length: c.size_t,
	digest_size:   c.size_t,
	is_last_node:  u8,
}

@(private = "file")
Blake2_Parallel_State :: struct($Leaf: typeid, $LANES, $BLOCK_SIZE: int) {
	leaves:        [LANES]Leaf,
	root:          Leaf,
	buffer:        [LANES * BLOCK_SIZE]u8,
	buffer_length: c.size_t,
	digest_size:   c.size_t,
}

@(private = "file")
Blake2_Extendable_State :: struct($Root: typeid, $PARAMETERS_SIZE: int) {
	root:       Root,
	parameters: [PARAMETERS_SIZE]u8,
}

@(private = "file")
Blake2b_State :: Blake2_State(u64, BLAKE2B_BLOCK_SIZE)
@(private = "file")
Blake2bp_State :: Blake2_Parallel_State(Blake2b_State, 4, BLAKE2B_BLOCK_SIZE)
@(private = "file")
Blake2xb_State :: Blake2_Extendable_State(Blake2b_State, 64)
@(private = "file")
Blake2s_State :: Blake2_State(u32, BLAKE2S_BLOCK_SIZE)
@(private = "file")
Blake2sp_State :: Blake2_Parallel_State(Blake2s_State, 8, BLAKE2S_BLOCK_SIZE)
@(private = "file")
Blake2xs_State :: Blake2_Extendable_State(Blake2s_State, 32)

when size_of(rawptr) == 8 {
	#assert(size_of(Blake2b_State) == 248)
	#assert(size_of(Blake2bp_State) == 1768)
	#assert(size_of(Blake2xb_State) == 312)
	#assert(size_of(Blake2s_State) == 136)
	#assert(size_of(Blake2sp_State) == 1752)
	#assert(size_of(Blake2xs_State) == 168)
}

// All functions return a negative number on failure. The digest size given to
// a final function must be the one given to init.
@(private = "file", default_calling_convention = "c")
foreign _ {
	blake2b_init :: proc(state: rawptr, digest_size: c.size_t) -> c.int ---
	blake2b_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	blake2b_final :: proc(state: rawptr, digest: [^]u8, digest_size: c.size_t) -> c.int ---
	blake2bp_init :: proc(state: rawptr, digest_size: c.size_t) -> c.int ---
	blake2bp_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	blake2bp_final :: proc(state: rawptr, digest: [^]u8, digest_size: c.size_t) -> c.int ---
	blake2xb_init :: proc(state: rawptr, digest_size: c.size_t) -> c.int ---
	blake2xb_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	blake2xb_final :: proc(state: rawptr, digest: [^]u8, digest_size: c.size_t) -> c.int ---
	blake2s_init :: proc(state: rawptr, digest_size: c.size_t) -> c.int ---
	blake2s_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	blake2s_final :: proc(state: rawptr, digest: [^]u8, digest_size: c.size_t) -> c.int ---
	blake2sp_init :: proc(state: rawptr, digest_size: c.size_t) -> c.int ---
	blake2sp_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	blake2sp_final :: proc(state: rawptr, digest: [^]u8, digest_size: c.size_t) -> c.int ---
	blake2xs_init :: proc(state: rawptr, digest_size: c.size_t) -> c.int ---
	blake2xs_update :: proc(state: rawptr, data: [^]u8, size: c.size_t) -> c.int ---
	blake2xs_final :: proc(state: rawptr, digest: [^]u8, digest_size: c.size_t) -> c.int ---
}

@(private = "file")
Blake2b :: Algorithm(Blake2b_State, BLAKE2B_DIGEST_SIZE, BLAKE2B_BLOCK_SIZE, start_blake2b, absorb_blake2b, finish_blake2b)

@(private = "file")
start_blake2b :: proc "contextless" (state: rawptr) -> bool {
	return blake2b_init(state, BLAKE2B_DIGEST_SIZE) == 0
}

@(private = "file")
absorb_blake2b :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	return blake2b_update(state, raw_data(data), len(data)) == 0
}

@(private = "file")
finish_blake2b :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return blake2b_final(state, raw_data(digest), len(digest)) == 0
}

@(export)
rz_hash_plugin_blake2b: Plugin(Blake2b) = {
	info = {"blake2b", "LGPL3", "Farhan-25", "BLAKE2b cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake2b {return plugin_new(Blake2b)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
Blake2bp :: Algorithm(Blake2bp_State, BLAKE2B_DIGEST_SIZE, BLAKE2B_BLOCK_SIZE, start_blake2bp, absorb_blake2bp, finish_blake2bp)

@(private = "file")
start_blake2bp :: proc "contextless" (state: rawptr) -> bool {
	return blake2bp_init(state, BLAKE2B_DIGEST_SIZE) == 0
}

@(private = "file")
absorb_blake2bp :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	return blake2bp_update(state, raw_data(data), len(data)) == 0
}

@(private = "file")
finish_blake2bp :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return blake2bp_final(state, raw_data(digest), len(digest)) == 0
}

@(export)
rz_hash_plugin_blake2bp: Plugin(Blake2bp) = {
	info = {"blake2bp", "LGPL3", "Farhan-25", "BLAKE2bp cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake2bp {return plugin_new(Blake2bp)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
Blake2xb :: Algorithm(Blake2xb_State, BLAKE2B_DIGEST_SIZE, BLAKE2B_BLOCK_SIZE, start_blake2xb, absorb_blake2xb, finish_blake2xb)

@(private = "file")
start_blake2xb :: proc "contextless" (state: rawptr) -> bool {
	return blake2xb_init(state, BLAKE2B_DIGEST_SIZE) == 0
}

@(private = "file")
absorb_blake2xb :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	return blake2xb_update(state, raw_data(data), len(data)) == 0
}

@(private = "file")
finish_blake2xb :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return blake2xb_final(state, raw_data(digest), len(digest)) == 0
}

@(export)
rz_hash_plugin_blake2xb: Plugin(Blake2xb) = {
	info = {"blake2xb", "LGPL3", "Farhan-25", "BLAKE2xb cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake2xb {return plugin_new(Blake2xb)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
Blake2s :: Algorithm(Blake2s_State, BLAKE2S_DIGEST_SIZE, BLAKE2S_BLOCK_SIZE, start_blake2s, absorb_blake2s, finish_blake2s)

@(private = "file")
start_blake2s :: proc "contextless" (state: rawptr) -> bool {
	return blake2s_init(state, BLAKE2S_DIGEST_SIZE) == 0
}

@(private = "file")
absorb_blake2s :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	return blake2s_update(state, raw_data(data), len(data)) == 0
}

@(private = "file")
finish_blake2s :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return blake2s_final(state, raw_data(digest), len(digest)) == 0
}

@(export)
rz_hash_plugin_blake2s: Plugin(Blake2s) = {
	info = {"blake2s", "LGPL3", "Farhan-25", "BLAKE2s cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake2s {return plugin_new(Blake2s)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
Blake2sp :: Algorithm(Blake2sp_State, BLAKE2S_DIGEST_SIZE, BLAKE2S_BLOCK_SIZE, start_blake2sp, absorb_blake2sp, finish_blake2sp)

@(private = "file")
start_blake2sp :: proc "contextless" (state: rawptr) -> bool {
	return blake2sp_init(state, BLAKE2S_DIGEST_SIZE) == 0
}

@(private = "file")
absorb_blake2sp :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	return blake2sp_update(state, raw_data(data), len(data)) == 0
}

@(private = "file")
finish_blake2sp :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return blake2sp_final(state, raw_data(digest), len(digest)) == 0
}

@(export)
rz_hash_plugin_blake2sp: Plugin(Blake2sp) = {
	info = {"blake2sp", "LGPL3", "Farhan-25", "BLAKE2sp cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake2sp {return plugin_new(Blake2sp)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
Blake2xs :: Algorithm(Blake2xs_State, BLAKE2S_DIGEST_SIZE, BLAKE2S_BLOCK_SIZE, start_blake2xs, absorb_blake2xs, finish_blake2xs)

@(private = "file")
start_blake2xs :: proc "contextless" (state: rawptr) -> bool {
	return blake2xs_init(state, BLAKE2S_DIGEST_SIZE) == 0
}

@(private = "file")
absorb_blake2xs :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	return blake2xs_update(state, raw_data(data), len(data)) == 0
}

@(private = "file")
finish_blake2xs :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return blake2xs_final(state, raw_data(digest), len(digest)) == 0
}

@(export)
rz_hash_plugin_blake2xs: Plugin(Blake2xs) = {
	info = {"blake2xs", "LGPL3", "Farhan-25", "BLAKE2xs cryptographic hash", false},
	procs = {
		proc "c" () -> ^Blake2xs {return plugin_new(Blake2xs)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
