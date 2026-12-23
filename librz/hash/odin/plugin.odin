// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:c"
import util "rz:util/odin"

// Describes an algorithm at compile time. The procedures below are instantiated
// from it and make up its plugin:
//
//	Xor8 :: Algorithm(u8, 1, 0, xor8_init, xor8_update, xor8_final)
//
//	@(export)
//	rz_hash_plugin_xor8: Plugin(Xor8) = {
//		info = {"xor8", "LGPL3", "deroad", "XOR-8 checksum", false},
//		procs = {
//			proc "c" () -> ^Xor8 {return plugin_new(Xor8)},
//			plugin_free, plugin_digest_size, plugin_block_size,
//			plugin_init, plugin_update, plugin_final, plugin_small_block,
//		},
//	}
//
// The state is passed to the algorithm as a pointer to State. INIT has to set
// all of it, because the state of plugin_small_block is not zeroed. The digest
// given to FINAL has DIGEST_SIZE bytes and is not zeroed, either. A plugin with
// other needs can have its own procedure in any of the fields.
Algorithm :: struct(
	$State: typeid,
	$DIGEST_SIZE: u32,
	$BLOCK_SIZE: u32,
	$INIT: proc "contextless" (state: rawptr) -> bool,
	$UPDATE: proc "contextless" (state: rawptr, data: []u8) -> bool,
	$FINAL: proc "contextless" (state: rawptr, digest: []u8) -> bool,
	// Accept NULL as data if the size is 0.
	$NULLABLE_DATA := false,
) {
	state: State,
}

Plugin_Info :: struct {
	name:         cstring,
	license:      cstring,
	author:       cstring,
	description:  cstring,
	support_hmac: c.bool,
}

// A pointer to the pointer to a digest. The type parameter exists because the
// instance of plugin_small_block is chosen by its parameter types.
Digest_Output :: struct($A: typeid) {
	data: [^]u8,
}

Plugin_Procs :: struct($A: typeid) {
	context_new:  proc "c" () -> ^A,
	context_free: proc "c" (state: ^A),
	digest_size:  proc "c" (state: ^A) -> u32,
	block_size:   proc "c" (state: ^A) -> u32,
	init:         proc "c" (state: ^A) -> c.bool,
	update:       proc "c" (state: ^A, data: [^]u8, size: u64) -> c.bool,
	final:        proc "c" (state: ^A, digest: [^]u8) -> c.bool,
	small_block:  proc "c" (data: [^]u8, size: u64, digest: ^Digest_Output(A), digest_size: ^u32) -> c.bool,
}

// Has the layout of Hash_Plugin, with the type of the context.
Plugin :: struct($A: typeid) {
	using info:  Plugin_Info,
	using procs: Plugin_Procs(A),
}

#assert(offset_of(Hash_Plugin, context_new) == size_of(Plugin_Info))
#assert(size_of(Hash_Plugin) == size_of(Plugin(u8)))

plugin_new :: proc "contextless" ($A: typeid) -> ^A {
	return (^A)(util.calloc(1, size_of(A)))
}

plugin_free :: proc "c" (state: ^$A) {
	util.free(state)
}

plugin_digest_size :: proc "c" (state: ^$A) -> u32 {
	return A.DIGEST_SIZE
}

plugin_block_size :: proc "c" (state: ^$A) -> u32 {
	return A.BLOCK_SIZE
}

plugin_init :: proc "c" (state: ^$A) -> c.bool {
	if !util.precondition(state != nil) {
		return false
	}
	return c.bool(A.INIT(&state.state))
}

@(private = "file")
has_data :: #force_inline proc "contextless" ($A: typeid, data: [^]u8, size: u64) -> bool {
	when A.NULLABLE_DATA {
		return data != nil || size == 0
	} else {
		return data != nil
	}
}

plugin_update :: proc "c" (state: ^$A, data: [^]u8, size: u64) -> c.bool {
	if !util.precondition(state != nil && has_data(A, data, size)) {
		return false
	}
	return c.bool(A.UPDATE(&state.state, data[:size]))
}

plugin_final :: proc "c" (state: ^$A, digest: [^]u8) -> c.bool {
	if !util.precondition(state != nil && digest != nil) {
		return false
	}
	return c.bool(A.FINAL(&state.state, digest[:A.DIGEST_SIZE]))
}

// Computes the digest without a context on the heap.
hash_data :: proc "contextless" ($A: typeid, data: []u8, digest: []u8) -> bool {
	algorithm: A = ---
	state := &algorithm.state
	return A.INIT(state) && A.UPDATE(state, data) && A.FINAL(state, digest)
}

plugin_small_block :: proc "c" (data: [^]u8, size: u64, digest: ^Digest_Output($A), digest_size: ^u32) -> c.bool {
	if !util.precondition(digest != nil && has_data(A, data, size)) {
		return false
	}
	output := ([^]u8)(util.malloc(c.size_t(A.DIGEST_SIZE)))
	if output == nil {
		return false
	}
	if !hash_data(A, data[:size], output[:A.DIGEST_SIZE]) {
		util.free(output)
		return false
	}
	digest.data = output
	if digest_size != nil {
		digest_size^ = A.DIGEST_SIZE
	}
	return true
}
