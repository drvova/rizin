// SPDX-FileCopyrightText: 2026 cheese-cakee
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "core:encoding/endian"

@(private = "file")
FNV1A_OFFSET_BASIS :: 0x811c9dc5
@(private = "file")
FNV1A_PRIME :: 0x01000193

@(private = "file")
Fnv1a :: Algorithm(u32, 4, 0, fnv1a_init, fnv1a_update, fnv1a_final, true)

@(private = "file")
fnv1a_init :: proc "contextless" (state: rawptr) -> bool {
	(^u32)(state)^ = FNV1A_OFFSET_BASIS
	return true
}

@(private = "file")
fnv1a_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	hash := (^u32)(state)^
	for byte in data {
		hash = (hash ~ u32(byte)) * FNV1A_PRIME
	}
	(^u32)(state)^ = hash
	return true
}

@(private = "file")
fnv1a_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return endian.put_u32(digest, .Big, (^u32)(state)^)
}

@(export)
rz_hash_plugin_fnv1a: Plugin(Fnv1a) = {
	info = {"fnv1a", "LGPL3", "cheese-cakee", "FNV-1a 32-bit non-cryptographic hash", false},
	procs = {
		proc "c" () -> ^Fnv1a {return plugin_new(Fnv1a)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
