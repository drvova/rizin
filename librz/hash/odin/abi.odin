// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_hash, exported through the C ABI declared in
// librz/include/rz_hash.h. See doc/odin.md for the porting rules.
package rz_hash

import "core:c"
import util "rz:util/odin"

// Mirrors RzHashStatus.
Hash_Status :: enum c.int {
	Alloc = 0,
	Init,
	Update,
	Final,
}

// Mirrors RzHashPlugin. A context is created by context_new() and released by
// context_free(), all other functions borrow it.
Hash_Plugin :: struct {
	name:         cstring,
	license:      cstring,
	author:       cstring,
	description:  cstring,
	support_hmac: c.bool,
	context_new:  proc "c" () -> rawptr,
	context_free: proc "c" (state: rawptr),
	digest_size:  proc "c" (state: rawptr) -> u32,
	block_size:   proc "c" (state: rawptr) -> u32,
	init:         proc "c" (state: rawptr) -> c.bool,
	update:       proc "c" (state: rawptr, data: [^]u8, size: u64) -> c.bool,
	final:        proc "c" (state: rawptr, digest: [^]u8) -> c.bool,
	// Hashes the data without a context. The caller frees the digest.
	small_block:  proc "c" (data: [^]u8, size: u64, digest: ^[^]u8, digest_size: ^u32) -> c.bool,
}

#assert(offset_of(Hash_Plugin, support_hmac) == 4 * size_of(rawptr))
#assert(offset_of(Hash_Plugin, context_new) == 5 * size_of(rawptr))
#assert(offset_of(Hash_Plugin, small_block) == 12 * size_of(rawptr))
#assert(size_of(Hash_Plugin) == 13 * size_of(rawptr))

// Mirrors RzHash.
Hash :: struct {
	// Name to ^Hash_Plugin
	plugins: ^util.HtSP,
}

#assert(size_of(Hash) == size_of(rawptr))

// Mirrors RzHashCfg.
Hash_Cfg :: struct {
	configurations: ^util.List,
	status:         Hash_Status,
	hash:           ^Hash,
}

#assert(offset_of(Hash_Cfg, status) == size_of(rawptr))
#assert(offset_of(Hash_Cfg, hash) == 2 * size_of(rawptr))
#assert(size_of(Hash_Cfg) == 3 * size_of(rawptr))
