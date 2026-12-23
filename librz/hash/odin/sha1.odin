// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

@(private = "file")
Sha1_State :: Merkle_Damgard(u32, 5, 64)

@(private = "file")
Sha1 :: Algorithm(Sha1_State, 20, 64, sha1_init, sha1_update, sha1_final)

@(private = "file")
Sha1_Schedule :: [16]u32

// Returns the word of a round. The schedule has the words of the last 16 rounds.
@(private = "file")
sha1_word :: #force_inline proc "contextless" (words: ^Sha1_Schedule, round: int) -> u32 {
	if round >= 16 {
		word := words[(round - 3) % 16] ~ words[(round - 8) % 16] ~ words[(round - 14) % 16] ~ words[round % 16]
		words[round % 16] = rotate_left(word, 1)
	}
	return words[round % 16]
}

@(private = "file")
sha1_compress :: proc "contextless" (chain: ^[5]u32, blocks: []u8) {
	blocks := blocks
	for len(blocks) >= 64 {
		words := load_block(u32, u32be, blocks)
		a, b, c, d, e := chain[0], chain[1], chain[2], chain[3], chain[4]
		#unroll for i in 0 ..< 20 {
			next := rotate_left(a, 5) + (d ~ (b & (c ~ d))) + e + sha1_word(&words, i) + 0x5a827999
			a, b, c, d, e = next, a, rotate_left(b, 30), c, d
		}
		#unroll for i in 20 ..< 40 {
			next := rotate_left(a, 5) + (b ~ c ~ d) + e + sha1_word(&words, i) + 0x6ed9eba1
			a, b, c, d, e = next, a, rotate_left(b, 30), c, d
		}
		#unroll for i in 40 ..< 60 {
			next := rotate_left(a, 5) + (b & c | d & (b | c)) + e + sha1_word(&words, i) + 0x8f1bbcdc
			a, b, c, d, e = next, a, rotate_left(b, 30), c, d
		}
		#unroll for i in 60 ..< 80 {
			next := rotate_left(a, 5) + (b ~ c ~ d) + e + sha1_word(&words, i) + 0xca62c1d6
			a, b, c, d, e = next, a, rotate_left(b, 30), c, d
		}
		chain^ += {a, b, c, d, e}
		blocks = blocks[64:]
	}
}

@(private = "file")
sha1_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Sha1_State)(state), {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0})
	return true
}

@(private = "file")
sha1_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	merkle_damgard_update((^Sha1_State)(state), data, sha1_compress)
	return true
}

@(private = "file")
sha1_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	merkle_damgard_final((^Sha1_State)(state), digest, sha1_compress, u32be)
	return true
}

@(export)
rz_hash_plugin_sha1: Plugin(Sha1) = {
	info = {"sha1", "LGPL3", "deroad", "SHA-1 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha1 {return plugin_new(Sha1)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
