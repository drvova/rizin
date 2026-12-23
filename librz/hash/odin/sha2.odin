// SPDX-FileCopyrightText: 2000-2001, Aaron D. Gifford
// SPDX-License-Identifier: BSD-3-Clause

// Based on sha2.c, whose license is in librz/hash/algorithms/sha2/sha2.c.
package rz_hash

// SHA-384 is SHA-512 with other initial values and a truncated digest.
@(private = "file")
Sha256_State :: Merkle_Damgard(u32, 8, 64)
@(private = "file")
Sha512_State :: Merkle_Damgard(u64, 8, 128)

@(private = "file")
Sha256 :: Algorithm(Sha256_State, 32, 64, sha256_init, sha256_update, sha256_final)
@(private = "file")
Sha384 :: Algorithm(Sha512_State, 48, 128, sha384_init, sha512_update, sha512_final)
@(private = "file")
Sha512 :: Algorithm(Sha512_State, 64, 128, sha512_init, sha512_update, sha512_final)

// The constants of SHA-512. Those of SHA-256 are the upper halves of the first 64.
@(private = "file", rodata)
sha2_constants := [80]u64 {
	0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
	0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
	0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
	0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
	0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
	0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
	0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
	0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
	0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
	0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
	0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
	0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
	0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
	0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}

// Shares the rounds of SHA-256 and SHA-512, which only differ in the size of
// the words, the number of rounds and the rotations.
@(private = "file")
sha2_compress :: #force_inline proc "contextless" (chain: ^[8]$Word, blocks: []u8, $Ordered_Word: typeid) {
	BLOCK_SIZE :: 16 * size_of(Word)
	ROUNDS :: 64 when Word == u32 else 80

	blocks := blocks
	for len(blocks) >= BLOCK_SIZE {
		words := load_block(Word, Ordered_Word, blocks)
		a, b, c, d := chain[0], chain[1], chain[2], chain[3]
		e, f, g, h := chain[4], chain[5], chain[6], chain[7]
		#unroll for i in 0 ..< ROUNDS {
			if i >= 16 {
				words[i % 16] += extend_low(words[(i + 1) % 16]) + words[(i + 9) % 16] + extend_high(words[(i + 14) % 16])
			}
			constant := Word(sha2_constants[i] >> (64 - 8 * size_of(Word)))
			first := h + mix_high(e) + (g ~ (e & (f ~ g))) + constant + words[i % 16]
			second := mix_low(a) + (a & b | c & (a | b))
			a, b, c, d, e, f, g, h = first + second, a, b, c, d + first, e, f, g
		}
		chain^ += {a, b, c, d, e, f, g, h}
		blocks = blocks[BLOCK_SIZE:]
	}
}

// The functions named with an uppercase and a lowercase sigma in FIPS 180-4.
@(private = "file")
mix_low :: #force_inline proc "contextless" (x: $Word) -> Word {
	when Word == u32 {
		return rotate_left(x, 30) ~ rotate_left(x, 19) ~ rotate_left(x, 10)
	} else {
		return rotate_left(x, 36) ~ rotate_left(x, 30) ~ rotate_left(x, 25)
	}
}

@(private = "file")
mix_high :: #force_inline proc "contextless" (x: $Word) -> Word {
	when Word == u32 {
		return rotate_left(x, 26) ~ rotate_left(x, 21) ~ rotate_left(x, 7)
	} else {
		return rotate_left(x, 50) ~ rotate_left(x, 46) ~ rotate_left(x, 23)
	}
}

@(private = "file")
extend_low :: #force_inline proc "contextless" (x: $Word) -> Word {
	when Word == u32 {
		return rotate_left(x, 25) ~ rotate_left(x, 14) ~ (x >> 3)
	} else {
		return rotate_left(x, 63) ~ rotate_left(x, 56) ~ (x >> 7)
	}
}

@(private = "file")
extend_high :: #force_inline proc "contextless" (x: $Word) -> Word {
	when Word == u32 {
		return rotate_left(x, 15) ~ rotate_left(x, 13) ~ (x >> 10)
	} else {
		return rotate_left(x, 45) ~ rotate_left(x, 3) ~ (x >> 6)
	}
}

@(private = "file")
sha256_compress :: proc "contextless" (chain: ^[8]u32, blocks: []u8) {
	sha2_compress(chain, blocks, u32be)
}

@(private = "file")
sha512_compress :: proc "contextless" (chain: ^[8]u64, blocks: []u8) {
	sha2_compress(chain, blocks, u64be)
}

@(private = "file")
sha256_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Sha256_State)(state), {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	})
	return true
}

@(private = "file")
sha384_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Sha512_State)(state), {
		0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
		0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
	})
	return true
}

@(private = "file")
sha512_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Sha512_State)(state), {
		0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
		0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
	})
	return true
}

@(private = "file")
sha256_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	merkle_damgard_update((^Sha256_State)(state), data, sha256_compress)
	return true
}

@(private = "file")
sha512_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	merkle_damgard_update((^Sha512_State)(state), data, sha512_compress)
	return true
}

@(private = "file")
sha256_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	merkle_damgard_final((^Sha256_State)(state), digest, sha256_compress, u32be)
	return true
}

@(private = "file")
sha512_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	merkle_damgard_final((^Sha512_State)(state), digest, sha512_compress, u64be)
	return true
}

@(export)
rz_hash_plugin_sha256: Plugin(Sha256) = {
	info = {"sha256", "BSD-3", "Aaron D. Gifford", "SHA-256 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha256 {return plugin_new(Sha256)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_sha384: Plugin(Sha384) = {
	info = {"sha384", "BSD-3", "Aaron D. Gifford", "SHA-384 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha384 {return plugin_new(Sha384)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_sha512: Plugin(Sha512) = {
	info = {"sha512", "BSD-3", "Aaron D. Gifford", "SHA-512 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha512 {return plugin_new(Sha512)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
