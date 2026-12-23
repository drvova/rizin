// SPDX-FileCopyrightText: 2023 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2017-2023 Free Software Foundation, Inc.
// SPDX-License-Identifier: LGPL-2.1-only

package rz_hash

@(private = "file")
Sm3_State :: Merkle_Damgard(u32, 8, 64)

@(private = "file")
Sm3 :: Algorithm(Sm3_State, 32, 64, sm3_init, sm3_update, sm3_final)

// The constants of the rounds, already rotated.
@(private = "file", rodata)
sm3_constants := [64]u32 {
	0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb, 0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
	0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce, 0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
	0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c, 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
	0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec, 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
	0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53, 0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
	0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4, 0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
	0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c, 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
	0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec, 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
}

// Returns the word of a round. The schedule has the words of the last 16 rounds.
@(private = "file")
sm3_word :: #force_inline proc "contextless" (words: ^[16]u32, round: int) -> u32 {
	if round >= 16 {
		word := words[round % 16] ~ words[(round - 9) % 16] ~ rotate_left(words[(round - 3) % 16], 15)
		word = word ~ rotate_left(word, 15) ~ rotate_left(word, 23)
		words[round % 16] = word ~ rotate_left(words[(round - 13) % 16], 7) ~ words[(round - 6) % 16]
	}
	return words[round % 16]
}

@(private = "file")
sm3_compress :: proc "contextless" (chain: ^[8]u32, blocks: []u8) {
	blocks := blocks
	for len(blocks) >= 64 {
		words := load_block(u32, u32be, blocks)
		a, b, c, d := chain[0], chain[1], chain[2], chain[3]
		e, f, g, h := chain[4], chain[5], chain[6], chain[7]
		#unroll for i in 0 ..< 64 {
			rotated := rotate_left(a, 12)
			first := rotate_left(rotated + e + sm3_constants[i], 7)
			word := words[i % 16]
			// The words are extended 4 rounds ahead.
			left := d + (first ~ rotated) + (word ~ sm3_word(&words, i + 4))
			right := h + first + word
			if i < 16 {
				left += a ~ b ~ c
				right += e ~ f ~ g
			} else {
				left += a & b | c & (a | b)
				right += g ~ (e & (f ~ g))
			}
			right = right ~ rotate_left(right, 9) ~ rotate_left(right, 17)
			a, b, c, d = left, a, rotate_left(b, 9), c
			e, f, g, h = right, e, rotate_left(f, 19), g
		}
		chain^ ~= {a, b, c, d, e, f, g, h}
		blocks = blocks[64:]
	}
}

@(private = "file")
sm3_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Sm3_State)(state), {
		0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
		0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
	})
	return true
}

@(private = "file")
sm3_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	merkle_damgard_update((^Sm3_State)(state), data, sm3_compress)
	return true
}

@(private = "file")
sm3_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	merkle_damgard_final((^Sm3_State)(state), digest, sm3_compress, u32be)
	return true
}

@(export)
rz_hash_plugin_sm3: Plugin(Sm3) = {
	info = {"sm3", "LGPL2", "FSF/deroad", "ShangMi 3 (SM3) cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sm3 {return plugin_new(Sm3)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
