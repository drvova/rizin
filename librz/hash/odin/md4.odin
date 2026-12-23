// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

@(private = "file")
Md4_State :: Merkle_Damgard(u32, 4, 64)

@(private = "file")
Md4 :: Algorithm(Md4_State, 16, 64, md4_init, md4_update, md4_final)

@(private = "file", rodata)
md4_shifts := [3][4]uint{{3, 7, 11, 19}, {3, 5, 9, 13}, {3, 9, 11, 15}}

// Order of the words of a block in each of the rounds.
@(private = "file", rodata)
md4_order := [3][16]int {
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15},
	{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15},
}

@(private = "file")
md4_compress :: proc "contextless" (chain: ^[4]u32, blocks: []u8) {
	blocks := blocks
	for len(blocks) >= 64 {
		words := load_block(u32, u32le, blocks)
		a, b, c, d := chain[0], chain[1], chain[2], chain[3]
		#unroll for i in 0 ..< 16 {
			mixed := a + (d ~ (b & (c ~ d))) + words[md4_order[0][i]]
			a, b, c, d = d, rotate_left(mixed, md4_shifts[0][i % 4]), b, c
		}
		#unroll for i in 0 ..< 16 {
			mixed := a + (b & c | b & d | c & d) + words[md4_order[1][i]] + 0x5a827999
			a, b, c, d = d, rotate_left(mixed, md4_shifts[1][i % 4]), b, c
		}
		#unroll for i in 0 ..< 16 {
			mixed := a + (b ~ c ~ d) + words[md4_order[2][i]] + 0x6ed9eba1
			a, b, c, d = d, rotate_left(mixed, md4_shifts[2][i % 4]), b, c
		}
		chain^ += {a, b, c, d}
		blocks = blocks[64:]
	}
}

@(private = "file")
md4_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Md4_State)(state), {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476})
	return true
}

@(private = "file")
md4_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	merkle_damgard_update((^Md4_State)(state), data, md4_compress)
	return true
}

@(private = "file")
md4_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	merkle_damgard_final((^Md4_State)(state), digest, md4_compress, u32le)
	return true
}

@(export)
rz_hash_plugin_md4: Plugin(Md4) = {
	info = {"md4", "LGPL3", "deroad", "MD4 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Md4 {return plugin_new(Md4)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
