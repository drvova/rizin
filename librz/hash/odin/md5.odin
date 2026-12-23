// SPDX-FileCopyrightText: 1999 Alan DeKok <aland@ox.org>
// SPDX-License-Identifier: LGPL-2.1-or-later

package rz_hash

@(private = "file")
Md5_State :: Merkle_Damgard(u32, 4, 64)

@(private = "file")
Md5 :: Algorithm(Md5_State, 16, 64, md5_init, md5_update, md5_final)

@(private = "file", rodata)
md5_shifts := [4][4]uint{{7, 12, 17, 22}, {5, 9, 14, 20}, {4, 11, 16, 23}, {6, 10, 15, 21}}

@(private = "file", rodata)
md5_constants := [64]u32 {
	0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
	0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
	0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
	0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
	0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
	0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
	0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
	0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
}

@(private = "file")
md5_compress :: proc "contextless" (chain: ^[4]u32, blocks: []u8) {
	blocks := blocks
	for len(blocks) >= 64 {
		words := load_block(u32, u32le, blocks)
		a, b, c, d := chain[0], chain[1], chain[2], chain[3]
		#unroll for i in 0 ..< 16 {
			mixed := a + (d ~ (b & (c ~ d))) + words[i] + md5_constants[i]
			a, b, c, d = d, b + rotate_left(mixed, md5_shifts[0][i % 4]), b, c
		}
		#unroll for i in 0 ..< 16 {
			mixed := a + (c &~ d) + (b & d) + words[(5 * i + 1) % 16] + md5_constants[16 + i]
			a, b, c, d = d, b + rotate_left(mixed, md5_shifts[1][i % 4]), b, c
		}
		#unroll for i in 0 ..< 16 {
			mixed := a + (b ~ c ~ d) + words[(3 * i + 5) % 16] + md5_constants[32 + i]
			a, b, c, d = d, b + rotate_left(mixed, md5_shifts[2][i % 4]), b, c
		}
		#unroll for i in 0 ..< 16 {
			mixed := a + (c ~ (b | ~d)) + words[(7 * i) % 16] + md5_constants[48 + i]
			a, b, c, d = d, b + rotate_left(mixed, md5_shifts[3][i % 4]), b, c
		}
		chain^ += {a, b, c, d}
		blocks = blocks[64:]
	}
}

@(private = "file")
md5_init :: proc "contextless" (state: rawptr) -> bool {
	merkle_damgard_init((^Md5_State)(state), {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476})
	return true
}

@(private = "file")
md5_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	merkle_damgard_update((^Md5_State)(state), data, md5_compress)
	return true
}

@(private = "file")
md5_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	merkle_damgard_final((^Md5_State)(state), digest, md5_compress, u32le)
	return true
}

@(export)
rz_hash_plugin_md5: Plugin(Md5) = {
	info = {"md5", "LGPL2", "Alan DeKok", "MD5 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Md5 {return plugin_new(Md5)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
