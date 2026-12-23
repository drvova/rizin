// SPDX-FileCopyrightText: 2015. Andrey Jivsov <crypto@brainhub.org>
// SPDX-License-Identifier: MIT

package rz_hash

import "core:c"
import util "rz:util/odin"

// SHA-3, the original Keccak and SHAKE. They absorb the message into the same
// sponge and differ in its capacity and in the bits that end the message.
// rz_hash_cfg_final() accepts a context without init(), whose state is zero. The
// digest of that is the one of the C version, with SHA3_PADDING also for Keccak.
@(private = "file")
Sponge :: struct {
	using lanes: struct #raw_union {
		words: [25]u64le,
		bytes: [200]u8,
	},
	// Number of bytes that are not used for the message.
	capacity:    int,
	// Offset of the next byte of the message.
	position:    int,
	keccak:      bool,
}

// The first byte after the message, with the suffix of the algorithm and the
// first bit of the padding.
@(private = "file")
SHA3_PADDING :: 0x06
@(private = "file")
KECCAK_PADDING :: 0x01
@(private = "file")
SHAKE_PADDING :: 0x1f

@(private = "file", rodata)
keccak_round_constants := [24]u64 {
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

// The word i of the state moves to the position keccak_target[i] and is rotated
// to the left by keccak_rotation[i].
@(private = "file", rodata)
keccak_target := [25]int{0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4}
@(private = "file", rodata)
keccak_rotation := [25]uint{0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14}

@(private = "file")
keccak_permute :: proc "contextless" (sponge: ^Sponge) {
	state: [25]u64 = ---
	#unroll for i in 0 ..< 25 {
		state[i] = u64(sponge.words[i])
	}
	for constant in keccak_round_constants {
		parity: [5]u64 = ---
		#unroll for x in 0 ..< 5 {
			parity[x] = state[x] ~ state[x + 5] ~ state[x + 10] ~ state[x + 15] ~ state[x + 20]
		}
		moved: [25]u64 = ---
		#unroll for i in 0 ..< 25 {
			word := state[i] ~ parity[(i + 4) % 5] ~ rotate_left(parity[(i + 1) % 5], 1)
			moved[keccak_target[i]] = rotate_left(word, keccak_rotation[i])
		}
		#unroll for i in 0 ..< 25 {
			row := i - i % 5
			state[i] = moved[i] ~ (~moved[row + (i + 1) % 5] & moved[row + (i + 2) % 5])
		}
		state[0] ~= constant
	}
	#unroll for i in 0 ..< 25 {
		sponge.words[i] = u64le(state[i])
	}
}

@(private = "file")
sponge_init :: proc "contextless" (state: rawptr, security_bits: int, keccak := false) -> bool {
	(^Sponge)(state)^ = {
		capacity = 2 * security_bits / 8,
		keccak   = keccak,
	}
	return true
}

@(private = "file")
sponge_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	sponge := (^Sponge)(state)
	data := data
	rate := len(sponge.bytes) - sponge.capacity
	for len(data) > 0 {
		free := sponge.bytes[sponge.position:rate]
		count := min(len(free), len(data))
		#no_bounds_check for i in 0 ..< count {
			free[i] ~= data[i]
		}
		data = data[count:]
		sponge.position += count
		if sponge.position == rate {
			keccak_permute(sponge)
			sponge.position = 0
		}
	}
	return true
}

// No digest is longer than the part of the state that the message is absorbed
// into, so a single permutation provides all of it.
@(private = "file")
sponge_final :: proc "contextless" (sponge: ^Sponge, digest: []u8, first_padding: u8) -> bool {
	sponge.bytes[sponge.position] ~= first_padding
	sponge.bytes[len(sponge.bytes) - sponge.capacity - 1] ~= 0x80
	keccak_permute(sponge)
	copy(digest, sponge.bytes[:])
	wipe(sponge)
	return true
}

@(private = "file")
sha3_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	sponge := (^Sponge)(state)
	return sponge_final(sponge, digest, KECCAK_PADDING if sponge.keccak else SHA3_PADDING)
}

@(private = "file")
shake_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	return sponge_final((^Sponge)(state), digest, SHAKE_PADDING)
}

// The plugins of the sponge accept NULL as data to append nothing, but only for
// a context and not in small_block().
@(private = "file")
sponge_plugin_update :: proc "c" (state: ^$A, data: [^]u8, size: u64) -> c.bool {
	if !util.precondition(state != nil && (data != nil || size == 0)) {
		return false
	}
	return c.bool(A.UPDATE(&state.state, data[:size]))
}

@(private = "file")
Sha3_224 :: Algorithm(Sponge, 28, 144, sha3_224_init, sponge_update, sha3_final)
@(private = "file")
Sha3_256 :: Algorithm(Sponge, 32, 136, sha3_256_init, sponge_update, sha3_final)
@(private = "file")
Sha3_384 :: Algorithm(Sponge, 48, 104, sha3_384_init, sponge_update, sha3_final)
@(private = "file")
Sha3_512 :: Algorithm(Sponge, 64, 72, sha3_512_init, sponge_update, sha3_final)
@(private = "file")
Keccak_256 :: Algorithm(Sponge, 32, 136, keccak_256_init, sponge_update, sha3_final)
@(private = "file")
Keccak_384 :: Algorithm(Sponge, 48, 104, keccak_384_init, sponge_update, sha3_final)
@(private = "file")
Keccak_512 :: Algorithm(Sponge, 64, 72, keccak_512_init, sponge_update, sha3_final)
@(private = "file")
Shake_128 :: Algorithm(Sponge, 32, 168, shake_128_init, sponge_update, shake_final)
@(private = "file")
Shake_256 :: Algorithm(Sponge, 64, 136, shake_256_init, sponge_update, shake_final)

@(private = "file")
sha3_224_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 224)
}

@(private = "file")
sha3_256_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 256)
}

@(private = "file")
sha3_384_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 384)
}

@(private = "file")
sha3_512_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 512)
}

@(private = "file")
keccak_256_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 256, keccak = true)
}

@(private = "file")
keccak_384_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 384, keccak = true)
}

@(private = "file")
keccak_512_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 512, keccak = true)
}

@(private = "file")
shake_128_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 128)
}

@(private = "file")
shake_256_init :: proc "contextless" (state: rawptr) -> bool {
	return sponge_init(state, 256)
}

@(export)
rz_hash_plugin_sha3_224: Plugin(Sha3_224) = {
	info = {"sha3-224", "BSD-3", "Andrey Jivsov", "SHA3-224 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha3_224 {return plugin_new(Sha3_224)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_sha3_256: Plugin(Sha3_256) = {
	info = {"sha3-256", "BSD-3", "Andrey Jivsov", "SHA3-256 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha3_256 {return plugin_new(Sha3_256)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_sha3_384: Plugin(Sha3_384) = {
	info = {"sha3-384", "BSD-3", "Andrey Jivsov", "SHA3-384 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha3_384 {return plugin_new(Sha3_384)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_sha3_512: Plugin(Sha3_512) = {
	info = {"sha3-512", "BSD-3", "Andrey Jivsov", "SHA3-512 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Sha3_512 {return plugin_new(Sha3_512)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_keccak_256: Plugin(Keccak_256) = {
	info = {"keccak-256", "BSD-3", "Andrey Jivsov", "KECCAK-256 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Keccak_256 {return plugin_new(Keccak_256)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_keccak_384: Plugin(Keccak_384) = {
	info = {"keccak-384", "BSD-3", "Andrey Jivsov", "KECCAK-384 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Keccak_384 {return plugin_new(Keccak_384)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_keccak_512: Plugin(Keccak_512) = {
	info = {"keccak-512", "BSD-3", "Andrey Jivsov", "KECCAK-512 cryptographic hash", true},
	procs = {
		proc "c" () -> ^Keccak_512 {return plugin_new(Keccak_512)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_shake_128: Plugin(Shake_128) = {
	info = {"shake-128", "BSD-3", "Andrey Jivsov", "SHAKE-128 extendable-output function", false},
	procs = {
		proc "c" () -> ^Shake_128 {return plugin_new(Shake_128)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}

@(export)
rz_hash_plugin_shake_256: Plugin(Shake_256) = {
	info = {"shake-256", "BSD-3", "Andrey Jivsov", "SHAKE-256 extendable-output function", false},
	procs = {
		proc "c" () -> ^Shake_256 {return plugin_new(Shake_256)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, sponge_plugin_update, plugin_final, plugin_small_block,
	},
}
