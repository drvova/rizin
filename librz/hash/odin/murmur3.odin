// SPDX-FileCopyrightText: 2015 Andrey Jivsov <crypto@brainhub.org>
// SPDX-FileCopyrightText: 2026 Ashish Kumar
// SPDX-License-Identifier: MIT

package rz_hash

import "base:intrinsics"
import "core:encoding/endian"
import "core:math/bits"

// MurmurHash3 by Austin Appleby. The three variants differ in the size of a
// word, in the number of words of a block and in these constants.
@(private = "file")
Murmur3_Constants :: struct($Word: typeid, $LANES: int) {
	multipliers:   [LANES][2]Word,
	key_rotation:  [LANES]uint,
	hash_rotation: [LANES]uint,
	addends:       [LANES]Word,
}

@(private = "file")
X86_32_CONSTANTS :: Murmur3_Constants(u32, 1) {
	multipliers   = {{0xcc9e2d51, 0x1b873593}},
	key_rotation  = {15},
	hash_rotation = {13},
	addends       = {0xe6546b64},
}

@(private = "file")
X86_128_CONSTANTS :: Murmur3_Constants(u32, 4) {
	multipliers   = {{0x239b961b, 0xab0e9789}, {0xab0e9789, 0x38b34ae5}, {0x38b34ae5, 0xa1e38b93}, {0xa1e38b93, 0x239b961b}},
	key_rotation  = {15, 16, 17, 18},
	hash_rotation = {19, 17, 15, 13},
	addends       = {0x561ccd1b, 0x0bcaa747, 0x96cd1c35, 0x32ac3b17},
}

@(private = "file")
X64_128_CONSTANTS :: Murmur3_Constants(u64, 2) {
	multipliers   = {{0x87c37b91114253d5, 0x4cf5ad432745937f}, {0x4cf5ad432745937f, 0x87c37b91114253d5}},
	key_rotation  = {31, 33},
	hash_rotation = {27, 31},
	addends       = {0x52dce729, 0x38495ab5},
}

@(private = "file")
Murmur3 :: struct($Word: typeid, $LANES: int) {
	hash:    [LANES]Word,
	// Number of bytes that were hashed.
	length:  u64,
	// Starts with the length % size_of(pending) bytes of the incomplete block.
	pending: [LANES * size_of(Word)]u8,
}

@(private = "file")
Murmur3_X86_32 :: Murmur3(u32, 1)
@(private = "file")
Murmur3_X86_128 :: Murmur3(u32, 4)
@(private = "file")
Murmur3_X64_128 :: Murmur3(u64, 2)

@(private = "file")
rotate_left :: #force_inline proc "contextless" (value: $Word, count: uint) -> Word {
	when Word == u32 {
		return bits.rotate_left32(value, int(count))
	} else {
		return bits.rotate_left64(value, int(count))
	}
}

@(private = "file")
scramble :: #force_inline proc "contextless" (constants: Murmur3_Constants($Word, $LANES), key: Word, lane: int) -> Word {
	first, second := constants.multipliers[lane][0], constants.multipliers[lane][1]
	return rotate_left(key * first, constants.key_rotation[lane]) * second
}

@(private = "file")
load_word :: #force_inline proc "contextless" ($Word: typeid, data: [^]u8, index: int) -> Word {
	when Word == u32 {
		return u32(intrinsics.unaligned_load((^u32le)(data[index * size_of(Word):])))
	} else {
		return u64(intrinsics.unaligned_load((^u64le)(data[index * size_of(Word):])))
	}
}

// The size of the data must be a multiple of the size of a block.
@(private = "file")
mix_blocks :: #force_inline proc "contextless" (
	constants: Murmur3_Constants($Word, $LANES),
	hash: [LANES]Word,
	data: []u8,
) -> [LANES]Word {
	BLOCK_SIZE :: LANES * size_of(Word)
	hash := hash
	blocks := raw_data(data)
	for at := 0; at < len(data); at += BLOCK_SIZE {
		block := blocks[at:]
		#unroll for lane in 0 ..< LANES {
			hash[lane] ~= scramble(constants, load_word(Word, block, lane), lane)
			hash[lane] = rotate_left(hash[lane], constants.hash_rotation[lane])
			when LANES > 1 {
				hash[lane] += hash[(lane + 1) % LANES]
			}
			hash[lane] = hash[lane] * 5 + constants.addends[lane]
		}
	}
	return hash
}

@(private = "file")
update :: #force_inline proc "contextless" (
	constants: Murmur3_Constants($Word, $LANES),
	state: ^Murmur3(Word, LANES),
	data: []u8,
) {
	BLOCK_SIZE :: LANES * size_of(Word)
	data := data
	used := int(state.length % len(state.pending))
	state.length += u64(len(data))
	if used > 0 {
		count := copy(state.pending[used:], data)
		if used + count < BLOCK_SIZE {
			return
		}
		state.hash = mix_blocks(constants, state.hash, state.pending[:])
		data = data[count:]
	}
	rest := len(data) % BLOCK_SIZE
	state.hash = mix_blocks(constants, state.hash, data[:len(data) - rest])
	copy(state.pending[:], data[len(data) - rest:])
}

// Forces all bits of a word to avalanche.
@(private = "file")
avalanche :: #force_inline proc "contextless" (value: $Word) -> Word {
	value := value
	when Word == u32 {
		value = (value ~ value >> 16) * 0x85ebca6b
		value = (value ~ value >> 13) * 0xc2b2ae35
		return value ~ value >> 16
	} else {
		value = (value ~ value >> 33) * 0xff51afd7ed558ccd
		value = (value ~ value >> 33) * 0xc4ceb9fe1a85ec53
		return value ~ value >> 33
	}
}

@(private = "file")
spread :: #force_inline proc "contextless" (hash: ^[$LANES]$Word) {
	for word in hash[1:] {
		hash[0] += word
	}
	for &word in hash[1:] {
		word += hash[0]
	}
}

// Writes the hash as one big-endian number. Does not change the state.
@(private = "file")
finish :: #force_inline proc "contextless" (
	constants: Murmur3_Constants($Word, $LANES),
	state: ^Murmur3(Word, LANES),
	digest: []u8,
) {
	// Zeros after the data do not change the hash, except by the length.
	tail: [LANES * size_of(Word)]u8
	copy(tail[:], state.pending[:state.length % len(tail)])
	hash := state.hash
	#unroll for lane in 0 ..< LANES {
		hash[lane] ~= scramble(constants, load_word(Word, raw_data(&tail), lane), lane)
		hash[lane] ~= Word(state.length)
	}
	spread(&hash)
	for &word in hash {
		word = avalanche(word)
	}
	spread(&hash)
	for word, lane in hash {
		output := digest[(LANES - 1 - lane) * size_of(Word):]
		when Word == u32 {
			endian.unchecked_put_u32be(output, word)
		} else {
			endian.unchecked_put_u64be(output, word)
		}
	}
}

@(private = "file")
x86_32_init :: proc "contextless" (state: rawptr) -> bool {
	(^Murmur3_X86_32)(state)^ = {}
	return true
}

@(private = "file")
x86_32_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	update(X86_32_CONSTANTS, (^Murmur3_X86_32)(state), data)
	return true
}

@(private = "file")
x86_32_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	finish(X86_32_CONSTANTS, (^Murmur3_X86_32)(state), digest)
	return true
}

@(private = "file")
x86_128_init :: proc "contextless" (state: rawptr) -> bool {
	(^Murmur3_X86_128)(state)^ = {}
	return true
}

@(private = "file")
x86_128_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	update(X86_128_CONSTANTS, (^Murmur3_X86_128)(state), data)
	return true
}

@(private = "file")
x86_128_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	finish(X86_128_CONSTANTS, (^Murmur3_X86_128)(state), digest)
	return true
}

@(private = "file")
x64_128_init :: proc "contextless" (state: rawptr) -> bool {
	(^Murmur3_X64_128)(state)^ = {}
	return true
}

@(private = "file")
x64_128_update :: proc "contextless" (state: rawptr, data: []u8) -> bool {
	update(X64_128_CONSTANTS, (^Murmur3_X64_128)(state), data)
	return true
}

@(private = "file")
x64_128_final :: proc "contextless" (state: rawptr, digest: []u8) -> bool {
	finish(X64_128_CONSTANTS, (^Murmur3_X64_128)(state), digest)
	return true
}

@(private = "file")
X86_32 :: Algorithm(Murmur3_X86_32, 4, 4, x86_32_init, x86_32_update, x86_32_final)

@(export)
rz_hash_plugin_murmur3_x86_32: Plugin(X86_32) = {
	info = {"murmur3-x86-32", "MIT", "Austin Appleby", "MurmurHash3 x86 32-bit non-cryptographic hash", false},
	procs = {
		proc "c" () -> ^X86_32 {return plugin_new(X86_32)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
X86_128 :: Algorithm(Murmur3_X86_128, 16, 16, x86_128_init, x86_128_update, x86_128_final)

@(export)
rz_hash_plugin_murmur3_x86_128: Plugin(X86_128) = {
	info = {"murmur3-x86-128", "MIT", "Austin Appleby", "MurmurHash3 x86 128-bit non-cryptographic hash", false},
	procs = {
		proc "c" () -> ^X86_128 {return plugin_new(X86_128)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}

@(private = "file")
X64_128 :: Algorithm(Murmur3_X64_128, 16, 16, x64_128_init, x64_128_update, x64_128_final)

@(export)
rz_hash_plugin_murmur3_x64_128: Plugin(X64_128) = {
	info = {"murmur3-x64-128", "MIT", "Austin Appleby", "MurmurHash3 x64 128-bit non-cryptographic hash", false},
	procs = {
		proc "c" () -> ^X64_128 {return plugin_new(X64_128)},
		plugin_free, plugin_digest_size, plugin_block_size,
		plugin_init, plugin_update, plugin_final, plugin_small_block,
	},
}
