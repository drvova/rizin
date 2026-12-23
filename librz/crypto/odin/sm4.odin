// SPDX-FileCopyrightText: 2025 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-FileCopyrightText: 2023 0xSh4dy <rakshitawasthi17@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:math/bits"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 16
@(private = "file")
KEY_SIZE :: 16

@(private = "file", rodata)
s_box := [256]u8 {
	0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
	0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
	0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
	0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
	0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
	0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
	0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
	0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
	0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
	0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
	0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
	0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
	0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
	0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
	0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
	0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
}

// The parameters CK and FK of the key expansion.
@(private = "file", rodata)
round_constants := [32]u32 {
	0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
	0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
	0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
	0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
	0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
	0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
	0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
	0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
}

@(private = "file")
SYSTEM_PARAMETER :: [4]u32{0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc}

@(private = "file")
State :: struct {
	round_keys: [32]u32,
}

@(private = "file")
substitute :: #force_inline proc "contextless" (word: u32) -> u32 {
	return(
		u32(s_box[word >> 24]) << 24 |
		u32(s_box[word >> 16 & 0xff]) << 16 |
		u32(s_box[word >> 8 & 0xff]) << 8 |
		u32(s_box[word & 0xff]) \
	)
}

// The transformation T' of the key expansion.
@(export)
rz_sm4_round_key :: proc "c" (value: u32) -> u32 {
	x := substitute(value)
	return x ~ bits.rotate_left32(x, 13) ~ bits.rotate_left32(x, 23)
}

// The transformation T of the rounds.
@(private = "file")
transform :: #force_inline proc "contextless" (value: u32) -> u32 {
	x := substitute(value)
	return(
		x ~
		bits.rotate_left32(x, 2) ~
		bits.rotate_left32(x, 10) ~
		bits.rotate_left32(x, 18) ~
		bits.rotate_left32(x, 24) \
	)
}

// Computes the key from its first four round keys, by reversing the key
// expansion.
@(export)
rz_sm4_extract_master_key :: proc "c" (round_keys: ^[4]u32, key: ^[KEY_SIZE]u8) {
	words := round_keys^
	#reverse for &word, i in words {
		word ~= rz_sm4_round_key(words[(i + 1) & 3] ~ words[(i + 2) & 3] ~ words[(i + 3) & 3] ~ round_constants[i])
	}
	cipher_store_words(u32be, key[:], words ~ SYSTEM_PARAMETER)
}

@(private = "file")
expand_key :: proc "contextless" (key: []u8) -> (round_keys: [32]u32) {
	words := cipher_load_words(u32be, key) ~ SYSTEM_PARAMETER
	for &round_key, i in round_keys {
		round_key = words[0] ~ rz_sm4_round_key(words[1] ~ words[2] ~ words[3] ~ round_constants[i])
		words = {words[1], words[2], words[3], round_key}
	}
	return
}

// Decryption is the same with the round keys in reverse order.
@(private = "file")
crypt_block :: proc "contextless" (round_keys: ^[32]u32, block: []u8) {
	words := cipher_load_words(u32be, block)
	a, b, c, d := words[0], words[1], words[2], words[3]
	for i := 0; i < 32; i += 4 {
		a ~= transform(b ~ c ~ d ~ round_keys[i])
		b ~= transform(c ~ d ~ a ~ round_keys[i + 1])
		c ~= transform(d ~ a ~ b ~ round_keys[i + 2])
		d ~= transform(a ~ b ~ c ~ round_keys[i + 3])
	}
	cipher_store_words(u32be, block, {d, c, b, a})
}

@(private = "file")
sm4_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	crypto.dir = direction
	if length != KEY_SIZE {
		return false
	}
	state := (^State)(crypto.user)
	round_keys := expand_key(key[:length])
	if direction != DIRECTION_ENCRYPT {
		for i in 0 ..< 16 {
			round_keys[i], round_keys[31 - i] = round_keys[31 - i], round_keys[i]
		}
	}
	state.round_keys = round_keys
	return true
}

@(private = "file")
sm4_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	return KEY_SIZE
}

// Encryption always adds zeros, a whole block if the input is complete.
// Decryption returns zeros for an incomplete last block.
@(private = "file")
sm4_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	if length < 1 {
		return false
	}
	input := cipher_input(data, length) or_return
	size := cipher_padded_size(len(input), BLOCK_SIZE) or_return
	if crypto.dir != DIRECTION_ENCRYPT {
		size = len(input)
	} else if size == len(input) {
		size += BLOCK_SIZE
	}
	output := cipher_new_output(size) or_return

	complete := len(output) / BLOCK_SIZE * BLOCK_SIZE
	copy(output[:complete], input)
	round_keys := &(^State)(crypto.user).round_keys
	for i := 0; i < complete; i += BLOCK_SIZE {
		crypt_block(round_keys, output[i:])
	}
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_sm4_ecb: Crypto_Plugin = {
	name         = "sm4-ecb",
	author       = "0xSh4dy",
	license      = "LGPL-3",
	description  = "ShangMi 4 symmetric-key block cipher (ECB block mode)",
	set_key      = sm4_set_key,
	get_key_size = sm4_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "sm4-ecb") == 0},
	update       = sm4_update,
	final        = sm4_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
