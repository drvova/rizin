// SPDX-FileCopyrightText: 2016 Aneesh Dogra <lionaneesh@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:math/bits"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 8
@(private = "file")
MAX_KEY_SIZE :: 128
// The key is not reduced to a smaller number of effective bits.
@(private = "file")
EFFECTIVE_KEY_BITS :: 1024

// The PITABLE of RFC 2268, a random permutation based on the digits of pi.
@(private = "file", rodata)
pi_table := [256]u8 {
	0xD9, 0x78, 0xF9, 0xC4, 0x19, 0xDD, 0xB5, 0xED, 0x28, 0xE9, 0xFD, 0x79, 0x4A, 0xA0, 0xD8, 0x9D,
	0xC6, 0x7E, 0x37, 0x83, 0x2B, 0x76, 0x53, 0x8E, 0x62, 0x4C, 0x64, 0x88, 0x44, 0x8B, 0xFB, 0xA2,
	0x17, 0x9A, 0x59, 0xF5, 0x87, 0xB3, 0x4F, 0x13, 0x61, 0x45, 0x6D, 0x8D, 0x09, 0x81, 0x7D, 0x32,
	0xBD, 0x8F, 0x40, 0xEB, 0x86, 0xB7, 0x7B, 0x0B, 0xF0, 0x95, 0x21, 0x22, 0x5C, 0x6B, 0x4E, 0x82,
	0x54, 0xD6, 0x65, 0x93, 0xCE, 0x60, 0xB2, 0x1C, 0x73, 0x56, 0xC0, 0x14, 0xA7, 0x8C, 0xF1, 0xDC,
	0x12, 0x75, 0xCA, 0x1F, 0x3B, 0xBE, 0xE4, 0xD1, 0x42, 0x3D, 0xD4, 0x30, 0xA3, 0x3C, 0xB6, 0x26,
	0x6F, 0xBF, 0x0E, 0xDA, 0x46, 0x69, 0x07, 0x57, 0x27, 0xF2, 0x1D, 0x9B, 0xBC, 0x94, 0x43, 0x03,
	0xF8, 0x11, 0xC7, 0xF6, 0x90, 0xEF, 0x3E, 0xE7, 0x06, 0xC3, 0xD5, 0x2F, 0xC8, 0x66, 0x1E, 0xD7,
	0x08, 0xE8, 0xEA, 0xDE, 0x80, 0x52, 0xEE, 0xF7, 0x84, 0xAA, 0x72, 0xAC, 0x35, 0x4D, 0x6A, 0x2A,
	0x96, 0x1A, 0xD2, 0x71, 0x5A, 0x15, 0x49, 0x74, 0x4B, 0x9F, 0xD0, 0x5E, 0x04, 0x18, 0xA4, 0xEC,
	0xC2, 0xE0, 0x41, 0x6E, 0x0F, 0x51, 0xCB, 0xCC, 0x24, 0x91, 0xAF, 0x50, 0xA1, 0xF4, 0x70, 0x39,
	0x99, 0x7C, 0x3A, 0x85, 0x23, 0xB8, 0xB4, 0x7A, 0xFC, 0x02, 0x36, 0x5B, 0x25, 0x55, 0x97, 0x31,
	0x2D, 0x5D, 0xFA, 0x98, 0xE3, 0x8A, 0x92, 0xAE, 0x05, 0xDF, 0x29, 0x10, 0x67, 0x6C, 0xBA, 0xC9,
	0xD3, 0x00, 0xE6, 0xCF, 0xE1, 0x9E, 0xA8, 0x2C, 0x63, 0x16, 0x01, 0x3F, 0x58, 0xE2, 0x89, 0xA9,
	0x0D, 0x38, 0x34, 0x1B, 0xAB, 0x33, 0xFF, 0xB0, 0xBB, 0x48, 0x0C, 0x5F, 0xB9, 0xB1, 0xCD, 0x2E,
	0xC5, 0xF3, 0xDB, 0x47, 0xE5, 0xA5, 0x9C, 0x77, 0x0A, 0xA6, 0x20, 0x68, 0xFE, 0x7F, 0xC1, 0xAD,
}

@(private = "file")
State :: struct {
	round_keys: [64]u16,
	key_size:   c.int,
}

@(private = "file")
expand_key :: proc "contextless" (key: []u8) -> (round_keys: [64]u16) {
	expanded: [MAX_KEY_SIZE]u8
	copy(expanded[:], key)
	for i in len(key) ..< MAX_KEY_SIZE {
		expanded[i] = pi_table[expanded[i - len(key)] + expanded[i - 1]]
	}
	// RFC 2268 replaces more bytes if there are fewer effective bits.
	expanded[0] = pi_table[expanded[0]]
	for &round_key, i in round_keys {
		round_key = u16(expanded[2 * i]) | u16(expanded[2 * i + 1]) << 8
	}
	return
}

@(private = "file")
load_block :: #force_inline proc "contextless" (block: []u8) -> (words: [4]u16) {
	bytes := block[:BLOCK_SIZE]
	for &word, i in words {
		word = u16(bytes[2 * i]) | u16(bytes[2 * i + 1]) << 8
	}
	return
}

@(private = "file")
store_block :: #force_inline proc "contextless" (block: []u8, words: [4]u16) {
	bytes := block[:BLOCK_SIZE]
	for word, i in words {
		bytes[2 * i] = u8(word)
		bytes[2 * i + 1] = u8(word >> 8)
	}
}

@(private = "file")
ROTATIONS :: [4]int{1, 2, 3, 5}

@(private = "file")
mix :: #force_inline proc "contextless" (r: [4]u16, i: int) -> u16 {
	previous := r[(i + 3) & 3]
	return (r[(i + 2) & 3] & previous) + (r[(i + 1) & 3] & ~previous)
}

@(private = "file")
encrypt_block :: proc "contextless" (round_keys: ^[64]u16, input, output: []u8) {
	rotations := ROTATIONS
	r := load_block(input)
	for round in 0 ..< 16 {
		#unroll for i in 0 ..< 4 {
			r[i] = bits.rotate_left16(r[i] + mix(r, i) + round_keys[4 * round + i], rotations[i])
		}
		if round == 4 || round == 10 {
			#unroll for i in 0 ..< 4 {
				r[i] += round_keys[r[(i + 3) & 3] & 63]
			}
		}
	}
	store_block(output, r)
}

@(private = "file")
decrypt_block :: proc "contextless" (round_keys: ^[64]u16, input, output: []u8) {
	rotations := ROTATIONS
	r := load_block(input)
	for round := 15; round >= 0; round -= 1 {
		if round == 4 || round == 10 {
			#unroll for step in 0 ..< 4 {
				i := 3 - step
				r[i] -= round_keys[r[(i + 3) & 3] & 63]
			}
		}
		#unroll for step in 0 ..< 4 {
			i := 3 - step
			r[i] = bits.rotate_left16(r[i], 16 - rotations[i]) - mix(r, i) - round_keys[4 * round + i]
		}
	}
	store_block(output, r)
}

@(private = "file")
rc2_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	state := (^State)(crypto.user)
	crypto.dir = direction
	state.key_size = EFFECTIVE_KEY_BITS
	if length < 1 || length > MAX_KEY_SIZE {
		return false
	}
	state.round_keys = expand_key(key[:length])
	return true
}

@(private = "file")
rc2_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return (^State)(crypto.user).key_size
}

// Encryption pads an incomplete last block with zeros. Decryption returns zeros
// for it, because it can't be decrypted.
@(private = "file")
rc2_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	round_keys := &(^State)(crypto.user).round_keys
	input := cipher_input(data, length) or_return
	padded_size := cipher_padded_size(len(input), BLOCK_SIZE) or_return
	encrypt := crypto.dir == DIRECTION_ENCRYPT
	output := cipher_new_output(padded_size if encrypt else len(input)) or_return

	complete := len(input) / BLOCK_SIZE * BLOCK_SIZE
	if encrypt {
		for i := 0; i < complete; i += BLOCK_SIZE {
			encrypt_block(round_keys, input[i:], output[i:])
		}
		if complete < len(input) {
			block: [BLOCK_SIZE]u8
			copy(block[:], input[complete:])
			encrypt_block(round_keys, block[:], output[complete:])
		}
	} else {
		for i := 0; i < complete; i += BLOCK_SIZE {
			decrypt_block(round_keys, input[i:], output[i:])
		}
	}
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_rc2: Crypto_Plugin = {
	name         = "rc2",
	author       = "lionaneesh",
	license      = "LGPL-3",
	description  = "RC2 symmetric-key block cipher",
	set_key      = rc2_set_key,
	get_key_size = rc2_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "rc2") == 0},
	update       = rc2_update,
	final        = rc2_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
