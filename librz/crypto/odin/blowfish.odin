// SPDX-FileCopyrightText: 2016 kishorbhat <kishorbhat@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// https://www.schneier.com/cryptography/archives/1994/09/description_of_a_new.html
package rz_crypto

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 8

@(private = "file")
ROUNDS :: 16

@(private = "file")
MAX_KEY_SIZE :: 56

@(private = "file")
State :: struct {
	subkeys:  [ROUNDS + 2]u32,
	sboxes:   [4][256]u32,
	key_size: c.int,
}

@(private = "file")
state_of :: #force_inline proc "contextless" (crypto: ^Crypto) -> ^State {
	return (^State)(crypto.user)
}

@(private = "file")
round :: #force_inline proc "contextless" (state: ^State, half: u32) -> u32 {
	first := state.sboxes[0][half >> 24] + state.sboxes[1][half >> 16 & 0xff]
	return (first ~ state.sboxes[2][half >> 8 & 0xff]) + state.sboxes[3][half & 0xff]
}

// Decryption uses the subkeys in the reverse order.
@(private = "file")
transform_block :: #force_inline proc "contextless" (state: ^State, left, right: u32, $DECRYPT: bool) -> (u32, u32) {
	subkey :: #force_inline proc "contextless" (state: ^State, index: int, $DECRYPT: bool) -> u32 {
		return state.subkeys[ROUNDS + 1 - index when DECRYPT else index]
	}
	left, right := left, right
	#unroll for index in 0 ..< ROUNDS / 2 {
		left ~= subkey(state, 2 * index, DECRYPT)
		right ~= round(state, left)
		right ~= subkey(state, 2 * index + 1, DECRYPT)
		left ~= round(state, right)
	}
	return right ~ subkey(state, ROUNDS + 1, DECRYPT), left ~ subkey(state, ROUNDS, DECRYPT)
}

@(private = "file")
transform :: proc "contextless" (state: ^State, output, input: []u8, $DECRYPT: bool) {
	for offset := 0; offset < len(input); offset += BLOCK_SIZE {
		source := (^[2]u32be)(raw_data(input[offset:][:BLOCK_SIZE]))
		words := intrinsics.unaligned_load(source)
		left, right := transform_block(state, u32(words[0]), u32(words[1]), DECRYPT)
		destination := (^[2]u32be)(raw_data(output[offset:][:BLOCK_SIZE]))
		intrinsics.unaligned_store(destination, [2]u32be{u32be(left), u32be(right)})
	}
}

@(private = "file")
expand_key :: proc "contextless" (state: ^State, key: []u8) {
	state.subkeys = BLOWFISH_SUBKEYS
	state.sboxes = BLOWFISH_SBOXES
	state.key_size = c.int(len(key))

	// The key is repeated until all subkeys are used.
	position := 0
	for &subkey in state.subkeys {
		word: u32
		for _ in 0 ..< 4 {
			word = word << 8 | u32(key[position])
			position = position + 1 if position + 1 < len(key) else 0
		}
		subkey ~= word
	}

	// Each result replaces a pair of values and is encrypted with them next.
	left, right: u32
	for index := 0; index < len(state.subkeys); index += 2 {
		left, right = transform_block(state, left, right, false)
		state.subkeys[index], state.subkeys[index + 1] = left, right
	}
	for &sbox in state.sboxes {
		for index := 0; index < len(sbox); index += 2 {
			left, right = transform_block(state, left, right, false)
			sbox[index], sbox[index + 1] = left, right
		}
	}
}

@(private = "file")
set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	crypto.dir = direction
	if length < 1 || length > MAX_KEY_SIZE {
		return false
	}
	expand_key(state_of(crypto), key[:length])
	return true
}

@(private = "file")
get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return state_of(crypto).key_size
}

@(private = "file")
update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	if data == nil || length < 1 {
		return false
	}
	if length % BLOCK_SIZE != 0 {
		// The padding is up to the user.
		libc.fprintf(
			libc.stderr,
			"Invalid input length %d. Expected length is multiple of 8 bytes.\n",
			length,
		)
		return false
	}
	output := ([^]u8)(util.malloc(c.size_t(length)))
	if output == nil {
		return false
	}
	defer util.free(output)
	if crypto.dir == DIRECTION_ENCRYPT {
		transform(state_of(crypto), output[:length], data[:length], false)
	} else {
		transform(state_of(crypto), output[:length], data[:length], true)
	}
	rz_crypto_append(crypto, output, length)
	return true
}

@(export)
rz_crypto_plugin_blowfish: Crypto_Plugin = {
	name = "blowfish",
	license = "LGPL3",
	author = "kishorbhat",
	description = "Blowfish symmetric-key block cipher",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "blowfish"},
	update = update,
	final = update,
	init = proc "c" (crypto: ^Crypto) -> c.bool {return c.bool(cipher_new_state(crypto, State))},
	fini = cipher_fini,
}
