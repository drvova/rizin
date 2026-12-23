// SPDX-FileCopyrightText: 2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import util "rz:util/odin"

@(private = "file")
State :: struct {
	permutation: [256]u8,
	index:       u8,
	swap_index:  u8,
	key_size:    c.int,
}

@(private = "file")
init_state :: proc "contextless" (state: ^State, key: [^]u8, length: c.int) -> bool {
	if length < 1 {
		return false
	}
	state^ = {
		key_size = length,
	}
	for &value, i in state.permutation {
		value = u8(i)
	}
	swap_index: u8
	for i in 0 ..< 256 {
		value := state.permutation[i]
		swap_index += value + key[c.int(i) % length]
		state.permutation[i] = state.permutation[swap_index]
		state.permutation[swap_index] = value
	}
	return true
}

// Encrypts or decrypts, continuing the key stream. The output has the size of
// the input and can be the same memory.
@(private = "file")
crypt :: proc "contextless" (state: ^State, input, output: []u8) #no_bounds_check {
	permutation := &state.permutation
	index, swap_index := state.index, state.swap_index
	for value, i in input {
		index += 1
		first := permutation[index]
		swap_index += first
		second := permutation[swap_index]
		permutation[index] = second
		permutation[swap_index] = first
		output[i] = value ~ permutation[first + second]
	}
	state.index, state.swap_index = index, swap_index
}

// Encrypts or decrypts, which are the same operation for RC4. The buffers can
// be the same memory. An empty key leaves the output unchanged.
@(export)
rz_rc4_crypt :: proc "c" (key: [^]u8, key_length: c.int, input, output: [^]u8, length: c.int) {
	if !util.precondition(key != nil && input != nil && output != nil) {
		return
	}
	state: State = ---
	if length < 1 || !init_state(&state, key, key_length) {
		return
	}
	crypt(&state, input[:length], output[:length])
}

@(private = "file")
rc4_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	return init_state((^State)(crypto.user), key, length)
}

@(private = "file")
rc4_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return (^State)(crypto.user).key_size
}

@(private = "file")
rc4_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	input := cipher_input(data, length) or_return
	output := cipher_new_output(len(input)) or_return
	crypt((^State)(crypto.user), input, output)
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_rc4: Crypto_Plugin = {
	name         = "rc4",
	author       = "pancake",
	license      = "LGPL-3",
	description  = "RC4 symmetric-key block cipher",
	set_key      = rc4_set_key,
	get_key_size = rc4_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "rc4") == 0},
	update       = rc4_update,
	final        = rc4_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
