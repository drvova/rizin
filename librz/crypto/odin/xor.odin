// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import util "rz:util/odin"

@(private = "file")
State :: struct {
	// Owned copy, nil until a valid key is set
	key:      [^]u8,
	key_size: c.int,
}

@(private = "file")
xor_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	if key == nil || length < 1 {
		return false
	}
	duplicate := ([^]u8)(util.rz_mem_dup(key, length))
	if duplicate == nil {
		return false
	}
	state := (^State)(crypto.user)
	util.free(state.key)
	state.key = duplicate
	state.key_size = length
	return true
}

@(private = "file")
xor_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return (^State)(crypto.user).key_size
}

@(private = "file")
xor_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	state := (^State)(crypto.user)
	if state.key == nil {
		return false
	}
	key := state.key[:state.key_size]
	input := cipher_input(data, length) or_return
	output := cipher_new_output(len(input)) or_return
	for start := 0; start < len(input); start += len(key) {
		part := input[start:min(start + len(key), len(input))]
		destination := output[start:][:len(part)]
		for value, i in part {
			destination[i] = value ~ key[i]
		}
	}
	cipher_append_output(crypto, output)
	return true
}

@(private = "file")
xor_fini :: proc "c" (crypto: ^Crypto) -> c.bool {
	if !util.precondition(crypto != nil) {
		return false
	}
	if state := (^State)(crypto.user); state != nil {
		util.free(state.key)
	}
	return cipher_fini(crypto)
}

@(export)
rz_crypto_plugin_xor: Crypto_Plugin = {
	name         = "xor",
	author       = "pancake",
	license      = "LGPL-3",
	description  = "XOR symmetric-key block cipher",
	set_key      = xor_set_key,
	get_key_size = xor_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "xor") == 0},
	update       = xor_update,
	final        = xor_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = xor_fini,
}
