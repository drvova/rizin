// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
LETTERS :: 26
@(private = "file")
MAX_KEY_SIZE :: 8

// Number of letters to shift by, less than LETTERS.
@(private = "file")
State :: u8

// The key is a decimal number, which is not terminated.
@(private = "file")
rot_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	if length < 0 || length > MAX_KEY_SIZE {
		return false
	}
	crypto.dir = direction
	if length == 0 {
		return false
	}
	number: [MAX_KEY_SIZE + 1]u8
	copy(number[:], key[:length])
	(^State)(crypto.user)^ = State(libc.atoi(cstring(raw_data(number[:]))) %% LETTERS)
	return true
}

@(private = "file")
rot_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	return size_of(State)
}

@(private = "file")
rot_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	input := cipher_input(data, length) or_return
	output := cipher_new_output(len(input)) or_return
	shift := (^State)(crypto.user)^
	if crypto.dir != DIRECTION_ENCRYPT {
		shift = LETTERS - shift
	}
	substitutes: [256]u8
	for &substitute, i in substitutes {
		value := u8(i)
		switch value {
		case 'a' ..= 'z':
			value = 'a' + (value - 'a' + shift) % LETTERS
		case 'A' ..= 'Z':
			value = 'A' + (value - 'A' + shift) % LETTERS
		}
		substitute = value
	}
	for value, i in input {
		output[i] = substitutes[value]
	}
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_rot: Crypto_Plugin = {
	name         = "rot",
	author       = "pancake",
	license      = "LGPL-3",
	description  = "Caesar symmetric-key cipher",
	set_key      = rot_set_key,
	get_key_size = rot_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "rot") == 0},
	update       = rot_update,
	final        = rot_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
