// SPDX-FileCopyrightText: 2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The ciphers "rol" and "ror" rotate each byte by the lowest 3 bits of a byte of
// the key, which is repeated. They only encrypt, because one is the decryption
// of the other.
@(private = "file")
MAX_KEY_SIZE :: 32768

@(private = "file")
State :: struct {
	key:      [MAX_KEY_SIZE]u8,
	key_size: c.int,
}

@(private = "file")
rotate_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	crypto.dir = direction
	if length < 1 || length > MAX_KEY_SIZE {
		return false
	}
	state := (^State)(crypto.user)
	state.key_size = length
	copy(state.key[:], key[:length])
	return true
}

@(private = "file")
rotate_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return (^State)(crypto.user).key_size
}

@(private = "file")
rotate_update :: #force_inline proc "contextless" (crypto: ^Crypto, data: [^]u8, length: c.int, $LEFT: bool) -> bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	if crypto.dir != DIRECTION_ENCRYPT {
		libc.fprintf(libc.stderr, "Use %s algorithm to decrypt\n", cstring("ROR" when LEFT else "ROL"))
		return false
	}
	state := (^State)(crypto.user)
	key := state.key[:state.key_size]
	if len(key) == 0 {
		return false
	}
	input := cipher_input(data, length) or_return
	output := cipher_new_output(len(input)) or_return
	key_index := 0
	for value, i in input {
		count := uint(key[key_index]) & 7
		opposite := -count & 7
		when LEFT {
			output[i] = value << count | value >> opposite
		} else {
			output[i] = value >> count | value << opposite
		}
		key_index += 1
		if key_index == len(key) {
			key_index = 0
		}
	}
	cipher_append_output(crypto, output)
	return true
}

@(private = "file")
rol_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	return rotate_update(crypto, data, length, true)
}

@(export)
rz_crypto_plugin_rol: Crypto_Plugin = {
	name         = "rol",
	author       = "pancake",
	license      = "LGPL-3",
	description  = "Rotate Left symmetric-key block cipher",
	set_key      = rotate_set_key,
	get_key_size = rotate_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "rol") == 0},
	update       = rol_update,
	final        = rol_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}

@(private = "file")
ror_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	return rotate_update(crypto, data, length, false)
}

@(export)
rz_crypto_plugin_ror: Crypto_Plugin = {
	name         = "ror",
	author       = "pancake",
	license      = "LGPL-3",
	description  = "Rotate Right symmetric-key block cipher",
	set_key      = rotate_set_key,
	get_key_size = rotate_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "ror") == 0},
	update       = ror_update,
	final        = ror_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
