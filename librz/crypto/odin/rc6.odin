// SPDX-FileCopyrightText: 2016 rakholiyajenish.07 <rakholiyajenish.07@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// RC6-32/20/b, the variant submitted for AES, with 16, 24 or 32 bytes of key.
@(private = "file")
ROUNDS :: 20
@(private = "file")
BLOCK_SIZE :: 16
@(private = "file")
ROUND_KEYS :: 2 * ROUNDS + 4
@(private = "file")
P32 :: 0xb7e15163
@(private = "file")
Q32 :: 0x9e3779b9

@(private = "file")
State :: struct {
	round_keys: [ROUND_KEYS]u32,
	key_size:   c.int,
}

// Compiles to one instruction, unlike bits.rotate_left32() if the count is a
// variable.
@(private = "file")
rotate_left :: #force_inline proc "contextless" (x, count: u32) -> u32 {
	return x << (count & 31) | x >> (-count & 31)
}

@(private = "file")
expand_key :: proc "contextless" (key: []u8) -> (round_keys: [ROUND_KEYS]u32) {
	words: [8]u32
	for value, i in key {
		words[i / 4] |= u32(value) << (uint(i % 4) * 8)
	}
	count := len(key) / 4

	for &round_key, i in round_keys {
		round_key = P32 + u32(i) * Q32
	}
	a, b: u32
	for i in 0 ..< 3 * ROUND_KEYS {
		round_key, word := &round_keys[i % ROUND_KEYS], &words[i % count]
		a = rotate_left(round_key^ + a + b, 3)
		round_key^ = a
		b = rotate_left(word^ + a + b, a + b)
		word^ = b
	}
	return
}

@(private = "file")
quadratic :: #force_inline proc "contextless" (x: u32) -> u32 {
	return rotate_left(x * (2 * x + 1), 5)
}

@(private = "file")
encrypt_block :: proc "contextless" (round_keys: ^[ROUND_KEYS]u32, input, output: []u8) {
	words := cipher_load_words(u32le, input)
	a, b, c, d := words[0], words[1], words[2], words[3]
	b += round_keys[0]
	d += round_keys[1]
	for round in 1 ..= ROUNDS {
		t, u := quadratic(b), quadratic(d)
		a = rotate_left(a ~ t, u) + round_keys[2 * round]
		c = rotate_left(c ~ u, t) + round_keys[2 * round + 1]
		a, b, c, d = b, c, d, a
	}
	a += round_keys[ROUND_KEYS - 2]
	c += round_keys[ROUND_KEYS - 1]
	cipher_store_words(u32le, output, {a, b, c, d})
}

@(private = "file")
decrypt_block :: proc "contextless" (round_keys: ^[ROUND_KEYS]u32, input, output: []u8) {
	words := cipher_load_words(u32le, input)
	a, b, c, d := words[0], words[1], words[2], words[3]
	c -= round_keys[ROUND_KEYS - 1]
	a -= round_keys[ROUND_KEYS - 2]
	for round := ROUNDS; round > 0; round -= 1 {
		a, b, c, d = d, a, b, c
		t, u := quadratic(b), quadratic(d)
		c = rotate_left(c - round_keys[2 * round + 1], -t) ~ u
		a = rotate_left(a - round_keys[2 * round], -u) ~ t
	}
	d -= round_keys[1]
	b -= round_keys[0]
	cipher_store_words(u32le, output, {a, b, c, d})
}

@(private = "file")
rc6_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	crypto.dir = direction
	if length != 16 && length != 24 && length != 32 {
		return false
	}
	state := (^State)(crypto.user)
	state.round_keys = expand_key(key[:length])
	state.key_size = length
	return true
}

@(private = "file")
rc6_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return (^State)(crypto.user).key_size
}

// The caller has to pad the input.
@(private = "file")
rc6_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	if length % BLOCK_SIZE != 0 {
		libc.fprintf(libc.stderr, "Input should be multiple of 128bit.\n")
		return false
	}
	round_keys := &(^State)(crypto.user).round_keys
	input := cipher_input(data, length) or_return
	output := cipher_new_output(len(input)) or_return
	if crypto.dir == DIRECTION_DECRYPT {
		for i := 0; i < len(input); i += BLOCK_SIZE {
			decrypt_block(round_keys, input[i:], output[i:])
		}
	} else {
		for i := 0; i < len(input); i += BLOCK_SIZE {
			encrypt_block(round_keys, input[i:], output[i:])
		}
	}
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_rc6: Crypto_Plugin = {
	name         = "rc6",
	author       = "rakholiyajenish.07",
	license      = "LGPL-3",
	description  = "RC6 symmetric-key block cipher",
	set_key      = rc6_set_key,
	get_key_size = rc6_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "rc6") == 0},
	update       = rc6_update,
	final        = rc6_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
