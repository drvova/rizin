// SPDX-FileCopyrightText: 2015-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016-2017 rakholiyajenish.07 <rakholiyajenish.07@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 16

@(private = "file")
Set_Key :: proc "c" (round_keys, key: [^]u8)

@(private = "file")
Transform :: proc "c" (round_keys: [^]u8, length: c.size_t, output, input: [^]u8)

// AES itself is in subprojects/nettle. Its functions accept the same buffer as
// input and output, and any number of whole blocks.
@(private = "file", default_calling_convention = "c")
foreign _ {
	nettle_aes128_set_encrypt_key :: proc(round_keys, key: [^]u8) ---
	nettle_aes128_set_decrypt_key :: proc(round_keys, key: [^]u8) ---
	nettle_aes128_encrypt :: proc(round_keys: [^]u8, length: c.size_t, output, input: [^]u8) ---
	nettle_aes128_decrypt :: proc(round_keys: [^]u8, length: c.size_t, output, input: [^]u8) ---
	nettle_aes192_set_encrypt_key :: proc(round_keys, key: [^]u8) ---
	nettle_aes192_set_decrypt_key :: proc(round_keys, key: [^]u8) ---
	nettle_aes192_encrypt :: proc(round_keys: [^]u8, length: c.size_t, output, input: [^]u8) ---
	nettle_aes192_decrypt :: proc(round_keys: [^]u8, length: c.size_t, output, input: [^]u8) ---
	nettle_aes256_set_encrypt_key :: proc(round_keys, key: [^]u8) ---
	nettle_aes256_set_decrypt_key :: proc(round_keys, key: [^]u8) ---
	nettle_aes256_encrypt :: proc(round_keys: [^]u8, length: c.size_t, output, input: [^]u8) ---
	nettle_aes256_decrypt :: proc(round_keys: [^]u8, length: c.size_t, output, input: [^]u8) ---
}

@(private = "file")
State :: struct {
	// 0 until a key is set
	key_size:   c.int,
	// Large enough for struct aes256_ctx, which has the most rounds.
	round_keys: [4 * (14 + 1)]u32,
	// For the direction that was passed with the key
	transform:  Transform,
	// Only used by CBC
	iv:         [BLOCK_SIZE]u8,
	is_iv_set:  bool,
}

@(private = "file")
state_of :: #force_inline proc "contextless" (crypto: ^Crypto) -> ^State {
	return (^State)(crypto.user)
}

@(private = "file")
transform :: #force_inline proc "contextless" (state: ^State, blocks: []u8) {
	state.transform(([^]u8)(&state.round_keys), len(blocks), raw_data(blocks), raw_data(blocks))
}

@(private = "file")
set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	state := state_of(crypto)
	is_encryption := direction == DIRECTION_ENCRYPT
	expand: Set_Key
	switch length {
	case 16:
		expand = nettle_aes128_set_encrypt_key if is_encryption else nettle_aes128_set_decrypt_key
		state.transform = nettle_aes128_encrypt if is_encryption else nettle_aes128_decrypt
	case 24:
		expand = nettle_aes192_set_encrypt_key if is_encryption else nettle_aes192_set_decrypt_key
		state.transform = nettle_aes192_encrypt if is_encryption else nettle_aes192_decrypt
	case 32:
		expand = nettle_aes256_set_encrypt_key if is_encryption else nettle_aes256_set_decrypt_key
		state.transform = nettle_aes256_encrypt if is_encryption else nettle_aes256_decrypt
	case:
		return false
	}
	expand(([^]u8)(&state.round_keys), key)
	state.key_size = length
	crypto.dir = direction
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
set_iv :: proc "c" (crypto: ^Crypto, iv: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && iv != nil) {
		return false
	}
	if length != BLOCK_SIZE {
		return false
	}
	state := state_of(crypto)
	copy(state.iv[:], iv[:BLOCK_SIZE])
	state.is_iv_set = true
	return true
}

// The padding starts with 8, not with the 0x80 of ISO/IEC 7816-4.
@(private = "file")
pad :: proc "contextless" (data: []u8) -> []u8 {
	blocks := pad_to_blocks(data, BLOCK_SIZE)
	if len(blocks) > len(data) {
		blocks[len(data)] = 8
	}
	return blocks
}

@(private = "file")
update_ecb :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	state := state_of(crypto)
	if data == nil || length < 1 {
		return false
	}
	if state.key_size == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] crypto: the key of aes-ecb is not set\n")
		return false
	}
	blocks := pad(data[:length])
	if blocks == nil {
		return false
	}
	defer util.free(raw_data(blocks))
	transform(state, blocks)
	rz_crypto_append(crypto, raw_data(blocks), c.int(len(blocks)))
	return true
}

@(private = "file")
Block :: #simd[BLOCK_SIZE]u8

@(private = "file")
update_cbc :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	state := state_of(crypto)
	if data == nil || length < 1 {
		return false
	}
	if !state.is_iv_set {
		libc.fprintf(libc.stderr, "IV not set. Use -I [iv]\n")
		return false
	}
	if state.key_size == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "[!] crypto: the key of aes-cbc is not set\n")
		return false
	}
	blocks := pad(data[:length])
	if blocks == nil {
		return false
	}
	defer util.free(raw_data(blocks))
	previous := transmute(Block)state.iv
	for offset := 0; offset < len(blocks); offset += BLOCK_SIZE {
		block := blocks[offset:][:BLOCK_SIZE]
		content := (^[BLOCK_SIZE]u8)(raw_data(block))
		if crypto.dir == DIRECTION_ENCRYPT {
			content^ = transmute([BLOCK_SIZE]u8)(transmute(Block)content^ ~ previous)
			transform(state, block)
			previous = transmute(Block)content^
		} else {
			encrypted := transmute(Block)content^
			transform(state, block)
			content^ = transmute([BLOCK_SIZE]u8)(transmute(Block)content^ ~ previous)
			previous = encrypted
		}
	}
	state.iv = transmute([BLOCK_SIZE]u8)previous
	rz_crypto_append(crypto, raw_data(blocks), c.int(len(blocks)))
	return true
}

@(private = "file")
init :: proc "c" (crypto: ^Crypto) -> c.bool {
	return c.bool(cipher_new_state(crypto, State))
}

@(export)
rz_crypto_plugin_aes: Crypto_Plugin = {
	name = "aes-ecb",
	author = "Nettle project,pancake",
	license = "LGPL3",
	description = "AES symmetric-key block cipher (ECB block mode)",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "aes-ecb"},
	update = update_ecb,
	final = update_ecb,
	init = init,
	fini = cipher_fini,
}

@(export)
rz_crypto_plugin_aes_cbc: Crypto_Plugin = {
	name = "aes-cbc",
	author = "rakholiyajenish.07",
	license = "LGPL-3",
	description = "AES symmetric-key block cipher (CBC block mode)",
	set_key = set_key,
	get_key_size = get_key_size,
	set_iv = set_iv,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "aes-cbc"},
	update = update_cbc,
	final = update_cbc,
	init = init,
	fini = cipher_fini,
}
