// SPDX-FileCopyrightText: 2017 NicsTr <nicolas.bordes@grenoble-inp.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import "core:math/bits"
import util "rz:util/odin"

// Serpent in its bitslice form: bit i of the four words of a block is the input
// of the S-box number i. This makes the initial and the final permutation of the
// specification unnecessary.

@(private = "file")
ROUNDS :: 32
@(private = "file")
BLOCK_SIZE :: 16

@(private = "file")
Block :: [4]u32
@(private = "file")
Round_Keys :: [ROUNDS + 1]Block

@(private = "file")
State :: struct {
	key:      [8]u32,
	// In bits, 0 until a valid key is set
	key_size: c.int,
}

// Applies one S-box to all 32 columns of the block. The digit i of BOX, counted
// from the lowest one, is the output for the input i.
@(private = "file")
substitute :: #force_inline proc "contextless" ($BOX: u64, x: Block) -> (y: Block) {
	low := [4]u32{~x[1] & ~x[0], ~x[1] & x[0], x[1] & ~x[0], x[1] & x[0]}
	high := [4]u32{~x[3] & ~x[2], ~x[3] & x[2], x[3] & ~x[2], x[3] & x[2]}
	#unroll for value in 0 ..< 16 {
		columns := low[value & 3] & high[value >> 2]
		output := u32(BOX >> uint(4 * value))
		#unroll for bit in 0 ..< 4 {
			y[bit] |= columns & -(output >> uint(bit) & 1)
		}
	}
	return
}

@(private = "file")
apply_box :: #force_inline proc "contextless" (box: int, x: Block) -> Block {
	switch box & 7 {
	case 0:
		return substitute(0xc90724deb56a1f83, x)
	case 1:
		return substitute(0x43d68eb1a50972cf, x)
	case 2:
		return substitute(0x25b04e1dfac39768, x)
	case 3:
		return substitute(0xe57a421d369c8bf0, x)
	case 4:
		return substitute(0xd7e9a4526b0c38f1, x)
	case 5:
		return substitute(0x176d8e30c9a4b25f, x)
	case 6:
		return substitute(0x0a3df19eb6485c27, x)
	case 7:
		return substitute(0x6539ac47b28e0fd1, x)
	}
	return x
}

@(private = "file")
apply_inverse_box :: #force_inline proc "contextless" (box: int, x: Block) -> Block {
	switch box & 7 {
	case 0:
		return substitute(0x289f74e1c56a0b3d, x)
	case 1:
		return substitute(0x0ad1974b3c6fe285, x)
	case 2:
		return substitute(0x7a85d63021eb4f9c, x)
	case 3:
		return substitute(0x1f842c53d6eb7a90, x)
	case 4:
		return substitute(0x1df46bc2e79a3805, x)
	case 5:
		return substitute(0x0ac7356bed1492f8, x)
	case 6:
		return substitute(0xb8c27e940635d1af, x)
	case 7:
		return substitute(0x241a7bc58fe9d603, x)
	}
	return x
}

@(private = "file")
transform :: #force_inline proc "contextless" (block: Block) -> Block {
	x := block
	x[0] = bits.rotate_left32(x[0], 13)
	x[2] = bits.rotate_left32(x[2], 3)
	x[1] = bits.rotate_left32(x[1] ~ x[0] ~ x[2], 1)
	x[3] = bits.rotate_left32(x[3] ~ x[2] ~ (x[0] << 3), 7)
	x[0] = bits.rotate_left32(x[0] ~ x[1] ~ x[3], 5)
	x[2] = bits.rotate_left32(x[2] ~ x[3] ~ (x[1] << 7), 22)
	return x
}

@(private = "file")
inverse_transform :: #force_inline proc "contextless" (block: Block) -> Block {
	x := block
	x[2] = bits.rotate_left32(x[2], 32 - 22) ~ x[3] ~ (x[1] << 7)
	x[0] = bits.rotate_left32(x[0], 32 - 5) ~ x[1] ~ x[3]
	x[3] = bits.rotate_left32(x[3], 32 - 7) ~ x[2] ~ (x[0] << 3)
	x[1] = bits.rotate_left32(x[1], 32 - 1) ~ x[0] ~ x[2]
	x[2] = bits.rotate_left32(x[2], 32 - 3)
	x[0] = bits.rotate_left32(x[0], 32 - 13)
	return x
}

@(private = "file")
expand_key :: proc "contextless" (state: ^State) -> (round_keys: Round_Keys) {
	FRACTION_OF_GOLDEN_RATIO :: 0x9e3779b9
	key_words := int(state.key_size) / 32
	words: [8 + 4 * len(Round_Keys)]u32
	copy(words[:], state.key[:key_words])
	if key_words < 8 {
		words[key_words] = 1
	}
	for i in 8 ..< len(words) {
		words[i] = bits.rotate_left32(
			words[i - 8] ~ words[i - 5] ~ words[i - 3] ~ words[i - 1] ~ FRACTION_OF_GOLDEN_RATIO ~ u32(i - 8),
			11,
		)
	}
	for &round_key, i in round_keys {
		first := 8 + 4 * i
		round_key = apply_box(ROUNDS + 3 - i, {words[first], words[first + 1], words[first + 2], words[first + 3]})
	}
	return
}

@(private = "file")
encrypt_block :: proc "contextless" (round_keys: ^Round_Keys, input: Block) -> Block {
	x := input
	for round in 0 ..< ROUNDS - 1 {
		x = transform(apply_box(round, x ~ round_keys[round]))
	}
	return apply_box(ROUNDS - 1, x ~ round_keys[ROUNDS - 1]) ~ round_keys[ROUNDS]
}

@(private = "file")
decrypt_block :: proc "contextless" (round_keys: ^Round_Keys, input: Block) -> Block {
	x := apply_inverse_box(ROUNDS - 1, input ~ round_keys[ROUNDS]) ~ round_keys[ROUNDS - 1]
	for round := ROUNDS - 2; round >= 0; round -= 1 {
		x = apply_inverse_box(round, inverse_transform(x)) ~ round_keys[round]
	}
	return x
}

@(private = "file")
serpent_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	if length != 16 && length != 24 && length != 32 {
		return false
	}
	state := (^State)(crypto.user)
	state.key_size = length * 8
	bytes := key[:length]
	for i in 0 ..< len(bytes) / 4 {
		state.key[i] = u32(bytes[4 * i]) | u32(bytes[4 * i + 1]) << 8 | u32(bytes[4 * i + 2]) << 16 | u32(bytes[4 * i + 3]) << 24
	}
	crypto.dir = direction
	return true
}

@(private = "file")
serpent_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	if !util.precondition(crypto.user != nil) {
		return 0
	}
	return (^State)(crypto.user).key_size
}

// Pads the last block with zeros in both directions.
@(private = "file")
serpent_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	state := (^State)(crypto.user)
	if length < 1 || state.key_size == 0 {
		return false
	}
	input := cipher_input(data, length) or_return
	size := cipher_padded_size(len(input), BLOCK_SIZE) or_return
	output := cipher_new_output(size) or_return
	copy(output, input)

	round_keys := expand_key(state)
	encrypt := crypto.dir == DIRECTION_ENCRYPT
	for i := 0; i < len(output); i += BLOCK_SIZE {
		block := cipher_load_words(u32le, output[i:])
		block = encrypt_block(&round_keys, block) if encrypt else decrypt_block(&round_keys, block)
		cipher_store_words(u32le, output[i:], block)
	}
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_serpent: Crypto_Plugin = {
	name         = "serpent-ecb",
	author       = "NicsTr",
	license      = "LGPL-3",
	description  = "Serpent symmetric-key block cipher (ECB block mode)",
	set_key      = serpent_set_key,
	get_key_size = serpent_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "serpent-ecb") == 0},
	update       = serpent_update,
	final        = serpent_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
