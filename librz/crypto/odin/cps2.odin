// SPDX-FileCopyrightText: 2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2016 esanfelix
// SPDX-FileCopyrightText: 2016 pof
// SPDX-License-Identifier: LGPL-3.0-only

// license:BSD-3-Clause
// copyright-holders:Paul Leaman, Andreas Naive, Nicola Salmoria,Charles MacDonald

package rz_crypto

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The encryption of the opcodes of the Capcom Play System 2. All credit goes to
// Andreas Naive for breaking the algorithm.
//
// It consists of two Feistel networks with 4 rounds. The first one encrypts the
// low 16 bits of the address of a word with the 64-bit master key. The result,
// expanded to 64 bits, is XORed with the master key to get the key with which
// the second network encrypts the word:
//
//	word = FN2(encrypted, master ~ expand(FN1(address, master)))
//
// A round has 4 S-boxes with 6 inputs and 2 outputs. The inputs are the XOR of a
// data bit and a key bit, or only a key bit.

// Number of words with different keys. The keys repeat after them.
@(private = "file")
ADDRESSES :: 0x10000
// Words behind this limit, which depends on the game, are not encrypted.
@(private = "file")
ENCRYPTED_WORDS :: 0x400000 / 2

// 24 bits for each round, 6 bits for each S-box.
@(private = "file")
Network_Key :: [4]u32

// The two halves of a word, as the numbers of the bits that form them.
@(private = "file")
Halves :: struct {
	left, right: [8]uint,
}

// An S-box with the data bits of its input already selected, and with the output
// bits moved to their positions.
@(private = "file")
Fast_Box :: struct {
	input:  [256]u8,
	output: [64]u8,
}

@(private = "file")
Network :: struct {
	halves: Halves,
	boxes:  [4][4]Fast_Box,
}

@(private = "file")
network_init :: proc "contextless" (network: ^Network, halves: Halves, boxes: ^[4][4]Cps2_Substitution_Box) {
	network.halves = halves
	for round in 0 ..< 4 {
		for &box, i in boxes[round] {
			fast := &network.boxes[round][i]
			for &input, value in fast.input {
				input = 0
				for position, bit in box.inputs {
					if position != CPS2_ONLY_KEY {
						input |= u8(value >> uint(position) & 1) << uint(bit)
					}
				}
			}
			for &output, value in fast.output {
				bits := box.table[value]
				output = (bits & 1) << box.outputs[0] | (bits >> 1) << box.outputs[1]
			}
		}
	}
}

@(private = "file")
apply_round :: #force_inline proc "contextless" (boxes: ^[4]Fast_Box, half: u8, key: u32) -> u8 {
	return(
		boxes[0].output[(boxes[0].input[half] ~ u8(key)) & 0x3f] |
		boxes[1].output[(boxes[1].input[half] ~ u8(key >> 6)) & 0x3f] |
		boxes[2].output[(boxes[2].input[half] ~ u8(key >> 12)) & 0x3f] |
		boxes[3].output[(boxes[3].input[half] ~ u8(key >> 18)) & 0x3f] \
	)
}

// Encryption with the second network is the same with the rounds in reverse
// order.
@(private = "file")
apply_network :: #force_inline proc "contextless" (network: ^Network, value: u16, key: ^Network_Key, $REVERSE: bool) -> u16 {
	left, right: u8
	#unroll for i in 0 ..< 8 {
		left |= u8(value >> network.halves.left[i] & 1) << uint(i)
		right |= u8(value >> network.halves.right[i] & 1) << uint(i)
	}
	#unroll for i in 0 ..< 2 {
		first := 3 - 2 * i when REVERSE else 2 * i
		second := first - 1 when REVERSE else first + 1
		left ~= apply_round(&network.boxes[first], right, key[first])
		right ~= apply_round(&network.boxes[second], left, key[second])
	}
	result: u16
	#unroll for i in 0 ..< 8 {
		result |= u16(left >> uint(i) & 1) << network.halves.right[i]
		result |= u16(right >> uint(i) & 1) << network.halves.left[i]
	}
	return result
}

// Selects the bits of the key. The inputs of the S-boxes that depend only on the
// key are bits which another input already uses.
@(private = "file")
expand_key :: proc "contextless" (key: u64, positions: ^[4][24]u8, repeated: []Cps2_Repeated_Bit) -> (expanded: Network_Key) {
	for &round_key, round in expanded {
		for position, i in positions[round] {
			round_key |= u32(key >> uint(position) & 1) << uint(i)
		}
	}
	for bit in repeated {
		expanded[bit.round] ~= (expanded[bit.round] >> bit.from & 1) << bit.to
	}
	return
}

@(private = "file")
Schedule :: struct {
	address, data: Network,
	address_key:   Network_Key,
	// Key of the second network for an address which is encrypted to 0
	base_key:      Network_Key,
	// Changes of that key for each bit of the encrypted address. The expansion
	// of the key is linear, so they can be combined.
	differences:   [16]Network_Key,
}

@(private = "file")
schedule_init :: proc "contextless" (schedule: ^Schedule, master_key: u64) {
	network_init(&schedule.address, {left = cps2_address_left, right = cps2_address_right}, &cps2_address_boxes)
	network_init(&schedule.data, {left = cps2_data_left, right = cps2_data_right}, &cps2_data_boxes)
	schedule.address_key = expand_key(master_key, &cps2_address_key_bits, cps2_address_repeated_bits[:])
	schedule.base_key = expand_key(master_key, &cps2_data_key_bits, cps2_data_repeated_bits[:])
	for &difference, bit in schedule.differences {
		subkey: u64
		for position, i in cps2_seed_bits {
			if int(position) == bit {
				subkey |= 1 << uint(i)
			}
		}
		difference = expand_key(subkey, &cps2_data_key_bits, cps2_data_repeated_bits[:])
	}
}

@(private = "file")
key_of_address :: #force_inline proc "contextless" (schedule: ^Schedule, address: u16) -> Network_Key {
	seed := u32(apply_network(&schedule.address, address, &schedule.address_key, false))
	key := schedule.base_key
	#unroll for bit in 0 ..< 16 {
		key ~= schedule.differences[bit] & -(seed >> uint(bit) & 1)
	}
	return key
}

// Encrypted words are little endian, the others are big endian.
@(private = "file")
crypt :: proc "contextless" (schedule: ^Schedule, input: []u16le, output: []u16be, $DECRYPT: bool) {
	for address in 0 ..< ADDRESSES {
		if address & 0xff == 0 {
			libc.fprintf(libc.stderr, "Crypting %d%%\r", c.int(address * 100 / ADDRESSES))
		}
		if address >= len(input) {
			continue
		}
		key := key_of_address(schedule, u16(address))
		for i := address; i < len(input); i += ADDRESSES {
			word := u16(intrinsics.unaligned_load(&input[i]))
			if i < ENCRYPTED_WORDS {
				when DECRYPT {
					word = apply_network(&schedule.data, word, &key, false)
				} else {
					word = intrinsics.byte_swap(apply_network(&schedule.data, intrinsics.byte_swap(word), &key, true))
				}
			}
			output[i] = u16be(word)
		}
	}
}

@(private = "file")
MASTER_KEY_SIZE :: 8

@(private = "file")
State :: struct {
	// The first 4 bytes of the key are the lower half.
	master_key: u64,
}

@(private = "file")
cps2_set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	crypto.dir = direction
	if length != MASTER_KEY_SIZE {
		return false
	}
	halves := (^[2]u32be)(key)
	low := u64(intrinsics.unaligned_load(&halves[0]))
	high := u64(intrinsics.unaligned_load(&halves[1]))
	(^State)(crypto.user).master_key = high << 32 | low
	return true
}

@(private = "file")
cps2_get_key_size :: proc "c" (crypto: ^Crypto) -> c.int {
	return MASTER_KEY_SIZE
}

// Ignores the last byte of an odd length.
@(private = "file")
cps2_update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && length > 0) {
		return false
	}
	bytes := cipher_input(data, length) or_return
	words := len(bytes) / 2
	output := cipher_new_output(2 * words) or_return
	schedule := (^Schedule)(util.malloc(size_of(Schedule)))
	if schedule == nil {
		util.free(raw_data(output))
		return false
	}
	schedule_init(schedule, (^State)(crypto.user).master_key)
	input_words := ([^]u16le)(data)[:words]
	output_words := ([^]u16be)(raw_data(output))[:words]
	if crypto.dir == DIRECTION_ENCRYPT {
		crypt(schedule, input_words, output_words, false)
	} else {
		crypt(schedule, input_words, output_words, true)
	}
	util.free(schedule)
	cipher_append_output(crypto, output)
	return true
}

@(export)
rz_crypto_plugin_cps2: Crypto_Plugin = {
	name         = "cps2",
	author       = "pancake,esanfelix,pof",
	license      = "LGPL-3",
	description  = "Capcom Play System 2 (CPS-2) symmetric-key block cipher",
	set_key      = cps2_set_key,
	get_key_size = cps2_get_key_size,
	use          = proc "c" (algorithm: cstring) -> c.bool {return util.strcmp(algorithm, "cps2") == 0},
	update       = cps2_update,
	init         = proc "c" (crypto: ^Crypto) -> c.bool {return cipher_new_state(crypto, State)},
	fini         = cipher_fini,
}
