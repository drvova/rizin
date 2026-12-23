// SPDX-FileCopyrightText: 2015 seu <seu@panopticon.re>
// SPDX-FileCopyrightText: 2015 condret <condret@runas-racer.com>
// SPDX-FileCopyrightText: 2017 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "base:intrinsics"
import "core:c"
import "core:math/bits"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 8

@(private = "file")
KEY_SIZE :: 8

@(private = "file")
ROUNDS :: 16

// The S-boxes S1 to S8, combined with the permutation P.
@(private = "file", rodata)
SBOXES := [8][64]u32{
	{
		0x01010400, 0x00000000, 0x00010000, 0x01010404, 0x01010004, 0x00010404, 0x00000004, 0x00010000,
		0x00000400, 0x01010400, 0x01010404, 0x00000400, 0x01000404, 0x01010004, 0x01000000, 0x00000004,
		0x00000404, 0x01000400, 0x01000400, 0x00010400, 0x00010400, 0x01010000, 0x01010000, 0x01000404,
		0x00010004, 0x01000004, 0x01000004, 0x00010004, 0x00000000, 0x00000404, 0x00010404, 0x01000000,
		0x00010000, 0x01010404, 0x00000004, 0x01010000, 0x01010400, 0x01000000, 0x01000000, 0x00000400,
		0x01010004, 0x00010000, 0x00010400, 0x01000004, 0x00000400, 0x00000004, 0x01000404, 0x00010404,
		0x01010404, 0x00010004, 0x01010000, 0x01000404, 0x01000004, 0x00000404, 0x00010404, 0x01010400,
		0x00000404, 0x01000400, 0x01000400, 0x00000000, 0x00010004, 0x00010400, 0x00000000, 0x01010004,
	},
	{
		0x80108020, 0x80008000, 0x00008000, 0x00108020, 0x00100000, 0x00000020, 0x80100020, 0x80008020,
		0x80000020, 0x80108020, 0x80108000, 0x80000000, 0x80008000, 0x00100000, 0x00000020, 0x80100020,
		0x00108000, 0x00100020, 0x80008020, 0x00000000, 0x80000000, 0x00008000, 0x00108020, 0x80100000,
		0x00100020, 0x80000020, 0x00000000, 0x00108000, 0x00008020, 0x80108000, 0x80100000, 0x00008020,
		0x00000000, 0x00108020, 0x80100020, 0x00100000, 0x80008020, 0x80100000, 0x80108000, 0x00008000,
		0x80100000, 0x80008000, 0x00000020, 0x80108020, 0x00108020, 0x00000020, 0x00008000, 0x80000000,
		0x00008020, 0x80108000, 0x00100000, 0x80000020, 0x00100020, 0x80008020, 0x80000020, 0x00100020,
		0x00108000, 0x00000000, 0x80008000, 0x00008020, 0x80000000, 0x80100020, 0x80108020, 0x00108000,
	},
	{
		0x00000208, 0x08020200, 0x00000000, 0x08020008, 0x08000200, 0x00000000, 0x00020208, 0x08000200,
		0x00020008, 0x08000008, 0x08000008, 0x00020000, 0x08020208, 0x00020008, 0x08020000, 0x00000208,
		0x08000000, 0x00000008, 0x08020200, 0x00000200, 0x00020200, 0x08020000, 0x08020008, 0x00020208,
		0x08000208, 0x00020200, 0x00020000, 0x08000208, 0x00000008, 0x08020208, 0x00000200, 0x08000000,
		0x08020200, 0x08000000, 0x00020008, 0x00000208, 0x00020000, 0x08020200, 0x08000200, 0x00000000,
		0x00000200, 0x00020008, 0x08020208, 0x08000200, 0x08000008, 0x00000200, 0x00000000, 0x08020008,
		0x08000208, 0x00020000, 0x08000000, 0x08020208, 0x00000008, 0x00020208, 0x00020200, 0x08000008,
		0x08020000, 0x08000208, 0x00000208, 0x08020000, 0x00020208, 0x00000008, 0x08020008, 0x00020200,
	},
	{
		0x00802001, 0x00002081, 0x00002081, 0x00000080, 0x00802080, 0x00800081, 0x00800001, 0x00002001,
		0x00000000, 0x00802000, 0x00802000, 0x00802081, 0x00000081, 0x00000000, 0x00800080, 0x00800001,
		0x00000001, 0x00002000, 0x00800000, 0x00802001, 0x00000080, 0x00800000, 0x00002001, 0x00002080,
		0x00800081, 0x00000001, 0x00002080, 0x00800080, 0x00002000, 0x00802080, 0x00802081, 0x00000081,
		0x00800080, 0x00800001, 0x00802000, 0x00802081, 0x00000081, 0x00000000, 0x00000000, 0x00802000,
		0x00002080, 0x00800080, 0x00800081, 0x00000001, 0x00802001, 0x00002081, 0x00002081, 0x00000080,
		0x00802081, 0x00000081, 0x00000001, 0x00002000, 0x00800001, 0x00002001, 0x00802080, 0x00800081,
		0x00002001, 0x00002080, 0x00800000, 0x00802001, 0x00000080, 0x00800000, 0x00002000, 0x00802080,
	},
	{
		0x00000100, 0x02080100, 0x02080000, 0x42000100, 0x00080000, 0x00000100, 0x40000000, 0x02080000,
		0x40080100, 0x00080000, 0x02000100, 0x40080100, 0x42000100, 0x42080000, 0x00080100, 0x40000000,
		0x02000000, 0x40080000, 0x40080000, 0x00000000, 0x40000100, 0x42080100, 0x42080100, 0x02000100,
		0x42080000, 0x40000100, 0x00000000, 0x42000000, 0x02080100, 0x02000000, 0x42000000, 0x00080100,
		0x00080000, 0x42000100, 0x00000100, 0x02000000, 0x40000000, 0x02080000, 0x42000100, 0x40080100,
		0x02000100, 0x40000000, 0x42080000, 0x02080100, 0x40080100, 0x00000100, 0x02000000, 0x42080000,
		0x42080100, 0x00080100, 0x42000000, 0x42080100, 0x02080000, 0x00000000, 0x40080000, 0x42000000,
		0x00080100, 0x02000100, 0x40000100, 0x00080000, 0x00000000, 0x40080000, 0x02080100, 0x40000100,
	},
	{
		0x20000010, 0x20400000, 0x00004000, 0x20404010, 0x20400000, 0x00000010, 0x20404010, 0x00400000,
		0x20004000, 0x00404010, 0x00400000, 0x20000010, 0x00400010, 0x20004000, 0x20000000, 0x00004010,
		0x00000000, 0x00400010, 0x20004010, 0x00004000, 0x00404000, 0x20004010, 0x00000010, 0x20400010,
		0x20400010, 0x00000000, 0x00404010, 0x20404000, 0x00004010, 0x00404000, 0x20404000, 0x20000000,
		0x20004000, 0x00000010, 0x20400010, 0x00404000, 0x20404010, 0x00400000, 0x00004010, 0x20000010,
		0x00400000, 0x20004000, 0x20000000, 0x00004010, 0x20000010, 0x20404010, 0x00404000, 0x20400000,
		0x00404010, 0x20404000, 0x00000000, 0x20400010, 0x00000010, 0x00004000, 0x20400000, 0x00404010,
		0x00004000, 0x00400010, 0x20004010, 0x00000000, 0x20404000, 0x20000000, 0x00400010, 0x20004010,
	},
	{
		0x00200000, 0x04200002, 0x04000802, 0x00000000, 0x00000800, 0x04000802, 0x00200802, 0x04200800,
		0x04200802, 0x00200000, 0x00000000, 0x04000002, 0x00000002, 0x04000000, 0x04200002, 0x00000802,
		0x04000800, 0x00200802, 0x00200002, 0x04000800, 0x04000002, 0x04200000, 0x04200800, 0x00200002,
		0x04200000, 0x00000800, 0x00000802, 0x04200802, 0x00200800, 0x00000002, 0x04000000, 0x00200800,
		0x04000000, 0x00200800, 0x00200000, 0x04000802, 0x04000802, 0x04200002, 0x04200002, 0x00000002,
		0x00200002, 0x04000000, 0x04000800, 0x00200000, 0x04200800, 0x00000802, 0x00200802, 0x04200800,
		0x00000802, 0x04000002, 0x04200802, 0x04200000, 0x00200800, 0x00000000, 0x00000002, 0x04200802,
		0x00000000, 0x00200802, 0x04200000, 0x00000800, 0x04000002, 0x04000800, 0x00000800, 0x00200002,
	},
	{
		0x10001040, 0x00001000, 0x00040000, 0x10041040, 0x10000000, 0x10001040, 0x00000040, 0x10000000,
		0x00040040, 0x10040000, 0x10041040, 0x00041000, 0x10041000, 0x00041040, 0x00001000, 0x00000040,
		0x10040000, 0x10000040, 0x10001000, 0x00001040, 0x00041000, 0x00040040, 0x10040040, 0x10041000,
		0x00001040, 0x00000000, 0x00000000, 0x10040040, 0x10000040, 0x10001000, 0x00041040, 0x00040000,
		0x00041040, 0x00040000, 0x10041000, 0x00001000, 0x00000040, 0x10040040, 0x00001000, 0x00041040,
		0x10001000, 0x00000040, 0x10000040, 0x10040000, 0x10040040, 0x10000000, 0x00040000, 0x10001040,
		0x00000000, 0x10041040, 0x00040040, 0x10000040, 0x10040000, 0x10001000, 0x10001040, 0x00000000,
		0x10041040, 0x00041000, 0x00041000, 0x00001040, 0x00001040, 0x00040040, 0x10000000, 0x10041000,
	},
}

// Position in the permuted key for each bit of the key, -1 for the parity bits.
@(private = "file", rodata)
KEY_POSITIONS := [64]i8{
	-1, 0x3b, 0x33, 0x2b, 0x03, 0x0b, 0x13, 0x1b,
	-1, 0x3a, 0x32, 0x2a, 0x02, 0x0a, 0x12, 0x1a,
	-1, 0x39, 0x31, 0x29, 0x01, 0x09, 0x11, 0x19,
	-1, 0x38, 0x30, 0x28, 0x00, 0x08, 0x10, 0x18,
	-1, 0x37, 0x2f, 0x27, 0x23, 0x07, 0x0f, 0x17,
	-1, 0x36, 0x2e, 0x26, 0x22, 0x06, 0x0e, 0x16,
	-1, 0x35, 0x2d, 0x25, 0x21, 0x05, 0x0d, 0x15,
	-1, 0x34, 0x2c, 0x24, 0x20, 0x04, 0x0c, 0x14,
}

// Exchanges the bits of a selected by mask << shift with those of b selected
// by mask.
@(private = "file")
exchange :: #force_inline proc "contextless" (a, b, shift, mask: u32) -> (new_a, new_b: u32) {
	difference := ((a >> shift) ~ b) & mask
	return a ~ (difference << shift), b ~ difference
}

@(private = "file")
initial_permutation :: #force_inline proc "contextless" (low, high: u32) -> (u32, u32) {
	low, high := low, high
	low, high = exchange(low, high, 4, 0x0f0f0f0f)
	low, high = exchange(low, high, 16, 0x0000ffff)
	high, low = exchange(high, low, 2, 0x33333333)
	high, low = exchange(high, low, 8, 0x00ff00ff)
	low, high = exchange(low, high, 1, 0x55555555)
	return bits.rotate_left32(low, 1), bits.rotate_left32(high, 1)
}

@(private = "file")
final_permutation :: #force_inline proc "contextless" (low, high: u32) -> (u32, u32) {
	low, high := low, high
	low, high = bits.rotate_left32(low, 31), bits.rotate_left32(high, 31)
	low, high = exchange(low, high, 1, 0x55555555)
	high, low = exchange(high, low, 8, 0x00ff00ff)
	high, low = exchange(high, low, 2, 0x33333333)
	low, high = exchange(low, high, 16, 0x0000ffff)
	low, high = exchange(low, high, 4, 0x0f0f0f0f)
	return low, high
}

// The cipher function f, without the exchange of the halves.
@(private = "file")
round :: #force_inline proc "contextless" (half: u32, key: [2]u32) -> u32 {
	even := half ~ key[0]
	odd := bits.rotate_left32(half, 28) ~ key[1]
	return(
		SBOXES[1][(even >> 24) & 0x3f] ~
		SBOXES[3][(even >> 16) & 0x3f] ~
		SBOXES[5][(even >> 8) & 0x3f] ~
		SBOXES[7][even & 0x3f] ~
		SBOXES[0][(odd >> 24) & 0x3f] ~
		SBOXES[2][(odd >> 16) & 0x3f] ~
		SBOXES[4][(odd >> 8) & 0x3f] ~
		SBOXES[6][odd & 0x3f] \
	)
}

// Applies PC-1 to a key.
@(export)
rz_des_permute_key :: proc "c" (key_low, key_high: ^u32) {
	if !util.precondition(key_low != nil && key_high != nil) {
		return
	}
	low, high := key_low^, key_high^
	low, high = exchange(low, high, 4, 0x0f0f0f0f)
	high, low = exchange(high, low, 16, 0x0000ffff)
	low, high = exchange(low, high, 2, 0x33333333)
	high, low = exchange(high, low, 16, 0x0000ffff)
	low, high = exchange(low, high, 1, 0x55555555)
	high, low = exchange(high, low, 8, 0x00ff00ff)
	low, high = exchange(low, high, 1, 0x55555555)
	key_low^ =
		((high << 20) & 0x0ff00000) |
		((high << 4) & 0x000ff000) |
		((high >> 12) & 0x00000ff0) |
		((high >> 28) & 0x0000000f)
	key_high^ = ((low << 8) | ((high >> 20) & 0x000000f0)) >> 4
}

// Inverse of rz_des_permute_key(). DES itself does not need it. The parity
// bits, which PC-1 drops, are 0 in the result. The halves are returned
// exchanged: key_low receives what rz_des_permute_key() takes as key_high.
@(export)
rz_des_permute_key_inv :: proc "c" (key_low, key_high: ^u32) {
	if !util.precondition(key_low != nil && key_high != nil) {
		return
	}
	permuted := u64(key_low^) | u64(key_high^) << 32
	key: u64
	for position, bit in KEY_POSITIONS {
		if position >= 0 {
			key |= (permuted >> u64(position) & 1) << u64(bit)
		}
	}
	key_low^ = u32(key)
	key_high^ = u32(key >> 32)
}

// First permutation of a block.
@(export)
rz_des_permute_block0 :: proc "c" (block_low, block_high: ^u32) {
	if !util.precondition(block_low != nil && block_high != nil) {
		return
	}
	block_low^, block_high^ = initial_permutation(block_low^, block_high^)
}

// Last permutation of a block.
@(export)
rz_des_permute_block1 :: proc "c" (block_low, block_high: ^u32) {
	if !util.precondition(block_low != nil && block_high != nil) {
		return
	}
	block_low^, block_high^ = final_permutation(block_low^, block_high^)
}

// Rotates the halves of the permuted key, which have 28 bits, for a round: to
// the left, or back if decrypt is true.
@(export)
rz_des_shift_key :: proc "c" (round_index: c.int, decrypt: c.bool, key_low, key_high: ^u32) {
	if !util.precondition(key_low != nil && key_high != nil) {
		return
	}
	left: u32 = 2
	switch round_index {
	case 0, 1, 8, 15:
		left = 1
	}
	if decrypt {
		left = 28 - left
	}
	key_low^ = (key_low^ << left | key_low^ >> (28 - left)) & 0x0fffffff
	key_high^ = (key_high^ << left | key_high^ >> (28 - left)) & 0x0fffffff
}

// Applies PC-2 to a rotated key.
@(export)
rz_des_pc2 :: proc "c" (key_low, key_high: ^u32, low, high: u32) {
	if !util.precondition(key_low != nil && key_high != nil) {
		return
	}
	key_low^ =
		((low << 4) & 0x24000000) | ((low << 28) & 0x10000000) |
		((low << 14) & 0x08000000) | ((low << 18) & 0x02080000) |
		((low << 6) & 0x01000000) | ((low << 9) & 0x00200000) |
		((low >> 1) & 0x00100000) | ((low << 10) & 0x00040000) |
		((low << 2) & 0x00020000) | ((low >> 10) & 0x00010000) |
		((high >> 13) & 0x00002000) | ((high >> 4) & 0x00001000) |
		((high << 6) & 0x00000800) | ((high >> 1) & 0x00000400) |
		((high >> 14) & 0x00000200) | (high & 0x00000100) |
		((high >> 5) & 0x00000020) | ((high >> 10) & 0x00000010) |
		((high >> 3) & 0x00000008) | ((high >> 18) & 0x00000004) |
		((high >> 26) & 0x00000002) | ((high >> 24) & 0x00000001)
	key_high^ =
		((low << 15) & 0x20000000) | ((low << 17) & 0x10000000) |
		((low << 10) & 0x08000000) | ((low << 22) & 0x04000000) |
		((low >> 2) & 0x02000000) | ((low << 1) & 0x01000000) |
		((low << 16) & 0x00200000) | ((low << 11) & 0x00100000) |
		((low << 3) & 0x00080000) | ((low >> 6) & 0x00040000) |
		((low << 15) & 0x00020000) | ((low >> 4) & 0x00010000) |
		((high >> 2) & 0x00002000) | ((high << 8) & 0x00001000) |
		((high >> 14) & 0x00000808) | ((high >> 9) & 0x00000400) |
		(high & 0x00000200) | ((high << 7) & 0x00000100) |
		((high >> 7) & 0x00000020) | ((high >> 3) & 0x00000011) |
		((high << 2) & 0x00000004) | ((high >> 21) & 0x00000002)
}

// Derives the key of a round. Has to be called for the rounds 0 to 15 in this
// order, because each call rotates the permuted key further.
@(export)
rz_des_round_key :: proc "c" (round_index: c.int, key_low, key_high, permuted_low, permuted_high: ^u32) {
	if !util.precondition(key_low != nil && key_high != nil && permuted_low != nil && permuted_high != nil) {
		return
	}
	rz_des_shift_key(round_index, false, permuted_low, permuted_high)
	rz_des_pc2(key_low, key_high, permuted_low^, permuted_high^)
}

// One round: applies the cipher function and exchanges the halves.
@(export)
rz_des_round :: proc "c" (block_low, block_high, key_low, key_high: ^u32) {
	if !util.precondition(block_low != nil && block_high != nil && key_low != nil && key_high != nil) {
		return
	}
	low, high := block_low^, block_high^
	block_high^ = low ~ round(high, {key_low^, key_high^})
	block_low^ = high
}

@(private = "file")
State :: struct {
	round_keys: [ROUNDS][2]u32,
	// 0 until a key is set
	key_size:   c.int,
}

@(private = "file")
state_of :: #force_inline proc "contextless" (crypto: ^Crypto) -> ^State {
	return (^State)(crypto.user)
}

@(private = "file")
load :: #force_inline proc "contextless" (bytes: []u8) -> u32 {
	return u32(intrinsics.unaligned_load((^u32be)(raw_data(bytes[:4]))))
}

@(private = "file")
store :: #force_inline proc "contextless" (bytes: []u8, value: u32) {
	intrinsics.unaligned_store((^u32be)(raw_data(bytes[:4])), u32be(value))
}

@(private = "file")
transform :: proc "contextless" (state: ^State, blocks: []u8, $DECRYPT: bool) {
	for offset := 0; offset < len(blocks); offset += BLOCK_SIZE {
		block := blocks[offset:][:BLOCK_SIZE]
		low, high := initial_permutation(load(block), load(block[4:]))
		#unroll for index in 0 ..< ROUNDS {
			when DECRYPT {
				low, high = high, low ~ round(high, state.round_keys[ROUNDS - 1 - index])
			} else {
				low, high = high, low ~ round(high, state.round_keys[index])
			}
		}
		high, low = final_permutation(high, low)
		store(block, high)
		store(block[4:], low)
	}
}

@(private = "file")
set_key :: proc "c" (crypto: ^Crypto, key: [^]u8, length, mode, direction: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil && key != nil) {
		return false
	}
	if length != KEY_SIZE {
		return false
	}
	state := state_of(crypto)
	low, high := load(key[:KEY_SIZE]), load(key[4:KEY_SIZE])
	// The pointers do not escape.
	permuted_low, permuted_high := (^u32)(rawptr(&low)), (^u32)(rawptr(&high))
	rz_des_permute_key(permuted_low, permuted_high)
	for &round_key, index in state.round_keys {
		rz_des_round_key(c.int(index), &round_key[0], &round_key[1], permuted_low, permuted_high)
	}
	state.key_size = KEY_SIZE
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
update :: proc "c" (crypto: ^Crypto, data: [^]u8, length: c.int) -> c.bool {
	if !util.precondition(crypto.user != nil) {
		return false
	}
	if data == nil || length <= 0 {
		return false
	}
	blocks := pad_to_blocks(data[:length], BLOCK_SIZE)
	if blocks == nil {
		return false
	}
	defer util.free(raw_data(blocks))
	if crypto.dir == DIRECTION_DECRYPT {
		transform(state_of(crypto), blocks, true)
	} else {
		transform(state_of(crypto), blocks, false)
	}
	rz_crypto_append(crypto, raw_data(blocks), c.int(len(blocks)))
	return true
}

@(export)
rz_crypto_plugin_des: Crypto_Plugin = {
	name = "des-ecb",
	author = "deroad",
	license = "LGPL-3",
	description = "DES symmetric-key block cipher (ECB block mode)",
	set_key = set_key,
	get_key_size = get_key_size,
	use = proc "c" (algorithm: cstring) -> c.bool {return algorithm == "des-ecb"},
	update = update,
	final = update,
	init = proc "c" (crypto: ^Crypto) -> c.bool {return c.bool(cipher_new_state(crypto, State))},
	fini = cipher_fini,
}
