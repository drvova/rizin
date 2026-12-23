// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_hash

import "base:intrinsics"

// State of a hash with the Merkle-Damgard construction. The message is processed
// in blocks, and the last one ends with the number of bits of the message.
Merkle_Damgard :: struct($Word: typeid, $WORDS: int, $BLOCK_SIZE: int) {
	chain:  [WORDS]Word,
	// Number of bytes of the message. The buffer has those after the last
	// complete block.
	length: u64,
	buffer: [BLOCK_SIZE]u8,
}

merkle_damgard_init :: proc "contextless" (state: ^Merkle_Damgard($Word, $WORDS, $BLOCK_SIZE), chain: [WORDS]Word) {
	state.chain = chain
	state.length = 0
}

// The compression function gets one or more complete blocks.
merkle_damgard_update :: #force_inline proc "contextless" (
	state: ^Merkle_Damgard($Word, $WORDS, $BLOCK_SIZE),
	data: []u8,
	compress: proc "contextless" (chain: ^[WORDS]Word, blocks: []u8),
) {
	data := data
	used := int(state.length % u64(BLOCK_SIZE))
	state.length += u64(len(data))
	if used > 0 {
		count := copy(state.buffer[used:], data)
		if used + count < BLOCK_SIZE {
			return
		}
		compress(&state.chain, state.buffer[:])
		data = data[count:]
	}
	complete := len(data) - len(data) % BLOCK_SIZE
	if complete > 0 {
		compress(&state.chain, data[:complete])
	}
	copy(state.buffer[:], data[complete:])
}

// Ends the message, writes as many words as the digest has and wipes the state.
// Ordered_Word is the type of a word with the byte order of the hash.
merkle_damgard_final :: #force_inline proc "contextless" (
	state: ^Merkle_Damgard($Word, $WORDS, $BLOCK_SIZE),
	digest: []u8,
	compress: proc "contextless" (chain: ^[WORDS]Word, blocks: []u8),
	$Ordered_Word: typeid,
) {
	// The length has two words. An u64 is enough for the number of bytes, but
	// not for the number of bits.
	LENGTH_OFFSET :: BLOCK_SIZE - 2 * size_of(Word)
	Length :: u64le when Ordered_Word == u32le else u64be
	used := int(state.length % u64(BLOCK_SIZE))
	state.buffer[used] = 0x80
	used += 1
	if used > LENGTH_OFFSET {
		intrinsics.mem_zero(raw_data(state.buffer[used:]), BLOCK_SIZE - used)
		compress(&state.chain, state.buffer[:])
		used = 0
	}
	intrinsics.mem_zero(raw_data(state.buffer[used:]), BLOCK_SIZE - used)
	when size_of(Word) == 8 {
		store(state.buffer[LENGTH_OFFSET:], Length(state.length >> 61))
	}
	store(state.buffer[BLOCK_SIZE - size_of(u64):], Length(state.length << 3))
	compress(&state.chain, state.buffer[:])

	for offset := 0; offset < len(digest); offset += size_of(Word) {
		store(digest[offset:], Ordered_Word(state.chain[offset / size_of(Word)]))
	}
	wipe(state)
}

// Clears a state, which may contain secret data, even if it is not used again.
wipe :: #force_inline proc "contextless" (state: ^$State) {
	intrinsics.mem_zero_volatile(state, size_of(State))
}

@(private = "file")
store :: #force_inline proc "contextless" (output: []u8, value: $Value) {
	intrinsics.unaligned_store((^Value)(raw_data(output[:size_of(Value)])), value)
}

// Reads the 16 words of a block. Ordered_Word is as in merkle_damgard_final.
load_block :: #force_inline proc "contextless" ($Word, $Ordered_Word: typeid, block: []u8) -> (words: [16]Word) {
	ordered := intrinsics.unaligned_load((^[16]Ordered_Word)(raw_data(block[:16 * size_of(Ordered_Word)])))
	#unroll for i in 0 ..< 16 {
		words[i] = Word(ordered[i])
	}
	return
}

rotate_left :: #force_inline proc "contextless" (value: $Word, count: uint) -> Word {
	return value << count | value >> (8 * size_of(Word) - count)
}
