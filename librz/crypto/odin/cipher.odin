// SPDX-FileCopyrightText: 2009-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_crypto_append :: proc(crypto: ^Crypto, data: [^]u8, length: c.int) -> c.int ---
}

// Gives the plugin a zeroed state, to be released with cipher_fini().
cipher_new_state :: proc "contextless" (crypto: ^Crypto, $State: typeid) -> bool {
	if !util.precondition(crypto != nil) {
		return false
	}
	crypto.user = util.calloc(1, size_of(State))
	return crypto.user != nil
}

// The `fini` of all ciphers whose state owns no memory.
cipher_fini :: proc "c" (crypto: ^Crypto) -> c.bool {
	if !util.precondition(crypto != nil) {
		return false
	}
	util.free(crypto.user)
	return true
}

// View the input of `update` and `final`, which is NULL when there is no more
// input. Fails for a missing input of another length.
cipher_input :: proc "contextless" (data: [^]u8, length: c.int) -> (input: []u8, ok: bool) {
	if length < 0 || (data == nil && length > 0) {
		return nil, false
	}
	return data[:length], true
}

// Round up to a multiple of the block size. Fails if the result is not a c.int.
cipher_padded_size :: proc "contextless" (length: int, $BLOCK: int) -> (size: int, ok: bool) {
	if length > int(max(c.int)) - BLOCK {
		return 0, false
	}
	return (length + BLOCK - 1) / BLOCK * BLOCK, true
}

// Zeroed memory for output, to be passed to cipher_append_output().
cipher_new_output :: proc "contextless" (size: int) -> (output: []u8, ok: bool) {
	memory := ([^]u8)(util.calloc(1, c.size_t(size)))
	return memory[:size if memory != nil else 0], memory != nil
}

// Appends the output to that of the previous calls and releases it.
cipher_append_output :: proc "contextless" (crypto: ^Crypto, output: []u8) {
	rz_crypto_append(crypto, raw_data(output), c.int(len(output)))
	util.free(raw_data(output))
}

// A block as words, independent of the alignment of the bytes.
cipher_load_words :: #force_inline proc "contextless" ($Word: typeid, block: []u8) -> (words: [4]u32) {
	source := (^[4]Word)(raw_data(block[:16]))
	for &word, i in words {
		word = u32(intrinsics.unaligned_load(&source[i]))
	}
	return
}

cipher_store_words :: #force_inline proc "contextless" ($Word: typeid, block: []u8, words: [4]u32) {
	destination := (^[4]Word)(raw_data(block[:16]))
	for word, i in words {
		intrinsics.unaligned_store(&destination[i], Word(word))
	}
}
