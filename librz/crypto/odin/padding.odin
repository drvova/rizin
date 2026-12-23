// SPDX-FileCopyrightText: 2015-2017 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2017 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_crypto

import "core:c"
import util "rz:util/odin"

// Copies the data and appends zeros up to a multiple of the block size. The
// caller releases the copy with free(). Returns nil if the length does not fit
// in an int or if there is not enough memory.
pad_to_blocks :: proc "contextless" (data: []u8, block_size: int) -> []u8 {
	size := (len(data) + block_size - 1) / block_size * block_size
	if size > int(max(c.int)) {
		return nil
	}
	padded := ([^]u8)(util.malloc(c.size_t(size)))
	if padded == nil {
		return nil
	}
	copy(padded[:size], data)
	for &pad in padded[len(data):size] {
		pad = 0
	}
	return padded[:size]
}
