// SPDX-FileCopyrightText: 2011-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "core:c"

// Zero bytes in addition to the length of the input. Decoding only needs one for
// the NUL, but the C version has always had them.
@(private = "file")
DECODE_PADDING :: 16

@(export)
sdb_encode_raw :: proc "c" (output, input: [^]u8, length: c.int) {
	rz_base64_encode(output, input, c.size_t(length))
}

@(export)
sdb_decode_raw :: proc "c" (output, input: [^]u8, length: c.int) -> c.int {
	return c.int(rz_base64_decode(output, input, i64(length)))
}

// Encode length bytes, or up to the NUL if length is negative. Returns a new
// string, or nil if input is nil or the allocation fails.
@(export)
sdb_encode :: proc "c" (input: [^]u8, length: c.int) -> [^]u8 {
	if input == nil {
		return nil
	}
	return rz_base64_encode_dyn(input, c.size_t(len(input_bytes(input, int(length)))))
}

// Returns a new buffer whose length is stored in length, which may be nil.
// Returns nil and stores 0 if input is nil, malformed, longer than the maximum
// of a c.int or has nothing to decode.
@(export)
sdb_decode :: proc "c" (input: cstring, length: ^c.int) -> [^]u8 {
	if length != nil {
		length^ = 0
	}
	if input == nil {
		return nil
	}
	size := strlen(input)
	if size == 0 || size > c.size_t(max(c.int)) {
		return nil
	}
	output := ([^]u8)(calloc(1, size + DECODE_PADDING))
	if output == nil {
		return nil
	}
	written := rz_base64_decode(output, ([^]u8)(input), i64(size))
	if written < 1 {
		free(output)
		return nil
	}
	if length != nil {
		length^ = c.int(written)
	}
	return output
}
