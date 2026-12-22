// SPDX-FileCopyrightText: 2025 Ahmed Ibrahim <a.ibrahim8686@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", rodata)
base16_alphabet: string = "0123456789abcdef"

// Encode length bytes of source as lowercase hexadecimal digits.
// destination needs 2 * length + 1 bytes and is NUL-terminated.
// Returns the encoded length without the NUL, or 0 if a pointer is nil.
@(export)
rz_base16_encode :: proc "c" (destination: [^]u8, source: [^]u8, length: c.size_t) -> c.int {
	if !precondition(source != nil && destination != nil) {
		return 0
	}
	output := destination[:2 * length + 1]
	for byte_value, index in source[:length] {
		output[2 * index] = base16_alphabet[byte_value >> 4]
		output[2 * index + 1] = base16_alphabet[byte_value & 0xf]
	}
	output[2 * length] = 0
	return c.int(2 * length)
}

// Encode into a new NUL-terminated string that the caller releases with free().
// Returns nil if source is nil, length is 0 or the allocation fails.
@(export)
rz_base16_encode_dyn :: proc "c" (source: [^]u8, length: c.size_t) -> [^]u8 {
	if !precondition(source != nil) || length == 0 {
		return nil
	}
	encoded := cast([^]u8)malloc(2 * length + 1)
	if encoded != nil {
		rz_base16_encode(encoded, source, length)
	}
	return encoded
}

// Decode a NUL-terminated string in the syntax of rz_hex_str2bin().
// destination needs strlen(source) / 2 + 2 bytes and is NUL-terminated.
// Returns the number of bytes written. It is negative if source has an odd
// number of digits, in which case a 0 digit was appended, and 0 on error.
@(export)
rz_base16_decode :: proc "c" (destination: [^]u8, source: cstring) -> c.int {
	if !precondition(source != nil && destination != nil) {
		return 0
	}
	written := rz_hex_str2bin(([^]u8)(source), destination)
	destination[abs(written)] = 0
	return written
}

// Decode length bytes of source, or up to the NUL if length is negative, into a
// new NUL-terminated buffer that the caller releases with free().
// Returns nil if source is nil, empty or invalid, or if an allocation fails.
@(export)
rz_base16_decode_dyn :: proc "c" (source: [^]u8, length: i64) -> [^]u8 {
	if !precondition(source != nil) {
		return nil
	}
	input := rz_str_ndup(source, len(input_bytes(source, int(length))))
	if input == nil {
		return nil
	}
	defer free(rawptr(input))
	decoded := cast([^]u8)malloc(strlen(input) / 2 + 2)
	if decoded == nil {
		return nil
	}
	written := abs(rz_base16_decode(decoded, input))
	if written == 0 {
		free(decoded)
		return nil
	}
	if trimmed := cast([^]u8)realloc(decoded, c.size_t(written) + 1); trimmed != nil {
		return trimmed
	}
	return decoded
}
