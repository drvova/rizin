// SPDX-FileCopyrightText: 2025 Ahmed Ibrahim <a.ibrahim8686@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

// RFC 4648 Base32: 5 bytes are encoded as 8 symbols of 5 bits each.
BASE32_BYTES :: 5
BASE32_SYMBOLS :: 8
BASE32_SYMBOL_BITS :: 5
BASE32_SYMBOL_MASK :: 1 << BASE32_SYMBOL_BITS - 1

@(private = "file", rodata)
base32_alphabet: string = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// Lowercase letters are accepted for leniency.
@(private = "file")
base32_value :: proc "contextless" (symbol: u8) -> (value: u8, ok: bool) {
	switch symbol {
	case 'A' ..= 'Z':
		return symbol - 'A', true
	case 'a' ..= 'z':
		return symbol - 'a', true
	case '2' ..= '7':
		return symbol - '2' + 26, true
	}
	return 0, false
}

@(private = "file")
base32_encode_group :: proc "contextless" (group: [BASE32_BYTES]u8) -> (symbols: [BASE32_SYMBOLS]u8) {
	bits: u64
	for byte_value in group {
		bits = bits << 8 | u64(byte_value)
	}
	#reverse for &symbol in symbols {
		symbol = base32_alphabet[bits & BASE32_SYMBOL_MASK]
		bits >>= BASE32_SYMBOL_BITS
	}
	return
}

@(private = "file")
base32_decode_group :: proc "contextless" (values: [BASE32_SYMBOLS]u8) -> (group: [BASE32_BYTES]u8) {
	bits: u64
	for value in values {
		bits = bits << BASE32_SYMBOL_BITS | u64(value)
	}
	#reverse for &byte_value in group {
		byte_value = u8(bits)
		bits >>= 8
	}
	return
}

@(private = "file")
base32_encoded_length :: proc "contextless" (length: uint) -> uint {
	return BASE32_SYMBOLS * ((length + BASE32_BYTES - 1) / BASE32_BYTES)
}

// Encode length bytes of source as padded Base32.
// destination needs 8 * ((length + 4) / 5) + 1 bytes and is NUL-terminated.
// Returns the encoded length without the NUL, or 0 if a pointer is nil.
@(export)
rz_base32_encode :: proc "c" (destination: [^]u8, source: [^]u8, length: c.size_t) -> c.size_t {
	if !precondition(source != nil && destination != nil) {
		return 0
	}
	input := source[:length]
	written := 0
	for len(input) > 0 {
		group: [BASE32_BYTES]u8
		count := copy(group[:], input)
		input = input[count:]

		symbols := base32_encode_group(group)
		used := (count * 8 + BASE32_SYMBOL_BITS - 1) / BASE32_SYMBOL_BITS
		for &symbol in symbols[used:] {
			symbol = '='
		}
		written += copy(destination[written:][:BASE32_SYMBOLS], symbols[:])
	}
	destination[written] = 0
	return c.size_t(written)
}

// Encode into a new NUL-terminated string that the caller releases with free().
// Returns nil if source is nil, length is 0 or the allocation fails.
@(export)
rz_base32_encode_dyn :: proc "c" (source: [^]u8, length: c.size_t) -> [^]u8 {
	if !precondition(source != nil) || length == 0 {
		return nil
	}
	encoded := cast([^]u8)malloc(c.size_t(base32_encoded_length(uint(length)) + 1))
	if encoded != nil {
		rz_base32_encode(encoded, source, length)
	}
	return encoded
}

// Decode length symbols of source, or up to the NUL if length is negative.
// Padding is ignored wherever it appears. destination needs
// 5 * ((length + 7) / 8) + 1 bytes and is NUL-terminated on success.
// Returns the decoded length without the NUL, 0 if a pointer is nil, or -1 if
// the input is malformed, in which case destination may be partly written.
@(export)
rz_base32_decode :: proc "c" (destination: [^]u8, source: [^]u8, length: i64) -> i64 {
	if !precondition(source != nil && destination != nil) {
		return 0
	}
	values: [BASE32_SYMBOLS]u8
	pending := 0
	written := 0
	for symbol in input_bytes(source, int(length)) {
		if symbol == '=' {
			continue
		}
		value, ok := base32_value(symbol)
		if !ok {
			return -1
		}
		values[pending] = value
		pending += 1
		if pending == BASE32_SYMBOLS {
			group := base32_decode_group(values)
			written += copy(destination[written:][:BASE32_BYTES], group[:])
			pending = 0
		}
	}

	// A partial group is valid only if its last symbol completes a byte.
	remainder: int
	switch pending {
	case 0:
		remainder = 0
	case 2:
		remainder = 1
	case 4:
		remainder = 2
	case 5:
		remainder = 3
	case 7:
		remainder = 4
	case:
		return -1
	}
	for &value in values[pending:] {
		value = 0
	}
	group := base32_decode_group(values)
	written += copy(destination[written:][:remainder], group[:])
	destination[written] = 0
	return i64(written)
}

// Decode into a new NUL-terminated buffer that the caller releases with free().
// Returns nil if source is nil or malformed, or if the allocation fails.
@(export)
rz_base32_decode_dyn :: proc "c" (source: [^]u8, length: i64) -> [^]u8 {
	if !precondition(source != nil) {
		return nil
	}
	input := input_bytes(source, int(length))
	capacity := BASE32_BYTES * ((len(input) + BASE32_SYMBOLS - 1) / BASE32_SYMBOLS) + 1
	decoded := cast([^]u8)malloc(c.size_t(capacity))
	if decoded == nil {
		return nil
	}
	written := rz_base32_decode(decoded, source, i64(len(input)))
	if written < 0 {
		free(decoded)
		return nil
	}
	if trimmed := cast([^]u8)realloc(decoded, c.size_t(written + 1)); trimmed != nil {
		return trimmed
	}
	return decoded
}
