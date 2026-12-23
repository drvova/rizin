// SPDX-FileCopyrightText: 2023 Nikolaos Chatzikonstantinou <nchatz314@gmail.com>
// SPDX-FileCopyrightText: 2017-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// RFC 4648 Base64: 3 bytes are encoded as 4 symbols of 6 bits each.
BASE64_BYTES :: 3
BASE64_SYMBOLS :: 4
BASE64_SYMBOL_BITS :: 6
BASE64_SYMBOL_MASK :: 1 << BASE64_SYMBOL_BITS - 1

@(private = "file", rodata)
base64_alphabet: string = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

@(private = "file")
base64_value :: proc "contextless" (symbol: u8) -> (value: u8, ok: bool) {
	switch symbol {
	case 'A' ..= 'Z':
		return symbol - 'A', true
	case 'a' ..= 'z':
		return symbol - 'a' + 26, true
	case '0' ..= '9':
		return symbol - '0' + 52, true
	case '+':
		return 62, true
	case '/':
		return 63, true
	}
	return 0, false
}

@(private = "file")
base64_encode_group :: proc "contextless" (group: [BASE64_BYTES]u8) -> (symbols: [BASE64_SYMBOLS]u8) {
	bits := u32(group[0]) << 16 | u32(group[1]) << 8 | u32(group[2])
	#reverse for &symbol in symbols {
		symbol = base64_alphabet[bits & BASE64_SYMBOL_MASK]
		bits >>= BASE64_SYMBOL_BITS
	}
	return
}

@(private = "file")
base64_decode_group :: proc "contextless" (values: [BASE64_SYMBOLS]u8) -> [BASE64_BYTES]u8 {
	bits: u32
	for value in values {
		bits = bits << BASE64_SYMBOL_BITS | u32(value)
	}
	return {u8(bits >> 16), u8(bits >> 8), u8(bits)}
}

// Encode length bytes of source as padded Base64.
// destination needs 4 * ((length + 2) / 3) + 1 bytes and is NUL-terminated.
// Returns the encoded length without the NUL, or 0 if a pointer is nil.
@(export)
rz_base64_encode :: proc "c" (destination: [^]u8, source: [^]u8, length: c.size_t) -> c.size_t {
	if !precondition(source != nil) || !precondition(destination != nil) {
		return 0
	}
	input := source[:length]
	written := 0
	for len(input) >= BASE64_BYTES {
		symbols := base64_encode_group({input[0], input[1], input[2]})
		intrinsics.unaligned_store((^[BASE64_SYMBOLS]u8)(&destination[written]), symbols)
		input = input[BASE64_BYTES:]
		written += BASE64_SYMBOLS
	}
	if len(input) > 0 {
		group: [BASE64_BYTES]u8
		count := copy(group[:], input)
		symbols := base64_encode_group(group)
		for &symbol in symbols[count + 1:] {
			symbol = '='
		}
		written += copy(destination[written:][:BASE64_SYMBOLS], symbols[:])
	}
	destination[written] = 0
	return c.size_t(written)
}

// Encode into a new NUL-terminated string that the caller releases with free().
// Returns nil if source is nil or the allocation fails.
@(export)
rz_base64_encode_dyn :: proc "c" (source: [^]u8, length: c.size_t) -> [^]u8 {
	if !precondition(source != nil) {
		return nil
	}
	encoded := cast([^]u8)malloc(BASE64_SYMBOLS * ((length + BASE64_BYTES - 1) / BASE64_BYTES) + 1)
	if encoded != nil {
		rz_base64_encode(encoded, source, length)
	}
	return encoded
}

// Decode length symbols of source, or up to the NUL if length is negative.
// Bytes from '+' to 'z' that are not in the alphabet, which includes padding,
// are skipped. destination needs 3 * ((length + 3) / 4) + 1 bytes and is
// NUL-terminated on success. Returns the decoded length without the NUL, 0 if a
// pointer is nil, or -1 if the input is malformed, in which case destination
// may be partly written.
@(export)
rz_base64_decode :: proc "c" (destination: [^]u8, source: [^]u8, length: i64) -> i64 {
	if !precondition(source != nil) || !precondition(destination != nil) {
		return 0
	}
	values: [BASE64_SYMBOLS]u8
	pending := 0
	written := 0
	for symbol in input_bytes(source, int(length)) {
		value, ok := base64_value(symbol)
		if !ok {
			if symbol < '+' || symbol > 'z' {
				return -1
			}
			continue
		}
		values[pending] = value
		pending += 1
		if pending == BASE64_SYMBOLS {
			group := base64_decode_group(values)
			written += copy(destination[written:][:BASE64_BYTES], group[:])
			pending = 0
		}
	}

	if pending == 1 {
		return -1
	}
	for &value in values[pending:] {
		value = 0
	}
	group := base64_decode_group(values)
	written += copy(destination[written:][:max(pending - 1, 0)], group[:])
	destination[written] = 0
	return i64(written)
}

// Decode into a new NUL-terminated buffer that the caller releases with free().
// Returns nil if source is nil or malformed, or if the allocation fails.
@(export)
rz_base64_decode_dyn :: proc "c" (source: [^]u8, length: i64) -> [^]u8 {
	if !precondition(source != nil) {
		return nil
	}
	input := input_bytes(source, int(length))
	capacity := BASE64_BYTES * ((len(input) + BASE64_SYMBOLS - 1) / BASE64_SYMBOLS) + 1
	decoded := cast([^]u8)malloc(c.size_t(capacity))
	if decoded == nil {
		return nil
	}
	written := rz_base64_decode(decoded, source, i64(len(input)))
	if written < 0 {
		free(decoded)
		return nil
	}
	if trimmed := cast([^]u8)realloc(decoded, c.size_t(written + 1)); trimmed != nil {
		return trimmed
	}
	return decoded
}
