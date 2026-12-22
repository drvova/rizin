// SPDX-FileCopyrightText: 2014-2020 abcSup <zifan.tan@gmail.com>
// SPDX-FileCopyrightText: 2025 Ahmed Ibrahim <a.ibrahim8686@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

BASE36_RADIX :: 36

// Number of digits of max(u64).
BASE36_MAX_DIGITS :: 13

@(private = "file", rodata)
base36_alphabet: string = "0123456789abcdefghijklmnopqrstuvwxyz"

@(private = "file")
base36_value :: proc "contextless" (symbol: u8) -> (value: u64, ok: bool) {
	switch symbol {
	case '0' ..= '9':
		return u64(symbol - '0'), true
	case 'a' ..= 'z':
		return u64(symbol - 'a') + 10, true
	}
	return 0, false
}

// Write value to output, which needs BASE36_MAX_DIGITS + 1 bytes and is
// NUL-terminated. Returns the number of digits, or 0 if output is nil.
@(export)
rz_base36_encode :: proc "c" (output: [^]u8, value: u64) -> c.size_t {
	if !precondition(output != nil) {
		return 0
	}
	digits: [BASE36_MAX_DIGITS]u8
	first := len(digits)
	rest := value
	for {
		first -= 1
		digits[first] = base36_alphabet[rest % BASE36_RADIX]
		rest /= BASE36_RADIX
		if rest == 0 {
			break
		}
	}
	written := copy(output[:BASE36_MAX_DIGITS], digits[first:])
	output[written] = 0
	return c.size_t(written)
}

// Encode into a new NUL-terminated string that the caller releases with free().
// Returns nil if the allocation fails.
@(export)
rz_base36_encode_dyn :: proc "c" (value: u64) -> [^]u8 {
	encoded := cast([^]u8)malloc(BASE36_MAX_DIGITS + 1)
	if encoded != nil {
		rz_base36_encode(encoded, value)
	}
	return encoded
}

// Decode length digits of input, which need not be NUL-terminated.
// Uppercase letters are rejected. Returns length, or -1 without writing to
// output if the input is invalid or does not fit into 64 bits.
@(export)
rz_base36_decode :: proc "c" (output: ^u64, input: [^]u8, length: i64) -> i64 {
	if !precondition(input != nil && output != nil) {
		return -1
	}
	if length < 0 || length > BASE36_MAX_DIGITS {
		rz_log(#procedure, #file, #line, .Error, nil, "base36_decode supports up to 64-bit values only\n")
		return -1
	}
	sum: u64
	for symbol in input[:length] {
		value, ok := base36_value(symbol)
		if !ok {
			rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"%.*s is not a valid base36 encoded string\n",
				c.int(length),
				input,
			)
			return -1
		}
		product, mul_overflow := intrinsics.overflow_mul(sum, BASE36_RADIX)
		next, add_overflow := intrinsics.overflow_add(product, value)
		if mul_overflow || add_overflow {
			rz_log(#procedure, #file, #line, .Error, nil, "base36_decode supports up to 64-bit values only\n")
			return -1
		}
		sum = next
	}
	output^ = sum
	return length
}

// Decode into a new integer that the caller releases with free().
// Returns nil if the input is invalid or the allocation fails.
@(export)
rz_base36_decode_dyn :: proc "c" (input: [^]u8, length: c.size_t) -> ^u64 {
	if !precondition(input != nil) {
		return nil
	}
	value := cast(^u64)malloc(size_of(u64))
	if value == nil {
		return nil
	}
	if rz_base36_decode(value, input, i64(length)) < 0 {
		free(value)
		return nil
	}
	return value
}
