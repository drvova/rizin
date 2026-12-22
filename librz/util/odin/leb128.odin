// SPDX-FileCopyrightText: 2014-2015 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

// LEB128 stores 7 bits per byte, least significant group first.
LEB128_BITS :: 7
LEB128_PAYLOAD :: 0x7f
LEB128_CONTINUE :: 0x80
LEB128_SIGN :: 0x40

// Shifts by at least the operand width are defined in Odin and yield 0, so
// over-long encodings need no guard against undefined behaviour here.
LEB128_MAX_SHIFT :: 63

// Decode an unsigned value from at most datalen bytes.
// value, if not nil, receives the bits that were read, even for malformed input.
// error, if not nil, receives a message to release with free() on failure and is
// left untouched otherwise. Returns the position after the value, or nil if
// datalen is negative.
@(export)
rz_uleb128 :: proc "c" (data: [^]u8, datalen: c.int, value: ^u64, error: ^cstring) -> [^]u8 {
	if value != nil {
		value^ = 0
	}
	if datalen < 0 {
		return nil
	}
	if data == nil || datalen == 0 {
		return data
	}
	// Callers pass max(i32) if they do not know the length.
	length := 0xffff if datalen == max(c.int) else int(datalen)

	sum: u64
	shift: uint
	consumed := 0
	terminated := false
	for byte_value in data[:length] {
		consumed += 1
		if shift > LEB128_MAX_SHIFT {
			if error != nil {
				error^ = rz_str_newf("rz_uleb128: undefined behaviour in %d shift on ut32\n", c.int(shift))
			}
			terminated = true
			break
		}
		sum |= u64(byte_value & LEB128_PAYLOAD) << shift
		shift += LEB128_BITS
		if byte_value & LEB128_CONTINUE == 0 {
			terminated = true
			break
		}
	}
	if !terminated && error != nil {
		error^ = rz_str_newf("malformed uleb128\n")
	}
	if value != nil {
		value^ = sum
	}
	return data[consumed:]
}

// Return the encoded length of the value at data, limited to size.
// The first byte is always read.
@(export)
rz_uleb128_len :: proc "c" (data: [^]u8, size: c.int) -> c.int {
	length: c.int = 1
	for data[length - 1] & LEB128_CONTINUE != 0 && length < size {
		length += 1
	}
	return length
}

// Decode an unsigned value from trusted data, which must be terminated.
// datalen and value may be nil. Returns the position after the value.
@(export)
rz_uleb128_decode :: proc "c" (data: [^]u8, datalen: ^c.int, value: ^u64) -> [^]u8 {
	sum: u64
	shift: uint
	consumed, length := 0, 0
	for {
		byte_value := data[consumed]
		consumed += 1
		if shift > LEB128_MAX_SHIFT {
			break
		}
		sum |= u64(byte_value & LEB128_PAYLOAD) << shift
		shift += LEB128_BITS
		length += 1
		if byte_value & LEB128_CONTINUE == 0 {
			break
		}
	}
	if value != nil {
		value^ = sum
	}
	if datalen != nil {
		datalen^ = c.int(length)
	}
	return data[consumed:]
}

// Encode value into a new buffer that the caller releases with free().
// length, if not nil, receives the encoded length, or 0 if allocation fails.
@(export)
rz_uleb128_encode :: proc "c" (value: u64, length: ^c.int) -> [^]u8 {
	significant_bits := max(64 - int(intrinsics.count_leading_zeros(value)), 1)
	size := (significant_bits + LEB128_BITS - 1) / LEB128_BITS
	encoded := cast([^]u8)malloc(c.size_t(size))
	if length != nil {
		length^ = c.int(size) if encoded != nil else 0
	}
	if encoded == nil {
		return nil
	}
	rest := value
	for &byte_value in encoded[:size] {
		byte_value = u8(rest & LEB128_PAYLOAD) | LEB128_CONTINUE
		rest >>= LEB128_BITS
	}
	encoded[size - 1] &= LEB128_PAYLOAD
	return encoded
}

// Decode a signed value from at most datalen bytes. value may be nil.
// Returns the position after the value.
@(export)
rz_leb128 :: proc "c" (data: [^]u8, datalen: c.int, value: ^i64) -> [^]u8 {
	sum: i64
	shift: uint
	consumed := 0
	last: u8
	if data != nil && datalen > 0 {
		for byte_value in data[:datalen] {
			last = byte_value
			consumed += 1
			if shift > LEB128_MAX_SHIFT {
				break
			}
			sum |= i64(byte_value & LEB128_PAYLOAD) << shift
			shift += LEB128_BITS
			if byte_value & LEB128_CONTINUE == 0 {
				break
			}
		}
	}
	if last & LEB128_SIGN != 0 {
		sum |= i64(-1) << shift
	}
	if value != nil {
		value^ = sum
	}
	return data[consumed:]
}

// Decode a signed value and advance data past it, stopping before end.
// The first byte is always read.
@(export)
rz_sleb128 :: proc "c" (data: ^[^]u8, end: [^]u8) -> i64 {
	position := data^
	result: i64
	shift: uint
	last: u8
	for {
		last = position[0]
		if shift > LEB128_MAX_SHIFT {
			break
		}
		result |= i64(last & LEB128_PAYLOAD) << shift
		shift += LEB128_BITS
		position = position[1:]
		if last & LEB128_CONTINUE == 0 || uintptr(position) >= uintptr(end) {
			break
		}
	}
	if last & LEB128_SIGN != 0 {
		result |= i64(-1) << shift
	}
	data^ = position
	return result
}

// Strict readers, after
// https://github.com/WebAssembly/wabt/blob/master/src/binary-reader.cc

// Read the raw bits of an integer of type T from [data, end).
// length is 0 if the value is truncated or longer than T allows.
@(private = "file")
leb128_read_raw :: proc "contextless" (data, end: [^]u8, $T: typeid) -> (raw: T, length: uint) {
	max_length :: (size_of(T) * 8 + LEB128_BITS - 1) / LEB128_BITS
	for index in uint(0) ..< max_length {
		if uintptr(data) + uintptr(index) >= uintptr(end) {
			break
		}
		byte_value := data[index]
		raw |= T(byte_value & LEB128_PAYLOAD) << (index * LEB128_BITS)
		if byte_value & LEB128_CONTINUE == 0 {
			return raw, index + 1
		}
	}
	return 0, 0
}

// Unlike the signed reader, this ignores excess bits in the longest encoding.
@(private = "file")
leb128_read_unsigned :: proc "contextless" (data, end: [^]u8, value: ^$T) -> c.size_t {
	raw, length := leb128_read_raw(data, end, T)
	value^ = raw
	return c.size_t(length)
}

// value is left untouched on failure. The longest encoding is rejected unless
// its excess bits are a sign extension.
@(private = "file")
leb128_read_signed :: proc "contextless" (data, end: [^]u8, value: ^$T, $U: typeid) -> c.size_t {
	bits :: size_of(T) * 8
	raw, length := leb128_read_raw(data, end, U)
	if length == 0 {
		return 0
	}
	used := length * LEB128_BITS
	if used < bits {
		unused := bits - used
		value^ = T(raw << unused) >> unused
		return c.size_t(length)
	}
	excess := used - bits
	last := data[length - 1]
	extension := last >> (LEB128_BITS - 1 - excess)
	if extension != 0 && extension != u8(1) << (excess + 1) - 1 {
		return 0
	}
	value^ = T(raw)
	return c.size_t(length)
}

@(export)
read_u32_leb128 :: proc "c" (data, end: [^]u8, value: ^u32) -> c.size_t {
	return leb128_read_unsigned(data, end, value)
}

@(export)
read_i32_leb128 :: proc "c" (data, end: [^]u8, value: ^i32) -> c.size_t {
	return leb128_read_signed(data, end, value, u32)
}

@(export)
read_u64_leb128 :: proc "c" (data, end: [^]u8, value: ^u64) -> c.size_t {
	return leb128_read_unsigned(data, end, value)
}

@(export)
read_i64_leb128 :: proc "c" (data, end: [^]u8, value: ^i64) -> c.size_t {
	return leb128_read_signed(data, end, value, u64)
}
