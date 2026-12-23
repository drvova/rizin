// SPDX-FileCopyrightText: 2011-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

// Mirrors SDB_NUM_BUFSZ in sdb.h, the size of the buffer for sdb_itoa().
@(private = "file")
SDB_NUMBER_SIZE :: 64
// Mirrors SDB_NUM_BASE.
@(private = "file")
SDB_NUMBER_BASE :: 16
// Mirrors SDB_RS, which separates the elements of an array.
@(private = "file")
SDB_SEPARATOR :: ','

// The hash function of cdb. Returns the same for nil and an empty string.
@(export)
sdb_hash_len :: proc "c" (text: cstring, length: ^u32) -> u32 {
	hash: u32 = 5381
	size := 0
	if text != nil {
		bytes := ([^]u8)(text)
		for char := bytes[0]; char != 0; char = bytes[size] {
			// C sign-extends char.
			hash = (hash + hash << 5) ~ u32(i32(i8(char)))
			size += 1
		}
	}
	if length != nil {
		length^ = u32(size)
	}
	return hash
}

@(export)
sdb_hash :: proc "c" (text: cstring) -> u32 {
	return #force_inline sdb_hash_len(text, nil)
}

@(export)
sdb_hash_byte :: proc "c" (text: cstring) -> u8 {
	hash := sdb_hash(text)
	return u8(hash ~ hash >> 8 ~ hash >> 16 ~ hash >> 24)
}

// Convert a number into the buffer of SDB_NUMBER_SIZE bytes, or into a new one
// if it is nil. Bases above 10 have the prefix 0x, except for 0. Only the last
// 62 digits are converted, which is relevant for base 2.
//
// A negative base stands for its absolute value. It saves a copy, because the
// result may start inside of the buffer. Other bases than 1 to 16 return nil.
@(export)
sdb_itoa :: proc "c" (number: u64, buffer: [^]u8, base: c.int) -> [^]u8 {
	if buffer != nil {
		buffer[0] = 0
	}
	if base == 0 || base < -16 || base > 16 {
		return nil
	}
	output := buffer
	if output == nil {
		output = ([^]u8)(malloc(SDB_NUMBER_SIZE))
		if output == nil {
			return nil
		}
	}
	if number == 0 {
		output[0] = '0'
		output[1] = 0
		return output
	}
	LAST :: SDB_NUMBER_SIZE - 2
	output[LAST + 1] = 0
	number, base, in_place := number, u64(abs(base)), base < 0 && buffer != nil
	digits := "0123456789abcdef"
	first := LAST + 1
	if base == 10 {
		for number != 0 {
			first -= 1
			output[first] = '0' + u8(number % 10)
			number /= 10
		}
	} else {
		for number != 0 && first > 1 {
			first -= 1
			output[first] = digits[number % base]
			number /= base
		}
	}
	if base > 10 {
		first -= 2
		output[first] = '0'
		output[first + 1] = 'x'
	}
	if in_place {
		return output[first:]
	}
	intrinsics.mem_copy(output, output[first:], SDB_NUMBER_SIZE - first)
	return output
}

// Returns the digits of a number with the prefix 0b, or nil if text has none. With
// base 0, strtol() and strtoull() accept that prefix in C, because glibc 2.38 and
// later redirect them to __isoc23_strtol() etc. Odin calls the old functions.
binary_digits :: proc "contextless" (text: cstring) -> (digits: cstring, is_negative: bool) {
	bytes := ([^]u8)(text)
	for libc.isspace(c.int(bytes[0])) != 0 {
		bytes = bytes[1:]
	}
	if bytes[0] == '-' || bytes[0] == '+' {
		is_negative = bytes[0] == '-'
		bytes = bytes[1:]
	}
	if bytes[0] == '0' && (bytes[1] == 'b' || bytes[1] == 'B') && (bytes[2] == '0' || bytes[2] == '1') {
		return cstring(bytes[2:]), is_negative
	}
	return nil, false
}

// Convert a decimal, hexadecimal (0x), octal (0) or binary (0b) number. Returns 0
// for nil and negative numbers.
@(export)
sdb_atoi :: proc "c" (text: cstring) -> u64 {
	if text == nil || ([^]u8)(text)[0] == '-' {
		return 0
	}
	if digits, is_negative := binary_digits(text); digits != nil {
		value := u64(libc.strtoull(digits, nil, 2))
		return -value if is_negative && value != max(u64) else value
	}
	return u64(libc.strtoull(text, nil, 0))
}

// Remove the empty elements of an array in place, except for a single one at
// the start or the end. Returns the end of the result.
@(export)
sdb_array_compact :: proc "c" (array: [^]u8) -> [^]u8 {
	length := 0
	for i := 0; array[i] != 0; i += 1 {
		if array[i] == SDB_SEPARATOR && length > 0 && array[length - 1] == SDB_SEPARATOR {
			continue
		}
		array[length] = array[i]
		length += 1
	}
	array[length] = 0
	return array[length:]
}

// Reduce an array in place to the elements from ..< to, including the separator
// behind the last one if there is one. Returns nil if there are none.
@(export)
sdb_aslice :: proc "c" (array: [^]u8, from, to: c.int) -> [^]u8 {
	if from >= to {
		return nil
	}
	index: c.int
	start := -1
	end := 0
	for ; array[end] != 0; end += 1 {
		if start < 0 && index == from {
			start = end
		}
		if index == to {
			break
		}
		if array[end] == SDB_SEPARATOR {
			index += 1
		}
	}
	if start < 0 {
		return nil
	}
	intrinsics.mem_copy(array, array[start:], end - start)
	array[end - start] = 0
	return array
}

// Returns the number of elements of an array, which is 0 if it is empty.
@(export)
sdb_alen :: proc "c" (array: cstring) -> c.int {
	if array == nil {
		return 0
	}
	bytes := str_slice(array)
	if len(bytes) == 0 {
		return 0
	}
	count: c.int = 1
	for char in bytes {
		count += c.int(char == SDB_SEPARATOR)
	}
	return count
}

@(export)
sdb_alen_ignore_empty :: proc "c" (array: cstring) -> c.int {
	if array == nil {
		return 0
	}
	count: c.int
	previous: u8 = SDB_SEPARATOR
	for char in str_slice(array) {
		count += c.int(previous == SDB_SEPARATOR && char != SDB_SEPARATOR)
		previous = char
	}
	return count
}

@(private = "file")
find_separator :: #force_inline proc "contextless" (array: [^]u8) -> int {
	for i := 0; array[i] != 0; i += 1 {
		if array[i] == SDB_SEPARATOR {
			return i
		}
	}
	return -1
}

// Terminate the first element and point next to the second one, or to nil.
@(export)
sdb_anext :: proc "c" (array: [^]u8, next: ^[^]u8) -> [^]u8 {
	rest: [^]u8
	if end := find_separator(array); end >= 0 {
		array[end] = 0
		rest = array[end + 1:]
	}
	if next != nil {
		next^ = rest
	}
	return array
}

// Returns the second element and the ones behind it, or nil.
@(export)
sdb_const_anext :: proc "c" (array: cstring) -> cstring {
	bytes := ([^]u8)(array)
	end := find_separator(bytes)
	return cstring(bytes[end + 1:]) if end >= 0 else nil
}

// Returns the time in seconds.
@(export)
sdb_now :: proc "c" () -> u64 {
	return rz_time_now() / 1000000
}

@(export)
sdb_isnum :: proc "c" (text: cstring) -> c.int {
	switch ([^]u8)(text)[0] {
	case '-', '+', '0' ..= '9':
		return 1
	}
	return 0
}

@(export)
sdb_num_base :: proc "c" (text: cstring) -> c.int {
	if text == nil {
		return SDB_NUMBER_BASE
	}
	bytes := ([^]u8)(text)
	switch {
	case bytes[0] != '0' || bytes[1] == 0:
		return 10
	case bytes[1] == 'x':
		return 16
	}
	return 8
}

@(export)
sdb_type :: proc "c" (value: cstring) -> cstring {
	if value == nil || ([^]u8)(value)[0] == 0 {
		return "undefined"
	}
	if sdb_isnum(value) != 0 {
		return "number"
	}
	if find_separator(([^]u8)(value)) >= 0 {
		return "array"
	}
	switch string(value) {
	case "true", "false":
		return "boolean"
	}
	return "string"
}
