// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: MIT

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	sdb_encode :: proc(data: [^]u8, length: c.int) -> [^]u8 ---
	sdb_itoa :: proc(n: u64, output: [^]u8, base: c.int) -> [^]u8 ---
	sdb_atoi :: proc(text: cstring) -> u64 ---
	sdb_alen :: proc(text: cstring) -> c.int ---
}

@(private = "file")
read_integer :: #force_inline proc "contextless" (field: [^]u8, $T: typeid) -> u64 {
	return u64(intrinsics.unaligned_load((^T)(field)))
}

// Format the fields of a structure, separated by ','. The elements of format are
// 'b', 'h', 'd' and 'q' for integers of 1, 2, 4 and 8 bytes, 'p' for a pointer,
// 'z' for a string inside of the structure and 's' for a pointer to a string,
// which is written in base64. Other characters skip a field. Every field takes at
// least the size of a pointer. Returns nil if there is nothing to write.
@(export)
sdb_fmt_tostr :: proc "c" (data: rawptr, format: cstring) -> [^]u8 {
	if data == nil || format == nil {
		return nil
	}
	output: String_Buffer
	is_first := true
	field := ([^]u8)(data)
	for kind in input_bytes(([^]u8)(format), -1) {
		number: [SDB_NUMBER_SIZE]u8 = ---
		text, encoded: [^]u8
		size := 4
		switch kind {
		case 'b':
			text = sdb_itoa(u64(field[0]), raw_data(&number), 10)
		case 'h':
			text = sdb_itoa(read_integer(field, i16), raw_data(&number), 10)
		case 'd':
			text = sdb_itoa(read_integer(field, i32), raw_data(&number), 10)
		case 'q':
			text = sdb_itoa(read_integer(field, u64), raw_data(&number), 10)
			size = 8
		case 'z':
			text = field
		case 's':
			encoded = sdb_encode(intrinsics.unaligned_load((^[^]u8)(field)), -1)
			text = encoded
		case 'p':
			text = sdb_itoa(read_integer(field, uintptr), raw_data(&number), 16)
			size = size_of(rawptr)
		}
		if text != nil {
			if !is_first {
				rz_strbuf_append_n(&output, raw_data(string(",")), 1)
			}
			is_first = false
			rz_strbuf_append(&output, cstring(text))
		}
		free(encoded)
		field = field[max(size_of(rawptr), size):]
	}
	return nil if is_first else rz_strbuf_drain_nofree(&output)
}

// Parse an array of numbers. The first element of the result is their count.
// Returns nil for an empty array.
@(export)
sdb_fmt_array_num :: proc "c" (list: cstring) -> [^]u64 {
	count := c.size_t(sdb_alen(list))
	if count == 0 {
		return nil
	}
	numbers := ([^]u64)(malloc((count + 1) * size_of(u64)))
	if numbers == nil {
		return nil
	}
	numbers[0] = u64(count)
	rest := sdb_elements(list)
	for i in 1 ..= count {
		numbers[i] = sdb_atoi(cstring(raw_data(rest)))
		sdb_next_element(&rest)
	}
	return numbers
}

// Split an array. The result ends with nil and is one allocation, the strings are
// behind the pointers. Returns nil for an empty array.
@(export)
sdb_fmt_array :: proc "c" (list: cstring) -> [^]cstring {
	count := int(sdb_alen(list))
	if count == 0 {
		return nil
	}
	rest := sdb_elements(list)
	pointers_size := (count + 1) * size_of(cstring)
	result := ([^]cstring)(malloc(c.size_t(pointers_size + len(rest) + 1)))
	if result == nil {
		return nil
	}
	copied := ([^]u8)(result)[pointers_size:]
	for i in 0 ..< count {
		element, _ := sdb_next_element(&rest)
		result[i] = cstring(copied)
		intrinsics.mem_copy_non_overlapping(copied, raw_data(element), len(element))
		copied[len(element)] = 0
		copied = copied[len(element) + 1:]
	}
	result[count] = nil
	return result
}
