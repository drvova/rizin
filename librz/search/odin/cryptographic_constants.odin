// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// The number of bytes of a table which are searched as 16-bit words.
@(private = "file")
WIDENED_PREFIX :: 32

@(private = "file")
ENTRY_COUNT :: len(known_constants) + 2 * len(widened_constants)

@(private = "file")
Constant_Entry :: struct {
	constant: ^Known_Constant,
	// The first bytes, to reject most other data without a call.
	prefix:   Constant_Prefix,
	// Only words at even addresses are a hit.
	is_even:  bool,
}

// Every constant is at least as long.
@(private = "file")
Constant_Prefix :: distinct [4]u8

// The known constants, ordered by their first byte and from the longest to the
// shortest one, so that a constant is found before one which is a prefix of it.
Constants_Index :: struct {
	// Bit first << 8 | second is set if a constant starts with these bytes.
	prefixes:   [1024]u64,
	// The entries for each first byte.
	starts:     [256]u16,
	ends:       [256]u16,
	entries:    [ENTRY_COUNT]Constant_Entry,
	widened:    [2 * len(widened_constants)]Known_Constant,
	// The bytes of the widened constants.
	words:      [2 * len(widened_constants)][2 * WIDENED_PREFIX]u8,
	min_length: int,
	max_length: int,
}

@(private = "file")
insert_constant :: proc "contextless" (
	index: ^Constants_Index,
	count: ^int,
	constant: ^Known_Constant,
	is_even := false,
) {
	bytes := constant.bytes
	key := uint(bytes[0]) << 8 | uint(bytes[1])
	index.prefixes[key >> 6] |= 1 << (key & 63)
	index.min_length = min(index.min_length, len(bytes))
	index.max_length = max(index.max_length, len(bytes), constant.window)
	position := count^
	count^ += 1
	for ; position > 0; position -= 1 {
		previous := &index.entries[position - 1]
		other := previous.constant.bytes
		if other[0] < bytes[0] || (other[0] == bytes[0] && len(other) >= len(bytes)) {
			break
		}
		index.entries[position] = previous^
	}
	index.entries[position] = {constant, {bytes[0], bytes[1], bytes[2], bytes[3]}, is_even}
}

// Returns an index to release with free(), or nil if there is not enough memory.
new_constants_index :: proc "contextless" () -> ^Constants_Index {
	index := (^Constants_Index)(util.calloc(1, size_of(Constants_Index)))
	if index == nil {
		return nil
	}
	count := 0
	index.min_length = max(int)
	for &constant in known_constants {
		insert_constant(index, &count, &constant)
	}
	for &source, i in widened_constants {
		length := min(len(source.bytes), WIDENED_PREFIX)
		names := [2]cstring{source.little_endian_name, source.big_endian_name}
		for name, high in names {
			words := &index.words[2 * i + high]
			for j in 0 ..< length {
				words[2 * j + high] = source.bytes[j]
			}
			constant := &index.widened[2 * i + high]
			constant^ = {
				name  = name,
				bytes = string(words[:2 * length]),
			}
			insert_constant(index, &count, constant, true)
		}
	}
	for &entry, i in index.entries {
		first := entry.prefix[0]
		if index.ends[first] == 0 {
			index.starts[first] = u16(i)
		}
		index.ends[first] = u16(i + 1)
	}
	return index
}

@(private = "file")
has_companion :: proc "contextless" (constant: ^Known_Constant, data: []u8) -> bool {
	window := data[:min(len(data), constant.window)]
	if len(window) < len(constant.bytes) + len(constant.companion) {
		return false
	}
	rest := window[len(constant.bytes):]
	return(
		util.rz_mem_mem(
			raw_data(rest),
			c.int(len(rest)),
			raw_data(constant.companion),
			c.int(len(constant.companion)),
		) !=
		nil \
	)
}

// Returns a hit if data starts with a known constant. Performance critical.
find_constant :: proc "contextless" (index: ^Constants_Index, address: u64, data: []u8) -> ^Hit #no_bounds_check {
	if len(data) < index.min_length {
		return nil
	}
	first, second := data[0], data[1]
	key := uint(first) << 8 | uint(second)
	if index.prefixes[key >> 6] & (1 << (key & 63)) == 0 {
		return nil
	}
	prefix := intrinsics.unaligned_load((^u32)(raw_data(data)))
	for &entry in index.entries[index.starts[first]:index.ends[first]] {
		if transmute(u32)entry.prefix != prefix || (entry.is_even && address % 2 != 0) {
			continue
		}
		constant := entry.constant
		length := len(constant.bytes)
		if len(data) < length ||
		   libc.memcmp(raw_data(data), raw_data(constant.bytes), c.size_t(length)) != 0 ||
		   (len(constant.companion) != 0 && !has_companion(constant, data)) {
			continue
		}
		detail := rz_search_hit_detail_string_new(constant.name)
		if detail == nil {
			return nil
		}
		return rz_search_hit_new("const", address, c.size_t(length), detail)
	}
	return nil
}
