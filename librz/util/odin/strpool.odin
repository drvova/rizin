// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import stdio "core:c/libc"

@(private = "file")
DEFAULT_SIZE :: 1024
// Bytes by which a pool grows at least, RZ_STRPOOL_INC in rz_strpool.h.
@(private = "file")
INCREMENT :: 1024
// Spare bytes in the buffer which rz_strpool_slice() allocates.
@(private = "file")
SLICE_SPARE :: 128

// Mirrors RzStrpool in rz_strpool.h. The strings follow each other, separated
// by their NULs. The size is at least 1.
String_Pool :: struct {
	str:  [^]u8,
	len:  c.int,
	size: c.int,
}

// test_rz_strpool_layout checks the C side of the same layout.
#assert(offset_of(String_Pool, str) == 0)
#assert(offset_of(String_Pool, len) == size_of(rawptr))
#assert(offset_of(String_Pool, size) == size_of(rawptr) + 4)
#assert(size_of(String_Pool) == size_of(rawptr) + 8)

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_str_ansi_trim :: proc(str: [^]u8, str_len, n: c.int) -> c.int ---
}

@(private = "file")
content :: #force_inline proc "contextless" (pool: ^String_Pool) -> []u8 {
	return pool.str[:pool.len]
}

// Returns a pool of size bytes, or of the default size if that is less than 1.
@(export)
rz_strpool_new :: proc "c" (size: c.int) -> ^String_Pool {
	pool := (^String_Pool)(malloc(size_of(String_Pool)))
	if pool == nil {
		stdio.fprintf(stdio.stderr, "Malloc failed!\n")
		return nil
	}
	size := size if size >= 1 else DEFAULT_SIZE
	str := ([^]u8)(malloc(c.size_t(size)))
	if str == nil {
		stdio.fprintf(stdio.stderr, "Malloc failed!\n")
		free(pool)
		return nil
	}
	str[0] = 0
	pool^ = {str, 0, size}
	return pool
}

@(export)
rz_strpool_empty :: proc "c" (pool: ^String_Pool) -> [^]u8 {
	pool.len = 0
	pool.str[0] = 0
	if pool.size > 1 {
		pool.str[1] = 0
	}
	return pool.str
}

// Make room for length bytes at the end, or remove bytes there if it is
// negative. Returns the uninitialized bytes, after which there is room for a
// NUL, or nil if the pool can't be resized, which leaves it unchanged.
@(export)
rz_strpool_alloc :: proc "c" (pool: ^String_Pool, length: c.int) -> [^]u8 {
	total := i64(pool.len) + i64(length)
	if total < 0 {
		return nil
	}
	if total >= i64(pool.size) && !grow(pool, length) {
		return nil
	}
	added := pool.str[pool.len:]
	pool.len = c.int(total)
	return added
}

@(private = "file")
grow :: #force_no_inline proc "contextless" (pool: ^String_Pool, length: c.int) -> bool {
	size := i64(pool.size) + INCREMENT
	if length >= INCREMENT {
		size += i64(length)
	}
	if size > i64(max(i32)) {
		stdio.fprintf(stdio.stderr, "Underflow!\n")
		return false
	}
	return resize(pool, c.int(size))
}

@(private = "file")
resize :: proc "contextless" (pool: ^String_Pool, size: c.int) -> bool {
	str := ([^]u8)(realloc(pool.str, c.size_t(size)))
	if str == nil {
		stdio.fprintf(stdio.stderr, "Realloc failed!\n")
		return false
	}
	pool.str = str
	pool.size = size
	return true
}

// Append bytes, which may be a part of the pool. Returns their index, or -1 on
// failure.
@(export)
rz_strpool_memcat :: proc "c" (pool: ^String_Pool, data: [^]u8, length: c.int) -> c.int {
	if length < 0 {
		return -1
	}
	// data moves together with the pool if it is a part of it.
	offset := uintptr(data) - uintptr(pool.str)
	is_own := offset < uintptr(pool.size)
	index := pool.len
	added := rz_strpool_alloc(pool, length)
	if added == nil {
		return -1
	}
	intrinsics.mem_copy(added, pool.str[offset:] if is_own else data, int(length))
	return index
}

@(export)
rz_strpool_append :: proc "c" (pool: ^String_Pool, source: cstring) -> c.int {
	return rz_strpool_memcat(pool, ([^]u8)(source), c.int(strlen(source) + 1))
}

// Keep the first n visible characters. Returns the new length.
@(export)
rz_strpool_ansi_chop :: proc "c" (pool: ^String_Pool, n: c.int) -> c.int {
	// The result is terminated, and there is no room for that after rz_strpool_fit().
	if pool.str != nil && rz_strpool_alloc(pool, 0) == nil {
		return pool.len
	}
	pool.len = rz_str_ansi_trim(pool.str, pool.len, n)
	return pool.len
}

@(export)
rz_strpool_free :: proc "c" (pool: ^String_Pool) {
	free(pool.str)
	free(pool)
}

// Release the unused memory, up to a single byte if the pool is empty. Returns
// whether the pool was resized.
@(export)
rz_strpool_fit :: proc "c" (pool: ^String_Pool) -> c.int {
	size := max(pool.len, 1)
	return c.int(size != pool.size && resize(pool, size))
}

@(export)
rz_strpool_get :: proc "c" (pool: ^String_Pool, index: c.int) -> [^]u8 {
	if pool == nil || pool.str == nil || index < 0 || index >= pool.len {
		return nil
	}
	return pool.str[index:]
}

// Index of the string after the one which contains the byte at index. There is
// none if the next one is empty.
@(private = "file")
next_string :: proc "contextless" (pool: ^String_Pool, index: c.int) -> (next: c.int, ok: bool) {
	tail := content(pool)[index:]
	// The last string may have no terminator.
	end := ([^]u8)(stdio.memchr(raw_data(tail), 0, c.size_t(len(tail))))
	if end == nil {
		return 0, false
	}
	next = c.int(uintptr(end) - uintptr(pool.str)) + 1
	return next, next < pool.len && pool.str[next] != 0
}

// Returns the string with the number index, or nil if there are not that many
// strings in front of an empty one.
@(export)
rz_strpool_get_i :: proc "c" (pool: ^String_Pool, index: c.int) -> [^]u8 {
	if index < 0 || index >= pool.len {
		return nil
	}
	position: c.int
	for _ in 0 ..< index {
		next, ok := next_string(pool, position)
		if !ok {
			return nil
		}
		position = next
	}
	return pool.str[position:]
}

@(export)
rz_strpool_get_index :: proc "c" (pool: ^String_Pool, str: [^]u8) -> c.int {
	if str == nil {
		return 0
	}
	return max(c.int(uintptr(str) - uintptr(pool.str)), 0)
}

@(export)
rz_strpool_next :: proc "c" (pool: ^String_Pool, index: c.int) -> [^]u8 {
	if rz_strpool_get(pool, index) == nil {
		return nil
	}
	next, ok := next_string(pool, index)
	return pool.str[next:] if ok else nil
}

// Remove the strings up to the one with the number index. Returns the new
// content, or nil if nothing would remain, which leaves the pool unchanged.
@(export)
rz_strpool_slice :: proc "c" (pool: ^String_Pool, index: c.int) -> [^]u8 {
	if index >= pool.len {
		return nil
	}
	first := rz_strpool_get_i(pool, index + 1)
	if first == nil || first[0] == 0 {
		return nil
	}
	length := pool.len - c.int(uintptr(first) - uintptr(pool.str))
	str := ([^]u8)(malloc(c.size_t(length) + SLICE_SPARE))
	if str == nil {
		return nil
	}
	intrinsics.mem_copy_non_overlapping(str, first, int(length))
	free(pool.str)
	pool^ = {str, length, length + SLICE_SPARE}
	return str
}
