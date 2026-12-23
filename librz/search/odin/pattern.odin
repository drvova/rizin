// SPDX-FileCopyrightText: 2006-2019 esteve <eslack.org>
// SPDX-FileCopyrightText: 2006-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_search

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 1024 * 1024

@(private = "file")
MAX_PATTERN_SIZE :: 1024

@(private = "file")
is_reported :: proc "contextless" (patterns: ^util.Pointer_Vector, pattern: []u8) -> bool {
	for reported in util.pointers(patterns) {
		if libc.memcmp(reported, raw_data(pattern), len(pattern)) == 0 {
			return true
		}
	}
	return false
}

@(private = "file")
Pattern_Search :: struct {
	search:   ^Search,
	// The address after the last byte to search.
	end:      u64,
	// Copies of the patterns which were printed.
	patterns: ^util.Pointer_Vector,
	block:    [^]u8,
}

@(private = "file")
read :: #force_inline proc "contextless" (search: ^Search, address: u64, data: []u8) -> bool {
	return bool(search.io.read_at(search.io.io, address, raw_data(data), len(data)))
}

// Print the places after the pattern at address where it occurs again. Returns
// their number.
@(private = "file")
print_occurrences :: proc "contextless" (state: ^Pattern_Search, pattern: []u8, address: u64) -> (count: c.size_t) {
	id := state.patterns.v.len
	size := u64(len(pattern))
	for at := address + size; state.end - at >= size; at += min(state.end - at, BLOCK_SIZE) {
		// The end of a block has the start of the matches which reach into the next.
		block := state.block[:min(state.end - at, BLOCK_SIZE + size - 1)]
		if !read(state.search, at, block) {
			break
		}
		for start in 0 ..= len(block) - len(pattern) {
			if block[start] != pattern[0] || libc.memcmp(&block[start], raw_data(pattern), len(pattern)) != 0 {
				continue
			}
			if count == 0 {
				if reported := rawptr(copy_bytes(raw_data(pattern), len(pattern))); reported != nil {
					util.rz_vector_push(&state.patterns.v, &reported)
				}
				libc.fprintf(libc.stderr, "\nbytes: %zu: ", id)
				for value in pattern {
					libc.fprintf(libc.stderr, "%02x", c.uint(value))
				}
				libc.fprintf(libc.stderr, "\nfound: %zu: 0x%08llx ", id, address)
			}
			count += 1
			libc.fprintf(libc.stderr, "0x%08llx ", at + u64(start))
		}
	}
	if count > 0 {
		libc.fprintf(libc.stderr, "\ncount: %zu: %zu\n", id, count + 1)
	}
	return count
}

// Print every pattern of pattern_size bytes between two addresses which occurs
// again after its end. Returns false if the size is invalid or there is not
// enough memory.
@(export)
rz_search_pattern :: proc "c" (search: ^Search, from, to: u64) -> c.bool {
	size := search.pattern_size
	libc.fprintf(libc.stderr, "Searching patterns between 0x%08llx and 0x%08llx\n", from, to)
	if size < 1 || size > MAX_PATTERN_SIZE {
		libc.fprintf(libc.stderr, "Invalid pattern length (must be > 1 and < %d)\n", c.int(MAX_PATTERN_SIZE))
		return false
	}
	state := Pattern_Search {
		search   = search,
		end      = to,
		patterns = util.rz_pvector_new(util.free),
		block    = ([^]u8)(util.malloc(BLOCK_SIZE + MAX_PATTERN_SIZE)),
	}
	defer util.rz_pvector_free(state.patterns)
	defer util.free(state.block)
	if state.patterns == nil || state.block == nil {
		return false
	}

	buffer: [MAX_PATTERN_SIZE]u8 = ---
	pattern := buffer[:size]
	for address := from; address < to && to - address >= 2 * u64(size); {
		if util.rz_print_is_interrupted() {
			break
		}
		if read(search, address, pattern) &&
		   !is_reported(state.patterns, pattern) &&
		   print_occurrences(&state, pattern, address) > 0 {
			address += u64(size)
		} else {
			address += 1
		}
	}
	libc.fprintf(libc.stderr, "\n")
	return true
}
