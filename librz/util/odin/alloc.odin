// SPDX-FileCopyrightText: 2019-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

when ODIN_OS != .Linux || !#config(HAVE_POSIX_MEMALIGN, true) {
	#panic("Aligned allocations are only implemented with posix_memalign()")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	posix_memalign :: proc(result: ^rawptr, alignment, size: c.size_t) -> c.int ---
}

// The alignment must be a power of two and a multiple of the size of a pointer.
// Returns nil otherwise. Release the memory with rz_free_aligned().
@(export)
rz_malloc_aligned :: proc "c" (size, alignment: c.size_t) -> rawptr {
	result: rawptr
	if posix_memalign(&result, alignment, size) != 0 {
		return nil
	}
	return result
}

@(export)
rz_free_aligned :: proc "c" (pointer: rawptr) {
	free(pointer)
}

// Returns zeroed memory.
@(export)
rz_mem_alloc :: proc "c" (size: c.size_t) -> rawptr {
	return calloc(size, 1)
}

@(export)
rz_mem_free :: proc "c" (pointer: rawptr) {
	free(pointer)
}
