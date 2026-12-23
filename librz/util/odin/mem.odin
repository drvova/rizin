// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	memcpy :: proc(destination, source: rawptr, size: c.size_t) -> rawptr ---
	mprotect :: proc(address: rawptr, size: c.size_t, protection: c.int) -> c.int ---
}

@(private = "file")
Page_Protection :: enum c.int {
	Read    = 0,
	Write   = 1,
	Execute = 2,
}

// Counterpart of rz_warn_if_reached(), which does not depend on CHECKS_LEVEL.
@(private = "file")
warn_if_reached :: proc "contextless" (location := #caller_location) {
	rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: code should not be reached\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
	)
}

// Returns the number of pointers in front of the terminating nil.
@(export)
rz_mem_count :: proc "c" (pointers: [^][^]u8) -> (count: c.int) {
	for pointers[count] != nil {
		count += 1
	}
	return
}

@(export)
rz_mem_eq :: proc "c" (a, b: [^]u8, length: c.int) -> c.int {
	return c.int(length <= 0 || memcmp(a, b, c.size_t(length)) == 0)
}

// Compare only the bits which are set in mask.
@(export)
rz_mem_eq_masked :: proc "c" (a, b, mask: [^]u8, size: c.size_t) -> c.bool {
	for i in 0 ..< size {
		if (a[i] ~ b[i]) & mask[i] != 0 {
			return false
		}
	}
	return true
}

// Fill destination with repetitions of source, unless source is empty.
@(export)
rz_mem_copyloop :: proc "c" (destination, source: [^]u8, destination_size, source_size: c.int) {
	if source_size < 1 {
		return
	}
	from := 0
	for to in 0 ..< int(destination_size) {
		destination[to] = source[from]
		from += 1
		if from == int(source_size) {
			from = 0
		}
	}
}

// Copy as much as fits. Returns destination, or nil if one of the sizes is 0.
@(export)
rz_mem_copy :: proc "c" (
	destination: rawptr,
	destination_size: c.size_t,
	source: rawptr,
	source_size: c.size_t,
) -> rawptr {
	if source_size == 0 || destination_size == 0 {
		return nil
	}
	if !precondition(destination != nil && source != nil) {
		return nil
	}
	return memcpy(destination, source, min(source_size, destination_size))
}

// Copy the first bits, starting at the most significant bit of each byte.
@(export)
rz_mem_copybits :: proc "c" (destination, source: [^]u8, bits: c.int) {
	if bits < 1 {
		return
	}
	bytes := int(bits / 8)
	intrinsics.mem_copy_non_overlapping(destination, source, bytes)
	if rest := uint(bits % 8); rest != 0 {
		mask := ~(u8(0xff) >> rest)
		destination[bytes] = (destination[bytes] &~ mask) | (source[bytes] & mask)
	}
}

// Copy bits between arbitrary bit offsets, starting at the least significant
// bit of each byte. Does nothing if an argument is invalid.
@(export)
rz_mem_copybits_delta :: proc "c" (
	destination: [^]u8,
	destination_offset: c.int,
	source: [^]u8,
	source_offset: c.int,
	bits: c.int,
) {
	if destination_offset < 0 || source_offset < 0 || destination == nil || source == nil {
		return
	}
	for i in 0 ..< uint(max(bits, 0)) {
		from := uint(source_offset) + i
		to := uint(destination_offset) + i
		bit := source[from / 8] >> (from % 8) & 1
		shift := to % 8
		destination[to / 8] = (destination[to / 8] &~ (1 << shift)) | bit << shift
	}
}

// Read a little endian number. Returns 0 if size is not 1, 2, 4 or 8.
@(export)
rz_mem_get_num :: proc "c" (bytes: [^]u8, size: c.int) -> u64 {
	switch size {
	case 1:
		return u64(bytes[0])
	case 2:
		return u64(intrinsics.unaligned_load((^u16le)(bytes)))
	case 4:
		return u64(intrinsics.unaligned_load((^u32le)(bytes)))
	case 8:
		return u64(intrinsics.unaligned_load((^u64le)(bytes)))
	}
	return 0
}

// Write the low bytes of number in little endian order. Returns false if size
// is not 1, 2, 4 or 8.
@(export)
rz_mem_set_num :: proc "c" (bytes: [^]u8, size: c.int, number: u64) -> c.int {
	switch size {
	case 1:
		bytes[0] = u8(number)
	case 2:
		intrinsics.unaligned_store((^u16le)(bytes), u16le(number))
	case 4:
		intrinsics.unaligned_store((^u32le)(bytes), u32le(number))
	case 8:
		intrinsics.unaligned_store((^u64le)(bytes), u64le(number))
	case:
		return 0
	}
	return 1
}

// Returns the first needle, or nil if there is none or one of the sizes is less
// than 1.
@(export)
rz_mem_mem :: proc "c" (haystack: [^]u8, haystack_length: c.int, needle: [^]u8, needle_length: c.int) -> [^]u8 {
	if haystack_length < 1 || needle_length < 1 {
		return nil
	}
	last := int(needle_length) - 1
	count := int(haystack_length) - last
	i := 0
	// Skip blocks of offsets where the first or the last byte always differs.
	Block :: #simd[16]u8
	first_bytes: Block = needle[0]
	last_bytes: Block = needle[last]
	for ; i + size_of(Block) <= count; i += size_of(Block) {
		first_equal := intrinsics.simd_lanes_eq(intrinsics.unaligned_load((^Block)(haystack[i:])), first_bytes)
		last_equal := intrinsics.simd_lanes_eq(intrinsics.unaligned_load((^Block)(haystack[i + last:])), last_bytes)
		candidates := transmute(u16)intrinsics.simd_extract_msbs(first_equal & last_equal)
		for candidates != 0 {
			offset := i + int(intrinsics.count_trailing_zeros(candidates))
			if memcmp(haystack[offset:], needle, c.size_t(needle_length)) == 0 {
				return haystack[offset:]
			}
			candidates &= candidates - 1
		}
	}
	for ; i < count; i += 1 {
		if haystack[i] == needle[0] && memcmp(haystack[i:], needle, c.size_t(needle_length)) == 0 {
			return haystack[i:]
		}
	}
	return nil
}

// Same as rz_mem_mem(), but only finds offsets which are a multiple of
// alignment. Values less than 1 mean 1.
@(export)
rz_mem_mem_aligned :: proc "c" (
	haystack: [^]u8,
	haystack_length: c.int,
	needle: [^]u8,
	needle_length: c.int,
	alignment: c.int,
) -> [^]u8 {
	if haystack_length < 1 || needle_length < 1 {
		return nil
	}
	step := max(int(alignment), 1)
	for i := 0; i <= int(haystack_length) - int(needle_length); i += step {
		if haystack[i] == needle[0] && memcmp(haystack[i:], needle, c.size_t(needle_length)) == 0 {
			return haystack[i:]
		}
	}
	return nil
}

// Allow the accesses of which protection contains the letter: r, w or x.
@(export)
rz_mem_protect :: proc "c" (address: rawptr, size: c.int, protection: cstring) -> c.int {
	allowed: bit_set[Page_Protection;c.int]
	for letter in string(protection) {
		switch letter {
		case 'r':
			allowed += {.Read}
		case 'w':
			allowed += {.Write}
		case 'x':
			allowed += {.Execute}
		}
	}
	return c.int(mprotect(address, c.size_t(size), transmute(c.int)allowed) != -1)
}

// The caller releases the result with free().
@(export)
rz_mem_dup :: proc "c" (source: rawptr, length: c.int) -> rawptr {
	copied := malloc(c.size_t(length))
	if copied != nil {
		intrinsics.mem_copy_non_overlapping(copied, source, int(length))
	}
	return copied
}

@(export)
rz_mem_reverse :: proc "c" (bytes: [^]u8, length: c.int) {
	for i in 0 ..< int(length / 2) {
		j := int(length) - 1 - i
		bytes[i], bytes[j] = bytes[j], bytes[i]
	}
}

// Tabs and line feeds count as printable.
@(export)
rz_mem_is_printable :: proc "c" (bytes: [^]u8, length: c.int) -> c.bool {
	for i in 0 ..< length {
		switch bytes[i] {
		case '\n', '\t', ' ' ..= '~':
		case:
			return false
		}
	}
	return true
}

@(export)
rz_mem_is_zero :: proc "c" (bytes: [^]u8, length: c.int) -> c.bool {
	i := 0
	for ; i + size_of(u64) <= int(length); i += size_of(u64) {
		if intrinsics.unaligned_load((^u64)(bytes[i:])) != 0 {
			return false
		}
	}
	for ; i < int(length); i += 1 {
		if bytes[i] != 0 {
			return false
		}
	}
	return true
}

// Returns the number of bytes up to the next multiple of alignment, or max(u64)
// if that is not a power of 2.
@(export)
rz_mem_align_padding :: proc "c" (address, alignment: u64) -> u64 {
	if intrinsics.count_ones(alignment) != 1 {
		warn_if_reached()
		return max(u64)
	}
	return -address & (alignment - 1)
}

// Clear secrets. The write is never optimized out.
@(export)
rz_mem_memzero :: proc "c" (destination: rawptr, length: c.size_t) {
	intrinsics.mem_zero_volatile(destination, int(length))
}

// Returns a buffer of the same size with the bytes behind offset, followed by
// zeros. The caller releases it with free().
@(export)
rz_mem_copy_offset :: proc "c" (bytes: [^]u8, size, offset: c.size_t) -> [^]u8 {
	if !precondition(bytes != nil && size > 0) {
		return nil
	}
	copied := ([^]u8)(calloc(size, 1))
	if copied != nil && offset < size {
		intrinsics.mem_copy_non_overlapping(copied, bytes[offset:], int(size - offset))
	}
	return copied
}

@(private = "file")
copy_bytes :: proc "contextless" (bytes: [^]u8, size: c.size_t) -> [^]u8 {
	copied := ([^]u8)(malloc(size))
	if copied != nil {
		intrinsics.mem_copy_non_overlapping(copied, bytes, int(size))
	}
	return copied
}

// Reverse the bytes of every complete element of type T.
@(private = "file")
swap_elements :: #force_inline proc "contextless" (bytes: [^]u8, size: c.size_t, $T: typeid) {
	for i: c.size_t = 0; size - i >= size_of(T); i += size_of(T) {
		element := (^T)(bytes[i:])
		intrinsics.unaligned_store(element, intrinsics.byte_swap(intrinsics.unaligned_load(element)))
	}
}

// Returns a copy with the bytes of every 2 byte block swapped, which the caller
// releases with free(). An odd byte at the end is only copied.
@(export)
rz_mem_swap_bytes_2 :: proc "c" (bytes: [^]u8, size: c.size_t) -> [^]u8 {
	if !precondition(bytes != nil && size != 0) {
		return nil
	}
	copied := copy_bytes(bytes, size)
	if copied != nil {
		swap_elements(copied, size, u16)
	}
	return copied
}

// Same as rz_mem_swap_bytes_2(), but changes bytes, which need no alignment.
@(export)
rz_mem_swap_bytes_2_inplace :: proc "c" (bytes: [^]u8, size: c.size_t) -> [^]u8 {
	if !precondition(bytes != nil && size != 0) {
		return nil
	}
	swap_elements(bytes, size, u16)
	return bytes
}

// Returns a copy with the bytes of every 4 byte block reversed, which the caller
// releases with free(). Up to 3 bytes at the end are only copied.
@(export)
rz_mem_swap_bytes_4 :: proc "c" (bytes: [^]u8, size: c.size_t) -> [^]u8 {
	if !precondition(bytes != nil && size != 0) {
		return nil
	}
	copied := copy_bytes(bytes, size)
	if copied != nil {
		swap_elements(copied, size, u32)
	}
	return copied
}

// Same as rz_mem_swap_bytes_4(), but changes bytes, which need no alignment.
@(export)
rz_mem_swap_bytes_4_inplace :: proc "c" (bytes: [^]u8, size: c.size_t) -> [^]u8 {
	if !precondition(bytes != nil && size != 0) {
		return nil
	}
	swap_elements(bytes, size, u32)
	return bytes
}
