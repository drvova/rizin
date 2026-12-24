// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2020 Francesco Tamagni <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Helpers of the parsers to read values and to allocate memory for them.

// Read a little endian integer or a structure without padding. It fails if not
// all bytes can be read, then the value can be changed.
buffer_read :: #force_inline proc "contextless" (buffer: ^util.Buffer, address: u64, value: ^$T) -> bool {
	return util.rz_buf_read_at(buffer, address, ([^]u8)(value), size_of(T)) == size_of(T)
}

buffer_read_slice :: proc "contextless" (buffer: ^util.Buffer, address: u64, values: []$T) -> bool {
	size := u64(len(values)) * size_of(T)
	return util.rz_buf_read_at(buffer, address, ([^]u8)(raw_data(values)), size) == i64(size)
}

// Whether one read of several values gives the same result as a read of each of
// them. A read of a sparse buffer succeeds with a gap in it, but not with one at
// its end. Slices and buffers of other modules can refer to such a buffer.
buffer_reads_records :: #force_inline proc "contextless" (buffer: ^util.Buffer) -> bool {
	#partial switch buffer.type {
	case .Sparse, .Ref, .Custom:
		return false
	}
	return true
}

// Whether there is no gap in the bytes, which one read has found.
buffer_has_bytes :: proc "contextless" (buffer: ^util.Buffer, address, size: u64) -> bool {
	if buffer_reads_records(buffer) {
		return true
	}
	for i in 0 ..< size {
		value: u8
		if util.rz_buf_read_at(buffer, address + i, &value, 1) != 1 {
			return false
		}
	}
	return true
}

// buffer_read() for a record of several values, which also fails for a gap in it.
buffer_read_record :: #force_inline proc "contextless" (buffer: ^util.Buffer, address: u64, record: ^$T) -> bool {
	return buffer_read(buffer, address, record) && buffer_has_bytes(buffer, address, size_of(T))
}

// Load a little endian value from the start of data, which must be large enough.
load_value :: #force_inline proc "contextless" (data: []u8, $T: typeid) -> T {
	#assert(size_of(T) > 0)
	return intrinsics.unaligned_load((^T)(raw_data(data[:size_of(T)])))
}

// Whether size bytes from offset are in a buffer of buffer_size bytes.
is_range_in_buffer :: #force_inline proc "contextless" (buffer_size, offset, size: u64) -> bool {
	return offset <= buffer_size && size <= buffer_size - offset
}

// Allocate a zeroed value to be released with free().
new_zeroed :: #force_inline proc "contextless" ($T: typeid) -> ^T {
	return (^T)(util.calloc(1, size_of(T)))
}

// Allocate a zeroed array to be released with free().
new_zeroed_array :: #force_inline proc "contextless" ($T: typeid, count: u64) -> [^]T {
	return ([^]T)(util.calloc(c.size_t(count), size_of(T)))
}
