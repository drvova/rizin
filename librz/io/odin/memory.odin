// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// Callbacks for plugins whose descriptors have a ^Memory as data.

@(private = "file")
descriptor_memory :: #force_inline proc "contextless" (descriptor: ^Descriptor) -> ^Memory {
	return (^Memory)(descriptor.data) if descriptor != nil else nil
}

// Returns the number of bytes, or -1 if there is no space.
@(export)
io_memory_write :: proc "c" (_: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	memory := descriptor_memory(descriptor)
	if memory == nil || data == nil || memory.offset > u64(memory.size) {
		return -1
	}
	count := min(u64(length), u64(memory.size) - memory.offset)
	if count == 0 {
		return -1
	}
	intrinsics.mem_copy(memory.buf[memory.offset:], data, int(count))
	memory.offset += count
	return c.int(count)
}

// New bytes are 0. The size can't be 0 or more than max(u32).
@(export)
io_memory_resize :: proc "c" (_: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	memory := descriptor_memory(descriptor)
	if memory == nil || size == 0 || size > u64(max(u32)) || memory.offset > u64(memory.size) {
		return false
	}
	old_size := u64(memory.size)
	buf := ([^]u8)(util.realloc(memory.buf, c.size_t(size)))
	if buf == nil {
		return false
	}
	if size > old_size {
		util.memset(buf[old_size:], 0, c.size_t(size - old_size))
	}
	memory.buf = buf
	memory.size = u32(size)
	memory.offset = min(memory.offset, size)
	return true
}

// Returns the number of bytes, which is 0 at the end. The rest of data is filled
// with 0xff.
@(export)
io_memory_read :: proc "c" (_: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	memory := descriptor_memory(descriptor)
	if memory == nil || memory.offset > u64(memory.size) {
		util.memset(data, 0xff, length)
		return -1
	}
	count := min(u64(length), u64(memory.size) - memory.offset)
	if count < u64(length) {
		util.memset(data[count:], 0xff, length - c.size_t(count))
	}
	intrinsics.mem_copy(data, memory.buf[memory.offset:], int(count))
	memory.offset += count
	return c.int(count)
}

@(export)
io_memory_close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	memory := descriptor_memory(descriptor)
	if memory == nil {
		return -1
	}
	util.free(memory.buf)
	util.free(memory)
	descriptor.data = nil
	return 0
}

// Returns the new offset, which is not behind the end.
@(export)
io_memory_lseek :: proc "c" (_: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	memory := descriptor_memory(descriptor)
	if memory == nil {
		return offset
	}
	size := u64(memory.size)
	switch whence {
	case SEEK_SET:
		memory.offset = min(offset, size)
	case SEEK_CUR:
		memory.offset = min(memory.offset + offset, size)
	case SEEK_END:
		memory.offset = size
	case:
		memory.offset = offset
	}
	return memory.offset
}
