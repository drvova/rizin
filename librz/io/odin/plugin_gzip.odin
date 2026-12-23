// SPDX-FileCopyrightText: 2008-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Compressed files, which are unpacked into memory. The data of a descriptor is
// a ^Memory.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "gzip://"

@(private = "file")
memory_of :: #force_inline proc "contextless" (descriptor: ^Descriptor) -> ^Memory {
	return (^Memory)(descriptor.data) if descriptor != nil else nil
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	memory := (^Memory)(util.calloc(1, size_of(Memory)))
	if memory == nil {
		return nil
	}
	path := after_scheme(uri, SCHEME)
	length: c.size_t
	data := util.rz_file_slurp(path, &length)
	defer util.free(data)
	size: c.int
	if data != nil && length > 0 && length <= c.size_t(max(c.int)) {
		memory.buf = util.rz_inflate(data, c.int(length), nil, &size)
	}
	memory.size = u32(size)
	if memory.buf == nil {
		libc.fprintf(libc.stderr, "Cannot allocate (%s) %d byte(s)\n", path, size)
		util.free(memory)
		return nil
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_gzip, uri, perm, memory)
	if descriptor == nil {
		util.free(memory.buf)
		util.free(memory)
	}
	return descriptor
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	memory := memory_of(descriptor)
	if memory == nil {
		return -1
	}
	util.free(memory.buf)
	util.free(memory)
	descriptor.data = nil
	libc.fprintf(libc.stderr, "TODO: Writing changes into gzipped files is not yet supported\n")
	return 0
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	memory := memory_of(descriptor)
	if memory == nil {
		return offset
	}
	size := u64(memory.size)
	result := offset
	switch whence {
	case SEEK_SET:
		result = min(offset, size)
	case SEEK_CUR:
		result = min(memory.offset + offset, size)
	case SEEK_END:
		result = size
	}
	memory.offset = result
	return result
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	util.memset(data, 0xff, length)
	memory := memory_of(descriptor)
	if memory == nil || memory.offset > u64(memory.size) {
		return -1
	}
	count := min(u64(length), u64(memory.size) - memory.offset)
	copy(data[:count], memory.buf[memory.offset:][:count])
	memory.offset += count
	return c.int(count)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	memory := memory_of(descriptor)
	if memory == nil || data == nil || memory.offset > u64(memory.size) {
		return -1
	}
	count := min(u64(length), u64(memory.size) - memory.offset)
	if count == 0 {
		return -1
	}
	copy(memory.buf[memory.offset:][:count], data[:count])
	memory.offset += count
	return c.int(count)
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	memory := memory_of(descriptor)
	if memory == nil || size == 0 || size > u64(max(u32)) || memory.offset > u64(memory.size) {
		return false
	}
	data := ([^]u8)(util.malloc(c.size_t(size)))
	if data == nil {
		return false
	}
	kept := min(size, u64(memory.size))
	copy(data[:kept], memory.buf[:kept])
	util.memset(data[kept:], 0, c.size_t(size - kept))
	util.free(memory.buf)
	memory.buf = data
	memory.size = u32(size)
	return true
}

@(export)
rz_io_plugin_gzip: Plugin = {
	name    = "gzip",
	desc    = "Read/write gzipped files",
	license = "LGPL3",
	uris    = SCHEME,
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = lseek,
	write   = write,
	resize  = resize,
}
