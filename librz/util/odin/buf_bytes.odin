// SPDX-FileCopyrightText: 2009-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"

@(default_calling_convention = "c", private = "file")
foreign _ {
	rz_file_mmap :: proc(path: cstring, perm, mode: c.int, base: u64) -> ^File_Mapping ---
	rz_file_mmap_resize :: proc(mapping: ^File_Mapping, size: u64) -> [^]u8 ---
	rz_file_mmap_free :: proc(mapping: ^File_Mapping) ---
}

// O_WRONLY | O_RDWR, which have these values on every supported platform.
@(private = "file")
OPEN_WRITE_MASK :: 3

Bytes_Configuration :: struct {
	// Copied into the buffer unless backing is set.
	source:         [^]u8,
	// Used directly.
	backing:        [^]u8,
	length:         u64,
	take_ownership: bool,
}

// The state of buffers of the types Bytes and Mmap. The latter extend it.
Bytes_Buffer :: struct {
	// Can be nil if length is 0.
	data:     [^]u8,
	length:   u64,
	offset:   u64,
	is_owned: bool,
}

// Mirrors RzMmap in rz_file.h, without the last member on Windows. It is
// allocated by rz_file_mmap().
File_Mapping :: struct {
	data:   [^]u8,
	base:   u64,
	length: u64,
	perm:   c.int,
	mode:   c.int,
	path:   cstring,
	fd:     c.int,
}

// test_rz_buf_layout checks the C side of the same layout.
#assert(offset_of(File_Mapping, data) == 0)
#assert(offset_of(File_Mapping, length) == offset_of(File_Mapping, base) + 8)
#assert(offset_of(File_Mapping, perm) == offset_of(File_Mapping, base) + 16)
#assert(offset_of(File_Mapping, path) == offset_of(File_Mapping, base) + 24)
#assert(offset_of(File_Mapping, fd) == offset_of(File_Mapping, path) + size_of(rawptr))

Mmap_Configuration :: struct {
	path:       cstring,
	perm, mode: c.int,
	io:         ^Io,
}

Mmap_Buffer :: struct {
	using bytes: Bytes_Buffer,
	mapping:     ^File_Mapping,
	io:          ^Io,
}

#assert(offset_of(Mmap_Buffer, bytes) == 0)

@(rodata)
buffer_bytes_methods := Buffer_Methods {
	init          = bytes_init,
	fini          = bytes_fini,
	read          = bytes_read,
	write         = bytes_write,
	get_size      = bytes_get_size,
	resize        = bytes_resize,
	seek          = bytes_seek,
	get_whole_buf = bytes_get_whole_buf,
}

@(rodata)
buffer_mmap_methods := Buffer_Methods {
	init          = mmap_init,
	fini          = mmap_fini,
	read          = bytes_read,
	write         = bytes_write,
	get_size      = bytes_get_size,
	resize        = mmap_resize,
	seek          = bytes_seek,
	get_whole_buf = bytes_get_whole_buf,
}

@(private = "file")
state :: #force_inline proc "contextless" (buffer: ^Buffer) -> ^Bytes_Buffer {
	return (^Bytes_Buffer)(buffer.priv)
}

bytes_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	configuration := (^Bytes_Configuration)(user)
	bytes := (^Bytes_Buffer)(calloc(1, size_of(Bytes_Buffer)))
	if bytes == nil {
		return false
	}
	bytes.length = configuration.length
	if configuration.backing != nil {
		bytes.data = configuration.backing
		bytes.is_owned = configuration.take_ownership
	} else {
		bytes.data = ([^]u8)(malloc(c.size_t(bytes.length)))
		if bytes.data == nil {
			free(bytes)
			return false
		}
		if bytes.length != 0 {
			intrinsics.mem_copy_non_overlapping(bytes.data, configuration.source, int(bytes.length))
		}
		bytes.is_owned = true
	}
	buffer.priv = bytes
	return true
}

bytes_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	bytes := state(buffer)
	if bytes.is_owned {
		free(bytes.data)
	}
	free(bytes)
	buffer.priv = nil
	return true
}

bytes_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	bytes := state(buffer)
	if size > bytes.length {
		data := ([^]u8)(realloc(bytes.data if bytes.is_owned else nil, c.size_t(size)))
		if data == nil {
			return false
		}
		if !bytes.is_owned {
			intrinsics.mem_copy_non_overlapping(data, bytes.data, int(bytes.length))
			bytes.is_owned = true
		}
		bytes.data = data
		memset(data[bytes.length:], c.int(buffer.overflow_byte), c.size_t(size - bytes.length))
	}
	bytes.length = size
	return true
}

bytes_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	bytes := state(buffer)
	if bytes.length <= bytes.offset {
		return 0
	}
	count := min(bytes.length - bytes.offset, length)
	intrinsics.mem_copy(data, bytes.data[bytes.offset:], int(count))
	bytes.offset += count
	return i64(count)
}

bytes_write :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	bytes := state(buffer)
	end, overflow := intrinsics.overflow_add(bytes.offset, length)
	if overflow {
		return -1
	}
	data := data
	if end > bytes.length {
		// data moves together with the content if it is a part of it.
		own_offset := uintptr(data) - uintptr(bytes.data)
		is_own := bytes.data != nil && u64(own_offset) < bytes.length
		// Resizing depends on the type of the buffer.
		if !rz_buf_resize(buffer, end) {
			return -1
		}
		if is_own {
			data = bytes.data[own_offset:]
		}
	}
	if length == 0 {
		return 0
	}
	intrinsics.mem_copy(bytes.data[bytes.offset:], data, int(length))
	bytes.offset = end
	return i64(length)
}

bytes_get_size :: proc "c" (buffer: ^Buffer) -> u64 {
	return state(buffer).length
}

bytes_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	bytes := state(buffer)
	offset := buffer_seek_offset(bytes.offset, bytes.length, address, whence)
	if offset != -1 {
		bytes.offset = u64(offset)
	}
	return offset
}

bytes_get_whole_buf :: proc "c" (buffer: ^Buffer, size: ^u64) -> [^]u8 {
	bytes := state(buffer)
	if size != nil {
		size^ = bytes.length
	}
	return bytes.data
}

mmap_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	configuration := (^Mmap_Configuration)(user)
	mapped := (^Mmap_Buffer)(calloc(1, size_of(Mmap_Buffer)))
	if mapped == nil {
		return false
	}
	mapped.mapping = rz_file_mmap(configuration.path, configuration.perm, configuration.mode, 0)
	if mapped.mapping == nil {
		free(mapped)
		return false
	}
	mapped.data = mapped.mapping.data
	mapped.length = mapped.mapping.length
	mapped.io = configuration.io
	buffer.priv = mapped
	buffer.fd = mapped.mapping.fd
	// Writing to a read-only mapping would crash.
	buffer.readonly = configuration.perm & OPEN_WRITE_MASK == 0
	return true
}

mmap_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	mapped := (^Mmap_Buffer)(buffer.priv)
	rz_file_mmap_free(mapped.mapping)
	free(mapped)
	buffer.priv = nil
	return true
}

mmap_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	mapped := (^Mmap_Buffer)(buffer.priv)
	rz_file_mmap_resize(mapped.mapping, size)
	// The mapping can change on failure as well, and it is nil if the file is empty.
	mapped.data = mapped.mapping.data
	mapped.length = mapped.mapping.length
	buffer.fd = mapped.mapping.fd
	return mapped.length == size
}
