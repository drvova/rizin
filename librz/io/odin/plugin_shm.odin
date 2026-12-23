// SPDX-FileCopyrightText: 2008-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Shared memory, "shm://name" or "shm://name/size".
package rz_io

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

HAVE_SHM_OPEN :: #config(HAVE_SHM_OPEN, true)

when ODIN_OS != .Linux || !HAVE_SHM_OPEN {
	#panic("shared memory was only ported for shm_open()")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "shm://"

@(private = "file")
CREATE_MODE :: posix.mode_t{.IRUSR, .IWUSR, .IRGRP, .IROTH}

@(private = "file")
Shared_Memory :: struct {
	file: posix.FD,
	size: u32,
	data: [^]u8,
}

// Returns the part of the memory at the offset of io with up to length bytes.
// Returns false behind the end of the memory.
@(private = "file")
memory_at_offset :: #force_inline proc "contextless" (
	io: ^Io,
	memory: ^Shared_Memory,
	length: c.size_t,
) -> (
	part: []u8,
	ok: bool,
) {
	if io.offset > u64(memory.size) {
		return nil, false
	}
	offset := int(io.offset)
	size := min(length, c.size_t(int(memory.size) - offset))
	return memory.data[offset:][:size], true
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	part, ok := memory_at_offset(io, (^Shared_Memory)(descriptor.data), length)
	if !ok {
		return -1
	}
	copy(data[:len(part)], part)
	return c.int(len(part))
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	part, ok := memory_at_offset(io, (^Shared_Memory)(descriptor.data), length)
	if !ok {
		return -1
	}
	copy(part, data[:len(part)])
	return c.int(len(part))
}

@(private = "file")
seek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return max(u64)
	}
	size := u64((^Shared_Memory)(descriptor.data).size)
	switch whence {
	case SEEK_SET:
		io.offset = offset
	case SEEK_CUR:
		io.offset = min(io.offset + offset, size)
	case SEEK_END:
		io.offset = size + offset
	}
	return io.offset
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	memory := (^Shared_Memory)(descriptor.data)
	posix.munmap(memory.data, c.size_t(memory.size))
	result := posix.close(memory.file)
	util.free(memory)
	descriptor.data = nil
	return c.int(result)
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

// Maps the whole object, or its first given_size bytes if that is not 0.
@(private = "file")
map_object :: proc "contextless" (path: cstring, id: c.int, given_size: u64, writable: bool) -> ^Shared_Memory {
	flags := posix.O_Flags{.CREAT}
	protection := posix.Prot_Flags{.READ}
	if writable {
		flags += {.RDWR}
		protection += {.WRITE}
	}
	file := posix.shm_open(path, flags, CREATE_MODE)
	if file == -1 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot connect to shared memory \"%s\" (0x%08x)\n",
			path,
			id,
		)
		return nil
	}
	status: posix.stat_t
	if posix.fstat(file, &status) != .OK {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot determine the size of shared memory \"%s\" (0x%08x)\n",
			path,
			id,
		)
		posix.close(file)
		return nil
	}
	// Access to the pages behind the end of the object would stop this process.
	size := u32(status.st_size)
	if given_size != 0 && given_size <= u64(status.st_size) {
		size = u32(given_size)
	}
	data := posix.mmap(nil, c.size_t(size), protection, {.SHARED}, file, 0)
	memory: ^Shared_Memory
	if data == posix.MAP_FAILED {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot mmap shared memory \"%s\"/%lu (0x%08x)\n",
			path,
			c.ulong(size),
			id,
		)
	} else {
		memory = (^Shared_Memory)(util.malloc(size_of(Shared_Memory)))
		if memory == nil {
			posix.munmap(data, c.size_t(size))
		}
	}
	if memory == nil {
		posix.close(file)
		return nil
	}
	memory^ = {file, size, ([^]u8)(data)}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Info,
		nil,
		"Connected to shared memory \"%s\" (0x%08x) size 0x%x\n",
		path,
		id,
		size,
	)
	return memory
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	name_uri := ([^]u8)(util.rz_str_dup(uri))
	if name_uri == nil {
		return nil
	}
	defer util.free(name_uri)
	name := name_uri[len(SCHEME):]
	size_text := split_text(name, '/')
	size := util.rz_num_math_ut64(nil, cstring(size_text)) if size_text != nil else 0
	path := util.rz_str_newf("/%s", name)
	if path == nil {
		return nil
	}
	defer util.free(rawptr(path))
	id := c.int(util.rz_str_djb2_hash(cstring(name)))
	memory := map_object(path, id, size, perm != 0)
	if memory == nil {
		return nil
	}
	// The URI of the descriptor does not have the size.
	descriptor := rz_io_desc_new(io, &rz_io_plugin_shm, cstring(name_uri), perm, memory)
	if descriptor == nil {
		posix.munmap(memory.data, c.size_t(memory.size))
		posix.close(memory.file)
		util.free(memory)
	}
	return descriptor
}

@(export)
rz_io_plugin_shm: Plugin = {
	name    = "shm",
	desc    = "Shared memory resources plugin",
	uris    = "shm://",
	license = "MIT",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = seek,
	write   = write,
}
