// SPDX-FileCopyrightText: 2015-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Memory which only stores what was written, "sparse://512". The size is the
// number of zeros at its start.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "sparse://"

@(private = "file")
Data :: struct {
	buffer: ^util.Buffer,
	// Where to read and write, which only changes by seeking.
	offset: u64,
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
	data := (^Data)(util.calloc(1, size_of(Data)))
	if data == nil {
		return nil
	}
	text := after_scheme(uri, SCHEME)
	size := c.int(util.rz_num_math_ut64(nil, text))
	data.buffer = util.rz_buf_new_sparse(u8(io.overflow_byte))
	if data.buffer == nil {
		util.free(data)
		return nil
	}
	if size > 0 {
		zeros := ([^]u8)(util.calloc(1, c.size_t(size)))
		if zeros == nil {
			libc.fprintf(libc.stderr, "Cannot allocate (%s) %d byte(s)\n", text, size)
		} else {
			util.rz_buf_write_at(data.buffer, 0, zeros, u64(size))
			util.free(zeros)
		}
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_sparse, uri, perm, data)
	if descriptor == nil {
		util.rz_buf_free(data.buffer)
		util.free(data)
	}
	return descriptor
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	util.rz_buf_free((^Data)(descriptor.data).buffer)
	util.free(descriptor.data)
	descriptor.data = nil
	return 0
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if descriptor.data == nil {
		return offset
	}
	data := (^Data)(descriptor.data)
	data.offset = u64(util.rz_buf_seek(data.buffer, i64(offset), whence))
	return data.offset
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	file := (^Data)(descriptor.data)
	if c.int(util.rz_buf_read_at(file.buffer, file.offset, data, u64(length))) >= 0 {
		util.rz_buf_seek(file.buffer, i64(length), util.BUFFER_SEEK_CURRENT)
	}
	return c.int(length)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	file := (^Data)(descriptor.data)
	count := c.int(util.rz_buf_write_at(file.buffer, file.offset, data, u64(length)))
	if count >= 0 {
		util.rz_buf_seek(file.buffer, i64(count), util.BUFFER_SEEK_CURRENT)
	}
	return count
}

@(export)
rz_io_plugin_sparse: Plugin = {
	name    = "sparse",
	desc    = "Sparse buffer allocation plugin",
	uris    = SCHEME,
	license = "LGPL3",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = lseek,
	write   = write,
}
