// SPDX-FileCopyrightText: 2017 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Zeros which ignore writes, "null://512".
package rz_io

import "core:c"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "null://"

@(private = "file")
Data :: struct {
	size:   u64,
	// Never larger than size.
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
	text := after_scheme(uri, SCHEME)
	if util.strlen(text) == 0 {
		return nil
	}
	data := (^Data)(util.calloc(1, size_of(Data)))
	if data == nil {
		return nil
	}
	data.size = util.rz_num_math_ut64(nil, text)
	descriptor := rz_io_desc_new(io, &rz_io_plugin_null, uri, perm, data)
	if descriptor == nil {
		util.free(data)
	}
	return descriptor
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	util.free(descriptor.data)
	descriptor.data = nil
	return 0
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if descriptor == nil || descriptor.data == nil {
		return offset
	}
	data := (^Data)(descriptor.data)
	switch whence {
	case SEEK_SET:
		data.offset = min(offset, data.size)
	case SEEK_CUR:
		data.offset = min(data.offset + offset, data.size)
	case SEEK_END:
		data.offset = data.size
	case:
		return offset
	}
	return data.offset
}

// Returns how many of the next length bytes exist and skips them.
@(private = "file")
advance :: proc "contextless" (data: ^Data, length: c.size_t) -> u64 {
	count := min(u64(length), data.size - data.offset)
	data.offset += count
	return count
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || data == nil {
		return -1
	}
	count := advance((^Data)(descriptor.data), length)
	util.memset(data, 0, c.size_t(count))
	return c.int(count)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || data == nil {
		return -1
	}
	return c.int(advance((^Data)(descriptor.data), length))
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	if descriptor == nil || descriptor.data == nil {
		return false
	}
	data := (^Data)(descriptor.data)
	data.size = size
	data.offset = min(data.offset, size)
	return true
}

@(export)
rz_io_plugin_null: Plugin = {
	name    = "null",
	desc    = "Null plugin",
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
