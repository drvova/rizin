// SPDX-FileCopyrightText: 2008-2017 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Memory with the given size, "malloc://512", or the given content,
// "hex://001122". The data of a descriptor is a ^Memory.
package rz_io

import "core:c"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	io_memory_close :: proc(descriptor: ^Descriptor) -> c.int ---
	io_memory_read :: proc(io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int ---
	io_memory_write :: proc(io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int ---
	io_memory_lseek :: proc(io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 ---
	io_memory_resize :: proc(io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool ---
}

@(private = "file")
SCHEME :: "malloc://"
@(private = "file")
SCHEME_HEX :: "hex://"

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME) || has_scheme(uri, SCHEME_HEX))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !check(io, uri, false) {
		return nil
	}
	memory := (^Memory)(util.calloc(1, size_of(Memory)))
	if memory == nil {
		return nil
	}
	if has_scheme(uri, SCHEME_HEX) {
		memory.buf = ([^]u8)(util.calloc(1, util.strlen(uri) + 1))
		if memory.buf == nil {
			util.free(memory)
			return nil
		}
		size := util.rz_hex_str2bin(([^]u8)(after_scheme(uri, SCHEME_HEX)), memory.buf)
		memory.size = u32(size)
		if size < 1 {
			util.free(memory.buf)
			memory.buf = nil
		}
	} else {
		text := after_scheme(uri, SCHEME)
		size := util.rz_num_math_ut64(nil, text)
		if size == 0 || size > u64(max(c.int)) {
			util.free(memory)
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate (%s) 0 bytes\n", text)
			return nil
		}
		memory.size = u32(size)
		memory.buf = ([^]u8)(util.calloc(1, c.size_t(size) + 1))
	}
	if memory.buf == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot allocate (%s) %u byte(s)\n", uri, memory.size)
		util.free(memory)
		return nil
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_malloc, uri, PERM_RW | perm, memory)
	if descriptor == nil {
		util.free(memory.buf)
		util.free(memory)
	}
	return descriptor
}

@(private = "file")
get_buf :: proc "c" (descriptor: ^Descriptor, size: ^u64) -> [^]u8 {
	if !util.precondition(descriptor != nil && size != nil) {
		return nil
	}
	memory := (^Memory)(descriptor.data)
	size^ = u64(memory.size)
	return memory.buf
}

@(export)
rz_io_plugin_malloc: Plugin = {
	name    = "malloc",
	desc    = "Memory allocation plugin",
	uris    = "malloc://,hex://",
	license = "LGPL3",
	open    = open,
	close   = io_memory_close,
	read    = io_memory_read,
	check   = check,
	lseek   = io_memory_lseek,
	write   = io_memory_write,
	resize  = io_memory_resize,
	get_buf = get_buf,
}
