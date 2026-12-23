// SPDX-FileCopyrightText: 2009-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

Slice_Configuration :: struct {
	parent: ^Buffer,
	offset: u64,
	size:   u64,
}

@(private = "file")
Slice :: struct {
	parent: ^Buffer,
	cursor: u64,
	base:   u64,
	size:   u64,
}

// Writing is not supported.
@(rodata)
buffer_ref_methods := Buffer_Methods {
	init     = slice_init,
	fini     = slice_fini,
	read     = slice_read,
	get_size = slice_get_size,
	resize   = slice_resize,
	seek     = slice_seek,
}

@(private = "file")
state :: #force_inline proc "contextless" (buffer: ^Buffer) -> ^Slice {
	return (^Slice)(buffer.priv)
}

@(private = "file")
slice_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	configuration := (^Slice_Configuration)(user)
	slice := (^Slice)(calloc(1, size_of(Slice)))
	if slice == nil {
		return false
	}
	parent_size := rz_buf_size(configuration.parent)
	buffer.readonly = true
	slice.parent = rz_buf_ref(configuration.parent)
	slice.base = min(configuration.offset, parent_size)
	slice.size = min(parent_size - slice.base, configuration.size)
	buffer.priv = slice
	return true
}

@(private = "file")
slice_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	slice := state(buffer)
	rz_buf_free(slice.parent)
	free(slice)
	buffer.priv = nil
	return true
}

// The size is limited by the end of the parent.
@(private = "file")
slice_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	slice := state(buffer)
	parent_size := rz_buf_size(slice.parent)
	slice.size = min(parent_size - slice.base, size) if parent_size > slice.base else 0
	return true
}

@(private = "file")
slice_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	slice := state(buffer)
	if slice.size < slice.cursor {
		return -1
	}
	count := rz_buf_read_at(
		slice.parent,
		slice.base + slice.cursor,
		data,
		min(length, slice.size - slice.cursor),
	)
	if count > 0 {
		slice.cursor += u64(count)
	}
	return count
}

@(private = "file")
slice_get_size :: proc "c" (buffer: ^Buffer) -> u64 {
	return state(buffer).size
}

@(private = "file")
slice_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	slice := state(buffer)
	offset := buffer_seek_offset(slice.cursor, slice.size, address, whence)
	if offset != -1 {
		slice.cursor = u64(offset)
	}
	return offset
}
