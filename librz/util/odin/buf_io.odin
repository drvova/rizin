// SPDX-FileCopyrightText: 2009-2020 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(default_calling_convention = "c", private = "file")
foreign _ {
	rz_sys_open :: proc(path: cstring, perm, mode: c.int) -> c.int ---
	rz_sys_truncate_fd :: proc(fd: c.int, length: u64) -> c.int ---
}

// Access to file descriptors, whose names and types depend on the C library.
when ODIN_OS == .Windows {
	@(default_calling_convention = "c", private = "file")
	foreign _ {
		_read :: proc(fd: c.int, data: rawptr, length: c.uint) -> c.int ---
		_write :: proc(fd: c.int, data: rawptr, length: c.uint) -> c.int ---
		_lseeki64 :: proc(fd: c.int, offset: i64, whence: c.int) -> i64 ---
		_close :: proc(fd: c.int) -> c.int ---
	}

	@(private = "file")
	fd_read :: proc "contextless" (fd: c.int, data: [^]u8, length: u64) -> i64 {
		return i64(_read(fd, data, c.uint(min(length, u64(max(c.int))))))
	}

	@(private = "file")
	fd_write :: proc "contextless" (fd: c.int, data: [^]u8, length: u64) -> i64 {
		return i64(_write(fd, data, c.uint(min(length, u64(max(c.int))))))
	}

	@(private = "file")
	fd_seek :: proc "contextless" (fd: c.int, offset: i64, whence: c.int) -> i64 {
		return _lseeki64(fd, offset, whence)
	}

	@(private = "file")
	fd_close :: proc "contextless" (fd: c.int) {
		_close(fd)
	}
} else {
	// Offsets always have 64 bits, like with _FILE_OFFSET_BITS in rz_types.h.
	@(private = "file")
	LSEEK :: "lseek64" when ODIN_OS == .Linux && size_of(rawptr) == 4 else "lseek"

	@(default_calling_convention = "c", private = "file")
	foreign _ {
		read :: proc(fd: c.int, data: rawptr, length: c.size_t) -> int ---
		write :: proc(fd: c.int, data: rawptr, length: c.size_t) -> int ---
		close :: proc(fd: c.int) -> c.int ---
		@(link_name = LSEEK)
		lseek :: proc(fd: c.int, offset: i64, whence: c.int) -> i64 ---
	}

	@(private = "file")
	fd_read :: proc "contextless" (fd: c.int, data: [^]u8, length: u64) -> i64 {
		return i64(read(fd, data, c.size_t(length)))
	}

	@(private = "file")
	fd_write :: proc "contextless" (fd: c.int, data: [^]u8, length: u64) -> i64 {
		return i64(write(fd, data, c.size_t(length)))
	}

	@(private = "file")
	fd_seek :: proc "contextless" (fd: c.int, offset: i64, whence: c.int) -> i64 {
		return lseek(fd, offset, whence)
	}

	@(private = "file")
	fd_close :: proc "contextless" (fd: c.int) {
		close(fd)
	}
}

// The members of RzIO in rz_io.h which are used here.
Io :: struct {
	descriptor:    rawptr,
	offset:        u64,
	bits:          c.int,
	va:            c.int,
	// Whether reads of unmapped areas yield overflow_byte instead of failing.
	ff:            c.int,
	overflow_byte: c.int,
}

// The members of RzIOBind up to the last one which is used here.
Io_Bind :: struct {
	init:           c.int,
	io:             ^Io,
	fd_get_current: rawptr,
	desc_use:       rawptr,
	desc_get:       rawptr,
	desc_size:      rawptr,
	open:           rawptr,
	open_at:        rawptr,
	close:          rawptr,
	read_at:        proc "c" (io: ^Io, address: u64, data: [^]u8, length: c.size_t) -> c.bool,
	nread_at:       rawptr,
	write_at:       proc "c" (io: ^Io, address: u64, data: [^]u8, length: c.size_t) -> c.bool,
	system:         rawptr,
	fd_open:        rawptr,
	fd_close:       rawptr,
	fd_seek:        proc "c" (io: ^Io, fd: c.int, address: u64, whence: c.int) -> u64,
	fd_size:        proc "c" (io: ^Io, fd: c.int) -> u64,
	fd_resize:      proc "c" (io: ^Io, fd: c.int, size: u64) -> c.bool,
	fd_read:        proc "c" (io: ^Io, fd: c.int, data: [^]u8, length: c.size_t) -> c.int,
	fd_write:       proc "c" (io: ^Io, fd: c.int, data: [^]u8, length: c.size_t) -> c.int,
	fd_read_at:     rawptr,
	fd_write_at:    rawptr,
	fd_is_dbg:      rawptr,
	fd_get_name:    rawptr,
	fd_get_map:     rawptr,
	fd_remap:       rawptr,
	fd_getbuf:      proc "c" (io: ^Io, fd: c.int, size: ^u64) -> [^]u8,
}

// test_rz_buf_layout checks the C side of the same layouts.
#assert(offset_of(Io, ff) == offset_of(Io, offset) + 16)
#assert(offset_of(Io, overflow_byte) == offset_of(Io, offset) + 20)
#assert(offset_of(Io_Bind, io) == size_of(rawptr))
#assert(offset_of(Io_Bind, read_at) == 9 * size_of(rawptr))
#assert(offset_of(Io_Bind, write_at) == 11 * size_of(rawptr))
#assert(offset_of(Io_Bind, fd_seek) == 15 * size_of(rawptr))
#assert(offset_of(Io_Bind, fd_write) == 19 * size_of(rawptr))
#assert(offset_of(Io_Bind, fd_getbuf) == 26 * size_of(rawptr))

File_Configuration :: struct {
	path:       cstring,
	perm, mode: c.int,
}

@(private = "file")
File_Buffer :: struct {
	fd: c.int,
}

// Also the configuration of a buffer of the type Io_Fd.
Io_Fd_Buffer :: struct {
	io_bind: ^Io_Bind,
	fd:      c.int,
}

Io_Buffer :: struct {
	io_bind: ^Io_Bind,
	offset:  u64,
}

@(rodata)
buffer_file_methods := Buffer_Methods {
	init     = file_init,
	fini     = file_fini,
	read     = file_read,
	write    = file_write,
	get_size = file_get_size,
	resize   = file_resize,
	seek     = file_seek,
}

@(rodata)
buffer_io_fd_methods := Buffer_Methods {
	init          = io_fd_init,
	fini          = io_fini,
	read          = io_fd_read,
	write         = io_fd_write,
	get_size      = io_fd_get_size,
	resize        = io_fd_resize,
	seek          = io_fd_seek,
	get_whole_buf = io_fd_get_whole_buf,
}

// The address space has no size.
@(rodata)
buffer_io_methods := Buffer_Methods {
	init  = io_init,
	fini  = io_fini,
	read  = io_read,
	write = io_write,
	seek  = io_seek,
}

@(private = "file")
file_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	configuration := (^File_Configuration)(user)
	file := (^File_Buffer)(calloc(1, size_of(File_Buffer)))
	if file == nil {
		return false
	}
	file.fd = rz_sys_open(configuration.path, configuration.perm, configuration.mode)
	if file.fd == -1 {
		free(file)
		return false
	}
	buffer.priv = file
	buffer.fd = file.fd
	return true
}

@(private = "file")
file_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	fd_close((^File_Buffer)(buffer.priv).fd)
	free(buffer.priv)
	buffer.priv = nil
	return true
}

// BUFFER_SEEK_* have the same values as SEEK_*.
@(private = "file")
file_get_size :: proc "c" (buffer: ^Buffer) -> u64 {
	fd := (^File_Buffer)(buffer.priv).fd
	position := fd_seek(fd, 0, BUFFER_SEEK_CURRENT)
	size := fd_seek(fd, 0, BUFFER_SEEK_END)
	if position >= 0 {
		fd_seek(fd, position, BUFFER_SEEK_SET)
	}
	return u64(size)
}

@(private = "file")
file_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	return fd_read((^File_Buffer)(buffer.priv).fd, data, length)
}

@(private = "file")
file_write :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	return fd_write((^File_Buffer)(buffer.priv).fd, data, length)
}

@(private = "file")
file_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	return fd_seek((^File_Buffer)(buffer.priv).fd, address, whence)
}

@(private = "file")
file_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	return rz_sys_truncate_fd((^File_Buffer)(buffer.priv).fd, size) >= 0
}

@(private = "file")
io_fini :: proc "c" (buffer: ^Buffer) -> c.bool {
	free(buffer.priv)
	buffer.priv = nil
	return true
}

@(private = "file")
io_fd_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	state := (^Io_Fd_Buffer)(malloc(size_of(Io_Fd_Buffer)))
	if state == nil {
		return false
	}
	state^ = (^Io_Fd_Buffer)(user)^
	buffer.priv = state
	buffer.fd = state.fd
	return true
}

@(private = "file")
io_fd_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	state := (^Io_Fd_Buffer)(buffer.priv)
	whence := whence
	if whence < BUFFER_SEEK_SET || whence > BUFFER_SEEK_END {
		buffer_warn_reached()
		whence = BUFFER_SEEK_SET
	}
	// RZ_IO_SEEK_* have the same values as BUFFER_SEEK_*.
	return i64(state.io_bind.fd_seek(state.io_bind.io, state.fd, u64(address), whence))
}

@(private = "file")
io_fd_get_size :: proc "c" (buffer: ^Buffer) -> u64 {
	state := (^Io_Fd_Buffer)(buffer.priv)
	return state.io_bind.fd_size(state.io_bind.io, state.fd)
}

@(private = "file")
io_fd_resize :: proc "c" (buffer: ^Buffer, size: u64) -> c.bool {
	state := (^Io_Fd_Buffer)(buffer.priv)
	return state.io_bind.fd_resize(state.io_bind.io, state.fd, size)
}

@(private = "file")
io_fd_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	state := (^Io_Fd_Buffer)(buffer.priv)
	return i64(state.io_bind.fd_read(state.io_bind.io, state.fd, data, c.size_t(length)))
}

@(private = "file")
io_fd_write :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	state := (^Io_Fd_Buffer)(buffer.priv)
	return i64(state.io_bind.fd_write(state.io_bind.io, state.fd, data, c.size_t(length)))
}

@(private = "file")
io_fd_get_whole_buf :: proc "c" (buffer: ^Buffer, size: ^u64) -> [^]u8 {
	state := (^Io_Fd_Buffer)(buffer.priv)
	return state.io_bind.fd_getbuf(state.io_bind.io, state.fd, size)
}

@(private = "file")
io_init :: proc "c" (buffer: ^Buffer, user: rawptr) -> c.bool {
	if !precondition(user != nil) {
		return false
	}
	state := (^Io_Buffer)(malloc(size_of(Io_Buffer)))
	if state == nil {
		return false
	}
	state^ = {io_bind = (^Io_Bind)(user)}
	buffer.priv = state
	return true
}

@(private = "file")
io_seek :: proc "c" (buffer: ^Buffer, address: i64, whence: c.int) -> i64 {
	state := (^Io_Buffer)(buffer.priv)
	offset := buffer_seek_offset(state.offset, 0, address, whence)
	if offset != -1 {
		state.offset = u64(offset)
	}
	return offset
}

// Reading and writing do not move the cursor, which the Hexagon plugin depends
// on. At most max(c.int) bytes are read or written at once.
@(private = "file")
io_read :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	state := (^Io_Buffer)(buffer.priv)
	count := min(length, u64(max(c.int)))
	if !state.io_bind.read_at(state.io_bind.io, state.offset, data, c.size_t(count)) {
		return -1
	}
	return i64(count)
}

@(private = "file")
io_write :: proc "c" (buffer: ^Buffer, data: [^]u8, length: u64) -> i64 {
	state := (^Io_Buffer)(buffer.priv)
	count := min(length, u64(max(c.int)))
	if !state.io_bind.write_at(state.io_bind.io, state.offset, data, c.size_t(count)) {
		return -1
	}
	return i64(count)
}
