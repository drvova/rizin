// SPDX-FileCopyrightText: 2017-2020 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_io

import "core:c"
import util "rz:util/odin"

// The functions for descriptors, which look them up by their fd. An unknown one
// is handled like a nil descriptor unless there is a comment.

// Returns the fd or -1.
@(export)
rz_io_fd_open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> c.int {
	descriptor := rz_io_desc_open(io, uri, perm, mode)
	return descriptor.fd if descriptor != nil else -1
}

@(export)
rz_io_fd_close :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	return rz_io_desc_close(rz_io_desc_get(io, fd))
}

// Returns the number of bytes, or -1 for an unknown fd.
@(export)
rz_io_fd_read :: proc "c" (io: ^Io, fd: c.int, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && data != nil) {
		return -1
	}
	return rz_io_desc_read(rz_io_desc_get(io, fd), data, length)
}

// Returns the number of bytes, or -1 for an unknown fd.
@(export)
rz_io_fd_write :: proc "c" (io: ^Io, fd: c.int, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && data != nil) {
		return -1
	}
	descriptor := rz_io_desc_get(io, fd)
	return rz_io_desc_write(descriptor, data, length) if descriptor != nil else -1
}

@(export)
rz_io_fd_seek :: proc "c" (io: ^Io, fd: c.int, addr: u64, whence: c.int) -> u64 {
	if io == nil {
		return max(u64) - 1
	}
	return rz_io_desc_seek(rz_io_desc_get(io, fd), addr, whence)
}

@(export)
rz_io_fd_size :: proc "c" (io: ^Io, fd: c.int) -> u64 {
	return rz_io_desc_size(rz_io_desc_get(io, fd))
}

@(export)
rz_io_fd_get_buf :: proc "c" (io: ^Io, fd: c.int, size: ^u64) -> [^]u8 {
	if !util.precondition(io != nil && size != nil) {
		return nil
	}
	return rz_io_desc_get_buf(rz_io_desc_get(io, fd), size)
}

@(export)
rz_io_fd_resize :: proc "c" (io: ^Io, fd: c.int, size: u64) -> c.bool {
	return rz_io_desc_resize(rz_io_desc_get(io, fd), size)
}

@(export)
rz_io_fd_is_blockdevice :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	return rz_io_desc_is_blockdevice(rz_io_desc_get(io, fd))
}

@(export)
rz_io_fd_is_chardevice :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	return rz_io_desc_is_chardevice(rz_io_desc_get(io, fd))
}

// Returns the number of bytes, or 0 for an unknown fd.
@(export)
rz_io_fd_read_at :: proc "c" (io: ^Io, fd: c.int, addr: u64, data: [^]u8, length: c.size_t) -> c.int {
	if io == nil || data == nil || length == 0 {
		return 0
	}
	return rz_io_desc_read_at(rz_io_desc_get(io, fd), addr, data, length)
}

// Returns the number of bytes, or -1 for an unknown fd.
@(export)
rz_io_fd_write_at :: proc "c" (io: ^Io, fd: c.int, addr: u64, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && data != nil) {
		return 0
	}
	descriptor := rz_io_desc_get(io, fd)
	return rz_io_desc_write_at(descriptor, addr, data, length) if descriptor != nil else -1
}

@(export)
rz_io_fd_is_dbg :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	if !util.precondition(io != nil && io.files != nil) {
		return false
	}
	return rz_io_desc_is_dbg(rz_io_desc_get(io, fd))
}

@(export)
rz_io_fd_get_pid :: proc "c" (io: ^Io, fd: c.int) -> c.int {
	if io == nil || io.files == nil {
		return -2
	}
	return rz_io_desc_get_pid(rz_io_desc_get(io, fd))
}

@(export)
rz_io_fd_get_tid :: proc "c" (io: ^Io, fd: c.int) -> c.int {
	if !util.precondition(io != nil && io.files != nil) {
		return -2
	}
	return rz_io_desc_get_tid(rz_io_desc_get(io, fd))
}

@(export)
rz_io_fd_get_base :: proc "c" (io: ^Io, fd: c.int, base: ^u64) -> c.bool {
	if !util.precondition(io != nil && io.files != nil && base != nil) {
		return false
	}
	return rz_io_desc_get_base(rz_io_desc_get(io, fd), base)
}

// The name is only borrowed.
@(export)
rz_io_fd_get_name :: proc "c" (io: ^Io, fd: c.int) -> cstring {
	if !util.precondition(io != nil && io.files != nil) {
		return nil
	}
	descriptor := rz_io_desc_get(io, fd)
	return descriptor.name if descriptor != nil else nil
}

// Makes the descriptor the current one. An unknown fd does not change it.
@(export)
rz_io_use_fd :: proc "c" (io: ^Io, fd: c.int) -> c.bool {
	if !util.precondition(io != nil) {
		return false
	}
	if io.descriptor != nil && io.descriptor.fd == fd {
		return true
	}
	descriptor := rz_io_desc_get(io, fd)
	if descriptor == nil {
		return false
	}
	io.descriptor = descriptor
	return true
}

// Returns -1 if there is no current descriptor.
@(export)
rz_io_fd_get_current :: proc "c" (io: ^Io) -> c.int {
	if !util.precondition(io != nil) {
		return -1
	}
	return io.descriptor.fd if io.descriptor != nil else -1
}

// Returns -1 if there is none, like the following functions.
@(export)
rz_io_fd_get_next :: proc "c" (io: ^Io, fd: c.int) -> c.int {
	if !util.precondition(io != nil) {
		return -1
	}
	id := u32(fd)
	return c.int(id) if util.rz_id_storage_get_next(io.files, &id) else -1
}

@(export)
rz_io_fd_get_prev :: proc "c" (io: ^Io, fd: c.int) -> c.int {
	if !util.precondition(io != nil) {
		return -1
	}
	id := u32(fd)
	return c.int(id) if util.rz_id_storage_get_prev(io.files, &id) else -1
}

@(export)
rz_io_fd_get_highest :: proc "c" (io: ^Io) -> c.int {
	if !util.precondition(io != nil) {
		return -1
	}
	id: u32
	return c.int(id) if util.rz_id_storage_get_highest(io.files, &id) else -1
}

@(export)
rz_io_fd_get_lowest :: proc "c" (io: ^Io) -> c.int {
	if !util.precondition(io != nil) {
		return -1
	}
	id: u32
	return c.int(id) if util.rz_id_storage_get_lowest(io.files, &id) else -1
}
