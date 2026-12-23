// SPDX-FileCopyrightText: 2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// File descriptors of the process, "fd://3".
package rz_io

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "fd://"

@(private = "file")
Data :: struct {
	// Belongs to the user, close() does not close it.
	fd: posix.FD,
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
	fd := c.int(util.rz_num_math_ut64(nil, after_scheme(uri, SCHEME)))
	if fd < 0 {
		libc.fprintf(libc.stderr, "Invalid filedescriptor.\n")
		return nil
	}
	data := (^Data)(util.calloc(1, size_of(Data)))
	if data == nil {
		return nil
	}
	data.fd = posix.FD(fd)
	descriptor := rz_io_desc_new(io, &rz_io_plugin_fd, uri, PERM_RW | perm, data)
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
	data := (^Data)(descriptor.data)
	if data == nil {
		return 0
	}
	return u64(posix.lseek(data.fd, posix.off_t(offset), posix.Whence(whence)))
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	file := (^Data)(descriptor.data)
	if file == nil {
		return -1
	}
	// Lets the user interrupt a read which waits for data.
	util.rz_interrupt_break_push(io.interrupt, nil, nil)
	count := posix.read(file.fd, data, length)
	util.rz_interrupt_break_pop(io.interrupt)
	return c.int(count)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	file := (^Data)(descriptor.data)
	if file == nil {
		return -1
	}
	return c.int(posix.write(file.fd, data, length))
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	data := (^Data)(descriptor.data)
	return data != nil && posix.ftruncate(data.fd, posix.off_t(size)) == .OK
}

@(export)
rz_io_plugin_fd: Plugin = {
	name    = "fd",
	desc    = "Local process filedescriptor IO",
	uris    = SCHEME,
	license = "MIT",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = lseek,
	write   = write,
	resize  = resize,
}
