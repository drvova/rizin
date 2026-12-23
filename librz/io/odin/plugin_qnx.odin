// SPDX-FileCopyrightText: 2010-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of a process that is debugged by a pdebug server of QNX,
// "qnx://host:port".
package rz_io

import "core:c"
import "core:c/libc"
import socket "rz:socket/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---

	// From subprojects/rzqnx
	qnxr_init :: proc(qnx: ^Qnx) -> c.int ---
	qnxr_cleanup :: proc(qnx: ^Qnx) -> c.int ---
	qnxr_connect :: proc(qnx: ^Qnx, host: cstring, port: c.int) -> c.int ---
	qnxr_disconnect :: proc(qnx: ^Qnx) -> c.int ---
	qnxr_read_memory :: proc(qnx: ^Qnx, addr: u64, data: [^]u8, length: u64) -> c.int ---
	qnxr_write_memory :: proc(qnx: ^Qnx, addr: u64, data: [^]u8, length: u64) -> c.int ---
}

@(private = "file")
SCHEME :: "qnx://"

// How many bytes a request transfers
@(private = "file")
PACKET_SIZE :: 500

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

// The debug plugin uses the data of a descriptor as ^Qnx.
@(private = "file")
free_connection :: proc "contextless" (qnx: ^Qnx) {
	qnxr_cleanup(qnx)
	socket.rz_socket_free((^socket.Socket)(qnx.socket))
	util.free(qnx)
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	host: [128]u8
	copy_text(host[:], after_scheme(uri, SCHEME))
	port := split_text(raw_data(&host), ':')
	if port == nil {
		libc.fprintf(libc.stderr, "Port not specified. Please use qnx://[host]:[port]\n")
		return nil
	}
	split_text(port, '/')

	qnx := (^Qnx)(util.calloc(1, size_of(Qnx)))
	if qnx == nil {
		return nil
	}
	if qnxr_init(qnx) < 0 {
		util.free(qnx)
		return nil
	}
	if qnxr_connect(qnx, cstring(raw_data(&host)), libc.atoi(cstring(port))) == 0 {
		if descriptor := rz_io_desc_new(io, &rz_io_plugin_qnx, uri, perm, qnx); descriptor != nil {
			return descriptor
		}
		qnxr_disconnect(qnx)
	} else {
		libc.fprintf(libc.stderr, "qnx.io.open: Cannot connect to host.\n")
	}
	free_connection(qnx)
	return nil
}

// Calls transfer for each part of the data. The server reports no errors for
// single parts.
@(private = "file")
transfer_all :: proc "contextless" (
	io: ^Io,
	descriptor: ^Descriptor,
	data: [^]u8,
	length: c.size_t,
	transfer: proc "c" (qnx: ^Qnx, addr: u64, data: [^]u8, length: u64) -> c.int,
) -> c.int {
	qnx := (^Qnx)(descriptor.data)
	size := int(c.int(length))
	if qnx == nil || size < 1 || io.offset == max(u64) {
		return -1
	}
	addr := io.offset
	for done := 0; done < size; done += PACKET_SIZE {
		transfer(qnx, addr + u64(done), data[done:], u64(min(size - done, PACKET_SIZE)))
	}
	return c.int(size)
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	util.memset(data, 0xff, length)
	return transfer_all(io, descriptor, data, length, qnxr_read_memory)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	return transfer_all(io, descriptor, data, length, qnxr_write_memory)
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	qnx := (^Qnx)(descriptor.data)
	qnxr_disconnect(qnx)
	free_connection(qnx)
	descriptor.data = nil
	return 0
}

@(private = "file")
system :: proc "c" (io: ^Io, descriptor: ^Descriptor, command: cstring) -> cstring {
	return nil
}

@(export)
rz_io_plugin_qnx: Plugin = {
	name    = "qnx",
	license = "LGPL3",
	desc    = "Attach to QNX pdebug instance",
	uris    = "qnx://",
	open    = open,
	close   = close,
	read    = read,
	write   = write,
	check   = check,
	lseek   = seek_process_memory,
	system  = system,
	isdbg   = true,
}
