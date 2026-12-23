// SPDX-FileCopyrightText: 2008-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Data which is downloaded when it is opened, "http://host/path",
// "tcp://host:port" or "tcp://:port", which waits for a connection. The data of a
// descriptor is a ^Memory.
package rz_io

import "core:c"
import "core:c/libc"
import socket "rz:socket/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	io_memory_close :: proc(descriptor: ^Descriptor) -> c.int ---
	io_memory_read :: proc(io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int ---
	io_memory_write :: proc(io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int ---
	io_memory_lseek :: proc(io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 ---
	rz_io_plugin_malloc: Plugin
}

@(private = "file")
SCHEME_HTTP :: "http://"
@(private = "file")
SCHEME_TCP :: "tcp://"

// Mirrors RZ_SOCKET_PROTO_TCP.
@(private = "file")
PROTOCOL_TCP :: 6

// Takes the ownership of data.
@(private = "file")
new_descriptor :: proc "contextless" (
	io: ^Io,
	plugin: ^Plugin,
	uri: cstring,
	perm: c.int,
	data: [^]u8,
	length: c.int,
) -> ^Descriptor {
	memory := (^Memory)(util.calloc(1, size_of(Memory)))
	if memory != nil {
		memory.buf = data
		memory.size = u32(length)
		if descriptor := rz_io_desc_new(io, plugin, uri, perm, memory); descriptor != nil {
			return descriptor
		}
	}
	util.free(data)
	util.free(memory)
	return nil
}

@(private = "file")
check_http :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME_HTTP))
}

@(private = "file")
open_http :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME_HTTP) {
		return nil
	}
	code, length: c.int
	data := socket.rz_socket_http_get(uri, &code, &length)
	if data == nil || length <= 0 {
		libc.fprintf(libc.stderr, "No HTTP response\n")
		util.free(data)
		return nil
	}
	return new_descriptor(io, &rz_io_plugin_malloc, uri, PERM_RW | perm, data, length)
}

@(private = "file")
receive_from_client :: proc "contextless" (port: cstring, length: ^c.int) -> [^]u8 {
	server := socket.rz_socket_new(false)
	defer socket.rz_socket_free(server)
	if !socket.rz_socket_listen(server, port, nil) {
		libc.fprintf(libc.stderr, "Cannot listen\n")
		return nil
	}
	client := socket.rz_socket_accept(server)
	if client == nil {
		return nil
	}
	defer socket.rz_socket_free(client)
	return socket.rz_socket_slurp(client, length)
}

@(private = "file")
receive_from_server :: proc "contextless" (address: cstring, length: ^c.int) -> [^]u8 {
	host := ([^]u8)(util.rz_str_dup(address))
	if host == nil {
		return nil
	}
	defer util.free(host)
	port := split_text(host, ':')
	if port == nil {
		libc.fprintf(libc.stderr, "Missing port.\n")
		return nil
	}
	server := socket.rz_socket_new(false)
	defer socket.rz_socket_free(server)
	if !socket.rz_socket_connect(server, cstring(host), cstring(port), PROTOCOL_TCP, 0) {
		return nil
	}
	return socket.rz_socket_slurp(server, length)
}

@(private = "file")
check_tcp :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME_TCP))
}

@(private = "file")
open_tcp :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME_TCP) {
		return nil
	}
	util.rz_sys_signal(libc.SIGINT, transmute(util.Signal_Handler)(libc.SIG_IGN))
	address := after_scheme(uri, SCHEME_TCP)
	length: c.int
	data: [^]u8
	if ([^]u8)(address)[0] == ':' {
		data = receive_from_client(after_scheme(address, ":"), &length)
	} else {
		data = receive_from_server(address, &length)
	}
	if data == nil || length <= 0 {
		libc.fprintf(libc.stderr, "No TCP segment\n")
		util.free(data)
		return nil
	}
	return new_descriptor(io, &rz_io_plugin_tcp, uri, perm, data, length)
}

@(export)
rz_io_plugin_http: Plugin = {
	name    = "http",
	desc    = "Make http get requests",
	uris    = "http://",
	license = "LGPL3",
	open    = open_http,
	close   = io_memory_close,
	read    = io_memory_read,
	check   = check_http,
	lseek   = io_memory_lseek,
	write   = io_memory_write,
}

@(export)
rz_io_plugin_tcp: Plugin = {
	name    = "tcp",
	desc    = "Load files via TCP (listen or connect)",
	uris    = "tcp://",
	license = "LGPL3",
	open    = open_tcp,
	close   = io_memory_close,
	read    = io_memory_read,
	check   = check_tcp,
	lseek   = io_memory_lseek,
	write   = io_memory_write,
}
