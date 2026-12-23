// SPDX-FileCopyrightText: 2014-2017 LemonBoy <thatlemon@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The memory of a Windows machine whose kernel is debugged through a pipe,
// "winkd:///tmp/windbg.pipe", or the network, "winkd://host:port:key". The data
// of a descriptor is a ^Kd_Context, which the debug plugin uses too.
package rz_io

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// From subprojects/rzwinkd
@(private = "file")
Kd_Transport :: struct {}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---

	iob_net: Kd_Backend
	iob_pipe: Kd_Backend
	io_desc_new :: proc(backend: ^Kd_Backend, connection: rawptr) -> ^Kd_Transport ---
	// Takes the ownership of transport.
	winkd_kdctx_new :: proc(transport: ^Kd_Transport) -> ^Kd_Context ---
	winkd_kdctx_free :: proc(kd: ^^Kd_Context) ---
	winkd_get_target :: proc(windows: ^Windows_Context) -> u32 ---
	winkd_read_at :: proc(kd: ^Kd_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	winkd_write_at :: proc(kd: ^Kd_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	winkd_read_at_phys :: proc(kd: ^Kd_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	winkd_write_at_phys :: proc(kd: ^Kd_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	winkd_read_at_uva :: proc(windows: ^Windows_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	winkd_write_at_uva :: proc(windows: ^Windows_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
}

@(private = "file")
SCHEME :: "winkd://"

// The user of the access procedures. It belongs to the context.
@(private = "file")
Access :: struct {
	descriptor: ^Descriptor,
}

@(private = "file")
user_context :: #force_inline proc "contextless" (user: rawptr) -> ^Kd_Context {
	return (^Kd_Context)((^Access)(user).descriptor.data)
}

@(private = "file")
read_physical :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return winkd_read_at_phys(user_context(user), addr, data, length)
}

@(private = "file")
write_physical :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return winkd_write_at_phys(user_context(user), addr, data, length)
}

@(private = "file")
read_kernel_virtual :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int {
	return winkd_read_at(user_context(user), addr, data, length)
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

@(private = "file")
connect :: proc "contextless" (path: cstring) -> ^Kd_Context {
	backend := &iob_net if libc.strchr(path, ':') != nil else &iob_pipe
	connection := backend.open(path)
	if connection == nil {
		libc.fprintf(libc.stderr, "Error: Could not open the %s\n", backend.name)
		return nil
	}
	libc.fprintf(libc.stderr, "Opened %s %s with fd %p\n", backend.name, path, connection)
	transport := io_desc_new(backend, connection)
	if transport == nil {
		libc.fprintf(libc.stderr, "Error: Could not create io_desc_t\n")
		backend.close(connection)
		return nil
	}
	kd := winkd_kdctx_new(transport)
	if kd == nil {
		libc.fprintf(libc.stderr, "Failed to initialize winkd context\n")
		backend.close(connection)
		util.free(transport)
	}
	return kd
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	kd := connect(after_scheme(uri, SCHEME))
	if kd == nil {
		return nil
	}
	access := (^Access)(util.calloc(1, size_of(Access)))
	if access != nil {
		access.descriptor = rz_io_desc_new(io, &rz_io_plugin_winkd, uri, perm, kd)
	}
	if access == nil || access.descriptor == nil {
		util.free(access)
		winkd_kdctx_free(&kd)
		return nil
	}
	kd.windows.read_physical = read_physical
	kd.windows.write_physical = write_physical
	kd.windows.read_kernel_virtual = read_kernel_virtual
	kd.windows.user = access
	return access.descriptor
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil {
		return -1
	}
	kd := (^Kd_Context)(descriptor.data)
	// Without a process it is the memory of the kernel.
	if winkd_get_target(&kd.windows) != 0 {
		return winkd_read_at_uva(&kd.windows, io.offset, data, c.int(length))
	}
	return winkd_read_at(kd, io.offset, data, c.int(length))
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil {
		return -1
	}
	kd := (^Kd_Context)(descriptor.data)
	if winkd_get_target(&kd.windows) != 0 {
		return winkd_write_at_uva(&kd.windows, io.offset, data, c.int(length))
	}
	return winkd_write_at(kd, io.offset, data, c.int(length))
}

@(private = "file")
seek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if whence < SEEK_SET || whence > SEEK_END {
		return offset
	}
	return seek_memory(io, offset, whence, max(u64))
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor.data == nil {
		return -1
	}
	winkd_kdctx_free((^^Kd_Context)(&descriptor.data))
	return 0
}

@(export)
rz_io_plugin_winkd: Plugin = {
	name    = "winkd",
	desc    = "Attach to a KD debugger",
	uris    = "winkd://",
	license = "LGPL3",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = seek,
	write   = write,
	isdbg   = true,
}
