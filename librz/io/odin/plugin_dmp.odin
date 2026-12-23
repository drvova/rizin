// SPDX-FileCopyrightText: 2022 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// A dump file of Windows, "dmp://file". The debug plugin changes the descriptor
// so that it accesses the memory in the dump instead of the file.
package rz_io

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	rz_io_desc_free :: proc(descriptor: ^Descriptor) ---
	rz_io_desc_seek :: proc(descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 ---
	rz_io_desc_read_at :: proc(descriptor: ^Descriptor, addr: u64, data: [^]u8, length: c.size_t) -> c.int ---
	rz_io_desc_write_at :: proc(descriptor: ^Descriptor, addr: u64, data: [^]u8, length: c.size_t) -> c.int ---
	rz_io_nread_at :: proc(io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.int ---
	rz_io_write_at :: proc(io: ^Io, addr: u64, data: [^]u8, length: c.size_t) -> c.bool ---
	rz_io_plugin_resolve :: proc(io: ^Io, uri: cstring, many: c.bool) -> ^Plugin ---

	// From subprojects/rzwinkd
	winkd_read_at_uva :: proc(windows: ^Windows_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
	winkd_write_at_uva :: proc(windows: ^Windows_Context, addr: u64, data: [^]u8, length: c.int) -> c.int ---
}

@(private = "file")
SCHEME :: "dmp://"

// The user of the access procedures. It belongs to the context.
@(private = "file")
Access :: struct {
	io:         ^Io,
	descriptor: ^Descriptor,
}

// The bytes of the file are mapped to their physical addresses.
@(private = "file")
read_physical :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int {
	access := (^Access)(user)
	dump := (^Dump_Context)(access.descriptor.data)
	target, va := dump.target, access.io.va
	dump.target = DUMP_TARGET_BACKEND
	access.io.va = 1
	size := rz_io_nread_at(access.io, addr, data, c.size_t(length))
	access.io.va = va
	dump.target = target
	return size
}

@(private = "file")
write_physical :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int {
	access := (^Access)(user)
	dump := (^Dump_Context)(access.descriptor.data)
	target, va := dump.target, access.io.va
	dump.target = DUMP_TARGET_BACKEND
	access.io.va = 1
	ok := rz_io_write_at(access.io, addr, data, c.size_t(length))
	access.io.va = va
	dump.target = target
	return length if ok else 0
}

@(private = "file")
read_kernel_virtual :: proc "c" (user: rawptr, addr: u64, data: [^]u8, length: c.int) -> c.int {
	access := (^Access)(user)
	dump := (^Dump_Context)(access.descriptor.data)
	if dump.type == DUMP_TYPE_TRIAGE {
		// These dumps contain no physical memory, their maps are for virtual one.
		va := access.io.va
		access.io.va = 1
		size := rz_io_nread_at(access.io, addr, data, c.size_t(length))
		access.io.va = va
		return size
	}
	target := dump.target
	dump.target = DUMP_TARGET_KERNEL
	size := rz_io_desc_read_at(access.descriptor, addr, data, c.size_t(length))
	dump.target = target
	return size
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, SCHEME))
}

// The backend is not in the list of the open files, so rz_io_desc_close() can't
// free it.
@(private = "file")
close_backend :: proc "contextless" (backend: ^Descriptor) {
	if backend.plugin != nil && backend.plugin.close != nil {
		backend.plugin.close(backend)
	}
	rz_io_desc_free(backend)
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !has_scheme(uri, SCHEME) {
		return nil
	}
	backend_uri := after_scheme(uri, SCHEME)
	plugin := rz_io_plugin_resolve(io, backend_uri, false)
	if plugin == nil || plugin.open == nil {
		return nil
	}
	dump := (^Dump_Context)(util.calloc(1, size_of(Dump_Context)))
	if dump == nil {
		return nil
	}
	util.rz_vector_init(&dump.processor_blocks, size_of(u64), nil, nil)
	dump.backend = plugin.open(io, backend_uri, perm, mode)
	if dump.backend == nil {
		util.free(dump)
		return nil
	}
	dump.target = DUMP_TARGET_BACKEND
	dump.windows.read_physical = read_physical
	dump.windows.write_physical = write_physical
	dump.windows.read_kernel_virtual = read_kernel_virtual
	access := (^Access)(util.calloc(1, size_of(Access)))
	if access != nil {
		access.io = io
		access.descriptor = rz_io_desc_new(io, &rz_io_plugin_dmp, uri, perm, dump)
	}
	if access == nil || access.descriptor == nil {
		close_backend(dump.backend)
		util.free(access)
		util.free(dump)
		return nil
	}
	access.descriptor.name = util.rz_str_dup(backend_uri)
	dump.windows.user = access
	return access.descriptor
}

// Accesses the memory of the target process or the kernel. target is only the
// kernel during the access.
@(private = "file")
access_virtual :: proc "contextless" (
	dump: ^Dump_Context,
	addr: u64,
	data: [^]u8,
	length: c.size_t,
	access: proc "c" (windows: ^Windows_Context, addr: u64, data: [^]u8, length: c.int) -> c.int,
) -> c.int {
	process := dump.windows.target
	if dump.target == DUMP_TARGET_KERNEL {
		dump.windows.target = {
			directory_table = dump.kernel_directory_table,
		}
	}
	size := access(&dump.windows, addr, data, c.int(length))
	dump.windows.target = process
	return size
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil {
		return -1
	}
	dump := (^Dump_Context)(descriptor.data)
	switch dump.target {
	case DUMP_TARGET_BACKEND:
		return rz_io_desc_read_at(dump.backend, io.offset, data, length)
	case DUMP_TARGET_PHYSICAL:
		return read_physical(dump.windows.user, io.offset, data, c.int(length))
	}
	return access_virtual(dump, io.offset, data, length, winkd_read_at_uva)
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil {
		return -1
	}
	dump := (^Dump_Context)(descriptor.data)
	switch dump.target {
	case DUMP_TARGET_BACKEND:
		return rz_io_desc_write_at(dump.backend, io.offset, data, length)
	case DUMP_TARGET_PHYSICAL:
		return write_physical(dump.windows.user, io.offset, data, c.int(length))
	}
	return access_virtual(dump, io.offset, data, length, winkd_write_at_uva)
}

@(private = "file")
seek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	dump := (^Dump_Context)(descriptor.data)
	if dump.target == DUMP_TARGET_BACKEND {
		// read() and write() use the offset of io, but not every backend sets it.
		backend_offset := rz_io_desc_seek(dump.backend, offset, whence)
		if backend_offset != max(u64) {
			io.offset = backend_offset
		}
		return backend_offset
	}
	if whence < SEEK_SET || whence > SEEK_END {
		return offset
	}
	return seek_memory(io, offset, whence, max(u64) - offset)
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	dump := (^Dump_Context)(descriptor.data)
	if dump == nil {
		return -1
	}
	close_backend(dump.backend)
	util.free(dump.windows.user)
	util.free(dump.windows.profile)
	util.rz_vector_fini(&dump.processor_blocks)
	util.free(dump.thread_context)
	util.free(dump)
	descriptor.data = nil
	return 0
}

@(export)
rz_io_plugin_dmp: Plugin = {
	name    = "dmp",
	desc    = "Debug a Windows DMP file",
	uris    = "dmp://",
	license = "LGPL3",
	open    = open,
	close   = close,
	read    = read,
	check   = check,
	lseek   = seek,
	write   = write,
}
