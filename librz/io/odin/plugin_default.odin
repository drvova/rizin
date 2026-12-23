// SPDX-FileCopyrightText: 2008-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Local files, which are mapped to memory if possible. "nocache://" bypasses
// the page cache.
package rz_io

import "core:c"
import "core:sys/linux"
import "core:sys/posix"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
}

@(private = "file")
SCHEME :: "file://"
@(private = "file")
SCHEME_NO_CACHE :: "nocache://"

// A name with "://" after more bytes than this is a file and not an URI.
@(private = "file")
SCHEME_LENGTH_MAX :: 10

@(private = "file")
File :: struct {
	path:   cstring,
	// Flags of open()
	perm:   c.int,
	buffer: ^util.Buffer,
}

@(private = "file")
without_scheme :: proc "contextless" (uri: cstring) -> cstring {
	return after_scheme(uri, SCHEME) if has_scheme(uri, SCHEME) else uri
}

@(private = "file")
can_open :: proc "contextless" (uri: cstring) -> bool {
	if !util.precondition(uri != nil && ([^]u8)(uri)[0] != 0) {
		return false
	}
	path := without_scheme(uri)
	if has_scheme(path, SCHEME_NO_CACHE) {
		return true
	}
	scheme_end := util.strstr(path, "://")
	return scheme_end == nil || uintptr(rawptr(scheme_end)) - uintptr(rawptr(path)) > SCHEME_LENGTH_MAX
}

@(private = "file")
disable_page_cache :: proc "contextless" (fd: posix.FD) {
	direct := transmute(c.int)linux.Open_Flags{.DIRECT}
	posix.fcntl(fd, .SETFL, posix.fcntl(fd, .GETFL) | direct)
}

@(private = "file")
file_free :: proc "contextless" (file: ^File) {
	util.free(rawptr(file.path))
	util.rz_buf_free(file.buffer)
	util.free(file)
}

@(private = "file")
file_open :: proc "contextless" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^File {
	file := (^File)(util.calloc(1, size_of(File)))
	if file == nil {
		return nil
	}
	path := without_scheme(uri)
	is_uncached := has_scheme(path, SCHEME_NO_CACHE)
	if is_uncached {
		path = after_scheme(path, SCHEME_NO_CACHE)
	}
	file.path = util.rz_str_dup(path)
	file.perm = util.rz_sys_open_perms(perm)
	if !is_uncached {
		file.buffer = util.rz_buf_new_mmap(file.path, file.perm, mode, io)
	}
	if file.buffer == nil {
		file.buffer = util.rz_buf_new_file(file.path, file.perm, mode)
		if file.buffer == nil {
			file_free(file)
			return nil
		}
		if is_uncached {
			disable_page_cache(posix.FD(file.buffer.fd))
		}
	}
	return file
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(can_open(uri))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !can_open(uri) {
		return nil
	}
	if !util.precondition(io != nil) {
		return nil
	}
	file := file_open(io, uri, perm, mode)
	if file == nil {
		return nil
	}
	descriptor := rz_io_desc_new(io, &rz_io_plugin_default, file.path, perm, file)
	if descriptor == nil {
		file_free(file)
		return nil
	}
	if descriptor.name == nil {
		descriptor.name = util.rz_str_dup(file.path)
	}
	return descriptor
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	file_free((^File)(descriptor.data))
	descriptor.data = nil
	return 0
}

// The debugger and other plugins still use io.offset as the current position.
@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if !util.precondition(io != nil && descriptor != nil && descriptor.data != nil) {
		return max(u64)
	}
	whence := whence
	switch whence {
	case SEEK_SET, SEEK_CUR, SEEK_END:
	case:
		util.warn_if_reached()
		whence = -1
	}
	position := util.rz_buf_seek((^File)(descriptor.data).buffer, i64(offset), whence)
	if position == -1 {
		return max(u64)
	}
	io.offset = u64(position)
	return io.offset
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil && data != nil) {
		return -1
	}
	return c.int(util.rz_buf_read((^File)(descriptor.data).buffer, data, u64(length)))
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(io != nil && descriptor != nil && descriptor.data != nil && data != nil) {
		return -1
	}
	return c.int(util.rz_buf_write((^File)(descriptor.data).buffer, data, u64(length)))
}

@(private = "file")
resize :: proc "c" (io: ^Io, descriptor: ^Descriptor, size: u64) -> c.bool {
	if !util.precondition(io != nil && descriptor != nil && descriptor.data != nil) {
		return false
	}
	file := (^File)(descriptor.data)
	// O_RDWR has the same value as PERM_W.
	return file.perm & PERM_W != 0 && util.rz_buf_resize(file.buffer, size)
}

@(private = "file")
is_blockdevice :: proc "c" (descriptor: ^Descriptor) -> c.bool {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return false
	}
	status: posix.stat_t
	return posix.stat((^File)(descriptor.data).path, &status) == .OK && c.bool(posix.S_ISBLK(status.st_mode))
}

@(private = "file")
get_buf :: proc "c" (descriptor: ^Descriptor, size: ^u64) -> [^]u8 {
	if !util.precondition(descriptor != nil && size != nil) {
		return nil
	}
	return util.rz_buf_data((^File)(descriptor.data).buffer, size)
}

@(export)
rz_io_plugin_default: Plugin = {
	name           = "default",
	desc           = "Open local files",
	license        = "LGPL3",
	uris           = "file://,nocache://",
	open           = open,
	close          = close,
	read           = read,
	check          = check,
	lseek          = lseek,
	write          = write,
	resize         = resize,
	is_blockdevice = is_blockdevice,
	get_buf        = get_buf,
}
