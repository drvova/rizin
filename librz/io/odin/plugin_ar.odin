// SPDX-FileCopyrightText: 2017 xarkes <antide.petit@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Files in ar archives, like "ar://libfoo.a//bar.o".
package rz_io

import "core:c"
import util "rz:util/odin"

@(default_calling_convention = "c", private = "file")
foreign {
	rz_io_desc_new :: proc(io: ^Io, plugin: ^Plugin, uri: cstring, perm: c.int, data: rawptr) -> ^Descriptor ---
	rz_io_desc_free :: proc(descriptor: ^Descriptor) ---
}

@(private = "file")
Data :: struct {
	member: ^Archive_Member,
	// Not larger than the size of the member.
	offset: u64,
}

// Takes the ownership of member.
@(private = "file")
descriptor_new :: proc "contextless" (
	io: ^Io,
	uri: cstring,
	perm: c.int,
	member: ^Archive_Member,
) -> ^Descriptor {
	data := (^Data)(util.calloc(1, size_of(Data)))
	descriptor := rz_io_desc_new(io, &rz_io_plugin_ar, uri, perm, data) if data != nil else nil
	if descriptor == nil {
		util.free(data)
		ar_close(member)
		return nil
	}
	data.member = member
	descriptor.name = util.rz_str_dup(member.name)
	return descriptor
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(has_scheme(uri, "ar://") || has_scheme(uri, "lib://"))
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	if !util.precondition(io != nil && uri != nil) {
		return nil
	}
	copied := util.rz_str_dup(uri)
	if copied == nil {
		return nil
	}
	defer util.free(rawptr(copied))
	scheme_end := util.strstr(copied, "://")
	if scheme_end == nil {
		return nil
	}
	archive := after_scheme(scheme_end, "://")
	separator := util.strstr(archive, "//")
	if separator == nil {
		return nil
	}
	([^]u8)(separator)[0] = 0
	filename := after_scheme(separator, "//")

	member := ar_open_file(archive, util.rz_sys_open_perms(perm), filename)
	if member == nil {
		return nil
	}
	return descriptor_new(io, filename, perm, member)
}

@(private = "file")
open_many :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^util.List {
	scheme_end := util.strstr(uri, "://")
	if scheme_end == nil {
		return nil
	}
	members := ar_open_all(after_scheme(scheme_end, "://"), util.rz_sys_open_perms(perm))
	if members == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "ar: cannot open all .o files in '%s'\n", uri)
		return nil
	}
	defer util.rz_list_free(members)
	descriptors := util.rz_list_new()
	if descriptors == nil {
		return nil
	}
	for node := members.head; node != nil; node = node.next {
		member := (^Archive_Member)(node.val)
		member_uri := util.rz_str_newf("%s//%s", uri, member.name)
		descriptor := descriptor_new(io, member_uri, perm, member)
		// Now the descriptor owns it.
		node.val = nil
		util.free(rawptr(member_uri))
		if descriptor != nil && util.rz_list_append(descriptors, descriptor) == nil {
			close(descriptor)
			rz_io_desc_free(descriptor)
		}
	}
	return descriptors
}

@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	if descriptor == nil || descriptor.data == nil {
		return -1
	}
	ar_close((^Data)(descriptor.data).member)
	util.free(descriptor.data)
	descriptor.data = nil
	return 0
}

@(private = "file")
lseek :: proc "c" (io: ^Io, descriptor: ^Descriptor, offset: u64, whence: c.int) -> u64 {
	if !util.precondition(io != nil && descriptor != nil && descriptor.data != nil) {
		return max(u64)
	}
	data := (^Data)(descriptor.data)
	size := data.member.end - data.member.start
	switch whence {
	case SEEK_SET:
		data.offset = min(size, offset)
	case SEEK_CUR:
		data.offset = min(size, data.offset + offset)
	case SEEK_END:
		data.offset = size
	case:
		return max(u64)
	}
	io.offset = data.offset
	return data.offset
}

@(private = "file")
read :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || data == nil {
		return -1
	}
	file := (^Data)(descriptor.data)
	count := ar_read_at(file.member, file.offset, data, c.int(min(length, c.size_t(max(c.int)))))
	if count > 0 {
		file.offset += u64(count)
	}
	return count
}

@(private = "file")
write :: proc "c" (io: ^Io, descriptor: ^Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if descriptor == nil || descriptor.data == nil || data == nil {
		return -1
	}
	file := (^Data)(descriptor.data)
	count := ar_write_at(file.member, file.offset, data, c.int(min(length, c.size_t(max(c.int)))))
	if count > 0 {
		file.offset += u64(count)
	}
	return count
}

@(export)
rz_io_plugin_ar: Plugin = {
	name      = "ar",
	desc      = "Open ar/lib files",
	license   = "LGPL3",
	author    = "xarkes",
	uris      = "ar://,lib://",
	open      = open,
	open_many = open_many,
	write     = write,
	read      = read,
	close     = close,
	lseek     = lseek,
	check     = check,
}
