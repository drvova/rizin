// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// IO plugin which opens the virtual files that the plugin of a binary file
// provides, for example decompressed or patched content.
package rz_core

import "core:c"
import "core:c/libc"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
SCHEME :: "vfile://"

@(private = "file")
Open_Virtual_File :: struct {
	file:   ^binary.Bin_File,
	// The virtual file is looked up by name for each access, because it belongs
	// to the current object of the file. Switching between the objects of a fat
	// binary replaces it.
	name:   cstring,
	// Kept here instead of in the buffer because several descriptors can access
	// the same virtual file.
	offset: u64,
}

// URIs look like vfile://1/decompressed_data_0, where 1 is the id of a binary
// file and decompressed_data_0 is the name of one of its virtual files.
@(export)
rz_core_io_plugin_vfile: io.Plugin = {
	name    = "vfile",
	desc    = "Virtual Files provided by RzBin Files",
	uris    = SCHEME,
	license = "LGPL",
	open    = open_virtual_file,
	close   = close_virtual_file,
	read    = read_virtual_file,
	check   = is_virtual_file_uri,
	lseek   = seek_virtual_file,
	write   = write_virtual_file,
	resize  = resize_virtual_file,
}

@(private = "file")
is_virtual_file_uri :: proc "c" (_: ^io.Io, uri: cstring, many: c.bool) -> c.bool {
	return libc.strncmp(uri, SCHEME, len(SCHEME)) == 0
}

@(private = "file")
find_virtual_file :: proc "contextless" (file: ^binary.Bin_File, name: cstring) -> ^binary.Bin_Virtual_File {
	if file.o == nil {
		return nil
	}
	for virtual_file in binary.elements(file.o.vfiles, binary.Bin_Virtual_File) {
		if virtual_file.name == name {
			return virtual_file
		}
	}
	return nil
}

// Returns nil if the current object does not have the virtual file.
@(private = "file")
virtual_file_buffer :: proc "contextless" (opened: ^Open_Virtual_File) -> ^util.Buffer {
	virtual_file := find_virtual_file(opened.file, opened.name)
	return virtual_file.buf if virtual_file != nil else nil
}

// Reads the number at the start of the text in any base that C accepts.
@(private = "file")
file_id :: proc "contextless" (text: cstring) -> u32 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		id := u32(libc.strtoull(digits, nil, 2))
		return -id if is_negative else id
	}
	return u32(libc.strtoull(text, nil, 0))
}

@(private = "file")
open_virtual_file :: proc "c" (owner: ^io.Io, uri: cstring, perm, mode: c.int) -> ^io.Descriptor {
	if !is_virtual_file_uri(owner, uri, false) {
		return nil
	}
	path := ([^]u8)(uri)[len(SCHEME):]
	name := libc.strchr(cstring(path), '/')
	if name == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Invalid URI \"%s\", expected " + SCHEME + "<fd>/<filename>\n",
			uri,
		)
		return nil
	}
	name = name[1:]
	id := file_id(cstring(path))
	core := (^Core)(owner.corebind.core)
	file := binary.rz_bin_file_find_by_id(core.bin, id)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No bin file for id %u from URI \"%s\"\n", id, uri)
		return nil
	}
	if find_virtual_file(file, cstring(name)) == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"No virtual file called \"%s\" for bin file id %u from URI \"%s\"\n",
			cstring(name),
			id,
			uri,
		)
		return nil
	}
	opened := (^Open_Virtual_File)(util.malloc(size_of(Open_Virtual_File)))
	opened^ = {
		file = file,
		name = cstring(util.rz_str_dup(cstring(name))),
	}
	descriptor := io.rz_io_desc_new(owner, &rz_core_io_plugin_vfile, uri, perm, opened)
	if descriptor == nil {
		free_opened(opened)
	}
	return descriptor
}

@(private = "file")
free_opened :: proc "contextless" (opened: ^Open_Virtual_File) {
	util.free(rawptr(opened.name))
	util.free(opened)
}

@(private = "file")
close_virtual_file :: proc "c" (descriptor: ^io.Descriptor) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	free_opened((^Open_Virtual_File)(descriptor.data))
	descriptor.data = nil
	return 0
}

@(private = "file")
read_virtual_file :: proc "c" (_: ^io.Io, descriptor: ^io.Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	opened := (^Open_Virtual_File)(descriptor.data)
	buffer := virtual_file_buffer(opened)
	return c.int(util.rz_buf_read_at(buffer, opened.offset, data, u64(length))) if buffer != nil else -1
}

@(private = "file")
write_virtual_file :: proc "c" (_: ^io.Io, descriptor: ^io.Descriptor, data: [^]u8, length: c.size_t) -> c.int {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return -1
	}
	if descriptor.perm & io.PERM_W == 0 {
		return -1
	}
	opened := (^Open_Virtual_File)(descriptor.data)
	buffer := virtual_file_buffer(opened)
	return c.int(util.rz_buf_write_at(buffer, opened.offset, data, u64(length))) if buffer != nil else -1
}

@(private = "file")
seek_virtual_file :: proc "c" (_: ^io.Io, descriptor: ^io.Descriptor, offset: u64, whence: c.int) -> u64 {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return max(u64)
	}
	opened := (^Open_Virtual_File)(descriptor.data)
	switch whence {
	case libc.SEEK_SET:
		opened.offset = offset
	case libc.SEEK_CUR:
		opened.offset = opened.offset + offset
	case libc.SEEK_END:
		buffer := virtual_file_buffer(opened)
		opened.offset = util.rz_buf_size(buffer) if buffer != nil else 0
	}
	return opened.offset
}

@(private = "file")
resize_virtual_file :: proc "c" (_: ^io.Io, descriptor: ^io.Descriptor, size: u64) -> c.bool {
	if !util.precondition(descriptor != nil && descriptor.data != nil) {
		return false
	}
	buffer := virtual_file_buffer((^Open_Virtual_File)(descriptor.data))
	return buffer != nil && util.rz_buf_resize(buffer, size)
}

// Closes all descriptors, and with them their maps, which refer to the file.
@(private = "file")
close_virtual_files :: proc "contextless" (core: ^Core, file: ^binary.Bin_File) {
	descriptors := util.rz_id_storage_list(core.io.files)
	if descriptors == nil {
		return
	}
	defer util.rz_list_free(descriptors)
	for node := descriptors.head; node != nil; node = node.next {
		descriptor := (^io.Descriptor)(node.val)
		if descriptor.plugin.name != rz_core_io_plugin_vfile.name {
			continue
		}
		if (^Open_Virtual_File)(descriptor.data).file == file {
			io.rz_io_desc_close(descriptor)
		}
	}
}

// Must be called before the file is deleted, because the descriptors point to it.
@(export)
rz_core_vfile_bin_file_deleted :: proc "c" (core: ^Core, file: ^binary.Bin_File) {
	close_virtual_files(core, file)
}

// Must be called when the current object of the file was replaced, for example
// by another slice of a fat binary. Open descriptors would otherwise read the
// virtual files of the new object with the same names. The maps of the new
// object open the virtual files which they need.
@(export)
rz_core_vfile_bin_object_replaced :: proc "c" (core: ^Core, file: ^binary.Bin_File) {
	close_virtual_files(core, file)
}
