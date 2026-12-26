// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The files which are open in the core: finds, selects and closes them, and
// keeps their references to descriptors, maps and binary files valid.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Unlike most fields of a file, the vectors only borrow their elements.
@(private)
core_file_new :: proc "contextless" (core: ^Core, fd: c.int) -> ^Core_File {
	file := (^Core_File)(util.calloc(1, size_of(Core_File)))
	file.core = core
	file.fd = fd
	util.rz_pvector_init(&file.binfiles, nil)
	util.rz_pvector_init(&file.extra_files, nil)
	util.rz_pvector_init(&file.maps, nil)
	return file
}

@(private)
push_borrowed :: proc "contextless" (vector: ^util.Pointer_Vector, pointer: rawptr) {
	pointer := pointer
	util.rz_vector_push(&vector.v, &pointer)
}

@(private = "file")
last_of :: proc "contextless" (vector: ^util.Pointer_Vector, $T: typeid) -> ^T {
	return ([^]^T)(vector.v.a)[vector.v.len - 1]
}

@(export)
rz_core_file_free :: proc "c" (file: ^Core_File) {
	if file == nil {
		return
	}
	util.rz_pvector_fini(&file.binfiles)
	util.rz_pvector_fini(&file.extra_files)
	util.rz_pvector_fini(&file.maps)
	util.free(file)
}

@(export)
rz_core_is_core_dump :: proc "c" (core: ^Core) -> c.bool {
	if core == nil || core.io == nil || core.bin == nil {
		return false
	}
	file := binary.rz_bin_file_find_by_fd(core.bin, u32(io.rz_io_fd_get_current(core.io)))
	if file == nil {
		file = binary.rz_bin_cur(core.bin)
	}
	if file == nil {
		return false
	}
	plugin := binary.rz_bin_file_cur_plugin(file)
	return plugin != nil && plugin.file_type != nil && plugin.file_type(file) == .Core
}

@(export)
rz_core_io_map_info_new :: proc "c" (file: ^Core_File, perm: c.int) -> ^Io_Map_Info {
	info := (^Io_Map_Info)(util.malloc(size_of(Io_Map_Info)))
	info^ = {
		cf        = file,
		perm_orig = perm,
	}
	return info
}

@(export)
rz_core_io_map_info_free :: proc "c" (info: ^Io_Map_Info) {
	util.free(info)
}

// Returns the name of the map without fmap., mmap. or vmap., or nil if it has no
// such prefix.
@(export)
rz_core_io_map_strip_prefix :: proc "c" (mapped: ^io.Map) -> cstring {
	if mapped == nil || mapped.name == nil {
		return nil
	}
	name := string(mapped.name)
	if len(name) < 5 || name[1:5] != "map." {
		return nil
	}
	switch name[0] {
	case 'f', 'm', 'v':
		return cstring(raw_data(name[5:]))
	}
	return nil
}

@(export)
rz_core_io_map_file_path :: proc "c" (mapped: ^io.Map) -> cstring {
	name := rz_core_io_map_strip_prefix(mapped)
	return name if name != nil && ([^]u8)(name)[0] == '/' else nil
}

// Names like LOAD0 or [stack] contain no slash, unlike relative paths.
@(export)
rz_core_io_map_file_path_or_relative :: proc "c" (mapped: ^io.Map) -> cstring {
	name := rz_core_io_map_strip_prefix(mapped)
	return name if name != nil && util.strstr(name, "/") != nil else nil
}

@(export)
rz_core_file_get_by_fd :: proc "c" (core: ^Core, fd: c.int) -> ^Core_File {
	for node := core.files.head; node != nil; node = node.next {
		file := (^Core_File)(node.val)
		if file.fd == fd {
			return file
		}
	}
	return nil
}

@(export)
rz_core_file_find_by_fd :: proc "c" (core: ^Core, fd: u64) -> ^Core_File {
	for node := core.files.head; node != nil; node = node.next {
		file := (^Core_File)(node.val)
		if file != nil && u64(file.fd) == fd {
			return file
		}
	}
	return nil
}

@(export)
rz_core_file_find_by_name :: proc "c" (core: ^Core, name: cstring) -> ^Core_File {
	if core == nil {
		return nil
	}
	for node := core.files.head; node != nil; node = node.next {
		file := (^Core_File)(node.val)
		descriptor := io.rz_io_desc_get(core.io, file.fd)
		if descriptor != nil && descriptor.name != nil && descriptor.name == name {
			return file
		}
	}
	return nil
}

@(export)
rz_core_file_cur :: proc "c" (core: ^Core) -> ^Core_File {
	return core.file
}

@(export)
rz_core_file_cur_fd :: proc "c" (core: ^Core) -> u32 {
	return u32(core.file.fd) if core != nil && core.file != nil else max(u32)
}

@(export)
rz_core_file_set_by_fd :: proc "c" (core: ^Core, fd: u64) -> c.int {
	if core == nil {
		return 0
	}
	io.rz_io_use_fd(core.io, c.int(fd))
	rz_core_bin_set_by_fd(core, fd)
	return 1
}

@(export)
rz_core_file_set_by_file :: proc "c" (core: ^Core, file: ^Core_File) -> c.int {
	if core == nil || file == nil {
		return 0
	}
	rz_core_file_set_by_fd(core, u64(file.fd))
	core.file = file
	return 1
}

@(export)
rz_core_file_set_by_name :: proc "c" (core: ^Core, name: cstring) -> c.int {
	return rz_core_file_set_by_file(core, rz_core_file_find_by_name(core, name))
}

// Selects the binary file at the index, together with its descriptor.
@(export)
rz_core_file_bin_raise :: proc "c" (core: ^Core, index: u32) -> c.bool {
	file := (^binary.Bin_File)(util.rz_list_get_n(core.bin.binfiles, index))
	if file == nil {
		return false
	}
	is_set := binary.rz_bin_file_set_obj(file, file.o)
	if !binary.rz_bin_set_cur_binfile(core.bin, file) || !is_set {
		return false
	}
	return rz_core_file_set_by_fd(core, u64(file.fd)) != 0
}

@(export)
rz_core_file_io_desc_closed :: proc "c" (core: ^Core, descriptor: ^io.Descriptor) {
	for node := core.files.head; node != nil; node = node.next {
		util.rz_pvector_remove_data(&(^Core_File)(node.val).extra_files, descriptor)
	}
}

@(export)
rz_core_file_io_map_deleted :: proc "c" (core: ^Core, mapped: ^io.Map) {
	for node := core.files.head; node != nil; node = node.next {
		util.rz_pvector_remove_data(&(^Core_File)(node.val).maps, mapped)
	}
	rz_core_io_map_info_free((^Io_Map_Info)(mapped.user))
}

@(export)
rz_core_file_bin_file_deleted :: proc "c" (core: ^Core, file: ^binary.Bin_File) {
	for node := core.files.head; node != nil; node = node.next {
		util.rz_pvector_remove_data(&(^Core_File)(node.val).binfiles, file)
	}
}

// Closes the file and everything which was opened for it. The events of the
// other libraries remove the closed elements from the vectors. Closing from the
// end avoids moving the remaining ones.
@(export)
rz_core_file_close :: proc "c" (file: ^Core_File) {
	if !util.precondition(file != nil && file.core != nil) {
		return
	}
	core := file.core
	position := util.rz_list_find_val(core.files, file)
	if !util.precondition(position != nil) {
		return
	}
	if descriptor := io.rz_io_desc_get(core.io, file.fd); descriptor != nil {
		io.rz_io_desc_close(descriptor)
	}
	for file.maps.v.len != 0 {
		io.rz_io_map_del(core.io, last_of(&file.maps, io.Map).id)
	}
	for file.extra_files.v.len != 0 {
		io.rz_io_desc_close(last_of(&file.extra_files, io.Descriptor))
	}
	for file.binfiles.v.len != 0 {
		binary.rz_bin_file_delete(core.bin, last_of(&file.binfiles, binary.Bin_File))
	}
	if core.file == file {
		core.file = nil
	}
	util.rz_list_delete(core.files, position)
}

// Closes all files if fd is -1.
@(export)
rz_core_file_close_fd :: proc "c" (core: ^Core, fd: c.int) -> c.bool {
	if fd == -1 {
		for core.files.head != nil {
			rz_core_file_close((^Core_File)(core.files.head.val))
		}
		return true
	}
	if file := rz_core_file_get_by_fd(core, fd); file != nil {
		rz_core_file_close(file)
		return true
	}
	return io.rz_io_fd_close(core.io, fd)
}

@(private = "file")
close_other_descriptor :: proc "c" (user, data: rawptr, id: u32) -> c.bool {
	core := (^Core)(user)
	descriptor := (^io.Descriptor)(data)
	if descriptor == nil || core.file == nil || descriptor.fd == core.file.fd {
		return true
	}
	return rz_core_file_close_fd(core, descriptor.fd)
}

// Closes everything except for the current file.
@(export)
rz_core_file_close_all_but :: proc "c" (core: ^Core) -> c.bool {
	util.rz_id_storage_foreach(core.io.files, close_other_descriptor, core)
	return true
}
