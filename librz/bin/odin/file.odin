// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2019 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_bin_get_xtrplugin_by_name :: proc(bin: ^Bin, name: cstring) -> ^Bin_Xtr_Plugin ---
	rz_bin_get_binplugin_by_name :: proc(bin: ^Bin, name: cstring) -> ^Bin_Plugin ---
	rz_bin_get_binplugin_by_buffer :: proc(bin: ^Bin, buffer: ^util.Buffer) -> ^Bin_Plugin ---
	rz_bin_get_binplugin_by_filename :: proc(bin: ^Bin) -> ^Bin_Plugin ---
	rz_bin_object_new :: proc(file: ^Bin_File, plugin: ^Bin_Plugin, options: ^Bin_Object_Load_Options, offset, size: u64) -> ^Bin_Object ---
	rz_bin_object_free :: proc(object: ^Bin_Object) ---
	rz_bin_object_get_symbols :: proc(object: ^Bin_Object) -> ^util.Pointer_Vector ---
	rz_bin_xtrdata_free :: proc(data: rawptr) ---
	rz_bin_trycatch_free :: proc(trycatch: ^Bin_Trycatch) ---
	rz_bin_language_to_string :: proc(language: Bin_Language) -> cstring ---
}

// The id of a file which is not in the storage.
@(private = "file")
NO_ID :: max(u32)

// The plugin for files which no other one supports.
@(private = "file")
FALLBACK_PLUGIN :: "any"

// The name can be nil. The file has no buffer and no object yet.
@(export)
rz_bin_file_new :: proc "c" (bin: ^Bin, name: cstring, size: u64, fd: c.int, xtr_name: cstring, _: c.bool) -> ^Bin_File {
	id: u32
	if !util.rz_id_pool_grab_id(bin.ids.pool, &id) {
		return nil
	}
	file := (^Bin_File)(util.calloc(1, size_of(Bin_File)))
	if file == nil {
		return nil
	}
	file^ = {
		file     = util.rz_str_dup(name),
		fd       = fd,
		size     = c.int(size),
		id       = id,
		curxtr   = rz_bin_get_xtrplugin_by_name(bin, xtr_name) if xtr_name != nil else nil,
		xtr_data = util.rz_list_newf(rz_bin_xtrdata_free),
		sdb      = util.sdb_new0(),
		rbin     = bin,
	}
	return file
}

// Frees a Bin_File. The references of its Bin to it are cleared.
@(export)
rz_bin_file_free :: proc "c" (element: rawptr) {
	if element == nil {
		return
	}
	file := (^Bin_File)(element)
	bin := file.rbin
	if bin.cur == file {
		bin.cur = nil
	}
	if file.file != nil && rawptr(bin.file) == rawptr(file.file) {
		// Borrowed by rz_bin_set_cur_binfile().
		bin.file = nil
	}
	// The data of the plugin refers to the object, so it is released first.
	if plugin := rz_bin_file_cur_plugin(file); plugin != nil && plugin.destroy != nil {
		plugin.destroy(file)
	}
	util.rz_buf_free(file.buf)
	if xtr := file.curxtr; xtr != nil && xtr.destroy != nil && file.xtr_obj != nil {
		xtr.free_xtr(file.xtr_obj)
	}
	util.free(rawptr(file.file))
	rz_bin_object_free(file.o)
	util.rz_list_free(file.xtr_data)
	util.sdb_free(file.sdb)
	if file.id != NO_ID {
		if util.rz_id_storage_get(bin.ids, file.id) == file {
			util.rz_id_storage_set(bin.ids, nil, file.id)
		}
		util.rz_id_pool_kick_id(bin.ids.pool, file.id)
	}
	util.free(file)
}

// Returns the first available plugin of: the forced one, the given one, that
// for the content, that for the name of the current file and the fallback.
@(private = "file")
find_plugin :: proc "contextless" (bin: ^Bin, name: cstring, buffer: ^util.Buffer) -> ^Bin_Plugin {
	if bin.force != nil {
		if plugin := rz_bin_get_binplugin_by_name(bin, bin.force); plugin != nil {
			return plugin
		}
	}
	if name != nil {
		if plugin := rz_bin_get_binplugin_by_name(bin, name); plugin != nil {
			return plugin
		}
	}
	if plugin := rz_bin_get_binplugin_by_buffer(bin, buffer); plugin != nil {
		return plugin
	}
	if bin.file != nil {
		if plugin := rz_bin_get_binplugin_by_filename(bin); plugin != nil {
			return plugin
		}
	}
	return rz_bin_get_binplugin_by_name(bin, FALLBACK_PLUGIN)
}

@(private = "file")
mark_xtr_data_as_unloaded :: proc "contextless" (bin: ^Bin) {
	node := bin.binfiles.head
	for file in next_value(&node) {
		xtr_data := (^Bin_File)(file).xtr_data
		if xtr_data == nil {
			continue
		}
		data_node := xtr_data.head
		for data in next_value(&data_node) {
			(^Bin_Xtr_Data)(data).loaded = 0
		}
	}
}

// Destroys the previous object of the file, which was loaded from the buffer,
// and tells the users of its virtual files to drop them.
@(private = "file")
destroy_replaced_object :: proc "contextless" (
	bin: ^Bin,
	file: ^Bin_File,
	replaced: ^Bin_Object,
	buffer: ^util.Buffer,
) {
	if plugin := replaced.plugin; plugin != nil && plugin.destroy != nil {
		// Plugins destroy the data of the object of the file, as in
		// rz_bin_file_free(), and can read from its buffer.
		object, object_buffer := file.o, file.buf
		file.o, file.buf = replaced, buffer
		plugin.destroy(file)
		file.o, file.buf = object, object_buffer
	}
	rz_bin_object_free(replaced)
	event := Event_Bin_File{file}
	util.rz_event_send(bin.event, EVENT_BIN_OBJECT_REPLACED, &event)
}

@(private = "file")
replace_string :: proc "contextless" (string: ^cstring, value: cstring) {
	util.free(rawptr(string^))
	string^ = util.rz_str_dup(value)
}

// Loads the data, which must be an element of file.xtr_data, as the object of
// the file in place of the previous one. All other data of all files is marked
// as unloaded, because only one object can be active. Returns false if the
// object can't be loaded, then the file keeps the previous one.
@(export)
rz_bin_file_set_xtr_data_as_current_obj :: proc "c" (
	bin: ^Bin,
	file: ^Bin_File,
	options: ^Bin_Object_Load_Options,
	data: ^Bin_Xtr_Data,
) -> c.bool {
	if !util.precondition(bin != nil && file != nil && data != nil && options != nil) {
		return false
	}
	mark_xtr_data_as_unloaded(bin)

	plugin := find_plugin(bin, nil, data.buf)
	previous, previous_buffer := file.o, file.buf
	file.buf = util.rz_buf_ref(data.buf)
	object := rz_bin_object_new(file, plugin, options, data.offset, data.size)
	if object == nil {
		util.rz_buf_free(file.buf)
		file.buf = previous_buffer
		return false
	}
	if previous != nil && previous != object {
		file.o = object
		destroy_replaced_object(bin, file, previous, previous_buffer)
	}
	util.rz_buf_free(previous_buffer)

	// The plugin does not know the size of data which was only read partially.
	if object.size == 0 {
		object.size = data.size
	}
	file.narch = data.file_count
	if object.info == nil {
		object.info = (^Bin_Info)(util.calloc(1, size_of(Bin_Info)))
	}
	info, metadata := object.info, data.metadata
	replace_string(&info.file, file.file)
	replace_string(&info.arch, metadata.arch)
	replace_string(&info.machine, metadata.machine)
	replace_string(&info.type, metadata.type)
	info.bits = metadata.bits
	info.big_endian = metadata.big_endian
	data.loaded = 1
	return true
}

// Adds a file with the content of the buffer to bin and loads its object.
@(export)
rz_bin_file_new_from_buffer :: proc "c" (
	bin: ^Bin,
	name: cstring,
	buffer: ^util.Buffer,
	options: ^Bin_Object_Load_Options,
	fd: c.int,
	plugin_name: cstring,
) -> ^Bin_File {
	if !util.precondition(bin != nil && name != nil && buffer != nil) {
		return nil
	}
	file := rz_bin_file_new(bin, name, util.rz_buf_size(buffer), fd, plugin_name, false)
	if file == nil {
		return nil
	}
	node := util.rz_list_append(bin.binfiles, file)
	file.buf = util.rz_buf_ref(buffer)
	plugin := find_plugin(bin, plugin_name, file.buf)
	object := rz_bin_object_new(file, plugin, options, 0, util.rz_buf_size(file.buf))
	if object == nil {
		util.rz_list_delete(bin.binfiles, node)
		return nil
	}
	if object.size == 0 {
		object.size = util.rz_buf_size(buffer)
	}
	return file
}

// A nil machine matches all.
@(private = "file")
is_unloaded_match :: proc "contextless" (data: ^Bin_Xtr_Data, arch: cstring, bits: c.int, machine: cstring) -> bool {
	metadata := data.metadata
	if metadata == nil || metadata.arch == nil || data.loaded != 0 {
		return false
	}
	if metadata.bits != bits || util.strcmp(metadata.arch, arch) != 0 {
		return false
	}
	return machine == nil || (metadata.machine != nil && util.strcmp(machine, metadata.machine) == 0)
}

// Loads the first unloaded data of a file for the architecture and returns the
// file. Returns the last file if there is no such data, which callers rely on.
// Returns nil if the data can't be loaded or there are no files.
@(export)
rz_bin_file_find_by_arch_bits :: proc "c" (
	bin: ^Bin,
	arch: cstring,
	bits: c.int,
	machine: cstring,
	_: cstring,
) -> ^Bin_File {
	if !util.precondition(bin != nil && arch != nil) {
		return nil
	}
	file: ^Bin_File
	node := bin.binfiles.head
	for element in next_value(&node) {
		file = (^Bin_File)(element)
		if file.xtr_data == nil {
			continue
		}
		data_node := file.xtr_data.head
		for data_element in next_value(&data_node) {
			data := (^Bin_Xtr_Data)(data_element)
			if is_unloaded_match(data, arch, bits, machine) {
				is_loaded := rz_bin_file_set_xtr_data_as_current_obj(bin, file, &data.obj_opts, data)
				return file if is_loaded else nil
			}
		}
	}
	return file
}

@(export)
rz_bin_file_find_by_id :: proc "c" (bin: ^Bin, id: u32) -> ^Bin_File {
	node := bin.binfiles.head
	for element in next_value(&node) {
		if file := (^Bin_File)(element); file.id == id {
			return file
		}
	}
	return nil
}

@(private = "file")
send_deletion :: proc "contextless" (bin: ^Bin, file: ^Bin_File) {
	event := Event_Bin_File{file}
	util.rz_event_send(bin.event, EVENT_BIN_FILE_DEL, &event)
}

// Returns the number of deleted files.
@(export)
rz_bin_file_delete_all :: proc "c" (bin: ^Bin) -> u64 {
	if !util.precondition(bin != nil) {
		return 0
	}
	count := u64(bin.binfiles.length)
	node := bin.binfiles.head
	for file in next_value(&node) {
		send_deletion(bin, (^Bin_File)(file))
	}
	util.rz_list_purge(bin.binfiles)
	bin.cur = nil
	return count
}

// The file must be one of bin.
@(export)
rz_bin_file_delete :: proc "c" (bin: ^Bin, file: ^Bin_File) -> c.bool {
	if !util.precondition(bin != nil && file != nil) {
		return false
	}
	node := util.rz_list_find_val(bin.binfiles, file)
	if !util.precondition(node != nil) {
		return false
	}
	if bin.cur == file {
		bin.cur = nil
	}
	send_deletion(bin, file)
	util.rz_list_delete(bin.binfiles, node)
	return true
}

@(export)
rz_bin_file_find_by_fd :: proc "c" (bin: ^Bin, fd: u32) -> ^Bin_File {
	if !util.precondition(bin != nil) {
		return nil
	}
	node := bin.binfiles.head
	for element in next_value(&node) {
		if file := (^Bin_File)(element); u32(file.fd) == fd {
			return file
		}
	}
	return nil
}

@(export)
rz_bin_file_find_by_name :: proc "c" (bin: ^Bin, name: cstring) -> ^Bin_File {
	if !util.precondition(bin != nil && name != nil) {
		return nil
	}
	node := bin.binfiles.head
	for element in next_value(&node) {
		if file := (^Bin_File)(element); file.file != nil && util.strcmp(file.file, name) == 0 {
			return file
		}
	}
	return nil
}

@(private = "file")
make_current :: proc "contextless" (bin: ^Bin, file: ^Bin_File) -> c.bool {
	return file != nil && rz_bin_file_set_obj(file, file.o) && rz_bin_set_cur_binfile(bin, file)
}

@(export)
rz_bin_file_set_cur_by_id :: proc "c" (bin: ^Bin, id: u32) -> c.bool {
	return make_current(bin, rz_bin_file_find_by_id(bin, id))
}

@(export)
rz_bin_file_set_cur_by_fd :: proc "c" (bin: ^Bin, fd: u32) -> c.bool {
	return make_current(bin, rz_bin_file_find_by_fd(bin, fd))
}

// Sets the object of the file, or keeps it if the given one is nil, and the
// language in its info. Returns false if it has no info.
@(export)
rz_bin_file_set_obj :: proc "c" (file: ^Bin_File, object: ^Bin_Object) -> c.bool {
	if !util.precondition(file != nil) {
		return false
	}
	if object != nil {
		file.o = object
	}
	current := file.o
	if current == nil {
		return true
	}
	if current.info == nil {
		return false
	}
	if current.info.lang == nil {
		current.info.lang = rz_bin_language_to_string(current.lang)
	}
	return true
}

@(export)
rz_bin_set_cur_binfile :: proc "c" (bin: ^Bin, file: ^Bin_File) -> c.bool {
	if !util.precondition(bin != nil && file != nil) {
		return false
	}
	bin.file = file.file
	bin.cur = file
	bin.narch = file.narch
	return true
}

@(export)
rz_bin_file_set_cur_by_name :: proc "c" (bin: ^Bin, name: cstring) -> c.bool {
	if !util.precondition(bin != nil && name != nil) {
		return false
	}
	return make_current(bin, rz_bin_file_find_by_name(bin, name))
}

// Extracts the files of an archive like a fat Mach-O from the buffer, without
// loading them. The file with this name is used if there is one.
@(export)
rz_bin_file_xtr_load_buffer :: proc "c" (
	bin: ^Bin,
	xtr: ^Bin_Xtr_Plugin,
	name: cstring,
	buffer: ^util.Buffer,
	options: ^Bin_Object_Load_Options,
	_: c.int,
	fd: c.int,
) -> ^Bin_File {
	if !util.precondition(bin != nil && xtr != nil && buffer != nil) {
		return nil
	}
	file := rz_bin_file_find_by_name(bin, name)
	if file == nil {
		file = rz_bin_file_new(bin, name, util.rz_buf_size(buffer), fd, xtr.name, false)
		if file == nil {
			return nil
		}
		util.rz_list_append(bin.binfiles, file)
		if bin.cur == nil {
			bin.cur = file
		}
	}
	util.rz_list_free(file.xtr_data)
	file.xtr_data = nil
	if xtr.extractall_from_buffer != nil {
		file.xtr_data = xtr.extractall_from_buffer(bin, buffer)
	} else if xtr.extractall_from_bytes != nil {
		size: u64
		bytes := util.rz_buf_data(buffer, &size)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"TODO: Implement extractall_from_buffer in '%s' xtr.bin plugin\n",
			xtr.name,
		)
		file.xtr_data = xtr.extractall_from_bytes(bin, bytes, size)
	}
	if file.xtr_data != nil {
		node := file.xtr_data.head
		for data in next_value(&node) {
			(^Bin_Xtr_Data)(data).obj_opts = options^
		}
	}
	file.loadaddr = options.loadaddr
	return file
}

// Takes ownership of the bytes if steal is set, otherwise they are copied.
@(export)
rz_bin_file_set_bytes :: proc "c" (file: ^Bin_File, bytes: [^]u8, size: u64, steal: c.bool) -> c.bool {
	if !util.precondition(file != nil && bytes != nil) {
		return false
	}
	util.rz_buf_free(file.buf)
	if steal {
		file.buf = util.rz_buf_new_with_pointers(bytes, size, true)
	} else {
		file.buf = util.rz_buf_new_with_bytes(bytes, size)
	}
	return file.buf != nil
}

@(export)
rz_bin_file_cur_plugin :: proc "c" (file: ^Bin_File) -> ^Bin_Plugin {
	return file.o.plugin if file != nil && file.o != nil else nil
}

// Returns max(u64) if the file has no object.
@(export)
rz_bin_file_get_baddr :: proc "c" (file: ^Bin_File) -> u64 {
	return file.o.opts.baseaddr if file != nil && file.o != nil else max(u64)
}

// Deletes the file with the id like rz_bin_file_delete(). Returns false if
// there is none.
@(export)
rz_bin_file_close :: proc "c" (bin: ^Bin, id: c.int) -> c.bool {
	if !util.precondition(bin != nil) {
		return false
	}
	file := (^Bin_File)(util.rz_id_storage_get(bin.ids, u32(id)))
	return file != nil && rz_bin_file_delete(bin, file)
}

@(export)
rz_bin_class_free :: proc "c" (class: ^Bin_Class) {
	if class == nil {
		return
	}
	util.free(rawptr(class.name))
	util.free(rawptr(class.super))
	util.rz_list_free(class.methods)
	util.rz_list_free(class.fields)
	util.free(rawptr(class.visibility_str))
	util.free(class)
}

// Returns the borrowed ^Bin_Trycatch of the file, which are loaded by the first
// call. The vector is empty if there are none.
@(export)
rz_bin_file_get_trycatch :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil && file.o != nil) {
		return nil
	}
	object := file.o
	if object.trycatch != nil {
		return object.trycatch
	}
	if plugin := object.plugin; plugin != nil && plugin.trycatch != nil {
		object.trycatch = plugin.trycatch(file)
	}
	if object.trycatch == nil {
		object.trycatch = util.rz_pvector_new(util.Pointer_Free(rz_bin_trycatch_free))
	}
	return object.trycatch
}

// Returns the borrowed ^Bin_Symbol of the file.
@(export)
rz_bin_file_get_symbols :: proc "c" (file: ^Bin_File) -> ^util.Pointer_Vector {
	if !util.precondition(file != nil) {
		return nil
	}
	return rz_bin_object_get_symbols(file.o) if file.o != nil else nil
}
