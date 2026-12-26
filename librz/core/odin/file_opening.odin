// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Opens files, libraries and archives in the core and changes their size.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd :: proc(core: ^Core, command: cstring, log: c.int) -> c.int ---
}

@(private)
CREATION_MODE :: 0o644

@(private = "file")
DEFAULT_BASE :: 0x8000000

// Mirrors rz_core_align_base_address().
@(private)
align_base_address :: proc "contextless" (address: u64) -> u64 {
	ALIGNMENT :: 0x10000
	return (address + ALIGNMENT - 1) & ~u64(ALIGNMENT - 1)
}

@(rodata, private = "file")
system_library_directories := []cstring{"/usr/local/lib", "/usr/lib", "/lib", "./"}

// Opens all files of an archive and loads their binaries one after the other.
// Returns the first of them.
@(export)
rz_core_file_open_many :: proc "c" (core: ^Core, uri: cstring, perm: c.int, base: u64) -> ^Core_File {
	descriptors := io.rz_io_open_many(core.io, uri, perm, CREATION_MODE)
	if descriptors == nil {
		return nil
	}
	defer util.rz_list_free(descriptors)
	first: ^Core_File
	address := base if base != 0 else DEFAULT_BASE
	for node := descriptors.head; node != nil; node = node.next {
		descriptor := (^io.Descriptor)(node.val)
		if !io.rz_io_desc_add(core.io, descriptor) {
			io.rz_io_desc_free(descriptor)
			continue
		}
		if descriptor.name == nil {
			// Not every plugin sets the name, but the binary is loaded by it.
			descriptor.name = util.rz_str_dup(descriptor.uri)
		}
		file := core_file_new(core, descriptor.fd)
		if first == nil {
			first = file
		}
		core.file = file
		util.rz_list_append(core.files, file)
		size := io.rz_io_desc_size(descriptor)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Mapping at 0x%08llx with size 0x%08llx %s\n",
			address,
			size,
			descriptor.name,
		)
		if !rz_core_bin_load(core, descriptor.name, address) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "failed to load %s\n", descriptor.name)
		}
		address = align_base_address(address + size)
	}
	return first
}

@(private = "file")
select_debugger :: proc "contextless" (core: ^Core, uri: cstring, plugin: ^io.Plugin) {
	can_step := core.dbg.cur != nil && core.dbg.cur.canstep != 0
	config.rz_config_set_bool(core.config, "dbg.swstep", c.bool(!can_step))
	if plugin == nil || !plugin.isdbg {
		return
	}
	// The scheme of the URI is the name of the debugger plugin.
	scheme_end := util.strstr(uri, "://")
	if scheme_end == nil {
		return
	}
	name := util.rz_str_ndup(([^]u8)(uri), int(uintptr(rawptr(scheme_end)) - uintptr(rawptr(uri))))
	defer util.free(rawptr(name))
	debug.rz_debug_use(core.dbg, name)
}

// Opens the descriptor of the file, or of all files of an archive if that is
// enabled and the plugins cannot open it as a single file. The file is nil
// unless it is an archive.
@(private = "file")
open_descriptor :: proc "contextless" (
	core: ^Core,
	uri: cstring,
	perm: c.int,
	address: u64,
	can_open_many: bool,
) -> (
	descriptor: ^io.Descriptor,
	file: ^Core_File,
) {
	descriptor = io.rz_io_open_nomap(core.io, uri, perm, CREATION_MODE)
	if util.rz_interrupt_is_breaked(core.intr) {
		return nil, nil
	}
	if descriptor == nil && can_open_many {
		file = rz_core_file_open_many(core, uri, perm, address)
		if file == nil {
			return nil, nil
		}
		descriptor = io.rz_io_desc_get(core.io, file.fd)
	}
	if descriptor == nil && perm & io.PERM_W != 0 {
		descriptor = io.rz_io_open_nomap(core.io, uri, perm, CREATION_MODE)
	}
	return descriptor, file
}

@(private = "file")
open_file :: proc "contextless" (core: ^Core, uri: cstring, perm: c.int, address: u64) -> ^Core_File {
	uri := cstring("malloc://512") if uri == "=" else uri
	can_open_many := config.rz_config_get_i(core.config, "file.openmany") != 0
	core.io.bits = arch.rz_asm_get_bits(core.rasm)
	descriptor, file := open_descriptor(core, uri, perm if perm != 0 else io.PERM_R, address, can_open_many)
	if descriptor == nil {
		return file
	}
	if io.rz_io_is_listener(core.io) {
		io.rz_io_desc_free(descriptor)
		return file
	}
	if file == nil {
		file = core_file_new(core, descriptor.fd)
	}
	if command := config.rz_config_get(core.config, "cmd.open"); !util.str_is_empty(command) {
		rz_core_cmd(core, command, 0)
	}
	path := util.rz_file_abspath(uri)
	config.rz_config_set(core.config, "file.path", cstring(path))
	util.free(path)

	core.file = file
	io.rz_io_use_fd(core.io, descriptor.fd)
	if util.rz_list_find_val(core.files, file) == nil {
		util.rz_list_append(core.files, file)
	}
	if config.rz_config_get_b(core.config, "cfg.debug") {
		select_debugger(core, uri, descriptor.plugin)
	}
	// Used by rz_core_bin_load().
	if address != max(u64) {
		config.rz_config_set_i(core.config, "bin.laddr", address)
	}
	file.loadaddr = address
	return file
}

// Opens a file without loading its binary and makes it the current one. A
// permission of 0 opens it read-only. The address is the one of rizin -m.
@(export)
rz_core_file_open :: proc "c" (core: ^Core, uri: cstring, perm: c.int, address: u64) -> ^Core_File {
	if !util.precondition(core != nil && uri != nil) {
		return nil
	}
	start := util.rz_time_now_mono()
	file := open_file(core, uri, perm, address)
	core.times.file_open_time = util.rz_time_now_mono() - start
	return file
}

// Opens the file and loads its binary. The address is a base address for the
// binary, 0 selects the one from the file.
@(export)
rz_core_file_open_load :: proc "c" (
	core: ^Core,
	path: cstring,
	address: u64,
	perm: c.int,
	is_writable: c.bool,
) -> c.bool {
	if !util.precondition(core != nil && path != nil) {
		return false
	}
	file := rz_core_file_open(core, path, perm, address)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file '%s'\n", path)
		return false
	}
	core.num.value = u64(file.fd)
	if !rz_core_bin_load(core, path, address if address != 0 else max(u64)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot load binary info of '%s'.\n", path)
		return false
	}
	if is_writable {
		descriptor := io.rz_io_desc_get(core.io, file.fd)
		if descriptor == nil || descriptor.perm & io.PERM_W == 0 {
			util.rz_log(#procedure, #file, #line, .Warn, nil, "Cannot make maps for %s writable.\n", path)
			return false
		}
		for mapped in ([^]^io.Map)(file.maps.v.a)[:file.maps.v.len] {
			mapped.perm |= io.PERM_W | io.PERM_X
		}
	}
	rz_core_block_read(core)
	return true
}

// Opens a copy of the memory at the offset as a new file.
@(export)
rz_core_file_malloc_copy_chunk :: proc "c" (core: ^Core, length: c.size_t, offset: u64) -> c.bool {
	if !util.precondition(core != nil && length != 0) {
		return false
	}
	data := ([^]u8)(util.malloc(length))
	if data == nil {
		return false
	}
	defer util.free(data)
	if !io.rz_io_read_at_mapped(core.io, offset, data, length) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot read %zu bytes from offset 0x%llx.\n",
			length,
			offset,
		)
		return false
	}
	buffer: [32]u8
	uri := cstring(&buffer[0])
	util.snprintf(&buffer[0], len(buffer), "malloc://%zu", length)
	file := rz_core_file_open(core, uri, io.PERM_RWX, 0)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open '%s'.\n", uri)
		return false
	}
	if !rz_core_bin_load(core, uri, 0) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot load binary info of '%s'.\n", uri)
		return false
	}
	io.rz_io_desc_write_at(io.rz_io_desc_get(core.io, file.fd), 0, data, length)
	return true
}

@(private = "file")
load_library :: proc "contextless" (core: ^Core, path: cstring, address: u64) -> bool {
	if rz_core_file_open(core, path, 0, address) == nil {
		return false
	}
	rz_core_bin_load(core, path, address)
	return true
}

@(private = "file")
load_library_from :: proc "contextless" (core: ^Core, directory, name: cstring, address: u64) -> bool {
	path := util.rz_str_newf("%s/%s", directory, name)
	defer util.free(rawptr(path))
	return load_library(core, path, address)
}

// Loads a library by its absolute path, or from the first directory which has it.
@(export)
rz_core_file_loadlib :: proc "c" (core: ^Core, name: cstring, address: u64) -> c.bool {
	if ([^]u8)(name)[0] == '/' {
		return c.bool(load_library(core, name, address))
	}
	configured := config.rz_config_get(core.config, "dir.libs")
	if load_library_from(core, "./" if util.str_is_empty(configured) else configured, name, address) {
		return true
	}
	installed := util.rz_path_libdir(core.sys_path)
	defer util.free(installed)
	if installed == nil {
		return false
	}
	if load_library_from(core, cstring(installed), name, address) {
		return true
	}
	for directory in system_library_directories {
		if load_library_from(core, directory, name, address) {
			return true
		}
	}
	return false
}

// The bytes from the current offset on are moved by delta if it is not 0.
@(private = "file")
resize_file :: proc "contextless" (core: ^Core, size: u64, delta: i64) -> bool {
	old_size := io.rz_io_fd_size(core.io, core.file.fd) if core.file != nil else 0
	new_size := old_size + u64(delta) if delta != 0 else size
	is_growing := new_size > old_size
	if is_growing && !change_size(core, new_size) {
		return false
	}
	if delta != 0 && core.offset < new_size {
		io.rz_io_shift(core.io, core.offset, max(old_size, new_size), delta)
	}
	if !is_growing && !change_size(core, new_size) {
		return false
	}
	if min(old_size, new_size) < core.offset + u64(core.blocksize) {
		rz_core_block_read(core)
	}
	return true
}

@(private = "file")
change_size :: proc "contextless" (core: ^Core, size: u64) -> bool {
	if !io.rz_io_resize(core.io, size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_io_resize: cannot resize\n")
		return false
	}
	return true
}

@(export)
rz_core_file_resize :: proc "c" (core: ^Core, size: u64) -> c.bool {
	return c.bool(resize_file(core, size, 0))
}

@(export)
rz_core_file_resize_delta :: proc "c" (core: ^Core, delta: i64) -> c.bool {
	return c.bool(resize_file(core, 0, delta))
}
