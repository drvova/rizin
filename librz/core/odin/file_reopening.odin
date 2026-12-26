// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Opens files again: with other permissions, in a debugger or in memory. The
// results of the analysis move with the sections if the base address changes.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
SIGKILL :: 9

// What is needed to move everything in the sections to another base address.
@(private = "file")
Rebase :: struct {
	core:         ^Core,
	// Copies, because the binary file is loaded again.
	old_sections: ^util.Pointer_Vector,
	old_base:     u64,
	difference:   u64,
}

// The values of the parameter load_binary of rz_core_file_reopen().
@(private = "file")
Binary_Reload :: enum c.int {
	No        = 0,
	If_Loaded = 1,
	Always    = 2,
}

@(private = "file")
current_base_shift :: proc "contextless" (core: ^Core) -> u64 {
	object := binary.rz_bin_cur_object(core.bin)
	return u64(object.baddr_shift) if object != nil else 0
}

@(private = "file")
release_section :: proc "c" (section: rawptr) {
	binary.rz_bin_section_free((^binary.Bin_Section)(section))
}

@(private = "file")
rebase_begin :: proc "contextless" (core: ^Core) -> Rebase {
	copies := util.rz_pvector_new(release_section)
	object := binary.rz_bin_cur_object(core.bin)
	sections := binary.rz_bin_object_get_sections_all(object) if object != nil else nil
	if sections == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"No sections found, functions and flags won't be rebased\n",
		)
	} else {
		for section in binary.elements(sections, binary.Bin_Section) {
			copy := (^binary.Bin_Section)(util.malloc(size_of(binary.Bin_Section)))
			copy^ = section^
			copy.name = util.rz_str_dup(section.name)
			push_borrowed(copies, copy)
		}
	}
	return {core = core, old_sections = copies, old_base = current_base_shift(core)}
}

@(private = "file")
rebase_end :: proc "contextless" (rebase: ^Rebase) {
	util.rz_pvector_free(rebase.old_sections)
}

@(private = "file")
old_section_at :: proc "contextless" (rebase: ^Rebase, address: u64) -> ^binary.Bin_Section {
	for section in binary.elements(rebase.old_sections, binary.Bin_Section) {
		start := rebase.old_base + section.vaddr
		if address >= start && address <= start + section.vsize {
			return section
		}
	}
	return nil
}

@(private = "file")
move_function :: proc "contextless" (rebase: ^Rebase, function: ^arch.Analysis_Function) {
	section := old_section_at(rebase, function.addr)
	if section == nil {
		return
	}
	difference := rebase.difference
	arch.rz_analysis_function_relocate(function, function.addr + difference)
	new_start := rebase.old_base + difference + section.vaddr
	for block in binary.elements(function.bbs, arch.Analysis_Block) {
		if block.addr >= new_start && block.addr <= new_start + section.vsize {
			// Another function has the same block and moved it.
			continue
		}
		arch.rz_analysis_block_relocate(block, block.addr + difference, block.size)
		if block.jump != max(u64) {
			block.jump += difference
		}
		if block.fail != max(u64) {
			block.fail += difference
		}
	}
}

@(private = "file")
move_flag :: proc "c" (item: ^flag.Flag_Item, user: rawptr) -> c.bool {
	rebase := (^Rebase)(user)
	if old_section_at(rebase, item.offset) != nil {
		flag.rz_flag_set(rebase.core.flags, item.name, item.offset + rebase.difference, u32(item.size))
	}
	return true
}

@(private = "file")
move_xref :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	rebase := (^Rebase)(user)
	xref := (^arch.Xref)(value)
	arch.rz_analysis_xrefs_set(
		rebase.core.analysis,
		xref.from + rebase.difference,
		xref.to + rebase.difference,
		xref.type,
	)
	return true
}

@(private = "file")
move_xrefs_of_address :: proc "c" (user: rawptr, key: u64, value: rawptr) -> c.bool {
	util.ht_up_foreach((^util.HtUP)(value), move_xref, user)
	return true
}

@(private = "file")
move_xrefs :: proc "contextless" (rebase: ^Rebase) {
	analysis := rebase.core.analysis
	from := arch.rz_analysis_get_xrefs_from(analysis)
	to := arch.rz_analysis_get_xrefs_to(analysis)
	arch.rz_analysis_set_xrefs_from(analysis, nil)
	arch.rz_analysis_set_xrefs_to(analysis, nil)
	arch.rz_analysis_xrefs_init(analysis)
	util.ht_up_foreach(from, move_xrefs_of_address, rebase)
	util.ht_up_free(from)
	util.ht_up_free(to)
}

// Moves everything to the base address of the current binary.
@(private = "file")
rebase_everything :: proc "contextless" (rebase: ^Rebase) {
	core := rebase.core
	new_base := current_base_shift(core)
	rebase.difference = new_base - rebase.old_base
	if rebase.difference == 0 {
		return
	}
	if functions := arch.rz_analysis_function_list(core.analysis); functions != nil {
		for node := functions.head; node != nil; node = node.next {
			move_function(rebase, (^arch.Analysis_Function)(node.val))
		}
	}
	flag.rz_flag_foreach(core.flags, move_flag, rebase)
	arch.rz_meta_rebase(core.analysis, rebase.difference)
	move_xrefs(rebase)
	debug.rz_debug_bp_rebase(core.dbg, rebase.old_base, new_base)
}

@(private = "file")
current_descriptor :: proc "contextless" (core: ^Core) -> ^io.Descriptor {
	descriptor := io.rz_io_desc_get(core.io, core.file.fd) if core.file != nil else nil
	if descriptor == nil || descriptor.uri == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No file open?\n")
		return nil
	}
	return descriptor
}

@(private = "file")
enable_debugging :: proc "contextless" (core: ^Core) {
	config.rz_config_set_i(core.config, "asm.bits", u64(arch.rz_asm_get_bits(core.rasm)))
	config.rz_config_set_b(core.config, "cfg.debug", true)
}

@(private = "file")
finish_debug_reopen :: proc "contextless" (rebase: ^Rebase) {
	core := rebase.core
	if config.rz_config_get_i(core.config, "dbg.rebase") != 0 {
		rebase_everything(rebase)
	}
	rz_core_seek_to_register(core, "PC", false)
}

@(export)
rz_core_file_reopen_remote_debug :: proc "c" (core: ^Core, uri: cstring, address: u64) {
	descriptor := current_descriptor(core)
	if descriptor == nil {
		return
	}
	core.dbg.main_arena_resolved = false
	rebase := rebase_begin(core)
	defer rebase_end(&rebase)
	enable_debugging(core)
	// The original file can be opened again by the referer.
	util.free(rawptr(descriptor.referer))
	descriptor.referer = descriptor.uri
	descriptor.uri = util.rz_str_dup(uri)

	file := rz_core_file_open(core, uri, io.PERM_RW, address)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file '%s'\n", uri)
		return
	}
	core.num.value = u64(file.fd)
	base := address
	if base == 0 {
		descriptor = io.rz_io_desc_get(core.io, file.fd)
		if descriptor.plugin.isdbg {
			base = debug.rz_debug_get_baddr(core.dbg, descriptor.name)
		} else {
			base = binary.rz_bin_get_baddr(core.bin)
		}
	}
	rz_core_bin_load(core, uri, base)
	rz_core_block_read(core)
	finish_debug_reopen(&rebase)
}

// Returns an owned copy, or nil if there is no local file to debug.
@(private = "file")
path_to_debug :: proc "contextless" (core: ^Core, descriptor: ^io.Descriptor) -> cstring {
	file := binary.rz_bin_file_find_by_fd(core.bin, u32(descriptor.fd))
	if file != nil && file.file != nil {
		return util.rz_str_dup(file.file)
	}
	if descriptor.name != nil && util.rz_file_exists(descriptor.name) {
		return util.rz_str_dup(descriptor.name)
	}
	return nil
}

@(export)
rz_core_file_reopen_debug :: proc "c" (core: ^Core, arguments: cstring) {
	descriptor := current_descriptor(core)
	if descriptor == nil {
		return
	}
	is_debugger := descriptor.plugin != nil && descriptor.plugin.isdbg
	if !is_debugger && descriptor.perm & io.PERM_W != 0 {
		// A program cannot be started while its file is open for writing.
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"Cannot debug file (%s) with permissions set to 0x%x.\nReopening the original file in read-only mode.\n",
			descriptor.name,
			descriptor.perm,
		)
		fd := core.file.fd
		io.rz_io_reopen(core.io, fd, io.PERM_R, CREATION_MODE)
		descriptor = io.rz_io_desc_get(core.io, fd)
	}
	path := path_to_debug(core, descriptor)
	if path == nil {
		rz_core_io_file_open(core, core.io.descriptor.fd)
		return
	}
	defer util.free(rawptr(path))
	core.dbg.main_arena_resolved = false
	rebase := rebase_begin(core)
	defer rebase_end(&rebase)

	absolute_path := util.rz_file_abspath(path)
	defer util.free(absolute_path)
	escaped_path := util.rz_str_arg_escape(cstring(absolute_path))
	defer util.free(escaped_path)
	util.free(rawptr(descriptor.uri))
	if util.str_is_empty(arguments) {
		descriptor.uri = util.rz_str_newf("dbg://%s", cstring(escaped_path))
	} else {
		descriptor.uri = util.rz_str_newf("dbg://%s %s", cstring(escaped_path), arguments)
	}
	util.free(rawptr(descriptor.referer))
	descriptor.referer = nil
	enable_debugging(core)
	rz_core_file_reopen(core, descriptor.uri, 0, c.int(Binary_Reload.Always))
	finish_debug_reopen(&rebase)
}

@(private = "file")
stop_process :: proc "contextless" (dbg: ^debug.Debug) {
	debug.rz_debug_kill(dbg, dbg.pid, dbg.tid, SIGKILL)
	for {
		debug.rz_debug_continue(dbg)
		if debug.rz_debug_is_dead(dbg) {
			break
		}
	}
	debug.rz_debug_detach(dbg, dbg.pid)
}

@(private = "file")
attach_debugger :: proc "contextless" (core: ^Core, fallback_pid: c.int) {
	dbg := core.dbg
	pid := fallback_pid
	if core.file != nil {
		pid = io.rz_io_fd_get_pid(core.io, core.file.fd)
		dbg.main_pid = pid
	}
	dbg.pid = -1
	dbg.tid = -1
	dbg.recoil_mode = .None
	dbg.reason = {}
	rz_core_setup_debugger(core, "native", true)
	debug.rz_debug_select(dbg, pid, pid)
}

// The base address from the argument is stored in the configuration. Without a
// valid one the result is the configured address.
@(private = "file")
base_for_reopening :: proc "contextless" (core: ^Core, argument: cstring) -> u64 {
	if argument != nil {
		base := util.rz_num_math_ut64(core.num, argument)
		if base != 0 && base != max(u64) {
			config.rz_config_set_i(core.config, "bin.baddr", base)
			return base
		}
	}
	return config.rz_config_get_i(core.config, "bin.baddr")
}

@(private = "file")
reload_binary :: proc "contextless" (core: ^Core, path: cstring, base: u64, is_debug: bool) -> bool {
	base := base
	if is_debug {
		base = debug.rz_debug_get_baddr(core.dbg, path)
	} else if base == max(u64) {
		base = config.rz_config_get_i(core.config, "bin.baddr")
	}
	is_loaded := rz_core_bin_load(core, path, base)
	rz_core_bin_update_arch_bits(core)
	if !is_loaded {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Error: Failed to reload rbin for: '%s'\n", path)
	}
	return bool(is_loaded)
}

// Opens the current file again and closes everything else. The argument can be
// a base address. The values of load_binary are the ones of Binary_Reload.
// Returns whether the binary was loaded.
@(export)
rz_core_file_reopen :: proc "c" (core: ^Core, argument: cstring, perm, load_binary: c.int) -> c.bool {
	is_debug := bool(config.rz_config_get_b(core.config, "cfg.debug"))
	address := config.rz_config_get_i(core.config, "bin.laddr")
	offset := core.offset
	old_file := core.file
	base := base_for_reopening(core, argument)
	if old_file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "No file opened to reopen\n")
		return false
	}
	old_binary := binary.rz_bin_file_find_by_fd(core.bin, u32(old_file.fd))
	descriptor := io.rz_io_desc_get(core.io, old_file.fd)
	perm := perm if perm != 0 else io.PERM_R
	if is_debug {
		stop_process(core.dbg)
		perm = io.PERM_RWX
	}
	uri: cstring
	if descriptor != nil {
		uri = descriptor.referer if descriptor.referer != nil else descriptor.uri
	}
	if uri == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Unknown file path\n")
		return false
	}
	fallback_pid := descriptor.fd
	path := util.rz_str_dup(uri)
	defer util.free(rawptr(path))
	file := rz_core_file_open(core, path, perm, address)
	if is_debug {
		attach_debugger(core, fallback_pid)
	}

	is_loaded: bool
	if file != nil {
		had_binary := old_binary != nil && binary.rz_bin_file_delete(core.bin, old_binary)
		rz_core_file_close(old_file)
		rz_core_file_set_by_file(core, file)
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"File %s reopened in %s mode\n",
			path,
			cstring("read-write") if perm & io.PERM_W != 0 else cstring("read-only"),
		)
		if load_binary == c.int(Binary_Reload.Always) || (load_binary != 0 && had_binary) {
			is_loaded = reload_binary(core, path, base, is_debug)
			offset = util.rz_num_math_ut64(core.num, "entry0")
		}
		if load_binary == 0 && core.bin.cur != nil && io.rz_io_desc_get(core.io, file.fd) != nil {
			core.bin.cur = nil
		}
	} else {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_core_file_reopen: Cannot reopen file: '%s' with perms 0x%x, attempting to open read-only.\n",
			path,
			perm,
		)
		rz_core_file_set_by_file(core, old_file)
	}
	if core.file != nil {
		io.rz_io_use_fd(core.io, core.file.fd)
		rz_core_block_read(core)
	}
	rz_core_seek(core, offset, true)
	if is_debug {
		rz_core_debug_map_update_flags(core)
		rz_core_reg_update_flags(core)
		rz_core_seek_to_register(core, "PC", false)
	} else {
		load_global_pointer(core)
	}
	io.rz_io_bind(core.io, arch.rz_analysis_get_io_bind(core.analysis))
	rz_core_file_close_all_but(core)
	return c.bool(is_loaded)
}

// Opens the descriptor read-only. After debugging, the program is replaced by
// its file, and the analysis is moved back to the addresses in the file.
@(export)
rz_core_io_file_open :: proc "c" (core: ^Core, fd: c.int) {
	if !util.precondition(core != nil && fd >= 0) {
		return
	}
	if !config.rz_config_get_b(core.config, "cfg.debug") {
		io.rz_io_reopen(core.io, fd, io.PERM_R, CREATION_MODE)
		return
	}
	current := binary.rz_bin_cur(core.bin)
	if current == nil || !util.rz_file_exists(current.file) {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "Cannot open current RzBinFile.\n")
		return
	}
	path := util.rz_str_dup(current.file)
	defer util.free(rawptr(path))
	rebase := rebase_begin(core)
	defer rebase_end(&rebase)
	binary.rz_bin_file_delete_all(core.bin)
	io.rz_io_close_all(core.io)
	config.rz_config_set_b(core.config, "cfg.debug", false)

	file := rz_core_file_open(core, path, io.PERM_R, 0)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file '%s'\n", path)
		return
	}
	core.num.value = u64(file.fd)
	if !rz_core_bin_load(core, path, max(u64)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot load binary info of '%s'.\n", path)
		return
	}
	rz_core_block_read(core)
	rebase_everything(&rebase)
}

// Opens the descriptor with other permissions and makes its maps writable.
@(export)
rz_core_io_file_reopen :: proc "c" (core: ^Core, fd, perm: c.int) {
	if !util.precondition(core != nil && fd >= 0) {
		return
	}
	if !io.rz_io_reopen(core.io, fd, perm, CREATION_MODE) {
		return
	}
	for mapped in binary.elements(io.rz_io_maps(core.io), io.Map) {
		if mapped.fd == fd {
			mapped.perm |= io.PERM_W | io.PERM_X
		}
	}
}

@(private = "file")
reopen_descriptor_in_memory :: proc "c" (user, data: rawptr, id: u32) -> c.bool {
	owner := (^io.Io)(user)
	descriptor := (^io.Descriptor)(data)
	if io.rz_io_desc_is_blockdevice(descriptor) || io.rz_io_desc_is_dbg(descriptor) {
		return true
	}
	if util.strstr(descriptor.uri, "://") != nil {
		return true
	}
	size := io.rz_io_desc_size(descriptor)
	content := ([^]u8)(util.malloc(c.size_t(size)))
	if content == nil {
		return false
	}
	defer util.free(content)
	uri := util.rz_str_newf("malloc://%llu", size)
	defer util.free(rawptr(uri))
	copy := io.rz_io_open_nomap(owner, uri, io.PERM_RW, 0)
	if copy == nil {
		return false
	}
	io.rz_io_desc_read_at(descriptor, 0, content, c.size_t(size))
	io.rz_io_desc_write_at(copy, 0, content, c.size_t(size))
	io.rz_io_desc_exchange(owner, descriptor.fd, copy.fd)
	io.rz_io_desc_close(descriptor)
	return true
}

// Replaces all files by copies in memory, so that writing does not change them.
@(export)
rz_core_file_reopen_in_malloc :: proc "c" (core: ^Core) {
	if core != nil && core.io != nil && core.io.files != nil {
		util.rz_id_storage_foreach(core.io.files, reopen_descriptor_in_memory, core.io)
	}
}
