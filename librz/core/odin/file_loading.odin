// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Loads the binary of the current file: applies its information to the core,
// maps it, runs the scripts for its format and links the libraries it needs.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_cmd :: proc(core: ^Core, command: cstring, log: c.int) -> c.int ---
	rz_core_cmd0 :: proc(core: ^Core, command: cstring) -> c.int ---
	rz_core_run_script :: proc(core: ^Core, file: cstring) -> c.bool ---
}

// Mirrors RZ_BINRC. Data of rizin is installed in the directory of RZ_SDB.
@(private = "file")
SCRIPTS_DIRECTORY :: #config(RZ_SDB, "share/rizin") + "/rc.d"

@(private = "file")
DEX_BASE :: 0x200000

@(private = "file")
LIBRARY_SPACE :: 0x200000

@(private = "file")
DEBUG_SCHEME :: "dbg://"

@(private = "file")
IMPORT_PREFIX :: "sym.imp."

@(private = "file")
Import_Search :: struct {
	bin:     ^binary.Bin,
	name:    cstring,
	address: u64,
	found:   bool,
}

@(private = "file")
is_plugin :: proc "contextless" (plugin: ^binary.Bin_Plugin, name: string) -> bool {
	return plugin != nil && plugin.name != nil && string(plugin.name) == name
}

// Runs a command when the program calls the function for libraries.
@(private = "file")
set_library_breakpoint :: proc "contextless" (core: ^Core, mode, symbol: cstring) {
	item := flag.rz_flag_get(core.flags, symbol)
	if item == nil {
		return
	}
	breakpoint := debug.rz_bp_add_sw(core.dbg.bp, item.offset, 1, io.PERM_X)
	if breakpoint == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot set breakpoint at %s\n", symbol)
		return
	}
	breakpoint.internal = 1
	breakpoint.data = util.rz_str_newf("echo %s: %s", mode, symbol)
}

@(private = "file")
load_for_debugger :: proc "contextless" (
	core: ^Core,
	file: ^Core_File,
	descriptor: ^io.Descriptor,
	uri: cstring,
	base: u64,
) {
	path := cstring(([^]u8)(uri)[len(DEBUG_SCHEME):]) if util.rz_str_startswith(uri, DEBUG_SCHEME) else uri
	debug.rz_debug_select(
		core.dbg,
		io.rz_io_fd_get_pid(core.io, file.fd),
		io.rz_io_fd_get_tid(core.io, file.fd),
	)
	options: binary.Bin_Options
	binary.rz_bin_options_init(&options, file.fd, base, max(u64), false)
	load_options := &options.obj_opts
	load_options.elf_load_sections = config.rz_config_get_bool(core.config, "elf.load.sections")
	load_options.elf_checks_sections = config.rz_config_get_bool(core.config, "elf.checks.sections")
	load_options.elf_checks_segments = config.rz_config_get_bool(core.config, "elf.checks.segments")
	load_options.big_endian = config.rz_config_get_b(core.config, "cfg.bigendian")
	loaded := binary.rz_bin_open(core.bin, path, &options)
	if loaded == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "bin: debug: Cannot open '%s'\n", path)
		return
	}
	push_borrowed(&file.binfiles, loaded)

	if !util.str_is_empty(config.rz_config_get(core.config, "dbg.libs")) {
		rz_core_cmd0(core, ".dmm*")
		set_library_breakpoint(core, "dbg.libs", "sym.imp.dlopen")
		set_library_breakpoint(core, "dbg.libs", "sym.imp.dlmopen")
		set_library_breakpoint(core, "dbg.unlibs", "sym.imp.dlclose")
	}
	rz_core_bin_apply_all_info(core, loaded)
	debug.rz_debug_reg_profile_sync(core.dbg)
	plugin := binary.rz_bin_file_cur_plugin(loaded)
	if plugin == nil || is_plugin(plugin, "any") {
		return
	}
	object := binary.rz_bin_cur_object(core.bin)
	if object != nil && object.info != nil {
		rz_core_bin_set_arch_bits(core, loaded.file, object.info.arch, u16(object.info.bits))
	}
}

@(private = "file")
load_with_io_plugin :: proc "contextless" (core: ^Core, file: ^Core_File, base: u64) {
	if file.fd < 0 {
		return
	}
	io.rz_io_use_fd(core.io, file.fd)
	options: binary.Bin_Options
	rz_core_bin_options_init(core, &options, file.fd, base, 0)
	loaded := binary.rz_bin_open_io(core.bin, &options)
	if loaded == nil {
		return
	}
	push_borrowed(&file.binfiles, loaded)
	rz_core_bin_apply_all_info(core, loaded)
	plugin := binary.rz_bin_file_cur_plugin(loaded)
	object := binary.rz_bin_cur_object(core.bin)
	if plugin == nil || object == nil || object.info == nil {
		return
	}
	if is_plugin(plugin, "any") {
		object.info.bits = arch.rz_asm_get_bits(core.rasm)
	}
	rz_core_bin_set_arch_bits(core, loaded.file, object.info.arch, u16(object.info.bits))
}

// Maps the further DEX files of an APK behind the ones which are loaded.
@(private = "file")
load_further_dex :: proc "c" (user, data: rawptr, id: u32) -> c.bool {
	core := (^Core)(user)
	descriptor := (^io.Descriptor)(data)
	if descriptor.name == nil || !util.rz_str_endswith(descriptor.name, ".dex") {
		return true
	}
	file := core.file
	base: u64 = DEX_BASE
	if loaded := binary.elements(&file.binfiles, binary.Bin_File); len(loaded) != 0 {
		previous := loaded[len(loaded) - 1]
		if opened := io.rz_io_desc_get(core.io, previous.fd); opened != nil {
			base = align_base_address(previous.loadaddr + io.rz_io_desc_size(opened))
		}
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Info,
		nil,
		"Mapping at 0x%08llx with size 0x%08llx %s\n",
		base,
		io.rz_io_desc_size(descriptor),
		descriptor.name,
	)
	io.rz_io_use_fd(core.io, descriptor.fd)
	options: binary.Bin_Options
	rz_core_bin_options_init(core, &options, descriptor.fd, base, 0)
	loaded := binary.rz_bin_open_io(core.bin, &options)
	if loaded == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot load bin file %s.\n", descriptor.name)
		return true
	}
	loaded.loadaddr = base
	push_borrowed(&file.binfiles, loaded)
	rz_core_bin_apply_all_info(core, loaded)
	return true
}

@(private = "file")
load_binary_of :: proc "contextless" (
	core: ^Core,
	file: ^Core_File,
	descriptor: ^io.Descriptor,
	uri: cstring,
	base: u64,
) {
	if descriptor.plugin.isdbg || config.rz_config_get_b(core.config, "cfg.debug") {
		load_for_debugger(core, file, descriptor, uri, base)
	} else {
		load_with_io_plugin(core, file, base)
		if util.rz_str_startswith(uri, "apk://") && core.io.files.size > 1 {
			util.rz_log(#procedure, #file, #line, .Info, nil, "Found multidex APK, mapping extra files\n")
			util.rz_id_storage_foreach(core.io.files, load_further_dex, core)
			config.rz_config_set_b(core.config, "bin.libs", false)
		}
	}
	io.rz_io_use_fd(core.io, descriptor.fd)
}

// Runs all scripts of the user which are in the directory for the format.
@(private = "file")
run_format_scripts :: proc "contextless" (core: ^Core, format: cstring) {
	directory := util.rz_path_home_prefix(SCRIPTS_DIRECTORY)
	defer util.free(directory)
	path := util.rz_str_newf("%s/bin-%s", cstring(directory), format)
	defer util.free(rawptr(path))
	files := util.rz_sys_dir(path)
	if files == nil {
		return
	}
	defer util.rz_list_free(files)
	if files.head != nil {
		util.rz_log(#procedure, #file, #line, .Info, nil, "[binrc] path: '%s'\n", path)
	}
	for node := files.head; node != nil; node = node.next {
		name := cstring(node.val)
		if util.str_is_empty(name) || ([^]u8)(name)[0] == '.' {
			continue
		}
		util.rz_log(#procedure, #file, #line, .Info, nil, "[binrc] loading '%s'\n", name)
		script := util.rz_file_path_join(path, name)
		rz_core_run_script(core, cstring(script))
		util.free(script)
	}
}

@(private = "file")
map_whole_file :: proc "contextless" (core: ^Core, descriptor: ^io.Descriptor, address, size: u64) {
	io.rz_io_map_new(core.io, descriptor.fd, descriptor.perm, 0, address, size)
}

@(private = "file")
map_known_format :: proc "contextless" (
	core: ^Core,
	loaded: ^binary.Bin_File,
	descriptor: ^io.Descriptor,
	address: u64,
) {
	object := binary.rz_bin_cur_object(core.bin)
	if object == nil {
		return
	}
	info := object.info
	has_virtual_addresses := info != nil && info.has_va
	if !has_virtual_addresses {
		config.rz_config_set_i(core.config, "io.va", 0)
	}
	// Formats like the one of malloc:// have no maps.
	if descriptor != nil &&
	   (io.rz_io_desc_is_dbg(descriptor) || binary.vector_length(object.maps) == 0 || !has_virtual_addresses) {
		map_whole_file(core, descriptor, address, io.rz_io_desc_size(descriptor))
	}
	if info != nil {
		rz_core_bin_set_arch_bits(core, loaded.file, info.arch, u16(info.bits))
	} else {
		set_configured_arch_bits(core, loaded)
	}
}

@(private = "file")
set_configured_arch_bits :: proc "contextless" (core: ^Core, loaded: ^binary.Bin_File) {
	bits := u16(config.rz_config_get_i(core.config, "asm.bits"))
	rz_core_bin_set_arch_bits(core, loaded.file, config.rz_config_get(core.config, "asm.arch"), bits)
}

@(private = "file")
map_loaded_file :: proc "contextless" (
	core: ^Core,
	loaded: ^binary.Bin_File,
	plugin: ^binary.Bin_Plugin,
	descriptor: ^io.Descriptor,
	address: u64,
) {
	if plugin == nil || plugin.name == nil {
		if descriptor != nil && (loaded == nil || loaded.curxtr == nil) {
			map_whole_file(core, descriptor, address, io.rz_io_desc_size(descriptor))
		}
		if loaded != nil {
			set_configured_arch_bits(core, loaded)
		}
		return
	}
	if !is_plugin(plugin, "any") {
		map_known_format(core, loaded, descriptor, address)
		return
	}
	if descriptor == nil {
		return
	}
	name := descriptor.name
	is_remote := name != nil && util.rz_str_startswith(name, "rap") && util.strstr(name, "://") != nil
	map_whole_file(core, descriptor, address, max(u64) if is_remote else io.rz_io_desc_size(descriptor))
}

// Determines the global pointer, which code for MIPS uses to access data.
@(private)
load_global_pointer :: proc "contextless" (core: ^Core) {
	if core.rasm == nil || !arch.rz_asm_is_arch(core.rasm, "mips") {
		return
	}
	pointer := util.rz_num_math_ut64(core.num, "loc._gp")
	if pointer == 0 || pointer == max(u64) {
		// The first instructions of the program compute it.
		config.rz_config_set(core.config, "analysis.roregs", "zero")
		rz_core_seek_opt(core, util.rz_num_math_ut64(core.num, "entry"), true, false)
		rz_core_debug_step_one(core, 10)
		config.rz_config_set(core.config, "analysis.roregs", "zero,gp")
		pointer = reg.rz_reg_getv(arch.rz_analysis_get_reg(core.analysis), "gp")
	}
	config.rz_config_set_i(core.config, "analysis.gp", pointer)
}

@(private = "file")
is_open :: proc "contextless" (core: ^Core, name: cstring) -> bool {
	is_other :: proc "c" (user, data: rawptr, id: u32) -> c.bool {
		descriptor := (^io.Descriptor)(data)
		return descriptor.name == nil || descriptor.name != cstring(user)
	}
	return !util.rz_id_storage_foreach(core.io.files, is_other, rawptr(name))
}

@(private = "file")
load_needed_libraries :: proc "contextless" (core: ^Core) {
	libraries := binary.rz_bin_object_get_libs(binary.rz_bin_cur_object(core.bin))
	for library in binary.elements(libraries, u8) {
		name := cstring(library)
		if is_open(core, name) {
			continue
		}
		util.rz_log(#procedure, #file, #line, .Info, nil, "Opening library %s\n", name)
		address := io.rz_io_map_location(core.io, LIBRARY_SPACE)
		if address != max(u64) {
			rz_core_file_loadlib(core, name, address)
		}
	}
}

@(private = "file")
find_import_in_file :: proc "c" (user, data: rawptr, id: u32) -> c.bool {
	search := (^Import_Search)(user)
	file := binary.rz_bin_file_find_by_fd(search.bin, u32((^io.Descriptor)(data).fd))
	if file == nil {
		return true
	}
	for symbol in binary.elements(binary.rz_bin_file_get_symbols(file), binary.Bin_Symbol) {
		if symbol.name != nil && symbol.name == search.name {
			search.address = symbol.vaddr
			search.found = search.address != max(u64)
			return false
		}
	}
	return true
}

@(private = "file")
link_import :: proc "contextless" (core: ^Core, name: cstring) {
	flag_name := util.rz_str_newf(IMPORT_PREFIX + "%s", name)
	defer util.free(rawptr(flag_name))
	filtered := ([^]u8)(flag_name)[len(IMPORT_PREFIX):]
	util.rz_name_filter(filtered, c.int(util.strlen(cstring(filtered))) + 1, true)
	item := flag.rz_flag_get(core.flags, flag_name)
	if item == nil {
		return
	}
	address := item.offset
	search := Import_Search {
		bin  = core.bin,
		name = name,
	}
	util.rz_id_storage_foreach(core.io.files, find_import_in_file, &search)
	if !search.found {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot resolve %s\n", flag_name)
		return
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Info,
		nil,
		"Resolved %s with address 0x%08llx\n",
		flag_name,
		search.address,
	)
	arch.rz_analysis_xrefs_set(core.analysis, address, search.address, .Null)
}

@(private = "file")
link_libraries :: proc "contextless" (core: ^Core) {
	load_needed_libraries(core)
	rz_core_bin_raise(core, 0)
	offset := core.offset
	rz_core_seek(core, util.rz_num_math_ut64(core.num, "entry0"), true)
	config.rz_config_set_b(core.config, "bin.at", true)
	util.rz_log(#procedure, #file, #line, .Info, nil, "Linking imports...\n")
	imports := binary.rz_bin_object_get_imports(binary.rz_bin_cur_object(core.bin))
	for imported in binary.elements(imports, binary.Bin_Import) {
		link_import(core, imported.name)
	}
	rz_core_seek(core, offset, true)
}

// The user stack pointer of m68k is not part of the registers in a core dump.
@(private = "file")
set_user_stack_pointer :: proc "contextless" (core: ^Core, registers: ^reg.Reg) {
	if arch.rz_asm_is_arch(core.rasm, "m68k") {
		reg.rz_reg_setv(registers, "usp", reg.rz_reg_getv(registers, "a7"))
	}
}

// Restores the architecture and the registers of the process.
@(private = "file")
restore_core_dump :: proc "contextless" (core: ^Core, loaded: ^binary.Bin_File, plugin: ^binary.Bin_Plugin) {
	info := plugin.info(loaded) if plugin.info != nil else nil
	if info != nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Info,
			nil,
			"Setting up coredump arch-bits to: %s-%d\n",
			info.arch,
			info.bits,
		)
		config.rz_config_set(core.config, "asm.arch", info.arch)
		config.rz_config_set_i(core.config, "asm.bits", u64(info.bits))
		binary.rz_bin_info_free(info)
	}
	state := loaded.o.regstate
	if state == nil {
		return
	}
	registers := arch.rz_analysis_get_reg(core.analysis)
	if reg.rz_reg_arena_set_bytes(registers, state) != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Setting up coredump: Problem while setting the registers\n",
		)
	} else {
		set_user_stack_pointer(core, registers)
		util.rz_log(#procedure, #file, #line, .Info, nil, "Setting up coredump: Registers have been set\n")
	}
	if util.str_is_empty(registers.reg_profile_text) {
		return
	}
	reg.rz_reg_set_profile_string(core.dbg.reg, registers.reg_profile_text)
	if reg.rz_reg_arena_set_bytes(core.dbg.reg, state) != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Setting up coredump: Problem while setting debug registers\n",
		)
	} else {
		set_user_stack_pointer(core, core.dbg.reg)
	}
}

// Loads the binary of the current file, whose URI is used if none is given. A
// base address of max(u64) selects the one from the file.
@(export)
rz_core_bin_load :: proc "c" (core: ^Core, uri: cstring, base: u64) -> c.bool {
	if !util.precondition(core != nil) {
		return false
	}
	file := core.file
	if file == nil {
		return false
	}
	descriptor := io.rz_io_desc_get(core.io, file.fd)
	address := config.rz_config_get_i(core.config, "bin.laddr")
	uri := uri
	if descriptor != nil && util.str_is_empty(uri) {
		uri = descriptor.name
	}
	if util.str_is_empty(uri) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_core_bin_load: no file specified\n")
		return false
	}
	if descriptor != nil && descriptor.plugin != nil {
		load_binary_of(core, file, descriptor, uri, base)
	}

	loaded := binary.rz_bin_cur(core.bin)
	if loaded != nil && descriptor != nil {
		loaded.fd = descriptor.fd
	}
	plugin := binary.rz_bin_file_cur_plugin(loaded)
	if plugin != nil {
		if plugin.strfilter != 0 {
			filter := [2]u8{u8(plugin.strfilter), 0}
			config.rz_config_set(core.config, "bin.str.filter", cstring(&filter[0]))
		}
		if plugin.name != nil {
			run_format_scripts(core, plugin.name)
		}
	}
	if command := config.rz_config_get(core.config, "cmd.load"); !util.str_is_empty(command) {
		rz_core_cmd(core, command, 0)
	}
	map_loaded_file(core, loaded, plugin, descriptor, address)
	if descriptor != nil && config.rz_config_get_i(core.config, "io.exec") != 0 {
		descriptor.perm |= io.PERM_X
	}
	if !config.rz_config_get_b(core.config, "cfg.debug") {
		load_global_pointer(core)
	}
	if config.rz_config_get_b(core.config, "bin.libs") {
		link_libraries(core)
	}
	if plugin != nil && plugin.file_type != nil && plugin.file_type(loaded) == .Core {
		restore_core_dump(core, loaded, plugin)
	}
	return true
}
