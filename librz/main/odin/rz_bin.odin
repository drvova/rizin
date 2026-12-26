// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rz-bin: the options, the configuration and the printing of a binary.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import demangler "rz:demangler/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_init :: proc(state: ^core.Command_Output, mode: core.Output_Mode, target: ^core.Core) -> c.bool ---
	rz_cmd_state_output_fini :: proc(state: ^core.Command_Output) ---
	rz_cmd_state_output_print :: proc(state: ^core.Command_Output, console: ^cons.Cons) ---
}

@(private = "file")
NO_ADDRESS :: max(u64)

// The texts belong to the command line, and can be nil.
Bin_Tool :: struct {
	using target:   core.Core,
	mode:           core.Output_Mode,
	// BIN_REQ_*
	actions:        u64,
	has_raw_string: bool,
	arch:           cstring,
	machine:        cstring,
	bits:           c.int,
	base_address:   u64,
	load_address:   u64,
	// The address of -@ and -m.
	address:        u64,
	name:           cstring,
	plugin:         cstring,
	query:          cstring,
	checksums:      cstring,
	language:       cstring,
	// The argument of -C.
	creation:       cstring,
	operation:      cstring,
	output:         cstring,
	path:           cstring,
}

@(private = "file")
load_bin_plugins :: proc "contextless" (tool: ^Bin_Tool) {
	add_demangler :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return demangler.rz_demangler_plugin_add((^demangler.Demangler)(user), (^demangler.Demangler_Plugin)(data))
	}
	remove_demangler :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return demangler.rz_demangler_plugin_del((^demangler.Demangler)(user), (^demangler.Demangler_Plugin)(data))
	}
	add_bin :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return binary.rz_bin_plugin_add((^binary.Bin)(user), (^binary.Bin_Plugin)(data))
	}
	remove_bin :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return binary.rz_bin_plugin_del((^binary.Bin)(user), (^binary.Bin_Plugin)(data))
	}
	add_xtr :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return binary.rz_bin_xtr_plugin_add((^binary.Bin)(user), (^binary.Bin_Xtr_Plugin)(data))
	}
	remove_xtr :: proc "c" (_: ^util.Lib_Plugin, user, data: rawptr) -> c.bool {
		return binary.rz_bin_xtr_plugin_del((^binary.Bin)(user), (^binary.Bin_Xtr_Plugin)(data))
	}
	if util.rz_sys_getenv_as_bool("RZ_NOPLUGINS", false) {
		return
	}
	lib := util.rz_lib_new(nil, nil)
	defer util.rz_lib_free(lib)
	util.rz_lib_add_handler(lib, LIB_DEMANGLER, "demangler plugins", add_demangler, remove_demangler, tool.bin.demangler)
	util.rz_lib_add_handler(lib, LIB_BIN, "bin plugins", add_bin, remove_bin, tool.bin)
	util.rz_lib_add_handler(lib, LIB_BIN_XTR, "bin xtr plugins", add_xtr, remove_xtr, tool.bin)
	open_plugin_directories(lib, tool.sys_path)
}

@(private = "file")
set_from_environment :: proc "contextless" (settings: ^config.Config, variable, name: cstring) {
	if value := util.rz_sys_getenv(variable); value != nil {
		config.rz_config_set(settings, name, cstring(value))
		util.free(value)
	}
}

@(private = "file")
configure_from_environment :: proc "contextless" (settings: ^config.Config) {
	if path := util.rz_sys_getenv("RZ_CONFIG"); path != nil {
		if stored := util.sdb_new(nil, cstring(path), 0); stored != nil {
			config.rz_serialize_config_load(stored, settings, nil)
			util.sdb_free(stored)
		} else {
			libc.fprintf(libc.stderr, "Cannot open file specified in RZ_CONFIG\n")
		}
		util.free(path)
	}
	set_from_environment(settings, "RZ_BIN_LANG", "bin.lang")
	set_from_environment(settings, "RZ_BIN_DEMANGLE", "bin.demangle")
	if length := cstring(util.rz_sys_getenv("RZ_BIN_MAXSTRBUF")); length != nil {
		if util.rz_num_is_valid_input(nil, length) != 0 {
			config.rz_config_set_i(settings, "search.str.max_length", util.rz_num_math_ut64(nil, length))
		}
		util.free(rawptr(length))
	}
	set_from_environment(settings, "RZ_BIN_STRFILTER", "bin.str.filter")
	set_from_environment(settings, "RZ_BIN_STRPURGE", "bin.str.purge")
	if server := util.rz_sys_getenv("RZ_BIN_PDBSERVER"); server != nil {
		config.rz_config_set_string(settings, "pdb.server", cstring(server))
		util.free(server)
	}
	set_from_environment(settings, "RZ_COLOR", "scr.color")
	set_from_environment(settings, "RZ_UTF8", "scr.utf8")
}

// Selects an action. Repeating its option selects next instead, if it is not 0.
@(private = "file")
select_action :: proc "contextless" (tool: ^Bin_Tool, action: u64, next: u64 = 0) {
	if next != 0 && tool.actions & action != 0 {
		tool.actions = tool.actions &~ action | next
	} else {
		tool.actions |= action
	}
}

@(private = "file")
ALL_INFORMATION :: binary.BIN_REQ_CLASSES |
	binary.BIN_REQ_IMPORTS |
	binary.BIN_REQ_SYMBOLS |
	binary.BIN_REQ_SECTIONS |
	binary.BIN_REQ_SEGMENTS |
	binary.BIN_REQ_SECTIONS_MAPPING |
	binary.BIN_REQ_STRINGS |
	binary.BIN_REQ_SIZE |
	binary.BIN_REQ_INFO |
	binary.BIN_REQ_FIELDS |
	binary.BIN_REQ_DWARF |
	binary.BIN_REQ_ENTRIES |
	binary.BIN_REQ_INITFINI |
	binary.BIN_REQ_MAIN |
	binary.BIN_REQ_LIBS |
	binary.BIN_REQ_RELOCS |
	binary.BIN_REQ_VERSIONINFO

@(private = "file")
set_demangling :: proc "contextless" (tool: ^Bin_Tool, options: ^util.Getopt) {
	language := options.argv[options.ind]
	if language != nil {
		symbol := options.argv[options.ind + 1]
		if symbol != nil && (symbol == "" || symbol == "all") {
			config.rz_config_set(tool.config, "bin.lang", language)
			config.rz_config_set(tool.config, "bin.demangle", "true")
			options.ind += 2
			return
		}
	}
	tool.language = language
}

@(private = "file")
set_string_lengths :: proc "contextless" (tool: ^Bin_Tool, lengths: cstring) {
	config.rz_config_set_i(tool.config, "search.str.min_length", util.rz_num_math_ut64(nil, lengths))
	if separator := libc.strchr(lengths, ':'); separator != nil {
		maximum := util.rz_num_math_ut64(nil, cstring(separator[1:]))
		config.rz_config_set_i(tool.config, "search.str.max_length", maximum)
	}
}

// Handles one option. The exit code is only valid if the program ends here.
@(private = "file")
set_bin_option :: proc "contextless" (tool: ^Bin_Tool, option: c.int, options: ^util.Getopt) -> (code: c.int, ends: bool) {
	argument := options.arg
	switch option {
	case 'g':
		tool.actions |= ALL_INFORMATION
	case 'V':
		select_action(tool, binary.BIN_REQ_VERSIONINFO)
	case 'T':
		select_action(tool, binary.BIN_REQ_SIGNATURE)
	case 'w':
		select_action(tool, binary.BIN_REQ_TRYCATCH)
	case 'q':
		tool.mode = .Quietest if tool.mode == .Quiet else .Quiet
	case 'j':
		tool.mode = .Json
	case 'A':
		select_action(tool, binary.BIN_REQ_LISTARCHS)
	case 'a':
		tool.arch = argument
	case 'C':
		select_action(tool, binary.BIN_REQ_CREATE)
		tool.creation = argument
	case 'u':
		tool.bin.filter = 0
	case 'k':
		tool.query = argument
	case 'K':
		tool.checksums = argument
	case 'c':
		select_action(tool, binary.BIN_REQ_CLASSES, binary.BIN_REQ_CLASSES_SOURCES)
	case 'f':
		tool.machine = argument
	case 'F':
		tool.plugin = argument
	case 'b':
		tool.bits = c.int(util.rz_num_math_ut64(nil, argument))
	case 'm':
		tool.address = util.rz_num_math_ut64(nil, argument)
		select_action(tool, binary.BIN_REQ_SRCLINE)
	case 'i':
		select_action(tool, binary.BIN_REQ_IMPORTS)
	case 's':
		select_action(tool, binary.BIN_REQ_SYMBOLS)
	case 'S':
		if tool.actions & binary.BIN_REQ_SEGMENTS != 0 {
			select_action(tool, binary.BIN_REQ_SEGMENTS, binary.BIN_REQ_SECTIONS_MAPPING)
		} else {
			select_action(tool, binary.BIN_REQ_SECTIONS, binary.BIN_REQ_SEGMENTS)
		}
	case 'z':
		if tool.actions & binary.BIN_REQ_STRINGS != 0 {
			tool.has_raw_string = true
		}
		select_action(tool, binary.BIN_REQ_STRINGS)
	case 'Z':
		select_action(tool, binary.BIN_REQ_SIZE)
	case 'I':
		select_action(tool, binary.BIN_REQ_INFO)
	case 'H':
		select_action(tool, binary.BIN_REQ_FIELDS)
	case 'd':
		if tool.actions & binary.BIN_REQ_DWARF != 0 {
			select_action(tool, binary.BIN_REQ_DEBUGINFOD)
		}
		select_action(tool, binary.BIN_REQ_DWARF)
	case 'P':
		select_action(tool, binary.BIN_REQ_PDB, binary.BIN_REQ_PDB_DWNLD)
	case 'D':
		set_demangling(tool, options)
	case 'e':
		select_action(tool, binary.BIN_REQ_ENTRIES, binary.BIN_REQ_INITFINI)
	case 'E':
		select_action(tool, binary.BIN_REQ_EXPORTS)
	case 'U':
		select_action(tool, binary.BIN_REQ_RESOURCES)
	case 'Q':
		select_action(tool, binary.BIN_REQ_DLOPEN)
	case 'M':
		select_action(tool, binary.BIN_REQ_MAIN)
	case 'l':
		select_action(tool, binary.BIN_REQ_LIBS)
	case 'R':
		select_action(tool, binary.BIN_REQ_RELOCS)
	case 'Y':
		select_action(tool, binary.BIN_REQ_BASEFIND)
	case 'x':
		select_action(tool, binary.BIN_REQ_EXTRACT)
	case 'O':
		tool.operation = argument
		select_action(tool, binary.BIN_REQ_OPERATION)
		if ([^]u8)(argument)[0] == 'c' {
			util.rz_sys_setenv("RZ_BIN_CODESIGN_VERBOSE", "1")
		}
		if argument == "help" || argument == "?" || argument == "h" {
			print_bin_operation_help()
			return 0, true
		}
		if options.ind == options.argc {
			libc.fprintf(libc.stderr, "Missing filename\n")
			return 1, true
		}
	case 'o':
		tool.output = argument
	case 'p':
		tool.io.va = 0
	case 'v':
		return rz_main_version_print(tool.sys_path, "rz-bin"), true
	case 'L':
		select_action(tool, binary.BIN_REQ_LISTPLUGINS)
	case 'G':
		tool.load_address = util.rz_num_math_ut64(nil, argument)
		if tool.load_address == NO_ADDRESS {
			tool.io.va = 0
		}
	case 'B':
		tool.base_address = util.rz_num_math_ut64(nil, argument)
	case '@':
		tool.address = util.rz_num_math_ut64(nil, argument)
		if tool.address == 0 && ([^]u8)(argument)[0] != '0' {
			tool.address = NO_ADDRESS
		}
	case 'n':
		tool.name = argument
	case 'N':
		set_string_lengths(tool, argument)
	case 'h':
		print_bin_help()
		return 1, true
	case:
		select_action(tool, binary.BIN_REQ_HELP)
	}
	return 0, false
}

// Prints all plugins, or the plugin name if it is not nil. Returns whether it exists.
@(private = "file")
list_bin_plugins :: proc "contextless" (tool: ^Bin_Tool, name: cstring) -> bool {
	tool.bin.cb_printf = util.rz_cb_default_printf
	is_quiet := tool.mode == .Quiet || tool.mode == .Quietest
	if name != nil {
		writer := util.pj_new()
		if writer == nil {
			return false
		}
		defer util.pj_free(writer)
		format: c.int
		if tool.mode == .Json {
			format = 'j'
		} else if is_quiet {
			format = 'q'
		}
		binary.rz_bin_list_plugin(tool.bin, name, writer, format) or_return
		if tool.mode == .Json {
			cons.rz_cons_println(tool.cons, cstring(util.pj_string(writer)))
			cons.rz_cons_flush(tool.cons)
		}
		return true
	}
	mode := tool.mode
	if is_quiet {
		mode = .Quiet
	}
	state: core.Command_Output
	rz_cmd_state_output_init(&state, mode, nil)
	rz_core_bin_plugins_print(tool.bin, &state, tool.cons)
	rz_cmd_state_output_print(&state, tool.cons)
	cons.rz_cons_flush(tool.cons)
	rz_cmd_state_output_fini(&state)
	return true
}

@(private = "file")
open_bin_file :: proc "contextless" (tool: ^Bin_Tool, descriptor: c.int) -> ^binary.Bin_File {
	binary.rz_bin_force_plugin(tool.bin, tool.plugin)
	binary.rz_bin_load_filter(tool.bin, tool.actions)
	options: binary.Bin_Options
	binary.rz_bin_options_init(&options, descriptor, tool.base_address, tool.load_address, false)
	options.obj_opts.elf_load_sections = config.rz_config_get_bool(tool.config, "elf.load.sections")
	options.obj_opts.elf_checks_sections = config.rz_config_get_bool(tool.config, "elf.checks.sections")
	options.obj_opts.elf_checks_segments = config.rz_config_get_bool(tool.config, "elf.checks.segments")
	options.obj_opts.big_endian = config.rz_config_get_b(tool.config, "cfg.bigendian")
	if file := binary.rz_bin_open(tool.bin, tool.path, &options); file != nil {
		return file
	}
	// Without a known format it consists of plain bytes.
	options.pluginname = "any"
	return binary.rz_bin_open(tool.bin, tool.path, &options)
}

@(private = "file")
run_query :: proc "contextless" (tool: ^Bin_Tool) {
	if tool.query != "-" {
		util.sdb_query(tool.bin.cur.sdb, tool.query)
		return
	}
	for {
		line := read_stdin_line()
		if line == nil {
			return
		}
		util.sdb_query(tool.bin.cur.sdb, line)
		util.free(rawptr(line))
	}
}

// Mirrors the RZ_CORE_BIN_ACC_* bits for rz_core_bin_print().
@(private = "file")
information_mask :: proc "contextless" (actions: u64) -> (mask: u32) {
	Information :: struct {
		action: u64,
		bit:    u32,
	}
	@(static, rodata)
	INFORMATION := [?]Information {
		{binary.BIN_REQ_SECTIONS, 0x80},
		{binary.BIN_REQ_SEGMENTS, 0x400000},
		{binary.BIN_REQ_ENTRIES, 0x8},
		{binary.BIN_REQ_INITFINI, 0x200000},
		{binary.BIN_REQ_MAIN, 0x4},
		{binary.BIN_REQ_IMPORTS, 0x20},
		{binary.BIN_REQ_CLASSES, 0x400},
		{binary.BIN_REQ_SYMBOLS, 0x40},
		{binary.BIN_REQ_EXPORTS, 0x8000},
		{binary.BIN_REQ_RESOURCES, 0x100000},
		{binary.BIN_REQ_STRINGS, 0x1},
		{binary.BIN_REQ_INFO, 0x2},
		{binary.BIN_REQ_FIELDS, 0x100},
		{binary.BIN_REQ_LIBS, 0x200},
		{binary.BIN_REQ_RELOCS, 0x10},
		{binary.BIN_REQ_DWARF, 0x800},
		{binary.BIN_REQ_PDB, 0x2000},
		{binary.BIN_REQ_SIZE, 0x1000},
		{binary.BIN_REQ_VERSIONINFO, 0x10000},
		{binary.BIN_REQ_SIGNATURE, 0x20000},
		{binary.BIN_REQ_SECTIONS_MAPPING, 0x40000000},
		{binary.BIN_REQ_BASEFIND, 0x800000},
		{binary.BIN_REQ_TRYCATCH, 0x20000000},
	}
	for information in INFORMATION {
		if actions & information.action != 0 {
			mask |= information.bit
		}
	}
	return
}

// Starts a member of the output with its title, or as a key of the JSON object.
@(private = "file")
begin_bin_output :: proc "contextless" (
	tool: ^Bin_Tool,
	all: ^core.Command_Output,
	mode: core.Output_Mode,
	title, key: cstring,
) -> (
	state: core.Command_Output,
) {
	rz_cmd_state_output_init(&state, mode, tool)
	#partial switch mode {
	case .Table, .Standard:
		cons.rz_cons_printf(tool.cons, "[%s]\n", title)
	case .Json:
		util.pj_k(all.d.pj, key)
	}
	return
}

@(private = "file")
end_bin_output :: proc "contextless" (tool: ^Bin_Tool, all, state: ^core.Command_Output) {
	#partial switch state.mode {
	case .Table:
		text := util.rz_table_tostring(state.d.t)
		if text != nil {
			cons.rz_cons_printf(tool.cons, "%s\n", text)
			util.free(text)
		}
	case .Json:
		util.pj_raw(all.d.pj, cstring(util.pj_string(state.d.pj)))
	}
	rz_cmd_state_output_fini(state)
}

@(private = "file")
print_bin_archs :: proc "contextless" (tool: ^Bin_Tool, all: ^core.Command_Output) {
	mode: core.Output_Mode = .Table if tool.mode == .Standard else tool.mode
	state := begin_bin_output(tool, all, mode, "Archs", "archs")
	rz_core_bin_archs_print(tool, tool.bin, &state)
	end_bin_output(tool, all, &state)
}

@(private = "file")
print_class_sources :: proc "contextless" (tool: ^Bin_Tool, all: ^core.Command_Output) {
	state := begin_bin_output(tool, all, tool.mode, "Classes source", "classes source")
	if file := binary.rz_bin_cur(tool.bin); file != nil {
		rz_core_bin_class_as_source_print(tool, file, nil)
	}
	end_bin_output(tool, all, &state)
}

// Returns the exit code.
@(private = "file")
download_pdb :: proc "contextless" (tool: ^Bin_Tool, writer: ^util.Pj) -> c.int {
	options := binary.Pdb_Options {
		symbol_server = config.rz_config_get_string(tool.config, "pdb.server"),
		extract       = config.rz_config_get_bool(tool.config, "pdb.extract"),
	}
	set_from_environment(tool.config, "RZ_BIN_SYMSTORE", "pdb.symstore")
	options.symbol_store_path = config.rz_config_get_string(tool.config, "pdb.symstore")
	return binary.rz_bin_pdb_download(tool.bin, writer, c.int(writer != nil), &options, tool.cons)
}

@(private = "file")
configure_debuginfod :: proc "contextless" (tool: ^Bin_Tool) {
	config.rz_config_set_b(tool.config, "bin.dbginfo.debuginfod", true)
	urls := util.rz_sys_getenv("RZ_BIN_DEBUGINFOD_URLS")
	if !util.str_is_empty(cstring(urls)) {
		config.rz_config_set(tool.config, "bin.dbginfo.debuginfod_urls", cstring(urls))
	}
	util.free(urls)
}

// Prints what the options select. Returns the exit code.
@(private = "file")
print_bin_information :: proc "contextless" (tool: ^Bin_Tool, file: ^binary.Bin_File) -> (code: c.int) {
	tool.bin.cb_printf = util.Printf_Callback(rawptr(cons.rz_cons_printf))
	if tool.cons != nil && tool.cons.current != nil {
		tool.cons.current.is_interactive = false
	}
	checksums: ^util.List
	if !util.str_is_empty(tool.checksums) {
		checksums = util.rz_str_split_duplist_n(tool.checksums, ",", 0, true)
		if checksums == nil {
			return 1
		}
	}
	defer util.rz_list_free(checksums)
	state: core.Command_Output
	if !rz_cmd_state_output_init(&state, tool.mode, tool) {
		return 1
	}
	writer := state.d.pj if tool.mode == .Json else nil
	if writer != nil {
		util.pj_o(writer)
	}
	if tool.has_raw_string {
		print_raw_strings(tool, file, writer)
	}
	has_arch := tool.arch != nil && tool.bits != 0
	if tool.actions & binary.BIN_REQ_LISTARCHS != 0 ||
	   has_arch && !binary.rz_bin_select(tool.bin, tool.arch, tool.bits, tool.machine, nil) {
		print_bin_archs(tool, &state)
	}
	if tool.actions & binary.BIN_REQ_PDB_DWNLD != 0 {
		code = download_pdb(tool, writer)
	}
	if tool.actions & binary.BIN_REQ_DEBUGINFOD != 0 {
		configure_debuginfod(tool)
	}
	set_from_environment(tool.config, "RZ_BIN_PREFIX", "bin.prefix")

	filter := core.Bin_Filter{tool.address, tool.name}
	rz_core_bin_apply_config(tool, file)
	rz_core_bin_print(tool, file, information_mask(tool.actions), &filter, &state, checksums)
	if tool.actions & binary.BIN_REQ_CLASSES_SOURCES != 0 {
		print_class_sources(tool, &state)
	}
	if writer != nil {
		util.pj_end(writer)
		cons.rz_cons_printf(tool.cons, "%s\n", cstring(util.pj_string(writer)))
	}
	rz_cmd_state_output_fini(&state)
	// What follows is mostly written to stdout directly.
	cons.rz_cons_flush(tool.cons)
	run_bin_operations(tool, file)
	return
}

@(private = "file")
run_on_bin :: proc "contextless" (tool: ^Bin_Tool) -> c.int {
	opened := rz_core_file_open(tool, tool.path, io.PERM_R, 0)
	if opened == nil {
		libc.fprintf(libc.stderr, "rz_core: Cannot open file '%s'\n", tool.path)
		return 1
	}
	defer rz_core_file_close(opened)
	descriptor := io.rz_io_fd_get_current(tool.io)
	if descriptor == -1 {
		libc.fprintf(libc.stderr, "rz_core: Cannot open file '%s'\n", tool.path)
		return 1
	}
	file := open_bin_file(tool, descriptor)
	if file == nil {
		log_tool_error("rz-bin: Cannot open file\n")
		return 1
	}
	// Selects a binary inside of the file if the options select none.
	rz_core_bin_update_arch_bits(tool)
	if tool.base_address != NO_ADDRESS {
		binary.rz_bin_set_baddr(tool.bin, tool.base_address)
	}
	if !tool.has_raw_string && file.o != nil {
		binary.rz_bin_object_reset_strings(tool.bin, file, file.o)
	}
	if tool.query != nil {
		if tool.has_raw_string && tool.mode != .Json {
			print_raw_strings(tool, file, nil)
		}
		run_query(tool)
		return 0
	}
	return print_bin_information(tool, file)
}

// Loads the library in a child process, because its constructors can do anything.
@(private = "file")
show_dlopen_address :: proc "contextless" (tool: ^Bin_Tool) -> c.int {
	child := util.rz_sys_fork()
	if child == -1 {
		return 1
	}
	if child > 0 {
		status: c.int
		posix.waitpid(posix.pid_t(child), &status, {})
		if !posix.WIFEXITED(status) {
			libc.fprintf(libc.stderr, "Cannot open the '%s' library\n", tool.path)
			return 1
		}
		return posix.WEXITSTATUS(status)
	}
	if library := util.rz_sys_dlopen(tool.path); library != nil {
		libc.fprintf(libc.stderr, "%s is loaded at 0x%llx\n", tool.path, u64(uintptr(library)))
		util.rz_sys_dlclose(library)
		return 0
	}
	libc.fprintf(libc.stderr, "Cannot open the '%s' library\n", tool.path)
	return 0
}

@(private = "file")
run_bin_tool :: proc "contextless" (tool: ^Bin_Tool, argc: c.int, argv: [^]cstring) -> c.int {
	load_bin_plugins(tool)
	configure_from_environment(tool.config)
	options: util.Getopt
	util.rz_getopt_init(
		&options,
		argc,
		argv,
		raw_data(string("DjgAf:F:a:B:G:b:cC:k:K:dD:Mm:n:N:@:isSVIHeEUlRwO:o:pPqQrTvLhuxYzZ")),
	)
	for {
		option := util.rz_getopt_next(&options)
		if option == -1 {
			break
		}
		if code, ends := set_bin_option(tool, option, &options); ends {
			return code
		}
	}
	if tool.machine != nil && (tool.arch == nil || tool.bits == 0) {
		log_tool_error("Selecting a machine requires [arch] and [bits].\n")
		tool.machine = nil
	}
	if tool.actions & binary.BIN_REQ_LISTPLUGINS != 0 {
		return 0 if list_bin_plugins(tool, argv[options.ind]) else 1
	}
	if tool.language != nil {
		if argc - options.ind < 2 {
			print_bin_usage()
			return 1
		}
		return 0 if demangle_with_bin_tool(tool, argv[options.ind + 1]) else 1
	}
	tool.path = argv[options.ind]
	if tool.path != nil && tool.path == "" {
		libc.fprintf(libc.stderr, "Cannot open empty path\n")
		return 1
	}
	if tool.query == nil &&
	   (tool.actions & binary.BIN_REQ_HELP != 0 || tool.actions == binary.BIN_REQ_UNK || tool.path == nil) {
		print_bin_usage()
		return 1
	}
	if tool.arch != nil {
		if separator := libc.strchr(tool.arch, '_'); separator != nil {
			separator[0] = 0
			tool.bits = c.int(util.rz_num_math_ut64(nil, cstring(separator[1:])))
		}
	}
	if tool.actions & binary.BIN_REQ_CREATE != 0 {
		return 0 if create_bin(tool) else 1
	}
	if tool.has_raw_string {
		tool.actions &~= binary.BIN_REQ_STRINGS
	}
	if tool.path == nil {
		libc.fprintf(libc.stderr, "Missing file.\n")
		return 1
	}
	if tool.actions & binary.BIN_REQ_DLOPEN != 0 {
		return show_dlopen_address(tool)
	}
	return run_on_bin(tool)
}

@(export)
rz_main_rz_bin :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	tool := Bin_Tool {
		mode         = .Standard,
		base_address = NO_ADDRESS,
		load_address = NO_ADDRESS,
		address      = NO_ADDRESS,
	}
	rz_core_init(&tool)
	defer rz_core_fini(&tool)
	return run_bin_tool(&tool, argc, argv)
}
