// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rizin: the options and the way from them to the prompt.
package rz_main

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

// The value of --cmd-catalog, behind those of the short options.
@(private = "file")
OPTION_COMMAND_CATALOG :: 0x100
// Mirrors RZ_CORE_LOADLIBS_ALL.
@(private = "file")
ALL_PLUGIN_PLACES :: -1

// Without an address in the options.
NO_OPTION_ADDRESS :: max(u64)

Debug_Mode :: enum {
	None,
	// The path of a program or the id of a process.
	Program,
	// An URI, or the backend was selected.
	Backend,
}

Bin_Loading :: enum {
	All,
	Nothing,
	Structures,
}

Byte_Order :: enum {
	Unset,
	Little,
	Big,
}

// The arguments of the options belong to the command line, and are nil if missing.
Rizin :: struct {
	target:           ^core.Core,
	argc:             c.int,
	argv:             [^]cstring,
	// The index of the first argument that was not used.
	next_argument:    c.int,
	// Of cstring
	commands:         ^util.List,
	assignments:      ^util.List,
	scripts:          ^util.List,
	early_scripts:    ^util.List,
	help_level:       int,
	// 1 for a simple analysis, up to 3.
	analysis_level:   int,
	// How often -z was given.
	string_level:     c.int,
	debug_mode:       Debug_Mode,
	// Owned
	backend:          cstring,
	arch:             cstring,
	bits:             cstring,
	os:               cstring,
	byte_order:       Byte_Order,
	bin_plugin:       cstring,
	bin_loading:      Bin_Loading,
	base_address:     u64,
	map_address:      u64,
	// The argument of -s or -m.
	seek:             cstring,
	seek_address:     u64,
	permissions:      c.int,
	project:          cstring,
	// The directives of -R and the temporary profile for them, both owned.
	directives:       cstring,
	directives_path:  cstring,
	has_profile:      bool,
	is_quiet:         bool,
	quits_at_once:    bool,
	uses_rc:          bool,
	uses_plugins:     bool,
	computes_hashes:  bool,
	is_connected:     bool,
	is_whole_file:    bool,
	has_zeros:        bool,
	merges_stderr:    bool,
	drops_stderr:     bool,
	lists_io_plugins: bool,
	prints_catalog:   bool,
	has_error:        bool,
	// The file to open or its URI, owned. Can be nil.
	path:             cstring,
	file:             ^core.Core_File,
	descriptor:       ^io.Descriptor,
	// Owned, removed at the end.
	downloaded_path:  cstring,
}

// The arguments must live as long as the returned value.
@(private = "file")
new_rizin :: proc "contextless" (argc: c.int, argv: [^]cstring) -> Rizin {
	return Rizin {
		argc = argc,
		argv = argv,
		next_argument = 1,
		commands = util.rz_list_new(),
		assignments = util.rz_list_new(),
		scripts = util.rz_list_new(),
		early_scripts = util.rz_list_new(),
		backend = util.rz_str_dup("native"),
		base_address = NO_OPTION_ADDRESS,
		seek_address = NO_OPTION_ADDRESS,
		permissions = io.PERM_RX,
		uses_rc = true,
		uses_plugins = true,
		computes_hashes = true,
	}
}

@(private = "file")
remove_temporary_file :: proc "contextless" (path: cstring) {
	if path != nil {
		util.rz_file_rm(path)
		util.free(rawptr(path))
	}
}

// Ends the debugged process, unless it has to survive, and frees everything.
@(private = "file")
free_rizin :: proc "contextless" (r: ^Rizin) {
	if target := r.target; target != nil {
		debugger := target.dbg
		if !debug.rz_debug_is_dead(debugger) {
			if !cons.rz_cons_is_interactive(target.cons) &&
			   config.rz_config_get_i(target.config, "dbg.exitkills") != 0 &&
			   debug.rz_debug_can_kill(debugger) {
				debug.rz_debug_kill(debugger, debugger.pid, debugger.tid, c.int(posix.SIGKILL))
			}
			debug.rz_debug_detach(debugger, debugger.pid)
		}
		core.rz_core_task_sync_end(&target.tasks)
		remove_temporary_file(r.downloaded_path)
		cons.rz_cons_set_raw(target.cons, false)
		core.rz_core_free(target)
	}
	util.rz_list_free(r.commands)
	util.rz_list_free(r.assignments)
	util.rz_list_free(r.scripts)
	util.rz_list_free(r.early_scripts)
	util.free(rawptr(r.backend))
	util.free(rawptr(r.path))
	util.free(rawptr(r.directives))
	remove_temporary_file(r.directives_path)
}

// Replaces an owned text by value, which gets owned.
replace_text :: proc "contextless" (text: ^cstring, value: cstring) {
	util.free(rawptr(text^))
	text^ = value
}

// Sets scr.color for the terminal. The rizinrc and the options can still change it.
@(private = "file")
set_default_colors :: proc "contextless" (settings: ^config.Config) {
	color := cstring(util.rz_sys_getenv("RZ_COLOR"))
	defer util.free(rawptr(color))
	if util.rz_is_valid_input_num_value(nil, color) {
		config.rz_config_set_i(settings, "scr.color", util.rz_num_math_ut64(nil, color))
		return
	}
	has_true_color :: proc "contextless" (terminal: cstring) -> bool {
		return bool(util.rz_str_endswith(terminal, "truecolor")) || bool(util.rz_str_endswith(terminal, "24bit"))
	}
	if terminal := cstring(util.rz_sys_getenv("COLORTERM")); terminal != nil {
		if has_true_color(terminal) {
			config.rz_config_set_i(settings, "scr.color", u64(cons.Color_Mode.Mode_True))
		}
		util.free(rawptr(terminal))
		return
	}
	terminal := cstring(util.rz_sys_getenv("TERM"))
	if terminal == nil {
		return
	}
	defer util.free(rawptr(terminal))
	switch {
	case has_true_color(terminal):
		config.rz_config_set_i(settings, "scr.color", u64(cons.Color_Mode.Mode_True))
	case bool(util.rz_str_endswith(terminal, "256color")):
		config.rz_config_set_i(settings, "scr.color", u64(cons.Color_Mode.Mode_256))
	case terminal == "dumb":
		config.rz_config_set_i(settings, "scr.color", u64(cons.Color_Mode.Disabled))
	}
}

@(private = "file")
print_debug_plugins :: proc "contextless" (target: ^core.Core) {
	state: core.Command_Output
	rz_cmd_state_output_init(&state, .Quiet, target)
	core.rz_core_debug_plugins_print(target, &state)
	rz_cmd_state_output_print(&state, target.cons)
	rz_cmd_state_output_fini(&state)
	cons.rz_cons_flush(target.cons)
}

// Handles "name=value" of the option -e. Returns whether the assignment is allowed.
@(private = "file")
set_variable :: proc "contextless" (r: ^Rizin, assignment: cstring) -> bool {
	Reserved :: struct {
		name:  cstring,
		error: cstring,
	}
	@(static, rodata)
	RESERVED := [?]Reserved {
		{"asm.arch", "use -a argument for setting the arch name\n"},
		{"asm.bits", "use -b argument for setting the arch bits\n"},
		{"asm.os", "use -k argument for setting the OS/kern\n"},
		{"cfg.bigendian", "use -E argument for setting the endianness\n"},
	}
	if assignment == "q" {
		rz_core_cmd0(r.target, "eq")
		return true
	}
	for reserved in RESERVED {
		if util.rz_str_startswith(assignment, reserved.name) {
			log_tool_error(reserved.error)
			return false
		}
	}
	config.rz_config_eval(r.target.config, assignment)
	util.rz_list_append(r.assignments, rawptr(assignment))
	return true
}

// Handles one option. The exit code is only valid if the program ends here.
@(private = "file")
set_rizin_option :: proc "contextless" (r: ^Rizin, option: c.int, options: ^util.Getopt) -> (code: c.int, ends: bool) {
	settings := r.target.config
	argument := options.arg
	switch option {
	case '-':
		log_tool_error("%c: invalid combinations of argument flags - %s\n", options.opt, options.argv[2])
		return 1, true
	case OPTION_COMMAND_CATALOG:
		r.prints_catalog = true
	case '=':
		replace_text(&r.target.cmdremote, util.rz_str_dup(""))
	case '1':
		r.merges_stderr = true
	case '2':
		r.drops_stderr = true
	case '0':
		r.has_zeros = true
		config.rz_config_set(settings, "scr.interactive", "false")
		config.rz_config_set(settings, "scr.prompt", "false")
		config.rz_config_set_i(settings, "scr.color", u64(cons.Color_Mode.Disabled))
		r.is_quiet = true
	case 'u':
		config.rz_config_set(settings, "bin.filter", "false")
	case 'a':
		r.arch = argument
	case 'z':
		r.string_level += 1
	case 'A':
		r.analysis_level += 2 if r.analysis_level == 0 else 1
	case 'b':
		r.bits = argument
	case 'B':
		r.base_address = util.rz_num_math_ut64(r.target.num, argument)
	case 'X':
		config.rz_config_set(settings, "bin.usextr", "false")
	case 'c':
		util.rz_list_append(r.commands, rawptr(argument))
	case 'C':
		r.is_connected = true
	case 'd':
		r.debug_mode = .Program
	case 'D':
		r.debug_mode = .Backend
		replace_text(&r.backend, util.rz_str_dup(argument))
		if argument == "?" {
			print_debug_plugins(r.target)
			return 0, true
		}
	case 'e':
		if !set_variable(r, argument) {
			return 1, true
		}
	case 'E':
		switch argument {
		case "big":
			r.byte_order = .Big
		case "little":
			r.byte_order = .Little
		case:
			log_tool_error("Invalid endianness value '%s'\n", argument)
			return 1, true
		}
	case 'f':
		r.is_whole_file = true
	case 'F':
		r.bin_plugin = argument
	case 'H':
		print_path_variables(r.target.sys_path, argument)
		return 0, true
	case 'i', 'I':
		if util.str_is_empty(argument) {
			log_tool_error("Cannot open empty script path\n")
			return 1, true
		}
		util.rz_list_append(r.scripts if option == 'i' else r.early_scripts, rawptr(argument))
	case 'k':
		r.os = argument
	case 'l':
		util.rz_lib_open(r.target.lib, argument)
	case 'L':
		r.lists_io_plugins = true
	case 'm':
		r.map_address = util.rz_num_math_ut64(r.target.num, argument)
		r.seek = argument
		config.rz_config_set_i(settings, "file.offset", r.map_address)
	case 'M':
		config.rz_config_set(settings, "bin.demangle", "false")
	case 'n':
		r.bin_loading = .Nothing if r.bin_loading == .All else .Structures
		config.rz_config_set(settings, "file.info", "false")
	case 'N':
		if r.uses_rc {
			r.uses_rc = false
		} else {
			r.uses_plugins = false
		}
	case 'p':
		r.project = nil if util.str_is_empty(argument) else argument
	case 'q':
		config.rz_config_set(settings, "scr.interactive", "false")
		config.rz_config_set(settings, "scr.prompt", "false")
		config.rz_config_set(settings, "cfg.fortunes", "false")
		r.quits_at_once ||= r.is_quiet
		r.is_quiet = true
	case 'r':
		if util.str_is_empty(argument) {
			log_tool_error("Cannot open empty rz-run profile path\n")
			return 1, true
		}
		config.rz_config_set(settings, "dbg.profile", argument)
	case 'R':
		r.directives = cstring(util.rz_str_appendf(([^]u8)(r.directives), "%s\n", argument))
	case 's':
		r.seek = argument
	case 'T':
		r.computes_hashes = false
	case 'v':
		if r.is_quiet {
			libc.printf("%s\n", cstring(util.RZ_VERSION))
			return 0, true
		}
		verify_library_versions(false)
		return rz_main_version_print(r.target.sys_path, "rizin"), true
	case 'V':
		return verify_library_versions(true), true
	case 'w':
		r.permissions |= io.PERM_W
	case 'x':
		r.permissions &~= io.PERM_X
		config.rz_config_set(settings, "io.exec", "false")
	case '?':
		if options.opt == '-' {
			return 1, true
		}
		r.help_level += 1
	case:
		r.help_level += 1
	}
	return 0, false
}

// The exit code is only valid if the program ends here.
@(private = "file")
parse_rizin_options :: proc "contextless" (r: ^Rizin) -> (code: c.int, ends: bool) {
	formats: util.Pointer_Vector
	util.rz_pvector_init(&formats, nil)
	defer util.rz_pvector_fini(&formats)
	json: cstring = "json"
	util.rz_vector_push(&formats.v, &json)

	long_options: util.Vector
	util.rz_vector_init(&long_options, size_of(util.Getopt_Long), nil, nil)
	defer util.rz_vector_fini(&long_options)
	catalog := util.Getopt_Long{"cmd-catalog", OPTION_COMMAND_CATALOG, &formats, json}
	util.rz_vector_push(&long_options, &catalog)

	options: util.Getopt
	util.rz_getopt_init_long(
		&options,
		r.argc,
		r.argv,
		raw_data(string("=012AMCwxfF:H:hm:E:e:nk:NdqQs:p:b:B:a:Lui:I:l:R:r:c:D:vVSTzuXt")),
		&long_options,
	)
	for r.argc >= 2 {
		option := util.rz_getopt_next(&options)
		if option == -1 {
			break
		}
		if code, ends = set_rizin_option(r, option, &options); ends {
			return
		}
	}
	r.next_argument = options.ind
	return
}

@(private = "file")
redirect_stderr :: proc "contextless" (r: ^Rizin) -> bool {
	if r.merges_stderr && posix.dup2(posix.STDOUT_FILENO, posix.STDERR_FILENO) == -1 {
		log_tool_error("stderr2stdout: Failed to dup2 stderr\n")
		return false
	}
	if !r.drops_stderr {
		return true
	}
	null := posix.open("/dev/null", {.RDWR})
	if null == -1 {
		log_tool_error("Failed to open %s\n", cstring("/dev/null"))
		return false
	}
	if null != posix.STDERR_FILENO {
		if posix.dup2(null, posix.STDERR_FILENO) == -1 {
			log_tool_error("Failed to dup2 stderr\n")
			return false
		}
		posix.close(null)
	}
	return true
}

// Returns the program which the profile of rz-run runs, for the caller to free, or nil.
@(private = "file")
profile_program :: proc "contextless" (path: cstring) -> cstring {
	KEY :: "program="
	profile := util.rz_file_slurp(path, nil)
	if profile == nil {
		libc.fprintf(libc.stderr, "Cannot read dbg.profile '%s'\n", path)
		return nil
	}
	defer util.free(profile)
	program := libc.strstr(cstring(profile), KEY)
	if program == nil {
		return nil
	}
	program = program[len(KEY):]
	return util.rz_str_ndup(program, int(libc.strcspn(cstring(program), "\r\n")))
}

// Finds the file to open: the program of the profile or the first argument.
@(private = "file")
find_path :: proc "contextless" (r: ^Rizin) {
	if r.directives != nil {
		path: [^]u8
		fd := posix.FD(util.rz_file_mkstemp("rz-run", &path))
		if fd != -1 {
			posix.close(fd)
		}
		r.directives_path = cstring(path)
		if fd != -1 &&
		   util.rz_file_dump(r.directives_path, ([^]u8)(r.directives), c.int(len(r.directives)), false) {
			config.rz_config_set(r.target.config, "dbg.profile", r.directives_path)
		} else {
			libc.fprintf(libc.stderr, "Cannot create a file for the rz-run directives\n")
		}
	}
	profile := config.rz_config_get(r.target.config, "dbg.profile")
	if !util.str_is_empty(profile) {
		r.has_profile = true
		r.path = profile_program(profile)
	}
	if r.path == nil {
		r.path = util.rz_str_dup(r.argv[r.next_argument])
	}
}

// Takes the backend from the scheme of an URI. Returns whether there is something to
// debug.
@(private = "file")
find_backend :: proc "contextless" (r: ^Rizin) -> bool {
	if r.path == nil {
		log_tool_error("Missing argument for -d\n")
		return false
	}
	uri := r.path if r.has_profile else r.argv[r.next_argument]
	if uri == nil {
		return true
	}
	if separator := libc.strstr(uri, "://"); separator != nil {
		scheme := util.rz_str_ndup(([^]u8)(uri), int(uintptr(separator) - uintptr(rawptr(uri))))
		if scheme == "winedbg" {
			util.free(rawptr(scheme))
			scheme = util.rz_str_dup("io")
		}
		replace_text(&r.backend, scheme)
		r.debug_mode = .Backend
	}
	return true
}

@(private = "file")
load_plugins :: proc "contextless" (r: ^Rizin) {
	if config.rz_config_get_i(r.target.config, "cfg.plugins") != 0 {
		core.rz_core_loadlibs(r.target, ALL_PLUGIN_PLACES)
	}
}

@(private = "file")
list_io_plugins :: proc "contextless" (r: ^Rizin) {
	load_plugins(r)
	run_rizin_scripts(r, r.early_scripts, nil, false)
	run_rizin_scripts(r, r.scripts, r.commands, r.is_quiet)
	state: core.Command_Output
	rz_cmd_state_output_init(&state, .Standard, r.target)
	core.rz_core_io_plugins_print(r.target.io, &state, r.target.cons)
	rz_cmd_state_output_print(&state, r.target.cons)
	rz_cmd_state_output_fini(&state)
	cons.rz_cons_flush(r.target.cons)
}

@(private = "file")
print_command_catalog :: proc "contextless" (target: ^core.Core) -> bool {
	writer := util.pj_new()
	defer util.pj_free(writer)
	if writer == nil || !rz_cmd_get_tree_json(target.rcmd, writer) {
		log_tool_error("Cannot build command tree JSON\n")
		return false
	}
	cons.rz_cons_printf(target.cons, "%s\n", util.pj_string(writer))
	cons.rz_cons_flush(target.cons)
	return true
}

// Sends the commands to the server in the first argument, "host:port" or an URI.
@(private = "file")
connect_to_server :: proc "contextless" (r: ^Rizin) -> bool {
	if r.next_argument >= r.argc {
		log_tool_error("Missing URI for -C\n")
		return false
	}
	server := r.argv[r.next_argument]
	if libc.strstr(server, "://") != nil {
		rz_core_rtr_add(r.target, server)
	} else {
		uri := util.rz_str_newf("http://%s/cmd/", server)
		rz_core_rtr_add(r.target, uri)
		util.free(rawptr(uri))
	}
	rz_core_rtr_enable(r.target, "0")
	return true
}

// Sets what depends on the file. Loading it can overwrite these.
apply_architecture :: proc "contextless" (r: ^Rizin) {
	settings := r.target.config
	if r.arch != nil {
		config.rz_config_set(settings, "asm.arch", r.arch)
	}
	if r.bits != nil {
		config.rz_config_set(settings, "asm.bits", r.bits)
	}
	if r.os != nil {
		config.rz_config_set(settings, "asm.os", r.os)
	}
	if r.byte_order != .Unset {
		config.rz_config_set_b(settings, "cfg.bigendian", r.byte_order == .Big)
	}
}

apply_assignments :: proc "contextless" (r: ^Rizin) {
	for node := r.assignments.head; node != nil; node = node.next {
		config.rz_config_eval(r.target.config, cstring(node.val))
		cons.rz_cons_flush(r.target.cons)
	}
}

// Seeks to the address of the option -s, if there is a valid one.
seek_to_option :: proc "contextless" (r: ^Rizin) {
	if r.seek == nil {
		return
	}
	r.seek_address = util.rz_num_math_ut64(r.target.num, r.seek)
	if r.seek_address != NO_OPTION_ADDRESS {
		core.rz_core_seek(r.target, r.seek_address, true)
	}
}

@(private = "file")
has_file_argument :: proc "contextless" (r: ^Rizin) -> bool {
	argument := r.argv[r.next_argument]
	if argument == nil {
		return false
	}
	return r.argc >= 2 && argument != "--" || r.argv[r.next_argument - 1] == "--"
}

// Opens what the options name. Returns whether rizin can continue.
@(private = "file")
open_rizin_file :: proc "contextless" (r: ^Rizin) -> bool {
	argument := r.argv[r.next_argument]
	switch {
	case !r.is_connected && r.path != nil && bool(util.rz_file_is_directory(r.path)):
		if r.debug_mode != .None {
			log_tool_error("Error: Cannot debug directories, yet.\n")
			return false
		}
		if !util.rz_sys_chdir(r.path) {
			log_tool_error("[d] Cannot open directory\n")
			return false
		}
	case !r.is_connected && argument != nil && argument == "-":
		return open_stdin(r)
	case !r.is_connected && (has_file_argument(r) || r.debug_mode != .None && r.path != nil):
		return open_file_argument(r)
	case:
		core.rz_core_block_read(r.target)
		apply_architecture(r)
		apply_assignments(r)
		seek_to_option(r)
	}
	return true
}

@(private = "file")
analyze_file :: proc "contextless" (r: ^Rizin) {
	switch r.analysis_level {
	case 0:
		return
	case 1:
		rz_core_perform_auto_analysis(r.target, .Simple)
	case 2:
		rz_core_perform_auto_analysis(r.target, .Deep)
	case 3:
		rz_core_perform_auto_analysis(r.target, .Experimental)
	}
	cons.rz_cons_flush(r.target.cons)
}

// Runs the scripts and the commands of the options, and the prompt unless they quit.
// Returns the exit code.
@(private = "file")
run_rizin_core :: proc "contextless" (r: ^Rizin) -> c.int {
	target := r.target
	system_rc := cstring(util.rz_path_system_rc(target.sys_path))
	if util.rz_file_exists(system_rc) {
		rz_core_run_script(target, system_rc)
	}
	util.free(rawptr(system_rc))
	is_interrupted := bool(util.rz_interrupt_is_breaked(target.intr))
	if !is_interrupted {
		analyze_file(r)
	}
	if r.is_whole_file && r.descriptor != nil {
		core.rz_core_block_size(target, u32(io.rz_io_desc_size(r.descriptor)))
	}
	if r.permissions & io.PERM_W != 0 {
		maps := io.rz_io_maps(target.io)
		for region in ([^]^io.Map)(maps.v.a)[:maps.v.len] {
			region.perm |= io.PERM_W
		}
	}
	util.rz_interrupt_break_pop(target.intr)
	ends: bool
	if is_interrupted {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"Interrupted before the first command, neither the analysis nor the commands and scripts are run\n",
		)
		r.has_error = true
		ends = quits_after_commands(r, r.scripts, r.commands, r.is_quiet)
	} else {
		ends = run_rizin_scripts(r, r.scripts, r.commands, r.is_quiet)
	}
	if ends || r.quits_at_once {
		// Has to be enabled, because the batch mode always exited with 0.
		return c.int(r.has_error && bool(config.rz_config_get_b(target.config, "cfg.exit.errorcode")))
	}
	return run_rizin_prompt(r)
}

// Returns the exit code.
@(private = "file")
run_rizin :: proc "contextless" (r: ^Rizin) -> c.int {
	target := r.target
	settings := target.config
	if code, ends := parse_rizin_options(r); ends {
		return code
	}
	if !redirect_stderr(r) {
		return 1
	}
	find_path(r)
	if r.path != nil && r.path == "" {
		log_tool_error("Cannot open empty path\n")
		return 1
	}
	if r.lists_io_plugins {
		list_io_plugins(r)
		return 0
	}
	if r.help_level > 0 {
		print_rizin_help(target.sys_path, r.help_level > 1)
		return 0
	}
	if r.debug_mode == .Program && !find_backend(r) {
		return 1
	}
	if !r.uses_plugins || bool(util.rz_sys_getenv_as_bool("RZ_NOPLUGINS", false)) {
		config.rz_config_set_i(settings, "cfg.plugins", 0)
	}
	load_plugins(r)
	run_rizin_scripts(r, r.early_scripts, nil, false)
	binary.rz_bin_force_plugin(target.bin, r.bin_plugin)
	if r.project != nil {
		core.rz_core_project_load_for_cli(target, r.project, r.path == nil)
	}
	if r.is_connected && !connect_to_server(r) {
		return 1
	}
	if r.string_level == 1 {
		config.rz_config_set(settings, "bin.strings", "false")
	} else if r.string_level > 3 {
		libc.fprintf(libc.stderr, "Sleeping now...\n")
		util.rz_sys_sleep(r.string_level)
	}
	if r.uses_rc {
		rz_core_parse_rizinrc(target)
	} else {
		config.rz_config_set(settings, "scr.utf8", "false")
	}
	if r.prints_catalog {
		return 0 if print_command_catalog(target) else 1
	}
	// Without this, SIGINT is ignored between the commands of the core. A program which is
	// started for debugging has to inherit that.
	is_debugged := r.debug_mode != .None
	if !is_debugged {
		util.rz_interrupt_break_push(target.intr, nil, nil)
	}
	if !open_rizin_file(r) {
		return 1
	}
	if is_debugged {
		util.rz_interrupt_break_push(target.intr, nil, nil)
	}
	return run_rizin_core(r)
}

@(private = "file")
new_rizin_core :: proc "contextless" () -> ^core.Core {
	// The profile for debugged programs has the variables from before they get changed.
	util.rz_sys_env_init()
	profile := cstring(socket.rz_run_get_environ_profile(util.rz_sys_get_environ()))
	target := core.rz_core_new()
	if target == nil {
		log_tool_error("Cannot initialize RzCore\n")
		util.free(rawptr(profile))
		return nil
	}
	target.rz_main_rizin = rz_main_rizin
	target.rz_main_rz_diff = rz_main_rz_diff
	target.rz_main_rz_find = rz_main_rz_find
	target.rz_main_rz_bin = rz_main_rz_bin
	target.rz_main_rz_gg = rz_main_rz_gg
	target.rz_main_rz_asm = rz_main_rz_asm
	target.rz_main_rz_ax = rz_main_rz_ax
	target.io.envprofile = profile
	core.rz_core_task_sync_begin(&target.tasks)
	return target
}

@(export)
rz_main_rizin :: proc "c" (argc: c.int, argv: [^]cstring) -> c.int {
	argc, argv := argc, argv
	libc.setlocale(.CTYPE, "")
	blocked: posix.sigset_t
	posix.sigemptyset(&blocked)
	posix.sigaddset(&blocked, posix.Signal(posix.SIGWINCH))
	util.rz_signal_sigmask(posix.SIG_BLOCK, &blocked, nil)

	// Permits '#!/usr/bin/rizin - -i' as first line of scripts.
	if argc > 2 && argv[1] == "-" && argv[2] == "-i" {
		argv[1] = argv[0]
		argc -= 1
		argv = argv[1:]
	}
	r := new_rizin(argc, argv)
	defer free_rizin(&r)
	r.target = new_rizin_core()
	if r.target == nil {
		return 1
	}
	// The argument of -H can be missing if there is nothing else.
	if argc == 2 && argv[1] == "-H" {
		print_path_variables(r.target.sys_path, nil)
		return 0
	}
	set_default_colors(r.target.config)
	return run_rizin(&r)
}
