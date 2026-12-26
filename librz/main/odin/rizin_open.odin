// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// rizin: opening stdin, files, programs to debug and what other debuggers serve.
package rz_main

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import "core:sys/posix"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import core "rz:core/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import util "rz:util/odin"

// Counterpart of RZ_LOG_WARN.
@(private = "file")
log_tool_warning :: proc "c" (format: cstring, #c_vararg args: ..any) {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	util.rz_vlog("rz_main", #file, #line, .Warn, nil, nil, format, util.va_list_argument(&arguments))
}

// Replaces stdin, which was read, by the terminal.
@(private = "file")
reopen_terminal :: proc "contextless" (console: ^cons.Cons) {
	if libc.freopen("/dev/tty", "r", libc.stdin) == nil {
		log_tool_warning("Cannot open /dev/tty: %s\n", libc.strerror(libc.errno()^))
	}
	// Many parts of the core have a pointer to the console, so it can't be replaced. It
	// only knows the modes of the previous stdin.
	if posix.tcgetattr(posix.STDIN_FILENO, &console.term_buf) != .OK {
		return
	}
	raw := &console.term_raw
	raw^ = console.term_buf
	raw.c_iflag -= {.BRKINT, .PARMRK, .ISTRIP, .INLCR, .IGNCR, .ICRNL, .IXON}
	raw.c_lflag -= {.ECHO, .ECHONL, .ICANON, .ISIG, .IEXTEN}
	raw.c_cflag -= {.PARENB}
	// CS8 has all bits of the mask.
	raw.c_cflag += posix.CSIZE
	raw.c_cc[.VMIN] = 1
}

// Copies all of stdin into a buffer. Returns whether there is something in it.
open_stdin :: proc "contextless" (r: ^Rizin) -> bool {
	target := r.target
	length: c.int
	data := util.rz_stdin_slurp(&length)
	defer util.free(data)
	libc.fprintf(libc.stderr, "^D\n")
	reopen_terminal(target.cons)
	if data == nil || length <= 0 {
		log_tool_error("Cannot slurp from stdin\n")
		return false
	}
	uri := util.rz_str_newf("malloc://%d", length)
	defer util.free(rawptr(uri))
	r.file = rz_core_file_open(target, uri, r.permissions, r.map_address)
	if r.file == nil {
		cons.rz_cons_flush(target.cons)
		log_tool_error("[=] Cannot open '%s'\n", uri)
		return false
	}
	size := io.rz_io_fd_size(target.io, r.file.fd)
	io.rz_io_map_new(target.io, r.file.fd, io.PERM_RWX, 0, r.map_address, size)
	io.rz_io_write_at(target.io, r.map_address, data, c.size_t(length))
	rz_core_block_read(target)
	apply_architecture(r)
	apply_assignments(r)
	r.descriptor = io.rz_io_desc_get(target.io, r.file.fd)
	seek_to_option(r)
	return true
}

@(private = "file")
is_regular_path :: proc "contextless" (path: cstring) -> bool {
	return !util.str_is_empty(path) && bool(util.rz_file_exists(path)) && !util.rz_file_is_directory(path)
}

// Returns the path of the temporary copy for the caller to free, or nil.
@(private = "file")
download_program :: proc "contextless" (descriptor: ^io.Descriptor, path: cstring) -> cstring {
	name: [^]u8
	file := util.rz_file_mkstemp("gdbexe", &name)
	if file == -1 || name == nil {
		util.free(name)
		return nil
	}
	posix.close(posix.FD(file))
	if !io.rz_io_desc_download_file(descriptor, path, cstring(name)) {
		util.rz_file_rm(cstring(name))
		util.free(name)
		return nil
	}
	return cstring(name)
}

// Loads the program which a gdb server debugs, or which made a dump, if a copy of it can
// be found: in dbg.exe.path, on the server, at its path or in the current directory.
@(private = "file")
load_remote_program :: proc "contextless" (r: ^Rizin) {
	target := r.target
	descriptor := r.descriptor
	address := r.base_address
	if address == NO_OPTION_ADDRESS {
		address = config.rz_config_get_i(target.config, "bin.baddr")
	}
	address_of :: proc "contextless" (target: ^core.Core, address: u64, path: cstring) -> u64 {
		return debug.rz_debug_get_baddr(target.dbg, path) if address == NO_OPTION_ADDRESS else address
	}
	if path := config.rz_config_get(target.config, "dbg.exe.path"); is_regular_path(path) {
		if absolute := cstring(util.rz_file_abspath(path)); absolute != nil {
			address = address_of(target, address, absolute)
			if descriptor != nil {
				replace_text(&descriptor.name, absolute)
			} else {
				util.free(rawptr(absolute))
			}
			rz_core_bin_load(target, nil, address)
		}
		return
	}
	if descriptor == nil {
		return
	}
	path := descriptor.name
	is_remote := bool(util.rz_str_startswith(r.path, "gdb://"))
	is_local_server := bool(util.rz_str_startswith(r.path, "gdb://localhost:"))
	is_local := is_regular_path(path)
	switch {
	case is_remote && !util.str_is_empty(path) && (!is_local_server || !is_local):
		address = address_of(target, address, path)
		if !cons.rz_cons_yesno(
			target.cons,
			'n',
			"Download remote executable '%s' to a temporary file? (y/N) ",
			path,
		) {
			return
		}
		r.downloaded_path = download_program(descriptor, path)
		if r.downloaded_path == nil {
			log_tool_error("Failed to download remote executable '%s'.\n", path)
			return
		}
		replace_text(&descriptor.name, util.rz_str_dup(r.downloaded_path))
		rz_core_bin_load(target, nil, address)
	case is_local:
		rz_core_bin_load(target, path, address_of(target, address, path))
	case !is_remote:
		name := util.rz_file_basename(path)
		if !util.rz_file_exists(name) || bool(util.rz_file_is_directory(name)) {
			return
		}
		absolute := cstring(util.rz_file_abspath(name))
		if absolute != nil {
			replace_text(&descriptor.name, absolute)
			rz_core_bin_load(target, nil, address_of(target, address, absolute))
		}
	}
}

@(private = "file")
open_with_backend :: proc "contextless" (r: ^Rizin) {
	target := r.target
	// This backend is detected.
	if r.backend != "dmp" {
		config.rz_config_set(target.config, "dbg.backend", r.backend)
	}
	if r.backend == "native" {
		return
	}
	if !r.has_profile {
		replace_text(&r.path, util.rz_str_dup(r.argv[r.next_argument]))
		if libc.strstr(r.path, "://") != nil {
			r.next_argument += 1
		}
	}
	// Only this plugin writes to the descriptor.
	if r.backend != "winkd" {
		r.permissions = io.PERM_RX
	}
	r.file = rz_core_file_open(target, r.path, r.permissions, r.map_address)
	if r.file != nil {
		r.descriptor = io.rz_io_desc_get(target.io, r.file.fd)
	}
	if r.backend == "gdb" || r.backend == "dmp" {
		load_remote_program(r)
	}
}

// Makes the URI of the program and its arguments.
@(private = "file")
set_program_uri :: proc "contextless" (r: ^Rizin) {
	append_escaped :: proc "contextless" (uri: cstring, text: cstring) -> cstring {
		escaped := util.rz_str_arg_escape(text)
		defer util.free(escaped)
		return cstring(util.rz_str_append(([^]u8)(uri), cstring(escaped)))
	}
	program := r.path if r.has_profile else r.argv[r.next_argument]
	path: cstring
	if libc.strchr(program, '/') != nil {
		path = util.rz_str_dup(program)
	} else if util.rz_file_exists(program) {
		path = util.rz_str_newf("./%s", program)
	} else {
		path = cstring(util.rz_file_path(program))
	}
	uri := append_escaped(util.rz_str_dup("dbg://"), path)
	util.free(rawptr(path))
	r.next_argument += 1
	for r.next_argument < r.argc {
		uri = cstring(util.rz_str_append(([^]u8)(uri), " "))
		uri = append_escaped(uri, r.argv[r.next_argument])
		r.next_argument += 1
	}
	replace_text(&r.path, uri)
}

// Opens the file at the path, or creates it if it has to be written.
@(private = "file")
open_or_create :: proc "contextless" (r: ^Rizin) {
	r.file = rz_core_file_open(r.target, r.path, r.permissions, r.map_address)
	if r.file == nil && r.permissions & io.PERM_W != 0 {
		r.permissions |= PERM_CREATE
		r.file = rz_core_file_open(r.target, r.path, r.permissions, r.map_address)
	}
	if r.permissions & PERM_CREATE != 0 {
		if r.file != nil {
			config.rz_config_set_i(r.target.config, "io.va", 0)
		} else {
			libc.fprintf(libc.stderr, "rz_io_create: Permission denied.\n")
		}
	}
}

// Mirrors RZ_PERM_CREAT.
@(private = "file")
PERM_CREATE :: 64

// Maps the open file, with everything that is known about its format if possible.
@(private = "file")
load_file :: proc "contextless" (r: ^Rizin) {
	target := r.target
	r.descriptor = io.rz_io_desc_get(target.io, r.file.fd)
	descriptor := r.descriptor
	if descriptor != nil && r.permissions & io.PERM_X != 0 {
		descriptor.perm |= io.PERM_X
	}
	if r.bin_loading != .All {
		size := io.rz_io_desc_size(descriptor)
		io.rz_io_map_new(target.io, descriptor.fd, r.permissions, 0, r.map_address, size)
		if r.bin_loading == .Structures {
			rz_core_bin_load_structs(target, descriptor.name)
		}
		return
	}
	path := r.path if r.debug_mode != .None else nil
	if target.file != nil && descriptor != nil && descriptor.fd == target.file.fd && descriptor.name != nil {
		path = descriptor.name
	}
	rz_core_bin_load(target, path, r.base_address)
	loaded := binary.rz_bin_cur(target.bin)
	has_format := loaded != nil && loaded.o != nil && loaded.o.info != nil && loaded.o.info.type != nil
	if !has_format && r.base_address != NO_OPTION_ADDRESS {
		libc.fprintf(libc.stderr, "Warning: Don't use -B on unknown files. Consider using -m.\n")
	}
}

@(private = "file")
load_mapped_information :: proc "contextless" (r: ^Rizin) {
	target := r.target
	if r.map_address == 0 || config.rz_config_get_i(target.config, "file.info") == 0 {
		return
	}
	descriptor := io.rz_io_desc_get(target.io, io.rz_io_fd_get_current(target.io))
	if descriptor == nil {
		return
	}
	options: binary.Bin_Options
	rz_core_bin_options_init(target, &options, descriptor.fd, r.map_address, 0)
	rz_core_bin_apply_all_info(target, binary.rz_bin_open_io(target.bin, &options))
}

// Opens the program of the profile, if there are no arguments, or all files of the
// arguments. The last one stays the current one.
@(private = "file")
open_files :: proc "contextless" (r: ^Rizin) -> bool {
	target := r.target
	is_loaded := false
	if r.next_argument == r.argc && !util.str_is_empty(config.rz_config_get(target.config, "dbg.profile")) {
		if util.str_is_empty(r.path) {
			log_tool_error("Missing file to open\n")
			return false
		}
		r.file = rz_core_file_open(target, r.path, r.permissions, r.map_address)
		if r.file != nil {
			is_loaded = bool(rz_core_bin_load(target, r.path, r.base_address))
		}
	}
	if r.next_argument < r.argc {
		for r.next_argument < r.argc {
			replace_text(&r.path, util.rz_str_dup(r.argv[r.next_argument]))
			r.next_argument += 1
			open_or_create(r)
			if r.file != nil {
				load_file(r)
			}
		}
	} else if r.file != nil && !is_loaded {
		r.descriptor = io.rz_io_desc_get(target.io, r.file.fd)
		if descriptor := r.descriptor; descriptor != nil {
			r.permissions = descriptor.perm
			size := io.rz_io_desc_size(descriptor)
			io.rz_io_map_new(target.io, descriptor.fd, r.permissions, 0, 0, size)
		}
	}
	load_mapped_information(r)
	return true
}

@(private = "file")
start_program :: proc "contextless" (r: ^Rizin) {
	target := r.target
	debugger := target.dbg
	r.file = rz_core_file_open(target, r.path, r.permissions, r.map_address)
	if r.file != nil {
		debug.rz_debug_use(debugger, r.backend)
	}
	// The address at which the program was loaded.
	r.base_address = debug.rz_debug_get_baddr(debugger, r.path)
	has_address := r.base_address != NO_OPTION_ADDRESS && r.base_address != 0
	if has_address && bool(debugger.verbose) {
		libc.fprintf(libc.stderr, "bin.baddr 0x%08llx\n", r.base_address)
	}
	if r.bin_loading == .All {
		if has_address && bool(debugger.verbose) {
			libc.fprintf(libc.stderr, "Using 0x%llx\n", r.base_address)
		}
		if rz_core_bin_load(target, r.path, r.base_address) {
			describe_loaded_program(target)
		}
	}
	rz_core_debug_map_update_flags(target)
	thumb := reg.rz_reg_get(debugger.reg, "thumb", c.int(reg.Register_Type.Any))
	if thumb != nil && reg.rz_reg_get_value(debugger.reg, thumb) != 0 {
		config.rz_config_set_i(target.config, "asm.bits", 16)
	}
	cons.rz_cons_reset(target.cons)
}

@(private = "file")
describe_loaded_program :: proc "contextless" (target: ^core.Core) {
	object := binary.rz_bin_cur_object(target.bin)
	if object == nil || object.info == nil {
		return
	}
	if target.dbg.verbose {
		libc.fprintf(libc.stderr, "asm.bits %d\n", object.info.bits)
	}
	when ODIN_ARCH == .amd64 {
		if config.rz_config_get_i(target.config, "asm.bits") == 32 {
			libc.fprintf(libc.stderr, "glibc.fc_offset = 0x00148\n")
			config.rz_config_set_i(target.config, "dbg.glibc.fc_offset", 0x148)
		}
	}
}

@(private = "file")
seek_to_entry :: proc "contextless" (target: ^core.Core, object: ^binary.Bin_Object) {
	address: u64
	if entry := flag.rz_flag_get(target.flags, "entry0"); entry != nil {
		address = entry.offset
	} else {
		address = binary.rz_bin_get_first_entrypoint(object)
	}
	rz_core_seek(target, address, true)
}

// Asks whether to run "<file>.rz", if there is one.
@(private = "file")
run_script_of_file :: proc "contextless" (r: ^Rizin) {
	script := util.rz_str_newf("%s.rz", r.path)
	defer util.free(rawptr(script))
	path := ([^]u8)(script)
	if separator := libc.strstr(script, "://"); separator != nil {
		path = separator[len("://"):]
	}
	util.rz_str_path_unescape(path)
	if util.rz_file_exists(cstring(path)) &&
	   cons.rz_cons_is_interactive(r.target.cons) &&
	   cons.rz_cons_yesno(r.target.cons, 'n', "Do you want to run the '%s' script? (y/N) ", path) {
		rz_core_cmd_file(r.target, cstring(path))
	}
}

// Sets up the debugger, the settings, the hashes and the position for the open file.
@(private = "file")
prepare_opened_file :: proc "contextless" (r: ^Rizin) {
	target := r.target
	if output := io.rz_io_system(target.io, nil); output != nil {
		cons.rz_cons_println(target.cons, output)
		util.free(rawptr(output))
	}
	r.descriptor = nil
	if r.file != nil {
		r.descriptor = io.rz_io_desc_get(target.io, r.file.fd)
	}
	descriptor := r.descriptor
	if r.map_address != 0 {
		rz_core_seek(target, r.map_address, true)
	}
	apply_architecture(r)
	apply_assignments(r)

	is_debugged :=
		descriptor != nil &&
		target.file.fd == descriptor.fd &&
		descriptor.plugin != nil &&
		(bool(descriptor.plugin.isdbg) || r.debug_mode == .Backend && descriptor.plugin.name == "dmp")
	if is_debugged {
		rz_core_setup_debugger(target, r.backend, r.base_address == NO_OPTION_ADDRESS)
	}
	object := binary.rz_bin_cur_object(target.bin)
	if !is_debugged && object != nil && object.regstate == nil {
		seek_to_entry(target, object)
	}
	if object != nil && object.info != nil && r.computes_hashes && target.bin.cur != nil {
		limit := config.rz_config_get_i(target.config, "bin.hashlimit")
		hashes := binary.rz_bin_file_compute_hashes(target.bin, target.bin.cur, limit)
		util.rz_pvector_free(binary.rz_bin_file_set_hashes(target.bin, hashes))
	}
	seek_to_option(r)
	if r.is_whole_file && descriptor != nil {
		rz_core_block_size(target, u32(io.rz_io_desc_size(descriptor)))
	}
	rz_core_seek(target, target.offset, true)
	apply_assignments(r)
	util.rz_spaces_set(&target.flags.spaces, nil)
	run_script_of_file(r)
}

// Opens the file or the program of the arguments, or the program of the profile. Returns
// whether rizin can continue.
open_file_argument :: proc "contextless" (r: ^Rizin) -> bool {
	target := r.target
	settings := target.config
	if r.debug_mode != .None {
		if r.bits != nil {
			config.rz_config_set(settings, "asm.bits", r.bits)
		}
		config.rz_config_set(settings, "cfg.debug", "true")
		config.rz_config_set(settings, "search.in", "dbg.map")
		r.permissions = io.PERM_RWX
		if r.debug_mode == .Backend {
			open_with_backend(r)
		} else {
			set_program_uri(r)
		}
	}
	apply_architecture(r)
	if r.debug_mode == .Program {
		start_program(r)
	} else if !open_files(r) {
		return false
	}
	if r.file == nil && r.project == nil {
		cons.rz_cons_flush(target.cons)
		if util.str_is_empty(r.path) {
			log_tool_error("Missing file to open\n")
		} else if r.permissions & io.PERM_W != 0 {
			log_tool_error("[w] Cannot open '%s' for writing.\n", r.path)
		} else {
			log_tool_error("[r] Cannot open '%s'\n", r.path)
		}
		return false
	}
	if target.file == nil {
		return false
	}
	prepare_opened_file(r)
	return true
}
