// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands di, dp, do, dl, dg and dw for the debugged process, its threads and its profile.
package rz_core

import "core:c"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
CORE_FILE_MODE :: 0o644

// Microseconds between two checks for the end of a process.
@(private = "file")
WAIT_INTERVAL :: 200

@(private = "file")
print_process_text :: proc "contextless" (core: ^Core, info: ^debug.Debug_Info) {
	dbg := core.dbg
	reason := &dbg.reason
	signal := util.rz_signal_to_string(reason.signum)
	cons.rz_cons_printf(core.cons, "type=%s\n", debug.rz_debug_reason_to_string(c.int(reason.type)))
	cons.rz_cons_printf(core.cons, "signal=%s\n", signal if signal != nil else "none")
	cons.rz_cons_printf(core.cons, "signum=%d\n", reason.signum)
	cons.rz_cons_printf(core.cons, "sigpid=%d\n", reason.tid)
	cons.rz_cons_printf(core.cons, "addr=0x%llx\n", reason.addr)
	cons.rz_cons_printf(core.cons, "bp_addr=0x%llx\n", reason.bp_addr)
	cons.rz_cons_printf(core.cons, "inbp=%s\n", util.rz_str_bool(c.int(reason.bp_addr != 0)))
	cons.rz_cons_printf(core.cons, "baddr=0x%llx\n", debug.rz_debug_get_baddr(dbg, nil))
	cons.rz_cons_printf(core.cons, "pid=%d\n", info.pid)
	cons.rz_cons_printf(core.cons, "tid=%d\n", info.tid)
	cons.rz_cons_printf(core.cons, "stopaddr=0x%llx\n", dbg.stopaddr)
	if info.uid != -1 {
		cons.rz_cons_printf(core.cons, "uid=%d\n", info.uid)
	}
	if info.gid != -1 {
		cons.rz_cons_printf(core.cons, "gid=%d\n", info.gid)
	}
	if info.usr != nil {
		cons.rz_cons_printf(core.cons, "usr=%s\n", info.usr)
	}
	if !util.str_is_empty(info.exe) {
		cons.rz_cons_printf(core.cons, "exe=%s\n", info.exe)
	}
	if !util.str_is_empty(info.cmdline) {
		cons.rz_cons_printf(core.cons, "cmdline=%s\n", info.cmdline)
	}
	if !util.str_is_empty(info.cwd) {
		cons.rz_cons_printf(core.cons, "cwd=%s\n", info.cwd)
	}
	if !util.str_is_empty(info.kernel_stack) {
		cons.rz_cons_printf(core.cons, "kernel_stack=\n%s\n", info.kernel_stack)
	}
}

@(private = "file")
add_text :: proc "contextless" (json: ^util.Pj, key, text: cstring) {
	if !util.str_is_empty(text) {
		util.pj_ks(json, key, text)
	}
}

@(private = "file")
print_process_json :: proc "contextless" (dbg: ^debug.Debug, info: ^debug.Debug_Info, json: ^util.Pj) {
	reason := &dbg.reason
	signal := util.rz_signal_to_string(reason.signum)
	util.pj_ks(json, "type", debug.rz_debug_reason_to_string(c.int(reason.type)))
	util.pj_ks(json, "signal", signal if signal != nil else "none")
	util.pj_kn(json, "signum", u64(reason.signum))
	util.pj_kn(json, "sigpid", u64(reason.tid))
	util.pj_kn(json, "addr", reason.addr)
	util.pj_ks(json, "inbp", util.rz_str_bool(c.int(reason.bp_addr != 0)))
	util.pj_kn(json, "baddr", debug.rz_debug_get_baddr(dbg, nil))
	util.pj_kn(json, "stopaddr", dbg.stopaddr)
	util.pj_kN(json, "pid", i64(info.pid))
	util.pj_kN(json, "tid", i64(info.tid))
	util.pj_kN(json, "uid", i64(info.uid))
	util.pj_kN(json, "gid", i64(info.gid))
	add_text(json, "usr", info.usr)
	add_text(json, "exe", info.exe)
	add_text(json, "cmdline", info.cmdline)
	add_text(json, "cwd", info.cwd)
	add_text(json, "kernel_stack", info.kernel_stack)
}

// di
rz_debug_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	dbg := core.dbg
	info := debug.rz_debug_info(dbg, nil)
	defer debug.rz_debug_info_free(info)
	stop := debug.rz_debug_stop_reason(dbg)
	#partial switch state.mode {
	case .Standard:
		if info != nil {
			print_process_text(core, info)
		}
		if stop != .Dead {
			cons.rz_cons_printf(core.cons, "stopreason=%d\n", c.int(stop))
		}
	case .Json:
		util.pj_o(state.d.pj)
		if info != nil {
			print_process_json(dbg, info, state.d.pj)
		}
		util.pj_kN(state.d.pj, "stopreason", i64(stop))
		util.pj_end(state.d.pj)
	case .Quiet:
		reason := debug.rz_debug_reason_to_string(c.int(dbg.reason.type))
		cons.rz_cons_printf(core.cons, "%s at 0x%08llx\n", reason if reason != nil else "none", dbg.stopaddr)
	}
	return .Ok
}

// dp
rz_cmd_debug_pid_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	pid := int_argument_or(core, argc, argv, core.dbg.pid)
	return status_of(bool(rz_core_debug_pid_print(core.dbg, pid, state)))
}

// dpl
rz_cmd_debug_pid_attachable_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return status_of(bool(rz_core_debug_pid_print(core.dbg, 0, state)))
}

// dpT
rz_cmd_debug_thread_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	pid := int_argument_or(core, argc, argv, core.dbg.pid)
	return status_of(bool(rz_core_debug_thread_print(core.dbg, pid, state)))
}

@(private = "file")
has_debug_session :: proc "contextless" (core: ^Core) -> bool {
	plugin := core.dbg.cur
	return bool(rz_core_is_debug(core)) || (plugin != nil && plugin.pids != nil && core.dbg.pid != -1)
}

// dpa
rz_cmd_debug_pid_attach_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	pid := int_argument_or(core, argc, argv, 0)
	if pid < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid PID %d\n", pid)
		return .Error
	}
	if has_debug_session(core) && cons.rz_cons_is_interactive(core.cons) {
		question := cstring("core: A debug session is already active. Do you want to attach to another process? (y/N) ")
		if !cons.rz_cons_yesno(core.cons, 'n', question) {
			return .Error
		}
	}
	rz_core_debug_attach(core, pid)
	return .Ok
}

// dp-
rz_cmd_debug_pid_detach_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	debug.rz_debug_detach(core.dbg, int_argument_or(core, argc, argv, core.dbg.pid))
	return .Ok
}

// dpf
rz_cmd_debug_pid_attach_fd_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if core.file == nil || core.io == nil {
		return .Error
	}
	fd := core.file.fd
	debug.rz_debug_select(core.dbg, io.rz_io_fd_get_pid(core.io, fd), io.rz_io_fd_get_tid(core.io, fd))
	return .Ok
}

// dp=
rz_cmd_debug_pid_select_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	pid := int_argument(core, argv[1])
	debug.rz_debug_select(core.dbg, pid, core.dbg.tid)
	core.dbg.main_pid = pid
	return .Ok
}

// dpt=
rz_cmd_debug_pid_thread_select_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	debug.rz_debug_select(core.dbg, core.dbg.pid, int_argument(core, argv[1]))
	return .Ok
}

// Logs an error if there is no child process which was forked recently.
@(private = "file")
has_forked_child :: proc "contextless" (core: ^Core) -> bool {
	if core.dbg.forked_pid == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: No recently forked children\n")
		return false
	}
	return true
}

// dpc
rz_cmd_debug_pid_select_forked_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_forked_child(core) {
		return .Error
	}
	dbg := core.dbg
	debug.rz_debug_select(dbg, dbg.forked_pid, dbg.tid)
	dbg.main_pid = dbg.forked_pid
	dbg.n_threads = 0
	dbg.forked_pid = -1
	return .Ok
}

// dpc*
rz_cmd_debug_pid_display_forked_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_forked_child(core) {
		return .Error
	}
	cons.rz_cons_printf(core.cons, "dp %d\n", core.dbg.forked_pid)
	return .Ok
}

// dpe
rz_cmd_debug_executable_path_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	path := util.rz_sys_pid_to_path(int_argument_or(core, argc, argv, core.dbg.pid))
	if path == nil {
		return .Error
	}
	defer util.free(path)
	cons.rz_cons_println(core.cons, cstring(path))
	return .Ok
}

// dpk
rz_cmd_debug_pid_signal_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	pid := int_argument(core, argv[1])
	signal := int_argument(core, argv[2]) if argc > 2 else 0
	util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Sending signal '%d' to pid '%d'\n", signal, pid)
	debug.rz_debug_kill(core.dbg, pid, 0, signal)
	return .Ok
}

// dll
rz_cmd_debug_handler_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_core_debug_plugins_print(core, state)
}

// dl
rz_cmd_debug_handler_set_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(config.rz_config_set(core.config, "dbg.backend", argv[1]) != nil)
}

// Writes the directives of rz-run to a new file, and makes it the profile of the debugged
// programs. The file stays for the next starts of the program. remove_debug_profile() removes
// it, as does the next call of this function.
new_debug_profile :: proc "contextless" (core: ^Core, directives: cstring) -> bool {
	path: [^]u8
	fd := posix.FD(util.rz_file_mkstemp("rz-run", &path))
	if fd != -1 {
		posix.close(fd)
	}
	text := util.rz_str_newf("%s\n", directives)
	defer util.free(rawptr(text))
	if fd == -1 || text == nil || !util.rz_file_dump(cstring(path), ([^]u8)(text), c.int(util.strlen(text)), false) {
		message := cstring("core: Cannot create a file for the rz-run directives\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		util.rz_file_rm(cstring(path))
		util.free(path)
		return false
	}
	remove_debug_profile(core)
	core.temporary_profile = cstring(path)
	config.rz_config_set(core.config, "dbg.profile", cstring(path))
	return true
}

remove_debug_profile :: proc "contextless" (core: ^Core) {
	util.rz_file_rm(core.temporary_profile)
	util.free(rawptr(core.temporary_profile))
	core.temporary_profile = nil
}

// Writes the text to the file of the profile, a new one if there is none.
@(private = "file")
write_profile :: proc "contextless" (core: ^Core, text: cstring) -> bool {
	path := config.rz_config_get(core.config, "dbg.profile")
	if util.str_is_empty(path) {
		return new_debug_profile(core, text)
	}
	line_end := u8('\n')
	return(
		bool(util.rz_file_dump(path, ([^]u8)(text), c.int(util.strlen(text)), false)) &&
		bool(util.rz_file_dump(path, &line_end, 1, true)) \
	)
}

@(private = "file")
Directive_Validity :: enum {
	Valid,
	Without_Separator,
	Without_Key_Or_Value,
}

// Checks the format <key>=<value> of a line of a profile.
@(private = "file")
check_directive :: proc "contextless" (directive: cstring) -> Directive_Validity {
	parts := util.rz_str_split_duplist_n(directive, "=", 1, false)
	defer util.rz_list_free(parts)
	if list_length(parts) < 2 {
		return .Without_Separator
	}
	key, value := parts.head.val, parts.head.next.val
	if util.str_is_empty(cstring(key)) || util.str_is_empty(cstring(value)) {
		return .Without_Key_Or_Value
	}
	return .Valid
}

// dor
rz_cmd_debug_process_profile_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	directives := util.rz_list_new()
	defer util.rz_list_free(directives)
	for argument in argv[1:argc] {
		switch check_directive(argument) {
		case .Valid:
			util.rz_list_append(directives, rawptr(argument))
		case .Without_Key_Or_Value:
			message := cstring("Make sure to use the format <key>=<value> without spaces.\n")
			util.rz_log(#procedure, #file, #line, .Error, nil, message)
		case .Without_Separator:
			return .Error
		}
	}
	text := util.rz_list_to_str(directives, '\n', true)
	defer util.free(rawptr(text))
	return status_of(write_profile(core, text))
}

// doe
rz_cmd_debug_process_profile_edit_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	text := rz_core_editor(core, nil, core.io.envprofile)
	if text == nil {
		return .Error
	}
	util.free(rawptr(core.io.envprofile))
	core.io.envprofile = text
	cons.rz_cons_printf(core.cons, "%s\n", text)
	return .Ok
}

// doc
rz_cmd_debug_process_close_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !has_process(core) {
		return .Error
	}
	return status_of(bool(rz_core_debug_process_close(core)))
}

// dg
rz_cmd_debug_core_dump_generate_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	dbg := core.dbg
	if dbg.cur == nil || dbg.cur.gcore == nil || dbg.pid == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Not debugging, can't write core file.\n")
		return .Error
	}
	path := util.rz_str_dup(argv[1]) if argc > 1 else util.rz_str_newf("core.%u", dbg.pid)
	defer util.free(rawptr(path))
	util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Writing to file '%s'\n", path)
	util.rz_file_rm(path)
	file := util.rz_buf_new_file(path, c.int(posix.O_RDWR | posix.O_CREAT), CORE_FILE_MODE)
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Cannot create new file '%s'\n", path)
		return .Error
	}
	defer util.rz_buf_free(file)
	if !dbg.cur.gcore(dbg, path, file) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: dg: coredump failed\n")
		return .Error
	}
	return .Ok
}

// dw
rz_cmd_debug_wait_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	pid := int_argument_or(core, argc, argv, core.dbg.pid)
	push_debug_stop(core)
	defer util.rz_interrupt_break_pop(core.intr)
	for !util.rz_interrupt_is_breaked(core.intr) && debug.rz_debug_kill(core.dbg, pid, 0, 0) != 0 {
		util.rz_sys_usleep(WAIT_INTERVAL)
	}
	return .Ok
}
