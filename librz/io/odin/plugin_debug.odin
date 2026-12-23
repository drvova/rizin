// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Starts a program for the debugger, "dbg:///bin/ls -l", or attaches to a
// process, "dbg://1234", "pidof://name" or "waitfor://name". The descriptors
// belong to the ptrace plugin.
package rz_io

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import socket "rz:socket/odin"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the debug plugin was only ported for Linux")
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	ptrace :: proc(request: c.int, #c_vararg args: ..any) -> c.long ---
	rz_io_plugin_resolve :: proc(io: ^Io, uri: cstring, many: c.bool) -> ^Plugin ---
	rz_io_ptrace_fork :: proc(io: ^Io, child: proc "c" (user: rawptr), user: rawptr) -> c.int ---
}

@(private = "file")
SCHEME :: "dbg://"
@(private = "file")
SCHEME_NAME :: "pidof://"
@(private = "file")
SCHEME_WAIT :: "waitfor://"

// Exit code of a child process which can't be traced
@(private = "file")
EXIT_NOT_TRACED :: 123

@(private = "file")
START_INTERVAL_MICROSECONDS :: 100_000
@(private = "file")
SEARCH_INTERVAL_MICROSECONDS :: 100

// Profiles whose path contains this were created for a single start.
@(private = "file")
TEMPORARY_PROFILE :: "/.rz-run."

@(private = "file")
Child :: struct {
	io:      ^Io,
	command: cstring,
}

@(private = "file")
is_empty :: #force_inline proc "contextless" (text: cstring) -> bool {
	return text == nil || ([^]u8)(text)[0] == 0
}

// Sets up the program, its arguments, which are unescaped in place, and the
// environment of this process.
@(private = "file")
configure_profile :: proc "contextless" (io: ^Io, profile: ^socket.Run_Profile, arguments: [^]cstring) -> bool {
	count := 0
	for ; arguments[count] != nil; count += 1 {
		if count >= len(profile.args) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "io_debug: too many arguments\n")
			return false
		}
		// exec needs the literal text
		util.rz_str_arg_unescape(([^]u8)(arguments[count]))
		profile.args[count] = util.rz_str_dup(arguments[count])
	}
	if count == 0 {
		return false
	}
	profile.program = util.rz_str_dup(arguments[0])
	profile.dodebug = 1
	if !is_empty(io.runprofile) {
		if !socket.rz_run_parsefile(profile, io.runprofile) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"io_debug: can't find profile '%s'\n",
				io.runprofile,
			)
			return false
		}
		if util.strstr(io.runprofile, TEMPORARY_PROFILE) != nil {
			util.rz_file_rm(io.runprofile)
		}
	} else if !is_empty(io.envprofile) && !socket.rz_run_parse(profile, io.envprofile) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io_debug: can't parse default rz-run profile\n")
		return false
	}
	profile.bits = io.bits
	if socket.rz_run_config_env(profile) != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "io_debug: can't config the environment.\n")
		return false
	}
	return true
}

// Runs in the child process and never returns.
@(private = "file")
run_child :: proc "c" (user: rawptr) {
	child := (^Child)(user)
	arguments := util.rz_str_argv(child.command, nil)
	if arguments == nil {
		libc.exit(1)
	}
	util.rz_sys_clearenv()
	profile := socket.rz_run_new(nil)
	if profile == nil || !configure_profile(child.io, profile, arguments) {
		libc.exit(1)
	}
	if ptrace(PTRACE_TRACEME, c.int(0), rawptr(nil), rawptr(nil)) != 0 {
		util.rz_sys_perror_str("ptrace-traceme")
		libc.exit(EXIT_NOT_TRACED)
	}
	socket.rz_run_start(profile)
	libc.exit(1)
}

// posix.WIFSTOPPED() of the Odin library is also true for the exit code 1.
@(private = "file")
is_stopped :: #force_inline proc "contextless" (status: c.int) -> bool {
	return status & 0xff == 0x7f
}

// Waits until the child process has stopped or ended. Returns false after an
// error.
@(private = "file")
wait_for_child :: proc "contextless" (io: ^Io, pid: c.int) -> (status: c.int, ok: bool) {
	for {
		changed := posix.waitpid(posix.pid_t(pid), &status, {.NOHANG})
		if changed == -1 {
			libc.perror("waitpid")
			return status, false
		}
		bed: rawptr
		interrupt := io.interrupt
		if interrupt != nil && interrupt.sleep_begin != nil {
			bed = interrupt.sleep_begin(interrupt.user)
		}
		util.rz_sys_usleep(START_INTERVAL_MICROSECONDS)
		if interrupt != nil && interrupt.sleep_end != nil {
			interrupt.sleep_end(interrupt.user, bed)
		}
		if c.int(changed) == pid || bool(util.rz_interrupt_is_breaked(interrupt)) {
			return status, true
		}
	}
}

// Returns the process, which is stopped before its first instruction, or -1.
@(private = "file")
start_program :: proc "contextless" (io: ^Io, command: cstring) -> c.int {
	child := Child{io, command}
	// The child process would write a copy of the buffered output when it exits.
	libc.fflush(nil)
	pid := rz_io_ptrace_fork(io, run_child, &child)
	switch pid {
	case -1:
		libc.perror("fork_and_ptraceme")
		return -1
	case 0:
		return -1
	}
	status, ok := wait_for_child(io, pid)
	if !ok {
		return -1
	}
	if is_stopped(status) {
		libc.fprintf(libc.stderr, "Process with PID %d started...\n", pid)
		return pid
	}
	if posix.WEXITSTATUS(status) == EXIT_NOT_TRACED {
		return -1
	}
	if !util.rz_interrupt_is_breaked(io.interrupt) {
		libc.fprintf(libc.stderr, "Killing child process %d due to an error\n", pid)
	}
	posix.kill(posix.pid_t(pid), .SIGSTOP)
	return pid
}

// Returns the first process whose path contains name, or -1.
@(private = "file")
find_process :: proc "contextless" (io: ^Io, name: cstring) -> c.int {
	core := (^Core)(io.corebind.core)
	if core == nil || core.debug == nil || core.debug.plugin == nil {
		libc.fprintf(libc.stderr, "Cannot enumerate processes\n")
		return -1
	}
	list_processes := core.debug.plugin.pids
	if list_processes == nil {
		return -1
	}
	processes := list_processes(core.debug, 0)
	if processes == nil {
		return -1
	}
	defer util.rz_list_free(processes)
	for node := processes.head; node != nil; node = node.next {
		process := (^Debug_Process)(node.val)
		if process.path != nil && util.strstr(process.path, name) != nil {
			libc.fprintf(libc.stderr, "Matching PID %d %s\n", process.pid, process.path)
			return process.pid
		}
	}
	return -1
}

// Returns -1 if text does not start with a valid number.
@(private = "file")
parse_pid :: proc "contextless" (text: cstring) -> c.int {
	end: [^]u8
	pid := c.int(libc.strtol(text, &end, 10))
	return pid if end != ([^]u8)(text) && pid >= 0 else -1
}

@(private = "file")
check :: proc "c" (io: ^Io, uri: cstring, many: c.bool) -> c.bool {
	return c.bool(
		has_scheme(uri, SCHEME_WAIT) ||
		has_scheme(uri, SCHEME_NAME) ||
		(has_scheme(uri, SCHEME) && !is_empty(after_scheme(uri, SCHEME))),
	)
}

@(private = "file")
open :: proc "c" (io: ^Io, uri: cstring, perm, mode: c.int) -> ^Descriptor {
	// The descriptor of a process that was found by its name gets the URI for the
	// other plugin as referer, because both use this buffer.
	plugin_uri: [32]u8
	uri := uri
	if has_scheme(uri, SCHEME_WAIT) || has_scheme(uri, SCHEME_NAME) {
		pid: c.int
		if has_scheme(uri, SCHEME_WAIT) {
			name := after_scheme(uri, SCHEME_WAIT)
			libc.fprintf(libc.stderr, "Waiting for %s\n", name)
			for {
				pid = find_process(io, name)
				if pid != -1 {
					break
				}
				util.rz_sys_usleep(SEARCH_INTERVAL_MICROSECONDS)
			}
		} else {
			pid = find_process(io, after_scheme(uri, SCHEME_NAME))
			if pid == -1 {
				libc.fprintf(libc.stderr, "Cannot find matching process for %s\n", uri)
				return nil
			}
		}
		util.snprintf(raw_data(&plugin_uri), size_of(plugin_uri), "dbg://%d", pid)
		uri = cstring(raw_data(&plugin_uri))
	}
	if !check(io, uri, false) {
		return nil
	}

	format: cstring = "attach://%d"
	pid := parse_pid(after_scheme(uri, SCHEME))
	if pid == -1 {
		format = "ptrace://%d"
		command := util.rz_str_dup(after_scheme(uri, SCHEME))
		if io.args != nil {
			command = cstring(util.rz_str_appendf(([^]u8)(command), " %s", io.args))
		}
		if command == nil {
			return nil
		}
		pid = start_program(io, command)
		util.free(rawptr(command))
		if pid == -1 {
			return nil
		}
	}
	util.snprintf(raw_data(&plugin_uri), size_of(plugin_uri), format, pid)
	plugin := rz_io_plugin_resolve(io, cstring(raw_data(&plugin_uri)), false)
	if plugin == nil || plugin.open == nil {
		return nil
	}
	descriptor := plugin.open(io, cstring(raw_data(&plugin_uri)), perm, mode)
	if descriptor != nil {
		descriptor.plugin = plugin
		descriptor.referer = util.rz_str_dup(uri)
	}
	return descriptor
}

// Never called for a descriptor of open, which has another plugin.
@(private = "file")
close :: proc "c" (descriptor: ^Descriptor) -> c.int {
	result := c.int(-2)
	libc.fprintf(libc.stderr, "something went wrong\n")
	if descriptor != nil {
		libc.fprintf(libc.stderr, "trying to close %d with io_debug\n", descriptor.fd)
		result = -1
	}
	util.rz_sys_backtrace()
	return result
}

when DEBUGGER {
	@(export)
	rz_io_plugin_debug: Plugin = {
		name    = "debug",
		desc    = "Attach to native debugger instance",
		license = "LGPL3",
		uris    = "dbg://,pidof://,waitfor://",
		author  = "pancake",
		version = "0.2.0",
		open    = open,
		close   = close,
		check   = check,
		isdbg   = true,
	}
} else {
	@(export)
	rz_io_plugin_debug: Plugin = {
		name = "debug",
		desc = "Debug a program or pid. (NOT SUPPORTED FOR THIS PLATFORM)",
	}
}
