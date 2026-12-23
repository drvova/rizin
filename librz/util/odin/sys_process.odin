// SPDX-FileCopyrightText: 2023-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:sys/posix"

// Meson passes the configured values.
@(private = "file")
HAVE_PIPE2 :: #config(HAVE_PIPE2, true)
@(private = "file")
HAVE_PTY :: #config(HAVE_PTY, true)

when !HAVE_PIPE2 {
	#panic("systems without pipe2() need the wrappers of exec and system in sys.c")
}

@(private = "file")
Subprocess :: struct {}

@(private = "file")
Subprocess_Pipe :: enum c.int {
	None,
	Create,
	PTY,
	Stdout,
}

// Mirrors RzSubprocessOpt in rz_subprocess.h.
@(private = "file")
Subprocess_Options :: struct {
	file:                cstring,
	arguments:           [^]cstring,
	arguments_count:     c.size_t,
	environment_names:   [^]cstring,
	environment_values:  [^]cstring,
	environment_count:   c.size_t,
	input, output, error: Subprocess_Pipe,
	pty:                 rawptr,
	make_raw:            c.bool,
}

#assert(offset_of(Subprocess_Options, input) == 6 * size_of(rawptr))
when size_of(rawptr) == 8 {
	#assert(offset_of(Subprocess_Options, pty) == 64)
	#assert(size_of(Subprocess_Options) == 80)
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_subprocess_init :: proc() -> c.bool ---
	rz_subprocess_fini :: proc() ---
	rz_subprocess_start_opt :: proc(options: ^Subprocess_Options) -> ^Subprocess ---
	rz_subprocess_stdin_write :: proc(process: ^Subprocess, data: [^]u8, size: c.size_t) -> int ---
	rz_subprocess_wait :: proc(process: ^Subprocess, timeout: u64) -> c.int ---
	rz_subprocess_out :: proc(process: ^Subprocess, length: ^c.int) -> [^]u8 ---
	rz_subprocess_err :: proc(process: ^Subprocess, length: ^c.int) -> [^]u8 ---
	rz_subprocess_free :: proc(process: ^Subprocess) ---

	_exit :: proc(status: c.int) -> ! ---
	exit :: proc(status: c.int) -> ! ---
	close :: proc(fd: c.int) -> c.int ---
	fork :: proc() -> c.int ---
	forkpty :: proc(master: ^c.int, name: [^]u8, attributes, size: rawptr) -> c.int ---
	getpid :: proc() -> c.int ---
	kill :: proc(pid, signal: c.int) -> c.int ---
	login_tty :: proc(fd: c.int) -> c.int ---
	openpty :: proc(master, slave: ^c.int, name: [^]u8, attributes, size: rawptr) -> c.int ---
	pipe2 :: proc(fds: ^[2]c.int, flags: c.int) -> c.int ---
	readlink :: proc(path: cstring, buffer: [^]u8, size: c.size_t) -> int ---
	system :: proc(command: cstring) -> c.int ---
}

// End the process, without the handlers of atexit() if no_cleanup is set.
@(export)
rz_sys_exit :: proc "c" (status: c.int, no_cleanup: c.bool) -> ! {
	if no_cleanup {
		_exit(status)
	}
	exit(status)
}

// Returns a new string, or nil on failure.
@(private = "file")
format_command :: proc "contextless" (format: cstring, arguments: ^c.va_list) -> [^]u8 {
	buffer := rz_strbuf_new(nil)
	if buffer == nil {
		return nil
	}
	if rz_strbuf_vsetf(buffer, format, va_list_argument(arguments)) == nil {
		rz_strbuf_free(buffer)
		return nil
	}
	return rz_strbuf_drain(buffer)
}

// Same as rz_sys_cmd_str() with a formatted command and no input.
@(export)
rz_sys_cmd_strf :: proc "c" (format: cstring, #c_vararg args: ..any) -> [^]u8 {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	command := format_command(format, &arguments)
	intrinsics.c_va_end(&arguments)
	defer free(command)
	return rz_sys_cmd_str(cstring(command), nil, nil)
}

// Run a program without a shell and wait for it. input is passed to it, output
// and error receive what it prints, which the caller releases with free(). Each
// of them may be nil, then the program uses the stream of this process.
// Returns whether the program was started.
@(export)
rz_sys_cmd_str_full :: proc "c" (
	command, input: cstring,
	output: ^[^]u8,
	length: ^c.int,
	error: ^[^]u8,
) -> c.int {
	count: c.int
	arguments := rz_str_argv(command, &count)
	if arguments == nil {
		return 0
	}
	defer rz_str_argv_free(arguments)
	if count < 1 {
		return 0
	}
	options := Subprocess_Options {
		file            = arguments[0],
		arguments       = arguments[1:],
		arguments_count = c.size_t(count - 1),
		input           = .Create if input != nil else .None,
		output          = .Create if output != nil else .None,
		error           = .Create if error != nil else .None,
	}
	if !rz_subprocess_init() {
		rz_log(#procedure, #file, #line, .Error, nil, "Failed to initialize subprocess\n")
		return 0
	}
	defer rz_subprocess_fini()
	process := rz_subprocess_start_opt(&options)
	if process == nil {
		return 0
	}
	if input != nil {
		rz_subprocess_stdin_write(process, ([^]u8)(input), strlen(input))
	}
	rz_subprocess_wait(process, max(u64))
	if output != nil {
		output^ = rz_subprocess_out(process, length)
	}
	if error != nil {
		error^ = rz_subprocess_err(process, nil)
	}
	rz_subprocess_free(process)
	return 1
}

// Run a formatted command in the shell. Returns the result of system().
@(export)
rz_sys_cmdf :: proc "c" (format: cstring, #c_vararg args: ..any) -> c.int {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	command := format_command(format, &arguments)
	intrinsics.c_va_end(&arguments)
	if command == nil {
		return -1
	}
	defer free(command)
	return system(cstring(command))
}

// Returns what the program prints, or nil if it can't be started, see
// rz_sys_cmd_str_full().
@(export)
rz_sys_cmd_str :: proc "c" (command, input: cstring, length: ^c.int) -> [^]u8 {
	output: [^]u8
	// It does not keep the address.
	rz_sys_cmd_str_full(command, input, (^[^]u8)(rawptr(&output)), length, nil)
	return output
}

// Returns the path of the executable, or nil if it is not known.
@(export)
rz_sys_pid_to_path :: proc "c" (pid: c.int) -> [^]u8 {
	// The kernel does not return longer paths.
	path: [4096]u8 = ---
	link: [32]u8 = ---
	snprintf(raw_data(&link), size_of(link), "/proc/%d/exe", pid)
	length := readlink(cstring(raw_data(&link)), raw_data(&path), size_of(path) - 1)
	if length < 1 {
		return nil
	}
	path[length] = 0
	return ([^]u8)(rz_str_dup(cstring(raw_data(&path))))
}

// Write "pid" and the number of the process to buffer, which needs 14 bytes. If
// it is nil, returns a new string.
@(export)
rz_sys_whoami :: proc "c" (buffer: [^]u8) -> [^]u8 {
	name: [14]u8 = ---
	target := buffer if buffer != nil else raw_data(&name)
	snprintf(target, size_of(name), "pid%d", getpid())
	return buffer if buffer != nil else ([^]u8)(rz_str_dup(cstring(target)))
}

@(export)
rz_sys_getpid :: proc "c" () -> c.int {
	return getpid()
}

@(export)
rz_sys_pipe :: proc "c" (fds: ^[2]c.int, close_on_exec: c.bool) -> c.int {
	return pipe2(fds, posix.O_CLOEXEC if close_on_exec else 0)
}

@(export)
rz_sys_pipe_close :: proc "c" (fd: c.int) -> c.int {
	return close(fd)
}

@(export)
rz_sys_fork :: proc "c" () -> c.int {
	child := fork()
	if child == -1 {
		rz_sys_perror_str("fork")
	}
	return child
}

// Fork a process which uses a new pseudoterminal. master and name receive its
// controlling end and its name, attributes is a struct termios and size a
// struct winsize. All but master may be nil.
@(export)
rz_sys_forkpty :: proc "c" (master: ^c.int, name: [^]u8, attributes, size: rawptr) -> c.int {
	when HAVE_PTY {
		child := forkpty(master, name, attributes, size)
		if child == -1 {
			rz_sys_perror_str("forkpty")
		}
		return child
	} else {
		rz_log(#procedure, #file, #line, .Error, nil, "forkpty() not found\n")
		return -1
	}
}

// Open a new pseudoterminal, see rz_sys_forkpty().
@(export)
rz_sys_openpty :: proc "c" (master, slave: ^c.int, name: [^]u8, attributes, size: rawptr) -> c.int {
	when HAVE_PTY {
		result := openpty(master, slave, name, attributes, size)
		if result == -1 {
			rz_sys_perror_str("openpty")
		}
		return result
	} else {
		rz_log(#procedure, #file, #line, .Error, nil, "openpty() not found\n")
		return -1
	}
}

// Make a pseudoterminal the controlling terminal of the process.
@(export)
rz_sys_login_tty :: proc "c" (fd: c.int) -> c.int {
	when HAVE_PTY {
		result := login_tty(fd)
		if result == -1 {
			rz_sys_perror_str("login_tty")
		}
		return result
	} else {
		rz_log(#procedure, #file, #line, .Error, nil, "login_tty() not found\n")
		return -1
	}
}

@(export)
rz_sys_kill :: proc "c" (pid, signal: c.int) -> c.int {
	// This would reach every process.
	if !precondition(pid != -1) {
		return -1
	}
	return kill(pid, signal)
}

// Stop all processes of the process group. Returns whether any was signalled.
@(export)
rz_sys_stop :: proc "c" () -> c.bool {
	return rz_sys_kill(0, posix.SIGTSTP) == 0
}
