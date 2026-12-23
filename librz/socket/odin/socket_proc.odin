// SPDX-FileCopyrightText: 2007-2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Processes with pipes for their standard input and output.
package rz_socket

import "base:intrinsics"
import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("Processes were only ported for Linux")
}

// Mirrors RzSocketProc.
Socket_Process :: struct {
	stdin_pipe:  [2]c.int,
	stdout_pipe: [2]c.int,
	pid:         c.int,
}

#assert(offset_of(Socket_Process, stdout_pipe) == 8)
#assert(offset_of(Socket_Process, pid) == 16 && size_of(Socket_Process) == 20)

@(private = "file")
close_pipe :: proc "contextless" (pipe: [2]c.int) {
	util.rz_sys_pipe_close(pipe[0])
	util.rz_sys_pipe_close(pipe[1])
}

@(private = "file")
input_of :: #force_inline proc "contextless" (process: ^Socket_Process) -> Socket {
	return {fd = process.stdin_pipe[1]}
}

@(private = "file")
output_of :: #force_inline proc "contextless" (process: ^Socket_Process) -> Socket {
	return {fd = process.stdout_pipe[0]}
}

// Start the program arguments[0]. The array ends with nil.
@(export)
rz_socket_proc_open :: proc "c" (arguments: [^]cstring) -> ^Socket_Process {
	process := (^Socket_Process)(util.malloc(size_of(Socket_Process)))
	if process == nil {
		return nil
	}
	if util.rz_sys_pipe(&process.stdin_pipe, true) == -1 {
		posix.perror("pipe")
		util.free(process)
		return nil
	}
	if util.rz_sys_pipe(&process.stdout_pipe, true) == -1 {
		posix.perror("pipe")
		close_pipe(process.stdin_pipe)
		util.free(process)
		return nil
	}
	process.pid = util.rz_sys_fork()
	switch process.pid {
	case 0:
		posix.close(posix.STDIN_FILENO)
		posix.dup2(posix.FD(process.stdin_pipe[0]), posix.STDIN_FILENO)
		posix.close(posix.STDOUT_FILENO)
		posix.dup2(posix.FD(process.stdout_pipe[1]), posix.STDOUT_FILENO)
		posix.execv(arguments[0], arguments)
		// Don't run the handlers of the parent and don't write its buffered
		// output again.
		util.rz_sys_exit(1, true)
	case -1:
		posix.perror("fork")
		close_pipe(process.stdin_pipe)
		close_pipe(process.stdout_pipe)
		util.free(process)
		return nil
	}
	return process
}

// Kill the process. Its output can still be read, so the caller has to close that
// end of the pipe, and to free the structure.
@(export)
rz_socket_proc_close :: proc "c" (process: ^Socket_Process) -> c.int {
	// Other values are groups of processes, and -1 is every process.
	if process.pid > 0 {
		posix.kill(posix.pid_t(process.pid), .SIGKILL)
		reap(process.pid)
	}
	posix.close(posix.FD(process.stdin_pipe[0]))
	posix.close(posix.FD(process.stdin_pipe[1]))
	posix.close(posix.FD(process.stdout_pipe[1]))
	return 0
}

@(export)
rz_socket_proc_read :: proc "c" (process: ^Socket_Process, buffer: [^]u8, length: c.int) -> c.int {
	s := output_of(process)
	return rz_socket_read(&s, buffer, length)
}

@(export)
rz_socket_proc_gets :: proc "c" (process: ^Socket_Process, buffer: [^]u8, size: c.int) -> c.int {
	s := output_of(process)
	return rz_socket_gets(&s, buffer, size)
}

@(export)
rz_socket_proc_write :: proc "c" (process: ^Socket_Process, data: [^]u8, length: c.int) -> c.int {
	s := input_of(process)
	return rz_socket_write(&s, data, length)
}

@(export)
rz_socket_proc_printf :: proc "c" (process: ^Socket_Process, format: cstring, #c_vararg args: ..any) {
	s := input_of(process)
	if s.fd == INVALID_SOCKET {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	write_formatted(&s, format, &arguments)
	intrinsics.c_va_end(&arguments)
}

@(export)
rz_socket_proc_ready :: proc "c" (process: ^Socket_Process, seconds, microseconds: c.int) -> c.int {
	s := output_of(process)
	return rz_socket_ready(&s, seconds, microseconds)
}
