// SPDX-FileCopyrightText: 2022 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("the redirections of rz_run were only ported for Linux")
}

@(private = "file")
FIONREAD :: 0x541b

// Without pseudoterminals, nothing is redirected to a command, and a socket is
// used directly.
@(private = "file")
HAVE_PTY :: #config(HAVE_PTY, true)

when HAVE_PTY {
	@(private = "file", default_calling_convention = "c")
	foreign _ {
		login_tty :: proc(fd: c.int) -> c.int ---
		openpty :: proc(master, slave: ^c.int, name: [^]u8, attributes: ^posix.termios, size: rawptr) -> c.int ---
	}
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	cfmakeraw :: proc(attributes: ^posix.termios) ---
	ioctl :: proc(fd: posix.FD, request: c.ulong, #c_vararg args: ..any) -> c.int ---
	system :: proc(command: cstring) -> c.int ---
}

// The values are the file descriptors.
Stream :: enum c.int {
	Input  = 0,
	Output = 1,
	Error  = 2,
}

Streams :: bit_set[Stream]

// Replace the streams by fd, which is closed unless it is one of them.
@(private = "file")
replace_streams :: proc "contextless" (fd: posix.FD, streams: Streams) {
	kept := false
	for stream in streams {
		if fd == posix.FD(stream) {
			kept = true
		} else {
			posix.dup2(fd, posix.FD(stream))
		}
	}
	if kept {
		posix.fcntl(fd, .SETFD, c.int(0))
	} else {
		posix.close(fd)
	}
}

// Replace the standard input by a pipe which contains the data.
redirect_input_to_data :: proc "contextless" (data: []u8) -> bool {
	ends: [2]c.int
	if util.rz_sys_pipe(&ends, true) == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot create pipe\n")
		return false
	}
	reader, writer := posix.FD(ends[0]), posix.FD(ends[1])
	ok := true
	// The program reads the pipe later, so data which does not fit has to be
	// written by another process.
	flags := posix.fcntl(writer, .GETFL)
	posix.fcntl(writer, .SETFL, flags | posix.O_NONBLOCK)
	written := posix.write(writer, raw_data(data), len(data))
	posix.fcntl(writer, .SETFL, flags)
	if written < 0 && posix.get_errno() == .EAGAIN {
		written = 0
	}
	if written < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot write to the pipe\n")
		ok = false
	} else if written < len(data) {
		child := util.rz_sys_fork()
		if child == 0 {
			posix.close(reader)
			for rest := data[written:]; len(rest) > 0; rest = rest[written:] {
				written = posix.write(writer, raw_data(rest), len(rest))
				if written < 1 {
					break
				}
			}
			util.rz_sys_exit(0, true)
		}
		ok = child != -1
	}
	util.rz_sys_pipe_close(ends[1])
	replace_streams(reader, {.Input})
	return ok
}

@(private = "file")
open_terminal :: proc "contextless" () -> (master, slave: c.int, ok: bool) {
	when HAVE_PTY {
		ok = openpty(&master, &slave, nil, nil, nil) != -1
	}
	return
}

@(private = "file")
set_raw :: proc "contextless" (terminal: posix.FD) {
	attributes: posix.termios
	posix.tcgetattr(terminal, &attributes)
	cfmakeraw(&attributes)
	posix.tcsetattr(terminal, .TCSANOW, &attributes)
}

// Connect the streams to a command which runs at the same time as the program.
@(private = "file")
redirect_to_command :: proc "contextless" (command: cstring, streams: Streams) -> bool {
	if !HAVE_PTY {
		return false
	}
	ours, theirs: c.int
	if streams >= {.Input, .Output} {
		// Pipes can be problematic for interactive programs.
		ours, theirs = open_terminal() or_return
		// Otherwise the program reads what it wrote.
		set_raw(posix.FD(theirs))
	} else {
		// Closing a pipe does not discard the data in it, unlike a PTY.
		ends: [2]c.int
		if util.rz_sys_pipe(&ends, true) == -1 {
			return false
		}
		ours, theirs = ends[0], ends[1]
		if .Input not_in streams {
			ours, theirs = theirs, ours
		}
	}

	child := util.rz_sys_fork()
	if child == -1 {
		posix.close(posix.FD(ours))
		posix.close(posix.FD(theirs))
		return false
	}
	if child == 0 {
		posix.close(posix.FD(ours))
		// The output of one is the input of the other.
		opposite: Streams
		if .Input in streams {
			opposite += {.Output}
		}
		if streams & {.Output, .Error} != {} {
			opposite += {.Input}
		}
		replace_streams(posix.FD(theirs), opposite)
		util.rz_sys_exit(system(command) != 0 ? 1 : 0, true)
	}
	posix.close(posix.FD(theirs))
	replace_streams(posix.FD(ours), streams)
	return true
}

@(private = "file")
redirect_to_file :: proc "contextless" (path: cstring, streams: Streams) -> bool {
	flags: posix.O_Flags
	if streams & {.Output, .Error} != {} {
		flags = {.WRONLY, .CREAT}
	}
	fd := posix.open(path, flags, posix.mode_t{.IRUSR, .IWUSR})
	if fd < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot open: %s\n", path)
		return false
	}
	replace_streams(fd, streams)
	return true
}

// Redirect the streams of this process to a file, the text `"..."`, or the
// command after `!`. Text is only used for the input.
redirect_streams :: proc "contextless" (target: cstring, streams: Streams) -> bool {
	if target == nil || len(target) == 0 {
		return true
	}
	bytes := ([^]u8)(target)
	switch bytes[0] {
	case '"':
		if .Input not_in streams {
			return true
		}
		length := len(target)
		if length < 2 || bytes[length - 1] != '"' {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: missing `\"` at the end of the value `%s`\n", target)
			return false
		}
		text := util.rz_str_dup(cstring(bytes[1:]))
		if text == nil {
			return false
		}
		defer util.free(rawptr(text))
		line := ([^]u8)(text)[:length - 1]
		line[length - 2] = '\n'
		return redirect_input_to_data(line)
	case '!':
		command := cstring(bytes[1:])
		if !redirect_to_command(command, streams) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot redirect to the command: %s\n", command)
			return false
		}
		return true
	}
	return redirect_to_file(target, streams)
}

redirect_streams_to_socket :: proc "contextless" (s: ^Socket) {
	for stream in Stream {
		posix.dup2(posix.FD(s.fd), posix.FD(stream))
	}
}

// Copy the available bytes. Returns false if source is closed or on failure.
@(private = "file")
forward :: proc "contextless" (source, destination: posix.FD) -> bool {
	size: c.int
	if ioctl(source, FIONREAD, &size) == -1 {
		posix.perror("ioctl")
		return false
	}
	if size == 0 {
		return false
	}
	for size > 0 {
		buffer: [4096]u8 = ---
		length := c.size_t(min(int(size), len(buffer)))
		if posix.read(source, raw_data(&buffer), length) != int(length) {
			posix.perror("read")
			return false
		}
		if posix.write(destination, raw_data(&buffer), length) != int(length) {
			posix.perror("write")
			return false
		}
		size -= c.int(length)
	}
	return true
}

// Copy between a terminal and a socket until one of them is closed.
@(private = "file")
forward_both :: proc "contextless" (terminal, socket: posix.FD) {
	polled := [?]posix.pollfd{{fd = terminal, events = {.IN}}, {fd = socket, events = {.IN}}}
	for {
		if posix.poll(raw_data(&polled), len(polled), -1) == -1 {
			if posix.get_errno() == .EINTR {
				continue
			}
			posix.perror("poll error")
			return
		}
		if polled[0].revents != {} && !forward(terminal, socket) {
			return
		}
		if polled[1].revents != {} && !forward(socket, terminal) {
			return
		}
	}
}

// Make a terminal the streams of this process, which another process connects
// to the socket. Interactive programs do not work on a socket.
redirect_streams_to_terminal :: proc "contextless" (s: ^Socket) -> bool {
	if !HAVE_PTY {
		redirect_streams_to_socket(s)
		return true
	}
	master, slave, opened := open_terminal()
	if !opened {
		posix.perror("opening pty")
		return false
	}
	child := util.rz_sys_fork()
	if child == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz-run: cannot fork\n")
		posix.close(posix.FD(master))
		posix.close(posix.FD(slave))
		return false
	}
	if child == 0 {
		posix.close(posix.FD(slave))
		forward_both(posix.FD(master), posix.FD(s.fd))
		posix.close(posix.FD(master))
		rz_socket_free(s)
		util.rz_sys_exit(0, true)
	}
	rz_socket_close_fd(s)
	when HAVE_PTY {
		login_tty(slave)
	}
	posix.close(posix.FD(master))
	// Disables the echo of the input.
	set_raw(posix.STDIN_FILENO)
	return true
}
