// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Waiting for sockets, which other threads and signal handlers can interrupt.
package rz_socket

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("Waiting for sockets was only ported for Linux")
}

// Timeout which never expires.
NO_TIMEOUT :: max(u64)

// Opaque in C.
Stop_Pipe :: struct {
	// Any data in it is a request to stop.
	fds: [2]posix.FD,
}

// Mirrors RzStopPipeSelectResult.
Stop_Pipe_Select_Result :: enum c.int {
	Error,
	Stopped,
	Socket_Ready,
	Timeout,
}

// Add a file to the set. Fails with EINVAL if select() can't handle it because
// it is invalid or too large.
add_to_set :: proc "contextless" (fd: c.int, set: ^posix.fd_set) -> bool {
	if fd < 0 || fd >= posix.FD_SETSIZE {
		posix.set_errno(.EINVAL)
		return false
	}
	posix.FD_SET(posix.FD(fd), set)
	return true
}

to_timeval :: #force_inline proc "contextless" (seconds, microseconds: c.int) -> posix.timeval {
	return {tv_sec = posix.time_t(seconds), tv_usec = posix.suseconds_t(microseconds)}
}

// Returns NO_TIMEOUT if the result is too large.
scale_timeout :: #force_inline proc "contextless" (timeout, factor: u64) -> u64 {
	return NO_TIMEOUT if timeout > max(u64) / factor else timeout * factor
}

// Like select(), but goes on for the remaining time after a signal. The timeout
// is in microseconds. The sets may be nil.
select_no_eintr :: proc "contextless" (count: c.int, readable, writable: ^posix.fd_set, timeout: u64) -> c.int {
	start := util.rz_time_now_mono()
	end := start + timeout if timeout < max(u64) - start else NO_TIMEOUT
	// select() changes the sets.
	wanted_readable := readable^ if readable != nil else {}
	wanted_writable := writable^ if writable != nil else {}
	for {
		time: posix.timeval
		if end != NO_TIMEOUT {
			now := util.rz_time_now_mono()
			rest := end - now if now < end else 0
			time.tv_sec = posix.time_t(rest / 1_000_000)
			time.tv_usec = posix.suseconds_t(rest % 1_000_000)
		}
		result := posix.select(count, readable, writable, nil, &time if end != NO_TIMEOUT else nil)
		if result >= 0 || !was_interrupted() {
			return result
		}
		if readable != nil {
			readable^ = wanted_readable
		}
		if writable != nil {
			writable^ = wanted_writable
		}
	}
}

@(export)
rz_stop_pipe_new :: proc "c" () -> ^Stop_Pipe {
	stop_pipe := (^Stop_Pipe)(util.calloc(1, size_of(Stop_Pipe)))
	if stop_pipe == nil {
		return nil
	}
	if posix.pipe(&stop_pipe.fds) != .OK {
		util.free(stop_pipe)
		return nil
	}
	if posix.fcntl(stop_pipe.fds[0], .SETFL, posix.O_Flags{.NONBLOCK}) == -1 {
		rz_stop_pipe_free(stop_pipe)
		return nil
	}
	return stop_pipe
}

@(export)
rz_stop_pipe_free :: proc "c" (stop_pipe: ^Stop_Pipe) {
	if stop_pipe == nil {
		return
	}
	posix.close(stop_pipe.fds[0])
	posix.close(stop_pipe.fds[1])
	util.free(stop_pipe)
}

// Make rz_stop_pipe_select_single() return Stopped. Signal handlers may call
// this, so it must not print anything or check preconditions.
@(export)
rz_stop_pipe_stop :: proc "c" (stop_pipe: ^Stop_Pipe) {
	request: [1]u8
	posix.write(stop_pipe.fds[1], raw_data(&request), len(request))
}

// Wait until the pipe is stopped, or the socket is ready for reading or writing,
// or the timeout in milliseconds has expired, which NO_TIMEOUT disables. SSL is
// not supported.
@(export)
rz_stop_pipe_select_single :: proc "c" (
	stop_pipe: ^Stop_Pipe,
	s: ^Socket,
	is_write: c.bool,
	timeout: u64,
) -> Stop_Pipe_Select_Result {
	if !util.precondition(stop_pipe != nil && s != nil && !s.is_ssl) {
		return .Error
	}
	readable, writable: posix.fd_set
	stop_fd := c.int(stop_pipe.fds[0])
	socket_set := &writable if is_write else &readable
	if !add_to_set(stop_fd, &readable) || !add_to_set(s.fd, socket_set) {
		return .Error
	}
	count := max(stop_fd, s.fd) + 1
	if select_no_eintr(count, &readable, &writable if is_write else nil, scale_timeout(timeout, 1000)) < 0 {
		return .Error
	}
	switch {
	case posix.FD_ISSET(stop_pipe.fds[0], &readable):
		return .Stopped
	case posix.FD_ISSET(posix.FD(s.fd), socket_set):
		return .Socket_Ready
	}
	return .Timeout
}
