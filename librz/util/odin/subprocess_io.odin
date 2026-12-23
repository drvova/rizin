// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-FileCopyrightText: 2022 Dhruv Maroo <dhruvmaru007@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"
import "core:sys/posix"

// Mirrors RzSubprocessWaitReason in rz_subprocess.h.
Subprocess_Wait_Reason :: enum c.int {
	// The process has closed both stdout and stderr.
	Dead,
	Timed_Out,
	Bytes_Read,
}

// Mirrors RzSubprocessOutput. Both buffers are owned and end with a NUL, which
// does not count towards the length.
Subprocess_Output :: struct {
	out:     [^]u8,
	out_len: c.int,
	err:     [^]u8,
	err_len: c.int,
	ret:     c.int,
	timeout: bool,
}

// test_subprocess_layout checks the C side of the same layout.
#assert(offset_of(Subprocess_Output, out) == 0)
#assert(offset_of(Subprocess_Output, out_len) == size_of(rawptr))
#assert(offset_of(Subprocess_Output, err) == 2 * size_of(rawptr))
#assert(offset_of(Subprocess_Output, err_len) == 3 * size_of(rawptr))
#assert(offset_of(Subprocess_Output, ret) == 3 * size_of(rawptr) + 4)
#assert(offset_of(Subprocess_Output, timeout) == 3 * size_of(rawptr) + 8)

@(private = "file")
READ_SIZE :: 0x500

// A timeout or a time that is never reached.
@(private = "file")
FOREVER :: max(u64)

@(private = "file")
MICROSECONDS_PER_MILLISECOND :: 1000

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_time_now_mono :: proc() -> u64 ---
}

// Append what is available in fd to buffer, at most limit bytes unless that is 0.
@(private = "file")
read_available :: proc "contextless" (
	buffer: ^String_Buffer,
	fd: posix.FD,
	limit: c.size_t,
	is_pty: bool,
) -> (
	length: c.size_t,
	at_end: bool,
) {
	bytes: [READ_SIZE]u8 = ---
	size := min(limit, READ_SIZE) if limit != 0 else READ_SIZE
	result := posix.read(fd, raw_data(&bytes), size)
	switch {
	case result > 0:
		rz_strbuf_append_n(buffer, raw_data(&bytes), c.size_t(result))
		return c.size_t(result), false
	// The master of a PTY fails with EIO if nobody uses the slave anymore.
	case result == 0, is_pty && posix.get_errno() == .EIO:
		return 0, true
	}
	posix.perror("read")
	return 0, false
}

// Move early output to buffer, at most limit bytes unless that is 0.
@(private = "file")
take_early :: proc "contextless" (buffer: ^String_Buffer, early: ^Early_Output, limit: c.size_t) -> c.size_t {
	available := early.data.length - early.taken
	length := min(limit, available) if limit != 0 else available
	if length == 0 {
		return 0
	}
	rz_strbuf_append_n(buffer, rz_strbuf_get(&early.data)[early.taken:], length)
	early.taken += length
	if early.taken == early.data.length {
		rz_strbuf_fini(&early.data)
		early.taken = 0
	}
	return length
}

@(private = "file")
Channel :: enum {
	Stdout,
	Stderr,
	Stdin,
}

// Wait until stdout or stderr can be read, or stdin can be written, without
// blocking. A file is also ready if the other side was closed. Files which are -1
// are ignored. ready is empty after a timeout, but this may also return earlier.
// A failure is stored in errno.
@(private = "file")
wait_ready :: proc "contextless" (
	files: [Channel]posix.FD,
	microseconds: u64 = FOREVER,
) -> (
	ready: bit_set[Channel],
	ok: bool,
) {
	polled := [Channel]posix.pollfd {
		.Stdout = {fd = files[.Stdout], events = {.IN}},
		.Stderr = {fd = files[.Stderr], events = {.IN}},
		.Stdin  = {fd = files[.Stdin], events = {.OUT}},
	}
	timeout := c.int(-1)
	if microseconds != FOREVER {
		// Rounded up, in order not to poll without waiting at the end.
		timeout = c.int(min(microseconds / MICROSECONDS_PER_MILLISECOND + 1, u64(max(c.int))))
	}
	if posix.poll(raw_data(&polled), len(polled), timeout) < 0 {
		return {}, false
	}
	for file, channel in polled {
		if .NVAL in file.revents {
			posix.set_errno(.EBADF)
			return {}, false
		}
		if file.revents != {} {
			ready += {channel}
		}
	}
	return ready, true
}

// The outputs of a process which can still be read, with -1 for the other ones.
// stderr is ignored if it is the same file as stdout.
@(private = "file")
open_outputs :: proc "contextless" (process: ^Subprocess) -> [Channel]posix.FD {
	return {
		.Stdout = process.stdout_fd,
		.Stderr = process.stderr_fd if process.stderr_fd != process.stdout_fd else -1,
		.Stdin = -1,
	}
}

// Read the outputs in channels until all of them have ended, count bytes were
// read, unless that is 0, or milliseconds have passed.
@(private = "file")
read_outputs :: proc "contextless" (
	process: ^Subprocess,
	milliseconds: u64,
	channels: bit_set[Channel],
	count: c.size_t = 0,
) -> Subprocess_Wait_Reason {
	process.timed_out = false
	deadline := FOREVER
	if milliseconds != FOREVER {
		start := rz_time_now_mono()
		// A deadline that is out of range is never reached either.
		if milliseconds < (FOREVER - start) / MICROSECONDS_PER_MILLISECOND {
			deadline = start + milliseconds * MICROSECONDS_PER_MILLISECOND
		}
	}

	files := open_outputs(process)
	buffers := [Channel]^String_Buffer {
		.Stdout = &process.out,
		.Stderr = &process.err,
		.Stdin  = nil,
	}
	early := [Channel]^Early_Output {
		.Stdout = &process.early_out,
		.Stderr = &process.early_err,
		.Stdin  = nil,
	}
	remaining := count
	// This is also the result if there is nothing to read from.
	reason := Subprocess_Wait_Reason.Timed_Out
	ended: bit_set[Channel]
	for channel in Channel {
		if channel not_in channels || files[channel] == -1 {
			files[channel] = -1
			continue
		}
		if count != 0 && remaining == 0 {
			continue
		}
		taken := take_early(buffers[channel], early[channel], remaining)
		if taken > 0 {
			reason = .Bytes_Read
			remaining -= min(taken, remaining)
		}
	}

	for (count == 0 || remaining > 0) && (files[.Stdout] != -1 || files[.Stderr] != -1) {
		microseconds := FOREVER
		if deadline != FOREVER {
			now := rz_time_now_mono()
			if now >= deadline {
				process.timed_out = true
				return .Timed_Out
			}
			microseconds = deadline - now
		}
		ready, ok := wait_ready(files, microseconds)
		if !ok {
			if posix.get_errno() == .EINTR {
				continue
			}
			posix.perror("poll")
			break
		}
		if ready == {} {
			continue
		}
		reason = .Bytes_Read
		for channel in ready {
			fd := files[channel]
			length, at_end := read_available(buffers[channel], fd, remaining, fd == process.master_fd)
			remaining -= min(length, remaining)
			if at_end {
				files[channel] = -1
				ended += {channel}
			}
		}
	}
	return .Dead if ended == {.Stdout, .Stderr} else reason
}

// Close stdin and collect the output until the process closes it, which it also
// does by exiting, or milliseconds have passed.
@(export)
rz_subprocess_wait :: proc "c" (process: ^Subprocess, milliseconds: u64) -> Subprocess_Wait_Reason {
	// The PTY is still needed for the output.
	if process.stdin_fd != -1 && process.stdin_fd != process.master_fd {
		close_pipe_end(process.stdin_fd)
		process.stdin_fd = -1
	}
	rz_strbuf_fini(&process.out)
	rz_strbuf_fini(&process.err)
	return read_outputs(process, milliseconds, {.Stdout, .Stderr})
}

// Write everything, and keep the output that the process creates in the meantime.
// Otherwise it could stop reading its stdin, because nobody reads its output.
@(private = "file")
write_all :: proc "contextless" (process: ^Subprocess, data: [^]u8, size: c.size_t) -> c.ssize_t {
	files := open_outputs(process)
	files[.Stdin] = process.stdin_fd
	written := c.size_t(0)
	for {
		result := posix.write(process.stdin_fd, data[written:], size - written)
		if result >= 0 {
			written += c.size_t(result)
			if written >= size {
				return c.ssize_t(written)
			}
			continue
		}
		error := posix.get_errno()
		if error == .EAGAIN {
			ready, ok := wait_ready(files)
			if !ok {
				error = posix.get_errno()
			} else {
				error = .EINTR
				if .Stdout in ready && read_early(process, &process.early_out, files[.Stdout]) {
					files[.Stdout] = -1
				}
				if .Stderr in ready && read_early(process, &process.early_err, files[.Stderr]) {
					files[.Stderr] = -1
				}
			}
		}
		if error != .EINTR {
			return c.ssize_t(written) if written > 0 else -1
		}
		if size == 0 {
			return 0
		}
	}
}

@(private = "file")
read_early :: proc "contextless" (process: ^Subprocess, early: ^Early_Output, fd: posix.FD) -> (at_end: bool) {
	_, at_end = read_available(&early.data, fd, 0, fd == process.master_fd)
	return at_end
}

// Send data to stdin of the process, waiting until it has read enough. Returns the
// number of bytes, which is only smaller than size if the process closes its
// stdin, or -1 if nothing could be sent.
@(export)
rz_subprocess_stdin_write :: proc "c" (process: ^Subprocess, data: [^]u8, size: c.size_t) -> c.ssize_t {
	if process.stdin_fd == -1 {
		return -1
	}
	// SIGPIPE is only suppressed in this thread, because its disposition belongs to
	// the application.
	sigpipe, previous, pending: posix.sigset_t
	posix.sigemptyset(&sigpipe)
	posix.sigaddset(&sigpipe, .SIGPIPE)
	posix.sigpending(&pending)
	was_pending := posix.sigismember(&pending, .SIGPIPE) == 1
	rz_signal_sigmask(posix.SIG_BLOCK, &sigpipe, &previous)
	written := write_all(process, data, size)
	saved := posix.get_errno()
	posix.sigpending(&pending)
	if !was_pending && posix.sigismember(&pending, .SIGPIPE) == 1 {
		signal: posix.Signal
		posix.sigwait(&sigpipe, &signal)
	}
	rz_signal_sigmask(posix.SIG_SETMASK, &previous, nil)
	posix.set_errno(saved)
	return written
}

// Read size bytes of stdout, or all of it if size is 0. The result is shorter
// after a timeout or at the end. It belongs to process and is valid until the next
// operation.
@(export)
rz_subprocess_stdout_read :: proc "c" (process: ^Subprocess, size: c.size_t, milliseconds: u64) -> ^String_Buffer {
	rz_strbuf_fini(&process.out)
	if process.stdout_fd != -1 {
		read_outputs(process, milliseconds, {.Stdout}, size)
	}
	return &process.out
}

// Read a line of stdout including its line feed. The timeout applies to every
// byte. The line is incomplete after a timeout or at the end. The result belongs
// to process and is valid until the next operation.
@(export)
rz_subprocess_stdout_readline :: proc "c" (process: ^Subprocess, milliseconds: u64) -> ^String_Buffer {
	rz_strbuf_fini(&process.out)
	if process.stdout_fd == -1 {
		return &process.out
	}
	for {
		length := process.out.length
		// One byte at a time, because the rest must stay in the pipe.
		read_outputs(process, milliseconds, {.Stdout}, 1)
		if process.out.length == length || rz_strbuf_get(&process.out)[length] == '\n' {
			return &process.out
		}
	}
}

// Returns a copy of the content, which the caller frees, and empties buffer.
@(private = "file")
take_output :: proc "contextless" (buffer: ^String_Buffer, length: ^c.int) -> [^]u8 {
	size := c.int(buffer.length)
	output := rz_str_newlen(cstring(rz_strbuf_get(buffer)), size)
	if length != nil {
		length^ = size
	}
	rz_strbuf_fini(buffer)
	return output
}

// Take what the last read or wait has collected from stdout.
@(export)
rz_subprocess_out :: proc "c" (process: ^Subprocess, length: ^c.int) -> [^]u8 {
	return take_output(&process.out, length)
}

// Take what the last wait has collected from stderr.
@(export)
rz_subprocess_err :: proc "c" (process: ^Subprocess, length: ^c.int) -> [^]u8 {
	return take_output(&process.err, length)
}

// Same as rz_subprocess_ret(), rz_subprocess_out() and rz_subprocess_err() together.
@(export)
rz_subprocess_drain :: proc "c" (process: ^Subprocess) -> ^Subprocess_Output {
	output := (^Subprocess_Output)(calloc(1, size_of(Subprocess_Output)))
	if output != nil {
		output.ret = rz_subprocess_ret(process)
		output.out = rz_subprocess_out(process, &output.out_len)
		output.err = rz_subprocess_err(process, &output.err_len)
	}
	return output
}

@(export)
rz_subprocess_output_free :: proc "c" (output: ^Subprocess_Output) {
	if output != nil {
		free(output.out)
		free(output.err)
		free(output)
	}
}
