// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_socket

import "base:intrinsics"
import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("Input and output of sockets was only ported for Linux")
}

// Bytes to send at once, the usual limit of a packet.
@(private = "file")
SEND_SIZE :: 1500

@(private = "file")
SLURP_SIZE :: 4096

// Like recv(), but also reads from a pipe or a terminal.
@(private = "file")
receive_bytes :: #force_inline proc "contextless" (fd: posix.FD, buffer: [^]u8, length: c.int) -> c.int {
	result := posix.recv(fd, buffer, c.size_t(length), {})
	if result < 0 && posix.get_errno() == .ENOTSOCK {
		result = posix.read(fd, buffer, c.size_t(length))
	}
	return c.int(result)
}

// Like send(), but also writes to a pipe or a terminal.
@(private = "file")
send_bytes :: #force_inline proc "contextless" (fd: posix.FD, data: [^]u8, length: c.int) -> c.int {
	result := posix.send(fd, data, c.size_t(length), {})
	if result < 0 && posix.get_errno() == .ENOTSOCK {
		result = posix.write(fd, data, c.size_t(length))
	}
	return c.int(result)
}

// Only connections with SSL have a buffer.
@(export)
rz_socket_flush :: proc "c" (s: ^Socket) -> c.int {
	return 1
}

// Wait for data. Returns 1 if there is some, 0 if the time has expired and -1 on
// failure.
@(export)
rz_socket_ready :: proc "c" (s: ^Socket, seconds, microseconds: c.int) -> c.int {
	if s.fd == INVALID_SOCKET {
		return -1
	}
	readable: posix.fd_set
	if !add_to_set(s.fd, &readable) {
		return -1
	}
	time := to_timeval(seconds, microseconds)
	return posix.select(s.fd + 1, &readable, nil, nil, &time)
}

// Returns the number of sent bytes, or -1 on failure, even if some of them were
// sent.
@(export)
rz_socket_write :: proc "c" (s: ^Socket, data: [^]u8, length: c.int) -> c.int {
	ignore_broken_pipes()
	sent: c.int
	for {
		result := send_bytes(posix.FD(s.fd), data[sent:], min(length - sent, SEND_SIZE))
		if result < 0 {
			if was_interrupted() {
				continue
			}
			return -1
		}
		sent += result
		if result == 0 || sent == length {
			return sent
		}
	}
}

@(export)
rz_socket_puts :: proc "c" (s: ^Socket, text: cstring) -> c.int {
	return rz_socket_write(s, ([^]u8)(text), c.int(util.strlen(text)))
}

// Send formatted text, which is truncated to OUTPUT_SIZE - 1 bytes.
write_formatted :: proc "contextless" (s: ^Socket, format: cstring, arguments: ^c.va_list) {
	buffer: [OUTPUT_SIZE]u8 = ---
	util.vsnprintf(raw_data(&buffer), size_of(buffer), format, util.va_list_argument(arguments))
	rz_socket_puts(s, cstring(raw_data(&buffer)))
}

@(export)
rz_socket_printf :: proc "c" (s: ^Socket, format: cstring, #c_vararg args: ..any) {
	if s.fd == INVALID_SOCKET {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	write_formatted(s, format, &arguments)
	intrinsics.c_va_end(&arguments)
}

// Returns the number of bytes, 0 if the peer has closed the connection, and -1
// on failure.
@(export)
rz_socket_read :: proc "c" (s: ^Socket, buffer: [^]u8, length: c.int) -> c.int {
	if s == nil {
		return -1
	}
	for {
		result := receive_bytes(posix.FD(s.fd), buffer, length)
		if result >= 0 || !was_interrupted() {
			return result
		}
	}
}

// Fill the whole buffer, unless the connection ends. Returns the number of bytes
// or -1 on failure.
@(export)
rz_socket_read_block :: proc "c" (s: ^Socket, buffer: [^]u8, length: c.int) -> c.int {
	total: c.int
	for total < length {
		result := rz_socket_read(s, buffer[total:], length - total)
		if result == -1 {
			return -1
		}
		if result < 1 {
			break
		}
		total += result
	}
	return total
}

// Read a line without its end, which is a carriage return or a newline, to the
// buffer. It is always terminated, unless size is 0. The next call returns the
// rest of a longer line. Returns the length, or -1 if there is no more data or on
// failure, which also closes the socket.
@(export)
rz_socket_gets :: proc "c" (s: ^Socket, buffer: [^]u8, size: c.int) -> c.int {
	line := buffer[:max(size, 0)]
	if len(line) > 0 {
		line[0] = 0
	}
	if s.fd == INVALID_SOCKET {
		return -1
	}
	length := 0
	for length < len(line) - 1 {
		character: [1]u8 = ---
		result := rz_socket_read(s, raw_data(&character), 1)
		if result < 1 {
			if result < 0 {
				rz_socket_close(s)
			}
			return c.int(length) if length > 0 else -1
		}
		if character[0] == '\r' || character[0] == '\n' {
			break
		}
		line[length] = character[0]
		length += 1
		line[length] = 0
	}
	return c.int(length)
}

// Read until the connection ends. Returns the data, which the caller has to free,
// or nil if there is none.
@(export)
rz_socket_slurp :: proc "c" (s: ^Socket, length: ^c.int) -> [^]u8 {
	buffer := ([^]u8)(util.malloc(SLURP_SIZE))
	if buffer == nil {
		return nil
	}
	total: c.int
	for {
		result := rz_socket_read(s, buffer[total:], SLURP_SIZE)
		if result < 1 {
			break
		}
		total += result
		grown := ([^]u8)(util.realloc(buffer, c.size_t(total) + SLURP_SIZE))
		if grown == nil {
			break
		}
		buffer = grown
	}
	if total == 0 {
		util.free(buffer)
		buffer = nil
	}
	if length != nil {
		length^ = total
	}
	return buffer
}
