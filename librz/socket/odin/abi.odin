// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_socket, exported through the C ABI declared in
// librz/include/rz_socket.h. See doc/odin.md for the porting rules.
package rz_socket

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("rz_socket was only ported for Linux")
}

// RzSocket has another layout with OpenSSL.
when #config(HAVE_OPENSSL, false) {
	#panic("rz_socket was only ported without OpenSSL")
}

// Values of the protocol which are not constants of the system.
PROTOCOL_UNIX :: 0x1337
PROTOCOL_NONE :: 0

PROTOCOL_DEFAULT :: c.int(posix.Protocol.TCP)

INVALID_SOCKET :: -1

// Size of the buffers for formatted output. Longer output is truncated.
OUTPUT_SIZE :: 4096

// Mirrors RzSocket without OpenSSL. test_socket_layout checks the C side of
// the same layouts.
Socket :: struct {
	fd:     c.int,
	is_ssl: c.bool,
	proto:  c.int,
	local:  c.int,
	port:   c.int,
	sa:     posix.sockaddr_in,
}

#assert(offset_of(Socket, sa) == 20 && size_of(Socket) == 36)

// Mirrors RzSocketHTTPOptions.
Socket_HTTP_Options :: struct {
	// Accepted credentials as cstring, "user:password" in base64
	authtokens:     ^util.List,
	accept_timeout: c.bool,
	timeout:        c.int,
	httpauth:       c.bool,
	breaked:        c.bool,
}

#assert(offset_of(Socket_HTTP_Options, timeout) == size_of(rawptr) + 4)

@(export)
rz_socket_version :: proc "c" () -> cstring {
	return util.RZ_VERSION
}

// Whether the last call failed only because of a signal.
was_interrupted :: #force_inline proc "contextless" () -> bool {
	return posix.get_errno() == .EINTR
}

// Wait until a child process has ended.
reap :: proc "contextless" (child: c.int) {
	for posix.waitpid(posix.pid_t(child), nil, {}) == -1 && was_interrupted() {
	}
}

ignore_broken_pipes :: proc "contextless" () {
	IGNORE :: 1
	util.rz_sys_signal(c.int(posix.Signal.SIGPIPE), transmute(util.Signal_Handler)(uintptr(IGNORE)))
}
