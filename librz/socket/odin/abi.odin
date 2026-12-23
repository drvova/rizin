// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementation of rz_socket, exported through the C ABI declared in
// librz/include/rz_socket.h. See doc/odin.md for the porting rules.
package rz_socket

import "core:c"
import "core:sys/posix"
import util "rz:util/odin"

// Values of the protocol which are not constants of the system.
PROTOCOL_UNIX :: 0x1337
PROTOCOL_NONE :: 0

// Mirrors RzSocket without OpenSSL.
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
