// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2006-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Creation, connection and end of sockets. socket_io.odin transfers data.
package rz_socket

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import util "rz:util/odin"

when ODIN_OS != .Linux {
	#panic("Sockets were only ported for Linux")
}

@(private = "file")
LISTEN_BACKLOG :: 32
// Small enough for a single packet.
@(private = "file")
SEND_BUFFER_SIZE :: 1500
@(private = "file")
LOOPBACK_ADDRESS :: 0x7f000001
@(private = "file")
MICROSECONDS :: 1_000_000

// core:sys/posix only has the option with 64-bit times, which needs Linux 5.1.
// The old one is the same if time_t has the size of a register.
@(private = "file")
RECEIVE_TIMEOUT :: posix.Sock_Option(20) when size_of(posix.time_t) == size_of(rawptr) else posix.Sock_Option.RCVTIMEO

@(export)
rz_socket_new :: proc "c" (is_ssl: c.bool) -> ^Socket {
	s := (^Socket)(util.calloc(1, size_of(Socket)))
	if s != nil {
		s.is_ssl = is_ssl
		s.fd = INVALID_SOCKET
	}
	return s
}

@(export)
rz_socket_new_from_fd :: proc "c" (fd: c.int) -> ^Socket {
	s := (^Socket)(util.calloc(1, size_of(Socket)))
	if s != nil {
		s.fd = fd
		s.proto = PROTOCOL_DEFAULT
	}
	return s
}

@(export)
rz_socket_is_connected :: proc "c" (s: ^Socket) -> c.bool {
	address: posix.sockaddr
	size := posix.socklen_t(size_of(address))
	return posix.getpeername(posix.FD(s.fd), &address, &size) == .OK
}

// Close the file descriptor, but keep the connection for copies of it in other
// processes. Returns 0 on success or if it is closed already.
@(export)
rz_socket_close_fd :: proc "c" (s: ^Socket) -> c.int {
	fd := s.fd
	if fd == INVALID_SOCKET {
		return 0
	}
	// rz_socket_free() must not close it again, another file may have the same
	// number then.
	s.fd = INVALID_SOCKET
	return c.int(posix.close(posix.FD(fd)))
}

// End the connection and close the file descriptor.
@(export)
rz_socket_close :: proc "c" (s: ^Socket) -> c.int {
	if s == nil || s.fd == INVALID_SOCKET {
		return 0
	}
	posix.shutdown(posix.FD(s.fd), .RDWR)
	return rz_socket_close_fd(s)
}

@(export)
rz_socket_free :: proc "c" (s: ^Socket) -> c.int {
	result := rz_socket_close(s)
	util.free(s)
	return result
}

// Returns the number of a TCP service, or the value of the expression name.
@(export)
rz_socket_port_by_name :: proc "c" (name: cstring) -> c.int {
	service := posix.getservbyname(name, "tcp")
	if service != nil && service.s_port != 0 {
		return c.int(transmute(u16be)(u16(service.s_port)))
	}
	return c.int(util.rz_num_get(nil, name))
}

// Returns false if the path is too long. It must not be truncated, because that
// is the path of another file.
@(private = "file")
set_unix_address :: proc "contextless" (address: ^posix.sockaddr_un, path: cstring) -> bool {
	address^ = {
		sun_family = .UNIX,
	}
	length := int(util.strlen(path))
	if length >= len(address.sun_path) {
		posix.set_errno(.ENAMETOOLONG)
		return false
	}
	copy(address.sun_path[:], ([^]u8)(path)[:length])
	return true
}

@(private = "file")
connect_unix :: proc "contextless" (s: ^Socket, path: cstring) -> bool {
	address: posix.sockaddr_un = ---
	if !set_unix_address(&address, path) {
		return false
	}
	fd := posix.socket(.UNIX, .STREAM)
	if fd < 0 {
		return false
	}
	if posix.connect(fd, (^posix.sockaddr)(&address), size_of(address)) != .OK {
		posix.close(fd)
		return false
	}
	s.fd = c.int(fd)
	s.is_ssl = false
	return true
}

// Replaces the file at path.
@(private = "file")
listen_unix :: proc "contextless" (s: ^Socket, path: cstring) -> bool {
	address: posix.sockaddr_un = ---
	if !set_unix_address(&address, path) {
		return false
	}
	fd := posix.socket(.UNIX, .STREAM)
	if fd < 0 {
		return false
	}
	posix.unlink(path)
	if posix.bind(fd, (^posix.sockaddr)(&address), size_of(address)) != .OK {
		posix.close(fd)
		return false
	}
	ignore_broken_pipes()
	everybody := posix.S_IRWXU + posix.S_IRWXG + posix.S_IRWXO
	if posix.chmod(path, everybody) != .OK || posix.listen(fd, 1) != .OK {
		posix.close(fd)
		return false
	}
	s.fd = c.int(fd)
	return true
}

// Set the own address to the own port of the loopback device or of all devices.
@(private = "file")
set_address :: proc "contextless" (s: ^Socket) {
	s.sa = {
		sin_family = .INET,
	}
	s.sa.sin_addr.s_addr = LOOPBACK_ADDRESS if s.local != 0 else posix.INADDR_ANY
	s.sa.sin_port = u16be(u16(s.port))
}

// Bind the socket to its own port, see set_address().
@(private = "file")
bind_local_port :: proc "contextless" (s: ^Socket, family: posix.AF) -> bool {
	fd := posix.FD(s.fd)
	if family == .INET6 {
		address := posix.sockaddr_in6 {
			sin6_family = .INET6,
			sin6_port   = u16be(u16(s.port)),
		}
		if s.local != 0 {
			address.sin6_addr = posix.in6addr_loopback
		}
		return posix.bind(fd, (^posix.sockaddr)(&address), size_of(address)) == .OK
	}
	set_address(s)
	return posix.bind(fd, (^posix.sockaddr)(&s.sa), size_of(s.sa)) == .OK
}

// Wait until the connection which was started without blocking is complete.
@(private = "file")
await_connection :: proc "contextless" (s: ^Socket, timeout: c.uint) -> bool {
	writable: posix.fd_set
	microseconds := scale_timeout(u64(timeout), MICROSECONDS) if timeout != 0 else NO_TIMEOUT
	if !add_to_set(s.fd, &writable) || select_no_eintr(s.fd + 1, nil, &writable, microseconds) == -1 {
		posix.perror("connect/select")
		return false
	}
	return bool(rz_socket_is_connected(s))
}

// Connect to one of the addresses of the host. The socket is closed on failure.
@(private = "file")
connect_address :: proc "contextless" (s: ^Socket, info: ^posix.addrinfo, protocol: c.int, timeout: c.uint) -> bool {
	fd := posix.socket(info.ai_family, info.ai_socktype, info.ai_protocol)
	s.fd = c.int(fd)
	if fd == -1 {
		posix.perror("socket")
		return false
	}
	// An interrupted connect() can't be repeated on every system, so it does not
	// block, see http://www.madore.org/~david/computers/connect-intr.html
	rz_socket_block_time(s, false, 0, 0)
	if protocol == c.int(posix.Protocol.UDP) && s.port != 0 && !bind_local_port(s, info.ai_family) {
		util.rz_sys_perror_str("bind")
		rz_socket_close(s)
		return false
	}
	is_connected := posix.connect(fd, info.ai_addr, info.ai_addrlen) == .OK
	if !is_connected && posix.get_errno() == .EINPROGRESS {
		is_connected = await_connection(s, timeout)
	}
	if !is_connected {
		rz_socket_close(s)
		return false
	}
	// This is the default for new sockets.
	rz_socket_block_time(s, true, 0, 0)
	return true
}

// Connect to one of the addresses with IPv4, or to one of the others.
@(private = "file")
connect_family :: proc "contextless" (
	s: ^Socket,
	addresses: ^posix.addrinfo,
	protocol: c.int,
	timeout: c.uint,
	is_ipv4: bool,
) -> bool {
	for info := addresses; info != nil; info = info.ai_next {
		if (info.ai_family == .INET) == is_ipv4 && connect_address(s, info, protocol, timeout) {
			return true
		}
	}
	return false
}

// Connect to host, which is a path for PROTOCOL_UNIX. The timeout is in seconds
// and for each address of the host, 0 waits without a limit. The caller has to
// free the socket in any case.
// The system chooses the local port. Only for UDP, s.port selects one if it is not 0,
// for a peer which sends to a fixed port.
@(export)
rz_socket_connect :: proc "c" (s: ^Socket, host, port: cstring, proto: c.int, timeout: c.uint) -> c.bool {
	if !util.precondition(s != nil) {
		return false
	}
	protocol := proto if proto != PROTOCOL_NONE else PROTOCOL_DEFAULT
	ignore_broken_pipes()
	if protocol == PROTOCOL_UNIX {
		return c.bool(connect_unix(s, host))
	}
	hints := posix.addrinfo {
		ai_family   = .UNSPEC,
		ai_protocol = posix.Protocol(protocol),
	}
	addresses: ^posix.addrinfo
	error := posix.getaddrinfo(host, port, &hints, &addresses)
	if error != posix.Info_Errno(0) {
		libc.fprintf(
			libc.stderr,
			"rz_socket_connect: Error in getaddrinfo: %s (%s:%s)\n",
			posix.gai_strerror(error),
			host,
			port,
		)
		return false
	}
	defer posix.freeaddrinfo(addresses)
	if protocol == c.int(posix.Protocol.UDP) {
		// A connection with UDP succeeds without a peer, so only the first address counts. That
		// is one of IPv4 if there is any, because rz_socket_listen() only knows IPv4.
		if connect_family(s, addresses, protocol, timeout, true) ||
		   connect_family(s, addresses, protocol, timeout, false) {
			return true
		}
	} else {
		for info := addresses; info != nil; info = info.ai_next {
			if connect_address(s, info, protocol, timeout) {
				return true
			}
		}
	}
	libc.fprintf(libc.stderr, "Could not resolve address '%s' or failed to connect\n", host)
	return false
}

// Run the command with rz-run and connect to its standard streams. The timeout
// is in microseconds and added to the time which the start takes.
@(export)
rz_socket_spawn :: proc "c" (s: ^Socket, command: cstring, timeout: c.uint) -> c.bool {
	port := c.int(2000 + util.rz_num_rand32(2000))
	child := util.rz_sys_fork()
	if child == 0 {
		escaped := util.rz_str_replace(([^]u8)(util.rz_str_dup(command)), "\\", "\\\\", 1)
		result := util.rz_sys_cmdf("rz-run system=\"%s\" listen=%d", cstring(escaped), port)
		util.free(escaped)
		if result != 0 {
			libc.fprintf(libc.stderr, "rz_socket_spawn: rz-run failed\n")
			util.rz_sys_exit(1, true)
		}
		libc.fprintf(libc.stderr, "rz_socket_spawn: %s is dead\n", command)
		util.rz_sys_exit(0, true)
	}
	util.rz_sys_sleep(1)
	util.rz_sys_usleep(c.int(timeout))

	port_name: [32]u8 = ---
	util.snprintf(raw_data(&port_name), size_of(port_name), "%d", port)
	if !rz_socket_connect(s, "127.0.0.1", cstring(raw_data(&port_name)), PROTOCOL_DEFAULT, 2000) {
		return false
	}
	util.rz_sys_sleep(4)
	util.rz_sys_usleep(c.int(timeout))
	if posix.waitpid(posix.pid_t(child), nil, {.NOHANG}) != 0 {
		rz_socket_close(s)
		return false
	}
	return true
}

@(private = "file")
set_option :: proc "contextless" (fd: posix.FD, option: posix.Sock_Option, value: ^$T) -> bool {
	return posix.setsockopt(fd, posix.SOL_SOCKET, option, value, size_of(T)) == .OK
}

@(private = "file")
listen_no_eintr :: proc "contextless" (fd: posix.FD) -> bool {
	for posix.listen(fd, LISTEN_BACKLOG) != .OK {
		if !was_interrupted() {
			return false
		}
	}
	return true
}

@(private = "file")
bind_no_eintr :: proc "contextless" (fd: posix.FD, address: ^posix.sockaddr_in) -> bool {
	for posix.bind(fd, (^posix.sockaddr)(address), size_of(address^)) != .OK {
		if !was_interrupted() {
			return false
		}
	}
	return true
}

// Wait for connections to port, which is a path if the protocol of the socket is
// PROTOCOL_UNIX. The certificate is only used with OpenSSL.
@(export)
rz_socket_listen :: proc "c" (s: ^Socket, port, certificate: cstring) -> c.bool {
	if s.proto == PROTOCOL_UNIX {
		return c.bool(listen_unix(s, port))
	}
	if s.proto == PROTOCOL_NONE {
		s.proto = PROTOCOL_DEFAULT
	}
	protocol := posix.Protocol(s.proto)
	fd: posix.FD
	#partial switch protocol {
	case .TCP:
		fd = posix.socket(.INET, .STREAM, protocol)
	case .UDP:
		fd = posix.socket(.INET, .DGRAM, protocol)
	case:
		libc.fprintf(libc.stderr, "Invalid protocol for socket\n")
		return false
	}
	s.fd = c.int(fd)
	if fd == INVALID_SOCKET {
		return false
	}

	// Closing waits up to one second for data which was not sent yet.
	linger := posix.linger {
		l_onoff  = 1,
		l_linger = 1,
	}
	buffer_size: c.int = SEND_BUFFER_SIZE
	is_reused: c.int = 1
	if !set_option(fd, .LINGER, &linger) ||
	   !set_option(fd, .SNDBUF, &buffer_size) ||
	   !set_option(fd, .REUSEADDR, &is_reused) {
		return false
	}
	s.port = rz_socket_port_by_name(port)
	if s.port < 1 {
		return false
	}
	set_address(s)
	if !bind_no_eintr(fd, &s.sa) {
		util.rz_sys_perror_str("bind")
		rz_socket_close(s)
		return false
	}
	ignore_broken_pipes()
	if protocol == .TCP && !listen_no_eintr(fd) {
		util.rz_sys_perror_str("listen")
		rz_socket_close(s)
		return false
	}
	return true
}

// Wait for a connection. Returns nil on failure.
@(export)
rz_socket_accept :: proc "c" (s: ^Socket) -> ^Socket {
	if s == nil {
		return nil
	}
	accepted := (^Socket)(util.calloc(1, size_of(Socket)))
	if accepted == nil {
		return nil
	}
	size := posix.socklen_t(size_of(s.sa))
	for {
		accepted.fd = c.int(posix.accept(posix.FD(s.fd), (^posix.sockaddr)(&s.sa), &size))
		if accepted.fd >= 0 {
			return accepted
		}
		if !was_interrupted() {
			break
		}
	}
	// It is only a timeout otherwise.
	if posix.get_errno() != .EWOULDBLOCK {
		util.rz_sys_perror_str("accept")
	}
	util.free(accepted)
	return nil
}

// Like rz_socket_accept(), but waits only timeout seconds.
@(export)
rz_socket_accept_timeout :: proc "c" (s: ^Socket, timeout: c.uint) -> ^Socket {
	readable, exceptional: posix.fd_set
	if !add_to_set(s.fd, &readable) || !add_to_set(s.fd, &exceptional) {
		posix.perror("select")
		return nil
	}
	time := posix.timeval {
		tv_sec = posix.time_t(timeout),
	}
	switch posix.select(s.fd + 1, &readable, nil, &exceptional, &time) {
	case -1:
		posix.perror("select")
	case 0:
	case:
		if posix.FD_ISSET(posix.FD(s.fd), &readable) {
			return rz_socket_accept(s)
		}
	}
	return nil
}

// Set whether calls block, and if one of the times is positive, how long they
// wait for data.
@(export)
rz_socket_block_time :: proc "c" (s: ^Socket, block: c.bool, seconds, microseconds: c.int) -> c.bool {
	if s == nil {
		return false
	}
	fd := posix.FD(s.fd)
	flags := posix.fcntl(fd, .GETFL, c.int(0))
	if flags < 0 {
		return false
	}
	if block {
		flags &~= posix.O_NONBLOCK
	} else {
		flags |= posix.O_NONBLOCK
	}
	if posix.fcntl(fd, .SETFL, flags) < 0 {
		return false
	}
	if seconds > 0 || microseconds > 0 {
		time := to_timeval(seconds, microseconds)
		return c.bool(set_option(fd, RECEIVE_TIMEOUT, &time))
	}
	return true
}

// Splits `host:port`, where the host can be in brackets like `[::1]:port`, as in a URI.
// The text is modified, and address is set to the host without the brackets. Returns
// the text behind the colon, or nil if there is no port.
//
// An IPv6 address needs the brackets, because the text is split at its first colon
// otherwise.
@(export)
rz_socket_split_address :: proc "c" (address: ^[^]u8) -> [^]u8 {
	if !util.precondition(address != nil && address^ != nil) {
		return nil
	}
	text := address^
	end := libc.strchr(cstring(text), ']') if text[0] == '[' else nil
	if end != nil && (end[1] == 0 || end[1] == ':') {
		address^ = text[1:]
		end[0] = 0
		end = end[1:]
	} else {
		end = libc.strchr(cstring(text), ':')
	}
	if end == nil || end[0] == 0 {
		return nil
	}
	end[0] = 0
	return end[1:]
}

// Returns `host:port`, or only the host if port is nil, with an IPv6 address in
// brackets. The caller owns it.
@(export)
rz_socket_join_address :: proc "c" (host, port: cstring) -> cstring {
	if !util.precondition(host != nil) {
		return nil
	}
	format: cstring = "[%s]%s%s" if libc.strchr(host, ':') != nil else "%s%s%s"
	return util.rz_str_newf(format, host, cstring(":" if port != nil else ""), port if port != nil else "")
}

// Returns "address:port" of the peer in a new string, or nil if there is none.
// Only IPv4 is supported.
@(export)
rz_socket_to_string :: proc "c" (s: ^Socket) -> cstring {
	address: posix.sockaddr_in
	size := posix.socklen_t(size_of(address))
	if posix.getpeername(posix.FD(s.fd), (^posix.sockaddr)(&address), &size) != .OK {
		libc.fprintf(libc.stderr, "getperrname: failed\n")
		return nil
	}
	bytes := transmute([4]u8)(address.sin_addr)
	return util.rz_str_newf(
		"%d.%d.%d.%d:%d",
		c.int(bytes[0]),
		c.int(bytes[1]),
		c.int(bytes[2]),
		c.int(bytes[3]),
		c.int(address.sin_port),
	)
}
