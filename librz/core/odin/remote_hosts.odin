// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The connections to other instances: `R+` opens one, `R` sends a command to it.
package rz_core

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import config "rz:config/odin"
import cons "rz:cons/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

// Mirrors RTR_MAX_HOSTS.
@(private)
REMOTE_HOST_COUNT :: 255

@(private = "file")
COMMAND_LENGTH_MAX :: 16384

// Mirrors RTR_PROTOCOL_*.
@(private)
Remote_Protocol :: enum c.int {
	Rap  = 0,
	Tcp  = 1,
	Udp  = 2,
	Http = 3,
	Unix = 4,
}

// Mirrors struct rz_core_rtr_host_t, which only rtr.c defines.
@(private)
Remote_Host :: struct {
	protocol: Remote_Protocol,
	// The path of the socket for .Unix.
	host:     [512]u8,
	port:     c.int,
	file:     [1024]u8,
	// nil if the slot is free.
	socket:   ^socket.Socket,
}

#assert(offset_of(Remote_Host, file) == 520)
#assert(offset_of(Remote_Host, socket) == 1544)
when size_of(rawptr) == 8 {
	#assert(size_of(Remote_Host) == 1552)
}

@(private)
remote_hosts :: proc "contextless" (core: ^Core) -> []Remote_Host {
	return ([^]Remote_Host)(core.rtr_host)[:REMOTE_HOST_COUNT]
}

@(private)
remote_text :: proc "contextless" (text: []u8) -> cstring {
	return cstring(raw_data(text))
}

@(private)
remote_protocol_name :: proc "contextless" (protocol: Remote_Protocol) -> cstring {
	#partial switch protocol {
	case .Tcp:
		return "tcp"
	case .Udp:
		return "udp"
	case .Unix:
		return "unix"
	}
	return "http"
}

// The body of the answer to a command, owned by the caller. nil without an answer.
@(private)
query_http_peer :: proc "contextless" (host: cstring, port: c.int, command: cstring) -> [^]u8 {
	uri := http_command_uri(host, port, command)
	defer util.free(rawptr(uri))
	return socket.rz_socket_http_get(uri, nil, nil)
}

@(private = "file")
http_command_uri :: proc "contextless" (host: cstring, port: c.int, command: cstring) -> cstring {
	encoded := util.rz_str_uri_encode(command)
	defer util.free(encoded)
	address := socket.rz_socket_join_address(host, nil)
	defer util.free(rawptr(address))
	return util.rz_str_newf("http://%s:%d/cmd/%s", address, port, text_or_empty(cstring(encoded)))
}

@(export)
rz_core_rtr_init :: proc "c" (core: ^Core) -> c.bool {
	if core == nil {
		util.warn_if_reached()
		return false
	}
	core.rtr_host = util.calloc(REMOTE_HOST_COUNT, size_of(Remote_Host))
	return core.rtr_host != nil
}

@(export)
rz_core_rtr_list :: proc "c" (core: ^Core) {
	for &host, index in remote_hosts(core) {
		if host.socket == nil {
			continue
		}
		text := remote_text(host.host[:])
		// a colon in the path of a socket has no meaning
		name := util.rz_str_dup(text) if host.protocol == .Unix else socket.rz_socket_join_address(text, nil)
		defer util.free(rawptr(name))
		cons.rz_cons_printf(
			core.cons,
			"%d fd:%i %s://%s:%i/%s\n",
			c.int(index),
			host.socket.fd,
			remote_protocol_name(host.protocol),
			name,
			host.port,
			remote_text(host.file[:]),
		)
	}
}

// What `[<protocol>://]<host>[:<port>]/<file>` or `unix://<path>` names. The texts are parts of the input.
@(private = "file")
Peer_Address :: struct {
	protocol:         Remote_Protocol,
	host, port, file: cstring,
}

@(private = "file")
split_protocol :: proc "contextless" (input: cstring) -> (Remote_Protocol, cstring) {
	@(static, rodata)
	names := [?]struct {
		name:     cstring,
		protocol: Remote_Protocol,
	}{{"tcp", .Tcp}, {"udp", .Udp}, {"http", .Http}, {"unix", .Unix}}

	host := util.rz_str_trim_head_ro(input)
	separator := libc.strstr(host, "://")
	if separator == nil {
		return .Http, host
	}
	name := util.rz_str_ndup(([^]u8)(input), int(uintptr(separator) - uintptr(rawptr(input))))
	defer util.free(rawptr(name))
	for candidate in names {
		if util.rz_str_endswith(name, candidate.name) {
			return candidate.protocol, cstring(separator[3:])
		}
	}
	return .Http, host
}

// Changes the input, because its parts end with a zero afterwards.
@(private = "file")
parse_peer_address :: proc "contextless" (input: [^]u8) -> Peer_Address {
	protocol, host := split_protocol(cstring(input))
	if protocol == .Unix {
		return {protocol, host, "", ""}
	}
	peer := Peer_Address{protocol, host, "80", "cmd/"}
	if slash := libc.strchr(host, '/'); slash != nil {
		slash[0] = 0
		peer.file = util.rz_str_trim_head_ro(cstring(slash[1:]))
	} else {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Missing '/'\n")
	}
	address := ([^]u8)(host)
	if port := socket.rz_socket_split_address(&address); port != nil {
		util.rz_str_trim(port)
		peer.port = cstring(port)
	}
	peer.host = cstring(address)
	return peer
}

@(private = "file")
connect_to_peer :: proc "contextless" (core: ^Core, s: ^socket.Socket, peer: Peer_Address, timeout: c.uint) -> bool {
	#partial switch peer.protocol {
	case .Http:
		// each command has its own connection, this one only checks that there is a server
		address := socket.rz_socket_join_address(peer.host, peer.port)
		defer util.free(rawptr(address))
		uri := util.rz_str_newf("http://%s/%s", address, peer.file)
		defer util.free(rawptr(uri))
		length: c.int
		answer := socket.rz_socket_http_get(uri, nil, &length)
		if answer == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find peer\n")
			return false
		}
		util.free(answer)
	case .Unix:
		if !socket.rz_socket_connect(s, peer.host, peer.host, socket.PROTOCOL_UNIX, 0) {
			core.num.value = 1
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot connect to 'unix://%s'\n", peer.host)
			return false
		}
		util.rz_log(#procedure, #file, #line, .Info, nil, "core: Connected to: 'unix://%s'\n", peer.host)
	case:
		protocol := posix.Protocol.UDP if peer.protocol == .Udp else posix.Protocol.TCP
		if !socket.rz_socket_connect(s, peer.host, peer.port, c.int(protocol), timeout) {
			core.num.value = 1
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot connect to '%s' (%s)\n", peer.host, peer.port)
			return false
		}
		util.rz_log(#procedure, #file, #line, .Info, nil, "core: Connected to: %s at port %s\n", peer.host, peer.port)
	}
	core.num.value = 0
	return true
}

@(private = "file")
copy_text :: proc "contextless" (destination: []u8, source: cstring) {
	libc.strncpy(raw_data(destination), source, c.size_t(len(destination) - 1))
}

@(export)
rz_core_rtr_add :: proc "c" (core: ^Core, _input: cstring) {
	timeout := c.uint(config.rz_config_get_i(core.config, "http.timeout"))
	input: [1024]u8
	libc.strncpy(raw_data(&input), _input, len(input) - 4)
	peer := parse_peer_address(raw_data(&input))

	free_slot := -1
	for &host, index in remote_hosts(core) {
		if host.socket == nil {
			free_slot = index
			break
		}
	}
	if free_slot < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Too many open connections\n")
		return
	}
	s := socket.rz_socket_new(false)
	if s == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot create new socket\n")
		return
	}
	if !connect_to_peer(core, s, peer, timeout) {
		socket.rz_socket_free(s)
		return
	}
	host := &remote_hosts(core)[free_slot]
	host.protocol = peer.protocol
	copy_text(host.host[:], peer.host)
	copy_text(host.file[:], peer.file)
	host.port = c.int(util.rz_num_get(core.num, peer.port))
	host.socket = s
	core.rtr_n = c.int(free_slot)
	// rz_num_get() has replaced it
	core.num.value = 0
}

// Removes the connection with the number, or all of them if the input does not start with a digit.
@(export)
rz_core_rtr_remove :: proc "c" (core: ^Core, input: cstring) {
	hosts := remote_hosts(core)
	switch ([^]u8)(input)[0] {
	case '0' ..= '9':
		index := c.int(util.rz_num_math_ut64(core.num, input))
		if index >= 0 && index < REMOTE_HOST_COUNT {
			socket.rz_socket_free(hosts[index].socket)
			hosts[index].socket = nil
		}
	case:
		for &host in hosts {
			if host.socket != nil {
				socket.rz_socket_free(host.socket)
			}
			host = {}
		}
		core.rtr_n = 0
	}
}

// Sends the output of a local command to the peer. The input is `[<descriptor> ]<command>`.
@(export)
rz_core_rtr_pushout :: proc "c" (core: ^Core, input: cstring) {
	hosts := remote_hosts(core)
	command := input
	if fd := libc.atoi(input); fd != 0 {
		found := -1
		for &host, index in hosts {
			if host.socket != nil && host.socket.fd == fd {
				found = index
				break
			}
		}
		if found < 0 {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown host\n")
			return
		}
		core.rtr_n = c.int(found)
		command = cstring(libc.strchr(input, ' '))
		if command == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find ' ' in the input\n")
			return
		}
	}
	host := &hosts[core.rtr_n]
	if host.socket == nil || host.socket.fd == 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown host\n")
		return
	}
	output := rz_core_cmd_str(core, command)
	if output == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: rizin_cmd_str returned NULL\n")
		return
	}
	defer util.free(rawptr(output))
	switch host.protocol {
	case .Unix, .Tcp, .Udp:
		// the command can have removed the connection
		if host.socket != nil {
			socket.rz_socket_write(host.socket, ([^]u8)(output), c.int(len(output)))
		}
	case .Http:
		util.rz_log(#procedure, #file, #line, .Warn, nil, "core: RTR_PROTOCOL_HTTP has not been implemented\n")
	case .Rap:
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown protocol\n")
	}
}

@(private = "file")
run_over_tcp :: proc "contextless" (core: ^Core, host: ^Remote_Host, command: string) {
	s := host.socket
	// a server closes the connection after each command
	socket.rz_socket_close(s)
	port: [8]u8
	libc.snprintf(raw_data(&port), len(port), "%d", host.port)
	name := remote_text(host.host[:])
	if !socket.rz_socket_connect(s, name, remote_text(port[:]), c.int(posix.Protocol.TCP), 0) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot connect to '%s' (%d)\n", name, host.port)
		return
	}
	socket.rz_socket_write(s, raw_data(command), c.int(len(command)))
	newline := [1]u8{'\n'}
	socket.rz_socket_write(s, raw_data(&newline), 1)
	length: c.int
	output := socket.rz_socket_slurp(s, &length)
	defer util.free(output)
	socket.rz_socket_close(s)
	cons.rz_cons_printf(core.cons, "%.*s\n", length, text_or_empty(cstring(output)))
}

@(private = "file")
run_over_http :: proc "contextless" (core: ^Core, host: ^Remote_Host, command: cstring) {
	uri := http_command_uri(remote_text(host.host[:]), host.port, command)
	defer util.free(rawptr(uri))
	answer := socket.rz_socket_http_get(uri, nil, nil)
	if answer == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot find '%s'\n", uri)
		return
	}
	core.num.value = 0
	cons.rz_cons_strcat(core.cons, cstring(answer))
	util.free(answer)
}

// The input is `<number> <command>`, or only a command for the connection which was used last.
@(export)
rz_core_rtr_cmd :: proc "c" (core: ^Core, input: cstring) {
	number := libc.atoi(input)
	command := input
	if number != -1 && (number != 0 || ([^]u8)(input)[0] == '0') {
		space := libc.strchr(util.rz_str_trim_head_ro(input), ' ')
		command = cstring(space[1:]) if space != nil else nil
		if number >= 0 && number < REMOTE_HOST_COUNT {
			core.rtr_n = number
		}
	}
	host := &remote_hosts(core)[core.rtr_n]
	if host.socket == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Unknown host\n")
		core.num.value = 1
		return
	}
	if host.protocol != .Tcp && host.protocol != .Http {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: unknown protocol\n")
		return
	}
	if length := len(command); length < 1 || length > COMMAND_LENGTH_MAX {
		return
	}
	if host.protocol == .Tcp {
		run_over_tcp(core, host, string(command))
	} else {
		run_over_http(core, host, command)
	}
}

@(export)
rz_core_rtr_session :: proc "c" (core: ^Core, input: cstring) {
	run_remote_shell(core, libc.atoi(input))
}
