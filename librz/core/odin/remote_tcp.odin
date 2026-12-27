// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The TCP server of `Rt` and its client. A command ends with a new line, and the connection with
// its output. There is no authentication, so the server only listens on localhost by default.
package rz_core

import "core:c"
import "core:c/libc"
import "core:sys/posix"
import config "rz:config/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

@(private = "file")
COMMAND_SIZE :: 4096
@(private = "file")
CONNECT_TRIES :: 6

// SIGINT only sets a flag, it neither ends a system call nor runs the callback of the interrupt.
@(private)
INTERRUPT_POLL_MS :: 100

// Other tasks can run between these two, because the caller waits without using the core.
@(private)
begin_waiting :: proc "contextless" (core: ^Core) -> rawptr {
	if core.intr == nil || core.intr.sleep_begin == nil {
		return nil
	}
	return core.intr.sleep_begin(core.intr.user)
}

@(private)
end_waiting :: proc "contextless" (core: ^Core, bed: rawptr) {
	if core.intr != nil && core.intr.sleep_end != nil {
		core.intr.sleep_end(core.intr.user, bed)
	}
}

// Interrupts what the core does.
@(export)
rz_core_wait :: proc "c" (core: ^Core) {
	if core.intr != nil {
		core.intr.is_breaked = true
	}
}

// Sends a command to the server and returns its output, which the caller owns.
@(export)
rz_core_rtr_cmds_query :: proc "c" (core: ^Core, host, port, cmd: cstring) -> cstring {
	s := socket.rz_socket_new(false)
	if s == nil {
		return nil
	}
	defer socket.rz_socket_free(s)

	is_connected := false
	for _ in 0 ..< CONNECT_TRIES {
		if socket.rz_socket_connect(s, host, port, c.int(posix.Protocol.TCP), 0) {
			is_connected = true
			break
		}
		util.rz_sys_usleep(10 * 1000)
	}
	if !is_connected {
		libc.fprintf(libc.stderr, "Cannot connect\n")
		return nil
	}
	socket.rz_socket_write(s, ([^]u8)(cmd), c.int(len(cmd)))
	newline := [1]u8{'\n'}
	socket.rz_socket_write(s, raw_data(&newline), 1)

	output := ([^]u8)(util.rz_str_dup(""))
	part: [1024]u8
	for {
		count := socket.rz_socket_read(s, raw_data(&part), len(part) - 1)
		if count < 1 {
			return cstring(output)
		}
		part[count] = 0
		output = util.rz_str_append(output, cstring(raw_data(&part)))
	}
}

@(private = "file")
Server :: struct {
	core:      ^Core,
	stop_pipe: ^socket.Stop_Pipe,
	listener:  ^socket.Socket,
}

// Waits until the socket can be read, or until the pipe or an interrupt stops the server.
@(private = "file")
wait_for_socket :: proc "contextless" (server: ^Server, s: ^socket.Socket) -> socket.Stop_Pipe_Select_Result {
	for {
		result := socket.rz_stop_pipe_select_single(server.stop_pipe, s, false, INTERRUPT_POLL_MS)
		if result != .Timeout {
			return result
		}
		if util.rz_interrupt_is_breaked(server.core.intr) {
			return .Stopped
		}
	}
}

@(private = "file")
Receive_Result :: enum {
	Command,
	// The peer has closed the connection or sent nothing useful.
	Nothing,
	Stopped,
}

// Reads until the end of the line, which is replaced by a zero, or until the buffer is full.
@(private = "file")
receive_command :: proc "contextless" (server: ^Server, peer: ^socket.Socket, buffer: []u8) -> Receive_Result {
	length := 0
	for length < len(buffer) - 1 {
		result := wait_for_socket(server, peer)
		if result != .Socket_Ready {
			if result == .Error {
				util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to select on stop pipe and child socket\n")
			}
			return .Stopped
		}
		count := socket.rz_socket_read(peer, raw_data(buffer[length:]), c.int(len(buffer) - length - 1))
		if count <= 0 {
			if count < 0 {
				util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to read from socket\n")
			}
			return .Nothing
		}
		start := buffer[length:]
		length += int(count)
		buffer[length] = 0
		if end := libc.strchr(cstring(raw_data(start)), '\n'); end != nil {
			end[0] = 0
			break
		}
	}
	return .Command
}

@(private = "file")
run_command :: proc "contextless" (core: ^Core, peer: ^socket.Socket, command: cstring) {
	output := rz_core_cmd_str(core, command)
	defer util.free(rawptr(output))
	bed := begin_waiting(core)
	defer end_waiting(core, bed)
	if util.str_is_empty(output) {
		newline := [1]u8{'\n'}
		socket.rz_socket_write(peer, raw_data(&newline), 1)
	} else {
		socket.rz_socket_write(peer, ([^]u8)(output), c.int(len(output)))
	}
}

// Returns whether the server goes on.
@(private = "file")
serve_next_peer :: proc "contextless" (server: ^Server) -> bool {
	core := server.core
	if util.rz_interrupt_is_breaked(core.intr) {
		return false
	}
	bed := begin_waiting(core)
	if result := wait_for_socket(server, server.listener); result != .Socket_Ready {
		end_waiting(core, bed)
		if result == .Error {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to select on stop pipe and listening socket\n")
		}
		return false
	}
	peer := socket.rz_socket_accept(server.listener)
	if peer == nil {
		end_waiting(core, bed)
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to accept\n")
		return false
	}
	defer socket.rz_socket_free(peer)
	buffer: [COMMAND_SIZE]u8 = ---
	result := receive_command(server, peer, buffer[:])
	end_waiting(core, bed)
	if result == .Command {
		run_command(core, peer, cstring(raw_data(&buffer)))
	}
	return result != .Stopped
}

// Runs the commands which clients send to the port, until an interrupt. tcp.islocal restricts it to
// clients on the same host.
@(export)
rz_core_rtr_cmds :: proc "c" (core: ^Core, port: cstring) {
	stop_pipe := socket.rz_stop_pipe_new()
	if stop_pipe == nil {
		return
	}
	defer socket.rz_stop_pipe_free(stop_pipe)
	listener := socket.rz_socket_new(false)
	if listener == nil {
		return
	}
	defer socket.rz_socket_free(listener)
	listener.local = c.int(config.rz_config_get_i(core.config, "tcp.islocal"))
	if !socket.rz_socket_listen(listener, port, nil) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot listen on port %s\n", port)
		return
	}
	util.rz_log(#procedure, #file, #line, .Info, nil, "core: listening for commands on port %s\n", port)

	util.rz_interrupt_break_push(core.intr, stop_on_interrupt, stop_pipe)
	defer util.rz_interrupt_break_pop(core.intr)
	server := Server{core, stop_pipe, listener}
	for serve_next_peer(&server) {
	}
}

@(private = "file")
stop_on_interrupt :: proc "c" (user: rawptr) {
	socket.rz_stop_pipe_stop((^socket.Stop_Pipe)(user))
}
