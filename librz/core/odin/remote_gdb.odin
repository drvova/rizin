// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The gdb server of `Rg`. subprojects/rzgdb speaks the protocol and asks for what it needs with
// commands, which look like those of the shell but have results for the packets.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import reg "rz:reg/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

// Mirrors gdb_reg_t.
@(private = "file")
Client_Register :: struct {
	// The end of the array has an empty name.
	name:   [32]u8,
	// In bits.
	offset: u64,
	// In bits.
	size:   u64,
}

// Mirrors libgdbr_t. Only the fields which the server needs have names.
@(private = "file")
Gdb :: struct {
	_:            [6]rawptr,
	// Freed by gdbr_cleanup().
	socket:       ^socket.Socket,
	connected:    c.int,
	_:            c.int,
	_:            [3]rawptr,
	registers:    [^]Client_Register,
	_:            [106]u8,
	server_debug: c.bool,
	_:            [157]u8,
}

#assert(size_of(Client_Register) == 48)
when size_of(rawptr) == 8 {
	#assert(offset_of(Gdb, connected) == 56)
	#assert(offset_of(Gdb, registers) == 88)
	#assert(offset_of(Gdb, server_debug) == 202)
	#assert(size_of(Gdb) == 360)
}

// Mirrors GDBR_SIGNAL_TRAP.
@(private = "file")
PROTOCOL_SIGNAL_TRAP: c.int : 5

// Negative results are errors, which end the connection.
@(private = "file")
Gdb_Callback :: proc "c" (gdb: ^Gdb, user: rawptr, command: cstring, output: [^]u8, output_size: c.size_t) -> c.int

@(private = "file", default_calling_convention = "c")
foreign _ {
	gdbr_init :: proc(gdb: ^Gdb, is_server: c.bool) -> c.int ---
	gdbr_cleanup :: proc(gdb: ^Gdb) -> c.int ---
	gdbr_set_interrupt :: proc(gdb: ^Gdb, interrupt: ^util.Interrupt) -> c.int ---
	gdbr_set_architecture :: proc(gdb: ^Gdb, arch, bits: c.int) -> c.bool ---
	gdbr_signal_from_host :: proc(host: c.int) -> c.int ---
	gdbr_server_serve :: proc(gdb: ^Gdb, callback: Gdb_Callback, user: rawptr) -> c.int ---
}

@(private = "file")
register_name :: proc "contextless" (register: ^Client_Register) -> cstring {
	return cstring(raw_data(&register.name))
}

@(private = "file")
find_register :: proc "contextless" (core: ^Core, name: cstring) -> ^reg.Item {
	return reg.rz_reg_get(core.dbg.reg, name, REGISTER_TYPE_ANY)
}

// Size in bytes in the profile of the client, 0 if it does not have the register.
@(private = "file")
client_register_size :: proc "contextless" (gdb: ^Gdb, name: cstring) -> int {
	if gdb.registers == nil {
		return 0
	}
	for register := gdb.registers; register[0].name[0] != 0; register = register[1:] {
		if register_name(&register[0]) == name {
			return int(register[0].size / 8)
		}
	}
	return 0
}

// Remove the registers which a client does not know. They have a place far behind the other
// registers, and would shift the numbers of all registers after them.
@(private = "file")
remove_fake_registers :: proc "contextless" (gdb: ^Gdb) {
	if gdb.registers == nil {
		return
	}
	count := 0
	for index := 0; gdb.registers[index].name[0] != 0; index += 1 {
		if register_name(&gdb.registers[index]) != "fake" {
			gdb.registers[count] = gdb.registers[index]
			count += 1
		}
	}
	gdb.registers[count] = {}
}

@(private = "file")
fill_unknown :: proc "contextless" (digits: []u8) {
	for &digit in digits {
		digit = 'x'
	}
}

// Writes the bytes of a register in the order of the target as hexadecimal digits, or "xx" for
// each byte if it has no value. Returns whether there was enough memory.
@(private = "file")
write_register :: proc "contextless" (core: ^Core, item: ^reg.Item, big_endian: bool, digits: []u8) -> bool {
	hexadecimal := "0123456789abcdef"

	value := reg.rz_reg_get_bv(core.dbg.reg, item) if item != nil else nil
	if value == nil {
		fill_unknown(digits)
		return true
	}
	defer util.rz_bv_free(value)
	size := len(digits) / 2
	bytes := ([^]u8)(util.calloc(c.size_t(max(int(util.rz_bv_len_bytes(value)), size)), 1))
	if bytes == nil {
		return false
	}
	defer util.free(bytes)
	util.rz_bv_set_to_bytes_le(value, bytes)
	for index in 0 ..< size {
		byte := bytes[size - 1 - index if big_endian else index]
		digits[index * 2] = hexadecimal[byte >> 4]
		digits[index * 2 + 1] = hexadecimal[byte & 15]
	}
	return true
}

// Writes the registers at their places in the profile of the client. Returns the count of digits.
@(private = "file")
write_all_registers :: proc "contextless" (gdb: ^Gdb, core: ^Core, big_endian: bool, output: []u8) -> c.int {
	if gdb.registers == nil {
		return -1
	}
	end := 0
	for register := gdb.registers; register[0].name[0] != 0; register = register[1:] {
		end = max(end, int(register[0].offset + register[0].size) / 4)
	}
	if end >= len(output) {
		return -1
	}
	fill_unknown(output[:end])
	for register := gdb.registers; register[0].name[0] != 0; register = register[1:] {
		place := int(register[0].offset / 4)
		digits := output[place:][:register[0].size / 8 * 2]
		if len(digits) == 0 || !write_register(core, find_register(core, register_name(&register[0])), big_endian, digits) {
			return -1
		}
	}
	output[end] = 0
	return c.int(end)
}

@(private = "file")
set_register :: proc "contextless" (core: ^Core, item: ^reg.Item, big_endian: bool, digits: cstring) -> bool {
	bytes := ([^]u8)(util.calloc(c.size_t(max(int(item.size + 7) / 8, len(digits) / 2 + 1)), 1))
	if bytes == nil {
		return false
	}
	defer util.free(bytes)
	size := util.rz_hex_str2bin(([^]u8)(digits), bytes)
	if size <= 0 {
		return false
	}
	if big_endian {
		util.rz_mem_reverse(bytes, size)
	}
	value := util.rz_bv_new_from_bytes_le(bytes, 0, u32(item.size))
	if value == nil {
		return false
	}
	defer util.rz_bv_free(value)
	return bool(reg.rz_reg_set_bv(core.dbg.reg, item, value))
}

// `dr`, `dr <name>` and `dr <name>=<bytes>`.
@(private = "file")
access_registers :: proc "contextless" (gdb: ^Gdb, core: ^Core, command: cstring, output: []u8) -> c.int {
	debug.rz_debug_reg_sync(core.dbg, REGISTER_TYPE_ANY, 0)
	big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	if ([^]u8)(command)[2] == 0 {
		return write_all_registers(gdb, core, big_endian, output)
	}
	name := text_after(command, len("dr "))
	assignment := libc.strchr(name, '=')
	if assignment != nil {
		assignment[0] = 0
	}
	item := find_register(core, name)
	if assignment != nil {
		assignment[0] = '='
		digits := cstring(assignment[1:])
		if has_prefix(digits, "0x") {
			digits = text_after(digits, 2)
		}
		if item == nil || !set_register(core, item, big_endian, digits) {
			return -1
		}
		debug.rz_debug_reg_sync(core.dbg, REGISTER_TYPE_ANY, 1)
		return 0
	}
	size := client_register_size(gdb, name)
	if size == 0 && item != nil {
		size = int(item.size + 7) / 8
	}
	if size == 0 || size * 2 >= len(output) || !write_register(core, item, big_endian, output[:size * 2]) {
		return -1
	}
	output[size * 2] = 0
	return c.int(size * 2)
}

@(private = "file")
list_threads :: proc "contextless" (core: ^Core, output: []u8) -> c.int {
	// Longest number and its separator
	ENTRY_LENGTH :: 9
	dbg := core.dbg
	if dbg.cur.threads == nil {
		return -1
	}
	threads := dbg.cur.threads(dbg, dbg.pid)
	if threads == nil {
		return -1
	}
	defer util.rz_list_free(threads)
	libc.memset(raw_data(output), 0, c.size_t(len(output)))
	output[0] = 'm'
	length := 1
	for node := threads.head; node != nil && length < len(output) - ENTRY_LENGTH; node = node.next {
		process := (^debug.Debug_Process)(node.val)
		rest := output[length:]
		length += int(libc.snprintf(raw_data(rest), c.size_t(len(rest) - 1), "%x,", process.pid))
	}
	if length > 1 {
		output[length - 1] = 0
	}
	return 0
}

// Selects a thread of the program, so that a client is told if it does not exist.
@(private = "file")
select_thread :: proc "contextless" (dbg: ^debug.Debug, tid: c.int) -> bool {
	if dbg.cur.threads == nil {
		return false
	}
	threads := dbg.cur.threads(dbg, dbg.pid)
	if threads == nil {
		return false
	}
	defer util.rz_list_free(threads)
	for node := threads.head; node != nil; node = node.next {
		if (^debug.Debug_Process)(node.val).pid == tid {
			return bool(debug.rz_debug_select(dbg, dbg.pid, tid))
		}
	}
	return false
}

// `dp`, `dpt`, `dptr` and `dpt=<thread>`.
@(private = "file")
access_threads :: proc "contextless" (core: ^Core, command: cstring, output: []u8) -> c.int {
	dbg := core.dbg
	arguments := ([^]u8)(command)[len("dp"):]
	switch arguments[0] {
	case 0:
		libc.snprintf(raw_data(output), c.size_t(len(output) - 1), "QC%x", dbg.tid)
		return 0
	case 't':
		switch arguments[1] {
		case 0:
			return list_threads(core, output)
		case 'r':
			return dbg.tid
		case '=':
			return 0 if select_thread(dbg, libc.atoi(cstring(arguments[2:]))) else -1
		}
		return rz_core_cmd(core, command, 0)
	}
	return -1
}

// `if<offset>,<length>`: a part of the name of the file, after 'l' if it is the last one or 'm'.
@(private = "file")
read_file_name :: proc "contextless" (core: ^Core, command: cstring, output: []u8) -> c.int {
	offset, length: u64
	if libc.sscanf(text_after(command, len("if")), "%llx,%llx", &offset, &length) != 2 {
		libc.strcpy(raw_data(output), "E00")
		return 0
	}
	name: cstring = ""
	if core.file != nil {
		if descriptor := io.rz_io_desc_get(core.io, core.file.fd); descriptor != nil {
			name = text_or_empty(descriptor.name)
		}
	}
	if offset >= u64(len(name)) {
		libc.strcpy(raw_data(output), "l")
		return 0
	}
	size := min(u64(len(output)) - 2, length) + 2
	needed := libc.snprintf(raw_data(output), c.size_t(size), "l%s", text_after(name, int(offset)))
	if u64(needed) >= size {
		output[0] = 'm'
	}
	return 0
}

// Runs `dc`, `dck`, `ds` or `dsk <signal>`, which is a step that passes the signal.
@(private = "file")
resume_program :: proc "contextless" (core: ^Core, command: cstring) -> c.int {
	dbg := core.dbg
	result: c.int
	if has_prefix(command, "dsk") {
		reg.rz_reg_arena_swap(dbg.reg, 1)
		result = 0 if debug.rz_debug_step_kill(dbg, libc.atoi(text_after(command, len("dsk")))) != 0 else -1
	} else {
		result = rz_core_cmd(core, command, 0)
	}
	if dbg.reason.type == .Exit_Pid && !debug.rz_debug_is_dead(dbg) {
		// The protocol has no stop for a program that is about to exit, only for its end
		debug.rz_debug_continue(dbg)
	}
	return result
}

@(private = "file")
answer_server :: proc "c" (gdb: ^Gdb, user: rawptr, command: cstring, output: [^]u8, output_size: c.size_t) -> c.int {
	core := (^Core)(user)
	if core == nil || command == nil {
		return -1
	}
	buffer := output[:output_size] if output != nil else nil
	name := ([^]u8)(command)
	switch name[0] {
	case '?':
		if output == nil {
			return -1
		}
		if debug.rz_debug_is_dead(core.dbg) {
			status := core.dbg.reason.exit_status
			if status < 0 {
				return libc.snprintf(output, output_size - 1, "X%02x", gdbr_signal_from_host(-status))
			}
			return libc.snprintf(output, output_size - 1, "W%02x", status)
		}
		// Breakpoints, steps and debuggers without signals are reported as SIGTRAP
		signal := core.dbg.reason.signum
		signal = gdbr_signal_from_host(signal) if signal > 0 else PROTOCOL_SIGNAL_TRAP
		// the reason of the native debugger does not have the right thread
		return libc.snprintf(output, output_size - 1, "T%02xthread:%x;", signal, core.dbg.tid)
	case 'd':
		switch name[1] {
		case 'm':
			libc.snprintf(output, output_size - 1, "%llx", debug.rz_debug_get_baddr(core.dbg, nil))
			return 0
		case 'p':
			return access_threads(core, command, buffer)
		case 'r':
			return access_registers(gdb, core, command, buffer)
		case 'c', 's':
			return resume_program(core, command)
		}
	case 'i':
		return read_file_name(core, command, buffer) if name[1] == 'f' else -1
	case 'm':
		addr: u64
		length: c.int
		if libc.sscanf(text_after(command, 1), "%llx,%x", &addr, &length) != 2 || length < 1 {
			return -1
		}
		length = c.int(min(c.size_t(length), output_size))
		return length if io.rz_io_read_at_mapped(core.io, addr, output, c.size_t(length)) else -1
	}
	return rz_core_cmd(core, command, 0)
}

@(private = "file")
serve_clients :: proc "contextless" (core: ^Core, listener: ^socket.Socket, port: u32, file: cstring, shows_messages: bool) -> bool {
	gdb := (^Gdb)(util.calloc(1, size_of(Gdb)))
	if gdb == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: gdbserver: Cannot alloc libgdbr instance\n")
		return false
	}
	defer util.free(gdb)
	gdbr_init(gdb, true)
	defer gdbr_cleanup(gdb)
	gdbr_set_interrupt(gdb, core.intr)
	gdb.server_debug = c.bool(shows_messages)
	arch := util.rz_sys_arch_id(config.rz_config_get(core.config, "asm.arch"))
	gdbr_set_architecture(gdb, arch, c.int(config.rz_config_get_i(core.config, "asm.bits")))
	remove_fake_registers(gdb)

	core.gdbserver_up = 1
	defer core.gdbserver_up = 0
	// the one of gdbr_init() is for clients
	socket.rz_socket_free(gdb.socket)
	util.rz_log(#procedure, #file, #line, .Error, nil, "core: gdbserver: started on port %d, file: %s\n", port, file)
	for {
		gdb.socket = socket.rz_socket_accept(listener)
		if gdb.socket == nil {
			return true
		}
		gdb.connected = 1
		result := gdbr_server_serve(gdb, answer_server, core)
		socket.rz_socket_free(gdb.socket)
		gdb.socket = nil
		gdb.connected = 0
		if result < 0 {
			return true
		}
	}
}

// Opens the file in the debugger and serves clients of gdb, until one of them ends the server.
@(export)
rz_core_rtr_gdb :: proc "c" (core: ^Core, port: u32, file_path, gdb_args: cstring, debug_msg: c.bool) -> c.bool {
	if core.gdbserver_up != 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: gdbserver is already running\n")
		return false
	}
	if file_path == nil {
		return false
	}
	if port == 0 || port > 65535 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: gdbserver: Invalid port: %d\n", port)
		return false
	}
	if rz_core_file_open(core, file_path, io.PERM_R, 0) == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot open file (%s)\n", file_path)
		return false
	}
	rz_core_bin_load(core, nil, config.rz_config_get_i(core.config, "bin.baddr"))
	rz_core_file_reopen_debug(core, gdb_args)

	listener := socket.rz_socket_new(false)
	if listener == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: gdbserver: Could not open socket for listening\n")
		return false
	}
	defer socket.rz_socket_free(listener)
	port_text: [11]u8
	libc.snprintf(raw_data(&port_text), len(port_text), "%d", port)
	if !socket.rz_socket_listen(listener, cstring(raw_data(&port_text)), nil) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: gdbserver: Cannot listen on port: %s\n", cstring(raw_data(&port_text)))
		return false
	}
	return c.bool(serve_clients(core, listener, port, file_path, bool(debug_msg)))
}
