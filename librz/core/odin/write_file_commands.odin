// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands wf for data from files, sockets and other addresses, wxf and wu.
package rz_core

import "core:c"
import "core:c/libc"
import config "rz:config/odin"
import io "rz:io/odin"
import socket "rz:socket/odin"
import util "rz:util/odin"

// The bytes at an address. The caller owns the result, which is nil if they cannot be read.
// message has a placeholder for the address and is not shown if there is too little memory.
@(private = "file")
read_mapped :: proc "contextless" (core: ^Core, addr, length: u64, message: cstring) -> [^]u8 {
	data := ([^]u8)(util.calloc(1, c.size_t(length)))
	if data != nil && !io.rz_io_read_at_mapped(core.io, addr, data, c.size_t(length)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, message, addr)
		util.free(data)
		return nil
	}
	return data
}

@(private = "file")
copy_bytes :: proc "contextless" (core: ^Core, destination, source, length: u64) -> bool {
	if length == 0 {
		return false
	}
	data := read_mapped(core, source, length, "core: rz_io_read_at_mapped failed at 0x%08llx\n")
	if data == nil {
		return false
	}
	defer util.free(data)
	if !io.rz_io_write_at(core.io, destination, data, c.size_t(length)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: rz_io_write_at failed at 0x%08llx\n",
			destination,
		)
		return false
	}
	rz_core_block_read(core)
	return true
}

@(export)
rz_write_from_io_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	source, length := data_number(core, argv[1]), data_number(core, argv[2])
	return data_status(copy_bytes(core, core.offset, source, length))
}

// Exchanges the bytes at the current offset and at another address.
@(export)
rz_write_from_io_xchg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	destination := core.offset
	source, length := data_number(core, argv[1]), data_number(core, argv[2])
	old := read_mapped(core, destination, length, "core: cmd_wfx: failed to read at 0x%08llx\n")
	if old == nil {
		return .Error
	}
	defer util.free(old)
	if !copy_bytes(core, destination, source, length) {
		return .Error
	}
	if !io.rz_io_write_at(core.io, source, old, c.size_t(length)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Failed to write at 0x%08llx\n", source)
		return .Error
	}
	rz_core_block_read(core)
	return .Ok
}

@(export)
rz_write_from_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	requested := data_number(core, argv[2]) if argc > 2 else max(u64)
	offset := data_number(core, argv[3]) if argc > 3 else 0
	size: c.size_t
	data: [^]u8
	if argv[1] == "-" {
		data = ([^]u8)(rz_core_editor(core, nil, nil))
		if data == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: No data from editor\n")
			return .Error
		}
		size = len(cstring(data))
	} else {
		data = util.rz_file_slurp(argv[1], &size)
		if data == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot open file '%s'\n", argv[1])
			return .Error
		}
	}
	defer util.free(data)

	length := min(u64(size), requested)
	if offset > u64(size) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid offset provided\n")
		return .Error
	}
	if length > u64(size) - offset {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Invalid offset/size provided\n")
		return .Error
	}

	if length == 0 {
		return .Ok
	}
	if core.file != nil {
		io.rz_io_use_fd(core.io, core.file.fd)
	}
	if !io.rz_io_write_at(core.io, core.offset, data[offset:], c.size_t(length)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: rz_io_write_at failed at 0x%08llx\n",
			core.offset,
		)
		return .Error
	}
	if config.rz_config_get_i(core.config, "cfg.wseek") != 0 {
		rz_core_seek_delta(core, i64(length), true)
	}
	rz_core_block_read(core)
	return .Ok
}

// Waits for a client at the port and reads until the buffer is full or the end of the data.
@(private = "file")
receive :: proc "contextless" (port: cstring, buffer: []u8) -> (length: int, ok: bool) {
	server := socket.rz_socket_new(false)
	defer socket.rz_socket_free(server)
	if !socket.rz_socket_listen(server, port, nil) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot listen on port %s\n", port)
		return 0, false
	}
	client := socket.rz_socket_accept(server)
	if client == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Failing to accept socket\n")
		return 0, false
	}
	defer socket.rz_socket_free(client)
	util.rz_log(#procedure, #file, #line, .Info, nil, "core: Receiving data from client...\n")
	for length < len(buffer) {
		count := socket.rz_socket_read(client, raw_data(buffer[length:]), c.int(len(buffer) - length))
		if count < 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"core: Failing to read data from socket: %d\n",
				count,
			)
			return 0, false
		}
		if count == 0 {
			break
		}
		length += int(count)
	}
	return length, true
}

@(export)
rz_write_from_socket_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size := data_number(core, argv[2]) if argc > 2 else u64(core.blocksize)
	// the host in front of the ':' has no meaning
	separator := libc.strchr(argv[1], ':')
	if separator == nil || libc.strchr(cstring(separator[1:]), ':') != nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Wrong format for <host:port>\n")
		return .Error
	}
	buffer := ([^]u8)(util.calloc(1, c.size_t(size)))
	if buffer == nil {
		return .Error
	}
	defer util.free(buffer)
	length, ok := receive(cstring(separator[1:]), buffer[:size])
	if !ok {
		return .Error
	}
	if !io.rz_io_write_at(core.io, core.offset, buffer, c.size_t(length)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot write\n")
		return .Error
	}
	util.rz_log(#procedure, #file, #line, .Warn, nil, "core: Written %d bytes\n", c.int(length))
	return .Ok
}

// Splits off the text in front of the separator, or all of it without one.
@(private = "file")
next_field :: proc "contextless" (text: ^string, separator: u8) -> string {
	for i in 0 ..< len(text) {
		if text[i] == separator {
			field := text[:i]
			text^ = text[i + 1:]
			return field
		}
	}
	field := text^
	text^ = ""
	return field
}

@(private = "file")
write_patch_line :: proc "contextless" (core: ^Core, address, hex: string) {
	if hex == "" {
		return
	}
	address := util.rz_str_ndup(raw_data(address), len(address))
	defer util.free(rawptr(address))
	hex := util.rz_str_ndup(raw_data(hex), len(hex))
	defer util.free(rawptr(hex))
	data := write_hex_argument(hex)
	if data != nil {
		rz_core_write_at(core, data_number(core, address), raw_data(data), c.int(len(data)))
		util.free(raw_data(data))
	}
}

// Applies a patch in the format of the output of cu, with the lines "- <address> <hex> ..."
// and "+ <address> <hex> ...". The bytes of a `+` line replace those at the address of the
// `-` line directly before it.
@(export)
rz_write_unified_patch_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	data := util.rz_file_slurp(argv[1], nil)
	if data == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read data from %s.\n", argv[1])
		return .Error
	}
	defer util.free(data)
	rest := string(cstring(data))
	address := ""
	for rest != "" {
		line := next_field(&rest, '\n')
		if line == "" {
			address = ""
			continue
		}
		sign := line[0]
		if sign == '+' && address != "" {
			next_field(&line, ' ')
			next_field(&line, ' ')
			write_patch_line(core, address, next_field(&line, ' '))
		}
		address = ""
		if sign == '-' {
			fields := line[1:]
			if fields != "" && fields[0] == ' ' {
				fields = fields[1:]
			}
			address = next_field(&fields, ' ')
		}
	}
	return .Ok
}

@(export)
rz_write_hex_from_file_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	hex: cstring
	if argv[1] == "-" {
		hex = rz_core_editor(core, nil, nil)
		if hex == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Could not get anything from editor\n")
			return .Error
		}
	} else {
		if !util.rz_file_exists(argv[1]) {
			util.rz_log(#procedure, #file, #line, .Error, nil, "File '%s' does not exist\n", argv[1])
			return .Error
		}
		hex = cstring(util.rz_file_slurp(argv[1], nil))
		if hex == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file '%s'\n", argv[1])
			return .Error
		}
	}
	defer util.free(rawptr(hex))
	if rz_core_write_hexpair(core, core.offset, hex) < 0 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Could not write hexpairs to 0x%llx\n", core.offset)
		return .Error
	}
	return .Ok
}
