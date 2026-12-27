// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands dd for the file descriptors of the debugged process. Where the debugger does not
// support an operation, they print the command which executes the system call.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

@(private = "file")
OPEN_FLAGS :: 2 // Read and write
@(private = "file")
OPEN_MODE :: 0o644

// Prints a command dx with the code. Without code, the message is printed.
@(private = "file")
print_injection :: proc "contextless" (core: ^Core, code: ^util.Buffer, message: cstring) {
	if code == nil {
		cons.rz_cons_printf(core.cons, "%s\n", message)
		return
	}
	cons.rz_cons_strcat(core.cons, "dx ")
	size: u64
	data := util.rz_buf_data(code, &size)
	for value in data[:size] {
		cons.rz_cons_printf(core.cons, "%02x", c.int(value))
	}
	cons.rz_cons_newline(core.cons)
}

// dd
@(export)
rz_cmd_debug_descriptor_open_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	path := argv[1]
	if libc.strpbrk(path, "\"\\\n") != nil {
		message := cstring("core: Cannot open a path with quotes, backslashes or newlines\n")
		util.rz_log(#procedure, #file, #line, .Error, nil, message)
		return .Error
	}
	code := rz_core_syscallf(core, "open", "\"%s\", %d, %d", path, c.int(OPEN_FLAGS), c.int(OPEN_MODE))
	print_injection(core, code, "Cannot open")
	return .Ok
}

// dd-
@(export)
rz_cmd_debug_descriptor_close_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	code := rz_core_syscallf(core, "close", "%d", int_argument(core, argv[1]))
	print_injection(core, code, "Cannot close")
	return .Ok
}

// ddl
@(export)
rz_cmd_debug_descriptor_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return debug_status(bool(rz_core_debug_desc_print(core.dbg, state)))
}

// dds
@(export)
rz_cmd_debug_descriptor_seek_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	fd := int_argument(core, argv[1])
	offset := util.rz_num_math_ut64(core.num, argv[2])
	if offset == max(u64) || debug.rz_debug_desc_seek(core.dbg, fd, offset) == 0 {
		code := rz_core_syscallf(core, "lseek", "%d, 0x%llx, %d", fd, offset, c.int(0))
		print_injection(core, code, "Cannot seek")
	}
	return .Ok
}

// ddd
@(export)
rz_cmd_debug_descriptor_dup_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	source := int_argument(core, argv[1])
	target := int_argument(core, argv[2])
	if target != -1 && debug.rz_debug_desc_dup(core.dbg, source, target) != 0 {
		return .Ok
	}
	code := rz_core_syscallf(core, "dup2", "%d, %d", source, target)
	if code == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot dup %d %d\n", source, target)
		return .Error
	}
	print_injection(core, code, "")
	return .Ok
}

// A part of the memory which is read from a file or written to it.
@(private = "file")
Transfer :: struct {
	fd:           c.int,
	addr, length: u64,
}

@(private = "file")
transfer_of :: proc "contextless" (core: ^Core, argv: [^]cstring) -> Transfer {
	return {
		fd = int_argument(core, argv[1]),
		addr = util.rz_num_math_ut64(core.num, argv[2]),
		length = util.rz_num_math_ut64(core.num, argv[3]),
	}
}

@(private = "file")
is_transfer_valid :: proc "contextless" (transfer: Transfer) -> bool {
	return transfer.addr != max(u64) && transfer.length != max(u64)
}

@(private = "file")
print_transfer :: proc "contextless" (core: ^Core, name: cstring, transfer: Transfer, message: cstring) {
	code := rz_core_syscallf(core, name, "%d, 0x%llx, %d", transfer.fd, transfer.addr, c.int(transfer.length))
	print_injection(core, code, message)
}

// ddr
@(export)
rz_cmd_debug_descriptor_read_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	transfer := transfer_of(core, argv)
	length := c.int(transfer.length)
	if is_transfer_valid(transfer) && debug.rz_debug_desc_read(core.dbg, transfer.fd, transfer.addr, length) != 0 {
		return .Ok
	}
	print_transfer(core, "read", transfer, "Cannot read")
	return .Error
}

// ddw
@(export)
rz_cmd_debug_descriptor_write_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	transfer := transfer_of(core, argv)
	length := c.int(transfer.length)
	if is_transfer_valid(transfer) && debug.rz_debug_desc_write(core.dbg, transfer.fd, transfer.addr, length) != 0 {
		return .Ok
	}
	print_transfer(core, "write", transfer, "Cannot write")
	return .Error
}
