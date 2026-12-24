// SPDX-FileCopyrightText: 2009-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2018 defragger <rlaemmert@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The registers which a remote debugger has sent. Only those that differ from
// them have to be written back.
package rz_debug

import "base:intrinsics"
import "core:c"
import reg "rz:reg/odin"
import util "rz:util/odin"

Remote_Registers :: struct {
	// Owned, nil before the first read.
	data: [^]u8,
	size: c.int,
}

@(private = "file")
grow :: proc "contextless" (registers: ^Remote_Registers, size: c.int) -> bool {
	if registers.data != nil && registers.size >= size {
		return true
	}
	data := ([^]u8)(util.realloc(registers.data, c.size_t(max(size, 1))))
	if data == nil {
		return false
	}
	intrinsics.mem_zero(data[registers.size:], int(size - registers.size))
	registers^ = {data, size}
	return true
}

@(private = "file")
arena_size :: proc "contextless" (debug: ^Debug, type: c.int) -> (size: c.int) {
	util.free(reg.rz_reg_get_bytes(debug.reg, type, &size))
	return
}

// Copies the received registers to the output and keeps them. Returns the number
// of bytes in the output, or -1. The rest of the output is set to 0.
store_remote_registers :: proc "contextless" (
	registers: ^Remote_Registers,
	debug: ^Debug,
	type: c.int,
	received: rawptr,
	length: c.int,
	output: [^]u8,
	size: c.int,
) -> c.int {
	total := max(length, arena_size(debug, type))
	if !grow(registers, total) {
		return -1
	}
	count := min(length, size)
	intrinsics.mem_zero(output, int(size))
	intrinsics.mem_copy_non_overlapping(output, received, int(count))
	intrinsics.mem_zero(registers.data, int(total))
	intrinsics.mem_copy_non_overlapping(registers.data, received, int(count))
	return count
}

// Makes the kept registers at least as large as the arena, because some servers
// do not send all of them. Returns the size of the arena and that of the general
// purpose registers in bits. ok is false if no registers were read before.
prepare_remote_registers :: proc "contextless" (
	registers: ^Remote_Registers,
	debug: ^Debug,
	type: c.int,
) -> (
	length, bits: c.int,
	ok: bool,
) {
	if registers.data == nil {
		return
	}
	bits = rz_analysis_get_bits(debug.analysis)
	if item := reg.rz_reg_get_by_role(rz_analysis_get_reg(debug.analysis), ROLE_PC); item != nil {
		bits = item.size
	}
	length = arena_size(debug, type)
	return length, bits, grow(registers, length)
}
