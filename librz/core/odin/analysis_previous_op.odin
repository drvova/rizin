// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the instruction before an address.
package rz_core

import "core:c"
import "core:mem"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_flag_in_middle :: proc(core: ^Core, addr: u64, length: c.int, setting: ^c.int) -> c.int ---
}

// Bytes before the address which are decoded.
@(private = "file")
DISTANCE :: 32

// Mirrors RZ_MIDFLAGS_REALIGN, the value of asm.flags.middle to continue at flags inside of
// instructions.
@(private = "file")
FLAGS_REALIGN :: 2

// The size of the first instruction, or 1.
@(private = "file")
size_of_first :: proc "contextless" (
	core: ^Core,
	bytes: []u8,
	addr: u64,
) -> (
	size: c.int,
	is_valid: bool,
) {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	if arch.rz_analysis_op(
		   core.analysis,
		   &op,
		   addr,
		   raw_data(bytes),
		   u64(len(bytes)),
		   arch.OP_MASK_BASIC,
	   ) <=
	   0 {
		return 1, false
	}
	return max(op.size, 1), true
}

// Decodes from some bytes before the address and hopes that the instructions align.
@(private = "file")
search_previous :: proc "contextless" (core: ^Core, target: u64) -> u64 {
	base := target - DISTANCE if target > DISTANCE else 0
	setting := c.int(config.rz_config_get_i(core.config, "asm.flags.middle"))
	buffer: [2 * DISTANCE]u8
	mem.set(&buffer[0], u8(core.io.overflow_byte), len(buffer))
	io.rz_io_read_at_mapped(core.io, base, &buffer[0], len(buffer))
	for i := 0; i < len(buffer); {
		addr := base + u64(i)
		size, is_valid := size_of_first(core, buffer[i:], addr)
		if is_valid && setting >= FLAGS_REALIGN {
			skipped := rz_core_flag_in_middle(core, addr, size, &setting)
			if skipped != 0 && addr + u64(skipped) < target {
				i += int(skipped)
				continue
			}
		}
		if target <= addr + u64(size) {
			return addr
		}
		i += int(size)
	}
	return target - 4 if target > 4 else 0
}

// Returns the likely address of the instruction before the address, which is the address itself
// if there is no space for one.
@(export)
rz_core_prevop_addr_heuristic :: proc "c" (core: ^Core, addr: u64) -> u64 {
	min_size := arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)
	if min_size == arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size) {
		size := u64(min_size if min_size > 0 else 4)
		return addr - size if addr >= size else addr
	}
	size := u64(max(min_size, 1))
	if addr < size {
		return addr
	}
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr - size)
	if block != nil {
		previous := arch.rz_analysis_block_get_op_addr_in(block, addr - size)
		if previous != max(u64) {
			return previous
		}
	}
	return search_previous(core, addr)
}

// Goes back by numinstrs instructions from one in a known block. Returns false and max(u64)
// if the address is not in one.
@(export)
rz_core_prevop_addr :: proc "c" (
	core: ^Core,
	start_addr: u64,
	numinstrs: c.int,
	prev_addr: ^u64,
) -> c.bool {
	if !util.precondition(core != nil && prev_addr != nil) {
		return false
	}
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, start_addr)
	if block == nil || arch.rz_analysis_block_get_op_addr_in(block, start_addr) == max(u64) {
		prev_addr^ = max(u64)
		return false
	}
	if numinstrs > 0 {
		prev_addr^ = rz_core_prevop_addr_force(core, start_addr, numinstrs)
	}
	return true
}

// Goes back by numinstrs instructions, with guesses outside of known blocks.
@(export)
rz_core_prevop_addr_force :: proc "c" (core: ^Core, start_addr: u64, numinstrs: c.int) -> u64 {
	if !util.precondition(core != nil) {
		return max(u64)
	}
	addr := start_addr
	for _ in 0 ..< numinstrs {
		addr = rz_core_prevop_addr_heuristic(core, addr)
	}
	return addr
}
