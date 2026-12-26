// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2020 nibble <nibble.ds@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the calls in the code and analyzes the functions which they call.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
BLOCK_SIZE :: 4096

// Instructions start before the last 16 bytes of the block, so that they are complete.
@(private = "file")
LAST_START :: BLOCK_SIZE - 16

// The first byte is 0 or 0xff and all others are the same.
@(private = "file")
is_uninitialized :: proc "contextless" (block: []u8) -> bool {
	if block[0] != 0 && block[0] != 0xff {
		return false
	}
	for digit in block[1:] {
		if digit != block[0] {
			return false
		}
	}
	return true
}

@(private = "file")
is_call_followed :: proc "contextless" (
	core: ^Core,
	op: ^arch.Analysis_Op,
	addr: u64,
	only_imports: bool,
) -> bool {
	if only_imports {
		item := flag.rz_flag_get_i(core.flags, op.jump)
		if item == nil || libc.strstr(item.name, "imp.") == nil {
			return false
		}
	}
	reloc := rz_core_getreloc(core, addr, op.size)
	if reloc != nil && (reloc.import_ != nil || reloc.symbol != nil) {
		return false
	}
	start: [4]u8
	io.rz_io_read_at_mapped(core.io, op.jump, &start[0], len(start))
	return start != {}
}

@(private = "file")
follow_call :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op, addr: u64, depth: c.int) {
	arch.rz_analysis_xrefs_set(core.analysis, addr, op.jump, .Call)
	if io.rz_io_is_valid_offset(core.io, op.jump, 1) {
		rz_core_analysis_fcn(core, op.jump, addr, c.int(arch.Xref_Type.Call), depth)
	}
}

// Analyzes the call if the instruction is one. Returns its size, or step for an invalid one.
@(private = "file")
analyze_instruction :: proc "contextless" (
	core: ^Core,
	bytes: []u8,
	addr: u64,
	step: int,
	depth: c.int,
	only_imports: bool,
) -> int {
	op: arch.Analysis_Op
	arch.rz_analysis_op_init(&op)
	defer arch.rz_analysis_op_fini(&op)
	size := arch.rz_analysis_op(core.analysis, &op, addr, raw_data(bytes), u64(len(bytes)), 0)
	if size <= 0 {
		return step
	}
	if op.size < 1 {
		op.size = c.int(step)
	}
	arch.resolve_hppa_pc_link(core.analysis, &op)
	if op.type == arch.OP_TYPE_CALL && is_call_followed(core, &op, addr, only_imports) {
		follow_call(core, &op, addr, depth)
	}
	return int(op.size) if op.size >= 1 else step
}

@(private = "file")
analyze_calls_in :: proc "contextless" (core: ^Core, range: util.Address_Interval, only_imports: bool) {
	if range.size > u64(max(u32)) {
		return
	}
	depth := c.int(config.rz_config_get_i(core.config, "analysis.depth"))
	data := ([^]u8)(util.malloc(BLOCK_SIZE))
	if data == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot allocate buf or block\n",
		)
		return
	}
	defer util.free(data)
	block := data[:BLOCK_SIZE]
	// The analysis of functions can change the bits and with them this size
	step := max(1, int(arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)))
	assembler_bits := i64(arch.rz_asm_get_bits(core.rasm))
	bits := i64(config.rz_config_get_i(core.config, "asm.bits"))
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	offset := 0
	end := range.addr + range.size
	for addr := range.addr; addr < end && !util.rz_interrupt_is_breaked(core.intr); {
		if offset > LAST_START {
			offset = 0
		}
		if offset == 0 {
			io.rz_io_read_at_mapped(core.io, addr, data, BLOCK_SIZE)
			if is_uninitialized(block) {
				addr += BLOCK_SIZE
				continue
			}
		}
		if hint := arch.rz_analysis_hint_get(core.analysis, addr); hint != nil {
			if hint.bits != 0 {
				bits = i64(hint.bits)
			}
			arch.rz_analysis_hint_free(hint)
		}
		if bits != assembler_bits {
			config.rz_config_set_i(core.config, "asm.bits", u64(bits))
		}
		size := analyze_instruction(core, block[offset:], addr, step, depth, only_imports)
		addr += u64(size)
		offset += size
	}
}

// Analyzes the function at each call in analysis.in. With imports_only just calls of imports.
@(export)
rz_core_analysis_calls :: proc "c" (core: ^Core, imports_only: c.bool) {
	if !util.precondition(core != nil) {
		return
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	maps := rz_core_get_boundaries_select(core, "analysis.from", "analysis.to", "analysis.in")
	if maps == nil {
		return
	}
	for node := maps.head; node != nil; node = node.next {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		analyze_calls_in(core, (^io.Map)(node.val).interval, bool(imports_only))
	}
	util.rz_list_free(maps)
}
