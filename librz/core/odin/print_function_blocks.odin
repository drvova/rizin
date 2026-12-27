// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the instructions of a function block by block, or along the direct jumps.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import registers "rz:reg/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_print_disasm_json_il :: proc(core: ^Core, addr: u64, data: [^]u8, byte_count, op_count: c.int, pj: ^util.Pj) -> c.int ---
}

@(private)
Block_Listing :: enum {
	// With addresses and the targets of the block
	Full,
	Instructions,
}

@(private = "file")
Block_Printer :: struct {
	core:        ^Core,
	function:    ^arch.Analysis_Function,
	listing:     Block_Listing,
	is_emulated: bool,
	// The registers before the first block, nil without emulation
	arena:       [^]u8,
	arena_size:  c.int,
	gp:          u64,
}

@(private = "file")
compare_blocks :: proc "c" (a, b: rawptr, user: rawptr) -> c.int {
	return compare_addresses((^arch.Analysis_Block)(a).addr, (^arch.Analysis_Block)(b).addr)
}

// The start of the block at the seek. The blocks are sorted, so that the lowest one wins.
@(private = "file")
first_block_address :: proc "contextless" (core: ^Core, blocks: []^arch.Analysis_Block) -> u64 {
	for block in blocks {
		if block_contains(block, core.offset) {
			return block.addr
		}
	}
	return core.offset
}

@(private = "file")
arena_size :: proc "contextless" (regs: ^registers.Reg) -> c.int {
	set := registers.rz_reg_regset_get(regs, REGISTER_TYPE_GPR)
	return set.arena.size if set != nil && set.arena != nil else 0
}

// The print commands select the architecture of the code. If its register profile has another size, the
// values are dropped.
@(private = "file")
restore_first_registers :: proc "contextless" (printer: ^Block_Printer, regs: ^registers.Reg) {
	if printer.arena != nil && arena_size(regs) == printer.arena_size {
		registers.rz_reg_arena_poke(regs, printer.arena)
	}
}

@(private = "file")
restore_registers :: proc "contextless" (printer: ^Block_Printer, block: ^arch.Analysis_Block) {
	core := printer.core
	arch.rz_analysis_set_gp(core.analysis, printer.gp)
	if !printer.is_emulated {
		return
	}
	regs := arch.rz_analysis_get_reg(core.analysis)
	if block.parent_reg_arena == nil {
		restore_first_registers(printer, regs)
		return
	}
	registers.rz_reg_arena_poke(regs, block.parent_reg_arena)
	util.free(block.parent_reg_arena)
	block.parent_reg_arena = nil
	if gp := registers.rz_reg_getv(regs, "gp"); gp != 0 {
		arch.rz_analysis_set_gp(core.analysis, gp)
	}
}

// Hands the registers after the block to a later block of the function.
@(private = "file")
pass_registers :: proc "contextless" (printer: ^Block_Printer, block: ^arch.Analysis_Block, target: u64) {
	if !printer.is_emulated || target <= block.addr {
		return
	}
	next := arch.rz_analysis_get_block_at(block.analysis, target)
	if next == nil || next.parent_reg_arena != nil || !util.rz_list_contains(next.fcns, printer.function) {
		return
	}
	analysis := printer.core.analysis
	if arena := arch.rz_analysis_get_last_disasm_reg(analysis); arena != nil {
		next.parent_reg_arena = registers.rz_reg_arena_dup(arch.rz_analysis_get_reg(analysis), arena)
	}
}

@(private = "file")
print_block :: proc "contextless" (printer: ^Block_Printer, block: ^arch.Analysis_Block) {
	core := printer.core
	shows_targets := printer.listing == .Full && config.rz_config_get_i(core.config, "asm.flags") != 0
	restore_registers(printer, block)
	command: cstring = "pD %llu @ 0x%llx" if printer.listing == .Full else "pI %llu @ 0x%llx"
	rz_core_cmdf(core, command, block.size, block.addr)
	if block.jump != max(u64) {
		pass_registers(printer, block, block.jump)
		if shows_targets {
			cons.rz_cons_printf(core.cons, "| ----------- true: 0x%08llx", block.jump)
		}
	}
	if block.fail != max(u64) {
		pass_registers(printer, block, block.fail)
		if shows_targets {
			cons.rz_cons_printf(core.cons, "  false: 0x%08llx", block.fail)
		}
	}
	if shows_targets {
		cons.rz_cons_newline(core.cons)
	}
}

@(private = "file")
print_blocks :: proc "contextless" (
	core: ^Core,
	function: ^arch.Analysis_Function,
	blocks: []^arch.Analysis_Block,
	start: u64,
	listing: Block_Listing,
) {
	regs := arch.rz_analysis_get_reg(core.analysis)
	printer := Block_Printer {
		core        = core,
		function    = function,
		listing     = listing,
		is_emulated = config.rz_config_get_i(core.config, "asm.emu") != 0,
		arena_size  = arena_size(regs),
		gp          = arch.rz_analysis_get_gp(core.analysis),
	}
	if printer.is_emulated {
		printer.arena = registers.rz_reg_arena_peek(regs)
		// Values of code which was printed before belong to another profile
		util.free(arch.rz_analysis_get_last_disasm_reg(core.analysis))
		arch.rz_analysis_set_last_disasm_reg(core.analysis, nil)
	}
	shows_lines := config.rz_config_get_i(core.config, "asm.lines.bb") != 0
	config.rz_config_set_i(core.config, "asm.lines.bb", 0)
	is_muted := core.cons.null
	for block in blocks {
		// The earlier blocks still run to hand their registers on
		core.cons.null = 1 if is_muted != 0 || block.addr < start else 0
		print_block(&printer, block)
	}
	core.cons.null = is_muted
	arch.rz_analysis_set_gp(core.analysis, printer.gp)
	restore_first_registers(&printer, regs)
	util.free(printer.arena)
	config.rz_config_set_i(core.config, "asm.lines.bb", 1 if shows_lines else 0)
}

@(private = "file")
add_blocks :: proc "contextless" (
	core: ^Core,
	blocks: []^arch.Analysis_Block,
	start: u64,
	listing: Block_Listing,
	pj: ^util.Pj,
) -> bool {
	for block in blocks {
		if block.addr < start {
			continue
		}
		bytes := ([^]u8)(util.malloc(c.size_t(block.size)))
		if bytes == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %llu byte(s)\n", block.size)
			return false
		}
		defer util.free(bytes)
		io.rz_io_read_at_mapped(core.io, block.addr, bytes, c.size_t(block.size))
		if listing == .Full {
			rz_core_print_disasm_json_il(core, block.addr, bytes, c.int(block.size), 0, pj)
		} else {
			rz_core_print_disasm_json(core, block.addr, bytes, c.int(block.size), 0, pj)
		}
	}
	return true
}

// Prints the blocks sorted by their addresses, all of them or from the one at the seek.
@(private)
print_function_blocks :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	function: ^arch.Analysis_Function,
	listing: Block_Listing,
	is_from_seek: bool,
) -> bool {
	shows_middle := config.rz_config_get_b(core.config, "asm.bb.middle")
	config.rz_config_set_b(core.config, "asm.bb.middle", false)
	defer config.rz_config_set_b(core.config, "asm.bb.middle", shows_middle)

	util.rz_pvector_sort(function.bbs, compare_blocks, nil)
	blocks := pointers_of(function.bbs, ^arch.Analysis_Block)
	start := first_block_address(core, blocks) if is_from_seek else 0
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	if state.mode == .Json {
		return add_blocks(core, blocks, start, listing, state.d.pj)
	}
	print_blocks(core, function, blocks, start, listing)
	return true
}

@(private = "file")
print_blocks_at_seek :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	is_from_seek: bool,
) -> Command_Status {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", core.offset)
		return .Error
	}
	// The last block is not larger than the function
	if blocks := pointers_of(function.bbs, ^arch.Analysis_Block); len(blocks) != 0 {
		last := blocks[len(blocks) - 1]
		last.size = min(last.size, u64(u32(arch.rz_analysis_function_realsize(function))))
	}
	return status_of(print_function_blocks(core, state, function, .Full, is_from_seek))
}

@(export)
rz_cmd_disassemble_recursively_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_blocks_at_seek(core, state, false)
}

@(export)
rz_cmd_disassemble_recursively_from_current_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_blocks_at_seek(core, state, true)
}

// Follows the direct jumps up to a return, for as many instructions as the block has bytes.
@(export)
rz_cmd_disassemble_recursively_no_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	previous := core.offset
	addr := core.offset
	rz_cmd_state_output_array_start(state)
	for _ in 0 ..< core.blocksize {
		rz_core_seek(core, addr, true)
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		size := arch.rz_analysis_op(core.analysis, &op, addr, core.block, u64(core.blocksize), arch.OP_MASK_BASIC)
		if size < 1 || op.size < 1 {
			addr += 1
			continue
		}
		print_disassembly(core, c.int(core.blocksize), 1, state, false)
		if op.type == arch.OP_TYPE_RET {
			break
		}
		addr = op.jump if op.type == arch.OP_TYPE_JMP else addr + u64(op.size)
	}
	rz_cmd_state_output_array_end(state)
	rz_core_seek(core, previous, true)
	return .Ok
}
