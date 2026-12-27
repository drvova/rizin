// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints instructions in the order in which their emulation executes them, as pde does.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The name for all architectures. Changes of asm.bits replace the items of the registers, so they
// are looked up each time.
@(private = "file")
PC :: "PC"

// The instructions which were executed since the last jump.
@(private = "file")
Executed_Block :: struct {
	addr:     u64,
	bytes:    [^]u8,
	capacity: int,
	size:     int,
	count:    int,
}

// Reads bytes behind the block without adding them to it.
@(private = "file")
read_behind :: proc "contextless" (core: ^Core, block: ^Executed_Block, addr: u64, size: int) -> bool {
	SMALLEST :: 256
	if size == 0 {
		return true
	}
	if block.size + size > block.capacity {
		capacity := max(2 * block.capacity, block.size + size, SMALLEST)
		bytes := util.realloc(block.bytes, uint(capacity))
		if bytes == nil {
			return false
		}
		block.bytes = ([^]u8)(bytes)
		block.capacity = capacity
	}
	return bool(io.rz_io_read_at_mapped(core.io, addr, block.bytes[block.size:], uint(size)))
}

// Prints the block and removes its instructions.
@(private = "file")
print_block :: proc "contextless" (core: ^Core, block: ^Executed_Block, state: ^Command_Output) {
	size, count := c.int(block.size), c.int(block.count)
	block.size, block.count = 0, 0
	if count == 0 {
		return
	}
	#partial switch state.mode {
	case .Json:
		rz_core_print_disasm_json(core, block.addr, block.bytes, size, count, state.d.pj)
	case .Quiet:
		rz_core_disasm_pdi_with_buf(core, block.addr, block.bytes, u32(count), u32(size), 0)
	case .Quietest:
		rz_core_print_disasm_instructions_with_buf(core, block.addr, block.bytes, size, count)
	case:
		rz_core_print_disasm(core, block.addr, block.bytes, size, count, state, nil)
	}
}

// The cache of the IO before the emulation. What the emulation writes goes to a copy.
@(private = "file")
Saved_Cache :: struct {
	items:   util.Pointer_Vector,
	enabled: c.int,
}

@(private = "file")
begin_cache :: proc "contextless" (core: ^Core) -> Saved_Cache {
	saved := Saved_Cache{core.io.cache, core.io.cached}
	if saved.items.v.a == nil {
		io.rz_io_cache_init(core.io)
		return saved
	}
	items := (^util.Pointer_Vector)(util.rz_vector_clone(&saved.items.v))
	// The original owns the items which are copied
	items.v.free = nil
	items.v.free_user = saved.items.v.free_user
	core.io.cache = items^
	util.free(items)
	return saved
}

@(private = "file")
end_cache :: proc "contextless" (core: ^Core, saved: ^Saved_Cache) {
	cache := &core.io.cache
	if cache.v.len > saved.items.v.len {
		for _ in 0 ..< saved.items.v.len {
			util.rz_pvector_pop_front(cache)
		}
		cache.v.free = saved.items.v.free
	}
	io.rz_io_cache_fini(core.io)
	cache^ = saved.items
	skyline := &core.io.cache_skyline
	util.rz_vector_clear(&skyline.v)
	for item in pointers_of(&saved.items, ^io.Cache_Entry) {
		util.rz_skyline_add(skyline, item.interval, item)
	}
	core.io.cached = saved.enabled
}

@(private = "file")
ensure_esil :: proc "contextless" (core: ^Core) -> ^arch.Esil {
	if arch.rz_analysis_get_esil(core.analysis) == nil {
		rz_core_analysis_esil_reinit(core)
		if !config.rz_config_get_b(core.config, "cfg.debug") {
			rz_core_analysis_esil_init_mem(core, nil, max(u64), max(u32))
		}
	}
	return arch.rz_analysis_get_esil(core.analysis)
}

// Emulates up to op_count instructions and prints each block when it ends.
@(private = "file")
emulate_and_print :: proc "contextless" (
	core: ^Core,
	esil: ^arch.Esil,
	op_count: int,
	state: ^Command_Output,
) -> (
	count: int,
) {
	DEFAULT_MAX_OP_SIZE :: 32
	registers := arch.rz_analysis_get_reg(core.analysis)
	stripped := config.rz_config_get(core.config, "asm.strip")
	largest := int(arch.rz_analysis_archinfo(core.analysis, .Max_Op_Size))
	if largest <= 0 {
		largest = DEFAULT_MAX_OP_SIZE
	}
	smallest := max(int(arch.rz_analysis_archinfo(core.analysis, .Min_Op_Size)), 1)
	block := Executed_Block {
		addr = regs.rz_reg_getv(registers, PC),
	}
	defer util.free(block.bytes)

	// A loop which has only stripped instructions never ends on its own
	for count < op_count && !util.rz_interrupt_is_breaked(core.intr) {
		addr := regs.rz_reg_getv(registers, PC)
		if !read_behind(core, &block, addr, largest) {
			return
		}
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		bytes := block.bytes[block.size:]
		size := arch.rz_analysis_op(core.analysis, &op, addr, bytes, u64(largest), arch.OP_MASK_ESIL)
		is_invalid := size < 1 || op.size < 1 || op.type == arch.OP_TYPE_ILL
		is_end := bool(arch.rz_analysis_op_is_eob(&op))
		if !is_stripped(stripped, op.type) {
			block.size += smallest if is_invalid else int(op.size)
			block.count += 1
			count += 1
			is_end ||= is_invalid || count >= op_count
		}
		if is_end {
			delayed := min(int(op.delay), op_count - count)
			if delayed > 0 {
				if !read_behind(core, &block, addr + u64(op.size), delayed * largest) {
					return count - 1
				}
				block.count += delayed
				block.size += delayed * largest
				count += delayed
			}
			print_block(core, &block, state)
		}
		if is_invalid {
			// It does not count
			return count - 1
		}
		arch.rz_analysis_esil_set_pc(esil, addr)
		regs.rz_reg_setv(registers, PC, addr + u64(op.size))
		text := esil_of(&op)
		if !util.str_is_empty(text) {
			arch.rz_analysis_esil_parse(esil, text)
		}
		if is_end {
			block.addr = regs.rz_reg_getv(registers, PC)
			rz_core_seek_arch_bits(core, block.addr)
		}
	}
	return
}

// Prints up to op_count instructions from the pc on in the order of their execution. Restores the
// registers and the memory after that. Returns the number of instructions, or -1 without a pc.
@(export)
rz_core_disasm_pde :: proc "c" (core: ^Core, op_count: c.int, state: ^Command_Output) -> c.int {
	if op_count < 1 {
		return 0
	}
	registers := arch.rz_analysis_get_reg(core.analysis)
	if regs.rz_reg_get(registers, PC, REGISTER_TYPE_ANY) == nil {
		return -1
	}
	rz_cmd_state_output_array_start(state)
	esil := ensure_esil(core)
	cache := begin_cache(core)
	regs.rz_reg_arena_push(registers)
	hold := config.rz_config_hold_new(core.config)
	config.rz_config_hold_var(hold, cstring("io.cache"), cstring("asm.lines"), cstring(nil))
	config.rz_config_set_b(core.config, "io.cache", true)
	config.rz_config_set_b(core.config, "asm.lines", false)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	count := emulate_and_print(core, esil, int(op_count), state)
	util.rz_interrupt_break_pop(core.intr)
	rz_cmd_state_output_array_end(state)
	regs.rz_reg_arena_pop(registers)
	end_cache(core, &cache)
	config.rz_config_hold_restore(hold)
	config.rz_config_hold_free(hold)
	return c.int(count)
}
