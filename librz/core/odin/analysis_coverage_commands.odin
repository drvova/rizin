// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which show the parts of a section with and without functions, and where functions
// can start.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file")
DEFAULT_GAP_SIZE :: 16

@(private = "file")
FUNCTION_START :: 'F'
@(private = "file")
FUNCTION_BYTE :: '='

// The section which contains the current address.
@(private = "file")
current_section :: proc "contextless" (core: ^Core) -> (addr, size: u64) {
	size = util.rz_num_get(core.num, "$SS")
	addr = util.rz_num_get(core.num, "$S")
	return
}

// Returns a character for each byte of the section, 0 if it does not belong to a function which
// starts in the section. The caller frees the array.
@(private = "file")
map_functions :: proc "contextless" (core: ^Core, start, size: u64) -> []u8 {
	bytes := ([^]u8)(util.calloc(1, c.size_t(size)))
	if bytes == nil {
		return nil
	}
	functions := bytes[:size]
	list := arch.rz_analysis_function_list(core.analysis)
	for node := first_node(list); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		if function.addr < start || function.addr - start >= size {
			continue
		}
		for item in vector_pointers(function.bbs) {
			block := (^arch.Analysis_Block)(item)
			// A block can leave the section on both sides.
			skipped := start - block.addr if block.addr < start else 0
			offset := block.addr + skipped - start
			if skipped < block.size && offset < size {
				length := min(block.size - skipped, size - offset)
				util.memset(&functions[offset], FUNCTION_BYTE, c.size_t(length))
			}
			functions[function.addr - start] = FUNCTION_START
		}
	}
	return functions
}

// Prints a character for each byte of the section.
@(export)
rz_analysis_functions_map_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	is_colored := i32(config.rz_config_get_i(core.config, "scr.color")) != 0
	columns := u64(max(i32(config.rz_config_get_i(core.config, "hex.cols")) * 4, 1))
	start, size := current_section(core)
	if size < 1 {
		return .Wrong_Args
	}
	functions := map_functions(core, start, size)
	if functions == nil {
		return .Error
	}
	defer util.free(raw_data(functions))

	assigned := u64(0)
	for value, index in functions {
		if u64(index) % columns == 0 {
			cons.rz_cons_printf(core.cons, "\n0x%08llx  ", start + u64(index))
		}
		if value == 0 {
			cons.rz_cons_strcat(core.cons, ".")
			continue
		}
		assigned += 1
		if is_colored {
			cons.rz_cons_printf(
				core.cons,
				util.COLOR_GREEN + "%c" + util.COLOR_RESET_ALL,
				c.int(value),
			)
		} else {
			cons.rz_cons_printf(core.cons, "%c", c.int(value))
		}
	}
	cons.rz_cons_printf(
		core.cons,
		"\n%llu / %llu (%.2lf%%) bytes assigned to a function\n",
		assigned,
		size,
		100 * f64(f32(assigned)) / f64(size),
	)
	return .Ok
}

@(private = "file")
print_gap :: proc "contextless" (core: ^Core, addr, size: u64) {
	types := c.int(arch.FCN_TYPE_FCN | arch.FCN_TYPE_SYM)
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, types)
	if function != nil {
		cons.rz_cons_printf(core.cons, "0x%08llx  %6llu   %s\n", addr, size, function.name)
	} else {
		cons.rz_cons_printf(core.cons, "0x%08llx  %6llu\n", addr, size)
	}
}

// Prints the areas without functions, which have at least the size of the argument.
@(export)
rz_print_areas_no_functions_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	min_size := max(evaluate_argument(core, argc, argv, 1, DEFAULT_GAP_SIZE), 1)
	start, size := current_section(core)
	if size < 1 {
		log_failure("Invalid code size (size < 1)\n")
		return .Error
	}
	functions := map_functions(core, start, size)
	if functions == nil {
		log_failure("Cannot allocate bitmap buffer\n")
		return .Error
	}
	defer util.free(raw_data(functions))
	gap := u64(0)
	for index in 0 ..= size {
		if index < size && functions[index] == 0 {
			continue
		}
		if index - gap >= min_size {
			print_gap(core, start + gap, index - gap)
		}
		gap = index + 1
	}
	return .Ok
}

@(private = "file")
MAX_SEARCH_SIZE :: 0xffffff

// The code is read in blocks. An instruction starts before the limit, so that it is complete.
@(private = "file")
SEARCH_BLOCK_SIZE :: 4096
@(private = "file")
SEARCH_BLOCK_LIMIT :: 4000

// Returns the whole map around the current address if it is executable, else the rest of the file.
@(private = "file")
area_with_traps :: proc "contextless" (core: ^Core, file_size: u64) -> (addr, size: u64, ok: bool) {
	addr = core.offset
	region := io.rz_io_map_get(core.io, addr)
	if region != nil && region.perm & io.PERM_X != 0 {
		addr = region.interval.addr
		if region.interval.size <= file_size {
			return addr, region.interval.size, true
		}
		if file_size <= region.delta {
			log_failure("aaT: binary size is smaller than map delta\n")
			return
		}
		return addr, file_size - region.delta, true
	}
	if region != nil && region.interval.addr != region.delta {
		offset := addr - region.interval.addr + region.delta
		if file_size > offset {
			return addr, file_size - offset, true
		}
	}
	if file_size <= addr {
		log_failure("aaT: found an invalid range where binary size > current offset\n")
		return
	}
	return addr, file_size - addr, true
}

// Prints commands which create a function after each group of traps, and after several
// instructions without effect.
@(export)
rz_print_commands_after_traps_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	addr, size := core.offset, evaluate_argument(core, argc, argv, 1, 0)
	if size > MAX_SEARCH_SIZE {
		log_failure("number of bytes is too big (> 0xffffff)\n")
		return .Error
	}
	file := binary.rz_bin_cur(core.bin)
	if file == nil {
		return .Error
	}
	if size == 0 {
		ok: bool
		if addr, size, ok = area_with_traps(core, u64(file.size)); !ok {
			return .Error
		}
	}

	block: [SEARCH_BLOCK_SIZE]u8
	position := 0
	trap_count, nop_count := 0, 0
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for end := addr + size; addr < end; {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		if position > SEARCH_BLOCK_LIMIT {
			position = 0
		}
		if position == 0 {
			io.rz_io_read_at_mapped(core.io, addr, &block[0], len(block))
		}
		op: arch.Analysis_Op
		arch.rz_analysis_op_init(&op)
		defer arch.rz_analysis_op_fini(&op)
		bytes := block[position:]
		length := arch.rz_analysis_op(
			core.analysis,
			&op,
			addr,
			raw_data(bytes),
			u64(len(bytes)),
			arch.OP_MASK_BASIC,
		)
		if length <= 0 {
			addr += 1
			position += 1
			continue
		}
		switch op.type {
		case arch.OP_TYPE_TRAP:
			trap_count += 1
		case arch.OP_TYPE_NOP:
			nop_count += 1
		case:
			if nop_count > 1 {
				cons.rz_cons_printf(core.cons, "af @ 0x%08llx\n", addr)
				nop_count = 0
			}
			if trap_count > 0 {
				cons.rz_cons_printf(core.cons, "af @ 0x%08llx\n", addr)
				trap_count = 0
			}
		}
		addr += u64(max(op.size, 1))
		position += int(max(op.size, 1))
	}
	return .Ok
}
