// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands ad: what data at an address means.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Arguments: the number of words, the depth and the size of a word, all optional.
@(export)
rz_analysis_data_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	count := u32(evaluate_argument(core, argc, argv, 1, u64(2 + core.blocksize / 4)))
	if i32(count) < 1 {
		log_failure("Count could not be negative or zero\n")
		return .Error
	}
	depth := u32(evaluate_argument(core, argc, argv, 2, 1))
	if i32(depth) < 1 {
		log_failure("Depth could not be negative or zero\n")
		return .Error
	}
	word_size := u32(evaluate_argument(core, argc, argv, 3, 0))
	rz_core_analysis_data_print(core, core.offset, count, depth, word_size, state)
	return .Ok
}

@(private = "file")
print_data_mark :: proc "contextless" (console: ^cons.Cons, addr, size: u64) {
	cons.rz_cons_printf(console, "Cd %llu @ 0x%08llx\n", size, addr)
}

// Prints commands which mark the bytes between the blocks of the function as data.
@(export)
rz_analysis_data_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_ANY)
	if function == nil {
		log_failure("Function not found at the 0x%08llx offset\n", core.offset)
		return .Error
	}
	size := u64(u32(arch.rz_analysis_function_size_from_entry(function)))
	// 1 for each byte in a block. All bytes are data if there is no memory.
	covered := ([^]u8)(util.calloc(1, c.size_t(size)))
	defer util.free(covered)
	if covered != nil {
		for item in vector_pointers(function.bbs) {
			block := (^arch.Analysis_Block)(item)
			from := block.addr - function.addr
			if block.addr >= function.addr && from < size {
				util.memset(covered[from:], 1, c.size_t(min(block.size, size - from)))
			}
		}
	}
	gap := u64(0)
	for offset in 0 ..< size {
		if covered != nil && covered[offset] != 0 {
			if gap < offset {
				print_data_mark(core.cons, function.addr + gap, offset - gap)
			}
			gap = offset + 1
		}
	}
	if gap < size {
		print_data_mark(core.cons, function.addr + gap, size - gap)
	}
	return .Ok
}

@(private = "file")
compare_functions :: proc "c" (a, b, user: rawptr) -> c.int {
	return compare_addresses((^arch.Analysis_Function)(a).addr, (^arch.Analysis_Function)(b).addr)
}

// Prints commands which mark the words between the functions as data.
@(export)
rz_analysis_data_function_gaps_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	// Registers can be smaller than a byte.
	word_size := max(arch.rz_asm_get_bits(core.rasm) / 8, 1)
	functions := arch.rz_analysis_function_list(core.analysis)
	util.rz_list_sort(functions, compare_functions, nil)
	end := max(u64)
	for node := first_node(functions); node != nil; node = node.next {
		function := (^arch.Analysis_Function)(node.val)
		size := c.int(u32(function.addr - end))
		if end != max(u64) && size > 0 {
			offset := c.int(0)
			for ; offset + word_size < size; offset += word_size {
				print_data_mark(core.cons, end + u64(offset), u64(word_size))
			}
			print_data_mark(core.cons, end + u64(offset), u64(size - offset))
		}
		end = function.addr + arch.rz_analysis_function_size_from_entry(function)
	}
	return .Ok
}

@(export)
rz_analysis_data_kind_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	kind: cstring
	size := c.size_t(core.blocksize)
	switch arch.rz_analysis_data_kind(core.analysis, core.offset, core.block, size) {
	case .Invalid:
		kind = "invalid"
	case .Code:
		kind = "code"
	case .String:
		kind = "text"
	case .Data:
		kind = "data"
	case .Unknown:
		kind = "unknown"
	}
	if state.mode == .Json {
		util.pj_o(state.d.pj)
		util.pj_kn(state.d.pj, "offset", core.offset)
		util.pj_ks(state.d.pj, "kind", kind)
		util.pj_end(state.d.pj)
	} else {
		cons.rz_cons_println(core.cons, kind)
	}
	return .Ok
}

// Prints commands which mark the pointers of the block into the range of the arguments.
@(export)
rz_analysis_data_trampoline_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	lowest, highest := evaluate(core, argv[1]), evaluate(core, argv[2])
	// Registers can be smaller than a byte.
	step := max(int(i32(config.rz_config_get_i(core.config, "asm.bits"))) / 8, 1)
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.big_endian"))
	block := core.block[:core.blocksize]
	for offset := 0; offset + size_of(u32) <= len(block); offset += step {
		target := read_word(block[offset:][:size_of(u32)], is_big_endian)
		if target < lowest || target > highest {
			continue
		}
		addr := core.offset + u64(offset)
		cons.rz_cons_printf(core.cons, "f trampoline.%x @ 0x%llx\n", u32(target), addr)
		cons.rz_cons_printf(core.cons, "Cd %zu @ 0x%llx:%zu\n", step, addr, step)
	}
	return .Ok
}
