// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The commands afb: the basic blocks of a function.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(export)
rz_analysis_function_blocks_list_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	rz_core_analysis_bbs_info_print(core, function, state)
	return .Ok
}

@(export)
rz_analysis_function_blocks_del_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		log_failure("core: Cannot find basic block\n")
		return .Error
	}
	arch.rz_analysis_function_remove_block((^arch.Analysis_Function)(list_first(block.fcns)), block)
	return .Ok
}

@(export)
rz_analysis_function_blocks_del_all_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	for blocks := vector_pointers(function.bbs); len(blocks) > 0; blocks = vector_pointers(function.bbs) {
		arch.rz_analysis_function_remove_block(function, (^arch.Analysis_Block)(blocks[0]))
	}
	return .Ok
}

// Returns the first block which contains the address, which is the value of the text.
@(private = "file")
block_of_argument :: proc "contextless" (
	core: ^Core,
	text: cstring,
	addr: u64,
) -> ^arch.Analysis_Block {
	blocks := arch.rz_analysis_get_blocks_in(core.analysis, addr)
	block := (^arch.Analysis_Block)(list_first(blocks))
	util.rz_list_free(blocks)
	if block == nil {
		log_failure("No basic block exists at '%s' (0x%llx)\n", text, addr)
	}
	return block
}

@(export)
rz_analysis_function_blocks_edge_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	switch_addr, case_addr := evaluate(core, argv[1]), evaluate(core, argv[2])
	block := block_of_argument(core, argv[1], switch_addr)
	if block == nil {
		return .Error
	}
	arch.rz_analysis_block_add_switch_case(block, switch_addr, 0, case_addr)
	return .Ok
}

@(export)
rz_analysis_function_blocks_switch_type_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	block := block_of_argument(core, argv[1], evaluate(core, argv[1]))
	if block == nil {
		return .Error
	}
	if block.switch_op == nil {
		log_failure("Block does not have a switch case\n")
		return .Invalid
	}
	typedb := arch.rz_analysis_get_type_db(core.analysis)
	type := types.rz_type_db_get_enum(typedb, argv[2])
	if type == nil {
		log_failure("Enum '%s' does not exist\n", argv[2])
		return .Invalid
	}
	types.rz_type_free(block.switch_op.enum_type)
	block.switch_op.enum_type = types.rz_type_identifier_of_base_type(typedb, type, true)
	return .Ok
}

@(export)
rz_analysis_function_returns_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	rz_core_analysis_fcn_returns(core, function, state)
	return .Ok
}

@(export)
rz_analysis_function_blocks_asciiart_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function := current_function(core)
	if function == nil {
		return .Error
	}
	rz_core_analysis_bbs_asciiart(core, function)
	return .Ok
}

@(export)
rz_analysis_function_blocks_info_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		log_failure("core: No basic block at 0x%llx\n", core.offset)
		return .Error
	}
	rz_core_analysis_bb_info_print(core, block, core.offset, state)
	return .Ok
}

// Arguments: the function, the address and the size of the block, and optionally where it continues.
@(export)
rz_analysis_function_blocks_add_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	function_addr := evaluate(core, argv[1])
	addr := evaluate(core, argv[2])
	size := evaluate(core, argv[3])
	jump := evaluate_argument(core, argc, argv, 4, max(u64))
	fail := evaluate_argument(core, argc, argv, 5, max(u64))
	function := arch.rz_analysis_get_function_at(core.analysis, function_addr)
	if function == nil {
		log_failure("core: Cannot find function at 0x%llx\n", function_addr)
		return .Error
	}
	if !arch.rz_analysis_fcn_add_bb(core.analysis, function, addr, size, jump, fail) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: Cannot add basic block at 0x%llx to fcn at 0x%llx\n",
			addr,
			function_addr,
		)
		return .Error
	}
	return .Ok
}

@(export)
rz_analysis_function_blocks_color_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	addr := evaluate(core, argv[1])
	color := u32(evaluate(core, argv[2]))
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, addr)
	if block == nil {
		log_failure("core: No basic block at 0x%08llx\n", addr)
		return .Error
	}
	block.colorize = color
	return .Ok
}

// Hints the bits for the blocks of the function and the default behind each of them.
@(export)
rz_analysis_function_setbits_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
) -> Command_Status {
	bits := libc.atoi(argv[1])
	default_bits := arch.rz_asm_get_bits(core.rasm)
	function := current_function(core)
	if function == nil {
		return .Error
	}
	for item in vector_pointers(function.bbs) {
		block := (^arch.Analysis_Block)(item)
		arch.rz_analysis_hint_set_bits(core.analysis, block.addr, bits)
		arch.rz_analysis_hint_set_bits(core.analysis, block.addr + block.size, default_bits)
	}
	function.bits = bits
	return .Ok
}
