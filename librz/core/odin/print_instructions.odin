// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints instructions without their addresses.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// disasm.c
	rz_core_print_disasm_all :: proc(core: ^Core, addr: u64, length, count: c.int) -> c.int ---
}

@(private = "file")
function_in :: proc "contextless" (core: ^Core, addr: u64) -> ^arch.Analysis_Function {
	return arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_FCN | arch.FCN_TYPE_SYM)
}

// The number in the first argument, which is not optional. Reports if there is none.
@(private = "file")
nonzero_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (number: u64, ok: bool) {
	if argc <= 1 {
		report_error("Invalid arguments\n")
		return
	}
	number = util.rz_num_math_ut64(core.num, argv[1])
	if number == 0 {
		report_error("The argument cannot be zero\n")
		return
	}
	return number, true
}

@(export)
rz_print_instructions_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length, is_valid := nonzero_argument(core, argc, argv)
	if !is_valid {
		return .Error
	}
	rz_core_print_disasm_instructions(core, c.int(length), 0)
	return .Ok
}

@(export)
rz_print_instructions_function_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := function_in(core, core.offset)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", core.offset)
		return .Error
	}
	size := arch.rz_analysis_function_linear_size(function)
	if size == 0 {
		report_error("The function size is zero\n")
		return .Error
	}
	rz_core_print_disasm_instructions(core, c.int(size), 0)
	return .Ok
}

@(export)
rz_print_instr_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count, is_valid := nonzero_argument(core, argc, argv)
	if !is_valid {
		return .Error
	}
	rz_core_print_disasm_instructions(core, 0, c.int(count))
	return .Ok
}

@(export)
rz_print_instr_opcodes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count := length_argument(core, argc, argv)
	if count == 0 {
		return .Error
	}
	if u64(count) > u64(core.blocksize_max) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot print more than %u instructions\n",
			core.blocksize_max,
		)
		return .Error
	}
	rz_core_print_disasm_all(core, core.offset, c.int(count), c.int(count))
	return .Ok
}

@(export)
rz_print_instr_block_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
	if block == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find function at 0x%08llx\n", core.offset)
		core.num.value = 0
		return .Error
	}
	rz_core_print_disasm_instructions(core, c.int(block.size - (core.offset - block.addr)), 0)
	return .Ok
}

@(export)
rz_print_instr_esil_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	count := length_argument(core, argc, argv)
	if count == 0 {
		return .Error
	}
	rz_core_disasm_pdi(core, c.int(count), 0, 'e')
	return .Ok
}

@(export)
rz_print_instr_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if state.mode == .Json {
		return rz_cmd_disassembly_function_handler(core, argc, argv, state)
	}
	function := function_in(core, core.offset)
	if function == nil {
		return .Error
	}
	previous := core.blocksize
	size := u32(arch.rz_analysis_function_linear_size(function))
	rz_core_block_size(core, size)
	rz_core_print_disasm_instructions(core, c.int(size), 0)
	rz_core_block_size(core, previous)
	return .Ok
}

// Adds a call with the name of the callee: of a relocation, or else of the function there.
@(private = "file")
add_call :: proc "contextless" (core: ^Core, xref: ^arch.Xref, pj: ^util.Pj) {
	address_text: [32]u8
	util.snprintf(raw_data(address_text[:]), len(address_text), "0x%08llx", xref.to)
	name := cstring(raw_data(address_text[:]))
	if callee := function_in(core, xref.to); callee != nil {
		name = callee.name
	}
	// There is no instruction if the callee is not mapped
	op := rz_core_analysis_op(core, xref.to, arch.OP_MASK_BASIC)
	defer arch.rz_analysis_op_free(op)
	if op != nil {
		reloc := rz_core_getreloc(core, xref.to, op.size)
		if reloc != nil && reloc.import_ != nil && reloc.import_.name != nil {
			name = reloc.import_.name
		} else if reloc != nil && reloc.symbol != nil && reloc.symbol.name != nil {
			name = reloc.symbol.name
		}
	}
	util.pj_o(pj)
	util.pj_ks(pj, "dest", text_or_empty(name))
	util.pj_kn(pj, "addr", xref.to)
	util.pj_kn(pj, "at", xref.from)
	util.pj_end(pj)
}

@(private = "file")
print_call :: proc "contextless" (core: ^Core, addr: u64, state: ^Command_Output) {
	previous := core.offset
	rz_core_seek(core, addr, true)
	print_disassembly(core, 1, 1, state, false)
	rz_core_seek(core, previous, true)
}

@(export)
rz_print_calls_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	function := function_in(core, core.offset)
	if function == nil {
		return .Error
	}
	calls := rz_core_analysis_fcn_get_calls(core, function)
	defer util.rz_list_free(calls)
	if list_is_empty(calls) {
		return .Ok
	}
	hold := config.rz_config_hold_new(core.config)
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(
		hold,
		cstring("asm.offset"),
		cstring("asm.comments"),
		cstring("asm.tabs"),
		cstring("asm.bytes"),
		cstring("emu.str"),
		cstring(nil),
	)
	config.rz_config_set_i(core.config, "asm.offset", 0)
	config.rz_config_set_i(core.config, "asm.comments", 0)
	config.rz_config_set_i(core.config, "asm.tabs", 0)
	config.rz_config_set_i(core.config, "asm.bytes", 0)
	config.rz_config_set_i(core.config, "emu.str", 0)
	node := calls.head
	for xref in next_list_value(&node, ^arch.Xref) {
		if state.mode == .Json {
			add_call(core, xref, state.d.pj)
		} else {
			print_call(core, xref.from, state)
		}
	}
	return .Ok
}

@(private = "file")
print_blocks_of_function :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	is_from_seek: bool,
) -> Command_Status {
	function := function_in(core, core.offset)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: Cannot find function at 0x%08llx\n", core.offset)
		core.num.value = 0
		return .Error
	}
	print_function_blocks(core, state, function, .Instructions, is_from_seek)
	return .Ok
}

@(export)
rz_print_instr_recursive_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_blocks_of_function(core, state, false)
}

@(export)
rz_print_instr_recursive_at_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_blocks_of_function(core, state, true)
}
