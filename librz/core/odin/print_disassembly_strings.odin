// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the strings, calls and comments of disassembled code.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c. The text is released with free().
	rz_core_print_disasm_strings :: proc(core: ^Core, mode: Disassembly_Strings_Mode, byte_count: u64, function: ^arch.Analysis_Function) -> [^]u8 ---
	rz_core_print_disasm_strings_json :: proc(core: ^Core, mode: Disassembly_Strings_Mode, byte_count: u64, function: ^arch.Analysis_Function, pj: ^util.Pj) -> c.bool ---
}

@(private = "file", rodata)
subjects := [Disassembly_Strings_Mode]cstring {
	.Bytes    = "bytes ",
	.Inst     = "",
	.Block    = "block ",
	.Function = "function ",
}

@(private = "file")
print_summary :: proc "contextless" (
	core: ^Core,
	mode: Disassembly_Strings_Mode,
	byte_count: u64,
	function: ^arch.Analysis_Function,
	state: ^Command_Output,
) -> Command_Status {
	status: Command_Status
	if state.mode == .Json {
		rz_cmd_state_output_array_start(state)
		is_ok := rz_core_print_disasm_strings_json(core, mode, byte_count, function, state.d.pj)
		rz_cmd_state_output_array_end(state)
		status = status_of(bool(is_ok))
	} else {
		status = print_owned_text(core, rz_core_print_disasm_strings(core, mode, byte_count, function))
	}
	if status != .Ok {
		util.rz_log(#procedure, #file, #line, .Error, nil, "failed summarize %s%llx\n", subjects[mode], core.offset)
	}
	return status
}

@(export)
rz_cmd_disassembly_function_summary_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_FCN | arch.FCN_TYPE_SYM)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "cannot find function at 0x%08llx\n", core.offset)
		return .Error
	}
	previous := core.blocksize
	real_size := u32(arch.rz_analysis_function_realsize(function))
	linear_size := u32(arch.rz_analysis_function_linear_size(function))
	rz_core_block_size(core, max(real_size, linear_size))
	defer rz_core_block_size(core, previous)
	return print_summary(core, .Inst, 0, function, state)
}

@(export)
rz_cmd_disassemble_summarize_n_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	if argc <= 1 {
		report_error("Invalid argument.\n")
		return .Error
	}
	byte_count := util.rz_num_math_ut64(core.num, argv[1])
	if byte_count > u64(core.blocksize_max) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot summarize more than %u bytes\n",
			core.blocksize_max,
		)
		return .Error
	}
	return print_summary(core, .Bytes, byte_count, nil, state)
}

@(export)
rz_cmd_disassemble_summarize_function_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_summary(core, .Function, 0, nil, state)
}

@(export)
rz_cmd_disassemble_summarize_block_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_summary(core, .Block, 0, nil, state)
}
