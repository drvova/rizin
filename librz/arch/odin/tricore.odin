// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Infineon TriCore.
package rz_arch

import "core:c"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// The longest instructions have 4 bytes.
@(private = "file")
SHORTEST_INSTRUCTION :: 2

@(private = "file")
LONGEST_INSTRUCTION :: 4

// Returns the architecture version of a CPU. It is 1.6.2 for unknown names.
@(private = "file")
mode_of_cpu :: proc "contextless" (cpu: cstring) -> cs.cs_mode {
	if util.str_is_empty(cpu) {
		return cs.CS_MODE_TRICORE_162
	}
	switch cpu {
	case "rider-a":
		return cs.CS_MODE_TRICORE_110
	case "rider-b":
		return cs.CS_MODE_TRICORE_120
	case "rider-d":
		return cs.CS_MODE_TRICORE_131
	}
	return cs.CS_MODE_TRICORE_162
}

// Makes sure that the disassembler is open for the CPU.
@(private = "file")
open_for_cpu :: proc "contextless" (state: ^Capstone, cpu: cstring, detail: bool) -> bool {
	return capstone_open_or_log(state, cs.CS_ARCH_TRICORE, mode_of_cpu(cpu), detail)
}

@(rodata, private = "file")
TOKEN_PATTERNS := [?]Capstone_Token_Pattern {
	{.Meta, "(\\[|\\]|-)"},
	{.Meta, "(\\+[rc]?)"},
	{.Number, "(0x[[:digit:]abcdef]+)"},
	// The word boundaries keep "lcx" in "stlcx" a part of the mnemonic, the suffix
	// selects half words like in "d5ul".
	{.Register, "\\b([adep][[:digit:]]{1,2}(ll|lu|ul|uu|l|u)?|sp|psw|pcxi|pc|fcx|lcx|isp|icr|pipn|biv|btv)\\b"},
	{.Mnemonic, "([[:alpha:]]+[[:alnum:]\\.]*[[:alnum:]]+)|([[:alpha:]]+)"},
	{.Separator, "([[:blank:]]+)|([,;#\\(\\)\\{\\}:])"},
	{.Number, "([[:digit:]]+)"},
}

@(private = "file")
initialize :: proc "c" (user: ^rawptr) -> c.bool {
	return capstone_tokenizer_init(user, TOKEN_PATTERNS[:])
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if data == nil || length < SHORTEST_INSTRUCTION || a.plugin_data == nil {
		return -1
	}
	state := (^Capstone_Tokenizer)(a.plugin_data)
	// An empty text disables the details of Capstone, nil does not.
	detail := a.features == nil || !util.str_is_empty(a.features)
	if !open_for_cpu(state, a.cpu, detail) {
		return -1
	}
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	capstone_print(&op.buf_asm, instruction)
	op.asm_toks = rz_asm_tokenize_asm_regex(&op.buf_asm, state.patterns)
	return op.size
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	addr: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	if analysis == nil || op == nil || data == nil || length <= 0 {
		return 0
	}
	if analysis.big_endian != 0 {
		return -1
	}
	state := (^Capstone)(analysis.plugin_data)
	if !open_for_cpu(state, rz_analysis_get_cpu(analysis), true) {
		return -1
	}
	instruction := capstone_disassemble_one(state, data, length, addr)
	if instruction == nil {
		op.size = SHORTEST_INSTRUCTION
		op.type = OP_TYPE_ILL
		if mask & OP_MASK_DISASM != 0 {
			op.mnemonic = util.rz_str_dup("invalid")
		}
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	if mask & OP_MASK_DISASM != 0 {
		op.mnemonic = capstone_new_text(instruction)
	}
	op.size = c.int(instruction.size)
	op.id = c.int(instruction.id)
	op.addr = instruction.address
	tricore_analyze_type(state.handle, instruction, op)
	if mask & OP_MASK_OPEX != 0 {
		op.opex = tricore_operands_data(state.handle, instruction)
	}
	if mask & OP_MASK_VAL != 0 {
		tricore_fill_values(state.handle, instruction, analysis.reg, op)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = tricore_lift(instruction, state.mode)
	}
	return op.size
}

@(private = "file")
get_architecture_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size:
		return SHORTEST_INSTRUCTION
	case .Max_Op_Size:
		return LONGEST_INSTRUCTION
	}
	return -1
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(TRICORE_REGISTER_PROFILE)
}

@(private = "file")
Cpu_Description :: struct {
	name:        cstring,
	description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description{{"tricore", "Generic TriCore CPU family by Infineon"}, {}}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(export)
rz_asm_plugin_tricore_cs: Asm_Plugin = {
	name         = "tricore",
	arch         = "tricore",
	cpus         = "tricore",
	author       = "billow",
	license      = "BSD",
	bits         = 32,
	endian       = SYSTEM_ENDIAN_LITTLE,
	desc         = "Siemens TriCore Capstone-based disassembler",
	disassemble  = disassemble,
	init         = initialize,
	fini         = capstone_tokenizer_fini,
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_tricore_cs: Analysis_Plugin = {
	name            = "tricore",
	desc            = "Capstone TRICORE analysis plugin",
	author          = "billow",
	license         = "LGPL3",
	arch            = "tricore",
	bits            = 32,
	get_reg_profile = get_register_profile,
	archinfo        = get_architecture_info,
	op              = analyze,
	il_config       = tricore_il_config,
	init            = capstone_init,
	fini            = capstone_fini,
}
