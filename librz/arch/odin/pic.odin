// SPDX-FileCopyrightText: 2015-2018 oddcoder <ahmedsoliman@oddcoder.com>
// SPDX-FileCopyrightText: 2015-2018 thestr4ng3r <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2018 courk <courk@courk.cc>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Microchip PIC with 8 bits. The families have different
// instruction sets, the name of the cpu selects one.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Family :: enum u8 {
	Unknown,
	Baseline,
	Midrange,
	Highend,
}

@(private = "file")
Cpu_Description :: struct {
	name:        cstring,
	description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// nil is not a constant.
@(private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"baseline", "Baseline 12-bit instruction set microcontrollers: PIC10Fxxx, PIC12Fxxx, and PIC16Fxxx"},
	{"midrange", "Mid-Range 14-bit instruction set microcontrollers: PIC10Fxxx, PIC12Fxxx, and PIC16Fxxx"},
	{"highend", "High-End 16-bit instruction set microcontrollers: PIC18Fxxxx, PIC18FxxJxx, and PIC18FxxKxx"},
	{"pic18", "alias for highend"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(private = "file")
family_of :: proc "contextless" (cpu: cstring) -> Family {
	if util.str_is_empty(cpu) {
		return .Unknown
	}
	switch cpu {
	case "baseline":
		return .Baseline
	case "midrange":
		return .Midrange
	case "highend", "pic18":
		return .Highend
	}
	return .Unknown
}

// The analysis works without a cpu too, unlike the disassembler.
@(private = "file")
analysis_family :: proc "contextless" (analysis: ^Analysis) -> Family {
	return .Highend if util.str_is_empty(analysis.cpu) else family_of(analysis.cpu)
}

@(private = "file")
decode_midrange :: proc "contextless" (
	family: Family,
	data: []u8,
	address: u64,
) -> (
	instruction: Pic_Midrange_Instruction,
	ok: bool,
) {
	if family == .Baseline {
		return pic_baseline_decode(data, address)
	}
	return pic_midrange_decode(data, address)
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	bytes := data[:max(length, 0)]
	switch family := family_of(a.cpu); family {
	case .Unknown:
		return -1
	case .Baseline, .Midrange:
		instruction, ok := decode_midrange(family, bytes, a.pc)
		if !ok {
			rz_asm_op_set_asm(op, "invalid")
			op.size = 1
			return op.size
		}
		pic_midrange_print(&op.buf_asm, &instruction)
		op.size = PIC_MIDRANGE_SIZE
	case .Highend:
		instruction, ok := pic_highend_decode(bytes, a.pc)
		if !ok {
			rz_asm_op_set_asm(op, "invalid")
			op.size = PIC_HIGHEND_MIN_SIZE
			return -1
		}
		pic_highend_print(&op.buf_asm, &instruction)
		op.size = c.int(instruction.size)
	}
	return op.size
}

@(private = "file")
analyze :: proc "c" (
	analysis: ^Analysis,
	op: ^Analysis_Op,
	address: u64,
	data: [^]u8,
	length: c.int,
	mask: c.uint,
) -> c.int {
	bytes := data[:max(length, 0)]
	switch family := analysis_family(analysis); family {
	case .Unknown:
		return -1
	case .Baseline, .Midrange:
		if data == nil || length < PIC_MIDRANGE_SIZE {
			op.type = OP_TYPE_ILL
			return -1
		}
		instruction := decode_midrange(family, bytes, address) or_break
		return pic_midrange_analyze(analysis, op, &instruction, mask)
	case .Highend:
		return pic_highend_analyze(op, bytes, address, mask)
	}
	return -1
}

@(private = "file")
get_register_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	switch analysis_family(analysis) {
	case .Unknown:
		return nil
	case .Baseline, .Midrange:
		return util.rz_str_dup(PIC_MIDRANGE_REGISTER_PROFILE)
	case .Highend:
		return util.rz_str_dup(PIC_HIGHEND_REGISTER_PROFILE)
	}
	return nil
}

@(private = "file")
il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	switch analysis_family(analysis) {
	case .Unknown:
		return nil
	case .Baseline:
		return pic_midrange_il_config(true)
	case .Midrange:
		return pic_midrange_il_config(false)
	case .Highend:
		return pic_highend_il_config()
	}
	return nil
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	family := analysis_family(analysis)
	if family == .Unknown {
		return -1
	}
	is_highend := family == .Highend
	#partial switch query {
	case .Min_Op_Size:
		return 2
	case .Max_Op_Size:
		return 4 if is_highend else 2
	case .Text_Align:
		return 2 if is_highend else 1
	case .Data_Align:
		return 4 if is_highend else 1
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	user^ = util.calloc(1, size_of(Pic_State))
	return user^ != nil
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	util.free(user)
	return true
}

@(export)
rz_asm_plugin_pic: Asm_Plugin = {
	name         = "pic",
	arch         = "pic",
	cpus         = "baseline,midrange,highend,pic18",
	bits         = 16 | 32,
	license      = "LGPL3",
	desc         = "Microchip PIC disassembler",
	disassemble  = disassemble,
	get_cpu_desc = describe_cpus,
}

@(export)
rz_analysis_plugin_pic: Analysis_Plugin = {
	name            = "pic",
	desc            = "PIC analysis plugin",
	license         = "LGPL3",
	arch            = "pic",
	bits            = 16 | 32,
	esil            = 1,
	op              = analyze,
	init            = init,
	fini            = fini,
	il_config       = il_config,
	get_reg_profile = get_register_profile,
	archinfo        = arch_info,
}
