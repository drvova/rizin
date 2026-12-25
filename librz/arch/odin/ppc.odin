// SPDX-FileCopyrightText: 2014-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2020 eagleoflqj <liumeo@pku.edu.cn>
// SPDX-License-Identifier: LGPL-3.0-only

// The PowerPC: the disassembler on top of Capstone and of the decoders for the
// variable length encoding and the paired singles, and the assembler which calls
// binutils.
package rz_arch

import "core:c"
import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

// An operand of the decoders which are not part of Capstone.
Ppc_Operand :: struct {
	kind:  enum u8 {
		Register,
		Float,
		// A field or a bit of CR
		Condition,
		Immediate,
		// The distance from the instruction to the target of a branch
		Distance,
		// value is the displacement
		Memory,
	},
	value: u32,
	// The number of the register
	base:  u32,
}

Ppc_Operands :: struct {
	items: [5]Ppc_Operand,
	count: int,
}

ppc_set_operand :: #force_inline proc "contextless" (operands: ^Ppc_Operands, operand: Ppc_Operand) {
	operands.items[operands.count] = operand
	operands.count += 1
}

ppc_set_operands :: #force_inline proc "contextless" (operands: ^Ppc_Operands, items: ..Ppc_Operand) {
	for item in items {
		ppc_set_operand(operands, item)
	}
}

@(private = "file")
print_instruction :: proc "contextless" (
	text: ^util.String_Buffer,
	name: cstring,
	operands: ^Ppc_Operands,
	address: u32,
) {
	util.rz_strbuf_set(text, name)
	for operand in operands.items[:operands.count] {
		switch operand.kind {
		case .Register:
			util.rz_strbuf_appendf(text, " r%u", operand.value)
		case .Float:
			util.rz_strbuf_appendf(text, " fr%u", operand.value)
		case .Condition:
			util.rz_strbuf_appendf(text, " cr%u", operand.value)
		case .Immediate:
			util.rz_strbuf_appendf(text, " 0x%x", operand.value)
		case .Distance:
			util.rz_strbuf_appendf(text, " 0x%x", address + operand.value)
		case .Memory:
			util.rz_strbuf_appendf(text, " 0x%x(r%u)", operand.value, operand.base)
		}
	}
}

ppc_is_vle :: proc "contextless" (cpu: cstring) -> bool {
	return cpu != nil && util.rz_str_startswith(cpu, "vle")
}

// Returns the mode of Capstone for the settings.
ppc_capstone_mode :: proc "contextless" (bits: c.int, big_endian: bool, cpu: cstring) -> cs.cs_mode {
	mode: cs.cs_mode = cs.CS_MODE_BIG_ENDIAN if big_endian else cs.CS_MODE_LITTLE_ENDIAN
	switch bits {
	case 32:
		mode |= cs.CS_MODE_32
	case 64:
		mode |= cs.CS_MODE_64
	}
	if cpu != nil && cpu == "qpx" {
		mode |= cs.CS_MODE_QPX
	}
	return mode
}

// Returns whether the instruction is one of the extension which the cpu selects.
@(private = "file")
disassemble_extension :: proc "contextless" (a: ^Asm, op: ^Asm_Op, code: []u8) -> bool {
	if ppc_is_vle(a.cpu) {
		instruction, ok := ppc_vle_decode(code)
		if ok {
			op.size = c.int(instruction.size)
			print_instruction(&op.buf_asm, instruction.name, &instruction.operands, u32(a.pc))
		}
		return ok
	}
	data := endian.get_u32(code, .Big) or_return
	name, operands, ok := ppc_paired_single_decode(data)
	if ok {
		op.size = 4
		print_instruction(&op.buf_asm, name, &operands, u32(a.pc))
	}
	return ok
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := cast(^Capstone)a.plugin_data
	if ppc_is_vle(a.cpu) || a.cpu != nil && util.rz_str_startswith(a.cpu, "ps") {
		// The extensions are only big endian
		if a.big_endian == 0 {
			return -1
		}
		if disassemble_extension(a, op, data[:max(length, 0)]) {
			return op.size
		}
	}
	mode := ppc_capstone_mode(a.bits, a.big_endian != 0, a.cpu)
	if !capstone_open(state, cs.CS_ARCH_PPC, mode, false) {
		return -1
	}
	op.size = 4
	instruction := capstone_disassemble_one(state, data, length, a.pc)
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		return op.size
	}
	capstone_print(&op.buf_asm, instruction)
	cs.cs_free(instruction, 1)
	return op.size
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
	{"ppc", "Generic PowerPC CPU"},
	{"vle", "PowerPC with Variable Length Encoding extension"},
	{"ps", "PowerPC with Paired Single SIMD extension"},
	{"qpx", "PowerPC with Quad Processing eXtensions"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

// tw 31, r0, r0
@(private = "file")
TRAP :: u32(0x7fe00008)

@(private = "file")
sw_breakpoint :: proc "c" (a: ^Asm, address: u64, original, breakpoint: ^Asm_Op) -> c.bool {
	bytes: [4]u8
	endian.put_u32(bytes[:], .Big if a.big_endian != 0 else .Little, TRAP)
	rz_asm_op_set_buf(breakpoint, raw_data(bytes[:]), len(bytes))
	return true
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, instructions: cstring) -> c.int {
	options: [64]u8
	endianness: cstring = "-be" if a.big_endian != 0 else "-le"
	util.snprintf(raw_data(options[:]), len(options), "-mregnames -a%d %s", a.bits, endianness)
	// There is no default, because Odin does not run on a PowerPC, where "as" is the right one.
	return binutils_assemble(a, op, instructions, "", "RZ_PPC_AS", "", cstring(raw_data(options[:])))
}

@(export)
rz_asm_plugin_ppc_cs: Asm_Plugin = {
	name          = "ppc",
	desc          = "PowerPC Capstone-based disassembler",
	license       = "BSD",
	author        = "pancake",
	arch          = "ppc",
	cpus          = "ppc,vle,ps,qpx",
	bits          = 32 | 64,
	endian        = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	init          = capstone_init,
	fini          = capstone_fini,
	disassemble   = disassemble,
	mnemonics     = capstone_mnemonics,
	get_cpu_desc  = describe_cpus,
	sw_breakpoint = sw_breakpoint,
}

@(export)
rz_asm_plugin_ppc_as: Asm_Plugin = {
	name     = "ppc.as",
	desc     = "as PPC Assembler (use RZ_PPC_AS environment)",
	arch     = "ppc",
	author   = "eagleoflqj",
	license  = "LGPL3",
	bits     = 32 | 64,
	endian   = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	assemble = assemble,
}
