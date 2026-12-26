// SPDX-FileCopyrightText: 2013-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler for ARM, Thumb and AArch64. 16 bits are Thumb.
package rz_arch

import "core:c"
import "core:c/libc"
import "core:encoding/endian"
import cs "rz:arch/odin/capstone"
import types "rz:type/odin"
import util "rz:util/odin"

// A condition, which has the same code in all instruction sets.
Arm_Condition :: struct {
	name: cstring,
	// Leaves the condition on the stack.
	esil: cstring,
	type: types.Condition,
}

@(rodata, private = "file")
conditions := [?]Arm_Condition {
	cs.ARMCC_EQ = {"eq", "zf", .Eq},
	cs.ARMCC_NE = {"ne", "zf,!", .Ne},
	cs.ARMCC_HS = {"hs", "cf", .Hs},
	cs.ARMCC_LO = {"lo", "cf,!", .Lo},
	cs.ARMCC_MI = {"mi", "nf", .Mi},
	cs.ARMCC_PL = {"pl", "nf,!", .Pl},
	cs.ARMCC_VS = {"vs", "vf", .Vs},
	cs.ARMCC_VC = {"vc", "vf,!", .Vc},
	cs.ARMCC_HI = {"hi", "cf,zf,!,&", .Hi},
	cs.ARMCC_LS = {"ls", "cf,!,zf,|", .Ls},
	cs.ARMCC_GE = {"ge", "nf,vf,^,!", .Ge},
	cs.ARMCC_LT = {"lt", "nf,vf,^", .Lt},
	cs.ARMCC_GT = {"gt", "zf,!,nf,vf,^,!,&", .Gt},
	cs.ARMCC_LE = {"le", "zf,nf,vf,^,|", .Le},
}

// Without a condition, for example with the code ARMCC_AL, the texts are nil and the
// type is Al.
arm_condition :: proc "contextless" (code: u32) -> Arm_Condition {
	return conditions[code] if code < len(conditions) else {}
}

// An instruction of ARM or Thumb
Arm_Instruction :: struct {
	using raw: ^cs.cs_insn,
	using arm: ^cs.cs_arm,
	handle:    cs.csh,
}

// An instruction of AArch64
Arm64_Instruction :: struct {
	using raw:   ^cs.cs_insn,
	using arm64: ^cs.cs_aarch64,
	handle:      cs.csh,
}

@(rodata, private = "file")
no_operand := cs.cs_arm_op {
	vector_index = -1,
}

@(rodata, private = "file")
no_operand64 := cs.cs_aarch64_op {
	vector_index = -1,
}

// The operands which Capstone does not give have the type 0 (invalid), the
// register 0 and the value 0.
arm_operand :: #force_inline proc "contextless" (insn: ^Arm_Instruction, index: int) -> ^cs.cs_arm_op {
	return &insn.operands[index] if index >= 0 && index < int(insn.op_count) else &no_operand
}

arm64_operand :: #force_inline proc "contextless" (insn: ^Arm64_Instruction, index: int) -> ^cs.cs_aarch64_op {
	return &insn.operands[index] if index >= 0 && index < int(insn.op_count) else &no_operand64
}

// The register with the distance of a shift instruction, of which Capstone makes a
// shift of the register before it. Returns 0 if the distance is no register.
arm64_distance_register :: proc "contextless" (insn: ^Arm64_Instruction) -> cs.aarch64_reg {
	shift := arm64_operand(insn, 1).shift
	switch shift.type {
	case cs.AARCH64_SFT_LSL_REG, cs.AARCH64_SFT_LSR_REG, cs.AARCH64_SFT_ASR_REG, cs.AARCH64_SFT_ROR_REG:
		return cs.aarch64_reg(shift.value)
	}
	return arm64_register(insn, 2) if arm64_is_register(insn, 2) else cs.AARCH64_REG_INVALID
}

arm_is_register :: #force_inline proc "contextless" (insn: ^Arm_Instruction, index: int) -> bool {
	return arm_operand(insn, index).type == cs.ARM_OP_REG
}

arm64_is_register :: #force_inline proc "contextless" (insn: ^Arm64_Instruction, index: int) -> bool {
	return arm64_operand(insn, index).type == cs.AARCH64_OP_REG
}

arm_is_memory :: #force_inline proc "contextless" (insn: ^Arm_Instruction, index: int) -> bool {
	return arm_operand(insn, index).type == cs.ARM_OP_MEM
}

arm64_is_memory :: #force_inline proc "contextless" (insn: ^Arm64_Instruction, index: int) -> bool {
	return arm64_operand(insn, index).type == cs.AARCH64_OP_MEM
}

arm_is_immediate :: #force_inline proc "contextless" (insn: ^Arm_Instruction, index: int) -> bool {
	type := arm_operand(insn, index).type
	return type == cs.ARM_OP_IMM || type == cs.ARM_OP_FP
}

arm64_is_immediate :: #force_inline proc "contextless" (insn: ^Arm64_Instruction, index: int) -> bool {
	return arm64_operand(insn, index).type == cs.AARCH64_OP_IMM
}

arm_register :: #force_inline proc "contextless" (insn: ^Arm_Instruction, index: int) -> cs.arm_reg {
	return cs.arm_reg(arm_operand(insn, index).reg)
}

arm64_register :: #force_inline proc "contextless" (insn: ^Arm64_Instruction, index: int) -> cs.aarch64_reg {
	return arm64_operand(insn, index).reg
}

arm_immediate :: #force_inline proc "contextless" (insn: ^Arm_Instruction, index: int) -> u32 {
	return u32(arm_operand(insn, index).imm)
}

arm64_immediate :: #force_inline proc "contextless" (insn: ^Arm64_Instruction, index: int) -> i64 {
	return arm64_operand(insn, index).imm
}

// The displacement of a memory operand with its sign
arm_displacement :: #force_inline proc "contextless" (operand: ^cs.cs_arm_op) -> i32 {
	return -operand.mem.disp if operand.subtracted else operand.mem.disp
}

arm64_is_post_indexed :: #force_inline proc "contextless" (insn: ^Arm64_Instruction) -> bool {
	return insn.post_index && insn.detail.writeback
}

arm64_is_pre_indexed :: #force_inline proc "contextless" (insn: ^Arm64_Instruction) -> bool {
	return !insn.post_index && insn.detail.writeback
}

arm_is_mclass :: proc "contextless" (cpu: cstring) -> bool {
	return cpu != nil && (libc.strstr(cpu, "cortexm") != nil || libc.strstr(cpu, "cortex-m") != nil)
}

// The architecture and the mode of Capstone. The features can be nil.
arm_mode :: proc "contextless" (
	bits: c.int,
	is_big_endian: bool,
	cpu, features: cstring,
) -> (
	arch: cs.cs_arch,
	mode: cs.cs_mode,
) {
	mode = cs.CS_MODE_THUMB if bits == 16 else cs.CS_MODE_ARM
	if is_big_endian {
		mode |= cs.CS_MODE_BIG_ENDIAN
	}
	if arm_is_mclass(cpu) {
		mode |= cs.CS_MODE_MCLASS
	}
	if bits == 64 {
		return cs.CS_ARCH_AARCH64, mode
	}
	for text in ([2]cstring{cpu, features}) {
		if text != nil && libc.strstr(text, "v8") != nil {
			mode |= cs.CS_MODE_V8
		}
	}
	return cs.CS_ARCH_ARM, mode
}

@(private = "file")
State :: struct {
	using capstone: Capstone,
	it:             Arm_It_State,
	bits:           c.int,
	syntax:         c.int,
}

// Opens the handle for the current settings, unless it is open already.
@(private = "file")
open :: proc "contextless" (a: ^Asm) -> bool {
	state := (^State)(a.plugin_data)
	arch, mode := arm_mode(a.bits, a.big_endian != 0, a.cpu, a.features)
	if state.handle != 0 && (state.bits != a.bits || state.syntax != a.syntax) {
		// Options of the syntax can be added to a handle, but not removed.
		cs.cs_close(&state.handle)
		state.handle = 0
	}
	is_open := state.handle != 0 && state.mode == mode
	if !capstone_open(state, arch, mode, true) {
		return false
	}
	if !is_open {
		state.bits = a.bits
		state.syntax = a.syntax
		has_register_names := Asm_Syntax(a.syntax) != .Regnum
		cs.cs_option(
			state.handle,
			cs.CS_OPT_SYNTAX,
			cs.CS_OPT_SYNTAX_DEFAULT if has_register_names else cs.CS_OPT_SYNTAX_NOREGNAME,
		)
		cs.cs_option(state.handle, cs.CS_OPT_SYNTAX, cs.CS_OPT_SYNTAX_CS_REG_ALIAS)
	}
	return true
}

// Whether the CPU has everything that the instruction needs.
@(private = "file")
is_supported :: proc "contextless" (features: cstring, handle: cs.csh, instruction: ^cs.cs_insn) -> bool {
	if instruction.detail == nil {
		return true
	}
	FIRST_FEATURE :: 128
	for group in instruction.detail.groups[:instruction.detail.groups_count] {
		switch u32(group) {
		case cs.ARM_FEATURE_ISARM, cs.ARM_FEATURE_ISTHUMB, cs.ARM_FEATURE_ISTHUMB2, 0 ..< FIRST_FEATURE:
			continue
		}
		name := cs.cs_group_name(handle, u32(group))
		if name == nil {
			return true
		}
		if libc.strstr(features, name) == nil {
			return false
		}
	}
	return true
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	state := (^State)(a.plugin_data)
	is_thumb := a.bits == 16
	op.size = 4
	util.rz_strbuf_set(&op.buf_asm, "")
	if !open(a) {
		rz_asm_op_set_asm(op, "invalid")
		return op.size
	}
	if is_thumb {
		arm_it_prepare(&state.it, state.handle, state.mode, a.pc)
	}
	instruction := capstone_disassemble_one(state, data, min(length, 4), a.pc)
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		return op.size
	}
	defer cs.cs_free(instruction, 1)
	op.size = c.int(instruction.size)
	if !util.str_is_empty(a.features) && !is_supported(a.features, state.handle, instruction) {
		rz_asm_op_set_asm(op, "illegal")
		return op.size
	}
	if is_thumb {
		arm_it_update(&state.it, instruction)
		arm_it_apply(&state.it, instruction)
	}
	capstone_print(&op.buf_asm, instruction)
	if !a.immdisp {
		util.rz_str_replace_char(([^]u8)(rz_asm_op_get_asm(op)), '#', 0)
	}
	return op.size
}

@(private = "file")
assemble :: proc "c" (a: ^Asm, op: ^Asm_Op, text: cstring) -> c.int {
	is_thumb := a.bits == 16
	code: u32
	switch a.bits {
	case 64:
		if !arm64ass(text, a.pc, &code) {
			return -1
		}
	case 16, 32:
		code = armass_assemble(text, a.pc, c.int(is_thumb))
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: arm: cannot assemble instruction due invalid 'asm.bits' value (accepted only 16 or 32 bits).\n",
		)
		return -1
	}
	if code == max(u32) {
		return -1
	}
	// The assemblers give the bytes of the little endian instruction as a big
	// endian number.
	bytes: [4]u8
	order: endian.Byte_Order = .Little if a.big_endian != 0 else .Big
	size := 4
	switch {
	case !is_thumb:
		endian.put_u32(bytes[:], order, code)
	case code >> 16 != 0:
		// The order of the two halves is the same in both.
		endian.put_u16(bytes[:2], order, u16(code >> 16))
		endian.put_u16(bytes[2:], order, u16(code))
	case:
		endian.put_u16(bytes[:2], order, u16(code))
		size = 2
	}
	util.rz_strbuf_setbin(&op.buf, raw_data(bytes[:]), c.size_t(size))
	return c.int(size)
}

@(private = "file")
list_mnemonics :: proc "c" (a: ^Asm, id: c.int, json: c.bool) -> cstring {
	return capstone_list_mnemonics((^State)(a.plugin_data), id, json) if open(a) else nil
}

@(private = "file")
init :: proc "c" (user: ^rawptr) -> c.bool {
	state := (^State)(util.calloc(1, size_of(State)))
	if state == nil {
		return false
	}
	arm_it_init(&state.it)
	user^ = state
	return true
}

@(private = "file")
fini :: proc "c" (user: rawptr) -> c.bool {
	if user == nil {
		return false
	}
	arm_it_fini(&(^State)(user).it)
	return capstone_fini(user)
}

@(private = "file")
get_breakpoint :: proc "c" (a: ^Asm, _: u64, _, breakpoint: ^Asm_Op) -> c.bool {
	is_big_endian := a.big_endian != 0
	bytes: string
	switch a.bits {
	case 64:
		// brk #0
		bytes = "\xd4\x20\x00\x00" if is_big_endian else "\x00\x00\x20\xd4"
	case 32:
		// an undefined instruction, which is a breakpoint in the EABI for all kernels
		bytes = "\xe7\xf0\x01\xf0" if is_big_endian else "\xf0\x01\xf0\xe7"
	case:
		// bkpt #1
		bytes = "\xbe\x01" if is_big_endian else "\x01\xbe"
	}
	rz_asm_op_set_buf(breakpoint, raw_data(bytes), c.int(len(bytes)))
	return true
}

@(private = "file")
Cpu_Description :: struct {
	name, description: cstring,
}

// The last element ends the list for get_cpu_desc. It is {} because an array with
// a nil among its constants is not a constant.
@(rodata, private = "file")
cpu_descriptions := [?]Cpu_Description {
	{"v8", "ARMv8 version"},
	{"cortexm", "ARM Cortex-M family"},
	{"arm1176", "ARM1176JZ(F)-S processor, ARMv6 version"},
	{"cortexA72", "ARM Cortex-A72 processor, ARMv8-A version"},
	{"cortexA8", "ARM Cortex-A8, ARMv7-A version"},
	{},
}

@(private = "file")
describe_cpus :: proc "c" () -> [^]cstring {
	return &cpu_descriptions[0].name
}

@(export)
rz_asm_plugin_arm_cs: Asm_Plugin = {
	name          = "arm",
	desc          = "ARM Capstone-based disassembler",
	cpus          = "arm,v8,cortexm,arm1176,cortexA72,cortexA8",
	platforms     = "bcm2835,omap3430",
	features      = "v8",
	license       = "BSD",
	arch          = "arm",
	bits          = 16 | 32 | 64,
	endian        = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	disassemble   = disassemble,
	mnemonics     = list_mnemonics,
	assemble      = assemble,
	init          = init,
	fini          = fini,
	get_cpu_desc  = describe_cpus,
	sw_breakpoint = get_breakpoint,
}
