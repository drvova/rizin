// SPDX-FileCopyrightText: 2025 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Lifts SPARC instructions to RzIL. This file has the configuration of the VM,
// the access to registers and operands and the condition codes. The instructions
// are in the other files with the name sparc_il_*.odin.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import regs "rz:reg/odin"
import util "rz:util/odin"

// The memory where SAVE and RESTORE keep the register windows.
SPARC_WINDOW_MEMORY: il.Memory_Index : 1

// The FSR selects the rounding mode of float operations, which is not modeled.
// This is the mode after a reset.
SPARC_ROUNDING :: util.Float_Rounding_Mode.Nearest_Even

// What the procedures that lift an instruction need to know.
Sparc_Lifter :: struct {
	handle:           cs.csh,
	id:               cs.sparc_insn,
	address:          u64,
	using details:    ^cs.cs_sparc,
	// Width of integer registers and addresses, 32 or 64
	bits:             u32,
	is_v9:            bool,
	delayed_branches: ^util.HtUP,
}

// Both lists are the registers of the profile without pc and npc. The last
// element ends the list. It is not nil here, because the array would need an
// initializer at startup.
@(private = "file")
global_registers_64 := [138]cstring {
	0 = "y", 1 = "asr", 2 = "fsr", 3 = "csr", 4 = "asi",
	5 = "g0", 6 = "g1", 7 = "g2", 8 = "g3", 9 = "g4", 10 = "g5", 11 = "g6", 12 = "g7", 13 = "o0",
	14 = "o1", 15 = "o2", 16 = "o3", 17 = "o4", 18 = "o5", 19 = "sp", 20 = "o7", 21 = "l0",
	22 = "l1", 23 = "l2", 24 = "l3", 25 = "l4", 26 = "l5", 27 = "l6", 28 = "l7", 29 = "i0",
	30 = "i1", 31 = "i2", 32 = "i3", 33 = "i4", 34 = "i5", 35 = "fp", 36 = "i7", 37 = "ccr",
	38 = "tpc", 39 = "tnpc", 40 = "tstate", 41 = "tt", 42 = "tick", 43 = "tba", 44 = "pstate",
	45 = "tl", 46 = "pil", 47 = "cwp", 48 = "cansave", 49 = "canrestore", 50 = "cleanwin",
	51 = "otherwin", 52 = "wstate", 53 = "fq", 54 = "ver", 55 = "f0", 56 = "f1", 57 = "f2",
	58 = "f3", 59 = "f4", 60 = "f5", 61 = "f6", 62 = "f7", 63 = "f8", 64 = "f9", 65 = "f10",
	66 = "f11", 67 = "f12", 68 = "f13", 69 = "f14", 70 = "f15", 71 = "f16", 72 = "f17", 73 = "f18",
	74 = "f19", 75 = "f20", 76 = "f21", 77 = "f22", 78 = "f23", 79 = "f24", 80 = "f25", 81 = "f26",
	82 = "f27", 83 = "f28", 84 = "f29", 85 = "f30", 86 = "f31", 87 = "f32", 88 = "f34", 89 = "f36",
	90 = "f38", 91 = "f40", 92 = "f42", 93 = "f44", 94 = "f46", 95 = "f48", 96 = "f50", 97 = "f52",
	98 = "f54", 99 = "f56", 100 = "f58", 101 = "f60", 102 = "f62", 103 = "gsr", 104 = "fprs",
	105 = "asr0", 106 = "asr1", 107 = "asr2", 108 = "asr3", 109 = "asr4", 110 = "asr5", 111 = "asr6",
	112 = "asr7", 113 = "asr8", 114 = "asr9", 115 = "asr10", 116 = "asr11", 117 = "asr12",
	118 = "asr13", 119 = "asr14", 120 = "asr15", 121 = "asr16", 122 = "asr17", 123 = "asr18",
	124 = "asr19", 125 = "asr20", 126 = "asr21", 127 = "asr22", 128 = "asr23", 129 = "asr24",
	130 = "asr25", 131 = "asr26", 132 = "asr27", 133 = "asr28", 134 = "asr29", 135 = "asr30",
	136 = "asr31",
}

// It has f32 to f62 and gsr for V9 CPUs which execute 32 bit code.
@(private = "file")
global_registers_32 := [141]cstring {
	0 = "psr", 1 = "y", 2 = "tbr", 3 = "wim", 4 = "asr", 5 = "fsr", 6 = "csr", 7 = "asi",
	8 = "g0", 9 = "g1", 10 = "g2", 11 = "g3", 12 = "g4", 13 = "g5", 14 = "g6", 15 = "g7", 16 = "o0",
	17 = "o1", 18 = "o2", 19 = "o3", 20 = "o4", 21 = "o5", 22 = "sp", 23 = "o7", 24 = "l0",
	25 = "l1", 26 = "l2", 27 = "l3", 28 = "l4", 29 = "l5", 30 = "l6", 31 = "l7", 32 = "i0",
	33 = "i1", 34 = "i2", 35 = "i3", 36 = "i4", 37 = "i5", 38 = "fp", 39 = "i7", 40 = "ccr",
	41 = "tpc", 42 = "tnpc", 43 = "tstate", 44 = "tt", 45 = "tick", 46 = "tba", 47 = "pstate",
	48 = "tl", 49 = "pil", 50 = "cwp", 51 = "cansave", 52 = "canrestore", 53 = "cleanwin",
	54 = "otherwin", 55 = "wstate", 56 = "fq", 57 = "ver", 58 = "f0", 59 = "f1", 60 = "f2",
	61 = "f3", 62 = "f4", 63 = "f5", 64 = "f6", 65 = "f7", 66 = "f8", 67 = "f9", 68 = "f10",
	69 = "f11", 70 = "f12", 71 = "f13", 72 = "f14", 73 = "f15", 74 = "f16", 75 = "f17", 76 = "f18",
	77 = "f19", 78 = "f20", 79 = "f21", 80 = "f22", 81 = "f23", 82 = "f24", 83 = "f25", 84 = "f26",
	85 = "f27", 86 = "f28", 87 = "f29", 88 = "f30", 89 = "f31", 90 = "f32", 91 = "f34", 92 = "f36",
	93 = "f38", 94 = "f40", 95 = "f42", 96 = "f44", 97 = "f46", 98 = "f48", 99 = "f50", 100 = "f52",
	101 = "f54", 102 = "f56", 103 = "f58", 104 = "f60", 105 = "f62", 106 = "gsr", 107 = "fprs",
	108 = "asr0", 109 = "asr1", 110 = "asr2", 111 = "asr3", 112 = "asr4", 113 = "asr5", 114 = "asr6",
	115 = "asr7", 116 = "asr8", 117 = "asr9", 118 = "asr10", 119 = "asr11", 120 = "asr12",
	121 = "asr13", 122 = "asr14", 123 = "asr15", 124 = "asr16", 125 = "asr17", 126 = "asr18",
	127 = "asr19", 128 = "asr20", 129 = "asr21", 130 = "asr22", 131 = "asr23", 132 = "asr24",
	133 = "asr25", 134 = "asr26", 135 = "asr27", 136 = "asr28", 137 = "asr29", 138 = "asr30",
	139 = "asr31",
}

@(rodata, private = "file")
FLOAT_REGISTERS := [64]cstring {
	"f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13", "f14",
	"f15", "f16", "f17", "f18", "f19", "f20", "f21", "f22", "f23", "f24", "f25", "f26", "f27", "f28",
	"f29", "f30", "f31", "f32", "<undef>", "f34", "<undef>", "f36", "<undef>", "f38", "<undef>",
	"f40", "<undef>", "f42", "<undef>", "f44", "<undef>", "f46", "<undef>", "f48", "<undef>", "f50",
	"<undef>", "f52", "<undef>", "f54", "<undef>", "f56", "<undef>", "f58", "<undef>", "f60",
	"<undef>", "f62", "<undef>",
}

@(private = "file")
ignore_trap :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
	util.rz_log(#procedure, #file, #line, .Warn, nil, "VM runtime trap: general handler (trap ignored).\n")
}

@(private = "file")
ignore_float_exception :: proc "c" (vm: ^il.Vm, op: ^il.Effect) {
	util.rz_log(#procedure, #file, #line, .Warn, nil, "VM runtime FP exception: general handler (exception ignored).\n")
}

@(private = "file")
add_label :: proc "contextless" (config: ^Analysis_IL_Config, name: cstring, hook: il.Vm_Hook) {
	label := il.rz_il_effect_label_new(name, .Syscall)
	if label != nil {
		label.target.hook = rawptr(hook)
		rz_analysis_il_config_add_label(config, label)
	}
}

// Adds the memory for the register windows.
@(private = "file")
add_window_memory :: proc "contextless" (vm: ^Analysis_IL_VM, address_bits: u32) {
	buffer := util.rz_buf_new_sparse(0)
	if buffer == nil {
		return
	}
	memory := il.rz_il_mem_new_owned(buffer, address_bits)
	if memory == nil {
		util.rz_buf_free(buffer)
		return
	}
	il.rz_il_vm_add_mem(vm.vm, SPARC_WINDOW_MEMORY, memory)
}

@(private = "file")
init_vm_64 :: proc "c" (vm: ^Analysis_IL_VM, reg: ^regs.Reg) {
	add_window_memory(vm, 64)
}

@(private = "file")
init_vm_32 :: proc "c" (vm: ^Analysis_IL_VM, reg: ^regs.Reg) {
	add_window_memory(vm, 32)
}

sparc_il_config :: proc "c" (analysis: ^Analysis) -> ^Analysis_IL_Config {
	bits: u32 = 64 if analysis.bits == 64 else 32
	config := rz_analysis_il_config_new(bits, analysis.big_endian != 0, bits)
	if config == nil {
		return nil
	}
	config.reg_bindings = raw_data(global_registers_64[:]) if bits == 64 else raw_data(global_registers_32[:])
	config.init_state = rz_analysis_il_init_state_new()
	if config.init_state == nil {
		rz_analysis_il_config_free(config)
		return nil
	}
	add_label(config, "trap", ignore_trap)
	add_label(config, "fp_exception", ignore_float_exception)
	// Has to be less than the number of windows, so that the first RESTORE finds
	// what the first SAVE stored.
	window := il.rz_il_value_new_bitv(util.rz_bv_new_from_ut64(bits, 0))
	rz_analysis_il_init_state_set_var(config.init_state, "cwp", window)
	config.init_state.cb = init_vm_64 if bits == 64 else init_vm_32
	return config
}

sparc_not_implemented :: proc "contextless" () -> ^il.Effect {
	util.rz_log(#procedure, #file, #line, .Info, nil, "IL instruction not implemented.\n")
	return nil
}

// A constant with the width of an integer register.
sparc_constant :: #force_inline proc "contextless" (l: ^Sparc_Lifter, value: u64) -> ^il.Pure {
	return il_un(l.bits, value)
}

// Casts a value to the width of an integer register.
sparc_unsigned :: #force_inline proc "contextless" (l: ^Sparc_Lifter, value: ^il.Pure) -> ^il.Pure {
	return il_unsigned(l.bits, value)
}

// Casts a value with the width of an integer register to 64 bits.
sparc_to_64 :: #force_inline proc "contextless" (l: ^Sparc_Lifter, value: ^il.Pure) -> ^il.Pure {
	return value if l.bits == 64 else il_unsigned(64, value)
}

// Casts a value of 64 bits to the width of an integer register.
sparc_from_64 :: #force_inline proc "contextless" (l: ^Sparc_Lifter, value: ^il.Pure) -> ^il.Pure {
	return value if l.bits == 64 else il_unsigned(32, value)
}

// Returns the bit at the index as a bool.
sparc_bit :: #force_inline proc "contextless" (index: u32, value: ^il.Pure) -> ^il.Pure {
	return il_msb(il_unsigned(index + 1, value))
}

// Increments a local variable of 8 bits.
sparc_increment :: #force_inline proc "contextless" (name: cstring) -> ^il.Effect {
	return il_setl(name, il_add(il_varl(name), il_u8(1)))
}

sparc_register_name :: #force_inline proc "contextless" (l: ^Sparc_Lifter, operand: u8) -> cstring {
	return cs.cs_reg_name(l.handle, l.operands[operand].reg)
}

// f32 to f62, which have 64 bits, or a part of them.
sparc_is_upper_float :: proc "contextless" (register: cs.sparc_reg) -> bool {
	switch register {
	case cs.SPARC_REG_D16 ..= cs.SPARC_REG_D31, cs.SPARC_REG_Q8 ..= cs.SPARC_REG_Q15:
		return true
	}
	return false
}

sparc_is_float :: proc "contextless" (register: cs.sparc_reg) -> bool {
	switch register {
	case cs.SPARC_REG_F0 ..= cs.SPARC_REG_F31,
	     cs.SPARC_REG_D0 ..= cs.SPARC_REG_D31,
	     cs.SPARC_REG_Q0 ..= cs.SPARC_REG_Q15:
		return true
	}
	return false
}

sparc_is_coprocessor_register :: proc "contextless" (register: cs.sparc_reg) -> bool {
	switch register {
	case cs.SPARC_REG_C0 ..= cs.SPARC_REG_C31, cs.SPARC_REG_C0_C1 ..= cs.SPARC_REG_C30_C31:
		return true
	}
	return false
}

// Returns the name of the register which is offset registers after the first one
// of a pair or quadruple. Capstone has no names for the single registers of a
// group of float registers.
sparc_grouped_register_name :: proc "contextless" (
	l: ^Sparc_Lifter,
	register: cs.sparc_reg,
	offset: u32,
) -> cstring {
	index: u32
	switch register {
	case cs.SPARC_REG_F0 ..= cs.SPARC_REG_F31:
		index = register - cs.SPARC_REG_F0
	case cs.SPARC_REG_D0 ..= cs.SPARC_REG_D31:
		index = (register - cs.SPARC_REG_D0) * 2
	case cs.SPARC_REG_Q0 ..= cs.SPARC_REG_Q15:
		index = (register - cs.SPARC_REG_Q0) * 4
	case:
		single := register
		switch register {
		case cs.SPARC_REG_G0_G1 ..= cs.SPARC_REG_G6_G7:
			single = cs.SPARC_REG_G0 + (register - cs.SPARC_REG_G0_G1) * 2
		case cs.SPARC_REG_O0_O1 ..= cs.SPARC_REG_O6_O7:
			single = cs.SPARC_REG_O0 + (register - cs.SPARC_REG_O0_O1) * 2
		case cs.SPARC_REG_L0_L1 ..= cs.SPARC_REG_L6_L7:
			single = cs.SPARC_REG_L0 + (register - cs.SPARC_REG_L0_L1) * 2
		case cs.SPARC_REG_I0_I1 ..= cs.SPARC_REG_I6_I7:
			single = cs.SPARC_REG_I0 + (register - cs.SPARC_REG_I0_I1) * 2
		}
		name := cs.cs_reg_name(l.handle, single + offset)
		if name == nil {
			util.warn_if_reached()
		}
		return name
	}
	index += offset
	if index >= len(FLOAT_REGISTERS) {
		util.warn_if_reached()
		return nil
	}
	return FLOAT_REGISTERS[index]
}

// Sets a global variable. g0 is always zero, asr19 is the GSR, and writing a float
// register sets a bit of the FPRS.
sparc_set :: proc "contextless" (name: cstring, value: ^il.Pure) -> ^il.Effect {
	if !util.precondition(name != nil && value != nil) {
		return nil
	}
	if name == "g0" {
		il.rz_il_op_pure_free(value)
		return il_empty()
	}
	if name == "asr19" {
		return il_setg("gsr", value)
	}
	set := il_setg(name, value)
	text := ([^]u8)(name)
	if text[0] != 'f' || text[1] < '0' || text[1] > '9' {
		return set
	}
	is_upper := text[2] != 0 && (text[1] > '3' || text[1] == '3' && text[2] >= '2')
	bit := il_shiftl0(il_un(3, 1), il_u8(1 if is_upper else 0))
	return il_seq(set, il_setg("fprs", il_logor(il_varg("fprs"), bit)))
}

// Sets the integer register which is an operand.
sparc_set_operand :: #force_inline proc "contextless" (
	l: ^Sparc_Lifter,
	operand: u8,
	value: ^il.Pure,
) -> ^il.Effect {
	return sparc_set(sparc_register_name(l, operand), value)
}

// Splits a value into the float registers of a group. The first register gets the
// most significant bits.
sparc_set_float_bits :: proc "contextless" (
	l: ^Sparc_Lifter,
	register: cs.sparc_reg,
	value: ^il.Pure,
	width: u32,
) -> ^il.Effect {
	is_upper := sparc_is_upper_float(register)
	if is_upper && width == 32 {
		return sparc_set(sparc_grouped_register_name(l, register, 0), il_unsigned(64, value))
	}
	words: u32 = 2 if is_upper else 1
	result: ^il.Effect
	for offset: u32 = 0; offset < width / 32; offset += words {
		name := sparc_grouped_register_name(l, register, width / 32 - words - offset)
		if name == nil {
			il.rz_il_op_effect_free(result)
			return nil
		}
		if result == nil {
			result = il_seq(il_setl("bv", value), sparc_set(name, il_unsigned(32 * words, il_varl("bv"))))
		} else {
			part := il_shiftr0(il_varl("bv"), il_u8(u64(32 * offset)))
			result = il_seq(result, sparc_set(name, il_unsigned(32 * words, part)))
		}
	}
	return result
}

sparc_set_float :: #force_inline proc "contextless" (
	l: ^Sparc_Lifter,
	register: cs.sparc_reg,
	value: ^il.Pure,
	width: u32,
) -> ^il.Effect {
	return sparc_set_float_bits(l, register, il_f2bv(value), width)
}

// Returns width bits of the group of float registers which starts with a register.
@(private = "file")
float_register_bits :: proc "contextless" (l: ^Sparc_Lifter, register: cs.sparc_reg, width: u32) -> ^il.Pure {
	result: ^il.Pure
	words: u32 = 2 if sparc_is_upper_float(register) else 1
	for offset: u32 = 0; offset < width / 32; offset += words {
		name := sparc_grouped_register_name(l, register, offset)
		if name == nil {
			il.rz_il_op_pure_free(result)
			return nil
		}
		result = il_varg(name) if result == nil else il_append(result, il_varg(name))
	}
	return result
}

sparc_float_format :: proc "contextless" (width: u32) -> util.Float_Format {
	switch width {
	case 32:
		return .Binary32
	case 64:
		return .Binary64
	}
	return .Binary128
}

@(private = "file")
read_register :: proc "contextless" (l: ^Sparc_Lifter, register: cs.sparc_reg) -> ^il.Pure {
	name := cs.cs_reg_name(l.handle, register)
	if name == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Getting register name failed.\n")
		return nil
	}
	return il_varg("gsr" if register == cs.SPARC_REG_ASR19 else name)
}

@(private = "file")
memory_address :: proc "contextless" (l: ^Sparc_Lifter, operand: ^cs.sparc_op_mem) -> ^il.Pure {
	base := read_register(l, operand.base)
	if base == nil {
		return nil
	}
	if operand.disp != 0 {
		return il_add(base, il_sn(l.bits, i64(operand.disp)))
	}
	if operand.index != cs.SPARC_REG_INVALID {
		return il_add(base, read_register(l, operand.index))
	}
	return base
}

// Returns the value of an operand, or nil if it can't be read. Immediates have 64
// bits, integer registers and the address of memory operands have the width of an
// integer register.
sparc_operand :: proc "contextless" (l: ^Sparc_Lifter, index: u8) -> ^il.Pure {
	operand := &l.operands[index]
	switch operand.type {
	case cs.SPARC_OP_REG:
		if operand.reg == cs.SPARC_REG_ASR5 {
			return sparc_constant(l, l.address)
		}
		return read_register(l, operand.reg)
	case cs.SPARC_OP_IMM:
		return il_s64(operand.imm)
	case cs.SPARC_OP_MEM:
		return memory_address(l, &operand.mem)
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "Unhandled Sparc oprand type.\n")
	return nil
}

// Returns the float in the group of registers which starts with an operand.
sparc_float_operand :: proc "contextless" (l: ^Sparc_Lifter, index: u8, width: u32) -> ^il.Pure {
	register := l.operands[index].reg
	if l.operands[index].type != cs.SPARC_OP_REG || !sparc_is_float(register) {
		return sparc_operand(l, index)
	}
	value := float_register_bits(l, register, width)
	return il_bv2f(sparc_float_format(width), value) if value != nil else nil
}

// Drops what distinguishes the conditions of the CPU, the FPU, the coprocessor and
// of registers from each other.
sparc_condition :: #force_inline proc "contextless" (code: cs.sparc_cc) -> cs.sparc_cc {
	return code &~ (cs.SPARC_CC_FCC_BEGIN | cs.SPARC_CC_CPCC_BEGIN | cs.SPARC_CC_REG_BEGIN)
}

// Returns a bit of the condition codes in the CCR.
@(private = "file")
flag_bit :: #force_inline proc "contextless" (flags: ^il.Pure, index: u64) -> ^il.Pure {
	return il_lsb(flags) if index == 0 else il_lsb(il_shiftr0(flags, il_u8(index)))
}

sparc_carry :: #force_inline proc "contextless" () -> ^il.Pure {
	return flag_bit(il_varg("ccr"), 0)
}

sparc_overflow :: #force_inline proc "contextless" () -> ^il.Pure {
	return flag_bit(il_varg("ccr"), 1)
}

sparc_negative :: #force_inline proc "contextless" () -> ^il.Pure {
	return flag_bit(il_varg("ccr"), 3)
}

// The carry of the 64 bit condition codes.
sparc_carry_64 :: #force_inline proc "contextless" () -> ^il.Pure {
	return flag_bit(il_varg("ccr"), 4)
}

// Returns whether the integer condition codes fulfill a condition.
sparc_integer_condition :: proc "contextless" (code: cs.sparc_cc, field: cs.sparc_cc_field) -> ^il.Pure {
	flags: ^il.Pure
	switch field {
	case cs.SPARC_CC_FIELD_ICC:
		flags = il_varg("ccr")
	case cs.SPARC_CC_FIELD_XCC:
		flags = il_shiftr0(il_varg("ccr"), il_u8(4))
	case:
		util.warn_if_reached()
		return nil
	}
	shared :: #force_inline proc "contextless" (index: u64) -> ^il.Pure {
		return flag_bit(il_varlp("ccf"), index)
	}
	CARRY :: 0
	OVERFLOW :: 1
	ZERO :: 2
	NEGATIVE :: 3
	// The upper half are the inverted conditions of the lower half.
	INVERTED :: 8
	condition: ^il.Pure
	switch code &~ INVERTED {
	case cs.SPARC_CC_ICC_N:
		il.rz_il_op_pure_free(flags)
		return il_true() if code == cs.SPARC_CC_ICC_A else il_false()
	case cs.SPARC_CC_ICC_E:
		condition = flag_bit(flags, ZERO)
	case cs.SPARC_CC_ICC_LE:
		condition = il_or(shared(ZERO), il_xor(shared(NEGATIVE), shared(OVERFLOW)))
	case cs.SPARC_CC_ICC_L:
		condition = il_xor(shared(NEGATIVE), shared(OVERFLOW))
	case cs.SPARC_CC_ICC_LEU:
		condition = il_or(shared(CARRY), shared(ZERO))
	case cs.SPARC_CC_ICC_CS:
		condition = flag_bit(flags, CARRY)
	case cs.SPARC_CC_ICC_NEG:
		condition = flag_bit(flags, NEGATIVE)
	case cs.SPARC_CC_ICC_VS:
		condition = flag_bit(flags, OVERFLOW)
	case:
		util.warn_if_reached()
		il.rz_il_op_pure_free(flags)
		return nil
	}
	if code & INVERTED != 0 {
		condition = il_inv(condition)
	}
	switch code &~ INVERTED {
	case cs.SPARC_CC_ICC_LE, cs.SPARC_CC_ICC_L, cs.SPARC_CC_ICC_LEU:
		return il_let("ccf", flags, condition)
	}
	return condition
}

// The results of a float comparison, as they are stored in the FSR.
Sparc_Float_Relation :: enum u8 {
	Equal     = 0,
	Less      = 1,
	Greater   = 2,
	Unordered = 3,
}

@(rodata, private = "file")
FLOAT_CONDITIONS := [32]bit_set[Sparc_Float_Relation] {
	cs.SPARC_CC_FCC_N   = {},
	cs.SPARC_CC_FCC_NE  = {.Less, .Greater, .Unordered},
	cs.SPARC_CC_FCC_LG  = {.Less, .Greater},
	cs.SPARC_CC_FCC_UL  = {.Less, .Unordered},
	cs.SPARC_CC_FCC_L   = {.Less},
	cs.SPARC_CC_FCC_UG  = {.Greater, .Unordered},
	cs.SPARC_CC_FCC_G   = {.Greater},
	cs.SPARC_CC_FCC_U   = {.Unordered},
	cs.SPARC_CC_FCC_A   = {.Equal, .Less, .Greater, .Unordered},
	cs.SPARC_CC_FCC_E   = {.Equal},
	cs.SPARC_CC_FCC_UE  = {.Equal, .Unordered},
	cs.SPARC_CC_FCC_GE  = {.Equal, .Greater},
	cs.SPARC_CC_FCC_UGE = {.Equal, .Greater, .Unordered},
	cs.SPARC_CC_FCC_LE  = {.Equal, .Less},
	cs.SPARC_CC_FCC_ULE = {.Equal, .Less, .Unordered},
	cs.SPARC_CC_FCC_O   = {.Equal, .Less, .Greater},
}

// Returns the index of the lowest bit of a condition code field in the FSR.
sparc_float_field_bit :: #force_inline proc "contextless" (field: cs.sparc_cc_field) -> u64 {
	return 10 if field == cs.SPARC_CC_FIELD_FCC0 else u64(2 * (field - 1) + 32)
}

// Returns whether a float condition code fulfills a condition.
sparc_float_condition :: proc "contextless" (code: cs.sparc_cc, field: cs.sparc_cc_field) -> ^il.Pure {
	if field > cs.SPARC_CC_FIELD_FCC3 || code < cs.SPARC_CC_FCC_BEGIN || code >= len(FLOAT_CONDITIONS) {
		util.warn_if_reached()
		return nil
	}
	switch code {
	case cs.SPARC_CC_FCC_A:
		return il_true()
	case cs.SPARC_CC_FCC_N:
		return il_false()
	}
	result: ^il.Pure
	for relation in FLOAT_CONDITIONS[code] {
		relation_value := il_logand(il_shiftr0(il_varg("fsr"), il_u8(sparc_float_field_bit(field))), il_u64(3))
		is_equal := il_eq(il_u64(u64(relation)), relation_value)
		result = is_equal if result == nil else il_or(result, is_equal)
	}
	return result
}

// Returns the condition of the instruction, if it depends on condition codes.
sparc_code_condition :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Pure {
	switch l.cc_field {
	case cs.SPARC_CC_FIELD_FCC0 ..= cs.SPARC_CC_FIELD_FCC3:
		return sparc_float_condition(l.cc, l.cc_field)
	case cs.SPARC_CC_FIELD_ICC, cs.SPARC_CC_FIELD_XCC:
		return sparc_integer_condition(sparc_condition(l.cc), l.cc_field)
	}
	util.warn_if_reached()
	return nil
}

// Returns the condition of the instruction, if it compares an operand with zero.
// It is nil for a reserved encoding.
sparc_register_condition :: proc "contextless" (l: ^Sparc_Lifter, operand: u8) -> ^il.Pure {
	compare: proc "c" (a, b: ^il.Pure) -> ^il.Pure
	switch l.cc {
	case cs.SPARC_CC_REG_NZ:
		return il_non_zero(sparc_operand(l, operand))
	case cs.SPARC_CC_REG_Z:
		return il_is_zero(sparc_operand(l, operand))
	case cs.SPARC_CC_REG_LEZ:
		compare = il_sle
	case cs.SPARC_CC_REG_LZ:
		compare = il_slt
	case cs.SPARC_CC_REG_GZ:
		compare = il_sgt
	case cs.SPARC_CC_REG_GEZ:
		compare = il_sge
	case:
		return nil
	}
	return compare(sparc_operand(l, operand), sparc_constant(l, 0))
}

// Lifts an instruction, together with the branch if it is in a delay slot. Returns
// nil if it is not implemented.
sparc_lift :: proc "contextless" (state: ^Sparc_State, instruction: ^cs.cs_insn) -> ^il.Effect {
	l := Sparc_Lifter {
		handle           = state.handle,
		id               = instruction.id,
		address          = instruction.address,
		bits             = 64 if state.mode & cs.CS_MODE_64 != 0 else 32,
		is_v9            = state.mode & cs.CS_MODE_V9 != 0,
		delayed_branches = state.delayed_branches,
	}
	effect: ^il.Effect
	if instruction.detail != nil {
		l.details = &instruction.detail.sparc
		effect = lift(&l)
	}
	return sparc_finish_delayed_branch(&l, effect)
}

@(private = "file")
lift :: proc "contextless" (l: ^Sparc_Lifter) -> ^il.Effect {
	switch l.id {
	case cs.SPARC_INS_ADD,
	     cs.SPARC_INS_ADDCC,
	     cs.SPARC_INS_ADDX,
	     cs.SPARC_INS_ADDXCC,
	     cs.SPARC_INS_ADDXC,
	     cs.SPARC_INS_ADDXCCC,
	     cs.SPARC_INS_SUB,
	     cs.SPARC_INS_SUBCC,
	     cs.SPARC_INS_SUBX,
	     cs.SPARC_INS_SUBXCC,
	     cs.SPARC_INS_UDIV,
	     cs.SPARC_INS_UDIVCC,
	     cs.SPARC_INS_UDIVX,
	     cs.SPARC_INS_SDIV,
	     cs.SPARC_INS_SDIVCC,
	     cs.SPARC_INS_SDIVX,
	     cs.SPARC_INS_MULSCC,
	     cs.SPARC_INS_MULX,
	     cs.SPARC_INS_UMUL,
	     cs.SPARC_INS_UMULCC,
	     cs.SPARC_INS_UMULXHI,
	     cs.SPARC_INS_SMUL,
	     cs.SPARC_INS_SMULCC,
	     cs.SPARC_INS_XMULX,
	     cs.SPARC_INS_XMULXHI,
	     cs.SPARC_INS_TADDCC,
	     cs.SPARC_INS_TADDCCTV,
	     cs.SPARC_INS_TSUBCC,
	     cs.SPARC_INS_TSUBCCTV:
		return sparc_lift_arithmetic(l)
	case cs.SPARC_INS_AND,
	     cs.SPARC_INS_ANDCC,
	     cs.SPARC_INS_ANDN,
	     cs.SPARC_INS_ANDNCC,
	     cs.SPARC_INS_OR,
	     cs.SPARC_INS_ORCC,
	     cs.SPARC_INS_ORN,
	     cs.SPARC_INS_ORNCC,
	     cs.SPARC_INS_XOR,
	     cs.SPARC_INS_XORCC,
	     cs.SPARC_INS_XNOR,
	     cs.SPARC_INS_XNORCC:
		return sparc_lift_logic(l)
	case cs.SPARC_INS_SLL,
	     cs.SPARC_INS_SRL,
	     cs.SPARC_INS_SRA,
	     cs.SPARC_INS_SLLX,
	     cs.SPARC_INS_SRLX,
	     cs.SPARC_INS_SRAX:
		return sparc_lift_shift(l)
	case cs.SPARC_INS_SETHI:
		return sparc_lift_sethi(l)
	case cs.SPARC_INS_LZCNT, cs.SPARC_INS_POPC:
		return sparc_lift_count(l)
	case cs.SPARC_INS_MOV, cs.SPARC_INS_MOVR:
		return sparc_lift_conditional_move(l)
	case cs.SPARC_INS_RD:
		return sparc_lift_read_state(l)
	case cs.SPARC_INS_WR:
		return sparc_lift_write_state(l)
	case cs.SPARC_INS_CALL:
		return sparc_lift_call(l)
	case cs.SPARC_INS_B, cs.SPARC_INS_BR, cs.SPARC_INS_FB:
		return sparc_lift_branch(l)
	case cs.SPARC_INS_JMPL:
		return sparc_lift_jump_and_link(l)
	case cs.SPARC_INS_RETT:
		return sparc_lift_return(l)
	case cs.SPARC_INS_SAVE, cs.SPARC_INS_RESTORE:
		return sparc_lift_window_change(l)
	case cs.SPARC_INS_CB:
		// The coprocessor is not modeled.
		return sparc_not_implemented() if l.op_count >= 1 else nil
	case cs.SPARC_INS_LD,
	     cs.SPARC_INS_LDA,
	     cs.SPARC_INS_LDD,
	     cs.SPARC_INS_LDDA,
	     cs.SPARC_INS_LDQ,
	     cs.SPARC_INS_LDQA,
	     cs.SPARC_INS_LDSB,
	     cs.SPARC_INS_LDSBA,
	     cs.SPARC_INS_LDSH,
	     cs.SPARC_INS_LDSHA,
	     cs.SPARC_INS_LDSW,
	     cs.SPARC_INS_LDSWA,
	     cs.SPARC_INS_LDUB,
	     cs.SPARC_INS_LDUBA,
	     cs.SPARC_INS_LDUH,
	     cs.SPARC_INS_LDUHA,
	     cs.SPARC_INS_LDX,
	     cs.SPARC_INS_LDXA,
	     cs.SPARC_INS_LDSTUB,
	     cs.SPARC_INS_LDSTUBA:
		return sparc_lift_load(l)
	case cs.SPARC_INS_ST,
	     cs.SPARC_INS_STA,
	     cs.SPARC_INS_STB,
	     cs.SPARC_INS_STBA,
	     cs.SPARC_INS_STH,
	     cs.SPARC_INS_STHA,
	     cs.SPARC_INS_STX,
	     cs.SPARC_INS_STXA,
	     cs.SPARC_INS_STD,
	     cs.SPARC_INS_STDA,
	     cs.SPARC_INS_STQ,
	     cs.SPARC_INS_STQA:
		return sparc_lift_store(l)
	case cs.SPARC_INS_SWAP, cs.SPARC_INS_SWAPA:
		return sparc_lift_swap(l)
	case cs.SPARC_INS_CASA, cs.SPARC_INS_CASXA:
		return sparc_lift_compare_and_swap(l)
	case cs.SPARC_INS_FADDS, cs.SPARC_INS_FNADDS, cs.SPARC_INS_FHADDS, cs.SPARC_INS_FNHADDS:
		return sparc_lift_float_arithmetic(l, il_fadd, 32)
	case cs.SPARC_INS_FADDD, cs.SPARC_INS_FNADDD, cs.SPARC_INS_FHADDD, cs.SPARC_INS_FNHADDD:
		return sparc_lift_float_arithmetic(l, il_fadd, 64)
	case cs.SPARC_INS_FADDQ:
		return sparc_lift_float_arithmetic(l, il_fadd, 128)
	case cs.SPARC_INS_FSUBS, cs.SPARC_INS_FHSUBS:
		return sparc_lift_float_arithmetic(l, il_fsub, 32)
	case cs.SPARC_INS_FSUBD, cs.SPARC_INS_FHSUBD:
		return sparc_lift_float_arithmetic(l, il_fsub, 64)
	case cs.SPARC_INS_FSUBQ:
		return sparc_lift_float_arithmetic(l, il_fsub, 128)
	case cs.SPARC_INS_FMULS, cs.SPARC_INS_FSMULD:
		return sparc_lift_float_arithmetic(l, il_fmul, 32)
	case cs.SPARC_INS_FMULD, cs.SPARC_INS_FDMULQ:
		return sparc_lift_float_arithmetic(l, il_fmul, 64)
	case cs.SPARC_INS_FMULQ:
		return sparc_lift_float_arithmetic(l, il_fmul, 128)
	case cs.SPARC_INS_FDIVS:
		return sparc_lift_float_arithmetic(l, il_fdiv, 32)
	case cs.SPARC_INS_FDIVD:
		return sparc_lift_float_arithmetic(l, il_fdiv, 64)
	case cs.SPARC_INS_FDIVQ:
		return sparc_lift_float_arithmetic(l, il_fdiv, 128)
	case cs.SPARC_INS_FMOVS:
		return sparc_lift_float_move(l, 32)
	case cs.SPARC_INS_FMOVD:
		return sparc_lift_float_move(l, 64)
	case cs.SPARC_INS_FMOVQ:
		return sparc_lift_float_move(l, 128)
	case cs.SPARC_INS_FMOVRS:
		return sparc_lift_float_move_register(l, 32)
	case cs.SPARC_INS_FMOVRD:
		return sparc_lift_float_move_register(l, 64)
	case cs.SPARC_INS_FMOVRQ:
		return sparc_lift_float_move_register(l, 128)
	case cs.SPARC_INS_FNEGS,
	     cs.SPARC_INS_FABSS,
	     cs.SPARC_INS_FSQRTS,
	     cs.SPARC_INS_FSRC1S,
	     cs.SPARC_INS_FSRC2S:
		return sparc_lift_float_unary(l, 32)
	case cs.SPARC_INS_FNEGD,
	     cs.SPARC_INS_FABSD,
	     cs.SPARC_INS_FSQRTD,
	     cs.SPARC_INS_FSRC1,
	     cs.SPARC_INS_FSRC2:
		return sparc_lift_float_unary(l, 64)
	case cs.SPARC_INS_FNEGQ, cs.SPARC_INS_FABSQ, cs.SPARC_INS_FSQRTQ:
		return sparc_lift_float_unary(l, 128)
	case cs.SPARC_INS_FONES, cs.SPARC_INS_FZEROS:
		return sparc_lift_float_constant(l, 32)
	case cs.SPARC_INS_FONE, cs.SPARC_INS_FZERO:
		return sparc_lift_float_constant(l, 64)
	case cs.SPARC_INS_FSTOI:
		return sparc_lift_float_to_integer(l, 32, 32)
	case cs.SPARC_INS_FSTOX:
		return sparc_lift_float_to_integer(l, 32, 64)
	case cs.SPARC_INS_FDTOI:
		return sparc_lift_float_to_integer(l, 64, 32)
	case cs.SPARC_INS_FDTOX:
		return sparc_lift_float_to_integer(l, 64, 64)
	case cs.SPARC_INS_FQTOI:
		return sparc_lift_float_to_integer(l, 128, 32)
	case cs.SPARC_INS_FQTOX:
		return sparc_lift_float_to_integer(l, 128, 64)
	case cs.SPARC_INS_FITOS:
		return sparc_lift_integer_to_float(l, 32, 32)
	case cs.SPARC_INS_FITOD:
		return sparc_lift_integer_to_float(l, 32, 64)
	case cs.SPARC_INS_FITOQ:
		return sparc_lift_integer_to_float(l, 32, 128)
	case cs.SPARC_INS_FXTOS:
		return sparc_lift_integer_to_float(l, 64, 32)
	case cs.SPARC_INS_FXTOD:
		return sparc_lift_integer_to_float(l, 64, 64)
	case cs.SPARC_INS_FXTOQ:
		return sparc_lift_integer_to_float(l, 64, 128)
	case cs.SPARC_INS_FSTOD:
		return sparc_lift_float_to_float(l, 32, 64)
	case cs.SPARC_INS_FSTOQ:
		return sparc_lift_float_to_float(l, 32, 128)
	case cs.SPARC_INS_FDTOS:
		return sparc_lift_float_to_float(l, 64, 32)
	case cs.SPARC_INS_FDTOQ:
		return sparc_lift_float_to_float(l, 64, 128)
	case cs.SPARC_INS_FQTOS:
		return sparc_lift_float_to_float(l, 128, 32)
	case cs.SPARC_INS_FQTOD:
		return sparc_lift_float_to_float(l, 128, 64)
	case cs.SPARC_INS_FCMPS:
		return sparc_lift_float_compare(l, 32)
	case cs.SPARC_INS_FCMPD:
		return sparc_lift_float_compare(l, 64)
	case cs.SPARC_INS_FCMPQ:
		return sparc_lift_float_compare(l, 128)
	case cs.SPARC_INS_FCMPES:
		return sparc_lift_float_compare_signaling(l, 32)
	case cs.SPARC_INS_FCMPED:
		return sparc_lift_float_compare_signaling(l, 64)
	case cs.SPARC_INS_FCMPEQ:
		return sparc_lift_float_compare_signaling(l, 128)
	case cs.SPARC_INS_FLCMPS:
		return sparc_lift_float_compare_lexicographic(l, 32)
	case cs.SPARC_INS_FLCMPD:
		return sparc_lift_float_compare_lexicographic(l, 64)
	case cs.SPARC_INS_FANDS,
	     cs.SPARC_INS_FANDNOT1S,
	     cs.SPARC_INS_FANDNOT2S,
	     cs.SPARC_INS_FNANDS,
	     cs.SPARC_INS_FORS,
	     cs.SPARC_INS_FORNOT1S,
	     cs.SPARC_INS_FORNOT2S,
	     cs.SPARC_INS_FNORS,
	     cs.SPARC_INS_FXORS,
	     cs.SPARC_INS_FXNORS,
	     cs.SPARC_INS_FNOT1S,
	     cs.SPARC_INS_FNOT2S:
		return sparc_lift_float_logic(l, 32)
	case cs.SPARC_INS_FAND,
	     cs.SPARC_INS_FANDNOT1,
	     cs.SPARC_INS_FANDNOT2,
	     cs.SPARC_INS_FNAND,
	     cs.SPARC_INS_FOR,
	     cs.SPARC_INS_FORNOT1,
	     cs.SPARC_INS_FORNOT2,
	     cs.SPARC_INS_FNOR,
	     cs.SPARC_INS_FXOR,
	     cs.SPARC_INS_FXNOR,
	     cs.SPARC_INS_FNOT1,
	     cs.SPARC_INS_FNOT2:
		return sparc_lift_float_logic(l, 64)
	case cs.SPARC_INS_MOVDTOX, cs.SPARC_INS_MOVSTOSW, cs.SPARC_INS_MOVSTOUW:
		return sparc_lift_move_float_to_integer(l)
	case cs.SPARC_INS_FEXPAND:
		return sparc_lift_expand(l)
	case cs.SPARC_INS_FPMERGE:
		return sparc_lift_merge(l)
	case cs.SPARC_INS_FMUL8X16:
		return sparc_lift_multiply_8x16(l)
	case cs.SPARC_INS_FMUL8X16AL, cs.SPARC_INS_FMUL8X16AU:
		return sparc_lift_multiply_8x16_half(l)
	case cs.SPARC_INS_FMUL8SUX16,
	     cs.SPARC_INS_FMUL8ULX16,
	     cs.SPARC_INS_FMULD8SUX16,
	     cs.SPARC_INS_FMULD8ULX16:
		return sparc_lift_multiply_byte(l)
	case cs.SPARC_INS_FPADD16, cs.SPARC_INS_FPSUB16:
		return sparc_lift_partitioned_add(l, 64, 16)
	case cs.SPARC_INS_FPADD32, cs.SPARC_INS_FPSUB32:
		return sparc_lift_partitioned_add(l, 64, 32)
	case cs.SPARC_INS_FPADD64:
		return sparc_lift_partitioned_add(l, 64, 64)
	case cs.SPARC_INS_FPADD16S, cs.SPARC_INS_FPSUB16S:
		return sparc_lift_partitioned_add(l, 32, 16)
	case cs.SPARC_INS_FPADD32S, cs.SPARC_INS_FPSUB32S:
		return sparc_lift_partitioned_add(l, 32, 32)
	case cs.SPARC_INS_FCMPEQ16:
		return sparc_lift_partitioned_compare(l, il_eq, 16)
	case cs.SPARC_INS_FCMPEQ32:
		return sparc_lift_partitioned_compare(l, il_eq, 32)
	case cs.SPARC_INS_FCMPNE16:
		return sparc_lift_partitioned_compare(l, il_ne, 16)
	case cs.SPARC_INS_FCMPNE32:
		return sparc_lift_partitioned_compare(l, il_ne, 32)
	case cs.SPARC_INS_FCMPGT16:
		return sparc_lift_partitioned_compare(l, il_sgt, 16)
	case cs.SPARC_INS_FCMPGT32:
		return sparc_lift_partitioned_compare(l, il_sgt, 32)
	case cs.SPARC_INS_FCMPLE16:
		return sparc_lift_partitioned_compare(l, il_sle, 16)
	case cs.SPARC_INS_FCMPLE32:
		return sparc_lift_partitioned_compare(l, il_sle, 32)
	case cs.SPARC_INS_FSLL16, cs.SPARC_INS_FSRL16, cs.SPARC_INS_FSRA16, cs.SPARC_INS_FSLAS16:
		return sparc_lift_partitioned_shift(l, 16)
	case cs.SPARC_INS_FSLL32, cs.SPARC_INS_FSRL32, cs.SPARC_INS_FSRA32, cs.SPARC_INS_FSLAS32:
		return sparc_lift_partitioned_shift(l, 32)
	case cs.SPARC_INS_EDGE8, cs.SPARC_INS_EDGE8N, cs.SPARC_INS_EDGE8L, cs.SPARC_INS_EDGE8LN:
		return sparc_lift_edge(l, 8)
	case cs.SPARC_INS_EDGE16, cs.SPARC_INS_EDGE16N, cs.SPARC_INS_EDGE16L, cs.SPARC_INS_EDGE16LN:
		return sparc_lift_edge(l, 16)
	case cs.SPARC_INS_EDGE32, cs.SPARC_INS_EDGE32N, cs.SPARC_INS_EDGE32L, cs.SPARC_INS_EDGE32LN:
		return sparc_lift_edge(l, 32)
	case cs.SPARC_INS_ALIGNADDR, cs.SPARC_INS_ALIGNADDRL:
		return sparc_lift_align_address(l)
	case cs.SPARC_INS_FALIGNDATA:
		return sparc_lift_align_data(l)
	case cs.SPARC_INS_PDIST, cs.SPARC_INS_PDISTN:
		return sparc_lift_pixel_distance(l)
	case cs.SPARC_INS_BMASK:
		return sparc_lift_set_byte_mask(l)
	case cs.SPARC_INS_BSHUFFLE:
		return sparc_lift_shuffle(l)
	case cs.SPARC_INS_FMEAN16:
		return sparc_lift_mean(l)
	case cs.SPARC_INS_FCHKSM16:
		return sparc_lift_checksum(l)
	case cs.SPARC_INS_FPACK16:
		return sparc_lift_pack_16(l)
	case cs.SPARC_INS_FPACK32:
		return sparc_lift_pack_32(l)
	case cs.SPARC_INS_FPACKFIX:
		return sparc_lift_pack_fix(l)
	case cs.SPARC_INS_ARRAY8:
		return sparc_lift_array(l, 0)
	case cs.SPARC_INS_ARRAY16:
		return sparc_lift_array(l, 1)
	case cs.SPARC_INS_ARRAY32:
		return sparc_lift_array(l, 2)
	case cs.SPARC_INS_CMASK8:
		return sparc_lift_compare_mask(l, 8)
	case cs.SPARC_INS_CMASK16:
		return sparc_lift_compare_mask(l, 4)
	case cs.SPARC_INS_CMASK32:
		return sparc_lift_compare_mask(l, 2)
	case cs.SPARC_INS_SET, cs.SPARC_INS_SETX:
		// Synthetic instructions, which only an assembler knows.
		util.warn_if_reached()
		return sparc_not_implemented()
	case cs.SPARC_INS_SIAM:
		// The rounding mode in the GSR is not modeled.
		return sparc_not_implemented()
	case cs.SPARC_INS_PWR, cs.SPARC_INS_SMAC, cs.SPARC_INS_UMAC:
		// They are not in the Oracle SPARC Architecture 2015.
		return sparc_not_implemented()
	case cs.SPARC_INS_T:
		condition := sparc_integer_condition(sparc_condition(l.cc), l.cc_field)
		if condition == nil {
			return nil
		}
		return il_branch(condition, il_goto("trap"), il_nop())
	case cs.SPARC_INS_WRPR,
	     cs.SPARC_INS_RDPR,
	     cs.SPARC_INS_TA,
	     cs.SPARC_INS_SIR,
	     cs.SPARC_INS_DONE,
	     cs.SPARC_INS_RETRY,
	     cs.SPARC_INS_FLUSH,
	     cs.SPARC_INS_FLUSHW,
	     cs.SPARC_INS_UNIMP:
		// Traps, and others which are not modeled but whose absence should be
		// noticed.
		return il_goto("trap")
	case cs.SPARC_INS_NOP,
	     cs.SPARC_INS_RESTORED,
	     cs.SPARC_INS_SAVED,
	     cs.SPARC_INS_SHUTDOWN,
	     cs.SPARC_INS_PREFETCH,
	     cs.SPARC_INS_MEMBAR,
	     cs.SPARC_INS_STBAR:
		return il_nop()
	}
	util.rz_log(#procedure, #file, #line, .Warn, nil, "Capstone instruction with id = %d not handled.\n", l.id)
	return nil
}
