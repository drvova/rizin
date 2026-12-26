// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The TMS320C54x, the predecessor of the C55x: a fixed-point DSP with two
// accumulators of 40 bits, eight auxiliary registers of 16 bits and code of little
// endian words. The encodings are those of SPRU307 (table 1-11) and SPRU131
// (tables 5-4 and 5-8).
package rz_arch

import "core:c"

@(rodata, private = "file")
ACCUMULATORS := [?]C55_Register_Info{{"a", "a", 40}, {"b", "b", 40}}

@(rodata, private = "file")
AUXILIARY_REGISTERS := [?]C55_Register_Info {
	{"ar0", "ar0", 16},
	{"ar1", "ar1", 16},
	{"ar2", "ar2", 16},
	{"ar3", "ar3", 16},
	{"ar4", "ar4", 16},
	{"ar5", "ar5", 16},
	{"ar6", "ar6", 16},
	{"ar7", "ar7", 16},
}

@(rodata, private = "file")
STATUS_REGISTERS := [?]C55_Register_Info{{"st0", "st0", 16}, {"st1", "st1", 16}, {"pmst", "pmst", 16}}

@(rodata, private = "file")
T := [?]C55_Register_Info{{"t", "t", 16}}
@(rodata, private = "file")
TRN := [?]C55_Register_Info{{"trn", "trn", 16}}
@(rodata, private = "file")
SP := [?]C55_Register_Info{{"sp", "sp", 16}}
@(rodata, private = "file")
DP := [?]C55_Register_Info{{"dp", "dp", 16}}
@(rodata, private = "file")
BK := [?]C55_Register_Info{{"bk", "bk", 16}}

// The parts of the accumulators have no variable of their own.
@(rodata, private = "file")
SPECIAL_REGISTERS := [C54x_Special]C55_Register_Info {
	.Brc = {"brc", "brc", 16},
	.Rsa = {"rsa", "rsa", 16},
	.Rea = {"rea", "rea", 16},
	.Imr = {"imr", "imr", 16},
	.Ifr = {"ifr", "ifr", 16},
	.Al  = {name = "al", width = 16},
	.Ah  = {name = "ah", width = 16},
	.Ag  = {name = "ag", width = 8},
	.Bl  = {name = "bl", width = 16},
	.Bh  = {name = "bh", width = 16},
	.Bg  = {name = "bg", width = 8},
	.Xpc = {"xpc", "xpc", 16},
}

@(private = "file")
register_info :: proc "c" (class: C55_Register_Class, number: u8, part: C55_Sub_Register) -> ^C55_Register_Info {
	registers: []C55_Register_Info
	#partial switch class {
	case .Ac:
		registers = ACCUMULATORS[:]
	case .Ar:
		registers = AUXILIARY_REGISTERS[:]
	case .T:
		registers = T[:]
	case .Trn:
		registers = TRN[:]
	case .Sp:
		registers = SP[:]
	case .Dp:
		registers = DP[:]
	case .Bk:
		registers = BK[:]
	case .St:
		registers = STATUS_REGISTERS[:]
	case .Special:
		return &SPECIAL_REGISTERS[C54x_Special(number)] if number <= u8(max(C54x_Special)) else nil
	}
	return &registers[number] if int(number) < len(registers) else nil
}

// Does not have the instruction table, see c54x_decode().
@(rodata)
C54X_FAMILY: C55_Family = {
	arch     = .C54x,
	cpu_name = "c54x",
	reg_info = register_info,
	mnemonic = c54x_mnemonic,
	op_type  = c54x_operation_type,
	lift     = c54x_lift,
	mem      = {addr_unit_log2 = 1, ptr_width = 16},
	words_le = true,
}

// Whether the low byte of the first word belongs to an instruction with an operand
// Smem and a second word.
@(private = "file")
has_memory_and_word :: proc "contextless" (code: u8) -> bool {
	switch code {
	case 0x6d, 0x72, 0x73, 0x77, 0x7e, 0x7f: // MAR, MVDM, MVMD, STM, READA, WRITA
		return false
	}
	return code >= 0x60 && code < 0x80
}

// Decode the instruction at the start of the code.
c54x_decode :: proc "contextless" (code: []u8, out: ^C55_Instruction) -> bool {
	family := C54X_FAMILY
	family.table = C54X_INSTRUCTIONS[:]
	// c55_decode() expects the constant of *ARx(lk), *+ARx(lk), *+ARx(lk)% and *(lk)
	// behind the instruction, but the C54x has it as the second word of three.
	if len(code) >= 6 && code[0] >= 0xe0 && has_memory_and_word(code[1]) {
		words := [6]u8{code[0], code[1], code[4], code[5], code[2], code[3]}
		return bool(c55_decode(&family, &words[0], len(words), out))
	}
	return bool(c55_decode(&family, raw_data(code), c.int(len(code)), out))
}

// Analyse one instruction. Returns its size, or zero without any code. Unknown
// instructions are illegal and have the size of one byte.
c54x_analyse :: proc "contextless" (op: ^Analysis_Op, address: u64, code: []u8, mask: c.uint) -> c.int {
	if len(code) == 0 {
		return 0
	}
	op.addr = address
	op.type = OP_TYPE_NULL
	instruction: C55_Instruction
	if !c54x_decode(code, &instruction) {
		op.type = OP_TYPE_ILL
		op.size = 1
		return op.size
	}
	c55_fill_analysis(&C54X_FAMILY, &instruction, op)
	if mask & OP_MASK_IL != 0 {
		op.il_op = c54x_lift(&instruction, address)
	}
	return op.size
}
