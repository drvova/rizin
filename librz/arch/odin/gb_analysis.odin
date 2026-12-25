// SPDX-FileCopyrightText: 2023 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2013-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2012 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The analysis of the CPU of the Game Boy.
//
// The ROM is analyzed as a flat file: the bank n is at n * 0x10000 + 0x4000,
// while the CPU sees the selected bank at 0x4000.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

GB_BANKED_START :: 0x4000
GB_RAM_START :: 0x8000

// The names of the registers and of those which have the address of an operand
@(rodata)
GB_REGISTER_NAMES := #partial [Gb_Operand]cstring {
	.A         = "a",
	.B         = "b",
	.C         = "c",
	.D         = "d",
	.E         = "e",
	.H         = "h",
	.L         = "l",
	.AF        = "af",
	.BC        = "bc",
	.DE        = "de",
	.HL        = "hl",
	.SP        = "sp",
	.At_BC     = "bc",
	.At_DE     = "de",
	.At_HL     = "hl",
	.At_C      = "c",
	.At_HL_Inc = "hl",
	.At_HL_Dec = "hl",
}

// Ld and the jumps have another type for some operands.
@(rodata, private = "file")
TYPES := [Gb_Operation]u32 {
	.Invalid  = OP_TYPE_UNK,
	.Prefix   = OP_TYPE_UNK,
	.Nop      = OP_TYPE_NOP,
	.Stop     = OP_TYPE_NULL,
	.Halt     = OP_TYPE_CJMP,
	.Di       = OP_TYPE_MOV,
	.Ei       = OP_TYPE_MOV,
	.Ld       = OP_TYPE_MOV,
	.Ld_HL_SP = OP_TYPE_MOV,
	.Push     = OP_TYPE_RPUSH,
	.Pop      = OP_TYPE_POP,
	.Inc      = OP_TYPE_ADD,
	.Dec      = OP_TYPE_SUB,
	.Add      = OP_TYPE_ADD,
	.Adc      = OP_TYPE_ADD,
	.Sub      = OP_TYPE_SUB,
	.Sbc      = OP_TYPE_SUB,
	.And      = OP_TYPE_AND,
	.Xor      = OP_TYPE_XOR,
	.Or       = OP_TYPE_OR,
	.Cp       = OP_TYPE_CMP,
	.Add_HL   = OP_TYPE_ADD,
	.Add_SP   = OP_TYPE_ADD,
	.Rlca     = OP_TYPE_ROL,
	.Rrca     = OP_TYPE_ROR,
	.Rla      = OP_TYPE_ROL,
	.Rra      = OP_TYPE_ROR,
	.Daa      = OP_TYPE_XOR,
	.Cpl      = OP_TYPE_XOR,
	.Scf      = OP_TYPE_MOV,
	.Ccf      = OP_TYPE_XOR,
	.Jp       = OP_TYPE_JMP,
	.Jr       = OP_TYPE_JMP,
	.Call     = OP_TYPE_CALL,
	.Rst      = OP_TYPE_CALL,
	.Ret      = OP_TYPE_RET,
	.Reti     = OP_TYPE_RET,
	.Rlc      = OP_TYPE_ROL,
	.Rrc      = OP_TYPE_ROR,
	.Rl       = OP_TYPE_ROL,
	.Rr       = OP_TYPE_ROR,
	.Sla      = OP_TYPE_SAL,
	.Sra      = OP_TYPE_SAR,
	.Swap     = OP_TYPE_ROL,
	.Srl      = OP_TYPE_SHR,
	.Bit      = OP_TYPE_ACMP,
	.Res      = OP_TYPE_AND,
	.Set      = OP_TYPE_OR,
}

@(private = "file")
new_register_value :: proc "contextless" (analysis: ^Analysis, name: cstring) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	value.reg = regs.rz_reg_get(analysis.reg, name, c.int(regs.Register_Type.Gpr))
	return value
}

@(private = "file")
new_immediate :: proc "contextless" (immediate: i64, absolute: bool) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	value.imm = immediate
	value.absolute = c.int(absolute)
	return value
}

// The register or the operand in the memory
@(private = "file")
new_operand :: proc "contextless" (analysis: ^Analysis, instruction: ^Gb_Instruction, operand: Gb_Operand) -> ^Analysis_Value {
	value: ^Analysis_Value
	#partial switch operand {
	case .Byte, .Word:
		return new_immediate(i64(instruction.number), true)
	case .At_Word:
		value = rz_analysis_value_new()
		value.base = u64(instruction.number)
	case .High_Page:
		value = rz_analysis_value_new()
		value.base = 0xff00 + u64(instruction.number)
	case .At_C:
		value = rz_analysis_value_new()
		value.base = 0xff00
		value.regdelta = regs.rz_reg_get(analysis.reg, "c", c.int(regs.Register_Type.Gpr))
	case:
		value = new_register_value(analysis, GB_REGISTER_NAMES[operand])
	}
	value.memref = c.int(gb_is_memory(operand))
	return value
}

gb_is_memory :: proc "contextless" (operand: Gb_Operand) -> bool {
	return .At_BC <= operand && operand <= .At_Word
}

@(private = "file")
is_at_hl :: proc "contextless" (operand: Gb_Operand) -> bool {
	return operand == .At_HL || operand == .At_HL_Inc || operand == .At_HL_Dec
}

// The writes to the ROM select the bank of the ROM or RAM.
@(private = "file")
comment_bank_switch :: proc "contextless" (analysis: ^Analysis, address: u64, target: u16) {
	switch {
	case 0x2000 <= target && target < 0x4000 && address < GB_BANKED_START:
		rz_meta_set_string(analysis, .Comment, address, "Bankswitch")
	case 0x4000 <= target && target < 0x6000:
		rz_meta_set_string(analysis, .Comment, address, "Ramswitch")
	}
}

@(private = "file")
analyze_load :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^Gb_Instruction) {
	op.dst = new_operand(analysis, instruction, instruction.destination)
	op.src[0] = new_operand(analysis, instruction, instruction.source)
	if is_at_hl(instruction.destination) || is_at_hl(instruction.source) {
		op.src[0].absolute = 1
	}
	switch {
	case gb_is_memory(instruction.destination):
		op.type = OP_TYPE_STORE
		if instruction.source == .SP {
			op.dst.memref = 2
		}
		if instruction.destination == .At_Word {
			comment_bank_switch(analysis, op.addr, instruction.number)
		}
	case gb_is_memory(instruction.source):
		op.type = OP_TYPE_LOAD
		if instruction.source != .At_Word {
			break
		}
		target := u64(instruction.number)
		if target < GB_BANKED_START {
			op.ptr = i64(target)
		} else if target < GB_RAM_START && op.addr >= GB_BANKED_START {
			// The bank of the instruction is probably the selected one.
			op.ptr = i64(target + op.addr &~ 0xffff)
		}
	case instruction.source == .Byte || instruction.source == .Word:
		op.val = u64(instruction.number)
	}
}

// Set the target of an absolute jump or call. A target in the RAM is unknown code.
@(private = "file")
analyze_target :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, target: u16, type, unknown_type: u32) {
	op.jump = u64(target)
	op.type = type
	switch {
	case target >= GB_RAM_START:
		op.type = unknown_type
		rz_meta_set_string(analysis, .Comment, op.addr, "--> unpredictable")
	case target >= GB_BANKED_START:
		op.jump += op.addr &~ 0xffff
	}
}

@(private = "file")
analyze_condition :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, condition: Gb_Condition) {
	op.dst = new_register_value(analysis, "Z" if condition == .Z || condition == .NZ else "C")
	op.src[0] = new_immediate(1, false)
	op.cond = .Eq if condition == .Z || condition == .C else .Ne
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	instruction, ok := gb_decode(data[:max(length, 0)])
	if !ok {
		op.type = OP_TYPE_ILL
		op.size = 0
		return 0
	}
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		gb_append_text(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	is_conditional := instruction.condition != .Always
	next := address + u64(instruction.size)
	op.addr = address
	op.type = TYPES[instruction.operation]
	op.size = instruction.size
	op.nopcode = 2 if instruction.operation >= .Rlc else 1
	op.cycles = c.int(instruction.cycles)
	if is_conditional {
		op.failcycles = c.int(instruction.fail_cycles)
		analyze_condition(analysis, op, instruction.condition)
	}

	switch instruction.operation {
	case .Invalid, .Prefix, .Nop, .Stop, .Daa:
	case .Ld:
		analyze_load(analysis, op, &instruction)
	case .Ld_HL_SP:
		op.type2 = OP_TYPE_ADD
		op.dst = new_register_value(analysis, "hl")
		op.src[0] = new_register_value(analysis, "sp")
		op.src[1] = new_immediate(i64(i8(instruction.number)), false)
	case .Add_SP:
		op.dst = new_register_value(analysis, "sp")
		op.src[0] = new_immediate(i64(i8(instruction.number)), false)
	case .Add, .Adc, .Sub, .Sbc, .And, .Xor, .Or, .Cp, .Add_HL:
		op.dst = new_operand(analysis, &instruction, instruction.destination)
		op.src[0] = new_operand(analysis, &instruction, instruction.source)
		if instruction.operation == .Adc || instruction.operation == .Sbc {
			op.src[1] = new_register_value(analysis, "C")
		}
	case .Inc, .Dec:
		op.dst = new_operand(analysis, &instruction, instruction.destination)
		op.src[0] = new_immediate(1, true)
	case .Rlca, .Rrca, .Rla, .Rra:
		op.dst = new_register_value(analysis, "a")
		op.src[0] = new_immediate(1, false)
	case .Rlc, .Rrc, .Rl, .Rr, .Sla, .Sra, .Srl:
		op.dst = new_operand(analysis, &instruction, instruction.destination)
		op.src[0] = new_immediate(1, false)
	case .Swap:
		op.dst = new_operand(analysis, &instruction, instruction.destination)
		op.src[0] = new_immediate(4, false)
	case .Bit, .Set:
		op.dst = new_operand(analysis, &instruction, instruction.destination)
		op.src[0] = new_immediate(1 << instruction.number, false)
	case .Res:
		op.dst = new_operand(analysis, &instruction, instruction.destination)
		op.src[0] = new_immediate(0xff &~ (1 << instruction.number), false)
	case .Cpl:
		op.dst = new_register_value(analysis, "a")
		op.src[0] = new_immediate(0xff, false)
	case .Scf, .Ccf:
		op.dst = new_register_value(analysis, "C")
		op.src[0] = new_immediate(1, false)
	case .Di, .Ei:
		op.dst = new_register_value(analysis, "ime")
		op.src[0] = new_immediate(1 if instruction.operation == .Ei else 0, true)
	case .Push:
		op.src[0] = new_register_value(analysis, GB_REGISTER_NAMES[instruction.source])
		op.stackop = .Inc
		op.stackptr = 2
	case .Pop:
		op.dst = new_register_value(analysis, GB_REGISTER_NAMES[instruction.destination])
		op.stackop = .Inc
		op.stackptr = -2

	case .Halt:
		// Waits for an interrupt, and can skip the next instruction
		op.eob = true
		op.fail = next
		if length > 1 {
			op.jump = next + u64(gb_size(data[1]))
		}
	case .Jp:
		op.eob = true
		if instruction.source == .HL {
			op.type = OP_TYPE_UJMP
			op.dst = new_register_value(analysis, "pc")
			op.src[0] = new_register_value(analysis, "hl")
			break
		}
		op.fail = next
		if is_conditional {
			analyze_target(analysis, op, instruction.number, OP_TYPE_CJMP, OP_TYPE_UCJMP)
		} else {
			analyze_target(analysis, op, instruction.number, OP_TYPE_JMP, OP_TYPE_UJMP)
		}
	case .Jr:
		op.eob = true
		op.fail = next
		op.jump = next + u64(i8(instruction.number))
		if is_conditional {
			op.type = OP_TYPE_CJMP
		}
	case .Call:
		op.eob = true
		op.fail = next
		if is_conditional {
			analyze_target(analysis, op, instruction.number, OP_TYPE_CCALL, OP_TYPE_UCCALL)
		} else {
			analyze_target(analysis, op, instruction.number, OP_TYPE_CALL, OP_TYPE_UCALL)
		}
	case .Rst:
		op.eob = true
		op.fail = next
		op.jump = u64(data[0] & 0x38)
	case .Ret, .Reti:
		op.eob = true
		if is_conditional {
			op.type = OP_TYPE_CRET
			break
		}
		op.stackop = .Inc
		op.stackptr = -2
		if instruction.operation == .Reti {
			op.type2 = OP_TYPE_MOV
			op.dst = new_register_value(analysis, "ime")
			op.src[0] = new_immediate(1, true)
		}
	}
	if op.type == OP_TYPE_CALL {
		op.stackop = .Inc
		op.stackptr = 2
	}
	if mask & OP_MASK_ESIL != 0 {
		gb_append_esil(&op.esil, &instruction, op.addr, op.jump)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = gb_lift(&instruction, address, op.jump)
	}
	return op.size
}

// The CPU has no registers mpc, m, mbcrom and mbcram. They show the selected banks:
// mpc is the address of pc in the file.
@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	mpc\n" +
		"=SP	sp\n" +
		"=A0	af\n" +
		"=A1	bc\n" +
		"=A2	de\n" +
		"=A3	hl\n" +
		"gpr	mpc	.32	0	0\n" +
		"gpr	pc	.16	0	0\n" +
		"gpr	m	.16	2	0\n" +
		"gpr	sp	.16	4	0\n" +
		"gpr	af	.16	6	0\n" +
		"gpr	f	.8	6	0\n" +
		"gpr	a	.8	7	0\n" +
		"gpr	Z	.1	.55	0\n" +
		"gpr	N	.1	.54	0\n" +
		"gpr	H	.1	.53	0\n" +
		"gpr	C	.1	.52	0\n" +
		"gpr	bc	.16	8	0\n" +
		"gpr	c	.8	8	0\n" +
		"gpr	b	.8	9	0\n" +
		"gpr	de	.16	10	0\n" +
		"gpr	e	.8	10	0\n" +
		"gpr	d	.8	11	0\n" +
		"gpr	hl	.16	12	0\n" +
		"gpr	l	.8	12	0\n" +
		"gpr	h	.8	13	0\n" +
		"gpr	mbcrom	.16	14	0\n" +
		"gpr	mbcram	.16	16	0\n" +
		"gpr	ime	.1	18	0\n",
	)
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 3
	}
	return -1
}

@(export)
rz_analysis_plugin_gb: Analysis_Plugin = {
	name            = "gb",
	desc            = "Gameboy CPU code analysis plugin",
	license         = "LGPL3",
	arch            = "gb",
	esil            = 1,
	bits            = 16,
	op              = analyze,
	get_reg_profile = reg_profile,
	esil_init       = gb_esil_init,
	esil_fini       = gb_esil_fini,
	il_config       = gb_il_config,
	archinfo        = arch_info,
}
