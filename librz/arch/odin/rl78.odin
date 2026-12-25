// SPDX-FileCopyrightText: 2023 Bastian Engel <bastian.engel00@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for Renesas RL78.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction, size, ok := rl78_decode(data[:max(length, 0)])
	if !ok {
		util.rz_strbuf_set(&op.buf_asm, "(invalid)")
		return c.int(size)
	}
	util.rz_strbuf_set(&op.buf_asm, "")
	rl78_print(&op.buf_asm, &instruction)
	op.size = c.int(size)
	return op.size
}

// Instructions without a counterpart in Rizin have no entry.
@(rodata, private = "file")
operation_types := #partial [RL78_Operation]u32 {
	.Add   = OP_TYPE_ADD,
	.Addc  = OP_TYPE_ADD,
	.Addw  = OP_TYPE_ADD,
	.Inc   = OP_TYPE_ADD,
	.Incw  = OP_TYPE_ADD,
	.And   = OP_TYPE_AND,
	.And1  = OP_TYPE_AND,
	.Bc    = OP_TYPE_CJMP,
	.Bf    = OP_TYPE_CJMP,
	.Bh    = OP_TYPE_CJMP,
	.Bnc   = OP_TYPE_CJMP,
	.Bnh   = OP_TYPE_CJMP,
	.Bnz   = OP_TYPE_CJMP,
	.Bt    = OP_TYPE_CJMP,
	.Btclr = OP_TYPE_CJMP,
	.Bz    = OP_TYPE_CJMP,
	.Skc   = OP_TYPE_CJMP,
	.Skh   = OP_TYPE_CJMP,
	.Sknc  = OP_TYPE_CJMP,
	.Sknh  = OP_TYPE_CJMP,
	.Sknz  = OP_TYPE_CJMP,
	.Skz   = OP_TYPE_CJMP,
	.Br    = OP_TYPE_JMP,
	.Brk   = OP_TYPE_SWI,
	.Call  = OP_TYPE_CALL,
	.Callt = OP_TYPE_CALL,
	.Cmp   = OP_TYPE_CMP,
	.Cmps  = OP_TYPE_CMP,
	.Cmpw  = OP_TYPE_CMP,
	.Cmp0  = OP_TYPE_CMP,
	.Dec   = OP_TYPE_SUB,
	.Decw  = OP_TYPE_SUB,
	.Sub   = OP_TYPE_SUB,
	.Subc  = OP_TYPE_SUB,
	.Subw  = OP_TYPE_SUB,
	.Divhu = OP_TYPE_DIV,
	.Divwu = OP_TYPE_DIV,
	.Mulh  = OP_TYPE_MUL,
	.Mulhu = OP_TYPE_MUL,
	.Mulu  = OP_TYPE_MUL,
	.Mach  = OP_TYPE_MUL,
	.Machu = OP_TYPE_MUL,
	.Mov   = OP_TYPE_MOV,
	.Movs  = OP_TYPE_MOV,
	.Movw  = OP_TYPE_MOV,
	.Mov1  = OP_TYPE_MOV,
	.Nop   = OP_TYPE_NOP,
	.Not1  = OP_TYPE_NOT,
	.Or    = OP_TYPE_OR,
	.Or1   = OP_TYPE_OR,
	.Pop   = OP_TYPE_POP,
	.Push  = OP_TYPE_PUSH,
	.Ret   = OP_TYPE_RET,
	.Rol   = OP_TYPE_ROL,
	.Rolc  = OP_TYPE_ROL,
	.Rolwc = OP_TYPE_ROL,
	.Ror   = OP_TYPE_ROR,
	.Rorc  = OP_TYPE_ROR,
	.Sar   = OP_TYPE_SAR,
	.Sarw  = OP_TYPE_SAR,
	.Shl   = OP_TYPE_SHL,
	.Shlw  = OP_TYPE_SHL,
	.Shr   = OP_TYPE_SHR,
	.Shrw  = OP_TYPE_SHR,
	.Xch   = OP_TYPE_XCHG,
	.Xchw  = OP_TYPE_XCHG,
	.Xor   = OP_TYPE_XOR,
	.Xor1  = OP_TYPE_XOR,
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.addr = address
	instruction, size, ok := rl78_decode(data[:max(length, 0)])
	op.size = c.int(size)
	if !ok {
		op.type = OP_TYPE_ILL
		return op.size
	}
	op.type = operation_types[instruction.operation]
	if op.type == OP_TYPE_NULL {
		op.type = OP_TYPE_UNK
	}
	#partial switch instruction.operation {
	case .Bc, .Bh, .Bnc, .Bnh, .Bnz, .Bz:
		set_target(op, instruction.first)
		op.fail = address + u64(size)
	case .Bf, .Bt, .Btclr:
		set_target(op, instruction.second)
		op.fail = address + u64(size)
	case .Br, .Call:
		set_target(op, instruction.first)
	}
	return op.size
}

// Sets the target of a jump or call. It is not known if it is in a register.
@(private = "file")
set_target :: proc "contextless" (op: ^Analysis_Op, target: RL78_Operand) {
	#partial switch target.type {
	case .Absolute_16, .Absolute_20:
		op.jump = u64(target.value)
	case .Relative_8:
		op.jump = op.addr + u64(op.size) + u64(i64(i8(target.value)))
	case .Relative_16:
		op.jump = op.addr + u64(op.size) + u64(i64(i16(target.value)))
	}
}

// ABI: https://www.renesas.com/eu/en/document/mat/cc-rl-compiler-users-manual
@(private = "file")
REG_PROFILE :: `=PC	pc
=SP	sp
=ZF	z
=CF	cy
=A0	ax
=A1	bc
=A2	de
gpr	ax	.16	0	0
gpr	x	.8	0	0
gpr	a	.8	1	0
gpr	bc	.16	2	0
gpr	c	.8	2	0
gpr	b	.8	3	0
gpr	de	.16	4	0
gpr	e	.8	4	0
gpr	d	.8	5	0
gpr	hl	.16	6	0
gpr	l	.8	6	0
gpr	h	.8	7	0
gpr	sp	.16	8	0
gpr	pc	.32	12	0
flg	psw	.8	16	0	cy_isp0_isp1_rbs0_ac_rbs1_z_ie
flg	cy	.1	.128	0	carry
flg	isp0	.1	.129	0	in_service_priority_flags_bit_0
flg	isp1	.1	.130	0	in_service_priority_flags_bit_1
flg	rbs0	.1	.131	0	register_bank_select_bit_0
flg	ac	.1	.132	0	auxiliary_carry
flg	rbs1	.1	.133	0	register_bank_select_bit_1
flg	z	.1	.134	0	zero
flg	ie	.1	.135	0	interrupt_enable
`

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REG_PROFILE)
}

@(private = "file")
archinfo :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 5
	}
	return -1
}

@(export)
rz_asm_plugin_rl78: Asm_Plugin = {
	name        = "rl78",
	arch        = "rl78",
	desc        = "Renesas RL78 disassembler",
	author      = "Bastian Engel",
	license     = "LGPL3",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_LITTLE | SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_rl78: Analysis_Plugin = {
	name            = "rl78",
	desc            = "Renesas RL78 analysis plugin",
	license         = "LGPL3",
	arch            = "rl78",
	bits            = 16,
	op              = analyze,
	archinfo        = archinfo,
	get_reg_profile = reg_profile,
}
