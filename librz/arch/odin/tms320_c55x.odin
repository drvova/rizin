// SPDX-FileCopyrightText: 2014 Ilya V. Matveychikov <i.matveychikov@milabs.ru>
// SPDX-FileCopyrightText: 2014 montekki <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The description, sizes, names and types of the C55x and its analysis
package rz_arch

import "core:c"

// The size of an instruction with the given first byte
@(rodata, private = "file")
SIZES := [256]u8 {
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 3, 3, 3, 3,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 5, 5, 4, 4, 4, 4, 4, 4,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
	3, 3, 4, 4, 4, 4, 4, 4, 1, 1, 1, 1, 1, 1, 1, 1,
	2, 2, 2, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 2,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	2, 1, 1, 1, 2, 2, 2, 2, 2, 1, 1, 2, 2, 1, 1, 1,
	2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
	4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 1, 1,
}

c55x_instruction_length :: proc "c" (code: [^]u8, length: c.int) -> u8 {
	if length < 1 {
		return 0
	}
	size := SIZES[code[0]]
	return size if c.int(size) <= length else 0
}

c55x_mnemonic :: proc "c" (id: u16) -> cstring {
	return c55x_instruction_name(id)
}

c55x_operation_type :: proc "c" (id: u16) -> u32 {
	#partial switch C55x_Id(id) {
	case .Nop, .Idle:
		return OP_TYPE_NOP
	case .Mov, .Delay, .Bset, .Bclr, .Bfxtr:
		return OP_TYPE_MOV
	case .Amar, .Amov:
		return OP_TYPE_LEA
	case .Psh, .Pshboth:
		return OP_TYPE_PUSH
	case .Pop, .Popboth:
		return OP_TYPE_POP
	case .Add, .Addv, .Addrv, .Aadd, .Addsubcc, .Addsub:
		return OP_TYPE_ADD
	case .Sub, .Neg, .Subc, .Subadd:
		return OP_TYPE_SUB
	case .Mpy, .Mpyk, .Mack, .Mpym, .Macm, .Masm, .Mac, .Mas, .Sqrm, .Sqam, .Sqsm, .Sqr, .Sqa, .Sqs, .Firsadd, .Firssub, .Sqdst, .Lms:
		return OP_TYPE_MUL
	case .Rptb, .Rptcc, .Rptadd, .Rptsub, .Rpt, .Rptblocal:
		return OP_TYPE_REP
	case .Cmp, .Cmpand, .Cmpor, .Max, .Min, .Xcc, .Xccpart:
		return OP_TYPE_CMP
	case .Swap, .Swapp, .Swap4:
		return OP_TYPE_XCHG
	case .Sftl, .Sfts, .Sftsc:
		return OP_TYPE_SHL
	case .And, .Btst, .Btstset, .Band, .Btstclr, .Btstnot:
		return OP_TYPE_AND
	case .Bnot, .Xor:
		return OP_TYPE_XOR
	case .Or:
		return OP_TYPE_OR
	case .Not:
		return OP_TYPE_NOT
	case .B:
		return OP_TYPE_UJMP
	case .Call:
		return OP_TYPE_UCALL
	case .Reset, .Trap:
		return OP_TYPE_TRAP
	case .Intr:
		return OP_TYPE_SWI
	case .Ret, .Reti:
		return OP_TYPE_RET
	case .Bcc:
		return OP_TYPE_CJMP
	case .Callcc:
		return OP_TYPE_CCALL
	case .Retcc:
		return OP_TYPE_CRET
	}
	return OP_TYPE_NULL
}

// c55_decode() finds the instructions, see c55_instructions().
@(export)
c55x_arch_desc: C55_Family = {
	arch      = .C55x,
	cpu_name  = "c55x",
	insn_len  = c55x_instruction_length,
	reg_info  = c55x_register_info,
	mnemonic  = c55x_mnemonic,
	op_type   = c55x_operation_type,
	mem       = {addr_unit_log2 = 1, ptr_width = 23, page_reg = "dph"},
	fill_dual = c55x_fill_dual,
}

// Analyse one instruction. Returns its size, or zero without any code. Unknown
// instructions are illegal and have the size of one byte.
c55_analyse :: proc "contextless" (family: ^C55_Family, op: ^Analysis_Op, address: u64, code: []u8, mask: c.uint) -> int {
	if op == nil || len(code) == 0 {
		return 0
	}
	op.addr = address
	instruction: C55_Instruction
	if !c55_decode(family, raw_data(code), c.int(len(code)), &instruction) {
		op.type = OP_TYPE_ILL
		op.size = 1
		return 1
	}
	op.type = OP_TYPE_NULL
	c55_fill_analysis(family, &instruction, op)
	if mask & OP_MASK_IL != 0 {
		op.il_op = c55_lift(family, &instruction, address)
	}
	return int(op.size)
}

@(export)
tms320_c55x_op_byte :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, buffer: [^]u8, length: c.int, mask: c.uint) -> c.int {
	return c.int(c55_analyse(&c55x_arch_desc, op, address, buffer[:max(length, 0)] if buffer != nil else nil, mask))
}
