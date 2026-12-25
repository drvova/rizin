// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"

@(rodata, private = "file")
TYPES := [Msp430_Operation]u32 {
	.Invalid = OP_TYPE_ILL,
	.Jump    = OP_TYPE_CJMP,
	.Rrc     = OP_TYPE_ROR,
	.Swpb    = OP_TYPE_UNK,
	.Rra     = OP_TYPE_ROR,
	.Sxt     = OP_TYPE_UNK,
	.Push    = OP_TYPE_PUSH,
	.Call    = OP_TYPE_UCALL,
	.Reti    = OP_TYPE_RET,
	.Mov     = OP_TYPE_MOV,
	.Add     = OP_TYPE_ADD,
	.Addc    = OP_TYPE_ADD,
	.Subc    = OP_TYPE_SUB,
	.Sub     = OP_TYPE_SUB,
	.Cmp     = OP_TYPE_CMP,
	.Dadd    = OP_TYPE_ADD,
	.Bit     = OP_TYPE_MOV,
	.Bic     = OP_TYPE_MOV,
	.Bis     = OP_TYPE_MOV,
	.Xor     = OP_TYPE_XOR,
	.And     = OP_TYPE_AND,
	.Adc     = OP_TYPE_ADD,
	.Br      = OP_TYPE_UJMP,
	.Clr     = OP_TYPE_MOV,
	.Clrn    = OP_TYPE_MOV,
	.Clrz    = OP_TYPE_MOV,
	.Dadc    = OP_TYPE_ADD,
	.Dec     = OP_TYPE_SUB,
	.Decd    = OP_TYPE_SUB,
	.Dint    = OP_TYPE_MOV,
	.Eint    = OP_TYPE_MOV,
	.Inc     = OP_TYPE_ADD,
	.Incd    = OP_TYPE_ADD,
	.Inv     = OP_TYPE_NOT,
	.Nop     = OP_TYPE_NOP,
	.Pop     = OP_TYPE_POP,
	.Ret     = OP_TYPE_RET,
	.Rla     = OP_TYPE_SHL,
	.Rlc     = OP_TYPE_ROL,
	.Sbc     = OP_TYPE_SUB,
	.Setc    = OP_TYPE_MOV,
	.Setn    = OP_TYPE_MOV,
	.Setz    = OP_TYPE_MOV,
	.Tst     = OP_TYPE_CMP,
}

@(private = "file")
is_number :: proc "contextless" (operand: ^Msp430_Operand) -> bool {
	return operand.mode == .Immediate || operand.mode == .Constant
}

msp430_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = -1
	op.nopcode = 1
	op.type = OP_TYPE_UNK
	op.family = .Cpu
	instruction, ok := msp430_decode(data[:max(length, 0)])
	if !ok {
		return -1
	}
	op.addr = address
	op.size = instruction.size
	op.type = TYPES[instruction.operation]
	#partial switch instruction.operation {
	case .Jump:
		if instruction.condition == .Always {
			op.type = OP_TYPE_JMP
		}
		op.jump = address + u64(i64(instruction.displacement))
		op.fail = address + 2
	case .Call:
		op.fail = address + u64(instruction.size)
		if is_number(&instruction.destination) {
			op.type = OP_TYPE_CALL
			op.jump = u64(instruction.destination.value)
		}
	case .Br:
		if is_number(&instruction.source) {
			op.type = OP_TYPE_JMP
			op.jump = u64(instruction.source.value)
		}
	}
	if mask & OP_MASK_IL != 0 && instruction.operation != .Invalid {
		op.il_op = msp430_lift(&instruction, address)
	}
	return op.size
}
