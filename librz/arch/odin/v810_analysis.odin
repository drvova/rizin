// SPDX-FileCopyrightText: 2015 danielps
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
LINK_REGISTER :: 31

// OP_TYPE_NULL if there is no fitting type.
@(private = "file")
type_of :: proc "contextless" (instruction: ^V810_Instruction) -> u32 {
	#partial switch instruction.opcode {
	case .Mov, .Mov_Immediate, .Movhi, .Movea, .Load_System_Register, .Read_System_Register:
		return OP_TYPE_MOV
	case .Not:
		return OP_TYPE_NOT
	case .Div, .Divu:
		return OP_TYPE_DIV
	case .Or, .Ori:
		return OP_TYPE_OR
	case .Mul, .Mulu:
		return OP_TYPE_MUL
	case .Xor, .Xori:
		return OP_TYPE_XOR
	case .And, .Andi:
		return OP_TYPE_AND
	case .Cmp, .Cmp_Immediate:
		return OP_TYPE_CMP
	case .Sub:
		return OP_TYPE_SUB
	case .Add, .Addi, .Add_Immediate:
		return OP_TYPE_ADD
	case .Shr, .Shr_Immediate:
		return OP_TYPE_SHR
	case .Sar, .Sar_Immediate:
		return OP_TYPE_SAR
	case .Shl, .Shl_Immediate:
		return OP_TYPE_SHL
	case .Load_Byte, .Load_Half, .Load_Word:
		return OP_TYPE_LOAD
	case .Store_Byte, .Store_Half, .Store_Word:
		return OP_TYPE_STORE
	case .In_Byte, .In_Half, .In_Word, .Out_Byte, .Out_Half, .Out_Word:
		return OP_TYPE_IO
	case .Trap:
		return OP_TYPE_TRAP
	case .Reti:
		return OP_TYPE_RET
	case .Jmp:
		return OP_TYPE_RET if instruction.reg1 == LINK_REGISTER else OP_TYPE_UJMP
	case .Jal:
		return OP_TYPE_CALL
	case .Jr:
		return OP_TYPE_JMP
	case .Branch:
		#partial switch instruction.condition {
		case .Never:
			return OP_TYPE_NOP
		case .Always:
			return OP_TYPE_JMP
		}
		return OP_TYPE_CJMP
	}
	return OP_TYPE_NULL
}

v810_analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	instruction, ok := v810_decode(data[:max(length, 0)])
	if !ok {
		op.size = -1
		return -1
	}
	op.size = instruction.size
	op.addr = address
	if type := type_of(&instruction); type != OP_TYPE_NULL {
		op.type = type
	}
	is_jump := instruction.opcode == .Jr || instruction.opcode == .Jal
	if is_jump || instruction.opcode == .Branch && instruction.condition != .Never {
		op.jump = address + u64(i64(instruction.displacement))
		op.fail = address + u64(instruction.size)
	}
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		v810_print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	if mask & OP_MASK_ESIL != 0 {
		v810_append_esil(&op.esil, &instruction)
	}
	if mask & OP_MASK_IL != 0 {
		op.il_op = v810_lift(&instruction, u32(address))
	}
	return op.size
}
