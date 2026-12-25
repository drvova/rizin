// SPDX-FileCopyrightText: 2012-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the V850.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(rodata, private = "file")
CONDITIONS := [V850_Condition]cstring {
	.Overflow      = "ov",
	.Lower         = "cy",
	.Equal         = "z",
	.Not_Higher    = "cy,z,|",
	.Negative      = "s",
	.Always        = "1",
	.Less          = "s,ov,^",
	.Less_Equal    = "s,ov,^,z,|",
	.No_Overflow   = "ov,!",
	.Not_Lower     = "cy,!",
	.Not_Equal     = "z,!",
	.Higher        = "cy,z,|,!",
	.Positive      = "s,!",
	.Saturated     = "sat",
	.Greater_Equal = "s,ov,^,!",
	.Greater       = "s,ov,^,z,|,!",
}

// r0 is always zero. This is the last operation, because the flags need the result.
@(private = "file")
restore_zero :: proc "contextless" (out: ^util.String_Buffer, written: u8) {
	if written == V850_ZERO {
		util.rz_strbuf_append(out, ",0,r0,:=")
	}
}

@(private = "file")
append_sign_and_zero :: proc "contextless" (out: ^util.String_Buffer) {
	util.rz_strbuf_append(out, ",31,$s,s,:=,$z,z,:=")
}

@(private = "file")
append_logic_flags :: proc "contextless" (out: ^util.String_Buffer) {
	append_sign_and_zero(out)
	util.rz_strbuf_append(out, ",0,ov,:=")
}

@(private = "file")
append_addition_flags :: proc "contextless" (out: ^util.String_Buffer) {
	util.rz_strbuf_append(out, ",31,$c,cy,:=,31,$o,ov,:=")
	append_sign_and_zero(out)
}

// $c and $o are only right for an addition.
@(private = "file")
append_subtraction_flags :: proc "contextless" (out: ^util.String_Buffer) {
	util.rz_strbuf_append(out, ",32,$b,cy,:=,32,$b,31,$b,^,ov,:=")
	append_sign_and_zero(out)
}

// Combine reg1, and reg2 or the number, in reg2.
@(private = "file")
append_logic :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction, operator: cstring) {
	first, second := v850_register(instruction.reg1), v850_register(instruction.reg2)
	if instruction.operands == .Number_12 {
		util.rz_strbuf_appendf(out, "%u,%s,%s,%s,=", instruction.number, first, operator, second)
	} else {
		util.rz_strbuf_appendf(out, "%s,%s,%s=", first, second, operator)
	}
	append_logic_flags(out)
	restore_zero(out, instruction.reg2)
}

// Shift reg2. CY is the last bit which is shifted out.
@(private = "file")
append_shift :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction, operator: cstring) {
	distance: cstring = "%d" if instruction.operands == .Number_2 else "31,%s,&"
	append_distance :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction, format: cstring) {
		if instruction.operands == .Number_2 {
			util.rz_strbuf_appendf(out, format, instruction.number)
		} else {
			util.rz_strbuf_appendf(out, format, v850_register(instruction.reg1))
		}
	}
	destination := v850_destination(instruction)
	source := v850_register(instruction.reg2)
	append_distance(out, instruction, distance)
	util.rz_strbuf_append(out, ",?{,1,")
	if instruction.opcode == .Shl {
		append_distance(out, instruction, distance)
		util.rz_strbuf_append(out, ",32,-")
	} else {
		util.rz_strbuf_append(out, "1,")
		append_distance(out, instruction, distance)
		util.rz_strbuf_append(out, ",-")
	}
	util.rz_strbuf_appendf(out, ",%s,>>,&,}{,0,},cy,:=,", source)
	append_distance(out, instruction, distance)
	util.rz_strbuf_appendf(out, ",%s,%s,%s,=", source, operator, v850_register(destination))
	append_logic_flags(out)
	restore_zero(out, destination)
}

// Store a register at an offset from the address of the instruction. The number
// has no sign, so that variables on the stack are found.
@(private = "file")
append_store :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction, register: u8, offset: i64, size: c.int) {
	displacement := i64(instruction.number) + offset
	util.rz_strbuf_appendf(
		out,
		"%s,0x%x,%s,%s,0xffffffff,&,=[%u]",
		v850_register(register),
		u32(abs(displacement)),
		v850_register(instruction.reg1),
		cstring("-") if displacement < 0 else cstring("+"),
		size,
	)
}

// Clear or invert one bit of a byte. Z is set if the bit was zero.
@(private = "file")
append_bit :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction) {
	append_mask :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction) {
		if instruction.operands == .Bit_Memory {
			util.rz_strbuf_appendf(out, "%u,", c.uint(1) << (instruction.reg2 & 7))
		} else {
			util.rz_strbuf_appendf(out, "7,%s,&,1,<<,", v850_register(instruction.reg2))
		}
	}
	append_address :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction) {
		if instruction.operands == .Bit_Memory {
			util.rz_strbuf_appendf(out, "%d,%s,+,0xffffffff,&,", instruction.number, v850_register(instruction.reg1))
		} else {
			util.rz_strbuf_appendf(out, "%s,", v850_register(instruction.reg1))
		}
	}
	append_mask(out, instruction)
	append_address(out, instruction)
	util.rz_strbuf_append(out, "[1],&,!,z,:=,")
	append_mask(out, instruction)
	if instruction.opcode == .Clr1 {
		util.rz_strbuf_append(out, "0xff,^,")
	}
	append_address(out, instruction)
	util.rz_strbuf_append(out, "[1],&," if instruction.opcode == .Clr1 else "[1],^,")
	append_address(out, instruction)
	util.rz_strbuf_append(out, "=[1]")
}

// Divide reg2 by the lower half of reg1.
@(private = "file")
append_division :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction) {
	first, second := v850_register(instruction.reg1), v850_register(instruction.reg2)
	has_remainder := instruction.operands == .Registers_123
	util.rz_strbuf_appendf(out, "0xffff,%s,&,0xffff,^,%s,0x80000000,^,|,!,0xffff,%s,&,!,|,ov,:=,", first, second, first)
	if has_remainder {
		// If both registers are the same, it holds the remainder
		util.rz_strbuf_appendf(out, "16,%s,~,32,%s,~,~%%,", first, second)
	}
	util.rz_strbuf_appendf(out, "16,%s,~,32,%s,~,~/,%s,=", first, second, second)
	append_sign_and_zero(out)
	if has_remainder {
		util.rz_strbuf_appendf(out, ",%s,:=", v850_register(instruction.reg3))
	}
	restore_zero(out, min(instruction.reg2, instruction.reg3) if has_remainder else instruction.reg2)
}

@(private = "file")
append_call :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction) {
	next := instruction.address + u32(instruction.size)
	if instruction.operands == .Indirect_1_Register_3 {
		util.rz_strbuf_appendf(out, "0x%x,%s,=,%s,pc,=", next, v850_register(instruction.reg3), v850_register(instruction.reg1))
		return
	}
	link := instruction.reg1 if instruction.operands == .Target_1 else instruction.reg2
	util.rz_strbuf_appendf(out, "0x%x,%s,=,0x%x,pc,=", next, v850_register(link), v850_target(instruction))
}

// Append nothing for the instructions without an ESIL.
v850_append_esil :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V850_Instruction) {
	first, second := v850_register(instruction.reg1), v850_register(instruction.reg2)
	number := instruction.number
	#partial switch instruction.opcode {
	case .Mov:
		if instruction.operands == .Registers_12 {
			util.rz_strbuf_appendf(out, "%s,%s,=", first, second)
		} else if instruction.operands == .Number_2 {
			util.rz_strbuf_appendf(out, "%u,%s,=", number, second)
		}
	case .Movea:
		util.rz_strbuf_appendf(out, "%d,%s,+,%s,=", number, first, second)
	case .St_B:
		append_store(out, instruction, instruction.reg2, 0, 1)
	case .St_H:
		append_store(out, instruction, instruction.reg2, 0, 2)
	case .St_W:
		append_store(out, instruction, instruction.reg2, 0, 4)
	case .St_Dw:
		// The pairs of registers start with an even one
		if instruction.reg2 & 1 == 0 {
			append_store(out, instruction, instruction.reg2, 0, 4)
			util.rz_strbuf_append(out, ",")
			append_store(out, instruction, instruction.reg2 + 1, 4, 4)
		}
	case .Not:
		util.rz_strbuf_appendf(out, "%s,0xffffffff,^,%s,=", first, second)
		append_logic_flags(out)
		restore_zero(out, instruction.reg2)
	case .Divh:
		append_division(out, instruction)
	case .Jmp:
		if instruction.operands == .Indirect_1 {
			util.rz_strbuf_appendf(out, "0xfffffffe,%s,&,pc,=", first)
		} else {
			util.rz_strbuf_appendf(out, "0x%x,%s,+,0xfffffffe,&,pc,=", number, first)
		}
	case .Jarl:
		append_call(out, instruction)
	case .Or, .Ori:
		append_logic(out, instruction, "|")
	case .Xor, .Xori:
		append_logic(out, instruction, "^")
	case .And, .Andi:
		append_logic(out, instruction, "&")
	case .Tst:
		util.rz_strbuf_appendf(out, "0,%s,%s,&,==", first, second)
		append_logic_flags(out)
	case .Cmp:
		if instruction.operands == .Registers_12 {
			util.rz_strbuf_appendf(out, "%s,%s,==", first, second)
		} else {
			util.rz_strbuf_appendf(out, "%d,%s,==", number, second)
		}
		append_subtraction_flags(out)
	case .Sub:
		util.rz_strbuf_appendf(out, "%s,%s,-=", first, second)
		append_subtraction_flags(out)
		restore_zero(out, instruction.reg2)
	case .Subr:
		// The comparison is for the flags, which need the minuend
		util.rz_strbuf_appendf(out, "%s,%s,==", second, first)
		append_subtraction_flags(out)
		util.rz_strbuf_appendf(out, ",%s,%s,-,%s,=", second, first, second)
		restore_zero(out, instruction.reg2)
	case .Add:
		if instruction.operands == .Registers_12 {
			util.rz_strbuf_appendf(out, "%s,%s,+=", first, second)
		} else {
			util.rz_strbuf_appendf(out, "%d,%s,+=", number, second)
		}
		append_addition_flags(out)
		restore_zero(out, instruction.reg2)
	case .Addi:
		util.rz_strbuf_appendf(out, "%s,%s,=,%d,%s,+=", first, second, number, second)
		append_addition_flags(out)
		restore_zero(out, instruction.reg2)
	case .Branch:
		util.rz_strbuf_appendf(out, "%s,?{,0x%x,pc,=,}", CONDITIONS[instruction.condition], v850_target(instruction))
	case .Clr1, .Not1:
		append_bit(out, instruction)
	case .Shl:
		append_shift(out, instruction, "<<")
	case .Shr:
		append_shift(out, instruction, ">>")
	case .Sar:
		append_shift(out, instruction, ">>>>")
	}
}
