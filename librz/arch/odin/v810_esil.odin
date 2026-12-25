// SPDX-FileCopyrightText: 2015 danielps
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of the V810.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Flag :: enum u8 {
	Carry,
	Overflow,
	Sign,
	Zero,
}

@(private = "file")
Flags :: bit_set[Flag;u8]

@(private = "file")
ARITHMETIC :: Flags{.Carry, .Overflow, .Sign, .Zero}

@(rodata, private = "file")
UPDATES := [Flag]cstring {
	.Carry    = ",31,$c,cy,:=",
	.Overflow = ",31,$o,ov,:=",
	.Sign     = ",31,$s,s,:=",
	.Zero     = ",$z,z,:=",
}

@(rodata, private = "file")
CLEARS := [Flag]cstring {
	.Carry    = ",0,cy,:=",
	.Overflow = ",0,ov,:=",
	.Sign     = ",0,s,:=",
	.Zero     = ",0,z,:=",
}

// nil is a branch which does nothing.
@(rodata, private = "file")
CONDITIONS := #partial [V810_Condition]cstring {
	.Overflow     = "ov",
	.Lower        = "cy",
	.Equal        = "z",
	.Not_Higher   = "cy,z,|",
	.Negative     = "s",
	.Always       = "1",
	.Less         = "s,ov,^",
	.Less_Equal   = "s,ov,^,z,|",
	.No_Overflow  = "ov,!",
	.Not_Lower    = "cy,!",
	.Not_Equal    = "z,!",
	.Higher       = "cy,z,|,!",
	.Positive     = "s,!",
	.Greater_Same = "s,ov,^,!",
	.Greater      = "s,ov,^,z,|,!",
}

@(private = "file")
append_flags :: proc "contextless" (out: ^util.String_Buffer, updated: Flags, cleared: Flags = {}) {
	for flag in updated {
		util.rz_strbuf_append(out, UPDATES[flag])
	}
	for flag in cleared {
		util.rz_strbuf_append(out, CLEARS[flag])
	}
}

// Append nothing for the instructions without an ESIL.
v810_append_esil :: proc "contextless" (out: ^util.String_Buffer, instruction: ^V810_Instruction) {
	reg1, reg2 := c.int(instruction.reg1), c.int(instruction.reg2)
	number := v810_sign_extend(u32(instruction.reg1), 5)
	half, offset := c.int(instruction.half), c.int(i16(instruction.half))
	displacement := instruction.displacement
	#partial switch instruction.opcode {
	case .Mov:
		util.rz_strbuf_appendf(out, "r%d,r%d,=", reg1, reg2)
	case .Mov_Immediate:
		util.rz_strbuf_appendf(out, "%d,r%d,=", number, reg2)
	case .Movhi:
		util.rz_strbuf_appendf(out, "16,%d,<<,r%d,+,r%d,=", half, reg1, reg2)
	case .Movea:
		util.rz_strbuf_appendf(out, "%d,r%d,+,r%d,=", offset, reg1, reg2)
	case .Not:
		util.rz_strbuf_appendf(out, "r%d,0xffffffff,^,r%d,=", reg1, reg2)
		append_flags(out, {.Sign, .Zero}, {.Overflow})
	case .Div:
		util.rz_strbuf_appendf(out, "32,r%d,~,32,r%d,~,~%%,32,r%d,~,32,r%d,~,~/,r%d,=,r30,:=", reg1, reg2, reg1, reg2, reg2)
		append_flags(out, {.Overflow, .Sign, .Zero})
	case .Divu:
		// The remainder is computed first, because the quotient replaces the dividend
		util.rz_strbuf_appendf(out, "r%d,r%d,%%,r%d,r%d,/=,r30,:=", reg1, reg2, reg1, reg2)
		append_flags(out, {.Overflow, .Sign, .Zero})
	case .Jmp:
		util.rz_strbuf_appendf(out, "r%d,pc,=", reg1)
	case .Or:
		util.rz_strbuf_appendf(out, "r%d,r%d,|=", reg1, reg2)
		append_flags(out, {.Sign, .Zero}, {.Overflow})
	case .Ori:
		util.rz_strbuf_appendf(out, "%d,r%d,|,r%d,=", half, reg1, reg2)
		append_flags(out, {.Sign, .Zero}, {.Overflow})
	case .Mul:
		util.rz_strbuf_appendf(out, "32,32,r%d,~,32,r%d,~,*,>>,r%d,r%d,*=,r30,:=", reg1, reg2, reg1, reg2)
		append_flags(out, {.Overflow, .Sign, .Zero})
	case .Mulu:
		util.rz_strbuf_appendf(out, "32,r%d,r%d,*,>>,r%d,r%d,*=,r30,:=", reg1, reg2, reg1, reg2)
		append_flags(out, {.Overflow, .Sign, .Zero})
	case .Xor:
		util.rz_strbuf_appendf(out, "r%d,r%d,^=", reg1, reg2)
		append_flags(out, {.Sign, .Zero}, {.Overflow})
	case .Xori:
		util.rz_strbuf_appendf(out, "%d,r%d,^,r%d,=", half, reg1, reg2)
		append_flags(out, {.Sign, .Zero}, {.Overflow})
	case .And:
		util.rz_strbuf_appendf(out, "r%d,r%d,&=", reg1, reg2)
		append_flags(out, {.Sign, .Zero}, {.Overflow})
	case .Andi:
		util.rz_strbuf_appendf(out, "%d,r%d,&,r%d,=", half, reg1, reg2)
		append_flags(out, {.Zero}, {.Overflow, .Sign})
	case .Cmp:
		util.rz_strbuf_appendf(out, "r%d,r%d,==", reg1, reg2)
		append_flags(out, ARITHMETIC)
	case .Cmp_Immediate:
		util.rz_strbuf_appendf(out, "%d,r%d,==", number, reg2)
		append_flags(out, ARITHMETIC)
	case .Sub:
		util.rz_strbuf_appendf(out, "r%d,r%d,-=", reg1, reg2)
		append_flags(out, ARITHMETIC)
	case .Add:
		util.rz_strbuf_appendf(out, "r%d,r%d,+=", reg1, reg2)
		append_flags(out, ARITHMETIC)
	case .Addi:
		util.rz_strbuf_appendf(out, "%d,r%d,+,r%d,=", offset, reg1, reg2)
		append_flags(out, ARITHMETIC)
	case .Add_Immediate:
		util.rz_strbuf_appendf(out, "%d,r%d,+=", number, reg2)
		append_flags(out, ARITHMETIC)
	case .Shr:
		util.rz_strbuf_appendf(out, "r%d,r%d,>>=", reg1, reg2)
		append_flags(out, {.Carry, .Sign, .Zero}, {.Overflow})
	case .Shr_Immediate:
		util.rz_strbuf_appendf(out, "%d,r%d,>>=", reg1, reg2)
		append_flags(out, {.Carry, .Sign, .Zero}, {.Overflow})
	case .Sar:
		util.rz_strbuf_appendf(out, "31,r%d,>>,?{,r%d,32,-,r%d,1,<<,--,<<,}{,0,},r%d,r%d,>>,|,r%d,=", reg2, reg1, reg1, reg1, reg2, reg2)
		append_flags(out, {.Carry, .Sign, .Zero}, {.Overflow})
	case .Sar_Immediate:
		util.rz_strbuf_appendf(out, "31,r%d,>>,?{,%d,32,-,%d,1,<<,--,<<,}{,0,},%d,r%d,>>,|,r%d,=", reg2, reg1, reg1, reg1, reg2, reg2)
		append_flags(out, {.Carry, .Sign, .Zero}, {.Overflow})
	case .Shl:
		util.rz_strbuf_appendf(out, "r%d,r%d,<<=", reg1, reg2)
		append_flags(out, {.Carry, .Sign, .Zero}, {.Overflow})
	case .Shl_Immediate:
		util.rz_strbuf_appendf(out, "%d,r%d,<<=", reg1, reg2)
		append_flags(out, {.Carry, .Sign, .Zero}, {.Overflow})
	case .Load_Byte:
		util.rz_strbuf_appendf(out, "r%d,%d,+,[1],DUP,0x80,&,?{,0xffffff00,|,},r%d,=", reg1, offset, reg2)
	case .Load_Half:
		util.rz_strbuf_appendf(out, "r%d,%d,+,0xfffffffe,&,[2],DUP,0x8000,&,?{,0xffff0000,|,},r%d,=", reg1, offset, reg2)
	case .Load_Word:
		util.rz_strbuf_appendf(out, "r%d,%d,+,0xfffffffc,&,[4],r%d,=", reg1, offset, reg2)
	case .Store_Byte:
		util.rz_strbuf_appendf(out, "r%d,r%d,%d,+,=[1]", reg2, reg1, offset)
	case .Store_Half:
		util.rz_strbuf_appendf(out, "r%d,r%d,%d,+,0xfffffffe,&,=[2]", reg2, reg1, offset)
	case .Store_Word:
		util.rz_strbuf_appendf(out, "r%d,r%d,%d,+,=[4]", reg2, reg1, offset)
	case .Trap:
		util.rz_strbuf_appendf(out, "%d,TRAP", reg1)
	case .Jal:
		util.rz_strbuf_appendf(out, "$$,4,+,r31,=,$$,%d,+,pc,=", displacement)
	case .Jr:
		util.rz_strbuf_appendf(out, "$$,%d,+,pc,=", displacement)
	case .Branch:
		if condition := CONDITIONS[instruction.condition]; condition != nil {
			util.rz_strbuf_appendf(out, "%s,?{,$$,%d,+,pc,=,}", condition, displacement)
		}
	}
}
