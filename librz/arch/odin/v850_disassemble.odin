// SPDX-FileCopyrightText: 2014-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The text of the instructions of the V850.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(rodata, private = "file")
MNEMONICS := [V850_Opcode]cstring {
	.Mov        = "mov",
	.Not        = "not",
	.Divh       = "divh",
	.Jmp        = "jmp",
	.Satsubr    = "satsubr",
	.Satsub     = "satsub",
	.Satadd     = "satadd",
	.Mulh       = "mulh",
	.Or         = "or",
	.Xor        = "xor",
	.And        = "and",
	.Tst        = "tst",
	.Subr       = "subr",
	.Sub        = "sub",
	.Add        = "add",
	.Cmp        = "cmp",
	.Sld_B      = "sld.b",
	.Sst_B      = "sst.b",
	.Sld_H      = "sld.h",
	.Sst_H      = "sst.h",
	.Sld_W      = "sld.w",
	.Sst_W      = "sst.w",
	.Branch     = "b",
	.Addi       = "addi",
	.Movea      = "movea",
	.Movhi      = "movhi",
	.Satsubi    = "satsubi",
	.Ori        = "ori",
	.Xori       = "xori",
	.Andi       = "andi",
	.Mulhi      = "mulhi",
	.Ld_B       = "ld.b",
	.Ld_H       = "ld.h",
	.Ld_W       = "ld.w",
	.Ld_Bu      = "ld.bu",
	.Ld_Hu      = "ld.hu",
	.Ld_Dw      = "ld.dw",
	.Sld_Bu     = "sld.bu",
	.Sld_Hu     = "sld.hu",
	.St_B       = "st.b",
	.St_H       = "st.h",
	.St_W       = "st.w",
	.St_Dw      = "st.dw",
	.Mulu       = "mulu",
	.Mac        = "mac",
	.Macu       = "macu",
	.Adf        = "adf",
	.Sbf        = "sbf",
	.Bins       = "bins",
	.Bsh        = "bsh",
	.Bsw        = "bsw",
	.Cmov       = "cmov",
	.Hsh        = "hsh",
	.Hsw        = "hsw",
	.Rotl       = "rotl",
	.Sar        = "sar",
	.Sasf       = "sasf",
	.Setf       = "setf",
	.Shl        = "shl",
	.Shr        = "shr",
	.Sxb        = "sxb",
	.Sxh        = "sxh",
	.Zxb        = "zxb",
	.Zxh        = "zxh",
	.Sch0l      = "sch0l",
	.Sch0r      = "sch0r",
	.Sch1l      = "sch1l",
	.Sch1r      = "sch1r",
	.Divhu      = "divhu",
	.Divu       = "divu",
	.Divq       = "divq",
	.Divqu      = "divqu",
	.Loop       = "loop",
	.Set1       = "set1",
	.Not1       = "not1",
	.Clr1       = "clr1",
	.Tst1       = "tst1",
	.Jarl       = "jarl",
	.Jr         = "jr",
	.Div        = "div",
	.Mul        = "mul",
	.Callt      = "callt",
	.Caxi       = "caxi",
	.Cll        = "cll",
	.Ctret      = "ctret",
	.Di         = "di",
	.Dispose    = "dispose",
	.Ei         = "ei",
	.Eiret      = "eiret",
	.Feret      = "feret",
	.Fetrap     = "fetrap",
	.Halt       = "halt",
	.Ldsr       = "ldsr",
	.Ldl_W      = "ldl.w",
	.Nop        = "nop",
	.Popsp      = "popsp",
	.Prepare    = "prepare",
	.Pushsp     = "pushsp",
	.Rie        = "rie",
	.Snooze     = "snooze",
	.Stsr       = "stsr",
	.Stc_W      = "stc.w",
	.Switch     = "switch",
	.Synce      = "synce",
	.Synci      = "synci",
	.Syncm      = "syncm",
	.Syncp      = "syncp",
	.Syscall    = "syscall",
	.Trap       = "trap",
	.Cache      = "cache",
	.Pref       = "pref",
	.Absf_D     = "absf.d",
	.Absf_S     = "absf.s",
	.Addf_D     = "addf.d",
	.Addf_S     = "addf.s",
	.Ceilf_Dl   = "ceilf.dl",
	.Ceilf_Dul  = "ceilf.dul",
	.Ceilf_Duw  = "ceilf.duw",
	.Ceilf_Dw   = "ceilf.dw",
	.Ceilf_Sl   = "ceilf.sl",
	.Ceilf_Sul  = "ceilf.sul",
	.Ceilf_Suw  = "ceilf.suw",
	.Ceilf_Sw   = "ceilf.sw",
	.Cmovf_D    = "cmovf.d",
	.Cmovf_S    = "cmovf.s",
	.Cmpf_D     = "cmpf.d",
	.Cmpf_S     = "cmpf.s",
	.Cvtf_Dl    = "cvtf.dl",
	.Cvtf_Ds    = "cvtf.ds",
	.Cvtf_Dul   = "cvtf.dul",
	.Cvtf_Duw   = "cvtf.duw",
	.Cvtf_Dw    = "cvtf.dw",
	.Cvtf_Ld    = "cvtf.ld",
	.Cvtf_Ls    = "cvtf.ls",
	.Cvtf_Sd    = "cvtf.sd",
	.Cvtf_Sl    = "cvtf.sl",
	.Cvtf_Sul   = "cvtf.sul",
	.Cvtf_Suw   = "cvtf.suw",
	.Cvtf_Sw    = "cvtf.sw",
	.Cvtf_Uld   = "cvtf.uld",
	.Cvtf_Uls   = "cvtf.uls",
	.Cvtf_Uwd   = "cvtf.uwd",
	.Cvtf_Uws   = "cvtf.uws",
	.Cvtf_Wd    = "cvtf.wd",
	.Cvtf_Ws    = "cvtf.ws",
	.Divf_D     = "divf.d",
	.Divf_S     = "divf.s",
	.Floorf_Dl  = "floorf.dl",
	.Floorf_Dul = "floorf.dul",
	.Floorf_Duw = "floorf.duw",
	.Floorf_Dw  = "floorf.dw",
	.Floorf_Sl  = "floorf.sl",
	.Floorf_Sul = "floorf.sul",
	.Floorf_Suw = "floorf.suw",
	.Floorf_Sw  = "floorf.sw",
	.Maddf_S    = "maddf.s",
	.Maxf_D     = "maxf.d",
	.Maxf_S     = "maxf.s",
	.Minf_D     = "minf.d",
	.Minf_S     = "minf.s",
	.Msubf_S    = "msubf.s",
	.Mulf_D     = "mulf.d",
	.Mulf_S     = "mulf.s",
	.Negf_D     = "negf.d",
	.Negf_S     = "negf.s",
	.Nmaddf_S   = "nmaddf.s",
	.Nmsubf_S   = "nmsubf.s",
	.Recipf_D   = "recipf.d",
	.Recipf_S   = "recipf.s",
	.Rsqrtf_D   = "rsqrtf.d",
	.Rsqrtf_S   = "rsqrtf.s",
	.Sqrtf_D    = "sqrtf.d",
	.Sqrtf_S    = "sqrtf.s",
	.Subf_D     = "subf.d",
	.Subf_S     = "subf.s",
	.Trfsr      = "trfsr",
	.Trncf_Dl   = "trncf.dl",
	.Trncf_Dul  = "trncf.dul",
	.Trncf_Duw  = "trncf.duw",
	.Trncf_Dw   = "trncf.dw",
	.Trncf_Sl   = "trncf.sl",
	.Trncf_Sul  = "trncf.sul",
	.Trncf_Suw  = "trncf.suw",
	.Trncf_Sw   = "trncf.sw",
}

@(rodata, private = "file")
CONDITIONS := [V850_Condition]cstring {
	.Overflow      = "v",
	.Lower         = "l",
	.Equal         = "e",
	.Not_Higher    = "nh",
	.Negative      = "n",
	.Always        = "r",
	.Less          = "lt",
	.Less_Equal    = "le",
	.No_Overflow   = "nv",
	.Not_Lower     = "nl",
	.Not_Equal     = "ne",
	.Higher        = "h",
	.Positive      = "p",
	.Saturated     = "sa",
	.Greater_Equal = "ge",
	.Greater       = "gt",
}

@(rodata, private = "file")
FLOAT_CONDITIONS := [16]cstring {
	"f",
	"un",
	"eq",
	"ueq",
	"olt",
	"ult",
	"ole",
	"ule",
	"sf",
	"ngle",
	"seq",
	"ngl",
	"lt",
	"nge",
	"le",
	"ngt",
}

// Append the registers in braces. Neighbours are shown as a range.
@(private = "file")
append_saved_registers :: proc "contextless" (buffer: ^util.String_Buffer, saved: V850_Register_Set) {
	util.rz_strbuf_append(buffer, "{")
	is_first := true
	for register := 0; register < 32; register += 1 {
		if register not_in saved {
			continue
		}
		last := register
		for (last < 31 && last + 1 in saved) {
			last += 1
		}
		if !is_first {
			util.rz_strbuf_append(buffer, ", ")
		}
		is_first = false
		util.rz_strbuf_append(buffer, v850_register(u8(register)))
		if last > register {
			util.rz_strbuf_appendf(buffer, " - %s", v850_register(u8(last)))
		}
		register = last
	}
	util.rz_strbuf_append(buffer, "}")
}

@(private = "file")
append_system_register :: proc "contextless" (buffer: ^util.String_Buffer, index, selection: u8) {
	if name := v850_system_register(index, selection); name != nil {
		util.rz_strbuf_append(buffer, name)
	} else {
		util.rz_strbuf_appendf(buffer, "%u", c.uint(index))
	}
}

@(private = "file")
append_operands :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^V850_Instruction) {
	first, second := v850_register(instruction.reg1), v850_register(instruction.reg2)
	third, number := v850_register(instruction.reg3), instruction.number
	switch instruction.operands {
	case .None:
	case .Register_1:
		util.rz_strbuf_append(buffer, first)
	case .Registers_12:
		util.rz_strbuf_appendf(buffer, "%s, %s", first, second)
	case .Registers_23:
		util.rz_strbuf_appendf(buffer, "%s, %s", second, third)
	case .Registers_123:
		util.rz_strbuf_appendf(buffer, "%s, %s, %s", first, second, third)
	case .Registers_1234:
		util.rz_strbuf_appendf(buffer, "%s, %s, %s, %s", first, second, third, v850_register(instruction.reg4))
	case .Number_2:
		util.rz_strbuf_appendf(buffer, "%d, %s", number, second)
	case .Number_12:
		util.rz_strbuf_appendf(buffer, "%d, %s, %s", number, first, second)
	case .Number_23:
		util.rz_strbuf_appendf(buffer, "%d, %s, %s", number, second, third)
	case .Hex_Number_1:
		util.rz_strbuf_appendf(buffer, "0x%x, %s", number, first)
	case .Hex_Number_12:
		util.rz_strbuf_appendf(buffer, "0x%x, %s, %s", number, first, second)
	case .Indirect_1:
		util.rz_strbuf_appendf(buffer, "[%s]", first)
	case .Indirect_1_Register_3:
		util.rz_strbuf_appendf(buffer, "[%s], %s", first, third)
	case .Indirect_1_Registers_23:
		util.rz_strbuf_appendf(buffer, "[%s], %s, %s", first, second, third)
	case .Register_3_Indirect_1:
		util.rz_strbuf_appendf(buffer, "%s, [%s]", third, first)
	case .Displacement_1:
		util.rz_strbuf_appendf(buffer, "0x%x[%s]", number, first)
	case .Load:
		util.rz_strbuf_appendf(buffer, "%d[%s], %s", number, first, second)
	case .Store:
		util.rz_strbuf_appendf(buffer, "%s, %d[%s]", second, number, first)
	case .Bit_Memory:
		util.rz_strbuf_appendf(buffer, "%d, %d[%s]", c.int(instruction.reg2 & 7), number, first)
	case .Bit_Register:
		util.rz_strbuf_appendf(buffer, "%s, [%s]", second, first)
	case .Target:
		util.rz_strbuf_appendf(buffer, "0x%x", v850_target(instruction))
	case .Target_1:
		util.rz_strbuf_appendf(buffer, "0x%x, %s", v850_target(instruction), first)
	case .Target_2:
		util.rz_strbuf_appendf(buffer, "0x%x, %s", v850_target(instruction), second)
	case .Loop:
		util.rz_strbuf_appendf(buffer, "%s, %d", first, number)
	case .Condition_2:
		util.rz_strbuf_appendf(buffer, "%s, %s", CONDITIONS[instruction.condition], second)
	case .Condition_123:
		util.rz_strbuf_appendf(buffer, "%s, %s, %s, %s", CONDITIONS[instruction.condition], first, second, third)
	case .Condition_Number_23:
		util.rz_strbuf_appendf(buffer, "%s, %d, %s, %s", CONDITIONS[instruction.condition], number, second, third)
	case .Bit_Field:
		util.rz_strbuf_appendf(buffer, "%s, %d, %d, %s", first, number, c.int(instruction.width), second)
	case .Read_System_Register:
		append_system_register(buffer, instruction.reg1, instruction.reg3)
		util.rz_strbuf_appendf(buffer, ", %s, %d", second, c.int(instruction.reg3))
	case .Load_System_Register:
		util.rz_strbuf_appendf(buffer, "%s, ", first)
		append_system_register(buffer, instruction.reg2, instruction.reg3)
		util.rz_strbuf_appendf(buffer, ", %d", c.int(instruction.reg3))
	case .Register_Range:
		util.rz_strbuf_appendf(buffer, "%d-%d", c.int(instruction.reg1), c.int(instruction.reg3))
	case .Priorities:
		util.rz_strbuf_appendf(buffer, "%d, %d", c.int(instruction.reg2), c.int(instruction.reg1 & 0xf))
	case .Decimal, .Flag:
		util.rz_strbuf_appendf(buffer, "%d", number)
	case .Hex:
		util.rz_strbuf_appendf(buffer, "0x%x", number)
	case .Hex_Byte:
		util.rz_strbuf_appendf(buffer, "0x%02x", number)
	case .Hex_Byte_Indirect_1:
		util.rz_strbuf_appendf(buffer, "0x%02x, [%s]", number, first)
	case .Dispose:
		util.rz_strbuf_appendf(buffer, "%d, ", c.int(instruction.frame))
		append_saved_registers(buffer, instruction.saved)
		if instruction.reg1 != V850_ZERO {
			util.rz_strbuf_appendf(buffer, ", %s", first)
		}
	case .Prepare, .Prepare_Stack_Pointer, .Prepare_Number:
		append_saved_registers(buffer, instruction.saved)
		util.rz_strbuf_appendf(buffer, ", %d", c.int(instruction.frame))
		if instruction.operands == .Prepare_Stack_Pointer {
			util.rz_strbuf_append(buffer, ", sp")
		} else if instruction.operands == .Prepare_Number {
			util.rz_strbuf_appendf(buffer, ", %d", number)
		}
	case .Flag_Registers_123:
		util.rz_strbuf_appendf(buffer, "%d, %s, %s, %s", number, first, second, third)
	case .Float_Comparison:
		util.rz_strbuf_appendf(buffer, "%s, %s, %s, %d", FLOAT_CONDITIONS[instruction.reg3 & 0xf], second, first, number)
	}
}

// Set the text of the buffer. The space after the mnemonic is always there.
v850_print :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^V850_Instruction) {
	condition: cstring = CONDITIONS[instruction.condition] if instruction.opcode == .Branch else ""
	util.rz_strbuf_setf(buffer, "%s%s ", MNEMONICS[instruction.opcode], condition)
	append_operands(buffer, instruction)
}
