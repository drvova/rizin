// SPDX-FileCopyrightText: 2023 Bastian Engel <bastian.engel00@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Decodes the instructions of RL78 and prints their text.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
SFR_BASE :: 0xfff00
@(private = "file")
SHORT_ADDRESS_BASE :: 0xffe20

@(rodata, private = "file")
operation_names := [RL78_Operation]cstring {
	.None  = "",
	.Add   = "add",
	.Addc  = "addc",
	.Addw  = "addw",
	.And   = "and",
	.And1  = "and1",
	.Bc    = "bc",
	.Bf    = "bf",
	.Bh    = "bh",
	.Bnc   = "bnc",
	.Bnh   = "bnh",
	.Bnz   = "bnz",
	.Br    = "br",
	.Brk   = "brk",
	.Bt    = "bt",
	.Btclr = "btclr",
	.Bz    = "bz",
	.Call  = "call",
	.Callt = "callt",
	.Clrb  = "clrb",
	.Clrw  = "clrw",
	.Clr1  = "clr1",
	.Cmp   = "cmp",
	.Cmps  = "cmps",
	.Cmpw  = "cmpw",
	.Cmp0  = "cmp0",
	.Dec   = "dec",
	.Decw  = "decw",
	.Di    = "di",
	.Divhu = "divhu",
	.Divwu = "divwu",
	.Ei    = "ei",
	.Halt  = "halt",
	.Inc   = "inc",
	.Incw  = "incw",
	.Mach  = "mach",
	.Machu = "machu",
	.Mov   = "mov",
	.Movs  = "movs",
	.Movw  = "movw",
	.Mov1  = "mov1",
	.Mulh  = "mulh",
	.Mulhu = "mulhu",
	.Mulu  = "mulu",
	.Nop   = "nop",
	.Not1  = "not1",
	.Oneb  = "oneb",
	.Onew  = "onew",
	.Or    = "or",
	.Or1   = "or1",
	.Pop   = "pop",
	.Push  = "push",
	.Ret   = "ret",
	.Retb  = "retb",
	.Reti  = "reti",
	.Rol   = "rol",
	.Rolc  = "rolc",
	.Rolwc = "rolwc",
	.Ror   = "ror",
	.Rorc  = "rorc",
	.Sar   = "sar",
	.Sarw  = "sarw",
	.Sel   = "sel",
	.Set1  = "set1",
	.Shl   = "shl",
	.Shlw  = "shlw",
	.Shr   = "shr",
	.Shrw  = "shrw",
	.Skc   = "skc",
	.Skh   = "skh",
	.Sknc  = "sknc",
	.Sknh  = "sknh",
	.Sknz  = "sknz",
	.Skz   = "skz",
	.Stop  = "stop",
	.Sub   = "sub",
	.Subc  = "subc",
	.Subw  = "subw",
	.Xch   = "xch",
	.Xchw  = "xchw",
	.Xor   = "xor",
	.Xor1  = "xor1",
}

@(rodata, private = "file")
label_names := [RL78_Label]cstring {
	.None        = "",
	.X           = "x",
	.A           = "a",
	.C           = "c",
	.B           = "b",
	.E           = "e",
	.D           = "d",
	.L           = "l",
	.H           = "h",
	.AX          = "ax",
	.BC          = "bc",
	.DE          = "de",
	.HL          = "hl",
	.MEM         = "mem",
	.PMC         = "pmc",
	.ES          = "es",
	.CS          = "cs",
	.PSW         = "psw",
	.SPH         = "sph",
	.SPL         = "spl",
	.PC          = "pc",
	.Control_PSW = "psw",
	.SP          = "sp",
	.RB0         = "rb0",
	.RB1         = "rb1",
	.RB2         = "rb2",
	.RB3         = "rb3",
	.CY          = "cy",
	.AC          = "ac",
	.Z           = "z",
}

// Decodes the instruction at the start of `code`. Returns the number of bytes it read,
// also if they are no valid instruction.
rl78_decode :: proc "contextless" (code: []u8) -> (instruction: RL78_Instruction, size: int, ok: bool) {
	byte := next_byte(code, &size) or_return
	extended := byte == 0x11
	if extended {
		byte = next_byte(code, &size) or_return
	}

	if size + 1 < len(code) {
		operation := three_byte_operation(byte, code[size], code[size + 1])
		if operation != .None {
			return {operation = operation}, size + 2, true
		}
	}

	page: int
	switch byte {
	case 0x61:
		page = 1
	case 0x71:
		page = 2
	case 0x31:
		page = 3
	}
	if page != 0 {
		byte = next_byte(code, &size) or_return
	}
	instruction = rl78_instructions[page * 256 + int(byte)]
	if instruction.operation == .None {
		return
	}
	decode_operand(&instruction.first, code, &size) or_return
	decode_operand(&instruction.second, code, &size) or_return
	if extended {
		if has_data_address(instruction.first) {
			instruction.first.extended = true
		} else if has_data_address(instruction.second) {
			instruction.second.extended = true
		}
	}
	return instruction, size, true
}

// Appends the text of a valid instruction.
rl78_print :: proc "contextless" (text: ^util.String_Buffer, instruction: ^RL78_Instruction) {
	util.rz_strbuf_append(text, operation_names[instruction.operation])
	if instruction.first.type == .None {
		return
	}
	util.rz_strbuf_append(text, " ")
	print_operand(text, &instruction.first)
	if instruction.second.type == .None {
		return
	}
	util.rz_strbuf_append(text, ", ")
	print_operand(text, &instruction.second)
}

@(private = "file")
next_byte :: #force_inline proc "contextless" (code: []u8, size: ^int) -> (byte: u8, ok: bool) {
	if size^ >= len(code) {
		return
	}
	byte = code[size^]
	size^ += 1
	return byte, true
}

// The instructions which are not in the maps. `ei` and `di` are other names of
// `set1 psw.7` and `clr1 psw.7`.
@(private = "file")
three_byte_operation :: proc "contextless" (first, second, third: u8) -> RL78_Operation {
	switch u32(first) << 16 | u32(second) << 8 | u32(third) {
	case 0xcefb01:
		return .Mulhu
	case 0xcefb02:
		return .Mulh
	case 0xcefb03:
		return .Divhu
	case 0xcefb0b:
		return .Divwu
	case 0xcefb05:
		return .Machu
	case 0xcefb06:
		return .Mach
	case 0x717afa:
		return .Ei
	case 0x717bfa:
		return .Di
	}
	return .None
}

@(private = "file")
decode_operand :: proc "contextless" (operand: ^RL78_Operand, code: []u8, size: ^int) -> bool {
	#partial switch operand.type {
	case .Immediate_8, .Relative_8, .Based_8:
		operand.value = i32(next_byte(code, size) or_return)
	case .SFR:
		operand.value = SFR_BASE + i32(next_byte(code, size) or_return)
	case .Short_Address:
		operand.value = SHORT_ADDRESS_BASE + i32(next_byte(code, size) or_return)
	case .Immediate_16, .Absolute_16, .Relative_16, .Based_16:
		low := next_byte(code, size) or_return
		high := next_byte(code, size) or_return
		operand.value = i32(high) << 8 | i32(low)
	case .Absolute_20:
		low := next_byte(code, size) or_return
		middle := next_byte(code, size) or_return
		high := next_byte(code, size) or_return
		operand.value = i32(high & 0xf) << 16 | i32(middle) << 8 | i32(low)
	}
	return true
}

@(private = "file")
has_data_address :: proc "contextless" (operand: RL78_Operand) -> bool {
	#partial switch operand.type {
	case .Indirect, .Based_8, .Based_16, .Absolute_16, .Based_Index:
		return true
	}
	return false
}

// The special function register at an address.
@(private = "file")
address_label :: proc "contextless" (address: i32) -> RL78_Label {
	switch address {
	case 0xffff8:
		return .SPL
	case 0xffff9:
		return .SPH
	case 0xffffa:
		return .PSW
	case 0xffffc:
		return .CS
	case 0xffffd:
		return .ES
	case 0xffffe:
		return .PMC
	case 0xfffff:
		return .MEM
	}
	return .None
}

@(private = "file")
print_address :: proc "contextless" (text: ^util.String_Buffer, format: cstring, address: i32) {
	label := address_label(address)
	if label != .None {
		util.rz_strbuf_append(text, label_names[label])
	} else {
		util.rz_strbuf_appendf(text, format, c.uint(address))
	}
}

@(private = "file")
print_operand :: proc "contextless" (text: ^util.String_Buffer, operand: ^RL78_Operand) {
	if operand.extended {
		util.rz_strbuf_append(text, "es:")
	}
	label := label_names[operand.label]
	value := c.uint(operand.value)
	switch operand.type {
	case .None:
	case .Immediate_8, .Immediate_16:
		util.rz_strbuf_appendf(text, "#0x%x", value)
	case .SFR, .Short_Address:
		print_address(text, "0x%x", operand.value)
	case .Symbol:
		util.rz_strbuf_append(text, label)
	case .Decimal:
		util.rz_strbuf_appendf(text, "%u", value)
	case .Absolute_16:
		print_address(text, "!0x%x", operand.value)
	case .Absolute_20:
		print_address(text, "!!0x%x", operand.value)
	case .Relative_8:
		util.rz_strbuf_appendf(text, "$0x%x", value)
	case .Relative_16:
		util.rz_strbuf_appendf(text, "$!0x%x", value)
	case .Indirect:
		if operand.label != .None {
			util.rz_strbuf_appendf(text, "[%s]", label)
		} else {
			util.rz_strbuf_appendf(text, "[0x%x]", value)
		}
	case .Based_8:
		util.rz_strbuf_appendf(text, "[%s+0x%x]", label, value)
	case .Based_16:
		util.rz_strbuf_appendf(text, "0x%x[%s]", value, label)
	case .Based_Index:
		util.rz_strbuf_appendf(text, "[%s+%s]", label, label_names[operand.index])
	}
	if operand.has_bit {
		util.rz_strbuf_appendf(text, ".%u", c.uint(operand.bit))
	}
}
