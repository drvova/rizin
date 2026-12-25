// SPDX-FileCopyrightText: 2015 danielps
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the NEC V810. They are one or two little-endian words of
// 16 bits long, and the upper 6 bits of the first word are the opcode.
package rz_arch

import "core:c"
import util "rz:util/odin"

V810_Opcode :: enum u8 {
	Mov                  = 0x00,
	Add                  = 0x01,
	Sub                  = 0x02,
	Cmp                  = 0x03,
	Shl                  = 0x04,
	Shr                  = 0x05,
	Jmp                  = 0x06,
	Sar                  = 0x07,
	Mul                  = 0x08,
	Div                  = 0x09,
	Mulu                 = 0x0a,
	Divu                 = 0x0b,
	Or                   = 0x0c,
	And                  = 0x0d,
	Xor                  = 0x0e,
	Not                  = 0x0f,
	Mov_Immediate        = 0x10,
	Add_Immediate        = 0x11,
	Setf                 = 0x12,
	Cmp_Immediate        = 0x13,
	Shl_Immediate        = 0x14,
	Shr_Immediate        = 0x15,
	Cli                  = 0x16,
	Sar_Immediate        = 0x17,
	Trap                 = 0x18,
	Reti                 = 0x19,
	Halt                 = 0x1a,
	Load_System_Register = 0x1c,
	Read_System_Register = 0x1d,
	Sei                  = 0x1e,
	Bit_String           = 0x1f,
	// The first one of 8: the lower 3 bits belong to the condition
	Branch               = 0x20,
	Movea                = 0x28,
	Addi                 = 0x29,
	Jr                   = 0x2a,
	Jal                  = 0x2b,
	Ori                  = 0x2c,
	Andi                 = 0x2d,
	Xori                 = 0x2e,
	Movhi                = 0x2f,
	Load_Byte            = 0x30,
	Load_Half            = 0x31,
	Load_Word            = 0x33,
	Store_Byte           = 0x34,
	Store_Half           = 0x35,
	Store_Word           = 0x37,
	In_Byte              = 0x38,
	In_Half              = 0x39,
	Caxi                 = 0x3a,
	In_Word              = 0x3b,
	Out_Byte             = 0x3c,
	Out_Half             = 0x3d,
	Extended             = 0x3e,
	Out_Word             = 0x3f,
}

// The upper 6 bits of the second word of an extended instruction.
V810_Extension :: enum u8 {
	Cmpf          = 0x0,
	Word_To_Float = 0x2,
	Float_To_Word = 0x3,
	Addf          = 0x4,
	Subf          = 0x5,
	Mulf          = 0x6,
	Divf          = 0x7,
	Xb            = 0x8,
	Xh            = 0x9,
	Rev           = 0xa,
	Truncate      = 0xb,
	Mpyhw         = 0xc,
}

V810_Condition :: enum u8 {
	Overflow     = 0x0,
	Lower        = 0x1,
	Equal        = 0x2,
	Not_Higher   = 0x3,
	Negative     = 0x4,
	Always       = 0x5,
	Less         = 0x6,
	Less_Equal   = 0x7,
	No_Overflow  = 0x8,
	Not_Lower    = 0x9,
	Not_Equal    = 0xa,
	Higher       = 0xb,
	Positive     = 0xc,
	Never        = 0xd,
	Greater_Same = 0xe,
	Greater      = 0xf,
}

V810_Instruction :: struct {
	opcode:       V810_Opcode,
	extension:    V810_Extension,
	// Only for branches
	condition:    V810_Condition,
	// The lower 5 bits, which are also an immediate operand
	reg1:         u8,
	reg2:         u8,
	size:         c.int,
	// The second word, 0 if there is none
	half:         u16,
	// From the address of the instruction to the target of a branch or jump
	displacement: i32,
}

@(rodata, private = "file")
OPCODE_NAMES := #partial #sparse [V810_Opcode]cstring {
	.Mov                  = "mov",
	.Add                  = "add",
	.Sub                  = "sub",
	.Cmp                  = "cmp",
	.Shl                  = "shl",
	.Shr                  = "shr",
	.Jmp                  = "jmp",
	.Sar                  = "sar",
	.Mul                  = "mul",
	.Div                  = "div",
	.Mulu                 = "mulu",
	.Divu                 = "divu",
	.Or                   = "or",
	.And                  = "and",
	.Xor                  = "xor",
	.Not                  = "not",
	.Mov_Immediate        = "mov",
	.Add_Immediate        = "add",
	.Setf                 = "setf",
	.Cmp_Immediate        = "cmp",
	.Shl_Immediate        = "shl",
	.Shr_Immediate        = "shr",
	.Cli                  = "cli",
	.Sar_Immediate        = "sar",
	.Trap                 = "trap",
	.Reti                 = "reti",
	.Halt                 = "halt",
	.Load_System_Register = "ldsr",
	.Read_System_Register = "stsr",
	.Sei                  = "sei",
	.Movea                = "movea",
	.Addi                 = "addi",
	.Jr                   = "jr",
	.Jal                  = "jal",
	.Ori                  = "ori",
	.Andi                 = "andi",
	.Xori                 = "xori",
	.Movhi                = "movhi",
	.Load_Byte            = "ld.b",
	.Load_Half            = "ld.h",
	.Load_Word            = "ld.w",
	.Store_Byte           = "st.b",
	.Store_Half           = "st.h",
	.Store_Word           = "st.w",
	.In_Byte              = "in.b",
	.In_Half              = "in.h",
	.Caxi                 = "caxi",
	.In_Word              = "in.w",
	.Out_Byte             = "out.b",
	.Out_Half             = "out.h",
	.Out_Word             = "out.w",
}

// Indexed by the lower 5 bits. nil is a reserved operation.
@(rodata, private = "file")
BIT_STRING_NAMES := [32]cstring {
	0x0 = "sch0bsu",
	0x1 = "sch0bsd",
	0x2 = "sch1bsu",
	0x3 = "sch1bsd",
	0x8 = "orbsu",
	0x9 = "andbsu",
	0xa = "xorbsu",
	0xb = "movbsu",
	0xc = "ornbsu",
	0xd = "andnbsu",
	0xe = "xornbsu",
	0xf = "notbsu",
}

// nil is a reserved operation.
@(rodata, private = "file")
EXTENSION_NAMES := #partial #sparse [V810_Extension]cstring {
	.Cmpf          = "cmpf.s",
	.Word_To_Float = "cvt.ws",
	.Float_To_Word = "cvt.sw",
	.Addf          = "addf.s",
	.Subf          = "subf.s",
	.Mulf          = "mulf.s",
	.Divf          = "divf.s",
	.Xb            = "xb",
	.Xh            = "xh",
	.Rev           = "rev",
	.Truncate      = "trnc.sw",
	.Mpyhw         = "mpyhw",
}

@(rodata, private = "file")
BRANCH_NAMES := [V810_Condition]cstring {
	.Overflow     = "bv",
	.Lower        = "bl",
	.Equal        = "be",
	.Not_Higher   = "bnh",
	.Negative     = "bn",
	.Always       = "br",
	.Less         = "blt",
	.Less_Equal   = "ble",
	.No_Overflow  = "bnv",
	.Not_Lower    = "bnl",
	.Not_Equal    = "bne",
	.Higher       = "bh",
	.Positive     = "bp",
	.Never        = "nop",
	.Greater_Same = "bge",
	.Greater      = "bgt",
}

// nil has no name, and is shown as a number.
@(rodata, private = "file")
SYSTEM_REGISTER_NAMES := [32]cstring {
	0x00 = "EIPC",
	0x01 = "EIPSW",
	0x02 = "FEPC",
	0x03 = "FEPSW",
	0x04 = "ECR",
	0x05 = "PSW",
	0x06 = "PIR",
	0x07 = "TKCW",
	0x18 = "CHCW",
	0x19 = "ADTRE",
}

// The lower bits of a value as a number with a sign.
v810_sign_extend :: #force_inline proc "contextless" (value: u32, bits: u32) -> i32 {
	distance := 32 - bits
	return i32(value << distance) >> distance
}

v810_decode :: proc "contextless" (data: []u8) -> (instruction: V810_Instruction, ok: bool) {
	if len(data) < 2 {
		return
	}
	word := u16(data[0]) | u16(data[1]) << 8
	code := u8(word >> 10)
	if code >> 3 == u8(V810_Opcode.Branch) >> 3 {
		instruction.opcode = .Branch
		instruction.condition = V810_Condition(word >> 9 & 0xf)
		instruction.displacement = v810_sign_extend(u32(word & 0x1fe), 9)
		instruction.size = 2
		return instruction, true
	}
	instruction.opcode = V810_Opcode(code)
	instruction.reg1 = u8(word & 0x1f)
	instruction.reg2 = u8(word >> 5 & 0x1f)
	instruction.size = 4 if code >= u8(V810_Opcode.Movea) else 2
	if len(data) < int(instruction.size) {
		return
	}
	if instruction.size == 4 {
		instruction.half = u16(data[2]) | u16(data[3]) << 8
	}
	#partial switch instruction.opcode {
	case .Bit_String:
		return instruction, BIT_STRING_NAMES[instruction.reg1 & 0x1f] != nil
	case .Extended:
		extension := instruction.half >> 10
		if extension > u16(max(V810_Extension)) {
			return
		}
		instruction.extension = V810_Extension(extension)
		return instruction, EXTENSION_NAMES[instruction.extension] != nil
	case .Jr, .Jal:
		instruction.displacement = v810_sign_extend(u32(word & 0x3ff) << 16 | u32(instruction.half & 0xfffe), 26)
	}
	return instruction, OPCODE_NAMES[instruction.opcode] != nil
}

@(private = "file")
name_of :: proc "contextless" (instruction: ^V810_Instruction) -> cstring {
	#partial switch instruction.opcode {
	case .Bit_String:
		return BIT_STRING_NAMES[instruction.reg1 & 0x1f]
	case .Extended:
		return EXTENSION_NAMES[instruction.extension]
	case .Branch:
		return BRANCH_NAMES[instruction.condition]
	}
	return OPCODE_NAMES[instruction.opcode]
}

// Set the text of the buffer. The space after the name is always there.
v810_print :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^V810_Instruction) {
	reg1, reg2 := c.int(instruction.reg1), c.int(instruction.reg2)
	util.rz_strbuf_setf(buffer, "%s ", name_of(instruction))
	#partial switch instruction.opcode {
	case .Mov, .Add, .Sub, .Cmp, .Shl, .Shr, .Sar, .Mul, .Div, .Mulu, .Divu, .Or, .And, .Xor, .Not:
		util.rz_strbuf_appendf(buffer, "r%d, r%d", reg1, reg2)
	case .Jmp:
		util.rz_strbuf_appendf(buffer, "[r%d]", reg1)
	case .Mov_Immediate, .Add_Immediate, .Cmp_Immediate:
		util.rz_strbuf_appendf(buffer, "%d, r%d", v810_sign_extend(u32(instruction.reg1), 5), reg2)
	case .Setf, .Shl_Immediate, .Shr_Immediate, .Sar_Immediate:
		util.rz_strbuf_appendf(buffer, "%d, r%d", reg1, reg2)
	case .Load_System_Register, .Read_System_Register:
		name := SYSTEM_REGISTER_NAMES[instruction.reg1 & 0x1f]
		if name != nil {
			util.rz_strbuf_appendf(buffer, "%s, r%d", name, reg2)
		} else {
			util.rz_strbuf_appendf(buffer, "s%d, r%d", reg1, reg2)
		}
	case .Trap:
		util.rz_strbuf_appendf(buffer, "%d", reg1)
	case .Branch:
		if instruction.condition != .Never {
			util.rz_strbuf_appendf(buffer, "%d", instruction.displacement)
		}
	case .Jr, .Jal:
		util.rz_strbuf_appendf(buffer, "%d", instruction.displacement)
	case .Addi:
		util.rz_strbuf_appendf(buffer, "%d, r%d, r%d", c.int(i16(instruction.half)), reg1, reg2)
	case .Movea, .Ori, .Andi, .Xori, .Movhi:
		util.rz_strbuf_appendf(buffer, "0x%x, r%d, r%d", c.int(instruction.half), reg1, reg2)
	case .Load_Byte, .Load_Half, .Load_Word, .In_Byte, .In_Half, .In_Word, .Caxi:
		util.rz_strbuf_appendf(buffer, "%d[r%d], r%d", c.int(i16(instruction.half)), reg1, reg2)
	case .Store_Byte, .Store_Half, .Store_Word, .Out_Byte, .Out_Half, .Out_Word:
		util.rz_strbuf_appendf(buffer, "r%d, %d[r%d]", reg2, c.int(i16(instruction.half)), reg1)
	case .Extended:
		if instruction.extension == .Xb || instruction.extension == .Xh {
			util.rz_strbuf_appendf(buffer, "r%d", reg2)
		} else {
			util.rz_strbuf_appendf(buffer, "r%d, r%d", reg1, reg2)
		}
	}
}
