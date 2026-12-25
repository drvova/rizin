// SPDX-FileCopyrightText: 2015 Felix Held
// SPDX-License-Identifier: BSD-2-Clause

// The plugin for the Lattice Micro 32.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
INSTRUCTION_SIZE :: 4

@(private = "file")
Opcode :: enum u8 {
	Srui,
	Nori,
	Muli,
	Sh,
	Lb,
	Sri,
	Xori,
	Lh,
	Andi,
	Xnori,
	Lw,
	Lhu,
	Sb,
	Addi,
	Ori,
	Sli,
	Lbu,
	Be,
	Bg,
	Bge,
	Bgeu,
	Bgu,
	Sw,
	Bne,
	Andhi,
	Cmpei,
	Cmpgi,
	Cmpgei,
	Cmpgeui,
	Cmpgui,
	Orhi,
	Cmpnei,
	Sru,
	Nor,
	Mul,
	Divu,
	Rcsr,
	Sr,
	Xor,
	Div,
	And,
	Xnor,
	Reserved_42,
	Raise,
	Sextb,
	Add,
	Or,
	Sl,
	B,
	Modu,
	Sub,
	Reserved_51,
	Wcsr,
	Mod,
	Call,
	Sexth,
	Bi,
	Cmpe,
	Cmpg,
	Cmpge,
	Cmpgeu,
	Cmpgu,
	Calli,
	Cmpne,
}

// Which bit fields an instruction has
@(private = "file")
Format :: enum u8 {
	Reserved,
	// Two registers and an immediate of 16 bits
	Signed,
	Unsigned,
	// Two registers and a distance in instructions
	Branch,
	// Two registers and an immediate of 5 bits
	Shift,
	// The number of an exception
	Raise,
	Register,
	Two_Registers,
	Three_Registers,
	Write_Control,
	Read_Control,
	// A distance of 26 bits in instructions
	Jump,
}

@(private = "file")
Instruction :: struct {
	name:   cstring,
	format: Format,
}

@(rodata, private = "file")
INSTRUCTIONS := #partial [Opcode]Instruction {
	.Srui = {"srui", .Shift},
	.Nori = {"nori", .Unsigned},
	.Muli = {"muli", .Signed},
	.Sh = {"sh", .Signed},
	.Lb = {"lb", .Signed},
	.Sri = {"sri", .Shift},
	.Xori = {"xori", .Unsigned},
	.Lh = {"lh", .Signed},
	.Andi = {"andi", .Unsigned},
	.Xnori = {"xnori", .Unsigned},
	.Lw = {"lw", .Signed},
	.Lhu = {"lhu", .Signed},
	.Sb = {"sb", .Signed},
	.Addi = {"addi", .Signed},
	.Ori = {"ori", .Unsigned},
	.Sli = {"sli", .Shift},
	.Lbu = {"lbu", .Signed},
	.Be = {"be", .Branch},
	.Bg = {"bg", .Branch},
	.Bge = {"bge", .Branch},
	.Bgeu = {"bgeu", .Branch},
	.Bgu = {"bgu", .Branch},
	.Sw = {"sw", .Signed},
	.Bne = {"bne", .Branch},
	.Andhi = {"andhi", .Unsigned},
	.Cmpei = {"cmpei", .Signed},
	.Cmpgi = {"cmpgi", .Signed},
	.Cmpgei = {"cmpgei", .Signed},
	.Cmpgeui = {"cmpgeui", .Unsigned},
	.Cmpgui = {"cmpgui", .Unsigned},
	.Orhi = {"orhi", .Unsigned},
	.Cmpnei = {"cmpnei", .Signed},
	.Sru = {"sru", .Three_Registers},
	.Nor = {"nor", .Three_Registers},
	.Mul = {"mul", .Three_Registers},
	.Divu = {"divu", .Three_Registers},
	.Rcsr = {"rcsr", .Read_Control},
	.Sr = {"sr", .Three_Registers},
	.Xor = {"xor", .Three_Registers},
	.Div = {"div", .Three_Registers},
	.And = {"and", .Three_Registers},
	.Xnor = {"xnor", .Three_Registers},
	.Raise = {"raise", .Raise},
	.Sextb = {"sextb", .Two_Registers},
	.Add = {"add", .Three_Registers},
	.Or = {"or", .Three_Registers},
	.Sl = {"sl", .Three_Registers},
	.B = {"b", .Register},
	.Modu = {"modu", .Three_Registers},
	.Sub = {"sub", .Three_Registers},
	.Wcsr = {"wcsr", .Write_Control},
	.Mod = {"mod", .Three_Registers},
	.Call = {"call", .Register},
	.Sexth = {"sexth", .Two_Registers},
	.Bi = {"bi", .Jump},
	.Cmpe = {"cmpe", .Three_Registers},
	.Cmpg = {"cmpg", .Three_Registers},
	.Cmpge = {"cmpge", .Three_Registers},
	.Cmpgeu = {"cmpgeu", .Three_Registers},
	.Cmpgu = {"cmpgu", .Three_Registers},
	.Calli = {"calli", .Jump},
	.Cmpne = {"cmpne", .Three_Registers},
}

// The bits which have to be zero
@(rodata, private = "file")
RESERVED_BITS := #partial [Format]u32 {
	.Shift         = 0x0000ffe0,
	.Raise         = 0x0000ffe0,
	.Register      = 0x001fffff,
	.Two_Registers = 0x001f07ff,
	.Write_Control = 0x0000ffff,
	.Read_Control  = 0x001f07ff,
}

@(rodata, private = "file")
REGISTERS := [32]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
	"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
	"r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23",
	"r24", "r25", "gp", "fp", "sp", "ra", "ea", "ba",
}

@(private = "file")
RETURN_ADDRESS :: 29

// The control and status registers. The numbers in between are not used.
@(rodata, private = "file")
CONTROL_REGISTERS := [32]cstring {
	0x00 = "IE",
	0x01 = "IM",
	0x02 = "IP",
	0x03 = "ICC",
	0x04 = "DCC",
	0x05 = "CC",
	0x06 = "CFG",
	0x07 = "EBA",
	0x08 = "DC",
	0x09 = "DEBA",
	0x0a = "CFG2",
	0x0e = "JTX",
	0x0f = "JRX",
	0x10 = "BP0",
	0x11 = "BP1",
	0x12 = "BP2",
	0x13 = "BP3",
	0x18 = "WP0",
	0x19 = "WP1",
	0x1a = "WP2",
	0x1b = "WP3",
}

// The exceptions which have an own mnemonic
@(private = "file")
EXCEPTION_BREAK :: 2
@(private = "file")
EXCEPTION_SYSTEM_CALL :: 7

@(private = "file")
Bits :: bit_field u32 {
	immediate: u32    | 11,
	// The names of the register fields in the manual
	w:         u32    | 5,
	v:         u32    | 5,
	u:         u32    | 5,
	opcode:    Opcode | 6,
}

// Prints the names of instructions which are a special case of another one.
// Returns false if the instruction is none.
@(private = "file")
print_special_case :: proc "contextless" (text: ^util.String_Buffer, word: u32, bits: Bits) -> bool {
	#partial switch bits.opcode {
	case .B:
		if bits.u == RETURN_ADDRESS {
			util.rz_strbuf_set(text, "ret")
			return true
		}
	case .Or:
		if bits.v == 0 {
			util.rz_strbuf_setf(text, "mv %s, %s", REGISTERS[bits.w], REGISTERS[bits.u])
			return true
		}
	case .Xnor:
		if bits.v == 0 {
			util.rz_strbuf_setf(text, "not %s, %s", REGISTERS[bits.w], REGISTERS[bits.u])
			return true
		}
	case .Orhi:
		if bits.u == 0 {
			util.rz_strbuf_setf(text, "mvhi %s, 0x%x", REGISTERS[bits.v], word & 0xffff)
			return true
		}
	case .Addi:
		if bits.u != 0 {
			return false
		}
		if word & 0x03ffffff == 0 {
			util.rz_strbuf_set(text, "nop")
		} else {
			util.rz_strbuf_setf(text, "mvi %s, 0x%x", REGISTERS[bits.v], c.int(i16(word)))
		}
		return true
	}
	return false
}

// Returns false for an unknown instruction.
@(private = "file")
print_instruction :: proc "contextless" (text: ^util.String_Buffer, address, word: u32) -> bool {
	bits := Bits(word)
	instruction := INSTRUCTIONS[bits.opcode]
	if word & RESERVED_BITS[instruction.format] != 0 {
		return false
	}
	if print_special_case(text, word, bits) {
		return true
	}
	name := instruction.name
	switch instruction.format {
	case .Reserved:
		return false
	case .Signed:
		util.rz_strbuf_setf(text, "%s %s, %s, 0x%x", name, REGISTERS[bits.v], REGISTERS[bits.u], c.int(i16(word)))
	case .Unsigned:
		util.rz_strbuf_setf(text, "%s %s, %s, 0x%x", name, REGISTERS[bits.v], REGISTERS[bits.u], word & 0xffff)
	case .Branch:
		target := address + u32(i32(i16(word)) * INSTRUCTION_SIZE)
		util.rz_strbuf_setf(text, "%s %s, %s, 0x%x", name, REGISTERS[bits.v], REGISTERS[bits.u], target)
	case .Shift:
		util.rz_strbuf_setf(text, "%s %s, %s, 0x%x", name, REGISTERS[bits.v], REGISTERS[bits.u], word & 0x1f)
	case .Raise:
		switch word & 0x1f {
		case EXCEPTION_BREAK:
			util.rz_strbuf_set(text, "break")
		case EXCEPTION_SYSTEM_CALL:
			util.rz_strbuf_set(text, "scall")
		case:
			return false
		}
	case .Register:
		util.rz_strbuf_setf(text, "%s %s", name, REGISTERS[bits.u])
	case .Two_Registers:
		util.rz_strbuf_setf(text, "%s %s, %s", name, REGISTERS[bits.w], REGISTERS[bits.u])
	case .Three_Registers:
		util.rz_strbuf_setf(text, "%s %s, %s, %s", name, REGISTERS[bits.w], REGISTERS[bits.u], REGISTERS[bits.v])
	case .Write_Control, .Read_Control:
		control := CONTROL_REGISTERS[bits.u]
		if control == nil {
			return false
		}
		if instruction.format == .Write_Control {
			util.rz_strbuf_setf(text, "%s %s, %s", name, control, REGISTERS[bits.v])
		} else {
			util.rz_strbuf_setf(text, "%s %s, %s", name, REGISTERS[bits.w], control)
		}
	case .Jump:
		// Moves the sign to the top, which also removes the opcode.
		distance := u32(i32(word << 6) >> 4)
		util.rz_strbuf_setf(text, "%s 0x%x", name, address + distance)
	}
	return true
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length >= INSTRUCTION_SIZE {
		word := u32(data[0]) << 24 | u32(data[1]) << 16 | u32(data[2]) << 8 | u32(data[3])
		if print_instruction(&op.buf_asm, u32(a.pc), word) {
			op.size = INSTRUCTION_SIZE
			return op.size
		}
	}
	util.rz_strbuf_set(&op.buf_asm, "invalid")
	return -1
}

@(export)
rz_asm_plugin_lm32: Asm_Plugin = {
	name        = "lm32",
	arch        = "lm32",
	desc        = "Lattice Micro 32 ISA disassembler",
	author      = "Felix Held",
	license     = "BSD",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}
