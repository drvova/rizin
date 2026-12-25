// SPDX-FileCopyrightText: 2016-2017 bobby.smiles32 <bobby.smiles32@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Reality Signal Processor of the Nintendo 64, a MIPS with
// vector instructions. Its programs are in an instruction memory of 4 KiB.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import types "rz:type/odin"
import util "rz:util/odin"

@(private = "file")
INSTRUCTION_MEMORY :: 0x1000

// An operand of an instruction, by the place of its bits.
@(private = "file")
Field :: enum u8 {
	None,
	Rs,
	Rt,
	Rd,
	Amount, // of a shift
	Upper, // the immediate of lui
	Unsigned,
	Signed,
	Offset, // of a branch
	Target, // of a jump
	Base, // memory: a register and an offset of 16 bits
	Base_1, // the same with an offset of 7 bits, in units of 1 to 16 bytes
	Base_2,
	Base_4,
	Base_8,
	Base_16,
	C0,
	Control,
	Accumulator,
	Vs,
	Vd,
	Vs_Byte,
	Vt_Byte,
	Vt_Scalar,
	Vd_Scalar,
	Vt_Element,
}

// Which operands are the destination and the sources for the analysis.
@(private = "file")
Use :: enum u8 {
	None,
	Compute, // the first operand is the destination of the other ones
	Transfer, // the second operand is the destination of the first one
	Target_Only, // the first operand is the destination
	Source_Only, // the first operand is the source
	Branch, // the program counter is the destination
}

@(private = "file")
Opcode :: struct {
	name:      cstring, // nil if it is invalid
	fields:    [3]Field,
	use:       Use,
	width:     u8, // of the accessed memory in bytes, for scalar loads and stores
	condition: types.Condition,
	type:      c.uint,
}

@(private = "file")
Operand :: struct {
	field:  Field,
	number: u64, // of a register, or an immediate or address
	offset: i64, // of memory, or a signed immediate, or an element of a vector
}

// Bits 0 to 5 of the major opcode 0.
@(rodata, private = "file")
SPECIAL := [64]Opcode {
	0x00 = {name = "sll", fields = {.Rd, .Rt, .Amount}, type = OP_TYPE_SHL, use = .Compute},
	0x02 = {name = "srl", fields = {.Rd, .Rt, .Amount}, type = OP_TYPE_SHR, use = .Compute},
	0x03 = {name = "sra", fields = {.Rd, .Rt, .Amount}, type = OP_TYPE_SAR, use = .Compute},
	0x04 = {name = "sllv", fields = {.Rd, .Rt, .Rs}, type = OP_TYPE_SHL, use = .Compute},
	0x06 = {name = "srlv", fields = {.Rd, .Rt, .Rs}, type = OP_TYPE_SHR, use = .Compute},
	0x07 = {name = "srav", fields = {.Rd, .Rt, .Rs}, type = OP_TYPE_SAR, use = .Compute},
	0x08 = {name = "jr", fields = {.Rs, .None, .None}, type = OP_TYPE_UJMP, use = .Branch},
	0x0d = {name = "break", type = OP_TYPE_TRAP},
	0x20 = {name = "add", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_ADD, use = .Compute},
	0x21 = {name = "addu", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_ADD, use = .Compute},
	0x22 = {name = "sub", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_SUB, use = .Compute},
	0x23 = {name = "subu", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_SUB, use = .Compute},
	0x24 = {name = "and", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_AND, use = .Compute},
	0x25 = {name = "or", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_OR, use = .Compute},
	0x26 = {name = "xor", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_XOR, use = .Compute},
	0x27 = {name = "nor", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_NOR, use = .Compute},
	0x2a = {name = "slt", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_CMOV, condition = .Lt, use = .Compute},
	0x2b = {name = "sltu", fields = {.Rd, .Rs, .Rt}, type = OP_TYPE_CMOV, condition = .Lt, use = .Compute},
}

// Bits 16 to 20 of the major opcode 1.
@(rodata, private = "file")
REGIMM := [32]Opcode {
	0x00 = {name = "bltz", fields = {.Rs, .Offset, .None}, type = OP_TYPE_CJMP, condition = .Lt, use = .Branch},
	0x01 = {name = "bgez", fields = {.Rs, .Offset, .None}, type = OP_TYPE_CJMP, condition = .Ge, use = .Branch},
	0x10 = {name = "bltzal", fields = {.Rs, .Offset, .None}, type = OP_TYPE_CCALL, condition = .Lt, use = .Branch},
	0x11 = {name = "bgezal", fields = {.Rs, .Offset, .None}, type = OP_TYPE_CCALL, condition = .Ge, use = .Branch},
}

// Bits 21 to 25 of the major opcode 0x10.
@(rodata, private = "file")
COP0 := [32]Opcode {
	0x00 = {name = "mfc0", fields = {.Rt, .C0, .None}, type = OP_TYPE_MOV, use = .Compute},
	0x04 = {name = "mtc0", fields = {.Rt, .C0, .None}, type = OP_TYPE_MOV, use = .Transfer},
}

// Bits 21 to 25 of the major opcode 0x12, if bit 25 is clear.
@(rodata, private = "file")
COP2 := [32]Opcode {
	0x00 = {name = "mfc2", fields = {.Rt, .Vs_Byte, .None}, type = OP_TYPE_MOV, use = .Target_Only},
	0x02 = {name = "cfc2", fields = {.Rt, .Control, .None}, type = OP_TYPE_MOV},
	0x04 = {name = "mtc2", fields = {.Rt, .Vs_Byte, .None}, type = OP_TYPE_MOV, use = .Source_Only},
	0x06 = {name = "ctc2", fields = {.Rt, .Control, .None}, type = OP_TYPE_MOV},
}

// Bits 0 to 5 of the major opcode 0x12, if bit 25 is set.
@(rodata, private = "file")
VECTOR := [64]Opcode {
	0x00 = {name = "vmulf", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x01 = {name = "vmulu", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x04 = {name = "vmudl", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x05 = {name = "vmudm", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x06 = {name = "vmudn", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x07 = {name = "vmudh", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x08 = {name = "vmacf", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x09 = {name = "vmacu", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x0c = {name = "vmadl", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x0d = {name = "vmadm", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x0e = {name = "vmadn", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x0f = {name = "vmadh", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_MUL},
	0x10 = {name = "vadd", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_ADD},
	0x11 = {name = "vsub", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_SUB},
	0x13 = {name = "vabs", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_ABS},
	0x14 = {name = "vaddc", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_ADD},
	0x15 = {name = "vsubc", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_SUB},
	0x1d = {name = "vsar", fields = {.Vd, .Vs, .Accumulator}, type = OP_TYPE_MOV},
	0x20 = {name = "vlt", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_CMP, condition = .Lt},
	0x21 = {name = "veq", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_CMP, condition = .Eq},
	0x22 = {name = "vne", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_CMP, condition = .Ne},
	0x23 = {name = "vge", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_CMP, condition = .Ge},
	0x24 = {name = "vcl", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_UNK},
	0x25 = {name = "vch", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_UNK},
	0x26 = {name = "vcr", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_UNK},
	0x27 = {name = "vmrg", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_UNK},
	0x28 = {name = "vand", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_AND},
	0x29 = {name = "vnand", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_AND},
	0x2a = {name = "vor", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_OR},
	0x2b = {name = "vnor", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_NOR},
	0x2c = {name = "vxor", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_XOR},
	0x2d = {name = "vnxor", fields = {.Vd, .Vs, .Vt_Element}, type = OP_TYPE_XOR},
	0x30 = {name = "vrcp", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_UNK},
	0x31 = {name = "vrcpl", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_UNK},
	0x32 = {name = "vrcph", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_UNK},
	0x33 = {name = "vmov", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_MOV},
	0x34 = {name = "vrsq", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_UNK},
	0x35 = {name = "vrsql", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_UNK},
	0x36 = {name = "vrsqh", fields = {.Vd_Scalar, .Vt_Scalar, .None}, type = OP_TYPE_UNK},
	0x37 = {name = "vnop", type = OP_TYPE_NOP},
}

// Bits 11 to 15 of the major opcode 0x32.
@(rodata, private = "file")
LWC2 := [32]Opcode {
	0x00 = {name = "lbv", fields = {.Vt_Byte, .Base_1, .None}, type = OP_TYPE_LOAD},
	0x01 = {name = "lsv", fields = {.Vt_Byte, .Base_2, .None}, type = OP_TYPE_LOAD},
	0x02 = {name = "llv", fields = {.Vt_Byte, .Base_4, .None}, type = OP_TYPE_LOAD},
	0x03 = {name = "ldv", fields = {.Vt_Byte, .Base_8, .None}, type = OP_TYPE_LOAD},
	0x04 = {name = "lqv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_LOAD},
	0x05 = {name = "lrv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_LOAD},
	0x06 = {name = "lpv", fields = {.Vt_Byte, .Base_8, .None}, type = OP_TYPE_LOAD},
	0x07 = {name = "luv", fields = {.Vt_Byte, .Base_8, .None}, type = OP_TYPE_LOAD},
	0x08 = {name = "lhv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_LOAD},
	0x09 = {name = "lfv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_LOAD},
	0x0b = {name = "ltv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_LOAD},
}

// Bits 11 to 15 of the major opcode 0x3a.
@(rodata, private = "file")
SWC2 := [32]Opcode {
	0x00 = {name = "sbv", fields = {.Vt_Byte, .Base_1, .None}, type = OP_TYPE_STORE},
	0x01 = {name = "ssv", fields = {.Vt_Byte, .Base_2, .None}, type = OP_TYPE_STORE},
	0x02 = {name = "slv", fields = {.Vt_Byte, .Base_4, .None}, type = OP_TYPE_STORE},
	0x03 = {name = "sdv", fields = {.Vt_Byte, .Base_8, .None}, type = OP_TYPE_STORE},
	0x04 = {name = "sqv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_STORE},
	0x05 = {name = "srv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_STORE},
	0x06 = {name = "spv", fields = {.Vt_Byte, .Base_8, .None}, type = OP_TYPE_STORE},
	0x07 = {name = "suv", fields = {.Vt_Byte, .Base_8, .None}, type = OP_TYPE_STORE},
	0x08 = {name = "shv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_STORE},
	0x09 = {name = "sfv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_STORE},
	0x0a = {name = "swv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_STORE},
	0x0b = {name = "stv", fields = {.Vt_Byte, .Base_16, .None}, type = OP_TYPE_STORE},
}

// The other major opcodes, bits 26 to 31.
@(rodata, private = "file")
MAIN := [64]Opcode {
	0x02 = {name = "j", fields = {.Target, .None, .None}, type = OP_TYPE_JMP, use = .Branch},
	0x03 = {name = "jal", fields = {.Target, .None, .None}, type = OP_TYPE_CALL, use = .Branch},
	0x04 = {name = "beq", fields = {.Rs, .Rt, .Offset}, type = OP_TYPE_CJMP, condition = .Eq, use = .Branch},
	0x05 = {name = "bne", fields = {.Rs, .Rt, .Offset}, type = OP_TYPE_CJMP, condition = .Ne, use = .Branch},
	0x06 = {name = "blez", fields = {.Rs, .Rt, .Offset}, type = OP_TYPE_CJMP, condition = .Le, use = .Branch},
	0x07 = {name = "bgtz", fields = {.Rs, .Rt, .Offset}, type = OP_TYPE_CJMP, condition = .Gt, use = .Branch},
	0x08 = {name = "addi", fields = {.Rt, .Rs, .Signed}, type = OP_TYPE_ADD, use = .Compute},
	0x09 = {name = "addiu", fields = {.Rt, .Rs, .Signed}, type = OP_TYPE_ADD, use = .Compute},
	0x0a = {name = "slti", fields = {.Rt, .Rs, .Signed}, type = OP_TYPE_CMOV, condition = .Lt, use = .Compute},
	0x0b = {name = "sltiu", fields = {.Rt, .Rs, .Signed}, type = OP_TYPE_CMOV, condition = .Lt, use = .Compute},
	0x0c = {name = "andi", fields = {.Rt, .Rs, .Unsigned}, type = OP_TYPE_AND, use = .Compute},
	0x0d = {name = "ori", fields = {.Rt, .Rs, .Unsigned}, type = OP_TYPE_OR, use = .Compute},
	0x0e = {name = "xori", fields = {.Rt, .Rs, .Unsigned}, type = OP_TYPE_XOR, use = .Compute},
	0x0f = {name = "lui", fields = {.Rt, .Upper, .None}, type = OP_TYPE_MOV, use = .Compute},
	0x20 = {name = "lb", fields = {.Rt, .Base, .None}, type = OP_TYPE_LOAD, use = .Compute, width = 1},
	0x21 = {name = "lh", fields = {.Rt, .Base, .None}, type = OP_TYPE_LOAD, use = .Compute, width = 2},
	0x23 = {name = "lw", fields = {.Rt, .Base, .None}, type = OP_TYPE_LOAD, use = .Compute, width = 4},
	0x24 = {name = "lbu", fields = {.Rt, .Base, .None}, type = OP_TYPE_LOAD, use = .Compute, width = 1},
	0x25 = {name = "lhu", fields = {.Rt, .Base, .None}, type = OP_TYPE_LOAD, use = .Compute, width = 2},
	0x28 = {name = "sb", fields = {.Rt, .Base, .None}, type = OP_TYPE_STORE, use = .Transfer, width = 1},
	0x29 = {name = "sh", fields = {.Rt, .Base, .None}, type = OP_TYPE_STORE, use = .Transfer, width = 2},
	0x2b = {name = "sw", fields = {.Rt, .Base, .None}, type = OP_TYPE_STORE, use = .Transfer, width = 4},
}

@(rodata, private = "file")
NOP := Opcode {
	name = "nop",
	type = OP_TYPE_NOP,
}

@(private = "file")
RETURN_ADDRESS :: 31

@(rodata, private = "file")
REGISTERS := [32]cstring {
	"zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
	"t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
	"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
	"t8", "t9", "k0", "k1", "gp", "sp", "s8", "ra",
}

@(rodata, private = "file")
C0_NAMES := [16]cstring {
	"SP_MEM_ADDR",
	"SP_DRAM_ADDR",
	"SP_RD_LEN",
	"SP_WR_LEN",
	"SP_STATUS",
	"SP_DMA_FULL",
	"SP_DMA_BUSY",
	"SP_SEMAPHORE",
	"DPC_START",
	"DPC_END",
	"DPC_CURRENT",
	"DPC_STATUS",
	"DPC_CLOCK",
	"DPC_BUF_BUSY",
	"DPC_PIPE_BUSY",
	"DPC_TMEM_BUSY",
}

// The names of the same registers in the register profile.
@(rodata, private = "file")
C0_REGISTERS := [16]cstring {
	"$c0", "$c1", "$c2", "$c3", "$c4", "$c5", "$c6", "$c7",
	"$c8", "$c9", "$c10", "$c11", "$c12", "$c13", "$c14", "$c15",
}

@(rodata, private = "file")
CONTROL_NAMES := [4]cstring{"$vco", "$vcc", "$vce", "???"}

@(rodata, private = "file")
ACCUMULATOR_NAMES := [4]cstring{"ACC_H", "ACC_M", "ACC_L", "???"}

@(rodata, private = "file")
ELEMENT_NAMES := [16]cstring {
	"", "[?]", "[0q]", "[1q]", "[0h]", "[1h]", "[2h]", "[3h]",
	"[0]", "[1]", "[2]", "[3]", "[4]", "[5]", "[6]", "[7]",
}

@(private = "file")
decode :: proc "contextless" (word: u32) -> ^Opcode {
	if word == 0 {
		return &NOP
	}
	switch word >> 26 {
	case 0x00:
		return &SPECIAL[word & 0x3f]
	case 0x01:
		return &REGIMM[word >> 16 & 0x1f]
	case 0x10:
		return &COP0[word >> 21 & 0x1f]
	case 0x12:
		return &VECTOR[word & 0x3f] if word >> 25 & 1 != 0 else &COP2[word >> 21 & 0x1f]
	case 0x32:
		return &LWC2[word >> 11 & 0x1f]
	case 0x3a:
		return &SWC2[word >> 11 & 0x1f]
	}
	return &MAIN[word >> 26]
}

@(private = "file")
memory_address :: #force_inline proc "contextless" (address: u64) -> u64 {
	return address & 0xfff | INSTRUCTION_MEMORY
}

@(private = "file")
decode_operand :: proc "contextless" (field: Field, word: u32, address: u64) -> Operand {
	rs := u64(word >> 21 & 0x1f)
	rt := u64(word >> 16 & 0x1f)
	rd := u64(word >> 11 & 0x1f)
	amount := u64(word >> 6 & 0x1f)
	signed := i64(i16(word))
	short := i64(i8(word << 1) >> 1)
	switch field {
	case .None:
	case .Rs:
		return {field, rs, 0}
	case .Rt:
		return {field, rt, 0}
	case .Rd, .Vs:
		return {field, rd, 0}
	case .Amount, .Vd:
		return {field, amount, 0}
	case .Upper:
		return {field, u64(word & 0xffff) << 16, 0}
	case .Unsigned:
		return {field, u64(word & 0xffff), 0}
	case .Signed:
		return {field, 0, signed}
	case .Offset:
		// relative to the delay slot
		return {field, memory_address(address + 4 + u64(signed * 4)), 0}
	case .Target:
		return {field, memory_address(u64(word & 0x3ff) << 2), 0}
	case .Base:
		return {field, rs, signed}
	case .Base_1:
		return {field, rs, short}
	case .Base_2:
		return {field, rs, short * 2}
	case .Base_4:
		return {field, rs, short * 4}
	case .Base_8:
		return {field, rs, short * 8}
	case .Base_16:
		return {field, rs, short * 16}
	case .C0:
		return {field, rd & 0xf, 0}
	case .Control:
		return {field, rd & 3, 0}
	case .Accumulator:
		return {field, rs & 3, 0}
	case .Vs_Byte:
		return {field, rd, i64(word >> 7 & 0xf)}
	case .Vt_Byte:
		return {field, rt, i64(word >> 7 & 0xf)}
	case .Vt_Scalar:
		return {field, rt, i64(word >> 21 & 7)}
	case .Vd_Scalar:
		return {field, amount, i64(word >> 11 & 7)}
	case .Vt_Element:
		return {field, rt, i64(word >> 21 & 0xf)}
	}
	return {}
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, operand: Operand) {
	append :: util.rz_strbuf_appendf
	number := operand.number
	vector := c.uint(number)
	element := c.uint(operand.offset)
	sign: cstring = "-" if operand.offset < 0 else ""
	switch operand.field {
	case .None:
	case .Rs, .Rt, .Rd:
		util.rz_strbuf_append(text, REGISTERS[number])
	case .Amount:
		append(text, "%u", c.uint(number))
	case .Upper:
		append(text, "0x%04x", c.uint(number >> 16))
	case .Unsigned:
		append(text, "0x%04x", c.uint(number))
	case .Signed:
		append(text, "%s0x%04x", sign, c.uint(abs(operand.offset)))
	case .Offset, .Target:
		append(text, "0x%08x", c.uint(number))
	case .Base, .Base_1, .Base_2, .Base_4, .Base_8, .Base_16:
		append(text, "%s0x%04x(%s)", sign, c.uint(abs(operand.offset)), REGISTERS[number])
	case .C0:
		util.rz_strbuf_append(text, C0_NAMES[number])
	case .Control:
		util.rz_strbuf_append(text, CONTROL_NAMES[number])
	case .Accumulator:
		util.rz_strbuf_append(text, ACCUMULATOR_NAMES[number])
	case .Vs, .Vd:
		append(text, "$v%u", vector)
	case .Vs_Byte, .Vt_Byte, .Vt_Scalar, .Vd_Scalar:
		append(text, "$v%u[%u]", vector, element)
	case .Vt_Element:
		append(text, "$v%u%s", vector, ELEMENT_NAMES[element])
	}
}

@(private = "file")
read_word :: #force_inline proc "contextless" (data: [^]u8, is_big_endian: bool) -> u32 {
	if is_big_endian {
		return u32(data[0]) << 24 | u32(data[1]) << 16 | u32(data[2]) << 8 | u32(data[3])
	}
	return u32(data[3]) << 24 | u32(data[2]) << 16 | u32(data[1]) << 8 | u32(data[0])
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < 4 {
		op.size = 0
		return 0
	}
	op.size = 4
	word := read_word(data, a.big_endian != 0)
	opcode := decode(word)
	if opcode.name == nil {
		util.rz_strbuf_append(&op.buf_asm, "invalid")
		return 4
	}
	util.rz_strbuf_append(&op.buf_asm, opcode.name)
	for field, i in opcode.fields {
		if field == .None {
			break
		}
		util.rz_strbuf_append(&op.buf_asm, " " if i == 0 else ", ")
		append_operand(&op.buf_asm, decode_operand(field, word, a.pc))
	}
	return 4
}

@(private = "file")
register_value :: proc "contextless" (analysis: ^Analysis, name: cstring) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value != nil {
		value.reg = regs.rz_reg_get(analysis.reg, name, c.int(regs.Register_Type.Gpr))
	}
	return value
}

// Returns nil for an operand which the instruction does not have.
@(private = "file")
operand_value :: proc "contextless" (analysis: ^Analysis, operand: Operand, width: u8) -> ^Analysis_Value {
	value: ^Analysis_Value
	#partial switch operand.field {
	case .None:
		return nil
	case .Rs, .Rt, .Rd:
		return register_value(analysis, REGISTERS[operand.number])
	case .C0:
		return register_value(analysis, C0_REGISTERS[operand.number])
	case .Base:
		value = register_value(analysis, REGISTERS[operand.number])
		if value != nil {
			value.imm = operand.offset
			value.memref = c.int(width)
		}
		return value
	}
	value = rz_analysis_value_new()
	if value == nil {
		return nil
	}
	#partial switch operand.field {
	case .Amount, .Upper, .Unsigned:
		value.imm = i64(operand.number)
	case .Signed:
		value.imm = operand.offset
	case .Offset, .Target:
		value.imm = i64(operand.number)
		value.memref = 4
	}
	return value
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if op == nil {
		return 4
	}
	op.addr = address
	if length < 4 {
		op.type = OP_TYPE_ILL
		op.size = 0
		return 0
	}
	op.size = 4
	word := read_word(data, analysis.big_endian != 0)
	opcode := decode(word)
	if opcode.name == nil {
		op.type = OP_TYPE_ILL
		return 4
	}
	op.type = opcode.type
	if opcode.condition != .Al {
		op.cond = opcode.condition
	}
	if opcode.width != 0 {
		op.refptr = c.int(opcode.width)
	}

	operands: [3]Operand
	for field, i in opcode.fields {
		operand := decode_operand(field, word, address)
		operands[i] = operand
		#partial switch field {
		case .Amount, .Upper, .Unsigned:
			op.val = operand.number
		case .Signed:
			op.val = u64(operand.offset)
		case .Offset, .Target:
			op.delay = 1
			op.eob = true
			op.jump = operand.number
			op.fail = memory_address(address + 8)
		}
	}

	switch opcode.use {
	case .None:
	case .Compute:
		op.dst = operand_value(analysis, operands[0], opcode.width)
		op.src[0] = operand_value(analysis, operands[1], opcode.width)
		op.src[1] = operand_value(analysis, operands[2], opcode.width)
	case .Transfer:
		op.src[0] = operand_value(analysis, operands[0], opcode.width)
		op.dst = operand_value(analysis, operands[1], opcode.width)
	case .Target_Only:
		op.dst = operand_value(analysis, operands[0], opcode.width)
	case .Source_Only:
		op.src[0] = operand_value(analysis, operands[0], opcode.width)
	case .Branch:
		op.dst = register_value(analysis, "pc")
		op.src[0] = operand_value(analysis, operands[0], opcode.width)
		op.src[1] = operand_value(analysis, operands[1], opcode.width)
		if opcode.type == OP_TYPE_UJMP {
			// jr
			op.delay = 1
			op.eob = true
			op.fail = memory_address(address + 8)
			if operands[0].number == RETURN_ADDRESS {
				op.type = OP_TYPE_RET
			}
		}
	}
	return 4
}

@(private = "file")
archinfo :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align, .Data_Align:
		return 4
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(REGISTER_PROFILE)
}

@(private = "file")
REGISTER_PROFILE :: `=PC    pc
=SP    sp
=A0    a0
=A1    a1
=A2    a2
=A3    a3
=R0    v0
=R1    v1
gpr	zero	.32	0	0
gpr	at	.32	4	0
gpr	v0	.32	8	0
gpr	v1	.32	12	0
gpr	a0	.32	16	0
gpr	a1	.32	20	0
gpr	a2	.32	24	0
gpr	a3	.32	28	0
gpr	t0	.32	32	0
gpr	t1	.32	36	0
gpr	t2	.32	40	0
gpr	t3	.32	44	0
gpr	t4	.32	48	0
gpr	t5	.32	52	0
gpr	t6	.32	56	0
gpr	t7	.32	60	0
gpr	s0	.32	64	0
gpr	s1	.32	68	0
gpr	s2	.32	72	0
gpr	s3	.32	76	0
gpr	s4	.32	80	0
gpr	s5	.32	84	0
gpr	s6	.32	88	0
gpr	s7	.32	92	0
gpr	t8	.32	96	0
gpr	t9	.32	100	0
gpr	k0	.32	104	0
gpr	k1	.32	108	0
gpr	gp	.32	112	0
gpr	sp	.32	116	0
gpr	s8	.32	120	0
gpr	ra	.32	124	0
gpr	pc	.32	128	0
gpr	$c0	.32	132	0
gpr	$c1	.32	136	0
gpr	$c2	.32	140	0
gpr	$c3	.32	144	0
gpr	$c4	.32	148	0
gpr	$c5	.32	152	0
gpr	$c6	.32	156	0
gpr	$c7	.32	160	0
gpr	$c8	.32	164	0
gpr	$c9	.32	168	0
gpr	$c10	.32	172	0
gpr	$c11	.32	176	0
gpr	$c12	.32	180	0
gpr	$c13	.32	184	0
gpr	$c14	.32	188	0
gpr	$c15	.32	192	0
gpr	$v0	.128	196	0
gpr	$v1	.128	212	0
gpr	$v2	.128	228	0
gpr	$v3	.128	244	0
gpr	$v4	.128	260	0
gpr	$v5	.128	276	0
gpr	$v6	.128	292	0
gpr	$v7	.128	308	0
gpr	$v8	.128	324	0
gpr	$v9	.128	340	0
gpr	$v10	.128	356	0
gpr	$v11	.128	372	0
gpr	$v12	.128	388	0
gpr	$v13	.128	404	0
gpr	$v14	.128	420	0
gpr	$v15	.128	436	0
gpr	$v16	.128	452	0
gpr	$v17	.128	468	0
gpr	$v18	.128	484	0
gpr	$v19	.128	500	0
gpr	$v20	.128	516	0
gpr	$v21	.128	532	0
gpr	$v22	.128	548	0
gpr	$v23	.128	564	0
gpr	$v24	.128	580	0
gpr	$v25	.128	596	0
gpr	$v26	.128	612	0
gpr	$v27	.128	628	0
gpr	$v28	.128	644	0
gpr	$v29	.128	660	0
gpr	$v30	.128	676	0
gpr	$v31	.128	692	0
gpr    $vco	.128	708	0
gpr    $vcc	.128	724	0
gpr    $vce	.128	740	0
`

@(export)
rz_asm_plugin_rsp: Asm_Plugin = {
	name        = "rsp",
	desc        = "Nintendo N64 Reality Signal Processor disassembler",
	arch        = "rsp",
	bits        = 32,
	// The processor is big endian, both are allowed for convenience.
	endian      = SYSTEM_ENDIAN_BI,
	license     = "LGPL3",
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_rsp: Analysis_Plugin = {
	name            = "rsp",
	desc            = "RSP code analysis plugin",
	license         = "LGPL3",
	arch            = "rsp",
	bits            = 32,
	op              = analyze,
	archinfo        = archinfo,
	get_reg_profile = reg_profile,
}
