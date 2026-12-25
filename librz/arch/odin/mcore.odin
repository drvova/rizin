// SPDX-FileCopyrightText: 2018-2020 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2018-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2020 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Motorola M-CORE.
// http://www.ece.ualberta.ca/~cmpe490/documents/motorola/MCORERM.pdf
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
INSTRUCTION_SIZE :: 2

@(private = "file")
Operand_Kind :: enum u8 {
	None,
	Register,
	Control_Register,
	Immediate,
	// The field is the value minus one
	Offset_Immediate,
	// The value 32, which has no field
	Immediate_32,
	// The signed distance to the next instruction, in instructions
	Target,
	// The distance to a word after the code, in words
	Literal,
	// A register, and an address that is a register and a distance. Uses all
	// bits of the instruction.
	Memory,
}

@(private = "file")
Operand :: struct {
	kind:        Operand_Kind,
	shift, bits: u8,
}

@(private = "file")
RX :: Operand{.Register, 0, 4}
@(private = "file")
RY :: Operand{.Register, 4, 4}
@(private = "file")
RZ :: Operand{.Register, 8, 4}
@(private = "file")
LOW_REGISTER_3 :: Operand{.Register, 0, 3}
@(private = "file")
COPROCESSOR_REGISTER :: Operand{.Register, 4, 5}
@(private = "file")
CONTROL :: Operand{.Control_Register, 4, 5}
@(private = "file")
IMMEDIATE_2 :: Operand{.Immediate, 0, 2}
@(private = "file")
IMMEDIATE_3 :: Operand{.Immediate, 0, 3}
@(private = "file")
IMMEDIATE_4 :: Operand{.Immediate, 0, 4}
@(private = "file")
IMMEDIATE_5 :: Operand{.Immediate, 4, 5}
@(private = "file")
IMMEDIATE_7 :: Operand{.Immediate, 4, 7}
@(private = "file")
IMMEDIATE_32 :: Operand{.Immediate_32, 0, 0}
@(private = "file")
OFFSET_IMMEDIATE_5 :: Operand{.Offset_Immediate, 4, 5}
@(private = "file")
COPROCESSOR_CONTROL :: Operand{.Immediate, 3, 5}
@(private = "file")
TARGET :: Operand{.Target, 0, 11}
@(private = "file")
LITERAL :: Operand{.Literal, 0, 8}
@(private = "file")
MEMORY :: Operand{.Memory, 0, 0}

@(private = "file")
LINK_REGISTER :: 15

@(rodata, private = "file")
CONTROL_REGISTERS := [32]cstring {
	// Processor status and vector base
	"psr", "vbr",
	// Shadow registers of exceptions and fast interrupts
	"epsr", "fpsr", "epc", "fpc",
	// Supervisor scratch
	"ss0", "ss1", "ss2", "ss3", "ss4",
	// Global control and status
	"gcr", "gsr",
	"cpidr", "dcsr", "cwr", "cr16", "cfr", "ccr", "capr", "pacr", "prsr",
	"cr22", "cr23", "cr24", "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
}

@(private = "file")
Instruction :: struct {
	// The bits which have to be equal to value
	mask, value: u16,
	name:        cstring,
	type:        u32,
	operands:    [3]Operand,
}

// The first instruction whose fixed bits match is the right one.
@(rodata, private = "file")
INSTRUCTIONS := [?]Instruction {
	{0xfff8, 0x11f0, "psrclr", OP_TYPE_NULL, {IMMEDIATE_3, {}, {}}},
	{0xfff8, 0x11f8, "psrset", OP_TYPE_NULL, {IMMEDIATE_3, {}, {}}},
	{0xff00, 0x7f00, "jsri", OP_TYPE_ICALL, {LITERAL, {}, {}}},
	{0xffff, 0x0000, "bkpt", OP_TYPE_ILL, {{}, {}, {}}},
	{0xffff, 0x0001, "sync", OP_TYPE_SYNC, {{}, {}, {}}},
	{0xffff, 0x0002, "rte", OP_TYPE_RET, {{}, {}, {}}},
	{0xffff, 0x0003, "rfi", OP_TYPE_RET, {{}, {}, {}}},
	{0xffff, 0x0004, "stop", OP_TYPE_NULL, {{}, {}, {}}},
	{0xffff, 0x0005, "wait", OP_TYPE_NULL, {{}, {}, {}}},
	{0xffff, 0x0006, "doze", OP_TYPE_NULL, {{}, {}, {}}},
	{0xffff, 0x0007, "idly4", OP_TYPE_NULL, {{}, {}, {}}},
	{0xfffc, 0x0008, "trap", OP_TYPE_NULL, {IMMEDIATE_2, {}, {}}},
	{0xffff, 0x000c, "mvtc", OP_TYPE_NULL, {{}, {}, {}}},
	{0xffff, 0x000d, "cprc", OP_TYPE_NULL, {{}, {}, {}}},
	{0xfff0, 0x0010, "cpseti", OP_TYPE_NULL, {IMMEDIATE_4, {}, {}}},
	{0xfff0, 0x0020, "mvc", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0030, "mvcv", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0040, "ldq", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0050, "stq", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0060, "ldm", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0070, "stm", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0080, "dect", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0090, "decf", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x00a0, "inct", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x00b0, "incf", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x00c0, "jmp", OP_TYPE_RJMP, {RX, {}, {}}},
	{0xfff0, 0x00d0, "jsr", OP_TYPE_RCALL, {RX, {}, {}}},
	{0xfff0, 0x00e0, "ff1", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x00f0, "brev", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0100, "xtrb3", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0110, "xtrb2", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0120, "xtrb1", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0130, "xtrb0", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0140, "zextb", OP_TYPE_NULL, {RX, RX, {}}},
	{0xfff0, 0x0150, "sextb", OP_TYPE_NULL, {RX, RX, {}}},
	{0xfff0, 0x0160, "zexth", OP_TYPE_NULL, {RX, RX, {}}},
	{0xfff0, 0x0170, "sexth", OP_TYPE_NULL, {RX, RX, {}}},
	{0xfff0, 0x0180, "declt", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x0190, "tstnbz", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x01a0, "decgt", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x01b0, "decne", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x01c0, "clrt", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x01d0, "clrf", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x01e0, "abs", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x01f0, "not", OP_TYPE_NULL, {RX, {}, {}}},
	{0xff00, 0x0200, "movt", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0300, "mult", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0500, "subu", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0600, "addc", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0700, "subc", OP_TYPE_NULL, {RX, RY, {}}},
	{0xfe00, 0x0800, "cprgr", OP_TYPE_NULL, {RX, COPROCESSOR_REGISTER, {}}},
	{0xff00, 0x0a00, "movf", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0b00, "lsr", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0c00, "cmphs", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0d00, "cmplt", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0e00, "tst", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x0f00, "cmpne", OP_TYPE_NULL, {RX, RY, {}}},
	{0xfe00, 0x1000, "mfcr", OP_TYPE_NULL, {RX, CONTROL, {}}},
	{0xff00, 0x1200, "mov", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1300, "bgenr", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1400, "rsub", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1500, "ixw", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1600, "and", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1700, "xor", OP_TYPE_NULL, {RX, RY, {}}},
	{0xfe00, 0x1800, "mtcr", OP_TYPE_NULL, {RX, CONTROL, {}}},
	{0xff00, 0x1a00, "asr", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1b00, "lsl", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1c00, "addu", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1d00, "ixh", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1e00, "or", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x1f00, "andn", OP_TYPE_NULL, {RX, RY, {}}},
	{0xfe00, 0x2000, "addi", OP_TYPE_NULL, {RX, RX, OFFSET_IMMEDIATE_5}},
	{0xfe00, 0x2200, "cmplti", OP_TYPE_NULL, {RX, OFFSET_IMMEDIATE_5, {}}},
	{0xfe00, 0x2400, "subi", OP_TYPE_NULL, {RX, OFFSET_IMMEDIATE_5, {}}},
	{0xfe00, 0x2600, "cpwgr", OP_TYPE_NULL, {RX, COPROCESSOR_REGISTER, {}}},
	{0xfe00, 0x2800, "rsubi", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfe00, 0x2a00, "cmpnei", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfff0, 0x2c00, "bmaski", OP_TYPE_NULL, {RX, IMMEDIATE_32, {}}},
	{0xfff0, 0x2c10, "divu", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x2c20, "mflos", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x2c30, "mfhis", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x2c40, "mtlo", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x2c50, "mthi", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x2c60, "mflo", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x2c70, "mfhi", OP_TYPE_NULL, {RX, {}, {}}},
	{0xff80, 0x2c80, "bmaski", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xff00, 0x2d00, "bmaski", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfe00, 0x2e00, "andi", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfe00, 0x3000, "bclri", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfff0, 0x3200, "cpwir", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x3210, "divs", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x3220, "cprsr", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x3230, "cpwsr", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfff0, 0x3270, "bgeni", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xff80, 0x3280, "bgeni", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xff00, 0x3300, "bgeni", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfe00, 0x3400, "bseti", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfe00, 0x3600, "btsti", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfff0, 0x3800, "xsr", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfe00, 0x3800, "rotli", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfff0, 0x3a00, "asrc", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfe00, 0x3a00, "asri", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfff0, 0x3c00, "lslc", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfe00, 0x3c00, "lsli", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xfff0, 0x3e00, "lsrc", OP_TYPE_NULL, {RX, {}, {}}},
	{0xfe00, 0x3e00, "lsri", OP_TYPE_NULL, {RX, IMMEDIATE_5, {}}},
	{0xff00, 0x4000, "omflip0", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x4100, "omflip1", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x4200, "omflip2", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x4300, "omflip3", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5000, "muls", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5100, "mulsa", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5200, "mulss", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5400, "mulu", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5500, "mulua", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5600, "mulus", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5800, "vmulsh", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5900, "vmulsha", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5a00, "vmulshs", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5c00, "vmulsw", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5d00, "vmulswa", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x5e00, "vmulsws", OP_TYPE_NULL, {RX, RY, {}}},
	{0xf800, 0x6000, "movi", OP_TYPE_NULL, {RX, IMMEDIATE_7, {}}},
	{0xff00, 0x6800, "mulsh", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x6900, "mulsha", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x6a00, "mulshs", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x6b00, "cprcr", OP_TYPE_NULL, {LOW_REGISTER_3, COPROCESSOR_CONTROL, {}}},
	{0xff00, 0x6c00, "mulsw", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x6d00, "mulswa", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x6e00, "mulsws", OP_TYPE_NULL, {RX, RY, {}}},
	{0xff00, 0x6f00, "cpwcr", OP_TYPE_NULL, {LOW_REGISTER_3, COPROCESSOR_CONTROL, {}}},
	{0xff00, 0x7000, "jmpi", OP_TYPE_IJMP, {LITERAL, {}, {}}},
	{0xf000, 0x7000, "lrw", OP_TYPE_LOAD, {RZ, LITERAL, {}}},
	{0xf000, 0x8000, "ld.w", OP_TYPE_LOAD, {MEMORY, {}, {}}},
	{0xf000, 0x9000, "st.w", OP_TYPE_STORE, {MEMORY, {}, {}}},
	{0xf000, 0xa000, "ld.b", OP_TYPE_LOAD, {MEMORY, {}, {}}},
	{0xf000, 0xb000, "st.b", OP_TYPE_STORE, {MEMORY, {}, {}}},
	{0xf000, 0xc000, "ld.h", OP_TYPE_LOAD, {MEMORY, {}, {}}},
	{0xf000, 0xd000, "st.h", OP_TYPE_STORE, {MEMORY, {}, {}}},
	{0xf800, 0xe000, "bt", OP_TYPE_CJMP, {TARGET, {}, {}}},
	{0xf800, 0xe800, "bf", OP_TYPE_CJMP, {TARGET, {}, {}}},
	{0xf800, 0xf000, "br", OP_TYPE_JMP, {TARGET, {}, {}}},
	{0xf800, 0xf800, "bsr", OP_TYPE_CALL, {TARGET, {}, {}}},
}

@(private = "file")
decode :: proc "contextless" (word: u16) -> ^Instruction {
	for &instruction in INSTRUCTIONS {
		if word & instruction.mask == instruction.value {
			return &instruction
		}
	}
	return nil
}

@(private = "file")
read_word :: proc "contextless" (data: [^]u8, big_endian: bool) -> u16 {
	word := intrinsics.unaligned_load((^u16le)(data))
	return u16(transmute(u16be)word) if big_endian else u16(word)
}

@(private = "file")
field :: #force_inline proc "contextless" (word: u16, operand: Operand) -> u32 {
	return u32(word) >> operand.shift & (1 << operand.bits - 1)
}

@(private = "file")
branch_target :: proc "contextless" (address: u64, word: u16) -> u64 {
	// Moves the sign of the 11 bits to the top.
	distance := i64(i16(word << 5) >> 5) * INSTRUCTION_SIZE
	return address + INSTRUCTION_SIZE + u64(distance)
}

// Returns the address of the word, which is aligned.
@(private = "file")
literal_address :: proc "contextless" (address: u64, word: u16) -> u64 {
	return (address + INSTRUCTION_SIZE + u64(word & 0xff) * 4) &~ 3
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, address: u64, word: u16, operand: Operand) {
	value := field(word, operand)
	switch operand.kind {
	case .None:
	case .Register:
		util.rz_strbuf_appendf(text, "r%u", value)
	case .Control_Register:
		util.rz_strbuf_append(text, CONTROL_REGISTERS[value])
	case .Immediate:
		util.rz_strbuf_appendf(text, "0x%x", value)
	case .Offset_Immediate:
		util.rz_strbuf_appendf(text, "0x%x", value + 1)
	case .Immediate_32:
		util.rz_strbuf_append(text, "0x20")
	case .Target:
		util.rz_strbuf_appendf(text, "0x%llx", c.ulonglong(branch_target(address, word)))
	case .Literal:
		util.rz_strbuf_appendf(text, "[0x%llx]", c.ulonglong(literal_address(address, word)))
	case .Memory:
		// The distance is in units of the size: a word, a byte or a halfword.
		shift: u32
		switch word >> 13 & 3 {
		case 0:
			shift = 2
		case 2:
			shift = 1
		}
		distance := field(word, RY) << shift
		util.rz_strbuf_appendf(text, "r%u, (r%u, 0x%x)", field(word, RZ), field(word, RX), distance)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < INSTRUCTION_SIZE {
		return -1
	}
	op.size = INSTRUCTION_SIZE
	word := read_word(data, a.big_endian != 0)
	instruction := decode(word)
	if instruction == nil {
		rz_asm_op_set_asm(op, "illegal")
		return op.size
	}
	text := &op.buf_asm
	util.rz_strbuf_set(text, instruction.name)
	separator: cstring = " "
	for operand in instruction.operands {
		if operand.kind == .None {
			break
		}
		util.rz_strbuf_append(text, separator)
		append_operand(text, a.pc, word, operand)
		separator = ", "
	}
	return op.size
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if length < INSTRUCTION_SIZE {
		util.rz_log(#procedure, #file, #line, .Error, nil, "mcore: bad or invalid data.\n")
		return -1
	}
	op.size = INSTRUCTION_SIZE
	word := read_word(data, analysis.big_endian != 0)
	instruction := decode(word)
	if instruction == nil {
		op.type = OP_TYPE_ILL
		op.eob = true
		return op.size
	}
	op.type = instruction.type
	next := address + INSTRUCTION_SIZE
	switch instruction.type {
	case OP_TYPE_CALL, OP_TYPE_CJMP:
		op.jump = branch_target(address, word)
		op.fail = next
	case OP_TYPE_JMP:
		op.jump = branch_target(address, word)
	case OP_TYPE_RCALL:
		op.fail = next
	case OP_TYPE_ICALL:
		// The literal is the address of the target.
		op.ptr = i64(literal_address(address, word))
		op.fail = next
	case OP_TYPE_IJMP:
		op.ptr = i64(literal_address(address, word))
	case OP_TYPE_LOAD:
		if instruction.operands[1].kind == .Literal {
			op.ptr = i64(literal_address(address, word))
		}
	case OP_TYPE_RJMP:
		if field(word, RX) == LINK_REGISTER {
			op.type = OP_TYPE_RET
			op.eob = true
		}
	case OP_TYPE_RET, OP_TYPE_ILL:
		op.eob = true
	}
	return op.size
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC	pc\n" +
		"=LR	r15\n" +
		"=SP	r0\n" +
		"=SR	psr\n" +
		"=A0	r2\n" +
		"=A1	r3\n" +
		"=A2	r4\n" +
		"=A3	r5\n" +
		"=A4	r6\n" +
		"=A5	r7\n" +
		"gpr	r0	.32 0   0\n" +
		"gpr	r1	.32 4   0\n" +
		"gpr	r2	.32 8   0\n" +
		"gpr	r3	.32 12  0\n" +
		"gpr	r4	.32 16  0\n" +
		"gpr	r5	.32 20  0\n" +
		"gpr	r6	.32 24  0\n" +
		"gpr	r7	.32 28  0\n" +
		"gpr	r8	.32 32  0\n" +
		"gpr	r9	.32 36  0\n" +
		"gpr	r10   .32 40  0\n" +
		"gpr	r11   .32 44  0\n" +
		"gpr	r12   .32 48  0\n" +
		"gpr	r13   .32 52  0\n" +
		"gpr	r14   .32 56  0\n" +
		"gpr	r15   .32 60  0\n" +
		"gpr	psr   .32 64  0\n" +
		"gpr	vbr   .32 68  0\n" +
		"gpr	epsr  .32 72  0\n" +
		"gpr	fpsr  .32 76  0\n" +
		"gpr	epc   .32 80  0\n" +
		"gpr	fpc   .32 84  0\n" +
		"gpr	ss0   .32 88  0\n" +
		"gpr	ss1   .32 92  0\n" +
		"gpr	ss2   .32 96  0\n" +
		"gpr	ss3   .32 100 0\n" +
		"gpr	ss4   .32 104 0\n" +
		"gpr	gcr   .32 108 0\n" +
		"gpr	gsr   .32 112 0\n" +
		"gpr	cpidr .32 116 0\n" +
		"gpr	dcsr  .32 120 0\n" +
		"gpr	cwr   .32 124 0\n" +
		"gpr	cr16  .32 128 0\n" +
		"gpr	cfr   .32 132 0\n" +
		"gpr	ccr   .32 136 0\n" +
		"gpr	capr  .32 140 0\n" +
		"gpr	pacr  .32 144 0\n" +
		"gpr	prsr  .32 148 0\n" +
		"gpr	cr22  .32 152 0\n" +
		"gpr	cr23  .32 156 0\n" +
		"gpr	cr24  .32 160 0\n" +
		"gpr	cr25  .32 164 0\n" +
		"gpr	cr26  .32 168 0\n" +
		"gpr	cr27  .32 172 0\n" +
		"gpr	cr28  .32 176 0\n" +
		"gpr	cr29  .32 180 0\n" +
		"gpr	cr30  .32 184 0\n" +
		"gpr	cr31  .32 188 0\n" +
		"gpr	pc	.32 192 0\n",
	)
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Max_Op_Size, .Text_Align, .Data_Align:
		return INSTRUCTION_SIZE
	case .Can_Use_Pointers:
		return 1
	}
	return -1
}

@(export)
rz_asm_plugin_mcore: Asm_Plugin = {
	name        = "mcore",
	desc        = "Motorola MCORE disassembler",
	license     = "LGPL3",
	arch        = "mcore",
	cpus        = "mcore,c-sky",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_BI,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_mcore: Analysis_Plugin = {
	name            = "mcore",
	desc            = "MCore analysis plugin",
	arch            = "mcore",
	license         = "LGPL3",
	bits            = 32,
	op              = analyze,
	archinfo        = arch_info,
	get_reg_profile = reg_profile,
}
