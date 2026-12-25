// SPDX-FileCopyrightText: 2017-2018 maijin <maijin21@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for CHIP-8 and its extension SUPER-CHIP.
package rz_arch

import "core:c"

@(private = "file")
INSTRUCTION_SIZE :: 2

@(private = "file")
Operands :: enum u8 {
	None,
	// The lowest four bits
	Nibble,
	// The low 12 bits
	Address,
	// The registers after the first and the second nibble
	X,
	X_Byte,
	X_Y,
	X_Y_Nibble,
}

// Where the execution continues
@(private = "file")
Flow :: enum u8 {
	Next,
	Jump,
	// Can skip the next instruction
	Skip,
}

@(private = "file")
Instruction :: struct {
	// The bits of the opcode which have to be equal to value
	mask, value: u16,
	format:      cstring,
	operands:    Operands,
	type:        u32,
	flow:        Flow,
	uses_keypad: bool,
}

// The first instruction whose fixed bits match is the right one.
@(rodata, private = "file")
INSTRUCTIONS := [?]Instruction {
	{0xffff, 0x00e0, "cls", .None, OP_TYPE_UNK, .Next, false},
	{0xffff, 0x00ee, "ret", .None, OP_TYPE_RET, .Next, false},
	{0xfff0, 0x00c0, "scd 0x%01x", .Nibble, OP_TYPE_UNK, .Next, false},
	{0xffff, 0x00fb, "scr", .None, OP_TYPE_UNK, .Next, false},
	{0xffff, 0x00fc, "scl", .None, OP_TYPE_UNK, .Next, false},
	{0xffff, 0x00fd, "exit", .None, OP_TYPE_UNK, .Next, false},
	{0xffff, 0x00fe, "low", .None, OP_TYPE_UNK, .Next, false},
	{0xffff, 0x00ff, "high", .None, OP_TYPE_UNK, .Next, false},
	{0xf000, 0x1000, "jp 0x%03x", .Address, OP_TYPE_JMP, .Jump, false},
	{0xf000, 0x2000, "call 0x%03x", .Address, OP_TYPE_CALL, .Jump, false},
	{0xf000, 0x3000, "se v%1x, 0x%02x", .X_Byte, OP_TYPE_RJMP, .Skip, false},
	{0xf000, 0x4000, "sne v%1x, 0x%02x", .X_Byte, OP_TYPE_RJMP, .Skip, false},
	{0xf000, 0x5000, "se v%1x, v%1x", .X_Y, OP_TYPE_RJMP, .Skip, false},
	{0xf000, 0x6000, "ld v%1x, 0x%02x", .X_Byte, OP_TYPE_MOV, .Next, false},
	{0xf000, 0x7000, "add v%1x, 0x%02x", .X_Byte, OP_TYPE_ADD, .Next, false},
	{0xf00f, 0x8000, "ld v%1x, v%1x", .X_Y, OP_TYPE_MOV, .Next, false},
	{0xf00f, 0x8001, "or v%1x, v%1x", .X_Y, OP_TYPE_OR, .Next, false},
	{0xf00f, 0x8002, "and v%1x, v%1x", .X_Y, OP_TYPE_AND, .Next, false},
	{0xf00f, 0x8003, "xor v%1x, v%1x", .X_Y, OP_TYPE_XOR, .Next, false},
	{0xf00f, 0x8004, "add v%1x, v%1x", .X_Y, OP_TYPE_ADD, .Next, false},
	{0xf00f, 0x8005, "sub v%1x, v%1x", .X_Y, OP_TYPE_SUB, .Next, false},
	{0xf00f, 0x8006, "shr v%1x, v%1x", .X_Y, OP_TYPE_SHR, .Next, false},
	{0xf00f, 0x8007, "subn v%1x, v%1x", .X_Y, OP_TYPE_SUB, .Next, false},
	{0xf00f, 0x800e, "shl v%1x, v%1x", .X_Y, OP_TYPE_SHL, .Next, false},
	{0xf00f, 0x9000, "sne v%1x, v%1x", .X_Y, OP_TYPE_RJMP, .Skip, false},
	{0xf000, 0x9000, "sne v%1x, v%1x", .X_Y, OP_TYPE_UNK, .Next, false},
	{0xf000, 0xa000, "ld i, 0x%03x", .Address, OP_TYPE_MOV, .Next, false},
	// The target of the jump does not include the value of v0.
	{0xf000, 0xb000, "jp v0, 0x%03x", .Address, OP_TYPE_JMP, .Jump, false},
	{0xf000, 0xc000, "rnd v%1x, 0x%02x", .X_Byte, OP_TYPE_UNK, .Next, false},
	{0xf000, 0xd000, "drw v%1x, v%1x, 0x%01x", .X_Y_Nibble, OP_TYPE_UNK, .Next, false},
	{0xf0ff, 0xe09e, "skp v%1x", .X, OP_TYPE_CJMP, .Skip, true},
	{0xf0ff, 0xe0a1, "sknp v%1x", .X, OP_TYPE_CJMP, .Skip, true},
	{0xf0ff, 0xf007, "ld v%1x, dt", .X, OP_TYPE_MOV, .Next, false},
	{0xf0ff, 0xf00a, "ld v%1x, k", .X, OP_TYPE_MOV, .Next, true},
	{0xf0ff, 0xf015, "ld dt, v%1x", .X, OP_TYPE_MOV, .Next, false},
	{0xf0ff, 0xf018, "ld st, v%1x", .X, OP_TYPE_MOV, .Next, false},
	{0xf0ff, 0xf01e, "add i, v%1x", .X, OP_TYPE_ADD, .Next, false},
	{0xf0ff, 0xf029, "ld f, v%1x", .X, OP_TYPE_LOAD, .Next, false},
	{0xf0ff, 0xf030, "ld hf, v%1x", .X, OP_TYPE_LOAD, .Next, false},
	{0xf0ff, 0xf033, "ld b, v%1x", .X, OP_TYPE_STORE, .Next, false},
	{0xf0ff, 0xf055, "ld [i], v%1x", .X, OP_TYPE_STORE, .Next, false},
	{0xf0ff, 0xf065, "ld v%1x, [i]", .X, OP_TYPE_LOAD, .Next, false},
	{0xf0ff, 0xf075, "ld r, v%1x", .X, OP_TYPE_STORE, .Next, false},
	{0xf0ff, 0xf085, "ld v%1x, r", .X, OP_TYPE_LOAD, .Next, false},
}

@(private = "file")
read_opcode :: proc "contextless" (data: [^]u8) -> u16 {
	return u16(data[0]) << 8 | u16(data[1])
}

@(private = "file")
decode :: proc "contextless" (opcode: u16) -> ^Instruction {
	for &instruction in INSTRUCTIONS {
		if opcode & instruction.mask == instruction.value {
			return &instruction
		}
	}
	return nil
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	op.size = INSTRUCTION_SIZE
	instruction: ^Instruction
	opcode: u16
	if length >= INSTRUCTION_SIZE {
		opcode = read_opcode(data)
		instruction = decode(opcode)
	}
	if instruction == nil {
		rz_asm_op_set_asm(op, "invalid")
		return INSTRUCTION_SIZE
	}
	x, y := c.uint(opcode >> 8 & 0xf), c.uint(opcode >> 4 & 0xf)
	nibble := c.uint(opcode & 0xf)
	switch instruction.operands {
	case .None:
		rz_asm_op_set_asm(op, instruction.format)
	case .Nibble:
		rz_asm_op_setf_asm(op, instruction.format, nibble)
	case .Address:
		rz_asm_op_setf_asm(op, instruction.format, c.uint(opcode & 0xfff))
	case .X:
		rz_asm_op_setf_asm(op, instruction.format, x)
	case .X_Byte:
		rz_asm_op_setf_asm(op, instruction.format, x, c.uint(opcode & 0xff))
	case .X_Y:
		rz_asm_op_setf_asm(op, instruction.format, x, y)
	case .X_Y_Nibble:
		rz_asm_op_setf_asm(op, instruction.format, x, y, nibble)
	}
	return INSTRUCTION_SIZE
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	op.size = INSTRUCTION_SIZE
	op.addr = address
	op.type = OP_TYPE_UNK
	if length < INSTRUCTION_SIZE {
		return INSTRUCTION_SIZE
	}
	opcode := read_opcode(data)
	instruction := decode(opcode)
	if instruction == nil {
		return INSTRUCTION_SIZE
	}
	op.type = instruction.type
	switch instruction.flow {
	case .Next:
	case .Jump:
		op.jump = u64(opcode & 0xfff)
	case .Skip:
		op.jump = address + 2 * INSTRUCTION_SIZE
		op.fail = address + INSTRUCTION_SIZE
	}
	if instruction.uses_keypad {
		rz_meta_set_string(analysis, .Comment, address, "KEYPAD")
	}
	return INSTRUCTION_SIZE
}

@(export)
rz_asm_plugin_chip8: Asm_Plugin = {
	name        = "chip8",
	arch        = "chip8",
	license     = "LGPL3",
	bits        = 32,
	desc        = "Chip8 disassembler",
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_chip8: Analysis_Plugin = {
	name    = "chip8",
	desc    = "CHIP8 analysis plugin",
	license = "LGPL3",
	arch    = "chip8",
	bits    = 32,
	op      = analyze,
}
