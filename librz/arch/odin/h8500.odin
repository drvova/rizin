// SPDX-FileCopyrightText: 2025 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Hitachi/Renesas H8/500. Most instructions consist of the
// description of an effective address (EA) and the opcode after it. See
// https://evoecu.logic.net/mirror/cpudocs/h8539f/H8%205XX%20Programming.pdf
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

@(private = "file")
REGISTER_FP :: 6
@(private = "file")
REGISTER_SP :: 7

// Register numbers are in the lowest bits of a byte.
@(private = "file")
REGISTER_MASK :: 7
// Set in the first byte if the operands are words
@(private = "file")
WORD_BIT :: 8

// Where an operand is in the instruction and what it is.
@(private = "file")
Source_Kind :: enum u8 {
	None,
	// The effective address in front of the opcode
	EA,
	Register,
	Control,
	Indirect,
	// The register is in the byte before the displacement
	Displacement,
	// Displacement to the frame pointer
	Frame,
	Absolute,
	Immediate,
	// An immediate whose width is not a part of the text
	Immediate_Plain,
	// A constant which the opcode implies
	Quick,
	Relative,
	Register_List,
	// The implied operands @SP+, @-SP and fp
	Pop,
	Push,
	Frame_Pointer,
}

@(private = "file")
Source :: struct {
	kind:  Source_Kind,
	// Index of the first byte
	at:    u8,
	// In bits
	width: u8,
	value: i8,
}

@(private = "file")
Match :: struct {
	value: u8,
	mask:  u8,
}

// How the analysis differs from only setting the type.
@(private = "file")
Effect :: enum u8 {
	None,
	// Conditional branch with the condition in the first byte
	Branch,
	// The last operand is the target
	Relative,
	Jump,
	Call,
	Link,
	Unlink,
	Return_Far,
	Move,
}

@(private = "file")
Opcode :: struct {
	type:     u32,
	effect:   Effect,
	// nil for a conditional branch
	name:     cstring,
	// The size of the operands is a part of the mnemonic
	sized:    bool,
	length:   u8,
	// Bytes which are not checked have the mask 0
	match:    [4]Match,
	operands: [2]Source,
	// The effective address cannot be an immediate
	writes:   bool,
}

@(private = "file")
Address_Mode :: struct {
	match:  Match,
	// Size of the description of the effective address
	length: u8,
	kind:   Operand_Kind,
	width:  u8,
}

@(private = "file")
EA :: Source{kind = .EA}
@(private = "file")
REGISTER :: Source{kind = .Register}
@(private = "file")
CONTROL :: Source{kind = .Control}

@(rodata, private = "file")
address_modes := [?]Address_Mode {
	{{0xa0, 0xf0}, 1, .Register, 0},
	{{0xd0, 0xf0}, 1, .Indirect, 0},
	{{0xe0, 0xf0}, 2, .Displacement, 8},
	{{0xf0, 0xf0}, 3, .Displacement, 16},
	{{0xb0, 0xf0}, 1, .Pre_Decrement, 0},
	{{0xc0, 0xf0}, 1, .Post_Increment, 0},
	{{0x05, 0xf7}, 2, .Absolute, 8},
	{{0x15, 0xf7}, 3, .Absolute, 16},
	{{0x04, 0xff}, 2, .Immediate, 8},
	{{0x0c, 0xff}, 3, .Immediate, 16},
}

// The opcodes after an effective address.
@(rodata, private = "file")
ea_opcodes := [?]Opcode {
	{type = OP_TYPE_ADD, name = "add:q", sized = true, length = 1, match = {0 = {0x20, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_ADD, name = "add:q", sized = true, length = 1, match = {0 = {0x08, 0xff}}, operands = {{kind = .Quick, value = 1}, EA}, writes = true},
	{type = OP_TYPE_ADD, name = "add:q", sized = true, length = 1, match = {0 = {0x09, 0xff}}, operands = {{kind = .Quick, value = 2}, EA}, writes = true},
	{type = OP_TYPE_ADD, name = "add:q", sized = true, length = 1, match = {0 = {0x0c, 0xff}}, operands = {{kind = .Quick, value = -1}, EA}, writes = true},
	{type = OP_TYPE_ADD, name = "add:q", sized = true, length = 1, match = {0 = {0x0d, 0xff}}, operands = {{kind = .Quick, value = -2}, EA}, writes = true},
	{type = OP_TYPE_ADD, name = "adds", sized = true, length = 1, match = {0 = {0x28, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_ADD, name = "addx", sized = true, length = 1, match = {0 = {0xa0, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_AND, name = "and", sized = true, length = 1, match = {0 = {0x50, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_UNK, name = "bclr", sized = true, length = 1, match = {0 = {0xd0, 0xf0}}, operands = {{kind = .Immediate_Plain, width = 4}, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "bclr", sized = true, length = 1, match = {0 = {0x58, 0xf8}}, operands = {REGISTER, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "bnot", sized = true, length = 1, match = {0 = {0xe0, 0xf0}}, operands = {{kind = .Immediate_Plain, width = 4}, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "bnot", sized = true, length = 1, match = {0 = {0x68, 0xf8}}, operands = {REGISTER, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "bset", sized = true, length = 1, match = {0 = {0xc0, 0xf0}}, operands = {{kind = .Immediate_Plain, width = 4}, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "bset", sized = true, length = 1, match = {0 = {0x48, 0xf8}}, operands = {REGISTER, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "btst", sized = true, length = 1, match = {0 = {0xf0, 0xf0}}, operands = {{kind = .Immediate_Plain, width = 4}, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "btst", sized = true, length = 1, match = {0 = {0x78, 0xf8}}, operands = {REGISTER, EA}, writes = true},
	{type = OP_TYPE_UNK, name = "clr", sized = true, length = 1, match = {0 = {0x13, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_CMP, name = "cmp:g", sized = true, length = 2, match = {0 = {0x04, 0xff}}, operands = {{kind = .Immediate_Plain, at = 1, width = 8}, EA}, writes = true},
	{type = OP_TYPE_CMP, name = "cmp:g", sized = true, length = 3, match = {0 = {0x05, 0xff}}, operands = {{kind = .Immediate_Plain, at = 1, width = 16}, EA}, writes = true},
	{type = OP_TYPE_CMP, name = "cmp:g", sized = true, length = 1, match = {0 = {0x70, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_DIV, name = "divxu", sized = true, length = 1, match = {0 = {0xb8, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_LOAD, name = "ldc", sized = true, length = 1, match = {0 = {0x88, 0xf8}}, operands = {EA, CONTROL}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:g", sized = true, length = 1, match = {0 = {0x80, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:g", sized = true, length = 1, match = {0 = {0x90, 0xf8}}, operands = {REGISTER, EA}, writes = true},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:g", sized = true, length = 2, match = {0 = {0x06, 0xff}}, operands = {{kind = .Immediate_Plain, at = 1, width = 8}, EA}, writes = true},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:g", sized = true, length = 3, match = {0 = {0x07, 0xff}}, operands = {{kind = .Immediate_Plain, at = 1, width = 16}, EA}, writes = true},
	{type = OP_TYPE_MOV, effect = .Move, name = "movfpe", length = 2, match = {0 = {0x00, 0xff}, 1 = {0x80, 0xf8}}, operands = {EA, {kind = .Register, at = 1}}, writes = true},
	{type = OP_TYPE_MOV, effect = .Move, name = "movtpe", length = 2, match = {0 = {0x00, 0xff}, 1 = {0x90, 0xf8}}, operands = {{kind = .Register, at = 1}, EA}, writes = true},
	{type = OP_TYPE_MUL, name = "mulxu", sized = true, length = 1, match = {0 = {0xa8, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_NOT, name = "neg", sized = true, length = 1, match = {0 = {0x14, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_NOT, name = "not", sized = true, length = 1, match = {0 = {0x15, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_OR, name = "or", sized = true, length = 1, match = {0 = {0x40, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_ROL, name = "rotl", sized = true, length = 1, match = {0 = {0x1c, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_ROR, name = "rotr", sized = true, length = 1, match = {0 = {0x1d, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_ROL, name = "rotxl", sized = true, length = 1, match = {0 = {0x1e, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_ROR, name = "rotxr", sized = true, length = 1, match = {0 = {0x1f, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_SHL, name = "shal", sized = true, length = 1, match = {0 = {0x18, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_SHR, name = "shar", sized = true, length = 1, match = {0 = {0x19, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_SHL, name = "shll", sized = true, length = 1, match = {0 = {0x1a, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_SHR, name = "shlr", sized = true, length = 1, match = {0 = {0x1b, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_STORE, name = "stc", sized = true, length = 1, match = {0 = {0x98, 0xf8}}, operands = {CONTROL, EA}, writes = true},
	{type = OP_TYPE_SUB, name = "sub", sized = true, length = 1, match = {0 = {0x30, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_SUB, name = "subs", sized = true, length = 1, match = {0 = {0x38, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_SUB, name = "subx", sized = true, length = 1, match = {0 = {0xb0, 0xf8}}, operands = {EA, REGISTER}},
	{type = OP_TYPE_MOV, name = "tas", length = 1, match = {0 = {0x17, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_MOV, name = "tst", length = 1, match = {0 = {0x16, 0xff}}, operands = {0 = EA}, writes = true},
	{type = OP_TYPE_XOR, name = "xor", length = 1, match = {0 = {0x60, 0xf8}}, operands = {EA, REGISTER}},
}

// The instructions without an effective address. They come first, because some
// of them begin like an immediate.
@(rodata, private = "file")
plain_opcodes := [?]Opcode {
	{type = OP_TYPE_AND, name = "andc", sized = true, length = 3, match = {0 = {0x04, 0xff}, 2 = {0x58, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 8}, {kind = .Control, at = 2}}},
	{type = OP_TYPE_AND, name = "andc", sized = true, length = 4, match = {0 = {0x0c, 0xff}, 3 = {0x58, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 16}, {kind = .Control, at = 3}}},
	{type = OP_TYPE_CJMP, effect = .Branch, length = 2, match = {0 = {0x20, 0xf0}}, operands = {0 = {kind = .Relative, at = 1, width = 8}}},
	{type = OP_TYPE_CJMP, effect = .Branch, length = 3, match = {0 = {0x30, 0xf0}}, operands = {0 = {kind = .Relative, at = 1, width = 16}}},
	{type = OP_TYPE_CALL, effect = .Relative, name = "bsr", length = 2, match = {0 = {0x0e, 0xff}}, operands = {0 = {kind = .Relative, at = 1, width = 8}}},
	{type = OP_TYPE_CALL, effect = .Relative, name = "bsr", length = 3, match = {0 = {0x1e, 0xff}}, operands = {0 = {kind = .Relative, at = 1, width = 16}}},
	{type = OP_TYPE_CMP, name = "cmp.b", length = 2, match = {0 = {0x40, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 8}, REGISTER}},
	{type = OP_TYPE_CMP, name = "cmp.w", length = 3, match = {0 = {0x48, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 16}, REGISTER}},
	{type = OP_TYPE_ADD, name = "dadd", length = 3, match = {0 = {0xa0, 0xf8}, 1 = {0x00, 0xff}, 2 = {0xa0, 0xf8}}, operands = {REGISTER, {kind = .Register, at = 2}}},
	{type = OP_TYPE_SUB, name = "dsub", length = 3, match = {0 = {0xa0, 0xf8}, 1 = {0x00, 0xff}, 2 = {0xb0, 0xf8}}, operands = {REGISTER, {kind = .Register, at = 2}}},
	{type = OP_TYPE_CAST, name = "exts", length = 2, match = {0 = {0xa0, 0xf8}, 1 = {0x11, 0xff}}, operands = {0 = REGISTER}},
	{type = OP_TYPE_CAST, name = "extu", length = 2, match = {0 = {0xa0, 0xf8}, 1 = {0x12, 0xff}}, operands = {0 = REGISTER}},
	{type = OP_TYPE_JMP, effect = .Jump, name = "jmp", length = 2, match = {0 = {0x11, 0xff}, 1 = {0xd0, 0xf8}}, operands = {0 = {kind = .Indirect, at = 1}}},
	{type = OP_TYPE_JMP, effect = .Jump, name = "jmp", length = 3, match = {0 = {0x11, 0xff}, 1 = {0xe0, 0xf8}}, operands = {0 = {kind = .Displacement, at = 2, width = 8}}},
	{type = OP_TYPE_JMP, effect = .Jump, name = "jmp", length = 4, match = {0 = {0x11, 0xff}, 1 = {0xf0, 0xf8}}, operands = {0 = {kind = .Displacement, at = 2, width = 16}}},
	{type = OP_TYPE_JMP, effect = .Jump, name = "jmp", length = 3, match = {0 = {0x10, 0xff}}, operands = {0 = {kind = .Absolute, at = 1, width = 16}}},
	{type = OP_TYPE_CALL, effect = .Call, name = "jsr", length = 2, match = {0 = {0x11, 0xff}, 1 = {0xd8, 0xf8}}, operands = {0 = {kind = .Indirect, at = 1}}},
	{type = OP_TYPE_CALL, effect = .Call, name = "jsr", length = 3, match = {0 = {0x11, 0xff}, 1 = {0xe8, 0xf8}}, operands = {0 = {kind = .Displacement, at = 2, width = 8}}},
	{type = OP_TYPE_CALL, effect = .Call, name = "jsr", length = 4, match = {0 = {0x11, 0xff}, 1 = {0xf8, 0xf8}}, operands = {0 = {kind = .Displacement, at = 2, width = 16}}},
	{type = OP_TYPE_CALL, effect = .Call, name = "jsr", length = 3, match = {0 = {0x18, 0xff}}, operands = {0 = {kind = .Absolute, at = 1, width = 16}}},
	{type = OP_TYPE_LOAD, name = "ldm", length = 2, match = {0 = {0x02, 0xff}}, operands = {{kind = .Pop}, {kind = .Register_List, at = 1}}},
	{type = OP_TYPE_UNK, effect = .Link, name = "link", length = 2, match = {0 = {0x17, 0xff}}, operands = {{kind = .Frame_Pointer}, {kind = .Immediate, at = 1, width = 8}}},
	{type = OP_TYPE_UNK, effect = .Link, name = "link", length = 3, match = {0 = {0x1f, 0xff}}, operands = {{kind = .Frame_Pointer}, {kind = .Immediate, at = 1, width = 16}}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:e", length = 2, match = {0 = {0x50, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 8}, REGISTER}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:f", sized = true, length = 2, match = {0 = {0x80, 0xf0}}, operands = {{kind = .Frame, at = 1, width = 8}, REGISTER}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:f", sized = true, length = 2, match = {0 = {0x90, 0xf0}}, operands = {REGISTER, {kind = .Frame, at = 1, width = 8}}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:i", length = 3, match = {0 = {0x58, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 16}, REGISTER}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:l", sized = true, length = 2, match = {0 = {0x60, 0xf0}}, operands = {{kind = .Absolute, at = 1, width = 8}, REGISTER}},
	{type = OP_TYPE_MOV, effect = .Move, name = "mov:s", sized = true, length = 2, match = {0 = {0x70, 0xf0}}, operands = {REGISTER, {kind = .Absolute, at = 1, width = 8}}},
	{type = OP_TYPE_NOP, name = "nop", length = 1, match = {0 = {0x00, 0xff}}},
	{type = OP_TYPE_OR, name = "orc", sized = true, length = 3, match = {0 = {0x04, 0xff}, 2 = {0x48, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 8}, {kind = .Control, at = 2}}},
	{type = OP_TYPE_OR, name = "orc", sized = true, length = 4, match = {0 = {0x0c, 0xff}, 3 = {0x48, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 16}, {kind = .Control, at = 3}}},
	{type = OP_TYPE_JMP, effect = .Jump, name = "pjmp", length = 4, match = {0 = {0x13, 0xff}}, operands = {0 = {kind = .Absolute, at = 1, width = 24}}},
	{type = OP_TYPE_JMP, effect = .Jump, name = "pjmp", length = 2, match = {0 = {0x11, 0xff}, 1 = {0xc0, 0xf8}}, operands = {0 = {kind = .Indirect, at = 1}}},
	{type = OP_TYPE_CALL, effect = .Call, name = "pjsr", length = 4, match = {0 = {0x03, 0xff}}, operands = {0 = {kind = .Absolute, at = 1, width = 24}}},
	{type = OP_TYPE_CALL, effect = .Call, name = "pjsr", length = 2, match = {0 = {0x11, 0xff}, 1 = {0xc8, 0xf8}}, operands = {0 = {kind = .Indirect, at = 1}}},
	{type = OP_TYPE_RET, effect = .Return_Far, name = "prtd", length = 3, match = {0 = {0x11, 0xff}, 1 = {0x14, 0xff}}, operands = {0 = {kind = .Immediate, at = 2, width = 8}}},
	{type = OP_TYPE_RET, effect = .Return_Far, name = "prtd", length = 4, match = {0 = {0x11, 0xff}, 1 = {0x1c, 0xff}}, operands = {0 = {kind = .Immediate, at = 2, width = 16}}},
	{type = OP_TYPE_RET, effect = .Return_Far, name = "prts", length = 2, match = {0 = {0x11, 0xff}, 1 = {0x19, 0xff}}},
	{type = OP_TYPE_RET, name = "rtd", length = 2, match = {0 = {0x14, 0xff}}, operands = {0 = {kind = .Immediate, at = 1, width = 8}}},
	{type = OP_TYPE_RET, name = "rtd", length = 3, match = {0 = {0x1c, 0xff}}, operands = {0 = {kind = .Immediate, at = 1, width = 16}}},
	{type = OP_TYPE_RET, name = "rte", length = 1, match = {0 = {0x0a, 0xff}}},
	{type = OP_TYPE_RET, name = "rts", length = 1, match = {0 = {0x19, 0xff}}},
	{type = OP_TYPE_CJMP, effect = .Relative, name = "scb/f", length = 3, match = {0 = {0x01, 0xff}, 1 = {0xb8, 0xf8}}, operands = {{kind = .Register, at = 1}, {kind = .Relative, at = 2, width = 8}}},
	{type = OP_TYPE_CJMP, effect = .Relative, name = "scb/ne", length = 3, match = {0 = {0x06, 0xff}, 1 = {0xb8, 0xf8}}, operands = {{kind = .Register, at = 1}, {kind = .Relative, at = 2, width = 8}}},
	{type = OP_TYPE_CJMP, effect = .Relative, name = "scb/eq", length = 3, match = {0 = {0x07, 0xff}, 1 = {0xb8, 0xf8}}, operands = {{kind = .Register, at = 1}, {kind = .Relative, at = 2, width = 8}}},
	{type = OP_TYPE_UNK, name = "sleep", length = 1, match = {0 = {0x1a, 0xff}}},
	{type = OP_TYPE_STORE, name = "stm", sized = true, length = 2, match = {0 = {0x12, 0xff}}, operands = {{kind = .Register_List, at = 1}, {kind = .Push}}},
	{type = OP_TYPE_UNK, name = "swap", length = 2, match = {0 = {0xa0, 0xf8}, 1 = {0x10, 0xff}}, operands = {0 = REGISTER}},
	{type = OP_TYPE_TRAP, name = "trapa", length = 2, match = {0 = {0x08, 0xff}, 1 = {0x10, 0xf0}}, operands = {0 = {kind = .Immediate_Plain, at = 1, width = 4}}},
	{type = OP_TYPE_TRAP, name = "trap/vs", length = 1, match = {0 = {0x09, 0xff}}},
	{type = OP_TYPE_UNK, effect = .Unlink, name = "unlk", length = 1, match = {0 = {0x0f, 0xff}}, operands = {0 = {kind = .Frame_Pointer}}},
	{type = OP_TYPE_UNK, name = "xch", length = 2, match = {0 = {0xa8, 0xf8}, 1 = {0x90, 0xf8}}, operands = {REGISTER, {kind = .Register, at = 1}}},
	{type = OP_TYPE_XOR, name = "xorc", sized = true, length = 3, match = {0 = {0x04, 0xff}, 2 = {0x68, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 8}, {kind = .Control, at = 2}}},
	{type = OP_TYPE_XOR, name = "xorc", sized = true, length = 4, match = {0 = {0x0c, 0xff}, 3 = {0x68, 0xf8}}, operands = {{kind = .Immediate, at = 1, width = 16}, {kind = .Control, at = 3}}},
}

@(rodata, private = "file")
register_names := [8]cstring{"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"}

@(private = "file")
STATUS_REGISTER :: 0

// The numbers 2 and 6 are invalid. Only sr is a word.
@(rodata, private = "file")
control_names := #partial [8]cstring{STATUS_REGISTER = "sr", 1 = "ccr", 3 = "br", 4 = "ep", 5 = "dp", 7 = "tp"}

@(rodata, private = "file")
branch_names := [16]cstring {
	"bra", "brn", "bhi", "bls", "bcc", "bcs", "bne", "beq",
	"bvc", "bvs", "bpl", "bmi", "bge", "blt", "bgt", "ble",
}

@(private = "file")
Operand_Kind :: enum u8 {
	// Only a part of the text
	None,
	Register,
	Control,
	Indirect,
	Displacement,
	Pre_Decrement,
	Post_Increment,
	Absolute,
	Immediate,
	Relative,
	Register_List,
}

@(private = "file")
Operand :: struct {
	kind:     Operand_Kind,
	register: u8,
	// In bits, 0 if it is not a part of the text
	width:    u8,
	// Displacement, address or immediate
	value:    i32,
	// Replaces the usual text
	text:     cstring,
}

@(private = "file")
Instruction :: struct {
	opcode:         ^Opcode,
	size:           c.int,
	// Condition of a branch
	condition:      u8,
	is_word:        bool,
	has_ea:         bool,
	ea:             Operand,
	// Without the effective address
	operands:       [2]Operand,
	operands_count: int,
}

@(private = "file")
read_unsigned :: proc "contextless" (data: []u8, at, width: u8) -> i32 {
	value: i32
	for byte in data[at:][:width / 8] {
		value = value << 8 | i32(byte)
	}
	return value
}

@(private = "file")
read_signed :: proc "contextless" (data: []u8, at, width: u8) -> i32 {
	value := read_unsigned(data, at, width)
	return i32(i8(value)) if width == 8 else i32(i16(value))
}

@(private = "file")
parse_ea :: proc "contextless" (data: []u8) -> (ea: Operand, length: int, ok: bool) {
	first := data[0]
	for mode in address_modes {
		if first & mode.match.mask != mode.match.value {
			continue
		}
		length = int(mode.length)
		if len(data) < length {
			return
		}
		ea = {
			kind     = mode.kind,
			register = first & REGISTER_MASK,
			width    = mode.width,
		}
		#partial switch mode.kind {
		case .Displacement:
			ea.value = read_signed(data, 1, mode.width)
		case .Absolute, .Immediate:
			ea.value = read_unsigned(data, 1, mode.width)
		}
		return ea, length, true
	}
	return
}

// Returns an operand without kind if it is not one of the opcode, which has
// exactly the bytes of data.
@(private = "file")
parse_operand :: proc "contextless" (source: Source, data: []u8) -> Operand {
	at, width := source.at, source.width
	switch source.kind {
	case .None, .EA:
	case .Register:
		return {kind = .Register, register = data[at] & REGISTER_MASK}
	case .Control:
		return {kind = .Control, register = data[at] & REGISTER_MASK}
	case .Indirect:
		return {kind = .Indirect, register = data[at] & REGISTER_MASK}
	case .Displacement:
		return {
			kind = .Displacement,
			register = data[at - 1] & REGISTER_MASK,
			width = width,
			value = read_signed(data, at, width),
		}
	case .Frame:
		return {kind = .Displacement, register = REGISTER_FP, width = width, value = read_signed(data, at, width)}
	case .Absolute:
		return {kind = .Absolute, width = width, value = read_unsigned(data, at, width)}
	case .Immediate:
		return {kind = .Immediate, width = width, value = read_unsigned(data, at, width)}
	case .Immediate_Plain:
		value := i32(data[at] & 0xf) if width == 4 else read_unsigned(data, at, width)
		return {kind = .Immediate, value = value}
	case .Quick:
		text: cstring
		switch source.value {
		case 1:
			text = "#1"
		case 2:
			text = "#2"
		case -1:
			text = "#-1"
		case -2:
			text = "#-2"
		}
		return {kind = .Immediate, value = i32(source.value), text = text}
	case .Relative:
		return {kind = .Relative, value = read_signed(data, at, width)}
	case .Register_List:
		return {kind = .Register_List, register = data[at]}
	case .Pop:
		return {kind = .Post_Increment, register = REGISTER_SP, text = "@SP+"}
	case .Push:
		return {kind = .Pre_Decrement, register = REGISTER_SP, text = "@-SP"}
	case .Frame_Pointer:
		return {text = "fp"}
	}
	return {}
}

@(private = "file")
matches :: proc "contextless" (opcode: ^Opcode, data: []u8) -> bool {
	if len(data) < int(opcode.length) {
		return false
	}
	for match, i in opcode.match[:opcode.length] {
		if data[i] & match.mask != match.value {
			return false
		}
	}
	for operand in opcode.operands {
		if operand.kind == .Control && control_names[data[operand.at] & REGISTER_MASK] == nil {
			return false
		}
	}
	return true
}

@(private = "file")
parse_opcode :: proc "contextless" (instruction: ^Instruction, opcodes: []Opcode, data: []u8) -> bool {
	for &opcode in opcodes {
		if !matches(&opcode, data) || (opcode.writes && instruction.ea.kind == .Immediate) {
			continue
		}
		instruction.opcode = &opcode
		instruction.size += c.int(opcode.length)
		for source, i in opcode.operands {
			operand := parse_operand(source, data[:opcode.length])
			instruction.operands[i] = operand
			if operand.kind != .None {
				instruction.operands_count += 1
			}
			if operand.kind == .Control {
				instruction.is_word = operand.register == STATUS_REGISTER
			}
		}
		return true
	}
	return false
}

@(private = "file")
parse :: proc "contextless" (instruction: ^Instruction, bytes: [^]u8, length: c.int) -> bool {
	if length < 1 {
		return false
	}
	data := bytes[:length]
	instruction.is_word = data[0] & WORD_BIT != 0
	instruction.condition = data[0] & 0xf
	if parse_opcode(instruction, plain_opcodes[:], data) {
		return true
	}
	ea, ea_length, ok := parse_ea(data)
	if !ok {
		return false
	}
	instruction.ea = ea
	instruction.has_ea = true
	instruction.size = c.int(ea_length)
	if ea.kind == .Immediate {
		instruction.is_word = false
	}
	return parse_opcode(instruction, ea_opcodes[:], data[ea_length:])
}

// Prints the registers whose bits are set as ranges, like (r0,r2-r4).
@(private = "file")
print_register_list :: proc "contextless" (text: ^util.String_Buffer, list: u8) {
	util.rz_strbuf_append(text, "(")
	separator: cstring = ""
	for first := 0; first < 8; first += 1 {
		if list & (1 << uint(first)) == 0 {
			continue
		}
		last := first
		for last < 7 && list & (1 << uint(last + 1)) != 0 {
			last += 1
		}
		util.rz_strbuf_append(text, separator)
		util.rz_strbuf_append(text, register_names[first])
		if last > first {
			util.rz_strbuf_append(text, "-")
			util.rz_strbuf_append(text, register_names[last])
		}
		separator = ","
		first = last
	}
	util.rz_strbuf_append(text, ")")
}

@(private = "file")
register_name :: proc "contextless" (operand: Operand) -> cstring {
	names := &control_names if operand.kind == .Control else &register_names
	return names[operand.register & REGISTER_MASK]
}

@(private = "file")
print_operand :: proc "contextless" (text: ^util.String_Buffer, operand: Operand) {
	if operand.text != nil {
		util.rz_strbuf_append(text, operand.text)
		return
	}
	width := u32(operand.width)
	switch operand.kind {
	case .None:
	case .Register, .Control:
		util.rz_strbuf_append(text, register_name(operand))
	case .Indirect:
		util.rz_strbuf_appendf(text, "@%s", register_name(operand))
	case .Displacement:
		util.rz_strbuf_appendf(text, "@(%d:%u, %s)", operand.value, width, register_name(operand))
	case .Pre_Decrement:
		util.rz_strbuf_appendf(text, "@-%s", register_name(operand))
	case .Post_Increment:
		util.rz_strbuf_appendf(text, "@%s+", register_name(operand))
	case .Absolute:
		util.rz_strbuf_appendf(text, "@0x%x:%u", operand.value, width)
	case .Immediate:
		if width == 0 {
			util.rz_strbuf_appendf(text, "#0x%x", operand.value)
		} else {
			util.rz_strbuf_appendf(text, "#0x%x:%u", operand.value, width)
		}
	case .Relative:
		util.rz_strbuf_appendf(text, "%+d", operand.value)
	case .Register_List:
		print_register_list(text, operand.register)
	}
}

@(private = "file")
print :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction) {
	opcode := instruction.opcode
	util.rz_strbuf_set(text, branch_names[instruction.condition] if opcode.effect == .Branch else opcode.name)
	if opcode.sized {
		util.rz_strbuf_append(text, ".w" if instruction.is_word else ".b")
	}
	separator: cstring = " "
	for source, i in opcode.operands {
		if source.kind == .None {
			break
		}
		util.rz_strbuf_append(text, separator)
		print_operand(text, instruction.ea if source.kind == .EA else instruction.operands[i])
		separator = ", "
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	instruction: Instruction
	if !parse(&instruction, data, length) {
		return -1
	}
	print(&op.buf_asm, &instruction)
	op.size = instruction.size
	return instruction.size
}

@(private = "file")
analyze_jump :: proc "contextless" (op: ^Analysis_Op, target: Operand, indirect, displaced: u32) {
	#partial switch target.kind {
	case .Absolute:
		op.jump = u64(target.value)
	case .Indirect:
		op.type = indirect
		op.reg = register_name(target)
	case .Displacement:
		op.type = displaced
		op.reg = register_name(target)
		op.disp = u64(target.value)
	}
}

// Whether an operand is a local variable or an argument.
@(private = "file")
is_in_frame :: proc "contextless" (operand: Operand) -> bool {
	return operand.kind == .Displacement && operand.register == REGISTER_FP
}

@(private = "file")
analyze_effect :: proc "contextless" (op: ^Analysis_Op, instruction: ^Instruction) {
	next := op.addr + u64(instruction.size)
	operands := &instruction.operands
	switch instruction.opcode.effect {
	case .None:
	case .Branch:
		switch instruction.condition {
		case 0:
			// bra is always taken
			op.type = OP_TYPE_JMP
		case 1:
			// brn is never taken
			op.type = OP_TYPE_NOP
			return
		case:
			op.fail = next
		}
		op.jump = next + u64(operands[0].value)
	case .Relative:
		op.jump = next + u64(operands[instruction.operands_count - 1].value)
		op.fail = next
	case .Jump:
		op.fail = next
		analyze_jump(op, operands[0], OP_TYPE_IRJMP, OP_TYPE_MJMP)
	case .Call:
		op.fail = next
		analyze_jump(op, operands[0], OP_TYPE_IRCALL, OP_TYPE_UCALL)
	case .Link:
		op.stackop = .Inc
		// Pushes fp and adds the signed immediate to the stack pointer
		size := operands[1]
		op.stackptr = 2 - (i64(i8(size.value)) if size.width == 8 else i64(i16(size.value)))
	case .Unlink:
		op.stackop = .Reset
	case .Return_Far:
		// The return address and the code page are 4 bytes
		op.stackop = .Inc
		op.stackptr = -(i64(operands[0].value) + 4)
	case .Move:
		if is_in_frame(instruction.ea) || is_in_frame(operands[0]) {
			op.type = OP_TYPE_POP
		} else if is_in_frame(operands[1]) {
			op.type = OP_TYPE_PUSH
		}
	}
}

@(private = "file")
new_value :: proc "contextless" (analysis: ^Analysis, operand: Operand, next: u64) -> ^Analysis_Value {
	value := rz_analysis_value_new()
	if value == nil {
		return nil
	}
	switch operand.kind {
	case .None, .Register_List:
		return value
	case .Register, .Control:
		value.type = .Reg
	case .Immediate:
		value.type = .Imm
		value.imm = i64(operand.value)
		return value
	case .Absolute:
		value.type = .Mem
		value.base = u64(operand.value)
		return value
	case .Relative:
		value.type = .Mem
		value.base = next
		value.delta = i64(operand.value)
		return value
	case .Displacement:
		value.type = .Mem
		value.delta = i64(operand.value)
	case .Indirect, .Pre_Decrement, .Post_Increment:
		value.type = .Mem
	}
	value.reg = regs.rz_reg_get(analysis.reg, register_name(operand), REGISTER_TYPE_ANY)
	return value
}

// The last operand is written, the one before is read. The effective address is
// not a part of the values.
@(private = "file")
analyze_values :: proc "contextless" (analysis: ^Analysis, op: ^Analysis_Op, instruction: ^Instruction) {
	remaining := instruction.operands_count
	for operand in instruction.operands {
		if operand.kind == .None {
			continue
		}
		value := new_value(analysis, operand, op.addr + u64(instruction.size))
		if value == nil {
			return
		}
		remaining -= 1
		if remaining == 0 {
			value.access |= ACC_W
			op.dst = value
		} else {
			value.access |= ACC_R
			op.src[0] = value
		}
	}
}

@(private = "file")
REGISTER_TYPE_ANY :: -1

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	instruction: Instruction
	if !parse(&instruction, data, length) {
		return -1
	}
	op.addr = address
	op.type = instruction.opcode.type
	analyze_effect(op, &instruction)
	if mask & OP_MASK_DISASM != 0 {
		text: util.String_Buffer
		util.rz_strbuf_init(&text)
		print(&text, &instruction)
		op.mnemonic = cstring(util.rz_strbuf_drain_nofree(&text))
	}
	if mask & OP_MASK_VAL != 0 {
		analyze_values(analysis, op, &instruction)
	}
	op.size = instruction.size
	return op.size
}

@(private = "file")
reg_profile :: proc "c" (analysis: ^Analysis) -> cstring {
	return util.rz_str_dup(
		"=PC\tpc\n" +
		"=SP\tr7\n" +
		"=BP\tr6\n" +
		"=A0\tr0\n" +
		"gpr\tr0\t.16\t0\t0\n" +
		"gpr\tr1\t.16\t2\t0\n" +
		"gpr\tr2\t.16\t4\t0\n" +
		"gpr\tr3\t.16\t6\t0\n" +
		"gpr\tr4\t.16\t8\t0\n" +
		"gpr\tr5\t.16\t10\t0\n" +
		"gpr\tr6\t.16\t12\t0\n" +
		"gpr\tr7\t.16\t14\t0\n" +
		"gpr\tpc\t.24\t16\t0\n" +
		"gpr\tccr\t.8\t19\t0\n" +
		"gpr\tcp\t.8\t20\t0\n" +
		"gpr\tdp\t.8\t21\t0\n" +
		"gpr\tep\t.8\t22\t0\n" +
		"gpr\ttp\t.8\t23\t0\n" +
		"gpr\tbr\t.8\t24\t0\n" +
		"gpr\tN\t.1\t.155\t0\n" +
		"gpr\tZ\t.1\t.154\t0\n" +
		"gpr\tV\t.1\t.153\t0\n" +
		"gpr\tC\t.1\t.152\t0\n",
	)
}

@(private = "file")
arch_info :: proc "c" (analysis: ^Analysis, query: Analysis_Info_Type) -> c.int {
	#partial switch query {
	case .Min_Op_Size, .Text_Align, .Data_Align, .Can_Use_Pointers:
		return 1
	case .Max_Op_Size:
		return 6
	}
	return -1
}

@(export)
rz_asm_plugin_h8500: Asm_Plugin = {
	name        = "h8500",
	desc        = "Hitachi/Renesas H8/500 disassembler",
	arch        = "h8500",
	author      = "billow",
	license     = "LGPL3",
	cpus        = "h8500",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_BIG,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_h8500: Analysis_Plugin = {
	name            = "h8500",
	desc            = "H8500 code analysis plugin",
	arch            = "h8500",
	author          = "billow",
	license         = "LGPL3",
	bits            = 16,
	op              = analyze,
	get_reg_profile = reg_profile,
	archinfo        = arch_info,
}
