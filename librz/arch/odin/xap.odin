// SPDX-FileCopyrightText: 2007 sorbo
// SPDX-FileCopyrightText: 2008-2016 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2014 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2010-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the XAP of Cambridge Consultants. Every word is decoded on its
// own: a prefix, which extends the operand of the next word, has an empty text
// and no effect.
package rz_arch

import "core:c"
import "core:encoding/endian"
import util "rz:util/odin"

@(private = "file")
Mode :: enum u16 {
	Immediate,
	Direct,
	Indexed_X,
	Indexed_Y,
}

@(private = "file")
Register :: enum u16 {
	AH,
	AL,
	X,
	Y,
}

@(private = "file")
Property :: enum u8 {
	// The register is the first operand
	Register,
	Immediate,
	// Can access memory
	Pointer,
	// Can be indexed
	Index,
	// The operand is an offset to the instruction
	Branch,
}

@(private = "file")
Instruction :: struct {
	name:       cstring,
	type:       u32,
	properties: bit_set[Property],
}

@(private = "file")
ALL :: bit_set[Property]{.Register, .Immediate, .Pointer, .Index}

// Index is the operation and the register, which is a part of the operation for
// some of them.
@(rodata, private = "file")
instructions := #partial [64]Instruction {
	0x04 ..= 0x07 = {"ld", OP_TYPE_POP, ALL},
	0x08 ..= 0x0b = {"st", OP_TYPE_PUSH, ALL},
	0x0c ..= 0x0f = {"add", OP_TYPE_ADD, ALL},
	0x10 ..= 0x13 = {"addc", OP_TYPE_ADD, ALL},
	0x14 ..= 0x17 = {"sub", OP_TYPE_SUB, ALL},
	0x18 ..= 0x1b = {"subc", OP_TYPE_SUB, ALL},
	0x1c ..= 0x1f = {"nadd", OP_TYPE_ADD, ALL},
	0x20 ..= 0x23 = {"cmp", OP_TYPE_CMP, ALL},
	0x24 = {"smult", OP_TYPE_MUL, {.Immediate, .Pointer, .Index}},
	0x25 = {"sdiv", OP_TYPE_DIV, {.Immediate, .Pointer, .Index}},
	0x26 = {"tst", OP_TYPE_CMP, {.Immediate, .Pointer, .Index}},
	0x27 = {"bsr", OP_TYPE_CALL, {.Pointer, .Index, .Branch}},
	0x28 = {"asl", OP_TYPE_UNK, {.Immediate, .Pointer, .Index}},
	0x29 = {"asr", OP_TYPE_UNK, {.Immediate, .Pointer, .Index}},
	0x2a = {"rol", OP_TYPE_UNK, {.Immediate, .Pointer, .Index}},
	0x2b = {"ror", OP_TYPE_UNK, {.Immediate, .Pointer, .Index}},
	0x2c ..= 0x2f = {"or", OP_TYPE_OR, ALL},
	0x30 ..= 0x33 = {"and", OP_TYPE_AND, ALL},
	0x34 ..= 0x37 = {"xor", OP_TYPE_XOR, ALL},
	0x38 = {"bra", OP_TYPE_JMP, {.Pointer, .Index, .Branch}},
	0x39 = {"blt", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
	0x3a = {"bpl", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
	0x3b = {"bmi", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
	0x3c = {"bne", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
	0x3d = {"beq", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
	0x3e = {"bcc", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
	0x3f = {"bcs", OP_TYPE_CJMP, {.Pointer, .Index, .Branch}},
}

// The instructions of operation 0, which access memory relative to Y. Index are
// the lowest four bits.
@(private = "file")
Special :: struct {
	name:     cstring,
	register: cstring,
	type:     u32,
}

@(private = "file")
RTI :: 0xd

@(rodata, private = "file")
specials := [16]Special {
	0x0 = {type = OP_TYPE_UNK},
	0x1 = {"st", "FLAGS", OP_TYPE_PUSH},
	0x2 = {"st", "UX", OP_TYPE_PUSH},
	0x3 = {"st", "UY", OP_TYPE_PUSH},
	0x4 = {type = OP_TYPE_POP},
	0x5 = {"ld", "FLAGS", OP_TYPE_POP},
	0x6 = {"ld", "UX", OP_TYPE_POP},
	0x7 = {"ld", "UY", OP_TYPE_POP},
	0x8 = {type = OP_TYPE_UNK},
	0x9 = {type = OP_TYPE_UNK},
	0xa = {"st", "XH", OP_TYPE_PUSH},
	0xb = {type = OP_TYPE_UNK},
	0xc = {type = OP_TYPE_UNK},
	RTI = {"rti", nil, OP_TYPE_UNK},
	0xe = {"ld", "XH", OP_TYPE_POP},
	0xf = {type = OP_TYPE_UNK},
}

// Returns the instructions which are a complete word, name is nil for others.
@(private = "file")
fixed_instruction :: proc "contextless" (word: u16) -> (name: cstring, type: u32) {
	switch word {
	case 0x0000:
		return "nop", OP_TYPE_NOP
	case 0x0004:
		return "brk", OP_TYPE_TRAP
	case 0x0008:
		return "sleep", OP_TYPE_UNK
	case 0x000c:
		return "sif", OP_TYPE_UNK
	case 0x00e2:
		return "rts", OP_TYPE_RET
	case 0xfd09:
		return "bc2", OP_TYPE_TRAP
	case 0xfe09:
		return "brxl", OP_TYPE_TRAP
	case 0xff09:
		return "bc", OP_TYPE_TRAP
	}
	return nil, OP_TYPE_UNK
}

@(private = "file")
print_special :: proc "contextless" (text: ^util.String_Buffer, word: u16) {
	special := &specials[word & 0xf]
	operand := i32(i8(word >> 8))
	switch {
	case word & 0xf == 0:
		// A prefix
	case special.name == nil:
		util.rz_strbuf_set(text, "unknown")
	case word & 0xf == RTI:
		util.rz_strbuf_setf(text, "rti @(%s0x%04x, Y)", cstring("-") if operand < 0 else cstring(""), abs(operand))
	case:
		util.rz_strbuf_setf(text, "%s %s, @(0x%04x, Y)", special.name, special.register, u32(u16(operand)))
	}
}

@(private = "file")
print :: proc "contextless" (text: ^util.String_Buffer, word: u16) {
	instruction := &instructions[word >> 2 & 0x3f]
	mode := Mode(word & 3)
	register := Register(word >> 2 & 3)
	properties := instruction.properties
	operand := i32(i8(word >> 8))
	is_branch := .Branch in properties
	is_indexed := mode >= .Indexed_X
	is_pointer := mode != .Immediate && !(is_branch && mode == .Indexed_X)

	name := instruction.name
	if name == "st" && mode == .Immediate {
		name = "print"
	}
	util.rz_strbuf_setf(text, "%s ", name)
	if .Register in properties {
		names := [Register]cstring{.AH = "AH, ", .AL = "AL, ", .X = "X, ", .Y = "Y, "}
		util.rz_strbuf_append(text, names[register])
	}
	if is_pointer {
		util.rz_strbuf_append(text, "@(" if is_indexed else "@")
	} else if .Immediate in properties {
		util.rz_strbuf_append(text, "#")
	}
	if is_branch && is_indexed && operand < 0 {
		util.rz_strbuf_appendf(text, "-0x%04x", -operand)
	} else {
		util.rz_strbuf_appendf(text, "0x%04x", u32(u16(operand)))
	}
	if is_indexed {
		util.rz_strbuf_append(text, ", X" if mode == .Indexed_X else ", Y")
		if is_pointer {
			util.rz_strbuf_append(text, ")")
		}
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if length < 2 {
		return -1
	}
	word := endian.unchecked_get_u16le(data[:2])
	if name, _ := fixed_instruction(word); name != nil {
		util.rz_strbuf_set(&op.buf_asm, name)
	} else if word >> 4 & 0xf == 0 {
		print_special(&op.buf_asm, word)
	} else {
		print(&op.buf_asm, word)
	}
	op.size = 2
	return 2
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if analysis == nil || op == nil {
		return 2
	}
	if length < 2 {
		return -1
	}
	op.size = 2
	word := endian.unchecked_get_u16le(data[:2])
	if name, type := fixed_instruction(word); name != nil {
		op.type = type
		op.eob = type == OP_TYPE_RET
		return 2
	}
	if word >> 4 & 0xf == 0 {
		op.type = specials[word & 0xf].type
		return 2
	}
	instruction := &instructions[word >> 2 & 0x3f]
	op.type = instruction.type
	if .Branch not_in instruction.properties {
		return 2
	}
	target := i32(u32(address)) + i32(i8(word >> 8))
	if op.type == OP_TYPE_JMP {
		target += 4
	} else {
		op.fail = address + 2
	}
	op.jump = u64(target)
	if op.jump & 1 != 0 {
		op.jump += 3
	}
	// bne, beq, bcc and bcs do not end a block
	op.eob = word >> 4 & 0xf != 0xf
	return 2
}

@(export)
rz_asm_plugin_xap: Asm_Plugin = {
	name        = "xap",
	desc        = "Cambridge Consultants XAP4 RISC (CSR) disassembler",
	arch        = "xap",
	license     = "PD",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_xap: Analysis_Plugin = {
	name    = "xap",
	desc    = "XAP code analysis plugin",
	arch    = "xap",
	license = "LGPL3",
	bits    = 16,
	op      = analyze,
}
