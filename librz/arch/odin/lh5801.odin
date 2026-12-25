// SPDX-FileCopyrightText: 2014 Jonathan Neuschäfer
// SPDX-FileCopyrightText: 2014 jn
// SPDX-FileCopyrightText: 2014-2015 jn
// SPDX-FileCopyrightText: 2024 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2024 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the SHARP LH5801, based on the "SHARP PC-1500/A
// Systemhandbuch" (system manual) as published by Günter Holtkötter GmbH.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
PREFIX :: 0xfd
@(private = "file")
LAST_VECTOR :: 0xf6

@(private = "file")
Prefix_Use :: enum u8 {
	Forbidden,
	Required,
	// The prefix selects the other half of the memory
	Optional,
}

// The operand in front of the immediates. The register x, y or u is in the
// bits 4 and 5 of the opcode.
@(private = "file")
Operand :: enum u8 {
	None,
	A,
	S,
	P,
	Register,
	Low,
	High,
	Memory,
	// The immediate is an offset, whose sign is in bit 4 of the opcode
	Branch,
	// The opcode is the vector
	Vector,
}

@(private = "file")
Instruction :: struct {
	opcode:      u8,
	// Without the bits of the register, the condition and the sign
	mask:        u8,
	mnemonic:    cstring,
	operand:     Operand,
	immediates:  u8,
	prefix:      Prefix_Use,
	// The condition in the opcode is appended to the mnemonic
	conditional: bool,
}

// The first match counts: "inc a" hides rol and vcc hides vmj. The manual gives
// two encodings for rol, and vmj looks like a vcc for a reset overflow flag.
@(rodata, private = "file")
instructions := [?]Instruction {
	{opcode = 0x02, mask = 0xcf, mnemonic = "adc", operand = .Low},
	{opcode = 0x82, mask = 0xcf, mnemonic = "adc", operand = .High},
	{opcode = 0x03, mask = 0xcf, mnemonic = "adc", operand = .Memory, prefix = .Optional},
	{opcode = 0xa3, mask = 0xff, mnemonic = "adc", immediates = 2, prefix = .Optional},
	{opcode = 0xb3, mask = 0xff, mnemonic = "adi", operand = .A, immediates = 1},
	{opcode = 0x4f, mask = 0xcf, mnemonic = "adi", operand = .Memory, immediates = 1, prefix = .Optional},
	{opcode = 0xef, mask = 0xff, mnemonic = "adi", immediates = 3, prefix = .Optional},
	{opcode = 0x8c, mask = 0xcf, mnemonic = "dca", operand = .Memory, prefix = .Optional},
	{opcode = 0xca, mask = 0xcf, mnemonic = "adr", operand = .Register, prefix = .Required},
	{opcode = 0x00, mask = 0xcf, mnemonic = "sbc", operand = .Low},
	{opcode = 0x80, mask = 0xcf, mnemonic = "sbc", operand = .High},
	{opcode = 0x01, mask = 0xcf, mnemonic = "sbc", operand = .Memory, prefix = .Optional},
	{opcode = 0xa1, mask = 0xff, mnemonic = "sbc", immediates = 2, prefix = .Optional},
	{opcode = 0xb1, mask = 0xff, mnemonic = "sbi", operand = .A, immediates = 1},
	{opcode = 0x0c, mask = 0xcf, mnemonic = "dcs", operand = .Memory, prefix = .Optional},
	{opcode = 0x09, mask = 0xcf, mnemonic = "and", operand = .Memory, prefix = .Optional},
	{opcode = 0xa9, mask = 0xff, mnemonic = "and", immediates = 2, prefix = .Optional},
	{opcode = 0xb9, mask = 0xff, mnemonic = "ani", operand = .A, immediates = 1},
	{opcode = 0x49, mask = 0xcf, mnemonic = "ani", operand = .Memory, immediates = 1, prefix = .Optional},
	{opcode = 0xe9, mask = 0xff, mnemonic = "ani", immediates = 3, prefix = .Optional},
	{opcode = 0x0b, mask = 0xcf, mnemonic = "ora", operand = .Memory, prefix = .Optional},
	{opcode = 0xab, mask = 0xff, mnemonic = "ora", immediates = 2, prefix = .Optional},
	{opcode = 0xbb, mask = 0xff, mnemonic = "ori", operand = .A, immediates = 1},
	{opcode = 0x4b, mask = 0xcf, mnemonic = "ori", operand = .Memory, immediates = 1, prefix = .Optional},
	{opcode = 0xeb, mask = 0xff, mnemonic = "ori", immediates = 3, prefix = .Optional},
	{opcode = 0x0d, mask = 0xcf, mnemonic = "eor", operand = .Memory, prefix = .Optional},
	{opcode = 0xad, mask = 0xff, mnemonic = "eor", immediates = 2, prefix = .Optional},
	{opcode = 0xbd, mask = 0xff, mnemonic = "eai", immediates = 1},
	{opcode = 0xdd, mask = 0xff, mnemonic = "inc", operand = .A},
	{opcode = 0x40, mask = 0xcf, mnemonic = "inc", operand = .Low},
	{opcode = 0x40, mask = 0xcf, mnemonic = "inc", operand = .High, prefix = .Required},
	{opcode = 0x44, mask = 0xcf, mnemonic = "inc", operand = .Register},
	{opcode = 0xdf, mask = 0xff, mnemonic = "dec", operand = .A},
	{opcode = 0x42, mask = 0xcf, mnemonic = "dec", operand = .Low},
	{opcode = 0x42, mask = 0xcf, mnemonic = "dec", operand = .High, prefix = .Required},
	{opcode = 0x46, mask = 0xcf, mnemonic = "dec", operand = .Register},
	{opcode = 0x06, mask = 0xcf, mnemonic = "cpa", operand = .Low},
	{opcode = 0x86, mask = 0xcf, mnemonic = "cpa", operand = .High},
	{opcode = 0x07, mask = 0xcf, mnemonic = "cpa", operand = .Memory, prefix = .Optional},
	{opcode = 0xa7, mask = 0xff, mnemonic = "cpa", immediates = 2, prefix = .Optional},
	{opcode = 0x4e, mask = 0xcf, mnemonic = "cpi", operand = .Low, immediates = 1},
	{opcode = 0x4c, mask = 0xcf, mnemonic = "cpi", operand = .High, immediates = 1},
	{opcode = 0xb7, mask = 0xff, mnemonic = "cpi", operand = .A, immediates = 1},
	{opcode = 0x0f, mask = 0xcf, mnemonic = "bit", operand = .Memory, prefix = .Optional},
	{opcode = 0xaf, mask = 0xff, mnemonic = "bit", immediates = 2, prefix = .Optional},
	{opcode = 0xbf, mask = 0xff, mnemonic = "bii", operand = .A, immediates = 1},
	{opcode = 0x4d, mask = 0xcf, mnemonic = "bii", operand = .Memory, immediates = 1, prefix = .Optional},
	{opcode = 0xed, mask = 0xff, mnemonic = "bii", immediates = 3, prefix = .Optional},
	{opcode = 0x04, mask = 0xcf, mnemonic = "lda", operand = .Low},
	{opcode = 0x84, mask = 0xcf, mnemonic = "lda", operand = .High},
	{opcode = 0x05, mask = 0xcf, mnemonic = "lda", operand = .Memory, prefix = .Optional},
	{opcode = 0xa5, mask = 0xff, mnemonic = "lda", immediates = 2, prefix = .Optional},
	{opcode = 0x47, mask = 0xcf, mnemonic = "lde", operand = .Register},
	{opcode = 0x45, mask = 0xcf, mnemonic = "lin", operand = .Register},
	{opcode = 0x4a, mask = 0xcf, mnemonic = "ldi", operand = .Low, immediates = 1},
	{opcode = 0x48, mask = 0xcf, mnemonic = "ldi", operand = .High, immediates = 1},
	{opcode = 0xb5, mask = 0xff, mnemonic = "ldi", operand = .A, immediates = 1},
	{opcode = 0xaa, mask = 0xff, mnemonic = "ldi", operand = .S, immediates = 2},
	{opcode = 0x08, mask = 0xcf, mnemonic = "ldx", operand = .Register, prefix = .Required},
	{opcode = 0x48, mask = 0xff, mnemonic = "ldx", operand = .S, prefix = .Required},
	{opcode = 0x58, mask = 0xff, mnemonic = "ldx", operand = .P, prefix = .Required},
	{opcode = 0x0a, mask = 0xcf, mnemonic = "sta", operand = .Low},
	{opcode = 0x08, mask = 0xcf, mnemonic = "sta", operand = .High},
	{opcode = 0x0e, mask = 0xcf, mnemonic = "sta", operand = .Memory, prefix = .Optional},
	{opcode = 0xae, mask = 0xff, mnemonic = "sta", immediates = 2, prefix = .Optional},
	{opcode = 0x43, mask = 0xcf, mnemonic = "sde", operand = .Register},
	{opcode = 0x41, mask = 0xcf, mnemonic = "sin", operand = .Register},
	{opcode = 0x4a, mask = 0xcf, mnemonic = "stx", operand = .Register, prefix = .Required},
	{opcode = 0x4e, mask = 0xff, mnemonic = "stx", operand = .S, prefix = .Required},
	{opcode = 0x5e, mask = 0xff, mnemonic = "stx", operand = .P, prefix = .Required},
	{opcode = 0xc8, mask = 0xff, mnemonic = "psh", operand = .A, prefix = .Required},
	{opcode = 0x88, mask = 0xcf, mnemonic = "psh", operand = .Register, prefix = .Required},
	{opcode = 0x8a, mask = 0xff, mnemonic = "pop", operand = .A, prefix = .Required},
	{opcode = 0x0a, mask = 0xcf, mnemonic = "pop", operand = .Register, prefix = .Required},
	{opcode = 0xec, mask = 0xff, mnemonic = "att", prefix = .Required},
	{opcode = 0xaa, mask = 0xff, mnemonic = "tta", prefix = .Required},
	{opcode = 0xf5, mask = 0xff, mnemonic = "tin"},
	{opcode = 0xf7, mask = 0xff, mnemonic = "cin"},
	{opcode = 0xdd, mask = 0xff, mnemonic = "rol"},
	{opcode = 0xd1, mask = 0xff, mnemonic = "ror"},
	{opcode = 0xd9, mask = 0xff, mnemonic = "shl"},
	{opcode = 0xd5, mask = 0xff, mnemonic = "shr"},
	{opcode = 0xd7, mask = 0xff, mnemonic = "drl"},
	{opcode = 0xd3, mask = 0xff, mnemonic = "drr"},
	{opcode = 0xf1, mask = 0xff, mnemonic = "aex"},
	{opcode = 0xce, mask = 0xff, mnemonic = "am0", prefix = .Required},
	{opcode = 0xde, mask = 0xff, mnemonic = "am1", prefix = .Required},
	{opcode = 0x8e, mask = 0xff, mnemonic = "cdv", prefix = .Required},
	{opcode = 0xcc, mask = 0xff, mnemonic = "atp", prefix = .Required},
	{opcode = 0xc1, mask = 0xff, mnemonic = "sdp", prefix = .Required},
	{opcode = 0xc0, mask = 0xff, mnemonic = "rdp", prefix = .Required},
	{opcode = 0xe1, mask = 0xff, mnemonic = "spu"},
	{opcode = 0xe3, mask = 0xff, mnemonic = "rpu"},
	{opcode = 0xa8, mask = 0xff, mnemonic = "spv"},
	{opcode = 0xb8, mask = 0xff, mnemonic = "rpv"},
	{opcode = 0xba, mask = 0xff, mnemonic = "ita", prefix = .Required},
	{opcode = 0xbe, mask = 0xff, mnemonic = "rie", prefix = .Required},
	{opcode = 0x81, mask = 0xff, mnemonic = "sie", prefix = .Required},
	{opcode = 0xb1, mask = 0xff, mnemonic = "hlt", prefix = .Required},
	{opcode = 0x4c, mask = 0xff, mnemonic = "off", prefix = .Required},
	{opcode = 0x38, mask = 0xff, mnemonic = "nop"},
	{opcode = 0xfb, mask = 0xff, mnemonic = "sec"},
	{opcode = 0xf9, mask = 0xff, mnemonic = "rec"},
	{opcode = 0xba, mask = 0xff, mnemonic = "jmp", immediates = 2},
	{opcode = 0x8e, mask = 0xef, mnemonic = "bch", operand = .Branch, immediates = 1},
	{opcode = 0x81, mask = 0xe1, mnemonic = "b", operand = .Branch, immediates = 1, conditional = true},
	{opcode = 0x88, mask = 0xff, mnemonic = "lop", immediates = 1},
	{opcode = 0xbe, mask = 0xff, mnemonic = "sjp", immediates = 2},
	{opcode = 0xc0, mask = 0xc1, mnemonic = "vej", operand = .Vector},
	{opcode = 0xc1, mask = 0xf1, mnemonic = "v", immediates = 1, conditional = true},
	{opcode = 0xcd, mask = 0xff, mnemonic = "vmj", immediates = 1},
	{opcode = 0x9a, mask = 0xff, mnemonic = "rtn"},
	{opcode = 0x8a, mask = 0xff, mnemonic = "rti"},
}

@(private = "file")
has_register :: proc "contextless" (operand: Operand) -> bool {
	#partial switch operand {
	case .Register, .Low, .High, .Memory:
		return true
	}
	return false
}

@(private = "file")
matches :: proc "contextless" (instruction: ^Instruction, opcode: u8, prefixed: bool) -> bool {
	if opcode & instruction.mask != instruction.opcode {
		return false
	}
	if instruction.prefix != .Optional && prefixed != (instruction.prefix == .Required) {
		return false
	}
	if instruction.operand == .Vector {
		return opcode <= LAST_VECTOR
	}
	// The fourth register does not exist
	return !has_register(instruction.operand) || opcode >> 4 & 3 != 3
}

@(private = "file")
find :: proc "contextless" (opcode: u8, prefixed: bool) -> ^Instruction {
	for &instruction in instructions {
		if matches(&instruction, opcode, prefixed) {
			return &instruction
		}
	}
	return nil
}

// Index is the register, operands without one only have the first text.
@(rodata, private = "file")
operand_texts := [Operand][3]cstring {
	.None     = {"", "", ""},
	.A        = {" a", "", ""},
	.S        = {" s", "", ""},
	.P        = {" p", "", ""},
	.Register = {" x", " y", " u"},
	.Low      = {" xl", " yl", " ul"},
	.High     = {" xh", " yh", " uh"},
	.Memory   = {" (x)", " (y)", " (u)"},
	.Branch   = {"", "", ""},
	.Vector   = {"", "", ""},
}

@(rodata, private = "file")
prefixed_memory_texts := [3]cstring{" #(x)", " #(y)", " #(u)"}

// The names of the bits 1 to 3 of the opcode.
@(rodata, private = "file")
condition_texts := [8]cstring{"cr", "cs", "hr", "hs", "zr", "zs", "vr", "vs"}

@(private = "file")
operand_text :: proc "contextless" (operand: Operand, opcode: u8, prefixed: bool) -> cstring {
	register := opcode >> 4 & 3 if has_register(operand) else 0
	if prefixed && operand == .Memory {
		return prefixed_memory_texts[register]
	}
	return operand_texts[operand][register]
}

@(private = "file")
print_immediates :: proc "contextless" (text: ^util.String_Buffer, instruction: ^Instruction, opcode: u8, immediates: [^]u8, prefixed: bool) {
	switch instruction.immediates {
	case 1:
		format: cstring
		#partial switch instruction.operand {
		case .None:
			format = " %02xh"
		case .Branch:
			format = " -%02xh" if opcode & 0x10 != 0 else " +%02xh"
		case:
			format = ", %02xh"
		}
		util.rz_strbuf_appendf(text, format, u32(immediates[0]))
	case 2, 3:
		format: cstring = " %02x%02xh" if instruction.operand == .None else ", %02x%02xh"
		if instruction.prefix == .Optional {
			format = " #(%02x%02xh)" if prefixed else " (%02x%02xh)"
		}
		util.rz_strbuf_appendf(text, format, u32(immediates[0]), u32(immediates[1]))
		if instruction.immediates == 3 {
			util.rz_strbuf_appendf(text, ", %02xh", u32(immediates[2]))
		}
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	prefixed := length > 0 && data[0] == PREFIX
	start := c.int(prefixed)
	instruction: ^Instruction
	if length > start {
		instruction = find(data[start], prefixed)
	}
	if instruction == nil || length < start + 1 + c.int(instruction.immediates) {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		op.size = 1
		return 0
	}
	opcode := data[start]
	text := &op.buf_asm
	util.rz_strbuf_set(text, instruction.mnemonic)
	if instruction.conditional {
		util.rz_strbuf_append(text, condition_texts[opcode >> 1 & 7])
	}
	if operand := operand_text(instruction.operand, opcode, prefixed); operand != "" {
		util.rz_strbuf_append(text, operand)
	}
	if instruction.operand == .Vector {
		util.rz_strbuf_appendf(text, " %02xh", u32(opcode))
	}
	print_immediates(text, instruction, opcode, data[start + 1:], prefixed)
	op.size = start + 1 + c.int(instruction.immediates)
	return op.size
}

@(export)
rz_asm_plugin_lh5801: Asm_Plugin = {
	name        = "lh5801",
	desc        = "SHARP LH5801 disassembler",
	arch        = "LH5801",
	license     = "LGPL3",
	bits        = 8,
	endian      = SYSTEM_ENDIAN_NONE,
	disassemble = disassemble,
}
