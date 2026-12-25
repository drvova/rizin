// SPDX-FileCopyrightText: 2026 Arya-1-HR
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler and the analysis of the bytecode of LuaJIT 2.1, for the CPUs
// of the luac plugin which start with "luajit".
package rz_arch

import "base:intrinsics"
import util "rz:util/odin"

// Each instruction has an opcode and the fields a, c and b with 8 bits each, or
// d in place of c and b.
@(private = "file")
Operands :: enum u8 {
	// a
	One,
	// a and the register d
	Two_Registers,
	// a and d
	Number,
	// a and d with a sign
	Signed_Number,
	// a and the distance in d
	Jump,
	// The registers from a to d
	Range,
	// a, b and c
	Three,
}

@(private = "file")
Flow :: enum u8 {
	Next,
	// May skip the next instruction.
	Skip,
	// To the distance in d.
	Jump,
	// To the distance in d, or to the next instruction.
	Branch,
	End,
}

@(private = "file")
Opcode :: struct {
	name:     string,
	operands: Operands,
	type:     u32,
	flow:     Flow,
}

@(rodata, private = "file")
opcodes := [?]Opcode {
	{"islt", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isge", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isle", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isgt", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"iseqv", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isnev", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"iseqs", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isnes", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"iseqn", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isnen", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"iseqp", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isnep", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"istc", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isfc", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"ist", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isf", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"istype", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"isnum", .Two_Registers, OP_TYPE_CJMP, .Skip},
	{"mov", .Two_Registers, OP_TYPE_MOV, .Next},
	{"not", .Two_Registers, OP_TYPE_NOT, .Next},
	{"unm", .Two_Registers, OP_TYPE_SUB, .Next},
	{"len", .Two_Registers, OP_TYPE_LENGTH, .Next},
	{"addvn", .Three, OP_TYPE_ADD, .Next},
	{"subvn", .Three, OP_TYPE_SUB, .Next},
	{"mulvn", .Three, OP_TYPE_MUL, .Next},
	{"divvn", .Three, OP_TYPE_DIV, .Next},
	{"modvn", .Three, OP_TYPE_MOD, .Next},
	{"addnv", .Three, OP_TYPE_ADD, .Next},
	{"subnv", .Three, OP_TYPE_SUB, .Next},
	{"mulnv", .Three, OP_TYPE_MUL, .Next},
	{"divnv", .Three, OP_TYPE_DIV, .Next},
	{"modnv", .Three, OP_TYPE_MOD, .Next},
	{"addvv", .Three, OP_TYPE_ADD, .Next},
	{"subvv", .Three, OP_TYPE_SUB, .Next},
	{"mulvv", .Three, OP_TYPE_MUL, .Next},
	{"divvv", .Three, OP_TYPE_DIV, .Next},
	{"modvv", .Three, OP_TYPE_MOD, .Next},
	{"pow", .Three, OP_TYPE_UNK, .Next},
	{"cat", .Three, OP_TYPE_REDUCE, .Next},
	{"kstr", .Number, OP_TYPE_LOAD, .Next},
	{"kcdata", .Number, OP_TYPE_LOAD, .Next},
	{"kshort", .Signed_Number, OP_TYPE_MOV, .Next},
	{"knum", .Number, OP_TYPE_LOAD, .Next},
	{"kpri", .Number, OP_TYPE_MOV, .Next},
	{"knil", .Range, OP_TYPE_MOV, .Next},
	{"uget", .Number, OP_TYPE_LOAD, .Next},
	{"usetv", .Number, OP_TYPE_STORE, .Next},
	{"usets", .Number, OP_TYPE_STORE, .Next},
	{"usetn", .Number, OP_TYPE_STORE, .Next},
	{"usetp", .Number, OP_TYPE_STORE, .Next},
	{"uclo", .Number, OP_TYPE_JMP, .Jump},
	{"fnew", .Number, OP_TYPE_NEW, .Next},
	{"tnew", .Number, OP_TYPE_NEW, .Next},
	{"tdup", .Number, OP_TYPE_NEW, .Next},
	{"gget", .Number, OP_TYPE_LOAD, .Next},
	{"gset", .Number, OP_TYPE_STORE, .Next},
	{"tgetv", .Three, OP_TYPE_LOAD, .Next},
	{"tgets", .Three, OP_TYPE_LOAD, .Next},
	{"tgetb", .Three, OP_TYPE_LOAD, .Next},
	{"tgetr", .Three, OP_TYPE_LOAD, .Next},
	{"tsetv", .Three, OP_TYPE_STORE, .Next},
	{"tsets", .Three, OP_TYPE_STORE, .Next},
	{"tsetb", .Three, OP_TYPE_STORE, .Next},
	{"tsetm", .Three, OP_TYPE_STORE, .Next},
	{"tsetr", .Three, OP_TYPE_STORE, .Next},
	{"callm", .Three, OP_TYPE_UCALL, .Next},
	{"call", .Three, OP_TYPE_UCALL, .Next},
	{"callmt", .Number, OP_TYPE_RET, .End},
	{"callt", .Number, OP_TYPE_RET, .End},
	{"iterc", .Three, OP_TYPE_UCALL, .Next},
	{"itern", .Three, OP_TYPE_UCALL, .Next},
	{"varg", .Three, OP_TYPE_LOAD, .Next},
	{"isnext", .Number, OP_TYPE_CJMP, .Branch},
	{"retm", .Number, OP_TYPE_RET, .End},
	{"ret", .Number, OP_TYPE_RET, .End},
	{"ret0", .Number, OP_TYPE_RET, .End},
	{"ret1", .Number, OP_TYPE_RET, .End},
	{"fori", .Number, OP_TYPE_CJMP, .Branch},
	{"jfori", .Number, OP_TYPE_CJMP, .Branch},
	{"forl", .Number, OP_TYPE_CJMP, .Branch},
	{"iforl", .Number, OP_TYPE_CJMP, .Branch},
	{"jforl", .Number, OP_TYPE_CJMP, .Branch},
	{"iterl", .Number, OP_TYPE_CJMP, .Branch},
	{"iiterl", .Number, OP_TYPE_CJMP, .Branch},
	{"jiterl", .Number, OP_TYPE_CJMP, .Branch},
	{"loop", .Number, OP_TYPE_NOP, .Next},
	{"iloop", .Number, OP_TYPE_NOP, .Next},
	{"jloop", .Number, OP_TYPE_NOP, .Next},
	{"jmp", .Jump, OP_TYPE_JMP, .Jump},
	{"funcf", .One, OP_TYPE_NOP, .Next},
	{"ifuncf", .One, OP_TYPE_NOP, .Next},
	{"jfuncf", .One, OP_TYPE_NOP, .Next},
	{"funcv", .One, OP_TYPE_NOP, .Next},
	{"ifuncv", .One, OP_TYPE_NOP, .Next},
	{"jfuncv", .One, OP_TYPE_NOP, .Next},
	{"funcc", .One, OP_TYPE_NOP, .Next},
	{"funccw", .One, OP_TYPE_NOP, .Next},
}

// The distance 0 in d.
@(private = "file")
JUMP_BIAS :: 0x8000

luajit_read_word :: #force_inline proc "contextless" (data: [^]u8, is_big_endian: bool) -> u32 {
	if is_big_endian {
		return u32(intrinsics.unaligned_load((^u32be)(data)))
	}
	return luac_read_word(data)
}

luajit_disassemble :: proc "contextless" (op: ^Asm_Op, word: u32) {
	number := int(word & 0xff)
	if number >= len(opcodes) {
		// The number after the last opcode is the count of the opcodes in LuaJIT.
		util.rz_strbuf_set(&op.buf_asm, "Max" if number == len(opcodes) else "invalid")
		return
	}
	opcode := &opcodes[number]
	a := Luac_Register(word >> 8 & 0xff)
	d := word >> 16

	text: Luac_Text = ---
	text.length = 0
	luac_write(&text, opcode.name, " ", a)
	switch opcode.operands {
	case .One:
	case .Two_Registers:
		luac_write(&text, " ", Luac_Register(d))
	case .Number:
		luac_write(&text, " ", i32(d))
	case .Signed_Number:
		luac_write(&text, " ", i32(i16(d)))
	case .Jump:
		luac_write(&text, " ", i32(d) - JUMP_BIAS)
	case .Range:
		luac_write(&text, "...", Luac_Register(d))
	case .Three:
		luac_write(&text, " ", i32(d >> 8), " ", i32(d & 0xff))
	}
	util.rz_strbuf_set(&op.buf_asm, luac_cstring(&text))
}

luajit_analyze :: proc "contextless" (op: ^Analysis_Op, address: u64, word: u32) {
	op.addr = address
	op.size = 4
	op.type = OP_TYPE_ILL
	op.eob = false
	op.jump = max(u64)
	op.fail = max(u64)
	op.ptr = -1
	op.val = max(u64)
	number := int(word & 0xff)
	if number >= len(opcodes) {
		return
	}
	opcode := &opcodes[number]
	op.type = opcode.type
	op.eob = opcode.flow != .Next
	next := address + 4
	target := next + u64(i64(word >> 16) - JUMP_BIAS) * 4
	switch opcode.flow {
	case .Next, .End:
	case .Skip:
		op.jump = address + 8
		op.fail = next
	case .Jump:
		op.jump = target
	case .Branch:
		op.jump = target
		op.fail = next
	}
}
