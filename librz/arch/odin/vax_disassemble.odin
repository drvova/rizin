// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The decoder and disassembler for DEC VAX-11. It was written from the publicly
// documented encoding, and is not derived from a disassembler under the GPL. An
// instruction is an opcode of one or two bytes, and up to 6 operands which are
// all encoded in the same way.
package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

VAX_MAX_OPERANDS :: 6

@(private = "file")
VAX_STACK_SLOT :: 4
@(private = "file")
REGISTER_PC :: 15

Vax_Flow :: enum u8 {
	Next,
	Stop, // the next instruction is not reached, there is no known target
	Branch, // conditional, the last operand is the target
	Jump, // the last operand is the target
	Call, // the last operand is the target
}

Vax_Opcode :: struct {
	name:      cstring, // nil if it is reserved
	// A letter for the access and one for the type of the data, for each operand:
	// read, write, modify, address, branch and variable bit field;
	// byte, word, longword, quadword, octaword and f, d, g, h floating
	templates: string,
	type:      c.uint,
	family:    Analysis_Op_Family,
	flow:      Vax_Flow,
	condition: types.Condition,
	pushed:    i8, // the bytes by which the stack grows
	sign:      bool,
}

Vax_Mode :: enum u8 {
	Literal,
	Register,
	Register_Deferred,
	Autodecrement,
	Autoincrement,
	Autoincrement_Deferred,
	Displacement,
	Displacement_Deferred,
	Immediate,
	Absolute,
	Relative,
	Relative_Deferred,
	Branch,
}

Vax_Operand :: struct {
	mode:         Vax_Mode,
	access:       u8, // the letters of the opcode
	size:         u8, // of the data in bytes
	register:     u8,
	index:        u8, // the register of the index
	is_indexed:   bool,
	displacement: i64,
	value:        u64, // of a literal or immediate, its low 64 bits
	value_high:   u64, // the high 64 bits of an octaword or H_floating immediate
	target:       u64, // an absolute, relative or branch address
}

Vax_Instruction :: struct {
	using info: ^Vax_Opcode,
	opcode:     u16, // 0xfd00 is added for the second page
	size:       int,
	count:      int, // of the operands
	operands:   [VAX_MAX_OPERANDS]Vax_Operand,
}

@(rodata)
VAX_REGISTERS := [16]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
	"r8", "r9", "r10", "r11", "ap", "fp", "sp", "pc",
}

// The instructions with an opcode of one byte.
@(rodata, private = "file")
ONE_BYTE := [256]Vax_Opcode {
	0x00 = {name = "halt", type = OP_TYPE_TRAP, family = .Priv, flow = .Stop},
	0x01 = {name = "nop", type = OP_TYPE_NOP},
	0x02 = {name = "rei", type = OP_TYPE_RET, family = .Priv, flow = .Stop},
	0x03 = {name = "bpt", type = OP_TYPE_TRAP, flow = .Stop},
	0x04 = {name = "ret", type = OP_TYPE_RET, flow = .Stop, pushed = -VAX_STACK_SLOT},
	0x05 = {name = "rsb", type = OP_TYPE_RET, flow = .Stop, pushed = -VAX_STACK_SLOT},
	0x06 = {name = "ldpctx", type = OP_TYPE_MOV, family = .Priv},
	0x07 = {name = "svpctx", type = OP_TYPE_MOV, family = .Priv},
	0x08 = {name = "cvtps", templates = "rwabrwab", type = OP_TYPE_CAST},
	0x09 = {name = "cvtsp", templates = "rwabrwab", type = OP_TYPE_CAST},
	0x0a = {name = "index", templates = "rlrlrlrlrlwl", type = OP_TYPE_UNK},
	0x0b = {name = "crc", templates = "abrlrwab", type = OP_TYPE_UNK},
	0x0c = {name = "prober", templates = "rbrwab", type = OP_TYPE_CMP, family = .Priv},
	0x0d = {name = "probew", templates = "rbrwab", type = OP_TYPE_CMP, family = .Priv},
	0x0e = {name = "insque", templates = "abab", type = OP_TYPE_UNK},
	0x0f = {name = "remque", templates = "abwl", type = OP_TYPE_UNK},
	0x10 = {name = "bsbb", templates = "bb", type = OP_TYPE_CALL, flow = .Call, pushed = VAX_STACK_SLOT},
	0x11 = {name = "brb", templates = "bb", type = OP_TYPE_JMP, flow = .Jump},
	0x12 = {name = "bneq", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Ne},
	0x13 = {name = "beql", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Eq},
	0x14 = {name = "bgtr", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Gt},
	0x15 = {name = "bleq", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Le},
	0x16 = {name = "jsb", templates = "ab", type = OP_TYPE_CALL, flow = .Call, pushed = VAX_STACK_SLOT},
	0x17 = {name = "jmp", templates = "ab", type = OP_TYPE_JMP, flow = .Jump},
	0x18 = {name = "bgeq", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Ge},
	0x19 = {name = "blss", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Lt},
	0x1a = {name = "bgtru", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Hi},
	0x1b = {name = "blequ", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Ls},
	0x1c = {name = "bvc", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Vc},
	0x1d = {name = "bvs", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Vs},
	0x1e = {name = "bgequ", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Hs},
	0x1f = {name = "blssu", templates = "bb", type = OP_TYPE_CJMP, flow = .Branch, condition = .Lo},
	0x20 = {name = "addp4", templates = "rwabrwab", type = OP_TYPE_ADD, sign = true},
	0x21 = {name = "addp6", templates = "rwabrwabrwab", type = OP_TYPE_ADD, sign = true},
	0x22 = {name = "subp4", templates = "rwabrwab", type = OP_TYPE_SUB, sign = true},
	0x23 = {name = "subp6", templates = "rwabrwabrwab", type = OP_TYPE_SUB, sign = true},
	0x24 = {name = "cvtpt", templates = "rwababrwab", type = OP_TYPE_CAST},
	0x25 = {name = "mulp", templates = "rwabrwabrwab", type = OP_TYPE_MUL, sign = true},
	0x26 = {name = "cvttp", templates = "rwababrwab", type = OP_TYPE_CAST},
	0x27 = {name = "divp", templates = "rwabrwabrwab", type = OP_TYPE_DIV, sign = true},
	0x28 = {name = "movc3", templates = "rwabab", type = OP_TYPE_MOV},
	0x29 = {name = "cmpc3", templates = "rwabab", type = OP_TYPE_CMP, sign = true},
	0x2a = {name = "scanc", templates = "rwababrb", type = OP_TYPE_UNK},
	0x2b = {name = "spanc", templates = "rwababrb", type = OP_TYPE_UNK},
	0x2c = {name = "movc5", templates = "rwabrbrwab", type = OP_TYPE_MOV},
	0x2d = {name = "cmpc5", templates = "rwabrbrwab", type = OP_TYPE_CMP, sign = true},
	0x2e = {name = "movtc", templates = "rwabrbabrwab", type = OP_TYPE_MOV},
	0x2f = {name = "movtuc", templates = "rwabrbabrwab", type = OP_TYPE_MOV},
	0x30 = {name = "bsbw", templates = "bw", type = OP_TYPE_CALL, flow = .Call, pushed = VAX_STACK_SLOT},
	0x31 = {name = "brw", templates = "bw", type = OP_TYPE_JMP, flow = .Jump},
	0x32 = {name = "cvtwl", templates = "rwwl", type = OP_TYPE_CAST},
	0x33 = {name = "cvtwb", templates = "rwwb", type = OP_TYPE_CAST},
	0x34 = {name = "movp", templates = "rwabab", type = OP_TYPE_MOV},
	0x35 = {name = "cmpp3", templates = "rwabab", type = OP_TYPE_CMP, sign = true},
	0x36 = {name = "cvtpl", templates = "rwabwl", type = OP_TYPE_CAST},
	0x37 = {name = "cmpp4", templates = "rwabrwab", type = OP_TYPE_CMP, sign = true},
	0x38 = {name = "editpc", templates = "rwababab", type = OP_TYPE_MOV},
	0x39 = {name = "matchc", templates = "rwabrwab", type = OP_TYPE_UNK},
	0x3a = {name = "locc", templates = "rbrwab", type = OP_TYPE_UNK},
	0x3b = {name = "skpc", templates = "rbrwab", type = OP_TYPE_UNK},
	0x3c = {name = "movzwl", templates = "rwwl", type = OP_TYPE_MOV},
	0x3d = {name = "acbw", templates = "rwrwmwbw", type = OP_TYPE_CJMP, flow = .Branch},
	0x3e = {name = "movaw", templates = "awwl", type = OP_TYPE_LEA},
	0x3f = {name = "pushaw", templates = "aw", type = OP_TYPE_PUSH, pushed = VAX_STACK_SLOT},
	0x40 = {name = "addf2", templates = "rfmf", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x41 = {name = "addf3", templates = "rfrfwf", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x42 = {name = "subf2", templates = "rfmf", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x43 = {name = "subf3", templates = "rfrfwf", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x44 = {name = "mulf2", templates = "rfmf", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x45 = {name = "mulf3", templates = "rfrfwf", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x46 = {name = "divf2", templates = "rfmf", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x47 = {name = "divf3", templates = "rfrfwf", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x48 = {name = "cvtfb", templates = "rfwb", type = OP_TYPE_CAST, family = .Fpu},
	0x49 = {name = "cvtfw", templates = "rfww", type = OP_TYPE_CAST, family = .Fpu},
	0x4a = {name = "cvtfl", templates = "rfwl", type = OP_TYPE_CAST, family = .Fpu},
	0x4b = {name = "cvtrfl", templates = "rfwl", type = OP_TYPE_CAST, family = .Fpu},
	0x4c = {name = "cvtbf", templates = "rbwf", type = OP_TYPE_CAST, family = .Fpu},
	0x4d = {name = "cvtwf", templates = "rwwf", type = OP_TYPE_CAST, family = .Fpu},
	0x4e = {name = "cvtlf", templates = "rlwf", type = OP_TYPE_CAST, family = .Fpu},
	0x4f = {name = "acbf", templates = "rfrfmfbw", type = OP_TYPE_CJMP, family = .Fpu, flow = .Branch},
	0x50 = {name = "movf", templates = "rfwf", type = OP_TYPE_MOV, family = .Fpu},
	0x51 = {name = "cmpf", templates = "rfrf", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x52 = {name = "mnegf", templates = "rfwf", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x53 = {name = "tstf", templates = "rf", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x54 = {name = "emodf", templates = "rfrbrfwlwf", type = OP_TYPE_UNK, family = .Fpu},
	0x55 = {name = "polyf", templates = "rfrwab", type = OP_TYPE_UNK, family = .Fpu},
	0x56 = {name = "cvtfd", templates = "rfwd", type = OP_TYPE_CAST, family = .Fpu},
	0x58 = {name = "adawi", templates = "rwmw", type = OP_TYPE_UNK},
	0x5c = {name = "insqhi", templates = "abaq", type = OP_TYPE_UNK},
	0x5d = {name = "insqti", templates = "abaq", type = OP_TYPE_UNK},
	0x5e = {name = "remqhi", templates = "aqwl", type = OP_TYPE_UNK},
	0x5f = {name = "remqti", templates = "aqwl", type = OP_TYPE_UNK},
	0x60 = {name = "addd2", templates = "rdmd", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x61 = {name = "addd3", templates = "rdrdwd", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x62 = {name = "subd2", templates = "rdmd", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x63 = {name = "subd3", templates = "rdrdwd", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x64 = {name = "muld2", templates = "rdmd", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x65 = {name = "muld3", templates = "rdrdwd", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x66 = {name = "divd2", templates = "rdmd", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x67 = {name = "divd3", templates = "rdrdwd", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x68 = {name = "cvtdb", templates = "rdwb", type = OP_TYPE_CAST, family = .Fpu},
	0x69 = {name = "cvtdw", templates = "rdww", type = OP_TYPE_CAST, family = .Fpu},
	0x6a = {name = "cvtdl", templates = "rdwl", type = OP_TYPE_CAST, family = .Fpu},
	0x6b = {name = "cvtrdl", templates = "rdwl", type = OP_TYPE_CAST, family = .Fpu},
	0x6c = {name = "cvtbd", templates = "rbwd", type = OP_TYPE_CAST, family = .Fpu},
	0x6d = {name = "cvtwd", templates = "rwwd", type = OP_TYPE_CAST, family = .Fpu},
	0x6e = {name = "cvtld", templates = "rlwd", type = OP_TYPE_CAST, family = .Fpu},
	0x6f = {name = "acbd", templates = "rdrdmdbw", type = OP_TYPE_CJMP, family = .Fpu, flow = .Branch},
	0x70 = {name = "movd", templates = "rdwd", type = OP_TYPE_MOV, family = .Fpu},
	0x71 = {name = "cmpd", templates = "rdrd", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x72 = {name = "mnegd", templates = "rdwd", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x73 = {name = "tstd", templates = "rd", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x74 = {name = "emodd", templates = "rdrbrdwlwd", type = OP_TYPE_UNK, family = .Fpu},
	0x75 = {name = "polyd", templates = "rdrwab", type = OP_TYPE_UNK, family = .Fpu},
	0x76 = {name = "cvtdf", templates = "rdwf", type = OP_TYPE_CAST, family = .Fpu},
	0x78 = {name = "ashl", templates = "rbrlwl", type = OP_TYPE_SHL},
	0x79 = {name = "ashq", templates = "rbrqwq", type = OP_TYPE_SHL},
	0x7a = {name = "emul", templates = "rlrlrlwq", type = OP_TYPE_MUL, sign = true},
	0x7b = {name = "ediv", templates = "rlrqwlwl", type = OP_TYPE_DIV, sign = true},
	0x7c = {name = "clrq", templates = "wq", type = OP_TYPE_MOV},
	0x7d = {name = "movq", templates = "rqwq", type = OP_TYPE_MOV},
	0x7e = {name = "movaq", templates = "aqwl", type = OP_TYPE_LEA},
	0x7f = {name = "pushaq", templates = "aq", type = OP_TYPE_PUSH, pushed = VAX_STACK_SLOT},
	0x80 = {name = "addb2", templates = "rbmb", type = OP_TYPE_ADD, sign = true},
	0x81 = {name = "addb3", templates = "rbrbwb", type = OP_TYPE_ADD, sign = true},
	0x82 = {name = "subb2", templates = "rbmb", type = OP_TYPE_SUB, sign = true},
	0x83 = {name = "subb3", templates = "rbrbwb", type = OP_TYPE_SUB, sign = true},
	0x84 = {name = "mulb2", templates = "rbmb", type = OP_TYPE_MUL, sign = true},
	0x85 = {name = "mulb3", templates = "rbrbwb", type = OP_TYPE_MUL, sign = true},
	0x86 = {name = "divb2", templates = "rbmb", type = OP_TYPE_DIV, sign = true},
	0x87 = {name = "divb3", templates = "rbrbwb", type = OP_TYPE_DIV, sign = true},
	0x88 = {name = "bisb2", templates = "rbmb", type = OP_TYPE_OR},
	0x89 = {name = "bisb3", templates = "rbrbwb", type = OP_TYPE_OR},
	0x8a = {name = "bicb2", templates = "rbmb", type = OP_TYPE_AND},
	0x8b = {name = "bicb3", templates = "rbrbwb", type = OP_TYPE_AND},
	0x8c = {name = "xorb2", templates = "rbmb", type = OP_TYPE_XOR},
	0x8d = {name = "xorb3", templates = "rbrbwb", type = OP_TYPE_XOR},
	0x8e = {name = "mnegb", templates = "rbwb", type = OP_TYPE_SUB, sign = true},
	0x8f = {name = "caseb", templates = "rbrbrb", type = OP_TYPE_UJMP, flow = .Stop},
	0x90 = {name = "movb", templates = "rbwb", type = OP_TYPE_MOV},
	0x91 = {name = "cmpb", templates = "rbrb", type = OP_TYPE_CMP, sign = true},
	0x92 = {name = "mcomb", templates = "rbwb", type = OP_TYPE_NOT},
	0x93 = {name = "bitb", templates = "rbrb", type = OP_TYPE_CMP, sign = true},
	0x94 = {name = "clrb", templates = "wb", type = OP_TYPE_MOV},
	0x95 = {name = "tstb", templates = "rb", type = OP_TYPE_CMP, sign = true},
	0x96 = {name = "incb", templates = "mb", type = OP_TYPE_ADD, sign = true},
	0x97 = {name = "decb", templates = "mb", type = OP_TYPE_SUB, sign = true},
	0x98 = {name = "cvtbl", templates = "rbwl", type = OP_TYPE_CAST},
	0x99 = {name = "cvtbw", templates = "rbww", type = OP_TYPE_CAST},
	0x9a = {name = "movzbl", templates = "rbwl", type = OP_TYPE_MOV},
	0x9b = {name = "movzbw", templates = "rbww", type = OP_TYPE_MOV},
	0x9c = {name = "rotl", templates = "rbrlwl", type = OP_TYPE_ROL},
	0x9d = {name = "acbb", templates = "rbrbmbbw", type = OP_TYPE_CJMP, flow = .Branch},
	0x9e = {name = "movab", templates = "abwl", type = OP_TYPE_LEA},
	0x9f = {name = "pushab", templates = "ab", type = OP_TYPE_PUSH, pushed = VAX_STACK_SLOT},
	0xa0 = {name = "addw2", templates = "rwmw", type = OP_TYPE_ADD, sign = true},
	0xa1 = {name = "addw3", templates = "rwrwww", type = OP_TYPE_ADD, sign = true},
	0xa2 = {name = "subw2", templates = "rwmw", type = OP_TYPE_SUB, sign = true},
	0xa3 = {name = "subw3", templates = "rwrwww", type = OP_TYPE_SUB, sign = true},
	0xa4 = {name = "mulw2", templates = "rwmw", type = OP_TYPE_MUL, sign = true},
	0xa5 = {name = "mulw3", templates = "rwrwww", type = OP_TYPE_MUL, sign = true},
	0xa6 = {name = "divw2", templates = "rwmw", type = OP_TYPE_DIV, sign = true},
	0xa7 = {name = "divw3", templates = "rwrwww", type = OP_TYPE_DIV, sign = true},
	0xa8 = {name = "bisw2", templates = "rwmw", type = OP_TYPE_OR},
	0xa9 = {name = "bisw3", templates = "rwrwww", type = OP_TYPE_OR},
	0xaa = {name = "bicw2", templates = "rwmw", type = OP_TYPE_AND},
	0xab = {name = "bicw3", templates = "rwrwww", type = OP_TYPE_AND},
	0xac = {name = "xorw2", templates = "rwmw", type = OP_TYPE_XOR},
	0xad = {name = "xorw3", templates = "rwrwww", type = OP_TYPE_XOR},
	0xae = {name = "mnegw", templates = "rwww", type = OP_TYPE_SUB, sign = true},
	0xaf = {name = "casew", templates = "rwrwrw", type = OP_TYPE_UJMP, flow = .Stop},
	0xb0 = {name = "movw", templates = "rwww", type = OP_TYPE_MOV},
	0xb1 = {name = "cmpw", templates = "rwrw", type = OP_TYPE_CMP, sign = true},
	0xb2 = {name = "mcomw", templates = "rwww", type = OP_TYPE_NOT},
	0xb3 = {name = "bitw", templates = "rwrw", type = OP_TYPE_CMP, sign = true},
	0xb4 = {name = "clrw", templates = "ww", type = OP_TYPE_MOV},
	0xb5 = {name = "tstw", templates = "rw", type = OP_TYPE_CMP, sign = true},
	0xb6 = {name = "incw", templates = "mw", type = OP_TYPE_ADD, sign = true},
	0xb7 = {name = "decw", templates = "mw", type = OP_TYPE_SUB, sign = true},
	0xb8 = {name = "bispsw", templates = "rw", type = OP_TYPE_MOV},
	0xb9 = {name = "bicpsw", templates = "rw", type = OP_TYPE_MOV},
	0xba = {name = "popr", templates = "rw", type = OP_TYPE_POP},
	0xbb = {name = "pushr", templates = "rw", type = OP_TYPE_PUSH},
	0xbc = {name = "chmk", templates = "rw", type = OP_TYPE_SWI},
	0xbd = {name = "chme", templates = "rw", type = OP_TYPE_SWI},
	0xbe = {name = "chms", templates = "rw", type = OP_TYPE_SWI},
	0xbf = {name = "chmu", templates = "rw", type = OP_TYPE_SWI},
	0xc0 = {name = "addl2", templates = "rlml", type = OP_TYPE_ADD, sign = true},
	0xc1 = {name = "addl3", templates = "rlrlwl", type = OP_TYPE_ADD, sign = true},
	0xc2 = {name = "subl2", templates = "rlml", type = OP_TYPE_SUB, sign = true},
	0xc3 = {name = "subl3", templates = "rlrlwl", type = OP_TYPE_SUB, sign = true},
	0xc4 = {name = "mull2", templates = "rlml", type = OP_TYPE_MUL, sign = true},
	0xc5 = {name = "mull3", templates = "rlrlwl", type = OP_TYPE_MUL, sign = true},
	0xc6 = {name = "divl2", templates = "rlml", type = OP_TYPE_DIV, sign = true},
	0xc7 = {name = "divl3", templates = "rlrlwl", type = OP_TYPE_DIV, sign = true},
	0xc8 = {name = "bisl2", templates = "rlml", type = OP_TYPE_OR},
	0xc9 = {name = "bisl3", templates = "rlrlwl", type = OP_TYPE_OR},
	0xca = {name = "bicl2", templates = "rlml", type = OP_TYPE_AND},
	0xcb = {name = "bicl3", templates = "rlrlwl", type = OP_TYPE_AND},
	0xcc = {name = "xorl2", templates = "rlml", type = OP_TYPE_XOR},
	0xcd = {name = "xorl3", templates = "rlrlwl", type = OP_TYPE_XOR},
	0xce = {name = "mnegl", templates = "rlwl", type = OP_TYPE_SUB, sign = true},
	0xcf = {name = "casel", templates = "rlrlrl", type = OP_TYPE_UJMP, flow = .Stop},
	0xd0 = {name = "movl", templates = "rlwl", type = OP_TYPE_MOV},
	0xd1 = {name = "cmpl", templates = "rlrl", type = OP_TYPE_CMP, sign = true},
	0xd2 = {name = "mcoml", templates = "rlwl", type = OP_TYPE_NOT},
	0xd3 = {name = "bitl", templates = "rlrl", type = OP_TYPE_CMP, sign = true},
	0xd4 = {name = "clrl", templates = "wl", type = OP_TYPE_MOV},
	0xd5 = {name = "tstl", templates = "rl", type = OP_TYPE_CMP, sign = true},
	0xd6 = {name = "incl", templates = "ml", type = OP_TYPE_ADD, sign = true},
	0xd7 = {name = "decl", templates = "ml", type = OP_TYPE_SUB, sign = true},
	0xd8 = {name = "adwc", templates = "rlml", type = OP_TYPE_ADD, sign = true},
	0xd9 = {name = "sbwc", templates = "rlml", type = OP_TYPE_SUB, sign = true},
	0xda = {name = "mtpr", templates = "rlrl", type = OP_TYPE_MOV, family = .Priv},
	0xdb = {name = "mfpr", templates = "rlwl", type = OP_TYPE_MOV, family = .Priv},
	0xdc = {name = "movpsl", templates = "wl", type = OP_TYPE_MOV},
	0xdd = {name = "pushl", templates = "rl", type = OP_TYPE_PUSH, pushed = VAX_STACK_SLOT},
	0xde = {name = "moval", templates = "alwl", type = OP_TYPE_LEA},
	0xdf = {name = "pushal", templates = "al", type = OP_TYPE_PUSH, pushed = VAX_STACK_SLOT},
	0xe0 = {name = "bbs", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe1 = {name = "bbc", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe2 = {name = "bbss", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe3 = {name = "bbcs", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe4 = {name = "bbsc", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe5 = {name = "bbcc", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe6 = {name = "bbssi", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe7 = {name = "bbcci", templates = "rlvbbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe8 = {name = "blbs", templates = "rlbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xe9 = {name = "blbc", templates = "rlbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xea = {name = "ffs", templates = "rlrbvbwl", type = OP_TYPE_UNK},
	0xeb = {name = "ffc", templates = "rlrbvbwl", type = OP_TYPE_UNK},
	0xec = {name = "cmpv", templates = "rlrbvbrl", type = OP_TYPE_CMP, sign = true},
	0xed = {name = "cmpzv", templates = "rlrbvbrl", type = OP_TYPE_CMP, sign = true},
	0xee = {name = "extv", templates = "rlrbvbwl", type = OP_TYPE_MOV},
	0xef = {name = "extzv", templates = "rlrbvbwl", type = OP_TYPE_MOV},
	0xf0 = {name = "insv", templates = "rlrlrbvb", type = OP_TYPE_MOV},
	0xf1 = {name = "acbl", templates = "rlrlmlbw", type = OP_TYPE_CJMP, flow = .Branch},
	0xf2 = {name = "aoblss", templates = "rlmlbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xf3 = {name = "aobleq", templates = "rlmlbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xf4 = {name = "sobgeq", templates = "mlbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xf5 = {name = "sobgtr", templates = "mlbb", type = OP_TYPE_CJMP, flow = .Branch},
	0xf6 = {name = "cvtlb", templates = "rlwb", type = OP_TYPE_CAST},
	0xf7 = {name = "cvtlw", templates = "rlww", type = OP_TYPE_CAST},
	0xf8 = {name = "ashp", templates = "rbrwabrbrwab", type = OP_TYPE_SHL},
	0xf9 = {name = "cvtlp", templates = "rlrwab", type = OP_TYPE_CAST},
	0xfa = {name = "callg", templates = "abab", type = OP_TYPE_CALL, flow = .Call, pushed = VAX_STACK_SLOT},
	0xfb = {name = "calls", templates = "rlab", type = OP_TYPE_CALL, flow = .Call, pushed = VAX_STACK_SLOT},
	0xfc = {name = "xfc", type = OP_TYPE_SWI},
}

// The instructions behind the byte 0xfd, mostly for G_ and H_floating.
@(rodata, private = "file")
TWO_BYTE := [256]Vax_Opcode {
	0x32 = {name = "cvtdh", templates = "rdwh", type = OP_TYPE_CAST, family = .Fpu},
	0x33 = {name = "cvtgf", templates = "rgwf", type = OP_TYPE_CAST, family = .Fpu},
	0x40 = {name = "addg2", templates = "rgmg", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x41 = {name = "addg3", templates = "rgrgwg", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x42 = {name = "subg2", templates = "rgmg", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x43 = {name = "subg3", templates = "rgrgwg", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x44 = {name = "mulg2", templates = "rgmg", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x45 = {name = "mulg3", templates = "rgrgwg", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x46 = {name = "divg2", templates = "rgmg", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x47 = {name = "divg3", templates = "rgrgwg", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x48 = {name = "cvtgb", templates = "rgwb", type = OP_TYPE_CAST, family = .Fpu},
	0x49 = {name = "cvtgw", templates = "rgww", type = OP_TYPE_CAST, family = .Fpu},
	0x4a = {name = "cvtgl", templates = "rgwl", type = OP_TYPE_CAST, family = .Fpu},
	0x4b = {name = "cvtrgl", templates = "rgwl", type = OP_TYPE_CAST, family = .Fpu},
	0x4c = {name = "cvtbg", templates = "rbwg", type = OP_TYPE_CAST, family = .Fpu},
	0x4d = {name = "cvtwg", templates = "rwwg", type = OP_TYPE_CAST, family = .Fpu},
	0x4e = {name = "cvtlg", templates = "rlwg", type = OP_TYPE_CAST, family = .Fpu},
	0x4f = {name = "acbg", templates = "rgrgmgbw", type = OP_TYPE_CJMP, family = .Fpu, flow = .Branch},
	0x50 = {name = "movg", templates = "rgwg", type = OP_TYPE_MOV, family = .Fpu},
	0x51 = {name = "cmpg", templates = "rgrg", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x52 = {name = "mnegg", templates = "rgwg", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x53 = {name = "tstg", templates = "rg", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x54 = {name = "emodg", templates = "rgrwrgwlwg", type = OP_TYPE_UNK, family = .Fpu},
	0x55 = {name = "polyg", templates = "rgrwab", type = OP_TYPE_UNK, family = .Fpu},
	0x56 = {name = "cvtgh", templates = "rgwh", type = OP_TYPE_CAST, family = .Fpu},
	0x60 = {name = "addh2", templates = "rhmh", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x61 = {name = "addh3", templates = "rhrhwh", type = OP_TYPE_ADD, family = .Fpu, sign = true},
	0x62 = {name = "subh2", templates = "rhmh", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x63 = {name = "subh3", templates = "rhrhwh", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x64 = {name = "mulh2", templates = "rhmh", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x65 = {name = "mulh3", templates = "rhrhwh", type = OP_TYPE_MUL, family = .Fpu, sign = true},
	0x66 = {name = "divh2", templates = "rhmh", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x67 = {name = "divh3", templates = "rhrhwh", type = OP_TYPE_DIV, family = .Fpu, sign = true},
	0x68 = {name = "cvthb", templates = "rhwb", type = OP_TYPE_CAST, family = .Fpu},
	0x69 = {name = "cvthw", templates = "rhww", type = OP_TYPE_CAST, family = .Fpu},
	0x6a = {name = "cvthl", templates = "rhwl", type = OP_TYPE_CAST, family = .Fpu},
	0x6b = {name = "cvtrhl", templates = "rhwl", type = OP_TYPE_CAST, family = .Fpu},
	0x6c = {name = "cvtbh", templates = "rbwh", type = OP_TYPE_CAST, family = .Fpu},
	0x6d = {name = "cvtwh", templates = "rwwh", type = OP_TYPE_CAST, family = .Fpu},
	0x6e = {name = "cvtlh", templates = "rlwh", type = OP_TYPE_CAST, family = .Fpu},
	0x6f = {name = "acbh", templates = "rhrhmhbw", type = OP_TYPE_CJMP, family = .Fpu, flow = .Branch},
	0x70 = {name = "movh", templates = "rhwh", type = OP_TYPE_MOV, family = .Fpu},
	0x71 = {name = "cmph", templates = "rhrh", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x72 = {name = "mnegh", templates = "rhwh", type = OP_TYPE_SUB, family = .Fpu, sign = true},
	0x73 = {name = "tsth", templates = "rh", type = OP_TYPE_CMP, family = .Fpu, sign = true},
	0x74 = {name = "emodh", templates = "rhrwrhwlwh", type = OP_TYPE_UNK, family = .Fpu},
	0x75 = {name = "polyh", templates = "rhrwab", type = OP_TYPE_UNK, family = .Fpu},
	0x76 = {name = "cvthg", templates = "rhwg", type = OP_TYPE_CAST, family = .Fpu},
	0x7c = {name = "clro", templates = "wo", type = OP_TYPE_MOV, family = .Fpu},
	0x7d = {name = "movo", templates = "rowo", type = OP_TYPE_MOV, family = .Fpu},
	0x7e = {name = "movao", templates = "aowl", type = OP_TYPE_LEA, family = .Fpu},
	0x7f = {name = "pushao", templates = "ao", type = OP_TYPE_PUSH, family = .Fpu, pushed = VAX_STACK_SLOT},
	0x98 = {name = "cvtfh", templates = "rfwh", type = OP_TYPE_CAST, family = .Fpu},
	0x99 = {name = "cvtfg", templates = "rfwg", type = OP_TYPE_CAST, family = .Fpu},
	0xf6 = {name = "cvthf", templates = "rhwf", type = OP_TYPE_CAST, family = .Fpu},
	0xf7 = {name = "cvthd", templates = "rhwd", type = OP_TYPE_CAST, family = .Fpu},
}

vax_has_target :: proc "contextless" (mode: Vax_Mode) -> bool {
	#partial switch mode {
	case .Absolute, .Relative, .Relative_Deferred, .Branch:
		return true
	}
	return false
}

@(private = "file")
data_size :: proc "contextless" (letter: u8) -> u8 {
	switch letter {
	case 'b':
		return 1
	case 'w':
		return 2
	case 'l', 'f':
		return 4
	case 'q', 'd', 'g':
		return 8
	case 'o', 'h':
		return 16
	}
	return 0
}

@(private = "file")
Reader :: struct {
	data:     []u8,
	position: int,
}

// Read a little endian number of 1 to 8 bytes.
@(private = "file")
read :: proc "contextless" (r: ^Reader, count: int) -> (value: u64, ok: bool) {
	if r.position + count > len(r.data) {
		return
	}
	for i in 0 ..< count {
		value |= u64(r.data[r.position + i]) << (uint(i) * 8)
	}
	r.position += count
	return value, true
}

@(private = "file")
read_signed :: proc "contextless" (r: ^Reader, count: int) -> (value: i64, ok: bool) {
	shift := 64 - uint(count) * 8
	number := read(r, count) or_return
	return i64(number << shift) >> shift, true
}

@(private = "file")
decode_operand :: proc "contextless" (r: ^Reader, address: u64, access, size: u8) -> (o: Vax_Operand, ok: bool) {
	INDEX_MODE :: 4
	o.access = access
	o.size = size
	specifier := u8(read(r, 1) or_return)
	if specifier >> 4 == INDEX_MODE {
		o.is_indexed = true
		o.index = specifier & 0xf
		specifier = u8(read(r, 1) or_return)
	}
	o.register = specifier & 0xf
	is_pc := o.register == REGISTER_PC
	switch mode := specifier >> 4; mode {
	case 0 ..= 3:
		o.mode = .Literal
		o.register = 0
		o.value = u64(specifier)
	case INDEX_MODE:
		return o, false
	case 5:
		o.mode = .Register
	case 6:
		o.mode = .Register_Deferred
	case 7:
		o.mode = .Autodecrement
	case 8:
		if !is_pc {
			o.mode = .Autoincrement
			break
		}
		o.mode = .Immediate
		o.value = read(r, min(int(size), 8)) or_return
		if size > 8 {
			o.value_high = read(r, int(size) - 8) or_return
		}
	case 9:
		if !is_pc {
			o.mode = .Autoincrement_Deferred
			break
		}
		o.mode = .Absolute
		o.target = read(r, 4) or_return
	case:
		// 0xa, 0xc and 0xe have a displacement of 1, 2 and 4 bytes, the odd ones are deferred
		o.displacement = read_signed(r, 1 << ((mode - 0xa) / 2)) or_return
		is_deferred := mode & 1 != 0
		if is_pc {
			o.mode = .Relative_Deferred if is_deferred else .Relative
			o.target = address + u64(r.position) + u64(o.displacement)
		} else {
			o.mode = .Displacement_Deferred if is_deferred else .Displacement
		}
	}
	return o, true
}

// Skip the table behind caseb, casew and casel, which has a word for each value up
// to the limit. It is skipped as far as it is in the data.
@(private = "file")
skip_case_table :: proc "contextless" (r: ^Reader, limit: Vax_Operand) {
	MAX_LIMIT :: 512
	if (limit.mode != .Literal && limit.mode != .Immediate) || limit.value >= MAX_LIMIT {
		return
	}
	available := (len(r.data) - r.position) / 2
	r.position += min(int(limit.value) + 1, available) * 2
}

// Decode the instruction at the start of the data. It is invalid if it does not
// fit or if an operand is reserved. The name is nil if the opcode is reserved.
vax_decode :: proc "contextless" (data: []u8, address: u64) -> (i: Vax_Instruction, ok: bool) {
	SECOND_PAGE :: 0xfd
	r := Reader {
		data = data,
	}
	opcode := u8(read(&r, 1) or_return)
	i.opcode = u16(opcode)
	i.info = &ONE_BYTE[opcode]
	if opcode == SECOND_PAGE {
		second, has_second := read(&r, 1)
		if has_second {
			i.opcode = SECOND_PAGE << 8 | u16(second)
			i.info = &TWO_BYTE[second]
		} else {
			i.opcode = 0
		}
	}
	templates := i.templates
	for position := 0; position < len(templates); position += 2 {
		access := templates[position]
		size := data_size(templates[position + 1])
		o := &i.operands[i.count]
		if access == 'b' {
			o.mode = .Branch
			o.access = access
			o.size = size
			o.displacement = read_signed(&r, int(size)) or_return
			o.target = address + u64(r.position) + u64(o.displacement)
		} else {
			o^ = decode_operand(&r, address, access, size) or_return
		}
		i.count += 1
	}
	switch opcode {
	case 0x8f, 0xaf, 0xcf:
		skip_case_table(&r, i.operands[2])
	}
	i.size = r.position
	return i, true
}

@(private = "file")
append_displacement :: proc "contextless" (text: ^util.String_Buffer, o: Vax_Operand) {
	sign: cstring = "-" if o.displacement < 0 else ""
	util.rz_strbuf_appendf(
		text,
		"%s0x%llx(%s)",
		sign,
		c.ulonglong(abs(o.displacement)),
		VAX_REGISTERS[o.register],
	)
}

@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, o: Vax_Operand) {
	append :: util.rz_strbuf_appendf
	register := VAX_REGISTERS[o.register]
	switch o.mode {
	case .Literal:
		append(text, "$0x%llx", c.ulonglong(o.value))
	case .Immediate:
		if o.value_high != 0 {
			append(text, "$0x%llx%016llx", c.ulonglong(o.value_high), c.ulonglong(o.value))
		} else {
			append(text, "$0x%llx", c.ulonglong(o.value))
		}
	case .Register:
		util.rz_strbuf_append(text, register)
	case .Register_Deferred:
		append(text, "(%s)", register)
	case .Autodecrement:
		append(text, "-(%s)", register)
	case .Autoincrement:
		append(text, "(%s)+", register)
	case .Autoincrement_Deferred:
		append(text, "*(%s)+", register)
	case .Displacement:
		append_displacement(text, o)
	case .Displacement_Deferred:
		util.rz_strbuf_append(text, "*")
		append_displacement(text, o)
	case .Relative, .Branch:
		append(text, "0x%llx", c.ulonglong(o.target))
	case .Absolute, .Relative_Deferred:
		append(text, "*0x%llx", c.ulonglong(o.target))
	}
	if o.is_indexed {
		append(text, "[%s]", VAX_REGISTERS[o.index])
	}
}

vax_format :: proc "contextless" (i: ^Vax_Instruction, text: ^util.String_Buffer) {
	util.rz_strbuf_set(text, i.name)
	for o, position in i.operands[:i.count] {
		util.rz_strbuf_append(text, " " if position == 0 else ",")
		append_operand(text, o)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	if a == nil || op == nil || data == nil || length < 1 {
		return -1
	}
	i, ok := vax_decode(data[:length], a.pc)
	if !ok || i.name == nil {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		op.size = c.int(i.size) if ok else 1
		return op.size
	}
	vax_format(&i, &op.buf_asm)
	op.size = c.int(i.size)
	return op.size
}

@(export)
rz_asm_plugin_vax: Asm_Plugin = {
	name        = "vax",
	license     = "LGPL3",
	desc        = "DEC VAX-11 disassembler",
	author      = "xvilka",
	arch        = "vax",
	bits        = 32,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}
