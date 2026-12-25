// SPDX-FileCopyrightText: 2012-2013 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for CompactRISC CR16. Several encodings overlap: the first one in
// the order of decode() which accepts the bits is the instruction.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Kind :: enum u8 {
	Move,
	Add,
	Multiply,
	Subtract,
	Compare,
	And,
	Or,
	Xor,
	Shift,
	Set_Condition,
	Branch,
	Jump,
	Call,
	Trap,
	Return,
	Push,
	Pop,
	Nop,
}

// The operands in the order of the text. A pair is two consecutive registers, of
// which the upper one is written first. Memory is a displacement and its base.
@(private = "file")
Form :: enum u8 {
	None,
	Imm5_Reg,
	Imm16_Reg,
	Reg_Imm5,
	Reg_Imm16,
	Imm5_Address,
	Imm5_Memory16,
	Imm5_Base, // memory without a displacement
	Memory16_Reg,
	Reg_Memory16,
	Memory32_Reg,
	Reg_Memory32,
	Address_Reg,
	Reg_Address,
	Pair_Memory_Reg,
	Reg_Pair_Memory,
	Reg_Reg,
	Reg_Pair,
	Pair_Pair,
	Reg,
	Pair,
	Reg_Special,
	Special_Reg,
	Hex,
	Number,
	Number_Reg,
	Target16,
	Target32,
	Reg_Number,
	Pair_Address,
	Imm21_Pair,
}

@(private = "file")
Instruction :: struct {
	size:   c.int,
	kind:   Kind,
	form:   Form,
	name:   cstring,
	suffix: cstring,
	first:  u16, // the first register or 5 bit immediate of the form
	second: u16, // the second one
	value:  u32, // the immediate, address or displacement
	target: i32, // of a branch, relative to its address. 0 if it is not known
}

// The first word of an instruction with its usual fields, and the word behind it.
@(private = "file")
Encoding :: struct {
	word:     u16,
	opcode:   u16, // bits 9 to 15
	low:      u16, // the low 4 bits of the opcode
	dst:      u16,
	src:      u16,
	odd:      bool,
	suffix:   cstring, // the width of the operation
	next:     u32,
	has_next: bool,
}

// Entry 16 is the upper half of a pair which starts at sp.
@(rodata, private = "file")
REGISTERS := [17]cstring {
	"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8",
	"r9", "r10", "r11", "r12", "r13", "ra", "sp", "XX",
}

@(rodata, private = "file")
SPECIAL_REGISTERS := [16]cstring {
	0x1 = "psr",
	0x3 = "intbaseh",
	0x4 = "intbasel",
	0x5 = "cfg",
	0x7 = "dsr",
	0x9 = "dcr",
	0xb = "isp",
	0xd = "carl",
	0xe = "carh",
}

@(private = "file")
CONDITION_COUNT :: 14
@(private = "file")
CONDITION_ALWAYS :: 14

@(rodata, private = "file")
SET_NAMES := [CONDITION_COUNT]cstring {
	"seq", "sne", "scs", "scc", "shi", "sls", "sgt",
	"sle", "sfs", "sfc", "slo", "shs", "slt", "sge",
}

@(rodata, private = "file")
BRANCH_NAMES := [CONDITION_COUNT]cstring {
	"beq", "bne", "bcs", "bcc", "bhi", "bls", "bgt",
	"ble", "bfs", "bfc", "blo", "bhs", "blt", "bge",
}

@(rodata, private = "file")
JUMP_NAMES := [CONDITION_COUNT]cstring {
	"jeq", "jne", "jcs", "jcc", "jhi", "jls", "jgt",
	"jle", "jfs", "jfc", "jlo", "jhs", "jlt", "jge",
}

@(private = "file")
Operation :: struct {
	name: cstring,
	kind: Kind,
}

// The operations with two operands, by the low 4 bits of the opcode.
@(rodata, private = "file")
OPERATIONS := [16]Operation {
	0x0 = {"add", .Add},
	0x1 = {"addu", .Add},
	0x3 = {"mul", .Multiply},
	0x4 = {"ashu", .Shift},
	0x5 = {"lsh", .Shift},
	0x6 = {"xor", .Xor},
	0x7 = {"cmp", .Compare},
	0x8 = {"and", .And},
	0x9 = {"addc", .Add},
	0xc = {"mov", .Move},
	0xd = {"subc", .Subtract},
	0xe = {"or", .Or},
	0xf = {"sub", .Subtract},
}

@(rodata, private = "file")
BIT_NAMES := [3]cstring{"cbit", "sbit", "tbit"}

@(rodata, private = "file")
COMPARE_BRANCH_NAMES := [4]cstring{"beq0", "beq1", "bne0", "bne1"}

@(rodata, private = "file")
OPERATION_TYPES := [Kind]c.uint {
	.Move          = OP_TYPE_MOV,
	.Add           = OP_TYPE_ADD,
	.Multiply      = OP_TYPE_MUL,
	.Subtract      = OP_TYPE_SUB,
	.Compare       = OP_TYPE_CMP,
	.And           = OP_TYPE_AND,
	.Or            = OP_TYPE_OR,
	.Xor           = OP_TYPE_XOR,
	.Shift         = OP_TYPE_SHR,
	.Set_Condition = OP_TYPE_NULL,
	.Branch        = OP_TYPE_CJMP,
	.Jump          = OP_TYPE_JMP,
	.Call          = OP_TYPE_UCALL,
	.Trap          = OP_TYPE_SWI,
	.Return        = OP_TYPE_RET,
	.Push          = OP_TYPE_PUSH,
	.Pop           = OP_TYPE_POP,
	.Nop           = OP_TYPE_NOP,
}

@(private = "file")
sign_extend :: #force_inline proc "contextless" (value: u32, bits: uint) -> i32 {
	shift := 32 - bits
	return i32(value << shift) >> shift
}

@(private = "file")
decode_immediate :: proc "contextless" (e: Encoding, name, suffix: cstring, kind: Kind, register_first: bool) -> (i: Instruction, ok: bool) {
	i = {size = 2, name = name, suffix = suffix, kind = kind, first = e.word & 0x1f, second = e.dst}
	if i.first == 0x11 {
		i.size = 4
		i.value = e.next
		i.form = .Reg_Imm16 if register_first else .Imm16_Reg
		return i, e.has_next
	}
	i.form = .Reg_Imm5 if register_first else .Imm5_Reg
	return i, true
}

@(private = "file")
decode_operation :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	NOP :: 0x0200
	operation := OPERATIONS[e.low]
	switch e.word >> 14 {
	case 0:
		if e.word != NOP {
			return decode_immediate(e, operation.name, e.suffix, operation.kind, false)
		}
	case 1:
		if e.odd {
			return {
				size = 2,
				name = operation.name,
				suffix = e.suffix,
				kind = operation.kind,
				form = .Reg_Reg,
				first = e.src,
				second = e.dst,
			}, true
		}
	}
	return
}

@(private = "file")
decode_set_condition :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	if e.opcode != 0x37 || e.odd || e.dst >= CONDITION_COUNT {
		return
	}
	return {size = 2, name = SET_NAMES[e.dst], kind = .Set_Condition, form = .Reg, first = e.src}, true
}

@(private = "file")
decode_compare_branch :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	if !e.odd || e.word >> 14 != 0 {
		return
	}
	return {
		size = 2,
		name = COMPARE_BRANCH_NAMES[(e.word >> 6) & 3],
		suffix = e.suffix,
		kind = .Branch,
		form = .Reg_Number,
		first = e.dst,
		value = u32(e.src),
	}, true
}

@(private = "file")
decode_bit :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	operation := (e.word >> 6) & 3
	if e.word >> 15 != 0 || operation == 3 || e.dst & 6 == 0 {
		return
	}
	i = {size = 4, name = BIT_NAMES[operation], suffix = e.suffix, kind = .Move, first = e.src, second = e.dst & 9, value = e.next}
	if e.word >> 14 != 0 {
		i.size = 2
		i.form = .Imm5_Base
		return i, e.odd
	}
	if e.odd {
		i.form = .Imm5_Memory16
	} else {
		i.form = .Imm5_Address
		i.value |= u32(e.dst & 1) << 16 | u32(e.dst >> 3) << 17
	}
	return i, e.has_next
}

@(private = "file")
decode_branch :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	if e.odd || (e.word >> 14 == 0 && e.low != 0xa) {
		return
	}
	i = {size = 2, name = "br", kind = .Jump, form = .Target16}
	if e.dst != CONDITION_ALWAYS {
		if e.dst >= CONDITION_COUNT {
			return
		}
		i.name = BRANCH_NAMES[e.dst]
		i.kind = .Branch
	} else if high := u32(e.src & 7); high == 7 {
		i.size = 4
		i.form = .Target32
		i.value = e.next | u32(e.word >> 4 & 1) << 16
		i.target = sign_extend(i.value, 17)
		return i, e.has_next
	} else if e.word >> 13 & 1 != 0 {
		i.size = 4
		i.form = .Target32
		i.target = sign_extend(e.next | high << 17 | u32(e.word >> 4 & 1) << 16, 20)
		i.value = u32(i.target)
		return i, e.has_next
	}
	i.target = sign_extend(u32(e.word & 0x1f | (e.word >> 4) & 0x1e0), 9)
	i.value = u32(u16(i.target))
	return i, true
}

@(private = "file")
decode_special :: proc "contextless" (e: Encoding, name: cstring, form: Form) -> (i: Instruction, ok: bool) {
	if SPECIAL_REGISTERS[e.dst] == nil {
		return
	}
	return {size = 2, name = name, kind = .Move, form = form, first = e.src, second = e.dst}, true
}

@(private = "file")
decode_jump :: proc "contextless" (e: Encoding, form: Form) -> (i: Instruction, ok: bool) {
	i = {size = 2, name = "jump", kind = .Jump, form = form, first = e.src}
	if e.dst != CONDITION_ALWAYS {
		if e.dst >= CONDITION_COUNT {
			return
		}
		i.name = JUMP_NAMES[e.dst]
	}
	return i, e.odd
}

// The instructions which are identified by the 7 bits of the opcode.
@(private = "file")
decode_opcode :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	switch e.opcode {
	case 0x38:
		return decode_special(e, "lpr", .Reg_Special)
	case 0x39:
		return decode_special(e, "spr", .Special_Reg)
	case 0x1a:
		return {size = 4, name = "bal", kind = .Call, form = .Reg_Number, first = e.dst, value = e.next}, e.has_next
	case 0x1b:
		return decode_immediate(e, "tbit", nil, .Move, true)
	case 0x3b:
		if e.odd {
			return {size = 2, name = "tbit", kind = .Move, form = .Reg_Reg, first = e.src, second = e.dst}, true
		}
		return {
			size = 4,
			name = "bal",
			kind = .Call,
			form = .Pair_Address,
			first = e.dst,
			value = e.next | u32(e.src) << 16,
		}, e.has_next
	case 0x2a:
		return decode_jump(e, .Reg)
	case 0x3a:
		if !e.odd {
			return decode_branch(e)
		}
		return {size = 2, name = "jal", kind = .Call, form = .Reg_Reg, first = e.dst, second = e.src}, true
	case 0x0b:
		if e.odd {
			return decode_jump(e, .Pair)
		}
		return {size = 2, name = "jal", kind = .Call, form = .Pair_Pair, first = e.dst, second = e.src}, true
	case 0x34, 0x35:
		name: cstring = "movxb" if e.opcode == 0x34 else "movzb"
		return {size = 2, name = name, kind = .Move, form = .Reg_Reg, first = e.src, second = e.dst}, !e.odd
	case 0x30:
		return {size = 2, name = "mulsb", kind = .Multiply, form = .Reg_Reg, first = e.src, second = e.dst}, true
	case 0x31:
		return {size = 2, name = "mulsw", kind = .Multiply, form = .Reg_Pair, first = e.src, second = e.dst}, true
	case 0x3f:
		return {size = 2, name = "muluw", kind = .Multiply, form = .Reg_Pair, first = e.src, second = e.dst}, e.word & 0xc == 0
	case 0x32, 0x33:
		value := e.next | u32(e.word >> 4 & 1) << 16 | u32(e.src & 7) << 17 | u32(e.opcode & 1) << 20
		return {size = 4, name = "movd", kind = .Move, form = .Imm21_Pair, first = e.dst, value = value}, e.has_next && !e.odd
	}
	return
}

@(private = "file")
decode_stack :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	i = {size = 2, form = .Number_Reg, first = e.src, value = u32(e.dst & 3) + 1}
	switch e.word >> 7 {
	case 0xd8:
		i.name, i.kind = "push", .Push
	case 0xd9:
		i.name, i.kind = "pop", .Pop
	case 0xda, 0xdb:
		i.name, i.kind = "popret", .Return
	case 0xfc, 0xfd:
		i.name = "loadm" if e.word >> 7 == 0xfc else "storm"
		i.form = .Number
		return i, e.word & 0x1f == 4
	case:
		return
	}
	return i, !e.odd
}

@(private = "file")
decode_system :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	switch e.word {
	case 0x79fe:
		return {size = 2, name = "retx", kind = .Return}, true
	case 0x7dde:
		return {size = 2, name = "di", kind = .Move}, true
	case 0x7dfe:
		return {size = 2, name = "ei", kind = .Move}, true
	case 0x0200:
		return {size = 2, name = "nop", kind = .Nop}, true
	case 0x7ffe:
		return {size = 2, name = "wait", kind = .Trap}, true
	case 0x7fd6:
		return {size = 2, name = "eiwait", kind = .Trap}, true
	}
	if e.word >> 5 == 0x3df {
		return {size = 2, name = "excp", kind = .Trap, form = .Hex, value = u32(e.src)}, true
	}
	return
}

@(private = "file")
decode_memory :: proc "contextless" (e: Encoding) -> (i: Instruction, ok: bool) {
	i = {size = 4, name = "load" if e.word >> 14 == 2 else "stor", suffix = e.suffix, kind = .Move}

	// a store of an immediate
	i.first = e.src
	i.second = e.dst & 9
	switch (e.word >> 8) & 0xde | e.word & 1 {
	case 0x04:
		if e.dst & 6 == 6 {
			i.form = .Imm5_Address
			i.value = e.next | u32(e.dst >> 3) << 17 | u32(e.dst & 1) << 16
			return i, e.has_next
		}
	case 0x05:
		i.form = .Imm5_Memory16 if e.next != 0 else .Imm5_Base
		i.value = e.next
		return i, e.has_next
	case 0x45:
		if e.dst & 6 == 6 {
			i.size = 2
			i.form = .Imm5_Base
			return i, true
		}
	}

	i.first = e.dst
	i.second = e.src
	i.value = e.next | u32(e.word >> 9 & 3) << 16
	switch (e.word >> 11) & 0x1b {
	case 0x12:
		if e.odd {
			i.form = .Memory32_Reg
			return i, e.has_next
		}
	case 0x13:
		i.form = .Address_Reg if e.src == 0xf else .Pair_Memory_Reg
		return i, e.has_next
	case 0x1a:
		i.form = .Reg_Memory32
		return i, e.has_next
	case 0x1b:
		i.form = .Reg_Address if e.src == 0xf else .Reg_Pair_Memory
		return i, e.has_next
	}

	i.size = 2
	i.value = u32(e.word & 1 | (e.word >> 8) & 0x1e)
	switch e.word >> 14 {
	case 2:
		i.form = .Memory16_Reg
		return i, true
	case 3:
		i.form = .Reg_Memory16
		return i, true
	}
	return
}

@(private = "file")
decode :: proc "contextless" (data: []u8) -> (i: Instruction, ok: bool) {
	if len(data) < 2 {
		return
	}
	word := u16(data[0]) | u16(data[1]) << 8
	e := Encoding {
		word   = word,
		opcode = word >> 9,
		low    = (word >> 9) & 0xf,
		dst    = (word >> 5) & 0xf,
		src    = (word >> 1) & 0xf,
		odd    = word & 1 != 0,
		suffix = "w" if word >> 13 & 1 != 0 else "b",
	}
	if len(data) >= 4 {
		e.next = u32(data[2]) | u32(data[3]) << 8
		e.has_next = true
	}

	switch e.low {
	case 0x2:
		i, ok = decode_bit(e)
	case 0x7:
		i, ok = decode_operation(e)
		if !ok {
			i, ok = decode_set_condition(e)
		}
	case 0xa:
		i, ok = decode_compare_branch(e)
	case 0xb:
	case:
		i, ok = decode_operation(e)
	}
	if ok {
		return
	}
	if high := word >> 13; high == 0 || high == 2 {
		i, ok = decode_branch(e)
		if ok {
			return
		}
	}
	i, ok = decode_opcode(e)
	if ok {
		return
	}
	i, ok = decode_stack(e)
	if ok {
		return
	}
	i, ok = decode_system(e)
	if ok {
		return
	}
	return decode_memory(e)
}

@(private = "file")
append_operands :: proc "contextless" (text: ^util.String_Buffer, i: Instruction) {
	append :: util.rz_strbuf_appendf
	first := c.uint(i.first)
	value := c.uint(i.value)
	// The numbers of registers are below 16, those of a special form are not used as such.
	a := REGISTERS[i.first & 0xf]
	a_high := REGISTERS[i.first & 0xf + 1]
	b := REGISTERS[i.second & 0xf]
	b_high := REGISTERS[i.second & 0xf + 1]
	switch i.form {
	case .None:
	case .Imm5_Reg:
		append(text, "$0x%02x,%s", first, b)
	case .Imm16_Reg:
		append(text, "$0x%04x,%s", value, b)
	case .Reg_Imm5:
		append(text, "%s,$0x%02x", b, first)
	case .Reg_Imm16:
		append(text, "%s,$0x%04x", b, value)
	case .Imm5_Address:
		append(text, "$0x%02x,0x%08x", first, value)
	case .Imm5_Memory16:
		append(text, "$0x%02x,0x%04x(%s)", first, value, b)
	case .Imm5_Base:
		append(text, "$0x%02x,0(%s)", first, b)
	case .Memory16_Reg:
		append(text, "0x%04x(%s),%s", value, b, a)
	case .Reg_Memory16:
		append(text, "%s,0x%04x(%s)", a, value, b)
	case .Memory32_Reg:
		append(text, "0x%08x(%s),%s", value, b, a)
	case .Reg_Memory32:
		append(text, "%s,0x%08x(%s)", a, value, b)
	case .Address_Reg:
		append(text, "0x%08x,%s", value, a)
	case .Reg_Address:
		append(text, "%s,0x%08x", a, value)
	case .Pair_Memory_Reg:
		append(text, "0x%08x(%s,%s),%s", value, b_high, b, a)
	case .Reg_Pair_Memory:
		append(text, "%s,0x%08x(%s,%s)", a, value, b_high, b)
	case .Reg_Reg:
		append(text, "%s,%s", a, b)
	case .Reg_Pair:
		append(text, "%s,(%s,%s)", a, b_high, b)
	case .Pair_Pair:
		append(text, "(%s,%s),(%s,%s)", a_high, a, b_high, b)
	case .Reg:
		append(text, "%s", a)
	case .Pair:
		append(text, "(%s,%s)", a_high, a)
	case .Reg_Special:
		append(text, "%s,%s", a, SPECIAL_REGISTERS[i.second])
	case .Special_Reg:
		append(text, "%s,%s", SPECIAL_REGISTERS[i.second], a)
	case .Hex:
		append(text, "0x%x", value)
	case .Number:
		append(text, "$0x%x", value)
	case .Number_Reg:
		append(text, "$0x%x,%s", value, a)
	case .Target16:
		append(text, "0x%04x", value)
	case .Target32:
		append(text, "0x%08x", value)
	case .Reg_Number:
		append(text, "%s,0x%x", a, value)
	case .Pair_Address:
		append(text, "(%s,%s),0x%08x", a_high, a, value)
	case .Imm21_Pair:
		append(text, "$0x%08x,(%s,%s)", value, a_high, a)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	i, ok := decode(data[:max(length, 0)])
	if !ok {
		util.rz_strbuf_set(&op.buf_asm, "invalid")
		op.size = -1
		return -1
	}
	util.rz_strbuf_set(&op.buf_asm, i.name)
	if i.suffix != nil {
		util.rz_strbuf_append(&op.buf_asm, i.suffix)
	}
	util.rz_strbuf_append(&op.buf_asm, " ")
	append_operands(&op.buf_asm, i)
	op.size = i.size
	return i.size
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	i, ok := decode(data[:max(length, 0)])
	if !ok {
		op.size = -1
		return -1
	}
	op.size = i.size
	op.addr = address
	#partial switch i.kind {
	case .Set_Condition:
		return i.size
	case .Branch, .Jump:
		if i.target != 0 {
			op.jump = address + u64(i64(i.target))
			op.fail = address + 2
		}
	case .Call:
		op.fail = address + u64(i.size)
	}
	op.type = OPERATION_TYPES[i.kind]
	return i.size
}

@(export)
rz_asm_plugin_cr16: Asm_Plugin = {
	name        = "cr16",
	license     = "LGPL3",
	desc        = "CompactRISC CR16 disassembler",
	arch        = "cr16",
	bits        = 16,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_cr16: Analysis_Plugin = {
	name    = "cr16",
	desc    = "CR16 code analysis plugin",
	license = "LGPL3",
	arch    = "cr16",
	bits    = 16,
	op      = analyze,
}
