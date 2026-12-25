// SPDX-FileCopyrightText: 2012-2018 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2012-2018 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the EFI bytecode. An instruction is a byte with an opcode of 6
// bits and two flags, a byte with two registers, and up to two extensions, which
// are immediates or indexes.
package rz_arch

import "core:c"
import util "rz:util/odin"

@(private = "file")
Layout :: enum u8 {
	Invalid,
	Break,
	Jump,
	Jump8,
	Call,
	Return,
	Compare,
	Arithmetic,
	Move,
	Load_Special,
	Store_Special,
	Stack,
	Compare_Immediate,
	Move_Immediate,
	Move_Index,
	Move_Relative,
}

@(private = "file")
Opcode :: struct {
	name:        cstring,
	suffix:      cstring, // behind the width of the operation
	layout:      Layout,
	index_width: u8, // in bytes, of Move
	type:        c.uint,
}

@(rodata, private = "file")
OPCODES := [64]Opcode {
	0x00 = {name = "break", layout = .Break, type = OP_TYPE_SWI},
	0x01 = {name = "jmp", layout = .Jump},
	0x02 = {name = "jmp8", layout = .Jump8},
	0x03 = {name = "call", layout = .Call},
	0x04 = {name = "ret", layout = .Return, type = OP_TYPE_RET},
	0x05 = {name = "cmp", suffix = "eq", layout = .Compare, type = OP_TYPE_CMP},
	0x06 = {name = "cmp", suffix = "lte", layout = .Compare, type = OP_TYPE_CMP},
	0x07 = {name = "cmp", suffix = "gte", layout = .Compare, type = OP_TYPE_CMP},
	0x08 = {name = "cmp", suffix = "ulte", layout = .Compare, type = OP_TYPE_CMP},
	0x09 = {name = "cmp", suffix = "ugte", layout = .Compare, type = OP_TYPE_CMP},
	0x0a = {name = "not", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x0b = {name = "neg", layout = .Arithmetic, type = OP_TYPE_SUB},
	0x0c = {name = "add", layout = .Arithmetic, type = OP_TYPE_ADD},
	0x0d = {name = "sub", layout = .Arithmetic, type = OP_TYPE_SUB},
	0x0e = {name = "mul", layout = .Arithmetic, type = OP_TYPE_MUL},
	0x0f = {name = "mulu", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x10 = {name = "div", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x11 = {name = "divu", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x12 = {name = "mod", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x13 = {name = "modu", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x14 = {name = "and", layout = .Arithmetic, type = OP_TYPE_AND},
	0x15 = {name = "or", layout = .Arithmetic, type = OP_TYPE_OR},
	0x16 = {name = "xor", layout = .Arithmetic, type = OP_TYPE_XOR},
	0x17 = {name = "shl", layout = .Arithmetic, type = OP_TYPE_SHL},
	0x18 = {name = "shr", layout = .Arithmetic, type = OP_TYPE_SHR},
	0x19 = {name = "ashr", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x1a = {name = "extndb", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x1b = {name = "extndw", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x1c = {name = "extndd", layout = .Arithmetic, type = OP_TYPE_UNK},
	0x1d = {name = "movbw", layout = .Move, index_width = 2, type = OP_TYPE_MOV},
	0x1e = {name = "movww", layout = .Move, index_width = 2, type = OP_TYPE_MOV},
	0x1f = {name = "movdw", layout = .Move, index_width = 2, type = OP_TYPE_MOV},
	0x20 = {name = "movqw", layout = .Move, index_width = 2, type = OP_TYPE_MOV},
	0x21 = {name = "movbd", layout = .Move, index_width = 4, type = OP_TYPE_MOV},
	0x22 = {name = "movwd", layout = .Move, index_width = 4, type = OP_TYPE_MOV},
	0x23 = {name = "movdd", layout = .Move, index_width = 4, type = OP_TYPE_MOV},
	0x24 = {name = "movqd", layout = .Move, index_width = 4, type = OP_TYPE_MOV},
	0x25 = {name = "movsnw", layout = .Move, index_width = 2, type = OP_TYPE_MOV},
	0x26 = {name = "movsnd", layout = .Move, index_width = 4, type = OP_TYPE_MOV},
	0x28 = {name = "movqq", layout = .Move, index_width = 8, type = OP_TYPE_MOV},
	0x29 = {name = "loadsp", layout = .Load_Special, type = OP_TYPE_UNK},
	0x2a = {name = "storesp", layout = .Store_Special, type = OP_TYPE_UNK},
	0x2b = {name = "push", layout = .Stack, type = OP_TYPE_PUSH},
	0x2c = {name = "pop", layout = .Stack, type = OP_TYPE_POP},
	0x2d = {name = "cmpi", suffix = "eq", layout = .Compare_Immediate, type = OP_TYPE_CMP},
	0x2e = {name = "cmpi", suffix = "lte", layout = .Compare_Immediate, type = OP_TYPE_CMP},
	0x2f = {name = "cmpi", suffix = "gte", layout = .Compare_Immediate, type = OP_TYPE_CMP},
	0x30 = {name = "cmpi", suffix = "ulte", layout = .Compare_Immediate, type = OP_TYPE_CMP},
	0x31 = {name = "cmpi", suffix = "ugte", layout = .Compare_Immediate, type = OP_TYPE_CMP},
	0x32 = {name = "movnw", layout = .Move, index_width = 2, type = OP_TYPE_MOV},
	0x33 = {name = "movnd", layout = .Move, index_width = 4, type = OP_TYPE_MOV},
	0x35 = {name = "pushn", layout = .Stack, type = OP_TYPE_UNK},
	0x36 = {name = "popn", layout = .Stack, type = OP_TYPE_UNK},
	0x37 = {name = "movi", layout = .Move_Immediate, type = OP_TYPE_MOV},
	0x38 = {name = "movin", layout = .Move_Index, type = OP_TYPE_MOV},
	0x39 = {name = "movrel", layout = .Move_Relative, type = OP_TYPE_MOV},
}

@(rodata, private = "file")
SPECIAL_REGISTERS := [8]cstring {
	"FLAGS",
	"IP",
	"DR_RESERVED1",
	"DR_RESERVED2",
	"DR_RESERVED3",
	"DR_RESERVED4",
	"DR_RESERVED5",
	"DR_RESERVED6",
}

// By the two highest bits of the first byte of the moves of an immediate.
@(rodata, private = "file")
WIDTH_NAMES := [4]cstring{"", "w", "d", "q"}

// The width of the destination of movi.
@(rodata, private = "file")
MOVE_NAMES := [4]cstring{"b", "w", "d", "q"}

// A number of natural units, whose size is the one of a pointer, and of bytes.
@(private = "file")
Index :: struct {
	natural:  u64,
	constant: u64,
	negative: bool,
}

@(private = "file")
Extension :: union {
	u64,
	Index,
}

@(private = "file")
Instruction :: struct {
	using opcode: ^Opcode,
	size:         int,
	flags:        u8, // the first byte
	operands:     u8, // the second byte
	extensions:   [2]Extension,
}

@(private = "file")
bit :: #force_inline proc "contextless" (value: u8, index: uint) -> bool {
	return value >> index & 1 != 0
}

// The highest bit is the sign, and the 3 bits below it are the width of the
// natural units, in steps of an eighth of the width of the index.
@(private = "file")
decode_index :: proc "contextless" (value: u64, width: int) -> Index {
	bits := uint(width) * 8
	field := bits - 4
	natural := min(uint(value >> field & 7) * uint(width), field)
	units := value & (1 << field - 1)
	return {
		natural = units & (1 << natural - 1),
		constant = units >> natural,
		negative = value >> (bits - 1) != 0,
	}
}

// Append an extension of the given width in bytes.
@(private = "file")
take :: proc "contextless" (i: ^Instruction, data: []u8, slot, width: int, is_index: bool) -> bool {
	if len(data) < i.size + width {
		return false
	}
	value: u64
	for byte, position in data[i.size:][:width] {
		value |= u64(byte) << (uint(position) * 8)
	}
	i.size += width
	if is_index {
		i.extensions[slot] = decode_index(value, width)
	} else {
		i.extensions[slot] = value
	}
	return true
}

@(private = "file")
decode :: proc "contextless" (data: []u8) -> (i: Instruction, ok: bool) {
	if len(data) < 2 {
		return
	}
	i = {opcode = &OPCODES[data[0] & 0x3f], size = 2, flags = data[0], operands = data[1]}
	switch i.layout {
	case .Invalid:
		return
	case .Break, .Jump8, .Return, .Load_Special, .Store_Special:
	case .Jump, .Call:
		if bit(i.flags, 6) {
			take(&i, data, 0, 8, false) or_return
		} else if bit(i.flags, 7) {
			take(&i, data, 0, 4, bit(i.operands, 3)) or_return
		}
	case .Compare, .Arithmetic:
		if bit(i.flags, 7) {
			take(&i, data, 0, 2, bit(i.operands, 7)) or_return
		}
	case .Stack:
		if bit(i.flags, 7) {
			take(&i, data, 0, 2, bit(i.operands, 3)) or_return
		}
	case .Move:
		if bit(i.flags, 7) {
			take(&i, data, 0, int(i.index_width), true) or_return
		}
		if bit(i.flags, 6) {
			take(&i, data, 1, int(i.index_width), true) or_return
		}
	case .Compare_Immediate:
		if bit(i.operands, 4) {
			take(&i, data, 0, 2, true) or_return
		}
		take(&i, data, 1, 4 if bit(i.flags, 7) else 2, false) or_return
	case .Move_Immediate, .Move_Index, .Move_Relative:
		width := i.flags >> 6
		if width == 0 {
			return
		}
		if bit(i.operands, 6) {
			take(&i, data, 0, 2, true) or_return
		}
		take(&i, data, 1, 1 << width, i.layout == .Move_Index) or_return
	}
	return i, true
}

@(private = "file")
append_index :: proc "contextless" (text: ^util.String_Buffer, lead: cstring, index: Index) {
	sign: cstring = "-" if index.negative else "+"
	util.rz_strbuf_appendf(
		text,
		"%s(%s%llu, %s%llu)",
		lead,
		sign,
		c.ulonglong(index.natural),
		sign,
		c.ulonglong(index.constant),
	)
}

// Append an operand of 4 bits: a register, or the memory it points to.
@(private = "file")
append_operand :: proc "contextless" (text: ^util.String_Buffer, operand: u8) {
	util.rz_strbuf_appendf(text, "%sr%u", cstring("@" if bit(operand, 3) else ""), c.uint(operand & 7))
}

@(private = "file")
append_operands :: proc "contextless" (text: ^util.String_Buffer, i: Instruction) {
	append :: util.rz_strbuf_appendf
	first := i.operands & 0xf
	second := i.operands >> 4
	index, has_index := i.extensions[0].(Index)
	value, has_value := i.extensions[0].(u64)
	number, _ := i.extensions[1].(u64)

	switch i.layout {
	case .Invalid, .Return:
	case .Break:
		append(text, " %d", c.int(i.operands))
	case .Jump8:
		append(text, " 0x%x", c.uint(i.operands))
	case .Jump:
		if bit(i.flags, 6) {
			append(text, " 0x%llx", c.ulonglong(value))
			return
		}
		has_register := first & 7 != 0
		if has_register || has_value || has_index {
			util.rz_strbuf_append(text, " ")
		}
		if has_register {
			append_operand(text, first)
			util.rz_strbuf_append(text, " ")
		}
		if has_index {
			append_index(text, "", index)
		} else if has_value {
			append(text, "0x%llx", c.ulonglong(value))
		}
	case .Call:
		util.rz_strbuf_append(text, " ")
		if bit(i.flags, 6) {
			append(text, "0x%llx", c.ulonglong(value))
			return
		}
		append_operand(text, first)
		if has_index {
			append_index(text, "", index)
		} else if has_value {
			append(text, "(0x%llx)", c.ulonglong(value))
		}
	case .Compare:
		append(text, " r%d, %sr%d", c.int(first & 7), cstring("@" if has_index else ""), c.int(second & 7))
		if has_index {
			append_index(text, " ", index)
		} else if has_value {
			append(text, " %llu", c.ulonglong(value))
		}
	case .Arithmetic:
		util.rz_strbuf_append(text, " ")
		append_operand(text, first)
		util.rz_strbuf_append(text, ", ")
		append_operand(text, second)
		if has_index {
			append_index(text, " ", index)
		} else if has_value {
			append(text, "(%llu)", c.ulonglong(value))
		}
	case .Move:
		util.rz_strbuf_append(text, " ")
		append_operand(text, first)
		if has_index {
			append_index(text, "", index)
		}
		util.rz_strbuf_append(text, ", ")
		append_operand(text, second)
		if target, has_target := i.extensions[1].(Index); has_target {
			append_index(text, "", target)
		}
	case .Load_Special:
		append(text, " %s, r%u", SPECIAL_REGISTERS[first & 7], c.uint(second & 7))
	case .Store_Special:
		special := second & 7
		append(
			text,
			" r%u, %s",
			c.uint(first & 7),
			SPECIAL_REGISTERS[special] if special < 2 else "RESERVED_DEDICATED_REG",
		)
	case .Stack:
		util.rz_strbuf_append(text, " ")
		append_operand(text, first)
		if has_index {
			append_index(text, " ", index)
		} else if has_value {
			append(text, " %llu", c.ulonglong(value))
		}
	case .Compare_Immediate, .Move_Immediate, .Move_Index, .Move_Relative:
		util.rz_strbuf_append(text, " ")
		append_operand(text, first)
		if has_index {
			append_index(text, " " if i.layout == .Compare_Immediate else "", index)
		}
		util.rz_strbuf_append(text, ", ")
		if source, is_index := i.extensions[1].(Index); is_index {
			append_index(text, "", source)
		} else if i.layout == .Move_Relative {
			append(text, "0x%0*llx", c.int(2) << (i.flags >> 6), c.ulonglong(number))
		} else {
			append(text, "%llu", c.ulonglong(number))
		}
	}
}

@(private = "file")
append_name :: proc "contextless" (text: ^util.String_Buffer, i: Instruction) {
	append :: util.rz_strbuf_appendf
	bits: c.int = 64 if bit(i.flags, 6) else 32
	#partial switch i.layout {
	case .Jump:
		condition: cstring = ""
		if bit(i.operands, 7) {
			condition = "cs" if bit(i.operands, 6) else "cc"
		}
		append(text, "%s%d%s", i.name, bits, condition)
	case .Jump8:
		condition: cstring = ""
		if bit(i.flags, 7) {
			condition = "cs" if bit(i.flags, 6) else "cc"
		}
		append(text, "%s%s", i.name, condition)
	case .Call:
		append(
			text,
			"%s%d%s%s",
			i.name,
			bits,
			cstring("ex" if bit(i.operands, 5) else ""),
			cstring("" if bit(i.operands, 4) else "a"),
		)
	case .Compare:
		append(text, "%s%d%s", i.name, bits, i.suffix)
	case .Arithmetic, .Stack:
		append(text, "%s%d", i.name, bits)
	case .Compare_Immediate:
		append(text, "%s%d%s%s", i.name, bits, cstring("d" if bit(i.flags, 7) else "w"), i.suffix)
	case .Move_Immediate:
		append(text, "%s%s%s", i.name, MOVE_NAMES[i.operands >> 4 & 3], WIDTH_NAMES[i.flags >> 6])
	case .Move_Index, .Move_Relative:
		append(text, "%s%s", i.name, WIDTH_NAMES[i.flags >> 6])
	case:
		util.rz_strbuf_append(text, i.name)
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
	util.rz_strbuf_set(&op.buf_asm, "")
	append_name(&op.buf_asm, i)
	append_operands(&op.buf_asm, i)
	op.size = c.int(i.size)
	return op.size
}

// The target of a jump or call, if it only depends on the immediate.
@(private = "file")
immediate_target :: proc "contextless" (i: Instruction, address: u64) -> (target: u64, ok: bool) {
	target = i.extensions[0].(u64) or_return
	if !bit(i.flags, 6) {
		if i.operands & 7 != 0 {
			return 0, false
		}
		target = u64(i64(i32(target)))
	}
	if bit(i.operands, 4) {
		target += address + u64(i.size)
	}
	return target, true
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	if op == nil {
		return 2
	}
	op.addr = address
	i, ok := decode(data[:max(length, 0)])
	if !ok {
		op.size = -1
		return -1
	}
	op.size = c.int(i.size)
	op.type = i.type
	#partial switch i.layout {
	case .Jump8:
		op.jump = address + 2 + u64(i64(i8(i.operands)) * 2)
		op.fail = address + 2
		op.type = OP_TYPE_CJMP if bit(i.flags, 7) else OP_TYPE_JMP
	case .Jump:
		op.fail = address + u64(i.size)
		if target, is_known := immediate_target(i, address); is_known {
			op.jump = target
			op.type = OP_TYPE_CJMP if bit(i.operands, 7) else OP_TYPE_JMP
		} else {
			op.type = OP_TYPE_UCJMP if bit(i.operands, 7) else OP_TYPE_UJMP
		}
	case .Call:
		op.fail = address + u64(i.size)
		if target, is_known := immediate_target(i, address); is_known {
			op.jump = target
			op.type = OP_TYPE_CALL
		} else {
			op.type = OP_TYPE_UCALL
		}
	}
	return op.size
}

@(export)
rz_asm_plugin_ebc: Asm_Plugin = {
	name        = "ebc",
	license     = "LGPL3",
	desc        = "EFI bytecode disassembler",
	author      = "Fedor Sakharov",
	arch        = "ebc",
	bits        = 32 | 64,
	endian      = SYSTEM_ENDIAN_LITTLE,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_ebc: Analysis_Plugin = {
	name    = "ebc",
	desc    = "EBC code analysis plugin",
	license = "LGPL3",
	arch    = "ebc",
	bits    = 64,
	op      = analyze,
}
