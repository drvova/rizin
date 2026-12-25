// SPDX-FileCopyrightText: 2022 wingdeans <wingdeans@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The plugin for the Common Intermediate Language of .NET. The names of the
// instructions and their operands are from opcode.def of the .NET Foundation
// (MIT license).
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
Operand :: enum u8 {
	None,
	Byte,
	Word,
	Dword,
	Qword,
	Float,
	Double,
	// The token of a method
	Method,
	// The distance to the next instruction, in 4 bytes or one
	Target,
	Short_Target,
	// The number of targets and the targets, which are not printed
	Switch,
}

@(private = "file")
Instruction :: struct {
	// nil if the opcode is unknown
	mnemonic: cstring,
	operand:  Operand,
	type:     u32,
}

// The first byte of the opcodes in DOUBLE_BYTE_INSTRUCTIONS
@(private = "file")
DOUBLE_BYTE :: 0xfe

@(rodata, private = "file")
SINGLE_BYTE_INSTRUCTIONS := [256]Instruction {
	0x00 = {"nop", .None, OP_TYPE_NOP},
	0x01 = {"break", .None, OP_TYPE_TRAP},
	0x02 = {"ldarg.0", .None, OP_TYPE_LOAD},
	0x03 = {"ldarg.1", .None, OP_TYPE_LOAD},
	0x04 = {"ldarg.2", .None, OP_TYPE_LOAD},
	0x05 = {"ldarg.3", .None, OP_TYPE_LOAD},
	0x06 = {"ldloc.0", .None, OP_TYPE_LOAD},
	0x07 = {"ldloc.1", .None, OP_TYPE_LOAD},
	0x08 = {"ldloc.2", .None, OP_TYPE_LOAD},
	0x09 = {"ldloc.3", .None, OP_TYPE_LOAD},
	0x0a = {"stloc.0", .None, OP_TYPE_STORE},
	0x0b = {"stloc.1", .None, OP_TYPE_STORE},
	0x0c = {"stloc.2", .None, OP_TYPE_STORE},
	0x0d = {"stloc.3", .None, OP_TYPE_STORE},
	0x0e = {"ldarg.s", .Byte, OP_TYPE_LOAD},
	0x0f = {"ldarga.s", .Byte, OP_TYPE_LOAD},
	0x10 = {"starg.s", .Byte, OP_TYPE_STORE},
	0x11 = {"ldloc.s", .Byte, OP_TYPE_LOAD},
	0x12 = {"ldloca.s", .Byte, OP_TYPE_LOAD},
	0x13 = {"stloc.s", .Byte, OP_TYPE_STORE},
	0x14 = {"ldnull", .None, OP_TYPE_LOAD},
	0x15 = {"ldc.i4.m1", .None, OP_TYPE_LOAD},
	0x16 = {"ldc.i4.0", .None, OP_TYPE_LOAD},
	0x17 = {"ldc.i4.1", .None, OP_TYPE_LOAD},
	0x18 = {"ldc.i4.2", .None, OP_TYPE_LOAD},
	0x19 = {"ldc.i4.3", .None, OP_TYPE_LOAD},
	0x1a = {"ldc.i4.4", .None, OP_TYPE_LOAD},
	0x1b = {"ldc.i4.5", .None, OP_TYPE_LOAD},
	0x1c = {"ldc.i4.6", .None, OP_TYPE_LOAD},
	0x1d = {"ldc.i4.7", .None, OP_TYPE_LOAD},
	0x1e = {"ldc.i4.8", .None, OP_TYPE_LOAD},
	0x1f = {"ldc.i4.s", .Byte, OP_TYPE_LOAD},
	0x20 = {"ldc.i4", .Dword, OP_TYPE_LOAD},
	0x21 = {"ldc.i8", .Qword, OP_TYPE_LOAD},
	0x22 = {"ldc.r4", .Float, OP_TYPE_LOAD},
	0x23 = {"ldc.r8", .Double, OP_TYPE_LOAD},
	0x24 = {"unused", .None, OP_TYPE_NULL},
	0x25 = {"dup", .None, OP_TYPE_NULL},
	0x26 = {"pop", .None, OP_TYPE_NULL},
	0x27 = {"jmp", .Method, OP_TYPE_JMP},
	0x28 = {"call", .Method, OP_TYPE_CALL},
	0x29 = {"calli", .Dword, OP_TYPE_CALL},
	0x2a = {"ret", .None, OP_TYPE_RET},
	0x2b = {"br.s", .Short_Target, OP_TYPE_JMP},
	0x2c = {"brfalse.s", .Short_Target, OP_TYPE_CJMP},
	0x2d = {"brtrue.s", .Short_Target, OP_TYPE_CJMP},
	0x2e = {"beq.s", .Short_Target, OP_TYPE_CJMP},
	0x2f = {"bge.s", .Short_Target, OP_TYPE_CJMP},
	0x30 = {"bgt.s", .Short_Target, OP_TYPE_CJMP},
	0x31 = {"ble.s", .Short_Target, OP_TYPE_CJMP},
	0x32 = {"blt.s", .Short_Target, OP_TYPE_CJMP},
	0x33 = {"bne.un.s", .Short_Target, OP_TYPE_CJMP},
	0x34 = {"bge.un.s", .Short_Target, OP_TYPE_CJMP},
	0x35 = {"bgt.un.s", .Short_Target, OP_TYPE_CJMP},
	0x36 = {"ble.un.s", .Short_Target, OP_TYPE_CJMP},
	0x37 = {"blt.un.s", .Short_Target, OP_TYPE_CJMP},
	0x38 = {"br", .Target, OP_TYPE_JMP},
	0x39 = {"brfalse", .Target, OP_TYPE_CJMP},
	0x3a = {"brtrue", .Target, OP_TYPE_CJMP},
	0x3b = {"beq", .Target, OP_TYPE_CJMP},
	0x3c = {"bge", .Target, OP_TYPE_CJMP},
	0x3d = {"bgt", .Target, OP_TYPE_CJMP},
	0x3e = {"ble", .Target, OP_TYPE_CJMP},
	0x3f = {"blt", .Target, OP_TYPE_CJMP},
	0x40 = {"bne.un", .Target, OP_TYPE_CJMP},
	0x41 = {"bge.un", .Target, OP_TYPE_CJMP},
	0x42 = {"bgt.un", .Target, OP_TYPE_CJMP},
	0x43 = {"ble.un", .Target, OP_TYPE_CJMP},
	0x44 = {"blt.un", .Target, OP_TYPE_CJMP},
	0x45 = {"switch", .Switch, OP_TYPE_SWITCH},
	0x46 = {"ldind.i1", .None, OP_TYPE_LOAD},
	0x47 = {"ldind.u1", .None, OP_TYPE_LOAD},
	0x48 = {"ldind.i2", .None, OP_TYPE_LOAD},
	0x49 = {"ldind.u2", .None, OP_TYPE_LOAD},
	0x4a = {"ldind.i4", .None, OP_TYPE_LOAD},
	0x4b = {"ldind.u4", .None, OP_TYPE_LOAD},
	0x4c = {"ldind.i8", .None, OP_TYPE_LOAD},
	0x4d = {"ldind.i", .None, OP_TYPE_LOAD},
	0x4e = {"ldind.r4", .None, OP_TYPE_LOAD},
	0x4f = {"ldind.r8", .None, OP_TYPE_LOAD},
	0x50 = {"ldind.ref", .None, OP_TYPE_LOAD},
	0x51 = {"stind.ref", .None, OP_TYPE_STORE},
	0x52 = {"stind.i1", .None, OP_TYPE_STORE},
	0x53 = {"stind.i2", .None, OP_TYPE_STORE},
	0x54 = {"stind.i4", .None, OP_TYPE_STORE},
	0x55 = {"stind.i8", .None, OP_TYPE_STORE},
	0x56 = {"stind.r4", .None, OP_TYPE_STORE},
	0x57 = {"stind.r8", .None, OP_TYPE_STORE},
	0x58 = {"add", .None, OP_TYPE_ADD},
	0x59 = {"sub", .None, OP_TYPE_SUB},
	0x5a = {"mul", .None, OP_TYPE_MUL},
	0x5b = {"div", .None, OP_TYPE_DIV},
	0x5c = {"div.un", .None, OP_TYPE_DIV},
	0x5d = {"rem", .None, OP_TYPE_MOD},
	0x5e = {"rem.un", .None, OP_TYPE_MOD},
	0x5f = {"and", .None, OP_TYPE_AND},
	0x60 = {"or", .None, OP_TYPE_OR},
	0x61 = {"xor", .None, OP_TYPE_XOR},
	0x62 = {"shl", .None, OP_TYPE_SHL},
	0x63 = {"shr", .None, OP_TYPE_SAR},
	0x64 = {"shr.un", .None, OP_TYPE_SHR},
	0x65 = {"neg", .None, OP_TYPE_NOT},
	0x66 = {"not", .None, OP_TYPE_NOT},
	0x67 = {"conv.i1", .None, OP_TYPE_CAST},
	0x68 = {"conv.i2", .None, OP_TYPE_CAST},
	0x69 = {"conv.i4", .None, OP_TYPE_CAST},
	0x6a = {"conv.i8", .None, OP_TYPE_CAST},
	0x6b = {"conv.r4", .None, OP_TYPE_CAST},
	0x6c = {"conv.r8", .None, OP_TYPE_CAST},
	0x6d = {"conv.u4", .None, OP_TYPE_CAST},
	0x6e = {"conv.u8", .None, OP_TYPE_CAST},
	0x6f = {"callvirt", .Method, OP_TYPE_CALL},
	0x70 = {"cpobj", .Dword, OP_TYPE_NULL},
	0x71 = {"ldobj", .Dword, OP_TYPE_LOAD},
	0x72 = {"ldstr", .Dword, OP_TYPE_LOAD},
	0x73 = {"newobj", .Method, OP_TYPE_CALL},
	0x74 = {"castclass", .Dword, OP_TYPE_NULL},
	0x75 = {"isinst", .Dword, OP_TYPE_NULL},
	0x76 = {"conv.r.un", .None, OP_TYPE_CAST},
	0x77 = {"unused", .None, OP_TYPE_NULL},
	0x78 = {"unused", .None, OP_TYPE_NULL},
	0x79 = {"unbox", .Dword, OP_TYPE_NULL},
	0x7a = {"throw", .None, OP_TYPE_TRAP},
	0x7b = {"ldfld", .Dword, OP_TYPE_LOAD},
	0x7c = {"ldflda", .Dword, OP_TYPE_LOAD},
	0x7d = {"stfld", .Dword, OP_TYPE_STORE},
	0x7e = {"ldsfld", .Dword, OP_TYPE_LOAD},
	0x7f = {"ldsflda", .Dword, OP_TYPE_LOAD},
	0x80 = {"stsfld", .Dword, OP_TYPE_STORE},
	0x81 = {"stobj", .Dword, OP_TYPE_STORE},
	0x82 = {"conv.ovf.i1.un", .None, OP_TYPE_CAST},
	0x83 = {"conv.ovf.i2.un", .None, OP_TYPE_CAST},
	0x84 = {"conv.ovf.i4.un", .None, OP_TYPE_CAST},
	0x85 = {"conv.ovf.i8.un", .None, OP_TYPE_CAST},
	0x86 = {"conv.ovf.u1.un", .None, OP_TYPE_CAST},
	0x87 = {"conv.ovf.u2.un", .None, OP_TYPE_CAST},
	0x88 = {"conv.ovf.u4.un", .None, OP_TYPE_CAST},
	0x89 = {"conv.ovf.u8.un", .None, OP_TYPE_CAST},
	0x8a = {"conv.ovf.i.un", .None, OP_TYPE_CAST},
	0x8b = {"conv.ovf.u.un", .None, OP_TYPE_CAST},
	0x8c = {"box", .Dword, OP_TYPE_NULL},
	0x8d = {"newarr", .Dword, OP_TYPE_NULL},
	0x8e = {"ldlen", .None, OP_TYPE_LOAD},
	0x8f = {"ldelema", .Dword, OP_TYPE_LOAD},
	0x90 = {"ldelem.i1", .None, OP_TYPE_LOAD},
	0x91 = {"ldelem.u1", .None, OP_TYPE_LOAD},
	0x92 = {"ldelem.i2", .None, OP_TYPE_LOAD},
	0x93 = {"ldelem.u2", .None, OP_TYPE_LOAD},
	0x94 = {"ldelem.i4", .None, OP_TYPE_LOAD},
	0x95 = {"ldelem.u4", .None, OP_TYPE_LOAD},
	0x96 = {"ldelem.i8", .None, OP_TYPE_LOAD},
	0x97 = {"ldelem.i", .None, OP_TYPE_LOAD},
	0x98 = {"ldelem.r4", .None, OP_TYPE_LOAD},
	0x99 = {"ldelem.r8", .None, OP_TYPE_LOAD},
	0x9a = {"ldelem.ref", .None, OP_TYPE_LOAD},
	0x9b = {"stelem.i", .None, OP_TYPE_STORE},
	0x9c = {"stelem.i1", .None, OP_TYPE_STORE},
	0x9d = {"stelem.i2", .None, OP_TYPE_STORE},
	0x9e = {"stelem.i4", .None, OP_TYPE_STORE},
	0x9f = {"stelem.i8", .None, OP_TYPE_STORE},
	0xa0 = {"stelem.r4", .None, OP_TYPE_STORE},
	0xa1 = {"stelem.r8", .None, OP_TYPE_STORE},
	0xa2 = {"stelem.ref", .None, OP_TYPE_STORE},
	0xa3 = {"ldelem", .Dword, OP_TYPE_LOAD},
	0xa4 = {"stelem", .Dword, OP_TYPE_STORE},
	0xa5 = {"unbox.any", .Dword, OP_TYPE_NULL},
	0xa6 = {"unused", .None, OP_TYPE_NULL},
	0xa7 = {"unused", .None, OP_TYPE_NULL},
	0xa8 = {"unused", .None, OP_TYPE_NULL},
	0xa9 = {"unused", .None, OP_TYPE_NULL},
	0xaa = {"unused", .None, OP_TYPE_NULL},
	0xab = {"unused", .None, OP_TYPE_NULL},
	0xac = {"unused", .None, OP_TYPE_NULL},
	0xad = {"unused", .None, OP_TYPE_NULL},
	0xae = {"unused", .None, OP_TYPE_NULL},
	0xaf = {"unused", .None, OP_TYPE_NULL},
	0xb0 = {"unused", .None, OP_TYPE_NULL},
	0xb1 = {"unused", .None, OP_TYPE_NULL},
	0xb2 = {"unused", .None, OP_TYPE_NULL},
	0xb3 = {"conv.ovf.i1", .None, OP_TYPE_CAST},
	0xb4 = {"conv.ovf.u1", .None, OP_TYPE_CAST},
	0xb5 = {"conv.ovf.i2", .None, OP_TYPE_CAST},
	0xb6 = {"conv.ovf.u2", .None, OP_TYPE_CAST},
	0xb7 = {"conv.ovf.i4", .None, OP_TYPE_CAST},
	0xb8 = {"conv.ovf.u4", .None, OP_TYPE_CAST},
	0xb9 = {"conv.ovf.i8", .None, OP_TYPE_CAST},
	0xba = {"conv.ovf.u8", .None, OP_TYPE_CAST},
	0xbb = {"unused", .None, OP_TYPE_NULL},
	0xbc = {"unused", .None, OP_TYPE_NULL},
	0xbd = {"unused", .None, OP_TYPE_NULL},
	0xbe = {"unused", .None, OP_TYPE_NULL},
	0xbf = {"unused", .None, OP_TYPE_NULL},
	0xc0 = {"unused", .None, OP_TYPE_NULL},
	0xc1 = {"unused", .None, OP_TYPE_NULL},
	0xc2 = {"refanyval", .Dword, OP_TYPE_NULL},
	0xc3 = {"ckfinite", .None, OP_TYPE_NULL},
	0xc4 = {"unused", .None, OP_TYPE_NULL},
	0xc5 = {"unused", .None, OP_TYPE_NULL},
	0xc6 = {"mkrefany", .Dword, OP_TYPE_NULL},
	0xc7 = {"unused", .None, OP_TYPE_NULL},
	0xc8 = {"unused", .None, OP_TYPE_NULL},
	0xc9 = {"unused", .None, OP_TYPE_NULL},
	0xca = {"unused", .None, OP_TYPE_NULL},
	0xcb = {"unused", .None, OP_TYPE_NULL},
	0xcc = {"unused", .None, OP_TYPE_NULL},
	0xcd = {"unused", .None, OP_TYPE_NULL},
	0xce = {"unused", .None, OP_TYPE_NULL},
	0xcf = {"unused", .None, OP_TYPE_NULL},
	0xd0 = {"ldtoken", .Dword, OP_TYPE_LOAD},
	0xd1 = {"conv.u2", .None, OP_TYPE_CAST},
	0xd2 = {"conv.u1", .None, OP_TYPE_CAST},
	0xd3 = {"conv.i", .None, OP_TYPE_CAST},
	0xd4 = {"conv.ovf.i", .None, OP_TYPE_CAST},
	0xd5 = {"conv.ovf.u", .None, OP_TYPE_CAST},
	0xd6 = {"add.ovf", .None, OP_TYPE_ADD},
	0xd7 = {"add.ovf.un", .None, OP_TYPE_ADD},
	0xd8 = {"mul.ovf", .None, OP_TYPE_MUL},
	0xd9 = {"mul.ovf.un", .None, OP_TYPE_MUL},
	0xda = {"sub.ovf", .None, OP_TYPE_SUB},
	0xdb = {"sub.ovf.un", .None, OP_TYPE_SUB},
	0xdc = {"endfinally", .None, OP_TYPE_RET},
	0xdd = {"leave", .Target, OP_TYPE_JMP},
	0xde = {"leave.s", .Short_Target, OP_TYPE_JMP},
	0xdf = {"stind.i", .None, OP_TYPE_STORE},
	0xe0 = {"conv.u", .None, OP_TYPE_CAST},
	0xe1 = {"unused", .None, OP_TYPE_NULL},
	0xe2 = {"unused", .None, OP_TYPE_NULL},
	0xe3 = {"unused", .None, OP_TYPE_NULL},
	0xe4 = {"unused", .None, OP_TYPE_NULL},
	0xe5 = {"unused", .None, OP_TYPE_NULL},
	0xe6 = {"unused", .None, OP_TYPE_NULL},
	0xe7 = {"unused", .None, OP_TYPE_NULL},
	0xe8 = {"unused", .None, OP_TYPE_NULL},
	0xe9 = {"unused", .None, OP_TYPE_NULL},
	0xea = {"unused", .None, OP_TYPE_NULL},
	0xeb = {"unused", .None, OP_TYPE_NULL},
	0xec = {"unused", .None, OP_TYPE_NULL},
	0xed = {"unused", .None, OP_TYPE_NULL},
	0xee = {"unused", .None, OP_TYPE_NULL},
	0xef = {"unused", .None, OP_TYPE_NULL},
	0xf0 = {"unused", .None, OP_TYPE_NULL},
	0xf1 = {"unused", .None, OP_TYPE_NULL},
	0xf2 = {"unused", .None, OP_TYPE_NULL},
	0xf3 = {"unused", .None, OP_TYPE_NULL},
	0xf4 = {"unused", .None, OP_TYPE_NULL},
	0xf5 = {"unused", .None, OP_TYPE_NULL},
	0xf6 = {"unused", .None, OP_TYPE_NULL},
	0xf7 = {"unused", .None, OP_TYPE_NULL},
}

@(rodata, private = "file")
DOUBLE_BYTE_INSTRUCTIONS := [256]Instruction {
	0x00 = {"arglist", .None, OP_TYPE_NULL},
	0x01 = {"ceq", .None, OP_TYPE_CMP},
	0x02 = {"cgt", .None, OP_TYPE_CMP},
	0x03 = {"cgt.un", .None, OP_TYPE_CMP},
	0x04 = {"clt", .None, OP_TYPE_CMP},
	0x05 = {"clt.un", .None, OP_TYPE_CMP},
	0x06 = {"ldftn", .Method, OP_TYPE_LOAD},
	0x07 = {"ldvirtftn", .Method, OP_TYPE_LOAD},
	0x08 = {"unused", .None, OP_TYPE_NULL},
	0x09 = {"ldarg", .Word, OP_TYPE_LOAD},
	0x0a = {"ldarga", .Word, OP_TYPE_LOAD},
	0x0b = {"starg", .Word, OP_TYPE_STORE},
	0x0c = {"ldloc", .Word, OP_TYPE_LOAD},
	0x0d = {"ldloca", .Word, OP_TYPE_LOAD},
	0x0e = {"stloc", .Word, OP_TYPE_STORE},
	0x0f = {"localloc", .None, OP_TYPE_NULL},
	0x10 = {"unused", .None, OP_TYPE_NULL},
	0x11 = {"endfilter", .None, OP_TYPE_RET},
	0x12 = {"unaligned.", .Byte, OP_TYPE_NULL},
	0x13 = {"volatile.", .None, OP_TYPE_NULL},
	0x14 = {"tail.", .None, OP_TYPE_NULL},
	0x15 = {"initobj", .Dword, OP_TYPE_NULL},
	0x16 = {"constrained.", .Dword, OP_TYPE_NULL},
	0x17 = {"cpblk", .None, OP_TYPE_NULL},
	0x18 = {"initblk", .None, OP_TYPE_NULL},
	0x19 = {"unused", .None, OP_TYPE_NULL},
	0x1a = {"rethrow", .None, OP_TYPE_TRAP},
	0x1b = {"unused", .None, OP_TYPE_NULL},
	0x1c = {"sizeof", .Dword, OP_TYPE_NULL},
	0x1d = {"refanytype", .None, OP_TYPE_NULL},
	0x1e = {"readonly.", .None, OP_TYPE_NULL},
	0x1f = {"unused", .None, OP_TYPE_NULL},
	0x20 = {"unused", .None, OP_TYPE_NULL},
	0x21 = {"unused", .None, OP_TYPE_NULL},
	0x22 = {"unused", .None, OP_TYPE_NULL},
}

// The second bytes of the prefixes
@(private = "file")
is_prefix :: proc "contextless" (byte: u8) -> bool {
	switch byte {
	case 0x12, 0x13, 0x14, 0x16, 0x1e:
		return true
	}
	return false
}

@(private = "file")
Decoded :: struct {
	size:     c.int,
	// The instruction after the prefixes
	type:     u32,
	operand:  Operand,
	// Only valid for the operand .Method
	token:    u32,
	// Only valid for .Target and .Short_Target
	distance: i32,
}

// The part of the bytes which is not decoded yet
@(private = "file")
Reader :: struct {
	data:   []u8,
	offset: int,
}

@(private = "file")
read :: proc "contextless" (reader: ^Reader, $T: typeid) -> (value: T, ok: bool) {
	if size_of(T) > len(reader.data) - reader.offset {
		return
	}
	value = intrinsics.unaligned_load((^T)(&raw_data(reader.data)[reader.offset]))
	reader.offset += size_of(T)
	return value, true
}

// Decodes an instruction with its prefixes. Appends its text unless text is
// nil. Fails if it is unknown or does not fit into the bytes.
@(private = "file")
decode :: proc "contextless" (data: [^]u8, length: c.int, text: ^util.String_Buffer) -> (decoded: Decoded, ok: bool) {
	reader := Reader{data[:max(length, 0)], 0}
	for {
		byte := read(&reader, u8) or_return
		instruction: ^Instruction
		has_prefix: bool
		if byte == DOUBLE_BYTE {
			byte = read(&reader, u8) or_return
			instruction = &DOUBLE_BYTE_INSTRUCTIONS[byte]
			has_prefix = is_prefix(byte)
		} else {
			instruction = &SINGLE_BYTE_INSTRUCTIONS[byte]
		}
		if instruction.mnemonic == nil {
			return
		}
		if text != nil {
			util.rz_strbuf_append(text, instruction.mnemonic)
		}
		read_operand(&reader, instruction.operand, &decoded, text) or_return
		if !has_prefix {
			decoded.type = instruction.type
			decoded.operand = instruction.operand
			decoded.size = c.int(reader.offset)
			return decoded, true
		}
		if text != nil {
			util.rz_strbuf_append(text, " ")
		}
	}
}

@(private = "file")
read_operand :: proc "contextless" (
	reader: ^Reader,
	operand: Operand,
	decoded: ^Decoded,
	text: ^util.String_Buffer,
) -> (
	ok: bool,
) {
	switch operand {
	case .None:
	case .Byte:
		append_hex(text, u64(read(reader, u8) or_return))
	case .Word:
		append_hex(text, u64(read(reader, u16le) or_return))
	case .Dword:
		append_hex(text, u64(read(reader, u32le) or_return))
	case .Qword:
		append_hex(text, u64(read(reader, u64le) or_return))
	case .Float:
		append_float(text, f64(read(reader, f32le) or_return))
	case .Double:
		append_float(text, f64(read(reader, f64le) or_return))
	case .Method:
		decoded.token = u32(read(reader, u32le) or_return)
		append_hex(text, u64(decoded.token))
	case .Target:
		decoded.distance = i32(read(reader, i32le) or_return)
		append_distance(text, decoded.distance)
	case .Short_Target:
		decoded.distance = i32(read(reader, i8) or_return)
		append_distance(text, decoded.distance)
	case .Switch:
		size := u64(read(reader, u32le) or_return) * size_of(u32)
		if size > u64(len(reader.data) - reader.offset) {
			return false
		}
		reader.offset += int(size)
	}
	return true
}

@(private = "file")
append_hex :: proc "contextless" (text: ^util.String_Buffer, value: u64) {
	if text != nil {
		util.rz_strbuf_appendf(text, " 0x%llX", c.ulonglong(value))
	}
}

@(private = "file")
append_float :: proc "contextless" (text: ^util.String_Buffer, value: f64) {
	if text != nil {
		util.rz_strbuf_appendf(text, " %f", value)
	}
}

@(private = "file")
append_distance :: proc "contextless" (text: ^util.String_Buffer, value: i32) {
	if text != nil {
		util.rz_strbuf_appendf(text, " %d", value)
	}
}

@(private = "file")
disassemble :: proc "c" (a: ^Asm, op: ^Asm_Op, data: [^]u8, length: c.int) -> c.int {
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	decoded, ok := decode(data, length, &text)
	if !ok {
		return 0
	}
	util.rz_strbuf_copy(&op.buf_asm, &text)
	op.size = decoded.size
	return op.size
}

// The table of the metadata with the methods of the binary
@(private = "file")
TABLE_METHOD_DEFINITION :: 0x06

// Returns the address of the method, or max(u64) if it is unknown.
@(private = "file")
resolve_method :: proc "contextless" (analysis: ^Analysis, token: u32) -> u64 {
	if analysis == nil || analysis.binb.bin == nil || analysis.binb.get_offset == nil {
		return max(u64)
	}
	if token >> 24 != TABLE_METHOD_DEFINITION {
		return max(u64)
	}
	return analysis.binb.get_offset(analysis.binb.bin, 'd', c.int(token & 0xffffff))
}

@(private = "file")
analyze :: proc "c" (analysis: ^Analysis, op: ^Analysis_Op, address: u64, data: [^]u8, length: c.int, mask: c.uint) -> c.int {
	decoded, ok := decode(data, length, nil)
	if !ok {
		return 0
	}
	op.addr = address
	op.type = decoded.type
	op.size = decoded.size
	next := address + u64(decoded.size)
	is_method_call := decoded.operand == .Method
	switch decoded.type {
	case OP_TYPE_JMP:
		op.jump = resolve_method(analysis, decoded.token) if is_method_call else next + u64(i64(decoded.distance))
	case OP_TYPE_CJMP:
		op.jump = next + u64(i64(decoded.distance))
		op.fail = next
	case OP_TYPE_CALL:
		// calli has the signature of the method instead of its token.
		op.jump = resolve_method(analysis, decoded.token) if is_method_call else max(u64)
		op.fail = next
	case OP_TYPE_SWITCH:
		op.fail = next
	}
	return op.size
}

@(export)
rz_asm_plugin_cil: Asm_Plugin = {
	name        = "cil",
	arch        = "cil",
	desc        = ".NET CIL/MSIL (Common Intermediate Language) bytecode disassembler",
	license     = "LGPL3",
	bits        = 16 | 32 | 64,
	disassemble = disassemble,
}

@(export)
rz_analysis_plugin_cil: Analysis_Plugin = {
	name    = "cil",
	desc    = ".NET Common Intermediate Language",
	license = "LGPL3",
	arch    = "cil",
	bits    = 16 | 32 | 64,
	op      = analyze,
}
