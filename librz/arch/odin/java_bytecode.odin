// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The bytecode of the Java virtual machine.
package rz_arch

import "base:intrinsics"
import "core:c"
import bin "rz:bin/odin"
import io "rz:io/odin"
import util "rz:util/odin"

Java_Operands :: enum u8 {
	None,
	Signed_8,
	Unsigned_8,
	Unsigned_8_Signed_8,
	Signed_16,
	Pool_8,
	Pool_16,
	Pool_16_And_8,
	// The same with a last byte that is always 0
	Invoke,
	// Offsets from the address of the instruction
	Address_16,
	Address_32,
	Array_Type,
	// Padding, default target and the number of cases or their first and last value
	Switch,
}

Java_Definition :: struct {
	name:     cstring,
	operands: Java_Operands,
	type:     u32,
}

JAVA_POOL_PREFIX :: "constant_pool."
JAVA_FIRST_ARRAY_TYPE :: 4

@(rodata)
java_array_types := [?]cstring{"bool", "char", "float", "double", "byte", "short", "int", "long"}

// The name is nil if the opcode does not exist.
@(rodata)
java_definitions: [256]Java_Definition = {
	0x00 = {"nop", .None, OP_TYPE_NOP},
	0x01 = {"aconst_null", .None, OP_TYPE_PUSH},
	0x02 = {"iconst_m1", .None, OP_TYPE_PUSH},
	0x03 = {"iconst_0", .None, OP_TYPE_PUSH},
	0x04 = {"iconst_1", .None, OP_TYPE_PUSH},
	0x05 = {"iconst_2", .None, OP_TYPE_PUSH},
	0x06 = {"iconst_3", .None, OP_TYPE_PUSH},
	0x07 = {"iconst_4", .None, OP_TYPE_PUSH},
	0x08 = {"iconst_5", .None, OP_TYPE_PUSH},
	0x09 = {"lconst_0", .None, OP_TYPE_PUSH},
	0x0a = {"lconst_1", .None, OP_TYPE_PUSH},
	0x0b = {"fconst_0", .None, OP_TYPE_PUSH},
	0x0c = {"fconst_1", .None, OP_TYPE_PUSH},
	0x0d = {"fconst_2", .None, OP_TYPE_PUSH},
	0x0e = {"dconst_0", .None, OP_TYPE_PUSH},
	0x0f = {"dconst_1", .None, OP_TYPE_PUSH},
	0x10 = {"bipush", .Signed_8, OP_TYPE_PUSH},
	0x11 = {"sipush", .Signed_16, OP_TYPE_PUSH},
	0x12 = {"ldc", .Pool_8, OP_TYPE_LOAD},
	0x13 = {"ldc_w", .Pool_16, OP_TYPE_LOAD},
	0x14 = {"ldc2_w", .Pool_16, OP_TYPE_LOAD},
	0x15 = {"iload", .Unsigned_8, OP_TYPE_LOAD},
	0x16 = {"lload", .Unsigned_8, OP_TYPE_LOAD},
	0x17 = {"fload", .Unsigned_8, OP_TYPE_LOAD},
	0x18 = {"dload", .Unsigned_8, OP_TYPE_LOAD},
	0x19 = {"aload", .Unsigned_8, OP_TYPE_LOAD},
	0x1a = {"iload_0", .None, OP_TYPE_LOAD},
	0x1b = {"iload_1", .None, OP_TYPE_LOAD},
	0x1c = {"iload_2", .None, OP_TYPE_LOAD},
	0x1d = {"iload_3", .None, OP_TYPE_LOAD},
	0x1e = {"lload_0", .None, OP_TYPE_LOAD},
	0x1f = {"lload_1", .None, OP_TYPE_LOAD},
	0x20 = {"lload_2", .None, OP_TYPE_LOAD},
	0x21 = {"lload_3", .None, OP_TYPE_LOAD},
	0x22 = {"fload_0", .None, OP_TYPE_LOAD},
	0x23 = {"fload_1", .None, OP_TYPE_LOAD},
	0x24 = {"fload_2", .None, OP_TYPE_LOAD},
	0x25 = {"fload_3", .None, OP_TYPE_LOAD},
	0x26 = {"dload_0", .None, OP_TYPE_LOAD},
	0x27 = {"dload_1", .None, OP_TYPE_LOAD},
	0x28 = {"dload_2", .None, OP_TYPE_LOAD},
	0x29 = {"dload_3", .None, OP_TYPE_LOAD},
	0x2a = {"aload_0", .None, OP_TYPE_LOAD},
	0x2b = {"aload_1", .None, OP_TYPE_LOAD},
	0x2c = {"aload_2", .None, OP_TYPE_LOAD},
	0x2d = {"aload_3", .None, OP_TYPE_LOAD},
	0x2e = {"iaload", .None, OP_TYPE_LOAD},
	0x2f = {"laload", .None, OP_TYPE_LOAD},
	0x30 = {"faload", .None, OP_TYPE_LOAD},
	0x31 = {"daload", .None, OP_TYPE_LOAD},
	0x32 = {"aaload", .None, OP_TYPE_LOAD},
	0x33 = {"baload", .None, OP_TYPE_LOAD},
	0x34 = {"caload", .None, OP_TYPE_LOAD},
	0x35 = {"saload", .None, OP_TYPE_LOAD},
	0x36 = {"istore", .Unsigned_8, OP_TYPE_STORE},
	0x37 = {"lstore", .Unsigned_8, OP_TYPE_STORE},
	0x38 = {"fstore", .Unsigned_8, OP_TYPE_STORE},
	0x39 = {"dstore", .Unsigned_8, OP_TYPE_STORE},
	0x3a = {"astore", .Unsigned_8, OP_TYPE_STORE},
	0x3b = {"istore_0", .None, OP_TYPE_STORE},
	0x3c = {"istore_1", .None, OP_TYPE_STORE},
	0x3d = {"istore_2", .None, OP_TYPE_STORE},
	0x3e = {"istore_3", .None, OP_TYPE_STORE},
	0x3f = {"lstore_0", .None, OP_TYPE_STORE},
	0x40 = {"lstore_1", .None, OP_TYPE_STORE},
	0x41 = {"lstore_2", .None, OP_TYPE_STORE},
	0x42 = {"lstore_3", .None, OP_TYPE_STORE},
	0x43 = {"fstore_0", .None, OP_TYPE_STORE},
	0x44 = {"fstore_1", .None, OP_TYPE_STORE},
	0x45 = {"fstore_2", .None, OP_TYPE_STORE},
	0x46 = {"fstore_3", .None, OP_TYPE_STORE},
	0x47 = {"dstore_0", .None, OP_TYPE_STORE},
	0x48 = {"dstore_1", .None, OP_TYPE_STORE},
	0x49 = {"dstore_2", .None, OP_TYPE_STORE},
	0x4a = {"dstore_3", .None, OP_TYPE_STORE},
	0x4b = {"astore_0", .None, OP_TYPE_STORE},
	0x4c = {"astore_1", .None, OP_TYPE_STORE},
	0x4d = {"astore_2", .None, OP_TYPE_STORE},
	0x4e = {"astore_3", .None, OP_TYPE_STORE},
	0x4f = {"iastore", .None, OP_TYPE_STORE},
	0x50 = {"lastore", .None, OP_TYPE_STORE},
	0x51 = {"fastore", .None, OP_TYPE_STORE},
	0x52 = {"dastore", .None, OP_TYPE_STORE},
	0x53 = {"aastore", .None, OP_TYPE_STORE},
	0x54 = {"bastore", .None, OP_TYPE_STORE},
	0x55 = {"castore", .None, OP_TYPE_STORE},
	0x56 = {"sastore", .None, OP_TYPE_STORE},
	0x57 = {"pop", .None, OP_TYPE_POP},
	0x58 = {"pop2", .None, OP_TYPE_POP},
	0x59 = {"dup", .None, OP_TYPE_PUSH},
	0x5a = {"dup_x1", .None, OP_TYPE_PUSH},
	0x5b = {"dup_x2", .None, OP_TYPE_PUSH},
	0x5c = {"dup2", .None, OP_TYPE_PUSH},
	0x5d = {"dup2_x1", .None, OP_TYPE_PUSH},
	0x5e = {"dup2_x2", .None, OP_TYPE_PUSH},
	0x5f = {"swap", .None, OP_TYPE_MOV},
	0x60 = {"iadd", .None, OP_TYPE_ADD},
	0x61 = {"ladd", .None, OP_TYPE_ADD},
	0x62 = {"fadd", .None, OP_TYPE_ADD},
	0x63 = {"dadd", .None, OP_TYPE_ADD},
	0x64 = {"isub", .None, OP_TYPE_SUB},
	0x65 = {"lsub", .None, OP_TYPE_SUB},
	0x66 = {"fsub", .None, OP_TYPE_SUB},
	0x67 = {"dsub", .None, OP_TYPE_SUB},
	0x68 = {"imul", .None, OP_TYPE_MUL},
	0x69 = {"lmul", .None, OP_TYPE_MUL},
	0x6a = {"fmul", .None, OP_TYPE_MUL},
	0x6b = {"dmul", .None, OP_TYPE_MUL},
	0x6c = {"idiv", .None, OP_TYPE_DIV},
	0x6d = {"ldiv", .None, OP_TYPE_DIV},
	0x6e = {"fdiv", .None, OP_TYPE_DIV},
	0x6f = {"ddiv", .None, OP_TYPE_DIV},
	0x70 = {"irem", .None, OP_TYPE_MOD},
	0x71 = {"lrem", .None, OP_TYPE_MOD},
	0x72 = {"frem", .None, OP_TYPE_MOD},
	0x73 = {"drem", .None, OP_TYPE_MOD},
	0x74 = {"ineg", .None, OP_TYPE_SUB},
	0x75 = {"lneg", .None, OP_TYPE_SUB},
	0x76 = {"fneg", .None, OP_TYPE_SUB},
	0x77 = {"dneg", .None, OP_TYPE_SUB},
	0x78 = {"ishl", .None, OP_TYPE_SHL},
	0x79 = {"lshl", .None, OP_TYPE_SHL},
	0x7a = {"ishr", .None, OP_TYPE_SHR},
	0x7b = {"lshr", .None, OP_TYPE_SHR},
	0x7c = {"iushr", .None, OP_TYPE_SHR},
	0x7d = {"lushr", .None, OP_TYPE_SHR},
	0x7e = {"iand", .None, OP_TYPE_AND},
	0x7f = {"land", .None, OP_TYPE_AND},
	0x80 = {"ior", .None, OP_TYPE_OR},
	0x81 = {"lor", .None, OP_TYPE_OR},
	0x82 = {"ixor", .None, OP_TYPE_XOR},
	0x83 = {"lxor", .None, OP_TYPE_XOR},
	0x84 = {"iinc", .Unsigned_8_Signed_8, OP_TYPE_ADD},
	0x85 = {"i2l", .None, OP_TYPE_CAST},
	0x86 = {"i2f", .None, OP_TYPE_CAST},
	0x87 = {"i2d", .None, OP_TYPE_CAST},
	0x88 = {"l2i", .None, OP_TYPE_CAST},
	0x89 = {"l2f", .None, OP_TYPE_CAST},
	0x8a = {"l2d", .None, OP_TYPE_CAST},
	0x8b = {"f2i", .None, OP_TYPE_CAST},
	0x8c = {"f2l", .None, OP_TYPE_CAST},
	0x8d = {"f2d", .None, OP_TYPE_CAST},
	0x8e = {"d2i", .None, OP_TYPE_CAST},
	0x8f = {"d2l", .None, OP_TYPE_CAST},
	0x90 = {"d2f", .None, OP_TYPE_CAST},
	0x91 = {"i2b", .None, OP_TYPE_CAST},
	0x92 = {"i2c", .None, OP_TYPE_CAST},
	0x93 = {"i2s", .None, OP_TYPE_CAST},
	0x94 = {"lcmp", .None, OP_TYPE_CMP},
	0x95 = {"fcmpl", .None, OP_TYPE_CMP},
	0x96 = {"fcmpg", .None, OP_TYPE_CMP},
	0x97 = {"dcmpl", .None, OP_TYPE_CMP},
	0x98 = {"dcmpg", .None, OP_TYPE_CMP},
	0x99 = {"ifeq", .Address_16, OP_TYPE_CJMP},
	0x9a = {"ifne", .Address_16, OP_TYPE_CJMP},
	0x9b = {"iflt", .Address_16, OP_TYPE_CJMP},
	0x9c = {"ifge", .Address_16, OP_TYPE_CJMP},
	0x9d = {"ifgt", .Address_16, OP_TYPE_CJMP},
	0x9e = {"ifle", .Address_16, OP_TYPE_CJMP},
	0x9f = {"if_icmpeq", .Address_16, OP_TYPE_CJMP},
	0xa0 = {"if_icmpne", .Address_16, OP_TYPE_CJMP},
	0xa1 = {"if_icmplt", .Address_16, OP_TYPE_CJMP},
	0xa2 = {"if_icmpge", .Address_16, OP_TYPE_CJMP},
	0xa3 = {"if_icmpgt", .Address_16, OP_TYPE_CJMP},
	0xa4 = {"if_icmple", .Address_16, OP_TYPE_CJMP},
	0xa5 = {"if_acmpeq", .Address_16, OP_TYPE_CJMP},
	0xa6 = {"if_acmpne", .Address_16, OP_TYPE_CJMP},
	0xa7 = {"goto", .Address_16, OP_TYPE_JMP},
	0xa8 = {"jsr", .Address_16, OP_TYPE_CALL},
	0xa9 = {"ret", .Unsigned_8, OP_TYPE_RET},
	0xaa = {"tableswitch", .Switch, OP_TYPE_CJMP},
	0xab = {"lookupswitch", .Switch, OP_TYPE_CJMP},
	0xac = {"ireturn", .None, OP_TYPE_RET},
	0xad = {"lreturn", .None, OP_TYPE_RET},
	0xae = {"freturn", .None, OP_TYPE_RET},
	0xaf = {"dreturn", .None, OP_TYPE_RET},
	0xb0 = {"areturn", .None, OP_TYPE_RET},
	0xb1 = {"return", .None, OP_TYPE_RET},
	0xb2 = {"getstatic", .Pool_16, OP_TYPE_PUSH},
	0xb3 = {"putstatic", .Pool_16, OP_TYPE_POP},
	0xb4 = {"getfield", .Pool_16, OP_TYPE_PUSH},
	0xb5 = {"putfield", .Pool_16, OP_TYPE_POP},
	0xb6 = {"invokevirtual", .Pool_16, OP_TYPE_UCALL},
	0xb7 = {"invokespecial", .Pool_16, OP_TYPE_UCALL},
	0xb8 = {"invokestatic", .Pool_16, OP_TYPE_UCALL},
	0xb9 = {"invokeinterface", .Invoke, OP_TYPE_UCALL},
	0xba = {"invokedynamic", .Invoke, OP_TYPE_UCALL},
	0xbb = {"new", .Pool_16, OP_TYPE_NEW},
	0xbc = {"newarray", .Array_Type, OP_TYPE_NEW},
	0xbd = {"anewarray", .Pool_16, OP_TYPE_NEW},
	0xbe = {"arraylength", .None, OP_TYPE_LENGTH},
	0xbf = {"athrow", .None, OP_TYPE_SWI},
	0xc0 = {"checkcast", .Pool_16, OP_TYPE_UCJMP},
	0xc1 = {"instanceof", .Pool_16, OP_TYPE_CMP},
	0xc2 = {"monitorenter", .None, OP_TYPE_SYNC},
	0xc3 = {"monitorexit", .None, OP_TYPE_SYNC},
	0xc4 = {"wide", .None, OP_TYPE_UNK},
	0xc5 = {"multianewarray", .Pool_16_And_8, OP_TYPE_UNK},
	0xc6 = {"ifnull", .Address_16, OP_TYPE_CJMP},
	0xc7 = {"ifnonnull", .Address_16, OP_TYPE_CJMP},
	0xc8 = {"goto_w", .Address_32, OP_TYPE_JMP},
	0xc9 = {"jsr_w", .Address_32, OP_TYPE_CALL},
	0xca = {"breakpoint", .None, OP_TYPE_SWI},
	0xfe = {"impdep1", .None, OP_TYPE_SWI},
	0xff = {"impdep2", .None, OP_TYPE_SWI},
}

@(private = "file", rodata)
illegal: Java_Definition = {"illegal", .None, OP_TYPE_ILL}

@(private = "file")
TABLESWITCH :: 0xaa

// This prefix extends the operands of the next instruction to 16 bits.
JAVA_WIDE :: 0xc4

// The cases which follow a tableswitch or lookupswitch, one item of the
// disassembly each.
Java_Switch :: struct {
	// Address of the switch, the targets are relative to it
	pc:        u64,
	// Address of the first case
	start:     u64,
	// Size of all cases in bytes, 0 if there are none
	length:    u64,
	// 4 for a tableswitch, 8 for a lookupswitch
	case_size: c.int,
	// Value of the first case of a tableswitch
	low:       i32,
}

Java_Instruction :: struct {
	definition: ^Java_Definition,
	pc:         u64,
	size:       c.int,
	// The prefix is a part of the instruction.
	is_wide:    bool,
	// An offset for addresses and switches
	operands:   [2]i32,
	cases:      Java_Switch,
}

@(private = "file")
load :: #force_inline proc "contextless" (data: [^]u8, offset: c.int, $T: typeid) -> i32 {
	return i32(intrinsics.unaligned_load((^T)(data[offset:])))
}

// The operands of a switch are aligned relative to the start of the method.
@(private = "file")
decode_switch :: proc "contextless" (
	instruction: ^Java_Instruction,
	data: [^]u8,
	length: c.int,
	method: u64,
) -> bool {
	is_table := data[0] == TABLESWITCH
	offset := 1 + c.int(-(instruction.pc - method + 1) & 3)
	instruction.size = offset + (12 if is_table else 8)
	if length < instruction.size {
		return false
	}
	instruction.operands[0] = load(data, offset, i32be)
	cases := &instruction.cases
	cases.pc = instruction.pc
	cases.start = instruction.pc + u64(instruction.size)
	count: i64
	if is_table {
		cases.case_size = 4
		cases.low = load(data, offset + 4, i32be)
		count = i64(load(data, offset + 8, i32be)) - i64(cases.low) + 1
	} else {
		cases.case_size = 8
		count = i64(load(data, offset + 4, i32be))
	}
	cases.length = u64(max(count, 0) * i64(cases.case_size))
	return true
}

// Only instructions with the index of a local variable can have the prefix.
java_can_be_wide :: #force_inline proc "contextless" (operands: Java_Operands) -> bool {
	return operands == .Unsigned_8 || operands == .Unsigned_8_Signed_8
}

// Decodes the instruction behind the prefix at the start of the data.
@(private = "file")
decode_wide :: proc "contextless" (instruction: ^Java_Instruction, data: [^]u8, length: c.int) -> bool {
	instruction.definition = &java_definitions[data[1]]
	instruction.is_wide = true
	has_constant := instruction.definition.operands == .Unsigned_8_Signed_8
	instruction.size = 6 if has_constant else 4
	if length < instruction.size {
		return false
	}
	instruction.operands[0] = load(data, 2, u16be)
	if has_constant {
		instruction.operands[1] = load(data, 4, i16be)
	}
	return true
}

// Decodes the instruction at the address pc of the method which starts at the
// address method. It fails if the instruction does not fit into the data.
java_decode :: proc "contextless" (
	data: [^]u8,
	length: c.int,
	pc, method: u64,
) -> (
	instruction: Java_Instruction,
	ok: bool,
) {
	if !util.precondition(data != nil && length > 0) {
		return
	}
	definition := &java_definitions[data[0]]
	if definition.name == nil {
		definition = &illegal
	}
	instruction.definition = definition
	instruction.pc = pc
	if data[0] == JAVA_WIDE && length > 1 && java_can_be_wide(java_definitions[data[1]].operands) {
		ok = decode_wide(&instruction, data, length)
		return
	}

	size: c.int
	switch definition.operands {
	case .None:
		size = 1
	case .Signed_8, .Unsigned_8, .Pool_8, .Array_Type:
		size = 2
	case .Unsigned_8_Signed_8, .Signed_16, .Pool_16, .Address_16:
		size = 3
	case .Pool_16_And_8:
		size = 4
	case .Invoke, .Address_32:
		size = 5
	case .Switch:
		ok = decode_switch(&instruction, data, length, method)
		return
	}
	if length < size {
		return
	}
	instruction.size = size
	operands := &instruction.operands
	switch definition.operands {
	case .None, .Switch:
	case .Signed_8:
		operands[0] = load(data, 1, i8)
	case .Unsigned_8, .Pool_8, .Array_Type:
		operands[0] = load(data, 1, u8)
	case .Unsigned_8_Signed_8:
		operands^ = {load(data, 1, u8), load(data, 2, i8)}
	case .Signed_16, .Address_16:
		operands[0] = load(data, 1, i16be)
	case .Pool_16:
		operands[0] = load(data, 1, u16be)
	case .Pool_16_And_8, .Invoke:
		operands^ = {load(data, 1, u16be), load(data, 3, u8)}
	case .Address_32:
		operands[0] = load(data, 1, i32be)
	}
	return instruction, true
}

java_target :: #force_inline proc "contextless" (instruction: ^Java_Instruction) -> u64 {
	return instruction.pc + u64(i64(instruction.operands[0]))
}

java_print :: proc "contextless" (instruction: ^Java_Instruction, text: ^util.String_Buffer) {
	name := instruction.definition.name
	prefix: cstring = "wide " if instruction.is_wide else ""
	operands := instruction.operands
	switch instruction.definition.operands {
	case .None:
		util.rz_strbuf_set(text, name)
	case .Signed_8, .Unsigned_8, .Signed_16:
		util.rz_strbuf_setf(text, "%s%s %d", prefix, name, operands[0])
	case .Unsigned_8_Signed_8:
		util.rz_strbuf_setf(text, "%s%s %d %d", prefix, name, operands[0], operands[1])
	case .Pool_8, .Pool_16:
		util.rz_strbuf_setf(text, "%s " + JAVA_POOL_PREFIX + "%d", name, operands[0])
	case .Pool_16_And_8, .Invoke:
		util.rz_strbuf_setf(text, "%s " + JAVA_POOL_PREFIX + "%d %d", name, operands[0], operands[1])
	case .Address_16, .Address_32:
		util.rz_strbuf_setf(text, "%s 0x%llx", name, c.ulonglong(java_target(instruction)))
	case .Switch:
		util.rz_strbuf_setf(text, "%s default: 0x%llx", name, c.ulonglong(java_target(instruction)))
	case .Array_Type:
		type := operands[0] - JAVA_FIRST_ARRAY_TYPE
		if type >= 0 && type < len(java_array_types) {
			util.rz_strbuf_setf(text, "%s %s", name, java_array_types[type])
		} else {
			util.rz_strbuf_setf(text, "%s unknown_type_%d", name, operands[0])
		}
	}
}

java_switch_has_case :: #force_inline proc "contextless" (cases: ^Java_Switch, address: u64) -> bool {
	offset := address - cases.start
	return offset < cases.length && offset & u64(cases.case_size - 1) == 0
}

// The data has the size of a case.
java_case_target :: proc "contextless" (cases: ^Java_Switch, data: [^]u8) -> u64 {
	return cases.pc + u64(i64(load(data, cases.case_size - 4, i32be)))
}

java_case_value :: proc "contextless" (cases: ^Java_Switch, data: [^]u8, address: u64) -> i32 {
	if cases.case_size == 8 {
		return load(data, 0, i32be)
	}
	return cases.low + i32((address - cases.start) / 4)
}

// Returns the start of the method at the address, or the address itself if it
// is unknown.
java_method_start :: proc "contextless" (bind: ^bin.Bin_Bind, address: u64) -> u64 {
	if bind.bin == nil {
		return address
	}
	object := bin.rz_bin_cur_object(bind.bin)
	if object == nil {
		return address
	}
	for section in bin.elements(bind.get_sections(object), bin.Bin_Section) {
		end := section.vaddr + section.vsize
		if section.perm & io.PERM_X != 0 && address >= section.vaddr && address <= end {
			return section.paddr
		}
	}
	return address
}
