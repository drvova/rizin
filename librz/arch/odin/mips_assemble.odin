// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025 deroad <wargio@libero.it>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the 32-bit instructions of MIPS.
package rz_arch

import "core:c"
import "core:c/libc"
import util "rz:util/odin"

@(private = "file")
REGISTER_COUNT :: 32

@(rodata, private = "file")
register_names := [REGISTER_COUNT]string {
	"zero",
	"at",
	"v0",
	"v1",
	"a0",
	"a1",
	"a2",
	"a3",
	"t0",
	"t1",
	"t2",
	"t3",
	"t4",
	"t5",
	"t6",
	"t7",
	"s0",
	"s1",
	"s2",
	"s3",
	"s4",
	"s5",
	"s6",
	"s7",
	"t8",
	"t9",
	"k0",
	"k1",
	"gp",
	"sp",
	"fp",
	"ra",
}

@(private = "file")
Field :: enum u8 {
	None,
	// General registers with the lowest bit of their field
	Register_21,
	Register_16,
	Register_11,
	// Only the register 0, which is not encoded
	Zero,
	Condition_18,
	Shift_6,
	Code_16,
	Code_6,
	// 16 bits
	Signed,
	Signed_Or_Unsigned,
	// The distance to the delay slot in instructions
	Branch,
	// In the region of the delay slot, which has 256 MiB
	Jump,
}

@(private = "file")
Fields :: [3]Field

@(private = "file")
Form :: enum u8 {
	None,
	Rd_Rs_Rt,
	Rd_Rt_Rs,
	Rs_Rt,
	Rd,
	Rs,
	Rt_Rs_Signed,
	Rt_Rs_Unsigned,
	Rt_Unsigned,
	Rs_Signed,
	Rd_Rt_Shift,
	Memory,
	Compare_Branch,
	Branch,
	Jump,
	// The number of operands is not fixed.
	Divide,
	Move_Condition,
	Break,
	Jump_Link_Register,
}

@(rodata, private = "file")
form_fields := #partial [Form]Fields {
	.Rd_Rs_Rt       = {.Register_11, .Register_21, .Register_16},
	.Rd_Rt_Rs       = {.Register_11, .Register_16, .Register_21},
	.Rs_Rt          = {0 = .Register_21, 1 = .Register_16},
	.Rd             = {0 = .Register_11},
	.Rs             = {0 = .Register_21},
	.Rt_Rs_Signed   = {.Register_16, .Register_21, .Signed},
	.Rt_Rs_Unsigned = {.Register_16, .Register_21, .Signed_Or_Unsigned},
	.Rt_Unsigned    = {0 = .Register_16, 1 = .Signed_Or_Unsigned},
	.Rs_Signed      = {0 = .Register_21, 1 = .Signed},
	.Rd_Rt_Shift    = {.Register_11, .Register_16, .Shift_6},
	.Memory         = {.Register_16, .Signed, .Register_21},
	.Compare_Branch = {.Register_21, .Register_16, .Branch},
	.Branch         = {0 = .Register_21, 1 = .Branch},
	.Jump           = {0 = .Jump},
}

@(private = "file")
Definition :: struct {
	mnemonic: string,
	opcode:   u32,
	form:     Form,
}

@(rodata, private = "file")
definitions := [?]Definition {
	{"nop", 0x00000000, .None},
	{"eret", 0x42000018, .None},
	{"syscall", 0x0000000c, .None},
	{"add", 0x00000020, .Rd_Rs_Rt},
	{"sub", 0x00000022, .Rd_Rs_Rt},
	{"addi", 0x20000000, .Rt_Rs_Signed},
	{"addu", 0x00000021, .Rd_Rs_Rt},
	{"subu", 0x00000023, .Rd_Rs_Rt},
	{"addiu", 0x24000000, .Rt_Rs_Signed},
	{"mult", 0x00000018, .Rs_Rt},
	{"multu", 0x00000019, .Rs_Rt},
	{"mul", 0x70000002, .Rd_Rs_Rt},
	{"madd", 0x70000000, .Rs_Rt},
	{"maddu", 0x70000001, .Rs_Rt},
	{"msub", 0x70000004, .Rs_Rt},
	{"msubu", 0x70000005, .Rs_Rt},
	{"div", 0x0000001a, .Divide},
	{"divu", 0x0000001b, .Divide},
	{"mfhi", 0x00000010, .Rd},
	{"mflo", 0x00000012, .Rd},
	{"mthi", 0x00000011, .Rs},
	{"mtlo", 0x00000013, .Rs},
	{"and", 0x00000024, .Rd_Rs_Rt},
	{"or", 0x00000025, .Rd_Rs_Rt},
	{"andi", 0x30000000, .Rt_Rs_Unsigned},
	{"ori", 0x34000000, .Rt_Rs_Unsigned},
	{"nor", 0x00000027, .Rd_Rs_Rt},
	{"xor", 0x00000026, .Rd_Rs_Rt},
	{"xori", 0x38000000, .Rt_Rs_Unsigned},
	{"sll", 0x00000000, .Rd_Rt_Shift},
	{"sllv", 0x00000004, .Rd_Rt_Rs},
	{"srl", 0x00000002, .Rd_Rt_Shift},
	{"sra", 0x00000003, .Rd_Rt_Shift},
	{"srav", 0x00000007, .Rd_Rt_Rs},
	{"srlv", 0x00000006, .Rd_Rt_Rs},
	{"lw", 0x8c000000, .Memory},
	{"lwl", 0x88000000, .Memory},
	{"lwr", 0x98000000, .Memory},
	{"sw", 0xac000000, .Memory},
	{"swl", 0xa8000000, .Memory},
	{"swr", 0xb8000000, .Memory},
	{"lui", 0x3c000000, .Rt_Unsigned},
	{"beq", 0x10000000, .Compare_Branch},
	{"bne", 0x14000000, .Compare_Branch},
	{"bgez", 0x04010000, .Branch},
	{"bgezal", 0x04110000, .Branch},
	{"bgtz", 0x1c000000, .Branch},
	{"blez", 0x18000000, .Branch},
	{"bltz", 0x04000000, .Branch},
	{"bltzal", 0x04100000, .Branch},
	{"slt", 0x0000002a, .Rd_Rs_Rt},
	{"sltu", 0x0000002b, .Rd_Rs_Rt},
	{"slti", 0x28000000, .Rt_Rs_Signed},
	{"sltiu", 0x2c000000, .Rt_Rs_Signed},
	{"movn", 0x0000000b, .Rd_Rs_Rt},
	{"movz", 0x0000000a, .Rd_Rs_Rt},
	{"movf", 0x00000001, .Move_Condition},
	{"movt", 0x00010001, .Move_Condition},
	{"break", 0x0000000d, .Break},
	{"j", 0x08000000, .Jump},
	{"jr", 0x00000008, .Rs},
	{"jal", 0x0c000000, .Jump},
	{"jalr", 0x00000009, .Jump_Link_Register},
	{"lb", 0x80000000, .Memory},
	{"lh", 0x84000000, .Memory},
	{"lhu", 0x94000000, .Memory},
	{"lbu", 0x90000000, .Memory},
	{"sb", 0xa0000000, .Memory},
	{"sh", 0xa4000000, .Memory},
	{"teq", 0x00000034, .Rs_Rt},
	{"teqi", 0x040c0000, .Rs_Signed},
	{"tne", 0x00000036, .Rs_Rt},
	{"tnei", 0x040e0000, .Rs_Signed},
	{"tge", 0x00000030, .Rs_Rt},
	{"tgeu", 0x00000031, .Rs_Rt},
	{"tgei", 0x04080000, .Rs_Signed},
	{"tgeiu", 0x04090000, .Rs_Signed},
	{"tlt", 0x00000032, .Rs_Rt},
	{"tltu", 0x00000033, .Rs_Rt},
	{"tlti", 0x040a0000, .Rs_Signed},
	{"tltiu", 0x040b0000, .Rs_Signed},
}

// Same as strtoull() with base 0 in C, which accepts the prefix 0b.
@(private = "file")
read_unsigned :: proc "contextless" (text: cstring) -> (value: u64, ok: bool) {
	if util.str_is_empty(text) {
		return
	}
	end: [^]u8
	if digits, is_negative := util.binary_digits(text); digits != nil {
		value = u64(libc.strtoull(digits, &end, 2))
		if is_negative && value != max(u64) {
			value = 0 - value
		}
	} else {
		value = u64(libc.strtoull(text, &end, 0))
	}
	return value, end[0] == 0
}

// Same as strtoll() with base 0 in C.
@(private = "file")
read_signed :: proc "contextless" (text: cstring) -> (value: i64, ok: bool) {
	if util.str_is_empty(text) {
		return
	}
	end: [^]u8
	if digits, is_negative := util.binary_digits(text); digits != nil {
		LIMIT :: u64(max(i64))
		magnitude := u64(libc.strtoull(digits, &end, 2))
		value = i64(-min(magnitude, LIMIT + 1) if is_negative else min(magnitude, LIMIT))
	} else {
		value = i64(libc.strtoll(text, &end, 0))
	}
	return value, end[0] == 0
}

@(private = "file")
skip_dollar :: proc "contextless" (text: cstring) -> string {
	name := string(text)
	return name[1:] if len(name) > 0 && name[0] == '$' else name
}

// Reads a decimal number from 0 to 99 without leading zeros.
@(private = "file")
read_index :: proc "contextless" (digits: string) -> (index: u32, ok: bool) {
	if len(digits) == 0 || len(digits) > 2 || (len(digits) == 2 && digits[0] == '0') {
		return
	}
	for digit in transmute([]u8)digits {
		if digit < '0' || digit > '9' {
			return 0, false
		}
		index = index * 10 + u32(digit - '0')
	}
	return index, true
}

@(private = "file")
read_register :: proc "contextless" (text: cstring) -> (register: u32, ok: bool) {
	name := skip_dollar(text)
	if name == "s8" {
		return 30, true
	}
	for candidate, i in register_names {
		if candidate == name {
			return u32(i), true
		}
	}
	register, ok = read_index(name[1:] if len(name) > 0 && name[0] == 'r' else name)
	return register, ok && register < REGISTER_COUNT
}

@(private = "file")
read_condition :: proc "contextless" (text: cstring) -> (condition: u32, ok: bool) {
	PREFIX :: "fcc"
	name := skip_dollar(text)
	if len(name) > len(PREFIX) && name[:len(PREFIX)] == PREFIX {
		name = name[len(PREFIX):]
	}
	condition, ok = read_index(name)
	return condition, ok && condition < 8
}

// Returns the bits of an operand in the instruction.
@(private = "file")
encode :: proc "contextless" (field: Field, text: cstring, pc: u64) -> (bits: u32, ok: bool) {
	switch field {
	case .None:
		return 0, true
	case .Register_21:
		bits, ok = read_register(text)
		return bits << 21, ok
	case .Register_16:
		bits, ok = read_register(text)
		return bits << 16, ok
	case .Register_11:
		bits, ok = read_register(text)
		return bits << 11, ok
	case .Zero:
		bits, ok = read_register(text)
		return 0, ok && bits == 0
	case .Condition_18:
		bits, ok = read_condition(text)
		return bits << 18, ok
	case .Shift_6:
		value := read_unsigned(text) or_return
		return u32(value) << 6, value < 32
	case .Code_16:
		value := read_unsigned(text) or_return
		return u32(value) << 16, value < 1 << 10
	case .Code_6:
		value := read_unsigned(text) or_return
		return u32(value) << 6, value < 1 << 10
	case .Signed:
		value := read_signed(text) or_return
		return u32(u16(value)), value >= i64(min(i16)) && value <= i64(max(i16))
	case .Signed_Or_Unsigned:
		value := read_signed(text) or_return
		return u32(u16(value)), value >= i64(min(i16)) && value <= i64(max(u16))
	case .Branch:
		target := read_unsigned(text) or_return
		offset := i64(target - (pc + 4))
		if offset & 3 != 0 || offset < i64(min(i16)) * 4 || offset > i64(max(i16)) * 4 {
			return 0, false
		}
		return u32(u16(offset >> 2)), true
	case .Jump:
		target := u32(read_unsigned(text) or_return)
		if target & 3 != 0 || (target ~ u32(pc + 4)) >> 28 != 0 {
			return 0, false
		}
		return target >> 2 & 0x3ffffff, true
	}
	return 0, false
}

// The operands of a form and the bits which these do not set.
@(private = "file")
select_fields :: proc "contextless" (form: Form, operand_count: u32) -> (fields: Fields, bits: u32, ok: bool) {
	#partial switch form {
	case .Divide:
		// The first one can be the zero register, because HI and LO get the result.
		if operand_count > 2 {
			return {.Zero, .Register_21, .Register_16}, 0, true
		}
		return form_fields[.Rs_Rt], 0, true
	case .Move_Condition:
		return {.Register_11, .Register_21, .Condition_18 if operand_count == 3 else .None}, 0, true
	case .Break:
		return {0 = .Code_16, 1 = .Code_6} if operand_count == 2 else {}, 0, operand_count == 0 || operand_count == 2
	case .Jump_Link_Register:
		if operand_count == 2 {
			return {0 = .Register_11, 1 = .Register_21}, 0, true
		}
		RA :: 31
		return form_fields[.Rs], RA << 11, true
	}
	return form_fields[form], 0, true
}

@(private = "file")
assemble_tokens :: proc "contextless" (tokens: ^util.List, pc: u64) -> (assembled: u32, ok: bool) {
	name := string(cstring(util.rz_list_get_n(tokens, 0)))
	for definition in definitions {
		if definition.mnemonic != name {
			continue
		}
		fields, bits := select_fields(definition.form, tokens.length - 1) or_return
		assembled = definition.opcode | bits
		for field, i in fields {
			if field != .None {
				assembled |= encode(field, cstring(util.rz_list_get_n(tokens, u32(i + 1))), pc) or_return
			}
		}
		return assembled, true
	}
	return
}

// Returns the size of the instruction. It is not positive if line is not valid.
mips_assemble :: proc "contextless" (line: cstring, pc: u64, output: ^util.String_Buffer, big_endian: bool) -> c.int {
	if util.str_is_empty(line) {
		return 0
	}
	tokens: ^util.List
	if libc.strpbrk(line, " \t,") == nil {
		items := [1]rawptr{rawptr(line)}
		tokens = util.rz_list_new_from_array(raw_data(items[:]), len(items))
	} else {
		tokens = util.rz_str_split_duplist_n_regex(line, "\\s*,\\s*|\\s+|\\(|\\)", 0, true)
	}
	if tokens == nil || tokens.length < 1 {
		util.rz_log(#procedure, #file, #line, .Info, nil, "mips: assembler failed to split line\n")
		util.rz_list_free(tokens)
		return 0
	}
	defer util.rz_list_free(tokens)
	assembled, ok := assemble_tokens(tokens, pc)
	if !ok {
		return -1
	}
	bytes := transmute([4]u8)(u32be(assembled)) if big_endian else transmute([4]u8)(u32le(assembled))
	return len(bytes) if util.rz_strbuf_setbin(output, raw_data(bytes[:]), len(bytes)) else -1
}
