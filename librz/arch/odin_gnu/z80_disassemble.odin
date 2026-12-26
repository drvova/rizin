// SPDX-FileCopyrightText: 2014-2016 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The disassembler for the Z80. An instruction has the opcode in its first byte
// or after one of the prefixes. The prefixes for ix and iy replace hl.
package rz_arch_gnu

import util "rz:util/odin"

Z80_PREFIX_BITS :: 0xcb
Z80_PREFIX_EXTENDED :: 0xed
Z80_PREFIX_IX :: 0xdd
Z80_PREFIX_IY :: 0xfd

// The number of [hl] in the place of a register
Z80_MEMORY :: 6

@(private = "file")
OPCODE_LOAD :: 0x40
@(private = "file")
OPCODE_HALT :: 0x76
@(private = "file")
OPCODE_ARITHMETIC :: 0x80

// The size of the opcode with prefixes and of the whole instruction in bytes.
// Behind the prefix of ix or iy and the one for bits, the distance is in front
// of the opcode and is not counted to it.
Z80_Layout :: struct {
	opcode_size, size: int,
}

// What follows the opcode
@(private = "file")
Argument :: enum u8 {
	None,
	Byte,
	Word,
	Displacement_And_Byte,
}

@(private = "file")
Form :: struct {
	format:   cstring,
	argument: Argument,
}

// The opcodes below OPCODE_LOAD
@(private = "file", rodata)
low_forms := [0x40]Form {
	0x00 = {"nop", .None},
	0x01 = {"ld bc, 0x%04x", .Word},
	0x02 = {"ld [bc], a", .None},
	0x03 = {"inc bc", .None},
	0x04 = {"inc b", .None},
	0x05 = {"dec b", .None},
	0x06 = {"ld b, 0x%02x", .Byte},
	0x07 = {"rlca", .None},
	0x08 = {"ex af, af'", .None},
	0x09 = {"add hl, bc", .None},
	0x0a = {"ld a, [bc]", .None},
	0x0b = {"dec bc", .None},
	0x0c = {"inc c", .None},
	0x0d = {"dec c", .None},
	0x0e = {"ld c, 0x%02x", .Byte},
	0x0f = {"rrca", .None},
	0x10 = {"djnz 0x%02x", .Byte},
	0x11 = {"ld de, 0x%04x", .Word},
	0x12 = {"ld [de], a", .None},
	0x13 = {"inc de", .None},
	0x14 = {"inc d", .None},
	0x15 = {"dec d", .None},
	0x16 = {"ld d, 0x%02x", .Byte},
	0x17 = {"rla", .None},
	0x18 = {"jr 0x%02x", .Byte},
	0x19 = {"add hl, de", .None},
	0x1a = {"ld a, [de]", .None},
	0x1b = {"dec de", .None},
	0x1c = {"inc e", .None},
	0x1d = {"dec e", .None},
	0x1e = {"ld e, 0x%02x", .Byte},
	0x1f = {"rra", .None},
	0x20 = {"jr nz, 0x%02x", .Byte},
	0x21 = {"ld hl, 0x%04x", .Word},
	0x22 = {"ld [0x%04x], hl", .Word},
	0x23 = {"inc hl", .None},
	0x24 = {"inc h", .None},
	0x25 = {"dec h", .None},
	0x26 = {"ld h, 0x%02x", .Byte},
	0x27 = {"daa", .None},
	0x28 = {"jr z, 0x%02x", .Byte},
	0x29 = {"add hl, hl", .None},
	0x2a = {"ld hl, [0x%04x]", .Word},
	0x2b = {"dec hl", .None},
	0x2c = {"inc l", .None},
	0x2d = {"dec l", .None},
	0x2e = {"ld l, 0x%02x", .Byte},
	0x2f = {"cpl", .None},
	0x30 = {"jr nc, 0x%02x", .Byte},
	0x31 = {"ld sp, 0x%04x", .Word},
	0x32 = {"ld [0x%04x], a", .Word},
	0x33 = {"inc sp", .None},
	0x34 = {"inc [hl]", .None},
	0x35 = {"dec [hl]", .None},
	0x36 = {"ld [hl], 0x%02x", .Byte},
	0x37 = {"scf", .None},
	0x38 = {"jr c, 0x%02x", .Byte},
	0x39 = {"add hl, sp", .None},
	0x3a = {"ld a, [0x%04x]", .Word},
	0x3b = {"dec sp", .None},
	0x3c = {"inc a", .None},
	0x3d = {"dec a", .None},
	0x3e = {"ld a, 0x%02x", .Byte},
	0x3f = {"ccf", .None},
}

@(private = "file")
OPCODE_HIGH :: 0xc0

// The opcodes from OPCODE_HIGH
@(private = "file", rodata)
high_forms := [0x40]Form {
	0x00 = {"ret nz", .None},
	0x01 = {"pop bc", .None},
	0x02 = {"jp nz, 0x%04x", .Word},
	0x03 = {"jp 0x%04x", .Word},
	0x04 = {"call nz, 0x%04x", .Word},
	0x05 = {"push bc", .None},
	0x06 = {"add a, 0x%02x", .Byte},
	0x07 = {"rst 0x00", .None},
	0x08 = {"ret z", .None},
	0x09 = {"ret", .None},
	0x0a = {"jp z, 0x%04x", .Word},
	0x0b = {"", .None}, // prefix
	0x0c = {"call z, 0x%04x", .Word},
	0x0d = {"call 0x%04x", .Word},
	0x0e = {"adc a, 0x%02x", .Byte},
	0x0f = {"rst 0x08", .None},
	0x10 = {"ret nc", .None},
	0x11 = {"pop de", .None},
	0x12 = {"jp nc, 0x%04x", .Word},
	0x13 = {"out [0x%02x], a", .Byte},
	0x14 = {"call nc, 0x%04x", .Word},
	0x15 = {"push de", .None},
	0x16 = {"sub 0x%02x", .Byte},
	0x17 = {"rst 0x10", .None},
	0x18 = {"ret c", .None},
	0x19 = {"exx", .None},
	0x1a = {"jp c, 0x%04x", .Word},
	0x1b = {"in a, [0x%02x]", .Byte},
	0x1c = {"call c, 0x%04x", .Word},
	0x1d = {"", .None}, // prefix
	0x1e = {"sbc a, 0x%02x", .Byte},
	0x1f = {"rst 0x18", .None},
	0x20 = {"ret po", .None},
	0x21 = {"pop hl", .None},
	0x22 = {"jp po, 0x%04x", .Word},
	0x23 = {"ex [sp], hl", .None},
	0x24 = {"call po, 0x%04x", .Word},
	0x25 = {"push hl", .None},
	0x26 = {"and 0x%02x", .Byte},
	0x27 = {"rst 0x20", .None},
	0x28 = {"ret pe", .None},
	0x29 = {"jp [hl]", .None},
	0x2a = {"jp pe, 0x%04x", .Word},
	0x2b = {"ex de, hl", .None},
	0x2c = {"call pe, 0x%04x", .Word},
	0x2d = {"", .None}, // prefix
	0x2e = {"xor 0x%02x", .Byte},
	0x2f = {"rst 0x28", .None},
	0x30 = {"ret p", .None},
	0x31 = {"pop af", .None},
	0x32 = {"jp p, 0x%04x", .Word},
	0x33 = {"di", .None},
	0x34 = {"call p, 0x%04x", .Word},
	0x35 = {"push af", .None},
	0x36 = {"or 0x%02x", .Byte},
	0x37 = {"rst 0x30", .None},
	0x38 = {"ret m", .None},
	0x39 = {"ld sp, hl", .None},
	0x3a = {"jp m, 0x%04x", .Word},
	0x3b = {"ei", .None},
	0x3c = {"call m, 0x%04x", .Word},
	0x3d = {"", .None}, // prefix
	0x3e = {"cp 0x%02x", .Byte},
	0x3f = {"rst 0x38", .None},
}

@(private = "file")
Extended_Form :: struct {
	opcode:     u8,
	using form: Form,
}

// The opcodes behind PREFIX_EXTENDED
@(private = "file", rodata)
extended_forms := [?]Extended_Form {
	{0x40, {"in b, [c]", .None}},
	{0x41, {"out [c], b", .None}},
	{0x42, {"sbc hl, bc", .None}},
	{0x43, {"ld [0x%04x], bc", .Word}},
	{0x44, {"neg", .None}},
	{0x45, {"retn", .None}},
	{0x46, {"im 0", .None}},
	{0x47, {"ld i, a", .None}},
	{0x48, {"in c, [c]", .None}},
	{0x49, {"out [c], c", .None}},
	{0x4a, {"adc hl, bc", .None}},
	{0x4b, {"ld bc, [0x%04x]", .Word}},
	{0x4d, {"reti", .None}},
	{0x4f, {"ld r, a", .None}},
	{0x50, {"in d, [c]", .None}},
	{0x51, {"out [c], d", .None}},
	{0x52, {"sbc hl, de", .None}},
	{0x53, {"ld [0x%04x], de", .Word}},
	{0x56, {"im 1", .None}},
	{0x57, {"ld a, i", .None}},
	{0x58, {"in e, [c]", .None}},
	{0x59, {"out [c], e", .None}},
	{0x5a, {"adc hl, de", .None}},
	{0x5b, {"ld de, [0x%04x]", .Word}},
	{0x5e, {"im 2", .None}},
	{0x5f, {"ld a, r", .None}},
	{0x60, {"in h, [c]", .None}},
	{0x61, {"out [c], h", .None}},
	{0x62, {"sbc hl, hl", .None}},
	{0x63, {"ld [0x%04x], hl", .Word}},
	{0x67, {"rrd", .None}},
	{0x68, {"in l, [c]", .None}},
	{0x69, {"out [c], l", .None}},
	{0x6a, {"adc hl, hl", .None}},
	{0x6b, {"ld hl, [0x%04x]", .Word}},
	{0x6f, {"rld", .None}},
	{0x70, {"in [c]", .None}},
	{0x71, {"out [c], 0", .None}},
	{0x72, {"sbc hl, sp", .None}},
	{0x73, {"ld [0x%04x], sp", .Word}},
	{0x78, {"in a, [c]", .None}},
	{0x79, {"out [c], a", .None}},
	{0x7a, {"adc hl, sp", .None}},
	{0x7b, {"ld sp, [0x%04x]", .Word}},
	{0xa0, {"ldi", .None}},
	{0xa1, {"cpi", .None}},
	{0xa2, {"ini", .None}},
	{0xa3, {"outi", .None}},
	{0xa8, {"ldd", .None}},
	{0xa9, {"cpd", .None}},
	{0xaa, {"ind", .None}},
	{0xab, {"outd", .None}},
	{0xb0, {"ldir", .None}},
	{0xb1, {"cpir", .None}},
	{0xb2, {"inir", .None}},
	{0xb3, {"otir", .None}},
	{0xb8, {"lddr", .None}},
	{0xb9, {"cpdr", .None}},
	{0xba, {"indr", .None}},
	{0xbb, {"otdr", .None}},
}

@(private = "file")
Index_Form :: struct {
	opcode:     u8,
	using form: Form, // With the name of the index register
}

// The opcodes behind the prefixes for ix and iy, without those for a register
// or a place in the memory
@(private = "file", rodata)
index_forms := [?]Index_Form {
	{0x09, {"add %s, bc", .None}},
	{0x19, {"add %s, de", .None}},
	{0x21, {"ld %s, 0x%04x", .Word}},
	{0x22, {"ld [0x%2$04x], %1$s", .Word}},
	{0x23, {"inc %s", .None}},
	{0x24, {"inc %sh", .None}},
	{0x25, {"dec %sh", .None}},
	{0x26, {"ld %sh, 0x%02x", .Byte}},
	{0x29, {"add %1$s, %1$s", .None}},
	{0x2a, {"ld %s, [0x%04x]", .Word}},
	{0x2b, {"dec %s", .None}},
	{0x2c, {"inc %sl", .None}},
	{0x2d, {"dec %sl", .None}},
	{0x2e, {"ld %sl, 0x%02x", .Byte}},
	{0x34, {"inc [%s+0x%02x]", .Byte}},
	{0x35, {"dec [%s+0x%02x]", .Byte}},
	{0x36, {"ld [%s+0x%02x], 0x%02x", .Displacement_And_Byte}},
	{0x39, {"add %s, sp", .None}},
	{0xe1, {"pop %s", .None}},
	{0xe3, {"ex [sp], %s", .None}},
	{0xe5, {"push %s", .None}},
	{0xe9, {"jp [%s]", .None}},
	{0xf9, {"ld sp, %s", .None}},
}

@(private = "file", rodata)
register_names := [8]cstring{"b", "c", "d", "e", "h", "l", "[hl]", "a"}

@(private = "file", rodata)
arithmetic_names := [8]cstring{"add a, ", "adc a, ", "sub ", "sbc a, ", "and ", "xor ", "or ", "cp "}

@(private = "file", rodata)
rotate_names := [8]cstring{"rlc", "rrc", "rl", "rr", "sla", "sra", "sll", "srl"}

// The names of the groups behind PREFIX_BITS, the first one is for rotate_names.
@(private = "file", rodata)
bit_names := [4]cstring{"", "bit", "res", "set"}

@(private = "file")
is_half :: proc "contextless" (register: u8) -> bool {
	return register == 4 || register == 5
}

// The argument of an opcode behind the prefix for ix or iy. It is not valid if it
// does not use hl or a part of it.
@(private = "file")
index_argument :: proc "contextless" (opcode: u8) -> (argument: Argument, ok: bool) {
	switch opcode {
	case OPCODE_HALT:
		return .None, false
	case OPCODE_LOAD ..< OPCODE_ARITHMETIC:
		target, source := opcode >> 3 & 7, opcode & 7
		if target == Z80_MEMORY || source == Z80_MEMORY {
			return .Byte, true
		}
		return .None, is_half(target) || is_half(source)
	case OPCODE_ARITHMETIC ..< OPCODE_HIGH:
		source := opcode & 7
		return .Byte if source == Z80_MEMORY else .None, source == Z80_MEMORY || is_half(source)
	}
	for &form in index_forms {
		if form.opcode == opcode {
			return form.argument, true
		}
	}
	return .None, false
}

@(private = "file")
find_extended :: proc "contextless" (opcode: u8) -> ^Form {
	for &form in extended_forms {
		if form.opcode == opcode {
			return &form.form
		}
	}
	return nil
}

@(private = "file")
layout_of :: proc "contextless" (opcode_size: int, argument: Argument) -> Z80_Layout {
	size := opcode_size
	switch argument {
	case .None:
	case .Byte:
		size += 1
	case .Word, .Displacement_And_Byte:
		size += 2
	}
	return {opcode_size, size}
}

// The size does not depend on the number of bytes in data, except that it is 0
// if the opcode behind a prefix is missing.
z80_layout :: proc "contextless" (data: []u8) -> Z80_Layout {
	if len(data) == 0 {
		return {}
	}
	switch data[0] {
	case Z80_PREFIX_BITS:
		return {2, 2}
	case Z80_PREFIX_EXTENDED:
		if len(data) < 2 {
			return {}
		}
		form := find_extended(data[1])
		return layout_of(2, form.argument if form != nil else .None)
	case Z80_PREFIX_IX, Z80_PREFIX_IY:
		if len(data) < 2 {
			return {}
		}
		if data[1] == Z80_PREFIX_BITS {
			return {3, 4}
		}
		argument, _ := index_argument(data[1])
		return layout_of(2, argument)
	case 0 ..< OPCODE_LOAD:
		return layout_of(1, low_forms[data[0]].argument)
	case OPCODE_HIGH ..= 0xff:
		return layout_of(1, high_forms[data[0] - OPCODE_HIGH].argument)
	}
	return {1, 1}
}

@(private = "file")
print_form :: proc "contextless" (text: ^util.String_Buffer, form: ^Form, argument: []u8) {
	switch form.argument {
	case .None:
		util.rz_strbuf_set(text, form.format)
	case .Byte:
		util.rz_strbuf_setf(text, form.format, u32(argument[0]))
	case .Word, .Displacement_And_Byte:
		util.rz_strbuf_setf(text, form.format, u32(argument[0]) | u32(argument[1]) << 8)
	}
}

// Much faster than a format string, which counts for the most frequent opcodes
@(private = "file")
print_parts :: proc "contextless" (text: ^util.String_Buffer, parts: ..cstring) {
	// Enough for "add a, [hl]" and all other texts from the tables of names
	buffer: [24]u8
	length := 0
	for part in parts {
		length += copy(buffer[length:], string(part))
	}
	util.rz_strbuf_append_n(text, raw_data(buffer[:]), uint(length))
}

@(private = "file")
print_bits :: proc "contextless" (text: ^util.String_Buffer, opcode: u8) {
	group, number, register := opcode >> 6, opcode >> 3 & 7, register_names[opcode & 7]
	if group == 0 {
		print_parts(text, rotate_names[number], " ", register)
	} else {
		util.rz_strbuf_setf(text, "%s %u, %s", bit_names[group], u32(number), register)
	}
}

// The undocumented forms also write the result to a register. Only bit has no
// result, its form with a register does the same.
@(private = "file")
print_index_bits :: proc "contextless" (text: ^util.String_Buffer, name: cstring, displacement, opcode: u8, is_iy: bool) {
	group, number, register := opcode >> 6, opcode >> 3 & 7, opcode & 7
	has_register := group != 1 && register != Z80_MEMORY
	if group == 0 {
		util.rz_strbuf_setf(text, "%s ", rotate_names[number])
		if has_register && is_iy {
			util.rz_strbuf_appendf(text, "%s, ", register_names[register])
			has_register = false
		}
	} else {
		util.rz_strbuf_setf(text, "%s %u, ", bit_names[group], u32(number))
	}
	util.rz_strbuf_appendf(text, "[%s+0x%02x]", name, u32(displacement))
	if has_register {
		util.rz_strbuf_appendf(text, ", %s", register_names[register])
	}
}

// The instruction is complete, and its opcode is valid.
@(private = "file")
print_index :: proc "contextless" (text: ^util.String_Buffer, data: []u8) {
	is_iy := data[0] == Z80_PREFIX_IY
	name: cstring = "iy" if is_iy else "ix"
	opcode := data[1]
	target, source := opcode >> 3 & 7, opcode & 7
	halves := [2]cstring{"iyh", "iyl"} if is_iy else [2]cstring{"ixh", "ixl"}
	switch opcode {
	case Z80_PREFIX_BITS:
		print_index_bits(text, name, data[2], data[3], is_iy)
		return
	case OPCODE_LOAD ..< OPCODE_ARITHMETIC:
		if source == Z80_MEMORY {
			util.rz_strbuf_setf(text, "ld %s, [%s+0x%02x]", register_names[target], name, u32(data[2]))
			return
		}
		if target == Z80_MEMORY {
			util.rz_strbuf_setf(text, "ld [%s+0x%02x], %s", name, u32(data[2]), register_names[source])
			return
		}
		target_name := halves[target - 4] if is_half(target) else register_names[target]
		source_name := halves[source - 4] if is_half(source) else register_names[source]
		print_parts(text, "ld ", target_name, ", ", source_name)
		return
	case OPCODE_ARITHMETIC ..< OPCODE_HIGH:
		operation := arithmetic_names[target]
		if source == Z80_MEMORY {
			util.rz_strbuf_setf(text, "%s[%s+0x%02x]", operation, name, u32(data[2]))
			return
		}
		if opcode >> 1 == 0x94 >> 1 && !is_iy {
			operation = "sub a, "
		}
		print_parts(text, operation, halves[source - 4])
		return
	}
	for &form in index_forms {
		if form.opcode != opcode {
			continue
		}
		switch form.argument {
		case .None:
			util.rz_strbuf_setf(text, form.format, name)
		case .Byte:
			util.rz_strbuf_setf(text, form.format, name, u32(data[2]))
		case .Word:
			util.rz_strbuf_setf(text, form.format, name, u32(data[2]) | u32(data[3]) << 8)
		case .Displacement_And_Byte:
			util.rz_strbuf_setf(text, form.format, name, u32(data[2]), u32(data[3]))
		}
		return
	}
}

// Returns the size, or 0 if the instruction is not valid or not complete. Only
// the ones which are not valid get a text.
z80_disassemble :: proc "contextless" (text: ^util.String_Buffer, data: []u8) -> int {
	layout := z80_layout(data)
	if layout.size == 0 || layout.size > len(data) {
		return 0
	}
	switch data[0] {
	case Z80_PREFIX_BITS:
		print_bits(text, data[1])
	case Z80_PREFIX_EXTENDED:
		form := find_extended(data[1])
		if form == nil {
			util.rz_strbuf_set(text, "invalid")
			return 0
		}
		print_form(text, form, data[2:])
	case Z80_PREFIX_IX, Z80_PREFIX_IY:
		if _, ok := index_argument(data[1]); !ok && data[1] != Z80_PREFIX_BITS {
			util.rz_strbuf_set(text, "invalid")
			return 0
		}
		print_index(text, data)
	case OPCODE_HALT:
		util.rz_strbuf_set(text, "halt")
	case 0 ..< OPCODE_LOAD:
		print_form(text, &low_forms[data[0]], data[1:])
	case OPCODE_LOAD ..< OPCODE_ARITHMETIC:
		print_parts(text, "ld ", register_names[data[0] >> 3 & 7], ", ", register_names[data[0] & 7])
	case OPCODE_ARITHMETIC ..< OPCODE_HIGH:
		print_parts(text, arithmetic_names[data[0] >> 3 & 7], register_names[data[0] & 7])
	case:
		print_form(text, &high_forms[data[0] - OPCODE_HIGH], data[1:])
	}
	return layout.size
}
