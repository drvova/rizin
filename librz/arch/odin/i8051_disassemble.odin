// SPDX-FileCopyrightText: 2021 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2015-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2015-2019 condret <condr3t@protonmail.com>
// SPDX-FileCopyrightText: 2015-2019 riq <ricardoquesada@gmail.com>
// SPDX-FileCopyrightText: 2015-2019 qnix <qnix@0x80.org>
// SPDX-FileCopyrightText: 2015-2019 astuder <github@adrianstuder.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the 8051 and their text.
package rz_arch

import "core:c"

// What the analysis has to know about an instruction.
I8051_Flow :: enum u8 {
	Other,
	Jump,
	Call,
	Return,
	Push,
	Pop,
	Branch_Equal,
	Branch_Not_Equal,
	Branch_Carry,
	Branch_No_Carry,
}

// The operands which depend on the encoding.
I8051_Operand_Kind :: enum u8 {
	None,
	// In the lowest bits of the first byte
	Indirect,
	Register,
	// The upper bits of the address come from the program counter.
	Page_Target,
	Long_Target,
	Relative_Target,
	Direct,
	Bit,
	Immediate,
	Immediate16,
}

I8051_Instruction :: struct {
	opcode:   u8,
	// The bits of the first byte that belong to an operand
	mask:     u8,
	size:     u8,
	cycles:   u8,
	flow:     I8051_Flow,
	type:     u32,
	// With a % for each of the operands
	text:     string,
	operands: [3]I8051_Operand_Kind,
}

I8051_Operand :: struct {
	kind:  I8051_Operand_Kind,
	// Targets have the upper bits of the address of the instruction.
	value: u64,
}

I8051_TRUNCATED :: "truncated"

// Enough for the longest text and the zero.
I8051_TEXT_SIZE :: 64

// Its operands are encoded in the reverse order of the text.
I8051_MOV_DIRECT_DIRECT :: 0x85

// The first instruction which matches is the right one. The last element stands
// for the unused opcode. The index is the id of the instruction.
@(rodata)
I8051_INSTRUCTIONS := [?]I8051_Instruction {
	{0x00, 0, 1, 1, .Other, OP_TYPE_NOP, "nop", {.None, .None, .None}},
	{0x01, 0xe0, 2, 2, .Jump, OP_TYPE_JMP, "ajmp %", {.Page_Target, .None, .None}},
	{0x02, 0, 3, 2, .Jump, OP_TYPE_JMP, "ljmp %", {.Long_Target, .None, .None}},
	{0x03, 0, 1, 1, .Other, OP_TYPE_ROR, "rr a", {.None, .None, .None}},
	{0x04, 0, 1, 1, .Other, OP_TYPE_ADD, "inc a", {.None, .None, .None}},
	{0x05, 0, 2, 1, .Other, OP_TYPE_ADD, "inc %", {.Direct, .None, .None}},
	{0x06, 0x01, 1, 1, .Other, OP_TYPE_ADD, "inc @r%", {.Indirect, .None, .None}},
	{0x08, 0x07, 1, 1, .Other, OP_TYPE_ADD, "inc r%", {.Register, .None, .None}},
	{0x10, 0, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "jbc %, %", {.Bit, .Relative_Target, .None}},
	{0x11, 0xe0, 2, 2, .Call, OP_TYPE_CALL, "acall %", {.Page_Target, .None, .None}},
	{0x12, 0, 3, 2, .Call, OP_TYPE_CALL, "lcall %", {.Long_Target, .None, .None}},
	{0x13, 0, 1, 1, .Other, OP_TYPE_ROR, "rrc a", {.None, .None, .None}},
	{0x14, 0, 1, 1, .Other, OP_TYPE_SUB, "dec a", {.None, .None, .None}},
	{0x15, 0, 2, 1, .Other, OP_TYPE_SUB, "dec %", {.Direct, .None, .None}},
	{0x16, 0x01, 1, 1, .Other, OP_TYPE_SUB, "dec @r%", {.Indirect, .None, .None}},
	{0x18, 0x07, 1, 1, .Other, OP_TYPE_SUB, "dec r%", {.Register, .None, .None}},
	{0x20, 0, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "jb %, %", {.Bit, .Relative_Target, .None}},
	{0x22, 0, 1, 2, .Return, OP_TYPE_RET, "ret", {.None, .None, .None}},
	{0x23, 0, 1, 1, .Other, OP_TYPE_ROL, "rl a", {.None, .None, .None}},
	{0x24, 0, 2, 1, .Other, OP_TYPE_ADD, "add a, #%", {.Immediate, .None, .None}},
	{0x25, 0, 2, 1, .Other, OP_TYPE_ADD, "add a, %", {.Direct, .None, .None}},
	{0x26, 0x01, 1, 1, .Other, OP_TYPE_ADD, "add a, @r%", {.Indirect, .None, .None}},
	{0x28, 0x07, 1, 1, .Other, OP_TYPE_ADD, "add a, r%", {.Register, .None, .None}},
	{0x30, 0, 3, 2, .Branch_Equal, OP_TYPE_CJMP, "jnb %, %", {.Bit, .Relative_Target, .None}},
	{0x32, 0, 1, 2, .Return, OP_TYPE_RET, "reti", {.None, .None, .None}},
	{0x33, 0, 1, 1, .Other, OP_TYPE_ROL, "rlc a", {.None, .None, .None}},
	{0x34, 0, 2, 1, .Other, OP_TYPE_ADD, "addc a, #%", {.Immediate, .None, .None}},
	{0x35, 0, 2, 1, .Other, OP_TYPE_ADD, "addc a, %", {.Direct, .None, .None}},
	{0x36, 0x01, 1, 1, .Other, OP_TYPE_ADD, "addc a, @r%", {.Indirect, .None, .None}},
	{0x38, 0x07, 1, 1, .Other, OP_TYPE_ADD, "addc a, r%", {.Register, .None, .None}},
	{0x40, 0, 2, 2, .Branch_Carry, OP_TYPE_CJMP, "jc %", {.Relative_Target, .None, .None}},
	{0x42, 0, 2, 1, .Other, OP_TYPE_OR, "orl %, a", {.Direct, .None, .None}},
	{0x43, 0, 3, 1, .Other, OP_TYPE_OR, "orl %, #%", {.Direct, .Immediate, .None}},
	{0x44, 0, 2, 1, .Other, OP_TYPE_OR, "orl a, #%", {.Immediate, .None, .None}},
	{0x45, 0, 2, 1, .Other, OP_TYPE_OR, "orl a, %", {.Direct, .None, .None}},
	{0x46, 0x01, 1, 1, .Other, OP_TYPE_OR, "orl a, @r%", {.Indirect, .None, .None}},
	{0x48, 0x07, 1, 1, .Other, OP_TYPE_OR, "orl a, r%", {.Register, .None, .None}},
	{0x50, 0, 2, 2, .Branch_No_Carry, OP_TYPE_CJMP, "jnc %", {.Relative_Target, .None, .None}},
	{0x52, 0, 2, 1, .Other, OP_TYPE_AND, "anl %, a", {.Direct, .None, .None}},
	{0x53, 0, 3, 2, .Other, OP_TYPE_AND, "anl %, #%", {.Direct, .Immediate, .None}},
	{0x54, 0, 2, 1, .Other, OP_TYPE_AND, "anl a, #%", {.Immediate, .None, .None}},
	{0x55, 0, 2, 1, .Other, OP_TYPE_AND, "anl a, %", {.Direct, .None, .None}},
	{0x56, 0x01, 1, 1, .Other, OP_TYPE_AND, "anl a, @r%", {.Indirect, .None, .None}},
	{0x58, 0x07, 1, 1, .Other, OP_TYPE_AND, "anl a, r%", {.Register, .None, .None}},
	{0x60, 0, 2, 2, .Branch_Equal, OP_TYPE_CJMP, "jz %", {.Relative_Target, .None, .None}},
	{0x62, 0, 2, 1, .Other, OP_TYPE_XOR, "xrl %, a", {.Direct, .None, .None}},
	{0x63, 0, 3, 2, .Other, OP_TYPE_XOR, "xrl %, #%", {.Direct, .Immediate, .None}},
	{0x64, 0, 2, 1, .Other, OP_TYPE_XOR, "xrl a, #%", {.Immediate, .None, .None}},
	{0x65, 0, 2, 1, .Other, OP_TYPE_XOR, "xrl a, %", {.Direct, .None, .None}},
	{0x66, 0x01, 1, 1, .Other, OP_TYPE_XOR, "xrl a, @r%", {.Indirect, .None, .None}},
	{0x68, 0x07, 1, 1, .Other, OP_TYPE_XOR, "xrl a, r%", {.Register, .None, .None}},
	{0x70, 0, 2, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "jnz %", {.Relative_Target, .None, .None}},
	{0x72, 0, 2, 2, .Other, OP_TYPE_OR, "orl c, %", {.Bit, .None, .None}},
	{0x73, 0, 1, 2, .Jump, OP_TYPE_UJMP, "jmp @a+dptr", {.None, .None, .None}},
	{0x74, 0, 2, 1, .Other, OP_TYPE_MOV, "mov a, #%", {.Immediate, .None, .None}},
	{0x75, 0, 3, 2, .Other, OP_TYPE_MOV, "mov %, #%", {.Direct, .Immediate, .None}},
	{0x76, 0x01, 2, 1, .Other, OP_TYPE_MOV, "mov @r%, #%", {.Indirect, .Immediate, .None}},
	{0x78, 0x07, 2, 1, .Other, OP_TYPE_MOV, "mov r%, #%", {.Register, .Immediate, .None}},
	{0x80, 0, 2, 2, .Jump, OP_TYPE_JMP, "sjmp %", {.Relative_Target, .None, .None}},
	{0x82, 0, 2, 2, .Other, OP_TYPE_AND, "anl c, %", {.Bit, .None, .None}},
	{0x83, 0, 1, 2, .Other, OP_TYPE_MOV, "movc a, @a+pc", {.None, .None, .None}},
	{0x84, 0, 1, 4, .Other, OP_TYPE_DIV, "div ab", {.None, .None, .None}},
	{0x85, 0, 3, 2, .Other, OP_TYPE_MOV, "mov %, %", {.Direct, .Direct, .None}},
	{0x86, 0x01, 2, 2, .Other, OP_TYPE_MOV, "mov %, @r%", {.Direct, .Indirect, .None}},
	{0x88, 0x07, 2, 2, .Other, OP_TYPE_MOV, "mov %, r%", {.Direct, .Register, .None}},
	{0x90, 0, 3, 2, .Other, OP_TYPE_MOV, "mov dptr, #%", {.Immediate16, .None, .None}},
	{0x92, 0, 2, 2, .Other, OP_TYPE_MOV, "mov %, c", {.Bit, .None, .None}},
	{0x93, 0, 1, 2, .Other, OP_TYPE_MOV, "movc a, @a+dptr", {.None, .None, .None}},
	{0x94, 0, 2, 1, .Other, OP_TYPE_SUB, "subb a, #%", {.Immediate, .None, .None}},
	{0x95, 0, 2, 1, .Other, OP_TYPE_SUB, "subb a, %", {.Direct, .None, .None}},
	{0x96, 0x01, 1, 1, .Other, OP_TYPE_SUB, "subb a, @r%", {.Indirect, .None, .None}},
	{0x98, 0x07, 1, 1, .Other, OP_TYPE_SUB, "subb a, r%", {.Register, .None, .None}},
	{0xa0, 0, 2, 2, .Other, OP_TYPE_OR, "orl c, /%", {.Bit, .None, .None}},
	{0xa2, 0, 2, 1, .Other, OP_TYPE_MOV, "mov c, %", {.Bit, .None, .None}},
	{0xa3, 0, 1, 2, .Other, OP_TYPE_ADD, "inc dptr", {.None, .None, .None}},
	{0xa4, 0, 1, 4, .Other, OP_TYPE_MUL, "mul ab", {.None, .None, .None}},
	{0xa6, 0x01, 2, 2, .Other, OP_TYPE_MOV, "mov @r%, %", {.Indirect, .Direct, .None}},
	{0xa8, 0x07, 2, 2, .Other, OP_TYPE_MOV, "mov r%, %", {.Register, .Direct, .None}},
	{0xb0, 0, 2, 2, .Other, OP_TYPE_AND, "anl c, /%", {.Bit, .None, .None}},
	{0xb2, 0, 2, 1, .Other, OP_TYPE_CPL, "cpl %", {.Bit, .None, .None}},
	{0xb3, 0, 1, 1, .Other, OP_TYPE_CPL, "cpl c", {.None, .None, .None}},
	{0xb4, 0, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "cjne a, #%, %", {.Immediate, .Relative_Target, .None}},
	{0xb5, 0, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "cjne a, %, %", {.Direct, .Relative_Target, .None}},
	{0xb6, 0x01, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP | OP_TYPE_IND, "cjne @r%, #%, %", {.Indirect, .Immediate, .Relative_Target}},
	{0xb8, 0x07, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "cjne r%, #%, %", {.Register, .Immediate, .Relative_Target}},
	{0xc0, 0, 2, 2, .Push, OP_TYPE_PUSH | OP_TYPE_MEM, "push %", {.Direct, .None, .None}},
	{0xc2, 0, 2, 1, .Other, OP_TYPE_IO, "clr %", {.Bit, .None, .None}},
	{0xc3, 0, 1, 1, .Other, OP_TYPE_IO, "clr c", {.None, .None, .None}},
	{0xc4, 0, 1, 1, .Other, OP_TYPE_XCHG, "swap a", {.None, .None, .None}},
	{0xc5, 0, 2, 1, .Other, OP_TYPE_XCHG, "xch a, %", {.Direct, .None, .None}},
	{0xc6, 0x01, 1, 1, .Other, OP_TYPE_XCHG, "xch a, @r%", {.Indirect, .None, .None}},
	{0xc8, 0x07, 1, 1, .Other, OP_TYPE_XCHG, "xch a, r%", {.Register, .None, .None}},
	{0xd0, 0, 2, 2, .Pop, OP_TYPE_POP | OP_TYPE_MEM, "pop %", {.Direct, .None, .None}},
	{0xd2, 0, 2, 1, .Other, OP_TYPE_IO, "setb %", {.Bit, .None, .None}},
	{0xd3, 0, 1, 1, .Other, OP_TYPE_IO, "setb c", {.None, .None, .None}},
	{0xd4, 0, 1, 1, .Other, OP_TYPE_CAST, "da a", {.None, .None, .None}},
	{0xd5, 0, 3, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "djnz %, %", {.Direct, .Relative_Target, .None}},
	{0xd6, 0x01, 1, 1, .Other, OP_TYPE_XCHG, "xchd a, @r%", {.Indirect, .None, .None}},
	{0xd8, 0x07, 2, 2, .Branch_Not_Equal, OP_TYPE_CJMP, "djnz r%, %", {.Register, .Relative_Target, .None}},
	{0xe0, 0, 1, 2, .Other, OP_TYPE_MOV, "movx a, @dptr", {.None, .None, .None}},
	{0xe2, 0x01, 1, 2, .Other, OP_TYPE_MOV, "movx a, @r%", {.Indirect, .None, .None}},
	{0xe4, 0, 1, 1, .Other, OP_TYPE_IO, "clr a", {.None, .None, .None}},
	{0xe5, 0, 2, 1, .Other, OP_TYPE_MOV, "mov a, %", {.Direct, .None, .None}},
	{0xe6, 0x01, 1, 1, .Other, OP_TYPE_MOV, "mov a, @r%", {.Indirect, .None, .None}},
	{0xe8, 0x07, 1, 1, .Other, OP_TYPE_MOV, "mov a, r%", {.Register, .None, .None}},
	{0xf0, 0, 1, 2, .Other, OP_TYPE_MOV, "movx @dptr, a", {.None, .None, .None}},
	{0xf2, 0x01, 1, 2, .Other, OP_TYPE_MOV, "movx @r%, a", {.Indirect, .None, .None}},
	{0xf4, 0, 1, 1, .Other, OP_TYPE_CPL, "cpl a", {.None, .None, .None}},
	{0xf5, 0, 2, 1, .Other, OP_TYPE_MOV, "mov %, a", {.Direct, .None, .None}},
	{0xf6, 0x01, 1, 1, .Other, OP_TYPE_MOV, "mov @r%, a", {.Indirect, .None, .None}},
	{0xf8, 0x07, 1, 1, .Other, OP_TYPE_MOV, "mov r%, a", {.Register, .None, .None}},
	{0xff, 0, 0, 1, .Other, OP_TYPE_ILL, "", {.None, .None, .None}},
}

// Registers by their direct address, "" if there is no name.
@(rodata, private = "file")
REGISTER_NAMES := #partial [256]string {
	0x00 = "r0",
	0x01 = "r1",
	0x02 = "r2",
	0x03 = "r3",
	0x04 = "r4",
	0x05 = "r5",
	0x06 = "r6",
	0x07 = "r7",
	0x80 = "p0",
	0x81 = "sp",
	0x82 = "dpl",
	0x83 = "dph",
	0x87 = "pcon",
	0x88 = "tcon",
	0x89 = "tmod",
	0x8a = "tl0",
	0x8b = "tl1",
	0x8c = "th0",
	0x8d = "th1",
	0x90 = "p1",
	0x98 = "scon",
	0x99 = "sbuf",
	0xa0 = "p2",
	0xa8 = "ie",
	0xb0 = "p3",
	0xb8 = "ip",
	0xd0 = "psw",
	0xe0 = "acc",
	0xf0 = "b",
}

i8051_find :: proc "contextless" (first: u8) -> ^I8051_Instruction {
	last := len(I8051_INSTRUCTIONS) - 1
	for i in 0 ..< last {
		if I8051_INSTRUCTIONS[i].opcode == first &~ I8051_INSTRUCTIONS[i].mask {
			return &I8051_INSTRUCTIONS[i]
		}
	}
	return &I8051_INSTRUCTIONS[last]
}

i8051_id :: proc "contextless" (instruction: ^I8051_Instruction) -> c.int {
	return c.int((uintptr(instruction) - uintptr(&I8051_INSTRUCTIONS[0])) / size_of(I8051_Instruction))
}

// The upper bits of an address do not take part in the arithmetic.
@(private = "file")
in_bank :: proc "contextless" (address: u64, offset: u16) -> u64 {
	return address &~ 0xffff | u64(offset)
}

// The operands of an instruction which is complete, in the order of the text.
i8051_decode :: proc "contextless" (
	instruction: ^I8051_Instruction,
	code: []u8,
	address: u64,
) -> (
	operands: [3]I8051_Operand,
) {
	next := u16(address) + u16(instruction.size)
	position := 1
	for kind, i in instruction.operands {
		value: u64
		switch kind {
		case .None:
			continue
		case .Indirect, .Register:
			value = u64(code[0] & instruction.mask)
		case .Page_Target:
			value = in_bank(address, next & 0xf800 | u16(code[0] & 0xe0) << 3 | u16(code[1]))
		case .Long_Target:
			value = in_bank(address, u16(code[1]) << 8 | u16(code[2]))
		case .Relative_Target:
			value = in_bank(address, next + u16(i16(i8(code[position]))))
		case .Immediate16:
			value = u64(code[1]) << 8 | u64(code[2])
		case .Direct, .Bit, .Immediate:
			value = u64(code[position])
			position += 1
		}
		operands[i] = {kind, value}
	}
	if code[0] == I8051_MOV_DIRECT_DIRECT {
		operands[0], operands[1] = operands[1], operands[0]
	}
	return
}

// The direct address of the byte with a bit.
i8051_bit_byte :: proc "contextless" (bit: u8) -> u8 {
	if bit < 0x80 {
		return 0x20 + bit >> 3
	}
	return bit & 0xf8
}

@(private = "file")
Writer :: struct {
	text:   ^[I8051_TEXT_SIZE]u8,
	length: int,
}

@(private = "file")
write_byte :: proc "contextless" (w: ^Writer, character: u8) {
	w.text[w.length] = character
	w.length += 1
}

@(private = "file")
write_hex :: proc "contextless" (w: ^Writer, value: u32, digits: int) {
	digits := digits
	for digits < 8 && value >> (4 * u32(digits)) != 0 {
		digits += 1
	}
	write_byte(w, '0')
	write_byte(w, 'x')
	for i := digits - 1; i >= 0; i -= 1 {
		digit := u8(value >> (4 * u32(i)) & 0xf)
		write_byte(w, digit + ('0' if digit < 10 else 'a' - 10))
	}
}

@(private = "file")
write_direct :: proc "contextless" (w: ^Writer, address: u8) {
	name := REGISTER_NAMES[address]
	if name == "" {
		write_hex(w, u32(address), 2)
	}
	for character in transmute([]u8)name {
		write_byte(w, character)
	}
}

// The code has to be complete.
i8051_print :: proc "contextless" (
	text: ^[I8051_TEXT_SIZE]u8,
	instruction: ^I8051_Instruction,
	code: []u8,
	address: u64,
) -> cstring {
	w := Writer{text, 0}
	operands := i8051_decode(instruction, code, address)
	next := 0
	for character in transmute([]u8)instruction.text {
		if character != '%' {
			write_byte(&w, character)
			continue
		}
		operand := operands[next]
		next += 1
		switch operand.kind {
		case .None:
		case .Indirect, .Register:
			write_byte(&w, '0' + u8(operand.value))
		case .Page_Target, .Long_Target, .Relative_Target, .Immediate16:
			write_hex(&w, u32(operand.value), 4)
		case .Immediate:
			write_hex(&w, u32(operand.value), 2)
		case .Direct:
			write_direct(&w, u8(operand.value))
		case .Bit:
			write_direct(&w, i8051_bit_byte(u8(operand.value)))
			write_byte(&w, '.')
			write_byte(&w, '0' + u8(operand.value & 7))
		}
	}
	write_byte(&w, 0)
	return cstring(&text[0])
}
