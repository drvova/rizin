// SPDX-FileCopyrightText: 2014 Fedor Sakharov <fedor.sakharov@gmail.com>
// SPDX-FileCopyrightText: 2015 Mauro Matteo Cascella <mauromatteo.cascella@gmail.com>
// SPDX-FileCopyrightText: 2016 Mitchell Johnson <ehntoo@gmail.com>
// SPDX-FileCopyrightText: 2018 Neven Sajko <nsajko@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The instructions of the TI MSP430. They are one little-endian word of 16 bits
// long, and one more for each operand which needs an offset, an address or a
// number.
//
// Many instructions of the assembly language are encoded as another one with
// special operands: "ret" is "mov @sp+, pc". The decoder returns these emulated
// instructions as operations of their own.
package rz_arch

import "core:c"
import util "rz:util/odin"

MSP430_PC :: 0
MSP430_SP :: 1
MSP430_SR :: 2
MSP430_CG :: 3

@(rodata)
MSP430_REGISTERS := [16]cstring{"pc", "sp", "sr", "cg", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}

Msp430_Operation :: enum u8 {
	Invalid,
	Jump,
	// One operand, which is the destination
	Rrc,
	Swpb,
	Rra,
	Sxt,
	Push,
	Call,
	Reti,
	// Two operands
	Mov,
	Add,
	Addc,
	Subc,
	Sub,
	Cmp,
	Dadd,
	Bit,
	Bic,
	Bis,
	Xor,
	And,
	// Emulated
	Adc,
	Br,
	Clr,
	Clrn,
	Clrz,
	Dadc,
	Dec,
	Decd,
	Dint,
	Eint,
	Inc,
	Incd,
	Inv,
	Nop,
	Pop,
	Ret,
	Rla,
	Rlc,
	Sbc,
	Setc,
	Setn,
	Setz,
	Tst,
}

// In the order of the encoding.
Msp430_Condition :: enum u8 {
	Not_Zero,
	Zero,
	No_Carry,
	Carry,
	Negative,
	Greater_Equal,
	Less,
	Always,
}

Msp430_Mode :: enum u8 {
	// The contents of the register
	Register,
	// Memory at the register plus the value
	Indexed,
	// Memory at the extension word plus the value
	Symbolic,
	// Memory at the value
	Absolute,
	// Memory at the register
	Indirect,
	// The same, and the register is incremented afterwards
	Autoincrement,
	// The value, which is in an extension word
	Immediate,
	// The value, which is encoded with the registers SR and CG
	Constant,
}

Msp430_Operand :: struct {
	mode:     Msp430_Mode,
	register: u8,
	// From the start of the instruction to the extension word
	offset:   u8,
	value:    u16,
}

// The operands stay the encoded ones if the operation is an emulated one.
Msp430_Instruction :: struct {
	operation:    Msp430_Operation,
	is_byte:      bool,
	// Only for jumps
	condition:    Msp430_Condition,
	// Of a jump: from the instruction to the target
	displacement: i16,
	source:       Msp430_Operand,
	destination:  Msp430_Operand,
	size:         c.int,
}

@(private = "file")
Shown_Operands :: enum u8 {
	None,
	Source,
	Destination,
	Both,
}

@(private = "file")
Description :: struct {
	name:     cstring,
	operands: Shown_Operands,
}

@(rodata, private = "file")
DESCRIPTIONS := [Msp430_Operation]Description {
	.Invalid = {"invalid", .None},
	.Jump    = {"", .None},
	.Rrc     = {"rrc", .Destination},
	.Swpb    = {"swpb", .Destination},
	.Rra     = {"rra", .Destination},
	.Sxt     = {"sxt", .Destination},
	.Push    = {"push", .Destination},
	.Call    = {"call", .Destination},
	.Reti    = {"reti", .None},
	.Mov     = {"mov", .Both},
	.Add     = {"add", .Both},
	.Addc    = {"addc", .Both},
	.Subc    = {"subc", .Both},
	.Sub     = {"sub", .Both},
	.Cmp     = {"cmp", .Both},
	.Dadd    = {"dadd", .Both},
	.Bit     = {"bit", .Both},
	.Bic     = {"bic", .Both},
	.Bis     = {"bis", .Both},
	.Xor     = {"xor", .Both},
	.And     = {"and", .Both},
	.Adc     = {"adc", .Destination},
	.Br      = {"br", .Source},
	.Clr     = {"clr", .Destination},
	.Clrn    = {"clrn", .None},
	.Clrz    = {"clrz", .None},
	.Dadc    = {"dadc", .Destination},
	.Dec     = {"dec", .Destination},
	.Decd    = {"decd", .Destination},
	.Dint    = {"dint", .None},
	.Eint    = {"eint", .None},
	.Inc     = {"inc", .Destination},
	.Incd    = {"incd", .Destination},
	.Inv     = {"inv", .Destination},
	.Nop     = {"nop", .None},
	.Pop     = {"pop", .Destination},
	.Ret     = {"ret", .None},
	.Rla     = {"rla", .Source},
	.Rlc     = {"rlc", .Source},
	.Sbc     = {"sbc", .Destination},
	.Setc    = {"setc", .None},
	.Setn    = {"setn", .None},
	.Setz    = {"setz", .None},
	.Tst     = {"tst", .Destination},
}

@(rodata, private = "file")
JUMP_NAMES := [Msp430_Condition]cstring {
	.Not_Zero      = "jnz",
	.Zero          = "jeq",
	.No_Carry      = "jnc",
	.Carry         = "jc",
	.Negative      = "jn",
	.Greater_Equal = "jge",
	.Less          = "jl",
	.Always        = "jmp",
}

@(private = "file")
read_word :: proc "contextless" (data: []u8, offset: int) -> (word: u16, ok: bool) {
	if len(data) < offset + 2 {
		return 0, false
	}
	return u16(data[offset]) | u16(data[offset + 1]) << 8, true
}

// Decode the destination of an instruction with two operands: its mode is only
// one bit wide, and it is never a constant.
@(private = "file")
decode_destination :: proc "contextless" (mode, register: u8) -> (operand: Msp430_Operand) {
	operand.register = register
	switch {
	case mode == 0:
		operand.mode = .Register
	case register == MSP430_PC:
		operand.mode = .Symbolic
	case register == MSP430_SR:
		operand.mode = .Absolute
	case:
		operand.mode = .Indexed
	}
	return
}

@(private = "file")
decode_operand :: proc "contextless" (mode, register: u8) -> (operand: Msp430_Operand) {
	operand.register = register
	if register == MSP430_CG {
		operand.mode = .Constant
		switch mode {
		case 0, 1, 2:
			operand.value = u16(mode)
		case:
			operand.value = 0xffff
		}
		return
	}
	switch mode {
	case 0, 1:
		return decode_destination(mode, register)
	case 2:
		if register == MSP430_SR {
			operand.mode = .Constant
			operand.value = 4
		} else {
			operand.mode = .Indirect
		}
	case:
		switch register {
		case MSP430_PC:
			operand.mode = .Immediate
		case MSP430_SR:
			operand.mode = .Constant
			operand.value = 8
		case:
			operand.mode = .Autoincrement
		}
	}
	return
}

// Read the extension word of the operand if it has one.
@(private = "file")
extend :: proc "contextless" (instruction: ^Msp430_Instruction, operand: ^Msp430_Operand, data: []u8) -> (ok: bool) {
	#partial switch operand.mode {
	case .Indexed, .Symbolic, .Absolute, .Immediate:
		operand.offset = u8(instruction.size)
		operand.value = read_word(data, int(instruction.size)) or_return
		instruction.size += 2
	}
	return true
}

@(private = "file")
is_same_place :: proc "contextless" (a, b: ^Msp430_Operand) -> bool {
	if a.mode != b.mode || a.register != b.register {
		return false
	}
	#partial switch a.mode {
	case .Register:
		return true
	case .Indexed, .Absolute:
		return a.value == b.value
	case .Symbolic:
		return a.value + u16(a.offset) == b.value + u16(b.offset)
	}
	return false
}

@(private = "file")
is_register :: proc "contextless" (operand: ^Msp430_Operand, register: u8) -> bool {
	return operand.mode == .Register && operand.register == register
}

// The emulated operation of an instruction with two operands, or its own one.
@(private = "file")
emulated_operation :: proc "contextless" (instruction: ^Msp430_Instruction) -> Msp430_Operation {
	source, destination := &instruction.source, &instruction.destination
	is_constant := source.mode == .Constant
	#partial switch instruction.operation {
	case .Mov:
		switch {
		case is_constant && source.value == 0:
			return .Nop if is_register(destination, MSP430_CG) else .Clr
		case source.mode == .Autoincrement && source.register == MSP430_SP:
			return .Ret if is_register(destination, MSP430_PC) && !instruction.is_byte else .Pop
		case is_register(destination, MSP430_PC) && !instruction.is_byte:
			return .Br
		}
	case .Add:
		switch {
		case is_constant && source.value == 1:
			return .Inc
		case is_constant && source.value == 2:
			return .Incd
		case is_same_place(source, destination):
			return .Rla
		}
	case .Addc:
		switch {
		case is_constant && source.value == 0:
			return .Adc
		case is_same_place(source, destination):
			return .Rlc
		}
	case .Sub:
		switch {
		case is_constant && source.value == 1:
			return .Dec
		case is_constant && source.value == 2:
			return .Decd
		}
	case .Subc:
		if is_constant && source.value == 0 {
			return .Sbc
		}
	case .Dadd:
		if is_constant && source.value == 0 {
			return .Dadc
		}
	case .Cmp:
		if is_constant && source.value == 0 {
			return .Tst
		}
	case .Xor:
		if is_constant && source.value == 0xffff {
			return .Inv
		}
	case .Bic, .Bis:
		if !is_constant || !is_register(destination, MSP430_SR) || instruction.is_byte {
			break
		}
		is_set := instruction.operation == .Bis
		switch source.value {
		case 1:
			if is_set {
				return .Setc
			}
		case 2:
			return .Setz if is_set else .Clrz
		case 4:
			return .Setn if is_set else .Clrn
		case 8:
			return .Eint if is_set else .Dint
		}
	}
	return instruction.operation
}

@(private = "file")
decode_one_operand :: proc "contextless" (instruction: ^Msp430_Instruction, word: u16, data: []u8) -> bool {
	code := u8(word >> 7 & 0x1f)
	if code > u8(Msp430_Operation.Reti) - u8(Msp430_Operation.Rrc) {
		return false
	}
	instruction.operation = Msp430_Operation(u8(Msp430_Operation.Rrc) + code)
	instruction.is_byte = word & 0x40 != 0
	#partial switch instruction.operation {
	case .Reti:
		return true
	case .Swpb, .Sxt, .Call:
		// They only exist for words
		if instruction.is_byte {
			return false
		}
	}
	instruction.destination = decode_operand(u8(word >> 4 & 3), u8(word & 0xf))
	return extend(instruction, &instruction.destination, data)
}

@(private = "file")
decode_two_operands :: proc "contextless" (instruction: ^Msp430_Instruction, word: u16, data: []u8) -> bool {
	// The first one has the code 4
	instruction.operation = Msp430_Operation(u8(Msp430_Operation.Mov) + u8(word >> 12) - 4)
	instruction.is_byte = word & 0x40 != 0
	instruction.source = decode_operand(u8(word >> 4 & 3), u8(word >> 8 & 0xf))
	instruction.destination = decode_destination(u8(word >> 7 & 1), u8(word & 0xf))
	if !extend(instruction, &instruction.source, data) || !extend(instruction, &instruction.destination, data) {
		return false
	}
	instruction.operation = emulated_operation(instruction)
	return true
}

// An unknown or incomplete instruction has the operation Invalid and the size 2.
// It is only an error if there are not even 2 bytes.
msp430_decode :: proc "contextless" (data: []u8) -> (instruction: Msp430_Instruction, ok: bool) {
	word := read_word(data, 0) or_return
	instruction.size = 2
	is_valid := false
	switch word >> 12 {
	case 0:
	case 1:
		is_valid = decode_one_operand(&instruction, word, data)
	case 2, 3:
		instruction.operation = .Jump
		instruction.condition = Msp430_Condition(word >> 10 & 7)
		// Signed, in words, and relative to the next instruction
		instruction.displacement = (i16(word << 6) >> 6) * 2 + 2
		is_valid = true
	case:
		is_valid = decode_two_operands(&instruction, word, data)
	}
	if !is_valid {
		return {operation = .Invalid, size = 2}, true
	}
	return instruction, true
}

@(private = "file")
append_operand :: proc "contextless" (buffer: ^util.String_Buffer, operand: ^Msp430_Operand) {
	name, value := MSP430_REGISTERS[operand.register & 0xf], c.int(operand.value)
	switch operand.mode {
	case .Register:
		util.rz_strbuf_append(buffer, name)
	case .Indexed:
		util.rz_strbuf_appendf(buffer, "0x%x(%s)", value, name)
	case .Symbolic:
		util.rz_strbuf_appendf(buffer, "0x%04x", value)
	case .Absolute:
		util.rz_strbuf_appendf(buffer, "&0x%04x", value)
	case .Indirect:
		util.rz_strbuf_appendf(buffer, "@%s", name)
	case .Autoincrement:
		util.rz_strbuf_appendf(buffer, "@%s+", name)
	case .Immediate:
		util.rz_strbuf_appendf(buffer, "#0x%04x", value)
	case .Constant:
		util.rz_strbuf_appendf(buffer, "#%d", c.int(i16(operand.value)))
	}
}

// Set the text of the buffer.
msp430_print :: proc "contextless" (buffer: ^util.String_Buffer, instruction: ^Msp430_Instruction) {
	if instruction.operation == .Jump {
		distance := c.int(instruction.displacement)
		// The jump to the instruction itself has a negative offset, too
		sign: cstring = "-" if distance <= 0 else "+"
		util.rz_strbuf_setf(buffer, "%s $%s0x%04x", JUMP_NAMES[instruction.condition], sign, abs(distance))
		return
	}
	description := &DESCRIPTIONS[instruction.operation]
	util.rz_strbuf_set(buffer, description.name)
	if description.operands == .None {
		return
	}
	util.rz_strbuf_append(buffer, ".b " if instruction.is_byte else " ")
	switch description.operands {
	case .None:
	case .Source:
		append_operand(buffer, &instruction.source)
	case .Destination:
		append_operand(buffer, &instruction.destination)
	case .Both:
		append_operand(buffer, &instruction.source)
		util.rz_strbuf_append(buffer, ", ")
		append_operand(buffer, &instruction.destination)
	}
}
