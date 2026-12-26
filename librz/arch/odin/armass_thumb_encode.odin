// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The encodings of Thumb. An instruction of 32 bits has its first halfword in the
// upper half of the result, which is never 0.
package rz_arch

@(private = "file")
SET_FLAGS :: 1 << 20
// The data processing with a constant, with a shifted register, and the variant of
// add and sub with a constant of 12 bits
@(private = "file")
CONSTANT :: 0xf000_0000
@(private = "file")
SHIFTED_REGISTER :: 0xea00_0000
@(private = "file")
PLAIN_CONSTANT :: 0x0100_0000
// The field wide of sub and cmp
@(private = "file")
SUBTRACT :: 0x01a0_0000
@(private = "file")
SHIFT_TYPE :: 0x30

@(private = "file")
SP :: 13

@(private = "file")
register :: proc "contextless" (line: ^Armass_Thumb_Line, operand: int) -> u32 {
	return line.operands[operand].register
}

@(private = "file")
number :: proc "contextless" (line: ^Armass_Thumb_Line, operand: int) -> u32 {
	return u32(line.operands[operand].value)
}

@(private = "file")
kinds :: proc "contextless" (line: ^Armass_Thumb_Line) -> string {
	return string(line.kinds[:line.count])
}

@(private = "file")
set_flags :: proc "contextless" (line: ^Armass_Thumb_Line) -> u32 {
	return SET_FLAGS if line.sets_flags else 0
}

// Inserts the destination as first source if it was left out.
@(private = "file")
repeat_destination :: proc "contextless" (line: ^Armass_Thumb_Line) {
	switch kinds(line) {
	case "r#", "rr", "rrs":
		for i := line.count; i > 0; i -= 1 {
			line.operands[i] = line.operands[i - 1]
			line.kinds[i] = line.kinds[i - 1]
		}
		line.count += 1
	}
}

// Returns the bits of an optional shift, which is the last operand.
@(private = "file")
shift :: proc "contextless" (line: ^Armass_Thumb_Line, operand: int) -> u32 {
	return number(line, operand) if line.count > operand else 0
}

// Whether the encoding with 16 bits and fields of 3 bits is possible.
@(private = "file")
fits_low :: proc "contextless" (line: ^Armass_Thumb_Line, first, second: u32) -> bool {
	return first < 8 && second < 8 && !line.is_wide
}

// The first register in the encodings with 16 bits which have four bits for it.
@(private = "file")
split_register :: proc "contextless" (register: u32) -> u32 {
	return register & 7 | register >> 3 << 7
}

@(private = "file")
constant_bits :: proc "contextless" (value: u32) -> u32 {
	return (value >> 11 & 1) << 26 | (value >> 8 & 7) << 12 | value & 0xff
}

@(private = "file")
half_constant_bits :: proc "contextless" (value: u32) -> u32 {
	return (value >> 12 & 0xf) << 16 | constant_bits(value)
}

// Encodes a constant of 32 bits: a repeated byte, or 8 bits which are rotated.
@(private = "file")
modified_constant :: proc "contextless" (value: u32) -> (bits: u32, ok: bool) {
	low, high := value & 0xff, value >> 8 & 0xff
	switch value {
	case low:
		return low, true
	case low * 0x0001_0001:
		return 1 << 12 | low, true
	case high * 0x0100_0100:
		return 2 << 12 | high, true
	case low * 0x0101_0101:
		return 3 << 12 | low, true
	}
	for rotation: u32 = 8; rotation < 32; rotation += 1 {
		rotated := value << rotation | value >> (32 - rotation)
		if rotated >= 0x80 && rotated <= 0xff {
			return constant_bits(rotation << 7 | rotated & 0x7f), true
		}
	}
	return
}

@(private = "file")
three_registers :: proc "contextless" (code: u32, line: ^Armass_Thumb_Line) -> u32 {
	return code | register(line, 1) << 16 | register(line, 0) << 8 | register(line, 2)
}

@(private = "file")
encode_data :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	is_reverse := instruction.form == .Reverse_Subtract
	narrow := u32(instruction.narrow)
	first, second := register(line, 0), register(line, 1)
	if kinds(line) == "rr" && narrow != 0 && !is_reverse && fits_low(line, first, second) {
		return narrow | second << 3 | first, true
	}
	repeat_destination(line)
	second = register(line, 1)
	flags := set_flags(line)
	switch kinds(line) {
	case "rr#":
		if is_reverse && line.operands[2].value == 0 && fits_low(line, first, second) {
			return narrow | second << 3 | first, true
		}
		constant := modified_constant(number(line, 2)) or_return
		return CONSTANT | instruction.wide | flags | second << 16 | first << 8 | constant, true
	case "rrr", "rrrs":
		return three_registers(SHIFTED_REGISTER | instruction.wide | flags | shift(line, 3), line), true
	}
	return
}

@(private = "file")
encode_arithmetic_constant :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	destination, source, value := register(line, 0), register(line, 1), number(line, 2)
	is_subtract := instruction.wide == SUBTRACT
	is_plain := instruction.form == .Arithmetic_Wide
	if is_subtract && destination == ARMASS_PC && source == ARMASS_PC - 1 && value < 256 {
		// The return from an exception, which always sets the flags
		return 0xf3de_8f00 | value, true
	}
	if !is_plain && !line.is_wide {
		if source == SP && !line.sets_flags && value & 3 == 0 {
			if !is_subtract && destination < 8 && value < 1024 {
				return 0xa800 | destination << 8 | value >> 2, true
			}
			if destination == SP && value < 512 {
				return (0xb080 if is_subtract else 0xb000) | value >> 2, true
			}
		}
		if destination < 8 && source < 8 && value < 8 {
			return (0x1e00 if is_subtract else 0x1c00) | value << 6 | source << 3 | destination, true
		}
		if destination < 8 && source == destination && value < 256 {
			return (0x3800 if is_subtract else 0x3000) | destination << 8 | value, true
		}
	}
	code = CONSTANT | source << 16 | destination << 8
	// The encoding of a constant with a rotation is not defined for the program counter.
	if !is_plain && source != ARMASS_PC {
		if constant, is_modified := modified_constant(value); is_modified {
			return code | instruction.wide | set_flags(line) | constant, true
		}
	}
	if value > 4095 || line.sets_flags {
		return 0, false
	}
	return code | PLAIN_CONSTANT * 2 | (0x00a0_0000 if is_subtract else 0) | constant_bits(value), true
}

@(private = "file")
encode_arithmetic :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	repeat_destination(line)
	switch kinds(line) {
	case "rr#":
		return encode_arithmetic_constant(instruction, line)
	case "rrr", "rrrs":
		if instruction.form == .Arithmetic_Wide {
			return
		}
	case:
		return
	}
	destination, first, second := register(line, 0), register(line, 1), register(line, 2)
	bits := shift(line, 3)
	is_subtract := instruction.wide == SUBTRACT
	if !line.is_wide && bits == 0 {
		if destination < 8 && first < 8 && second < 8 {
			return (0x1a00 if is_subtract else 0x1800) | second << 6 | first << 3 | destination, true
		}
		if !is_subtract && !line.sets_flags {
			if first == SP && destination == second {
				return 0x4468 | split_register(destination), true
			}
			if destination == first {
				return 0x4400 | split_register(destination) | second << 3, true
			}
		}
	}
	return three_registers(SHIFTED_REGISTER | instruction.wide | set_flags(line) | bits, line), true
}

@(private = "file")
encode_compare :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	first, second := register(line, 0), register(line, 1)
	is_subtract := instruction.wide == SUBTRACT
	code = instruction.wide | SET_FLAGS | first << 16 | 0xf00
	switch kinds(line) {
	case "r#":
		value := number(line, 1)
		if is_subtract && value < 256 && first < 8 && !line.is_wide {
			return 0x2800 | first << 8 | value, true
		}
		return CONSTANT | code | (modified_constant(value) or_return), true
	case "rr":
		if instruction.narrow != 0 && fits_low(line, first, second) {
			return u32(instruction.narrow) | second << 3 | first, true
		}
		if is_subtract && !line.is_wide {
			return 0x4500 | split_register(first) | second << 3, true
		}
		return SHIFTED_REGISTER | code | second, true
	case "rrs":
		return SHIFTED_REGISTER | code | shift(line, 2) | second, true
	}
	return 0, false
}

@(private = "file")
encode_move :: proc "contextless" (line: ^Armass_Thumb_Line) -> (code: u32, ok: bool) {
	destination := register(line, 0)
	flags := set_flags(line)
	switch kinds(line) {
	case "r#":
		value := number(line, 1)
		if value < 256 && destination < 8 && !line.is_wide {
			return 0x2000 | destination << 8 | value, true
		}
		if constant, is_modified := modified_constant(value); is_modified {
			return 0xf04f_0000 | flags | destination << 8 | constant, true
		}
		// movw
		return 0xf240_0000 | destination << 8 | half_constant_bits(value), !line.sets_flags && value <= 0xffff
	case "rr":
		source := register(line, 1)
		if !line.sets_flags && !line.is_wide {
			return 0x4600 | split_register(destination) | source << 3, true
		}
		if fits_low(line, destination, source) {
			return source << 3 | destination, true
		}
		return 0xea4f_0000 | flags | destination << 8 | source, true
	}
	return
}

@(private = "file")
encode_move_not :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	destination, source := register(line, 0), register(line, 1)
	code = instruction.wide | set_flags(line) | 0xf_0000 | destination << 8
	switch kinds(line) {
	case "r#":
		return CONSTANT | code | (modified_constant(number(line, 1)) or_return), true
	case "rr", "rrs":
		bits := shift(line, 2)
		if bits == 0 && fits_low(line, destination, source) {
			return u32(instruction.narrow) | source << 3 | destination, true
		}
		return SHIFTED_REGISTER | code | bits | source, true
	}
	return 0, false
}

@(private = "file")
encode_shift :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	LEFT :: 0
	ROTATE :: 3
	type := instruction.wide
	destination, source := register(line, 0), register(line, 1)
	flags := set_flags(line)
	if kinds(line) == "rr#" {
		amount := number(line, 2)
		if amount > (31 if type == LEFT || type == ROTATE else 32) || type == ROTATE && amount == 0 {
			return
		}
		if type != ROTATE && fits_low(line, destination, source) {
			narrow_type := type if amount != 0 else LEFT
			return narrow_type << 11 | (amount & 31) << 6 | source << 3 | destination, true
		}
		return 0xea4f_0000 | flags | destination << 8 | armass_thumb_shift_bits(type, amount) | source, true
	}
	if kinds(line) == "rr" {
		if fits_low(line, destination, source) {
			return u32(instruction.narrow) | source << 3 | destination, true
		}
		repeat_destination(line)
	}
	if kinds(line) != "rrr" {
		return
	}
	return three_registers(0xfa00_f000 | type << 21 | flags, line), true
}

// Returns the distance to the target of a branch.
@(private = "file")
branch_offset :: proc "contextless" (line: ^Armass_Thumb_Line, operand: int, limit: i32) -> (offset: i32, ok: bool) {
	offset = i32(number(line, operand) - 4 - line.address)
	return offset, offset & 1 == 0 && offset >= -limit && offset < limit
}

@(private = "file")
long_branch_bits :: proc "contextless" (offset: i32) -> u32 {
	bits := u32(offset)
	sign := bits >> 31
	// The bits below the sign are inverted unless they are equal to it.
	first := bits >> 23 & 1 ~ sign ~ 1
	second := bits >> 22 & 1 ~ sign ~ 1
	return sign << 26 | (bits >> 12 & 0x3ff) << 16 | first << 13 | second << 11 | bits >> 1 & 0x7ff
}

@(private = "file")
encode_branch_condition :: proc "contextless" (line: ^Armass_Thumb_Line) -> (code: u32, ok: bool) {
	if kinds(line) != "#" {
		return
	}
	if line.condition >= ARMASS_ALWAYS {
		offset := branch_offset(line, 0, 1 << 24) or_return
		if offset >= -2048 && offset < 2048 && !line.is_wide {
			return 0xe000 | u32(offset) >> 1 & 0x7ff, true
		}
		return 0xf000_9000 | long_branch_bits(offset), true
	}
	offset := branch_offset(line, 0, 1 << 20) or_return
	bits := u32(offset)
	if offset >= -256 && offset < 256 && !line.is_wide {
		return 0xd000 | line.condition << 8 | bits >> 1 & 0xff, true
	}
	code = 0xf000_8000 | bits >> 31 << 26 | line.condition << 22
	return code | (bits >> 12 & 0x3f) << 16 | (bits >> 18 & 1) << 13 | (bits >> 19 & 1) << 11 | bits >> 1 & 0x7ff, true
}

@(private = "file")
encode_branch_exchange :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	switch kinds(line) {
	case "r":
		return u32(instruction.narrow) | register(line, 0) << 3, true
	case "#":
		offset := branch_offset(line, 0, 1 << 24) or_return
		// It is relative to the aligned program counter, and the target is an
		// instruction of ARM.
		offset = min((offset + i32(line.address & 2)) &~ 3, 1 << 24 - 4)
		return instruction.wide | long_branch_bits(offset), true
	}
	return
}

@(private = "file")
encode_address :: proc "contextless" (line: ^Armass_Thumb_Line) -> (code: u32, ok: bool) {
	if kinds(line) != "r#" {
		return
	}
	destination, offset := register(line, 0), i32(number(line, 1))
	if !line.is_wide && destination < 8 && offset >= 0 && offset < 1024 && offset & 3 == 0 {
		return 0xa000 | destination << 8 | u32(offset) >> 2, true
	}
	if offset <= -4096 || offset >= 4096 {
		return
	}
	return (0xf2af_0000 if offset < 0 else 0xf20f_0000) | destination << 8 | constant_bits(u32(abs(offset))), true
}

// Encodes the position of a bit field, whose two operands follow the registers.
@(private = "file")
encode_bit_field :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	registers := 1 if instruction.form == .Clear_Field else 2
	if kinds(line) != ("r##" if registers == 1 else "rr##") {
		return
	}
	lowest, width := number(line, registers), number(line, registers + 1)
	if lowest > 31 || width < 1 || width > 32 - lowest {
		return
	}
	code = instruction.wide | register(line, 0) << 8 | (lowest >> 2) << 12 | (lowest & 3) << 6
	if registers == 2 {
		code |= register(line, 1) << 16
	}
	if instruction.form == .Bit_Field_Extract {
		return code | width - 1, true
	}
	// bfi with the program counter as source is bfc.
	return code | lowest + width - 1, registers == 1 || register(line, 1) != ARMASS_PC
}

@(private = "file")
encode_multiply :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	repeat_destination(line)
	if kinds(line) != "rrr" {
		return
	}
	destination, first := register(line, 0), register(line, 1)
	if destination == register(line, 2) && fits_low(line, destination, first) {
		return u32(instruction.narrow) | first << 3 | destination, true
	}
	return three_registers(instruction.wide, line), true
}

@(private = "file")
encode_pack :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	LEFT :: 0
	ARITHMETIC_RIGHT :: 0x20
	repeat_destination(line)
	takes_top := instruction.wide & SHIFT_TYPE == ARITHMETIC_RIGHT
	switch kinds(line) {
	case "rrr":
		if takes_top {
			// Without a shift it is pkhbt with swapped sources.
			line.operands[1], line.operands[2] = line.operands[2], line.operands[1]
		}
	case "rrrs":
		if shift(line, 3) & SHIFT_TYPE != (ARITHMETIC_RIGHT if takes_top else LEFT) {
			return
		}
	case:
		return
	}
	return three_registers(instruction.wide &~ SHIFT_TYPE | shift(line, 3), line), true
}

@(private = "file")
encode_saturate :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	IS_UNSIGNED :: 1 << 23
	RIGHT :: 1 << 21
	ARITHMETIC_RIGHT_32 :: 0x20
	switch kinds(line) {
	case "r#r", "r#rs":
	case:
		return
	}
	bits, value := shift(line, 3), number(line, 1)
	if instruction.wide & IS_UNSIGNED == 0 {
		value -= 1
	}
	if bits & 0x10 != 0 || bits == ARITHMETIC_RIGHT_32 {
		return
	}
	if instruction.form == .Saturate_Halves ? bits != 0 || value > 15 : value > 31 {
		return
	}
	code = instruction.wide | register(line, 2) << 16 | register(line, 0) << 8 | bits &~ SHIFT_TYPE | value
	return code | (RIGHT if bits & SHIFT_TYPE != 0 else 0), true
}

// Encodes the rotation by 0, 8, 16 or 24 bits of the instructions which extend a
// part of a register.
@(private = "file")
rotation_bits :: proc "contextless" (bits: u32) -> (rotation: u32, ok: bool) {
	RIGHT :: 0x30
	if bits == 0 {
		return 0, true
	}
	amount := (bits >> 12 & 7) << 2 | bits >> 6 & 3
	return amount >> 3 << 4, bits & SHIFT_TYPE == RIGHT && amount != 0 && amount & 7 == 0
}

@(private = "file")
encode_extend :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	destination, source := register(line, 0), register(line, 1)
	switch kinds(line) {
	case "rr":
		if instruction.narrow != 0 && fits_low(line, destination, source) {
			return u32(instruction.narrow) | source << 3 | destination, true
		}
	case "rrs":
	case:
		return
	}
	return instruction.wide | destination << 8 | (rotation_bits(shift(line, 2)) or_return) | source, true
}

@(private = "file")
encode_processor_state :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	HAS_MODE :: 0x100
	switch kinds(line) {
	case "?":
		interrupts := armass_interrupts(line.operands[0].text) or_return
		if !line.is_wide {
			return u32(instruction.narrow) | interrupts, true
		}
		return instruction.wide | interrupts << 5, true
	case "?#":
		interrupts := armass_interrupts(line.operands[0].text) or_return
		return instruction.wide | HAS_MODE | interrupts << 5 | number(line, 1), number(line, 1) <= 31
	}
	return
}

@(private = "file")
encode_barrier :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	SYSTEM :: 15
	option: u32 = SYSTEM
	switch kinds(line) {
	case "":
	case "#":
		option = number(line, 0)
	case "?":
		switch line.operands[0].text {
		case "sy":
		case "st":
			option = 14
		case "un":
			option = 7
		case "unst":
			option = 6
		case:
			return
		}
	case:
		return
	}
	code = instruction.wide | option
	switch option {
	case SYSTEM:
		return code, true
	case 6, 7, 14:
		return code, instruction.form == .Barrier_Options
	}
	return
}

@(private = "file")
encode_read_status :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	SAVED :: 1 << 20
	if kinds(line) != "r?" {
		return
	}
	code = instruction.wide | register(line, 0) << 8
	switch line.operands[1].text {
	case "cpsr", "apsr":
		return code, true
	case "spsr":
		return code | SAVED, true
	}
	return
}

// Parses a status register with its fields and returns their bits.
@(private = "file")
status_fields :: proc "contextless" (text: string) -> (fields: u32, ok: bool) {
	SAVED :: 1 << 20
	switch text {
	case "apsr_g":
		return 0x400, true
	case "apsr_nzcvq":
		return 0x800, true
	case "apsr_nzcvqg":
		return 0xc00, true
	}
	if len(text) <= 5 {
		return
	}
	switch text[:5] {
	case "cpsr_":
	case "spsr_":
		fields = SAVED
	case:
		return
	}
	for i in 5 ..< len(text) {
		switch text[i] {
		case 'c':
			fields |= 0x100
		case 'x':
			fields |= 0x200
		case 's':
			fields |= 0x400
		case 'f':
			fields |= 0x800
		case:
			return 0, false
		}
	}
	return fields, true
}

armass_thumb_encode :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	WRITEBACK :: 1 << 21
	narrow, wide := u32(instruction.narrow), instruction.wide
	switch instruction.form {
	case .Exception:
		return narrow | number(line, 0), kinds(line) == "#" && number(line, 0) <= 0xff
	case .Data, .Reverse_Subtract:
		return encode_data(instruction, line)
	case .Arithmetic, .Arithmetic_Wide:
		return encode_arithmetic(instruction, line)
	case .Address:
		return encode_address(line)
	case .Shift:
		return encode_shift(instruction, line)
	case .Branch_Condition:
		return encode_branch_condition(line)
	case .Branch:
		if kinds(line) != "#" {
			return
		}
		return wide | long_branch_bits(branch_offset(line, 0, 1 << 24) or_return), true
	case .Branch_Register:
		return narrow | register(line, 0) << 3, kinds(line) == "r"
	case .Branch_Exchange:
		return encode_branch_exchange(instruction, line)
	case .Clear_Field, .Bit_Field_Insert, .Bit_Field_Extract:
		return encode_bit_field(instruction, line)
	case .Compare_Branch:
		// A target before the instruction can be an address which is not final: the
		// first passes over a program with labels need the size of the instruction.
		if kinds(line) != "r#" || register(line, 0) > 7 {
			return
		}
		offset := i32(number(line, 1) - 4 - line.address)
		bits := u32(offset)
		return narrow | (bits >> 6 & 1) << 9 | (bits >> 1 & 0x1f) << 3 | register(line, 0), offset <= 126 && bits & 1 == 0
	case .Plain:
		return wide if line.is_wide || narrow == 0 else narrow, line.count == 0
	case .Reverse:
		destination, source := register(line, 0), register(line, 1)
		if kinds(line) != "rr" {
			return
		}
		if narrow != 0 && fits_low(line, destination, source) {
			return narrow | source << 3 | destination, true
		}
		return wide | source << 16 | destination << 8 | source, true
	case .Compare:
		return encode_compare(instruction, line)
	case .Processor_Mode:
		return wide | number(line, 0), kinds(line) == "#" && number(line, 0) <= 31
	case .Processor_State:
		return encode_processor_state(instruction, line)
	case .Debug:
		return wide | number(line, 0), kinds(line) == "#" && number(line, 0) <= 15
	case .Barrier, .Barrier_Options:
		return encode_barrier(instruction, line)
	case .Accumulate:
		return three_registers(wide | register(line, 3) << 12, line), kinds(line) == "rrrr"
	case .Accumulate_Long:
		code = wide | register(line, 2) << 16 | register(line, 0) << 12 | register(line, 1) << 8 | register(line, 3)
		return code, kinds(line) == "rrrr"
	case .Move:
		return encode_move(line)
	case .Move_Half:
		value := number(line, 1)
		return wide | register(line, 0) << 8 | half_constant_bits(value), kinds(line) == "r#" && value <= 0xffff
	case .Move_Not:
		return encode_move_not(instruction, line)
	case .Read_Status:
		return encode_read_status(instruction, line)
	case .Write_Status:
		if kinds(line) != "?r" {
			return
		}
		return wide | register(line, 1) << 16 | (status_fields(line.operands[0].text) or_return), true
	case .Multiply:
		return encode_multiply(instruction, line)
	case .Pack:
		return encode_pack(instruction, line)
	case .Registers:
		repeat_destination(line)
		return three_registers(wide, line), kinds(line) == "rrr"
	case .Registers_Swapped:
		repeat_destination(line)
		code = wide | register(line, 2) << 16 | register(line, 0) << 8 | register(line, 1)
		return code, kinds(line) == "rrr"
	case .Return_Exception:
		switch kinds(line) {
		case "r":
			return wide | register(line, 0) << 16, true
		case "w":
			return wide | WRITEBACK | register(line, 0) << 16, true
		}
	case .Rotate_Extend:
		return wide | set_flags(line) | register(line, 0) << 8 | register(line, 1), kinds(line) == "rr"
	case .Endianness:
		if line.count != 1 {
			return
		}
		switch line.operands[0].text {
		case "le":
			return narrow, true
		case "be":
			return narrow | 8, true
		}
	case .Secure_Monitor:
		return wide | number(line, 0) << 16, kinds(line) == "#" && number(line, 0) <= 15
	case .Store_Return:
		switch kinds(line) {
		case "#":
			return wide | number(line, 0), number(line, 0) <= 31
		case "k":
			return wide | WRITEBACK | number(line, 0), number(line, 0) <= 31
		}
	case .Saturate, .Saturate_Halves:
		return encode_saturate(instruction, line)
	case .Extend_Add:
		repeat_destination(line)
		switch kinds(line) {
		case "rrr", "rrrs":
			return three_registers(wide | (rotation_bits(shift(line, 3)) or_return), line), true
		}
	case .Extend:
		return encode_extend(instruction, line)
	case .Coprocessor_Operation, .Coprocessor_Register, .Coprocessor_Registers:
		return armass_thumb_encode_coprocessor(instruction, line)
	case .Coprocessor_Transfer,
	     .Load_Multiple,
	     .Store_Multiple,
	     .Load_Store,
	     .Load_Store_User,
	     .Load_Store_Dual,
	     .Load_Exclusive,
	     .Load_Exclusive_Part,
	     .Load_Exclusive_Dual,
	     .Store_Exclusive,
	     .Store_Exclusive_Part,
	     .Store_Exclusive_Dual,
	     .Preload,
	     .Pop,
	     .Push,
	     .Table_Branch,
	     .Table_Branch_Half:
		return armass_thumb_encode_memory(instruction, line)
	}
	return
}
