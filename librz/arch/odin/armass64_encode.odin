// SPDX-FileCopyrightText: 2015-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The encodings of AArch64.
package rz_arch

import util "rz:util/odin"

@(private = "file")
Operand :: Armass64_Operand
@(private = "file")
Line :: Armass64_Line

@(private = "file")
Form :: enum u8 {
	Move, // Rd, constant or register
	Move_Wide, // Rd, 16 bit constant {, shift}
	Compare_Branch, // Rt, address
	Branch, // address
	Branch_Register, // Rn
	Arithmetic, // Rd, Rn, constant or register {, modifier}
	Compare, // Rn, constant or register {, modifier}
	Negate, // Rd, Rm {, shift}
	Address, // Rd, address
	Page_Address, // Rd, address
	Logical, // Rd, Rn, constant or register {, shift}
	Bitfield_Move, // Rd, Rn, immr, imms
	Bitfield_Extract, // Rd, Rn, lsb, width
	Bitfield_Insert, // Rd, Rn, lsb, width
	Load_Store, // Rt, address
	Load, // Rt, address, which can be the one of a literal
	Load_Signed_Word, // as Load
	Load_Store_Unscaled, // Rt, address without a scaled offset
	Pair, // Rt, Rt2, address
	Exception, // 16 bit constant
	Barrier, // option
	Instruction_Barrier, // {option}
	Read_System, // Rt, system register
	Write_System, // system register, Rt or constant
	Plain, // no operands
}

@(private = "file")
Instruction :: struct {
	mnemonic: string,
	form:     Form,
	code:     u32,
}

@(private = "file")
MOVN :: 0x1280_0000
@(private = "file")
MOVZ :: 0x5280_0000
@(private = "file")
MOVK :: 0x7280_0000
@(private = "file")
SUBTRACT :: 0x4000_0000
@(private = "file")
SET_FLAGS :: 0x2000_0000
// The second source of a logical instruction is inverted.
@(private = "file")
INVERT :: 0x0020_0000
// The register determines the size of an access. This bit is not in the encoding.
@(private = "file")
ANY_SIZE :: 1

// The codes of loads have the size in the bits 30 and 31, and the opc of the variant
// for x registers in the bits 22 and 23.
@(rodata, private = "file")
instructions := [?]Instruction {
	{"mov", .Move, 0},
	{"movz", .Move_Wide, MOVZ},
	{"movn", .Move_Wide, MOVN},
	{"movk", .Move_Wide, MOVK},
	{"cbz", .Compare_Branch, 0x3400_0000},
	{"cbnz", .Compare_Branch, 0x3500_0000},
	{"b", .Branch, 0x1400_0000},
	{"bl", .Branch, 0x9400_0000},
	{"br", .Branch_Register, 0xd61f_0000},
	{"blr", .Branch_Register, 0xd63f_0000},
	{"add", .Arithmetic, 0},
	{"adds", .Arithmetic, SET_FLAGS},
	{"sub", .Arithmetic, SUBTRACT},
	{"subs", .Arithmetic, SUBTRACT | SET_FLAGS},
	{"cmp", .Compare, SUBTRACT | SET_FLAGS},
	{"neg", .Negate, SUBTRACT},
	{"negs", .Negate, SUBTRACT | SET_FLAGS},
	{"adr", .Address, 0x1000_0000},
	{"adrp", .Page_Address, 0x9000_0000},
	{"and", .Logical, 0},
	{"bic", .Logical, INVERT},
	{"orr", .Logical, 0x2000_0000},
	{"orn", .Logical, 0x2000_0000 | INVERT},
	{"eor", .Logical, 0x4000_0000},
	{"eon", .Logical, 0x4000_0000 | INVERT},
	{"ands", .Logical, 0x6000_0000},
	{"bics", .Logical, 0x6000_0000 | INVERT},
	{"sbfm", .Bitfield_Move, 0x1300_0000},
	{"sbfx", .Bitfield_Extract, 0x1300_0000},
	{"sbfiz", .Bitfield_Insert, 0x1300_0000},
	{"ubfm", .Bitfield_Move, 0x5300_0000},
	{"ubfx", .Bitfield_Extract, 0x5300_0000},
	{"ubfiz", .Bitfield_Insert, 0x5300_0000},
	{"ldr", .Load, 0xb840_0000 | ANY_SIZE},
	{"ldrb", .Load_Store, 0x3840_0000},
	{"ldrh", .Load_Store, 0x7840_0000},
	{"ldrsb", .Load_Store, 0x3880_0000},
	{"ldrsh", .Load_Store, 0x7880_0000},
	{"ldrsw", .Load_Signed_Word, 0xb880_0000},
	{"str", .Load_Store, 0xb800_0000 | ANY_SIZE},
	{"strb", .Load_Store, 0x3800_0000},
	{"strh", .Load_Store, 0x7800_0000},
	{"ldur", .Load_Store_Unscaled, 0xb840_0000 | ANY_SIZE},
	{"ldurb", .Load_Store_Unscaled, 0x3840_0000},
	{"ldurh", .Load_Store_Unscaled, 0x7840_0000},
	{"ldursb", .Load_Store_Unscaled, 0x3880_0000},
	{"ldursh", .Load_Store_Unscaled, 0x7880_0000},
	{"ldursw", .Load_Store_Unscaled, 0xb880_0000},
	{"stur", .Load_Store_Unscaled, 0xb800_0000 | ANY_SIZE},
	{"sturb", .Load_Store_Unscaled, 0x3800_0000},
	{"sturh", .Load_Store_Unscaled, 0x7800_0000},
	{"ldp", .Pair, 0x2840_0000},
	{"ldpsw", .Pair, 0x6840_0000},
	{"stp", .Pair, 0x2800_0000},
	{"svc", .Exception, 0xd400_0001},
	{"hvc", .Exception, 0xd400_0002},
	{"smc", .Exception, 0xd400_0003},
	{"brk", .Exception, 0xd420_0000},
	{"hlt", .Exception, 0xd440_0000},
	{"dmb", .Barrier, 0xd503_30bf},
	{"dsb", .Barrier, 0xd503_309f},
	{"isb", .Instruction_Barrier, 0xd503_30df},
	{"mrs", .Read_System, 0xd520_0000},
	{"msr", .Write_System, 0xd500_0000},
	{"nop", .Plain, 0xd503_201f},
	{"ret", .Plain, 0xd65f_03c0},
	{"retab", .Plain, 0xd65f_0fff},
	{"paciaz", .Plain, 0xd503_231f},
	{"paciasp", .Plain, 0xd503_233f},
	{"pacibz", .Plain, 0xd503_235f},
	{"pacibsp", .Plain, 0xd503_237f},
	{"autiaz", .Plain, 0xd503_239f},
	{"autiasp", .Plain, 0xd503_23bf},
	{"autibz", .Plain, 0xd503_23df},
	{"autibsp", .Plain, 0xd503_23ff},
}

@(private = "file")
is_register :: proc "contextless" (line: ^Line, i: int) -> bool {
	return i < line.count && line.operands[i].type == .Register
}

@(private = "file")
is_constant :: proc "contextless" (line: ^Line, i: int) -> bool {
	return i < line.count && line.operands[i].type == .Constant
}

// Whether it is a register whose number 31 means the zero register.
@(private = "file")
is_general :: proc "contextless" (line: ^Line, i: int) -> bool {
	return is_register(line, i) && !line.operands[i].is_sp
}

@(private = "file")
is_general_64 :: proc "contextless" (line: ^Line, i: int) -> bool {
	return is_general(line, i) && line.operands[i].is_64
}

@(private = "file")
is_zero_register :: proc "contextless" (operand: Operand) -> bool {
	return operand.register == 31 && !operand.is_sp
}

@(private = "file")
has_brackets :: proc "contextless" (line: ^Line) -> bool {
	for &operand in line.operands[:line.count] {
		if operand.follows_bracket || operand.precedes_bracket {
			return true
		}
	}
	return false
}

@(private = "file")
register_size :: proc "contextless" (operand: Operand) -> u64 {
	return 64 if operand.is_64 else 32
}

// The bit which most instructions have for the size of their registers
@(private = "file")
size_bit :: proc "contextless" (operand: Operand) -> u32 {
	return u32(operand.is_64) << 31
}

// Encodes a word offset with the given count of bits. An offset which is not aligned
// is rounded down: the first passes over a program with labels use addresses which
// are not final, but need the size.
@(private = "file")
branch_offset :: proc "contextless" (target, pc: u64, $BITS: uint) -> (bits: u32, ok: bool) {
	LIMIT :: 1 << (BITS + 1)
	offset := i64(target - pc)
	return u32(offset >> 2) & (1 << BITS - 1), offset >= -LIMIT && offset < LIMIT
}

// Encodes the offset of adr and adrp.
@(private = "file")
address_bits :: proc "contextless" (offset: i64) -> (bits: u32, ok: bool) {
	LIMIT :: 1 << 20
	return u32(offset & 3) << 29 | u32(offset >> 2 & 0x7ffff) << 5, offset >= -LIMIT && offset < LIMIT
}

// Encodes N:immr:imms of a logical immediate, which is a rotated run of ones in an
// element that is repeated.
// See https://llvm.org/doxygen/AArch64AddressingModes_8h_source.html
@(private = "file")
bitmask_bits :: proc "contextless" (value: u64, register_bits: u64) -> (bits: u32, ok: bool) {
	if value == 0 || value == max(u64) >> (64 - register_bits) || register_bits == 32 && value > u64(max(u32)) {
		return
	}
	size := register_bits
	for size > 2 {
		half := size / 2
		mask: u64 = 1 << half - 1
		if value & mask != value >> half & mask {
			break
		}
		size = half
	}
	mask := max(u64) >> (64 - size)
	element := value & mask
	ones: u64
	for rest := element; rest != 0; rest &= rest - 1 {
		ones += 1
	}
	run := max(u64) >> (64 - ones)
	for rotation in 0 ..< size {
		if (run >> rotation | run << (size - rotation)) & mask == element {
			imms := u32(~(size - 1) << 1 | ones - 1) & 0x3f
			return u32(size == 64) << 12 | u32(rotation) << 6 | imms, true
		}
	}
	return
}

// Brings a constant to the width of the register. Constants of 32 bits may be sign
// extended.
@(private = "file")
register_constant :: proc "contextless" (value: u64, is_64: bool) -> (constant: u64, ok: bool) {
	if is_64 {
		return value, true
	}
	limit := u64(max(u32))
	return value & limit, value <= limit || ~value <= limit
}

@(private = "file")
encode_move_wide :: proc "contextless" (line: ^Line, code: u32) -> (result: u32, ok: bool) {
	if line.count < 2 || line.count > 3 || !is_general(line, 0) || !is_constant(line, 1) {
		return
	}
	destination, value := line.operands[0], line.operands[1].value
	amount: u64
	if line.count == 3 {
		modifier := line.operands[2]
		if modifier.type != .Shift || modifier.shift != .LSL {
			return
		}
		amount = modifier.value
	}
	if value > 0xffff || amount & 0xf != 0 || amount >= register_size(destination) {
		return
	}
	return code | size_bit(destination) | u32(amount / 16) << 21 | u32(value) << 5 | destination.register, true
}

@(private = "file")
encode_move :: proc "contextless" (line: ^Line) -> (code: u32, ok: bool) {
	if line.count != 2 || !is_register(line, 0) {
		return
	}
	destination, source := line.operands[0], line.operands[1]
	code = size_bit(destination) | destination.register
	if source.type == .Register {
		if destination.is_64 != source.is_64 {
			return
		}
		if destination.is_sp || source.is_sp {
			// alias of add
			has_zero := is_zero_register(destination) || is_zero_register(source)
			return code | 0x1100_0000 | source.register << 5, !has_zero
		}
		// alias of orr
		return code | 0x2a00_03e0 | source.register << 16, true
	}
	if source.type != .Constant {
		return
	}
	value := register_constant(source.value, destination.is_64) or_return
	if !destination.is_sp {
		inverted := register_constant(~value, destination.is_64) or_return
		for candidate, i in ([2]u64{value, inverted}) {
			for amount: u64 = 0; amount < register_size(destination); amount += 16 {
				if candidate &~ (0xffff << amount) == 0 {
					opcode: u32 = MOVN if i == 1 else MOVZ
					return code | opcode | u32(amount / 16) << 21 | u32(candidate >> amount) << 5, true
				}
			}
		}
	}
	// alias of orr, which writes to the stack pointer
	bits := bitmask_bits(value, register_size(destination)) or_return
	return code | 0x3200_03e0 | bits << 10, !is_zero_register(destination)
}

// Encodes add, sub and their aliases. The source and its modifier are the operands
// from first on.
@(private = "file")
encode_add_sub :: proc "contextless" (
	line: ^Line,
	code: u32,
	destination, left: Operand,
	first: int,
) -> (
	result: u32,
	ok: bool,
) {
	count := line.count - first
	if count < 1 || count > 2 || destination.is_64 != left.is_64 {
		return
	}
	source := line.operands[first]
	has_modifier := count == 2
	modifier := line.operands[first + 1] if has_modifier else {}
	is_left_shift := modifier.type == .Shift && modifier.shift == .LSL
	// Only the forms with a constant or an extended register can access the stack
	// pointer, and they can not access the zero register.
	is_valid_sp := !is_zero_register(left)
	is_valid_sp &&= !(destination.is_sp if code & SET_FLAGS != 0 else is_zero_register(destination))
	result = code | size_bit(destination) | left.register << 5 | destination.register
	if source.type == .Constant {
		value := source.value
		if i64(value) < 0 {
			value = -value
			result ~= SUBTRACT
		}
		is_shifted := false
		if has_modifier {
			if !is_left_shift || modifier.value != 0 && modifier.value != 12 {
				return
			}
			is_shifted = modifier.value == 12
		} else if value > 0xfff && value & 0xfff == 0 {
			value >>= 12
			is_shifted = true
		}
		return result | 0x1100_0000 | u32(is_shifted) << 22 | u32(value) << 10, is_valid_sp && value <= 0xfff
	}
	if source.type != .Register || source.is_sp {
		return
	}
	result |= source.register << 16
	extend: Armass64_Extend = .UXTX if destination.is_64 else .UXTW
	if modifier.type == .Extend {
		extend = modifier.extend
		if source.is_64 != (destination.is_64 && (extend == .UXTX || extend == .SXTX)) {
			return
		}
	} else if source.is_64 != destination.is_64 {
		return
	} else if !destination.is_sp && !left.is_sp {
		result |= 0x0b00_0000
		if !has_modifier {
			return result, true
		}
		if modifier.type != .Shift || modifier.shift == .ROR || modifier.value >= register_size(destination) {
			return
		}
		return result | u32(modifier.shift) << 22 | u32(modifier.value) << 10, true
	} else if has_modifier && !is_left_shift {
		return
	}
	return result | 0x0b20_0000 | u32(extend) << 13 | u32(modifier.value) << 10, is_valid_sp && modifier.value <= 4
}

@(private = "file")
encode_logical :: proc "contextless" (line: ^Line, code: u32) -> (result: u32, ok: bool) {
	if line.count < 3 || !is_register(line, 0) || !is_general(line, 1) {
		return
	}
	destination, left, source := line.operands[0], line.operands[1], line.operands[2]
	if destination.is_64 != left.is_64 {
		return
	}
	result = code | size_bit(destination) | left.register << 5 | destination.register
	if source.type == .Constant {
		// There are no inverted constants, and only ands can write to the zero
		// register.
		is_ands := code >> 29 == 3
		if line.count != 3 || code & INVERT != 0 {
			return
		}
		if destination.is_sp if is_ands else is_zero_register(destination) {
			return
		}
		value := register_constant(source.value, destination.is_64) or_return
		return result | 0x1200_0000 | (bitmask_bits(value, register_size(destination)) or_return) << 10, true
	}
	if !is_general(line, 2) || destination.is_sp || source.is_64 != destination.is_64 || line.count > 4 {
		return
	}
	result |= 0x0a00_0000 | source.register << 16
	if line.count == 4 {
		modifier := line.operands[3]
		if modifier.type != .Shift || modifier.value >= register_size(destination) {
			return
		}
		result |= u32(modifier.shift) << 22 | u32(modifier.value) << 10
	}
	return result, true
}

@(private = "file")
encode_bitfield :: proc "contextless" (line: ^Line, form: Form, code: u32) -> (result: u32, ok: bool) {
	if line.count != 4 ||
	   !is_general(line, 0) ||
	   !is_general(line, 1) ||
	   !is_constant(line, 2) ||
	   !is_constant(line, 3) {
		return
	}
	destination, source := line.operands[0], line.operands[1]
	size := register_size(destination)
	// lsb and width, unless it is a move
	immr, imms := line.operands[2].value, line.operands[3].value
	if destination.is_64 != source.is_64 || immr >= size {
		return
	}
	if form != .Bitfield_Move {
		if imms == 0 || imms > size - immr {
			return
		}
		if form == .Bitfield_Extract {
			imms = immr + imms - 1
		} else {
			immr = (size - immr) % size
			imms -= 1
		}
	}
	if imms >= size {
		return
	}
	result = code | size_bit(destination) | u32(destination.is_64) << 22
	return result | u32(immr) << 16 | u32(imms) << 10 | source.register << 5 | destination.register, true
}

@(private = "file")
encode_write_system :: proc "contextless" (line: ^Line, code: u32) -> (result: u32, ok: bool) {
	if line.count != 2 || line.operands[0].type != .System_Register {
		return
	}
	register := u32(line.operands[0].value)
	if !is_constant(line, 1) {
		return code | register << 5 | line.operands[1].register, is_general_64(line, 1) && register >> 15 != 0
	}
	// op1:op2 of the field of PSTATE
	field: u32
	switch register {
	case 0xc214:
		// UAO
		field = 0x03
	case 0xc213:
		// PAN
		field = 0x04
	case 0xc210:
		// SPSel
		field = 0x05
	case 0x36, 0x37:
		// DAIFSet, DAIFClr
		field = register
	case:
		return
	}
	value := line.operands[1].value
	return 0xd500_401f | field >> 4 << 16 | u32(value) << 8 | (field & 7) << 5, value <= 15
}

@(private = "file")
encode_pair :: proc "contextless" (line: ^Line, code: u32) -> (result: u32, ok: bool) {
	LOAD :: 0x0040_0000
	POST_INDEXED :: 0x0080_0000
	SIGNED_OFFSET :: 0x0100_0000
	PRE_INDEXED :: 0x0180_0000
	if line.count < 3 ||
	   line.count > 4 ||
	   !is_general(line, 0) ||
	   !is_general(line, 1) ||
	   !is_register(line, 2) {
		return
	}
	first, second, base := line.operands[0], line.operands[1], line.operands[2]
	is_signed_word := code >> 30 != 0
	if first.follows_bracket || first.precedes_bracket || second.follows_bracket || second.precedes_bracket {
		return
	}
	if !base.follows_bracket || !base.is_64 || is_zero_register(base) || first.is_64 != second.is_64 {
		return
	}
	if is_signed_word && !first.is_64 || code & LOAD != 0 && first.register == second.register {
		return
	}
	mode: u32 = SIGNED_OFFSET
	offset: i64
	if line.count == 4 {
		last := line.operands[3]
		if last.type != .Constant || last.follows_bracket || base.precedes_bracket == last.precedes_bracket {
			return
		}
		offset = i64(last.value)
		if base.precedes_bracket {
			mode = POST_INDEXED
		}
	} else if !base.precedes_bracket {
		return
	}
	if line.is_writeback {
		if mode == POST_INDEXED {
			return
		}
		mode = PRE_INDEXED
	}
	scale: i64 = 8 if first.is_64 && !is_signed_word else 4
	if offset % scale != 0 || offset < -64 * scale || offset >= 64 * scale {
		return
	}
	result = code | (0 if is_signed_word else size_bit(first)) | mode | (u32(offset / scale) & 0x7f) << 15
	return result | second.register << 10 | base.register << 5 | first.register, true
}

@(private = "file")
encode_literal :: proc "contextless" (line: ^Line, form: Form, pc: u64) -> (result: u32, ok: bool) {
	target := line.operands[0]
	code: u32
	#partial switch form {
	case .Load:
		code = 0x5800_0000 if target.is_64 else 0x1800_0000
	case .Load_Signed_Word:
		if !target.is_64 {
			return
		}
		code = 0x9800_0000
	case:
		return
	}
	offset := branch_offset(line.operands[1].value, pc, 19) or_return
	return code | offset << 5 | target.register, !has_brackets(line)
}

// Encodes the index register, which is the third operand, and its modifier.
@(private = "file")
index_bits :: proc "contextless" (line: ^Line, size: u32) -> (bits: u32, ok: bool) {
	index, last := line.operands[2], line.operands[line.count - 1]
	if line.count > 4 || line.is_writeback || index.is_sp || index.follows_bracket || last.follows_bracket {
		return
	}
	if line.operands[1].precedes_bracket || !last.precedes_bracket || line.count == 4 && index.precedes_bracket {
		return
	}
	extend: Armass64_Extend = .UXTX
	is_scaled := false
	if line.count == 4 {
		#partial switch last.type {
		case .Extend:
			#partial switch last.extend {
			case .UXTW, .SXTW, .SXTX:
				extend = last.extend
			case:
				return
			}
		case .Shift:
			if last.shift != .LSL {
				return
			}
		case:
			return
		}
		if last.value != 0 && last.value != u64(size) {
			return
		}
		// For bytes the bit tells apart if the amount 0 is given.
		is_scaled = last.has_amount if size == 0 else last.value != 0
	}
	if index.is_64 != (extend == .UXTX || extend == .SXTX) {
		return
	}
	return 0x0020_0800 | index.register << 16 | u32(extend) << 13 | u32(is_scaled) << 12, true
}

@(private = "file")
encode_load_store :: proc "contextless" (
	line: ^Line,
	form: Form,
	code: u32,
	pc: u64,
) -> (
	result: u32,
	ok: bool,
) {
	SIGN_EXTENDED :: 2
	WORD :: 2
	SCALED_OFFSET :: 0x0100_0000
	POST_INDEXED :: 0x0400
	PRE_INDEXED :: 0x0c00
	if line.count < 2 || !is_general(line, 0) {
		return
	}
	is_unscaled := form == .Load_Store_Unscaled
	if line.count == 2 && !is_unscaled && is_constant(line, 1) {
		return encode_literal(line, form, pc)
	}
	target, base := line.operands[0], line.operands[1]
	if target.follows_bracket || target.precedes_bracket {
		return
	}
	if base.type != .Register || !base.follows_bracket || !base.is_64 || is_zero_register(base) {
		return
	}
	result = code &~ ANY_SIZE
	if code & ANY_SIZE != 0 {
		result |= u32(target.is_64) << 30
	} else if code >> 22 & 3 == SIGN_EXTENDED {
		if !target.is_64 {
			if code >> 30 == WORD {
				return
			}
			result |= 1 << 22
		}
	} else if target.is_64 {
		return
	}
	size := result >> 30
	result |= base.register << 5 | target.register
	if is_register(line, 2) {
		return result | (index_bits(line, size) or_return), !is_unscaled
	}
	offset: i64
	is_post := false
	if line.count == 3 {
		last := line.operands[2]
		if last.type != .Constant || last.follows_bracket || base.precedes_bracket == last.precedes_bracket {
			return
		}
		offset = i64(last.value)
		is_post = base.precedes_bracket
	} else if line.count != 2 || !base.precedes_bracket {
		return
	}
	is_pre := line.is_writeback
	if is_post && is_pre || is_unscaled && (is_post || is_pre) {
		return
	}
	if !is_post && !is_pre && !is_unscaled {
		is_aligned := offset & (1 << size - 1) == 0
		if offset >= 0 && is_aligned && offset >> size <= 0xfff {
			return result | SCALED_OFFSET | u32(offset >> size) << 10, true
		}
	}
	if offset < -256 || offset > 255 {
		return
	}
	mode: u32 = POST_INDEXED if is_post else PRE_INDEXED if is_pre else 0
	return result | (u32(offset) & 0x1ff) << 12 | mode, true
}

@(private = "file")
encode_branch_condition :: proc "contextless" (line: ^Line, pc: u64) -> (code: u32, ok: bool) {
	condition, is_condition := armass_condition(line.mnemonic[2:])
	if !is_condition {
		util.rz_log(#procedure, #file, #line, .Error, nil, "assembler: arm64: invalid condition\n")
		return
	}
	if line.count != 1 || !is_constant(line, 0) {
		return
	}
	offset := branch_offset(line.operands[0].value, pc, 19) or_return
	return 0x5400_0000 | offset << 5 | u32(condition), true
}

armass64_encode :: proc "contextless" (line: ^Line, pc: u64) -> (code: u32, ok: bool) {
	if len(line.mnemonic) >= 2 && line.mnemonic[:2] == "b." {
		return encode_branch_condition(line, pc)
	}
	form: Form
	for &instruction in instructions {
		if instruction.mnemonic == line.mnemonic {
			form, code, ok = instruction.form, instruction.code, true
			break
		}
	}
	if !ok {
		return
	}
	#partial switch form {
	case .Load_Store, .Load, .Load_Signed_Word, .Load_Store_Unscaled:
		return encode_load_store(line, form, code, pc)
	case .Pair:
		return encode_pair(line, code)
	}
	if line.is_writeback || has_brackets(line) {
		return 0, false
	}
	first, second := line.operands[0], line.operands[1]
	#partial switch form {
	case .Move:
		return encode_move(line)
	case .Move_Wide:
		return encode_move_wide(line, code)
	case .Compare_Branch:
		if line.count != 2 || !is_general(line, 0) || !is_constant(line, 1) {
			return 0, false
		}
		offset := branch_offset(second.value, pc, 19) or_return
		return code | size_bit(first) | offset << 5 | first.register, true
	case .Branch:
		if line.count != 1 || !is_constant(line, 0) {
			return 0, false
		}
		return code | (branch_offset(first.value, pc, 26) or_return), true
	case .Branch_Register:
		return code | first.register << 5, line.count == 1 && is_general_64(line, 0) && first.register != 31
	case .Arithmetic:
		if !is_register(line, 0) || !is_register(line, 1) {
			return 0, false
		}
		return encode_add_sub(line, code, first, second, 2)
	case .Compare:
		zero := Operand{type = .Register, is_64 = first.is_64, register = 31}
		if !is_register(line, 0) {
			return 0, false
		}
		return encode_add_sub(line, code, zero, first, 1)
	case .Negate:
		zero := Operand{type = .Register, is_64 = first.is_64, register = 31}
		if !is_general(line, 0) || !is_general(line, 1) {
			return 0, false
		}
		return encode_add_sub(line, code, first, zero, 1)
	case .Address:
		if line.count != 2 || !is_general_64(line, 0) || !is_constant(line, 1) {
			return 0, false
		}
		return code | (address_bits(i64(second.value - pc)) or_return) | first.register, true
	case .Page_Address:
		if line.count != 2 || !is_general_64(line, 0) || !is_constant(line, 1) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"assembler: arm64: adrp: invalid assembly. valid usage: adrp x0, addr\n",
			)
			return 0, false
		}
		PAGE :: 0xfff
		pages := i64((second.value &~ PAGE) - (pc &~ PAGE)) >> 12
		return code | (address_bits(pages) or_return) | first.register, true
	case .Logical:
		return encode_logical(line, code)
	case .Bitfield_Move, .Bitfield_Extract, .Bitfield_Insert:
		return encode_bitfield(line, form, code)
	case .Exception:
		return code | u32(first.value) << 5, line.count == 1 && is_constant(line, 0) && first.value <= 0xffff
	case .Barrier, .Instruction_Barrier:
		SYSTEM :: 15
		if form == .Instruction_Barrier {
			if line.count == 0 {
				return code | SYSTEM << 8, true
			}
			if first.value != SYSTEM {
				return 0, false
			}
		}
		is_option := first.type == .Barrier || first.type == .Constant
		return code | u32(first.value) << 8, line.count == 1 && is_option && first.value <= 15
	case .Read_System:
		if line.count != 2 || !is_general_64(line, 0) || second.type != .System_Register {
			return 0, false
		}
		return code | u32(second.value) << 5 | first.register, second.value >> 15 != 0
	case .Write_System:
		return encode_write_system(line, code)
	case .Plain:
		return code, line.count == 0
	}
	return 0, false
}
