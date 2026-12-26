// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The encodings of Thumb which access the memory or a coprocessor.
package rz_arch

@(private = "file")
LOAD :: 1 << 20
@(private = "file")
WRITEBACK :: 1 << 21
// The offset is added instead of subtracted, or it has 12 bits.
@(private = "file")
UP :: 1 << 23
@(private = "file")
PRE_INDEXED :: 1 << 24

@(private = "file")
SP :: 13

// An address from the operands of an instruction.
@(private = "file")
Address :: struct {
	mode:   enum u8 {
		Offset, // [Rn] or [Rn, 4]
		Pre_Indexed, // [Rn, 4]!
		Post_Indexed, // [Rn], 4
		Register, // [Rn, Rm] or [Rn, Rm, lsl 2]
	},
	base:   u32,
	offset: i32,
	index:  u32, // Rm
	shift:  u32, // the bits of the encoding for the shift of Rm by 0 to 3 bits
}

@(private = "file")
register :: proc "contextless" (line: ^Armass_Thumb_Line, operand: int) -> u32 {
	return line.operands[operand].register
}

@(private = "file")
number :: proc "contextless" (line: ^Armass_Thumb_Line, operand: int) -> u32 {
	return u32(line.operands[operand].value)
}

// Whether the kinds of the first operands are the given ones.
@(private = "file")
starts_with :: proc "contextless" (line: ^Armass_Thumb_Line, kinds: string) -> bool {
	return line.count >= len(kinds) && string(line.kinds[:len(kinds)]) == kinds
}

// Reads the address in all operands from the given one on.
@(private = "file")
read_address :: proc "contextless" (line: ^Armass_Thumb_Line, first: int) -> (address: Address, ok: bool) {
	if line.count <= first {
		return
	}
	address.base = register(line, first)
	if line.count > first + 1 {
		address.offset = i32(line.operands[first + 1].value)
		address.index = register(line, first + 1)
	}
	switch string(line.kinds[first:line.count]) {
	case "m", "[]":
		address.mode = .Offset
	case "[!":
		address.mode = .Pre_Indexed
	case "m#":
		address.mode = .Post_Indexed
	case "[e":
		address.mode = .Register
	case "[rt":
		address.mode = .Register
		// Only lsl with less than 4 bits, which are at the bits 6 and 7 as in the
		// data processing.
		shift := number(line, first + 2)
		if shift &~ 0xc0 != 0 {
			return
		}
		address.shift = shift >> 2
	case:
		return
	}
	return address, true
}

@(private = "file")
is_low :: proc "contextless" (line: ^Armass_Thumb_Line, first, second: u32) -> bool {
	return first < 8 && second < 8 && !line.is_wide
}

@(private = "file")
is_word_offset :: proc "contextless" (offset, limit: i32) -> bool {
	return offset >= 0 && offset <= limit && offset & 3 == 0
}

// Encodes the sign and the size of an offset.
@(private = "file")
offset_bits :: proc "contextless" (offset: i32) -> u32 {
	return u32(-offset) if offset < 0 else UP | u32(offset)
}

@(private = "file")
encode_literal :: proc "contextless" (
	wide: u32,
	line: ^Armass_Thumb_Line,
	target: u32,
	offset: i32,
) -> (
	code: u32,
	ok: bool,
) {
	WORD :: 0xf850_0000
	if wide == WORD && target < 8 && !line.is_wide && is_word_offset(offset, 1020) {
		return 0x4800 | target << 8 | u32(offset) >> 2, true
	}
	if offset < -4095 || offset > 4095 {
		return
	}
	return wide | ARMASS_PC << 16 | target << 12 | offset_bits(offset), true
}

@(private = "file")
encode_load_store :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	WORD :: 2
	IS_SIGNED :: 1 << 24
	wide := instruction.wide
	size := wide >> 21 & 3
	is_load := wide & LOAD != 0
	is_signed := wide & IS_SIGNED != 0
	is_user := instruction.form == .Load_Store_User
	if !starts_with(line, "r") {
		return
	}
	target := register(line, 0)
	if target == ARMASS_PC && is_load && size != WORD {
		// These encodings are the ones of pld and pli.
		return
	}
	if string(line.kinds[:line.count]) == "r#" {
		if !is_load || is_user {
			return
		}
		return encode_literal(wide, line, target, i32(number(line, 1)))
	}
	address := read_address(line, 1) or_return
	offset, magnitude := address.offset, u32(abs(address.offset))
	if address.base == ARMASS_PC {
		if address.mode != .Offset || !is_load || is_user {
			return
		}
		return encode_literal(wide, line, target, offset)
	}
	code = wide | address.base << 16 | target << 12
	if is_user {
		return code | 0xe00 | magnitude, address.mode == .Offset && offset >= 0 && offset <= 255
	}
	switch address.mode {
	case .Offset:
		if size == WORD && address.base == SP && target < 8 && !line.is_wide && is_word_offset(offset, 1020) {
			return (0x9800 if is_load else 0x9000) | target << 8 | magnitude >> 2, true
		}
		if instruction.narrow != 0 &&
		   is_low(line, target, address.base) &&
		   offset >= 0 &&
		   offset < 32 << size &&
		   magnitude & (1 << size - 1) == 0 {
			return u32(instruction.narrow) | magnitude >> size << 6 | address.base << 3 | target, true
		}
		if offset < 0 {
			return code | 0xc00 | magnitude, offset >= -255
		}
		return code | UP | magnitude, offset <= 4095
	case .Post_Indexed:
		return code | 0x900 | u32(offset >= 0) << 9 | magnitude, magnitude <= 255
	case .Pre_Indexed:
		return code | 0xd00 | u32(offset >= 0) << 9 | magnitude, magnitude <= 255
	case .Register:
		if string(line.kinds[1:line.count]) == "[e" && address.index < 8 && is_low(line, target, address.base) {
			operation := (WORD - size) | u32(is_load) << 2
			if is_signed {
				operation = 3 | size << 2
			}
			return 0x5000 | operation << 9 | address.index << 6 | address.base << 3 | target, true
		}
		return code | address.shift | address.index, true
	}
	return
}

// The bits of an address whose offset is a multiple of 4 with 8 bits.
@(private = "file")
word_address_bits :: proc "contextless" (address: Address) -> (bits: u32, ok: bool) {
	if address.offset < -1020 || address.offset > 1020 || address.offset & 3 != 0 {
		return
	}
	bits = address.base << 16 | (UP if address.offset >= 0 else 0) | u32(abs(address.offset)) >> 2
	switch address.mode {
	case .Offset:
		return bits | PRE_INDEXED, true
	case .Pre_Indexed:
		return bits | PRE_INDEXED | WRITEBACK, true
	case .Post_Indexed:
		return bits | WRITEBACK, true
	case .Register:
	}
	return
}

@(private = "file")
encode_load_store_dual :: proc "contextless" (wide: u32, line: ^Armass_Thumb_Line) -> (code: u32, ok: bool) {
	if !starts_with(line, "rr") {
		return
	}
	address := read_address(line, 2) or_return
	if address.base == ARMASS_PC && (address.mode != .Offset || wide & LOAD == 0) {
		return
	}
	bits := word_address_bits(address) or_return
	return wide | bits | register(line, 0) << 12 | register(line, 1) << 8, true
}

// Encodes the forms of 32 bits. They need two registers, the forms for a single one
// are those of ldr and str.
@(private = "file")
transfer_multiple :: proc "contextless" (is_load, before, writeback: bool, base, registers: u32) -> (code: u32) {
	if registers & (registers - 1) == 0 {
		code = 0xf8c0_0000
		if before || writeback {
			// The offset is 4 bytes.
			code = 0xf840_0804 | (0x400 if before else 0x200) | (0x100 if writeback else 0)
		}
		for i in 0 ..< u32(16) {
			if registers == 1 << i {
				code |= i << 12
			}
		}
	} else {
		code = (0xe900_0000 if before else 0xe880_0000) | (WRITEBACK if writeback else 0) | registers
	}
	return code | (LOAD if is_load else 0) | base << 16
}

@(private = "file")
encode_multiple :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	is_load := instruction.form == .Load_Multiple
	before := instruction.wide & PRE_INDEXED != 0
	writeback := false
	switch string(line.kinds[:line.count]) {
	case "rl":
	case "wl":
		writeback = true
	case:
		return
	}
	base, registers := register(line, 0), number(line, 1)
	loads_base := is_load && registers >> base & 1 != 0
	forbidden: u32 = 1 << SP
	if !is_load {
		forbidden |= 1 << ARMASS_PC
	}
	if registers == 0 || registers & forbidden != 0 || writeback && loads_base {
		return
	}
	// The form of 16 bits writes the base register back, unless it is loaded.
	if !before && registers <= 0xff && base < 8 && !line.is_wide && (writeback || loads_base) {
		return (0xc800 if is_load else 0xc000) | base << 8 | registers, true
	}
	return transfer_multiple(is_load, before, writeback, base, registers), true
}

@(private = "file")
encode_stack :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	if string(line.kinds[:line.count]) != "l" {
		return
	}
	is_load := instruction.form == .Pop
	registers := number(line, 0)
	// The form of 16 bits has one more register: pc for pop and lr for push.
	extra: u32 = 1 << (ARMASS_PC if is_load else ARMASS_PC - 1)
	forbidden: u32 = 1 << SP
	if !is_load {
		forbidden |= 1 << ARMASS_PC
	}
	if registers == 0 || registers & forbidden != 0 {
		return
	}
	if !line.is_wide && registers &~ (extra | 0xff) == 0 {
		return u32(instruction.narrow) | (0x100 if registers & extra != 0 else 0) | registers & 0xff, true
	}
	return transfer_multiple(is_load, !is_load, true, SP, registers), true
}

@(private = "file")
encode_exclusive :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	target_kinds := "rrr"
	registers := 1
	#partial switch instruction.form {
	case .Load_Exclusive_Dual, .Store_Exclusive, .Store_Exclusive_Part:
		registers = 2
	case .Store_Exclusive_Dual:
		registers = 3
	}
	if !starts_with(line, target_kinds[:registers]) {
		return
	}
	address := read_address(line, registers) or_return
	if address.mode != .Offset {
		return
	}
	code = instruction.wide | address.base << 16
	first, second := register(line, 0), register(line, 1)
	#partial switch instruction.form {
	case .Load_Exclusive, .Store_Exclusive:
		if !is_word_offset(address.offset, 1020) {
			return 0, false
		}
		code |= u32(address.offset) >> 2
		if instruction.form == .Load_Exclusive {
			return code | first << 12, true
		}
		return code | second << 12 | first << 8, true
	}
	if line.kinds[registers] != 'm' {
		return 0, false
	}
	#partial switch instruction.form {
	case .Load_Exclusive_Part:
		code |= first << 12
	case .Load_Exclusive_Dual:
		code |= first << 12 | second << 8
	case .Store_Exclusive_Part:
		code |= second << 12 | first
	case .Store_Exclusive_Dual:
		code |= second << 12 | register(line, 2) << 8 | first
	}
	return code, true
}

@(private = "file")
encode_preload :: proc "contextless" (wide: u32, line: ^Armass_Thumb_Line) -> (code: u32, ok: bool) {
	address := read_address(line, 0) or_return
	code = wide | address.base << 16
	#partial switch address.mode {
	case .Offset:
		if line.count == 1 {
			// The offset can not be left out.
			return 0, false
		}
		if address.base == ARMASS_PC {
			return code | offset_bits(address.offset), address.offset >= -4095 && address.offset <= 4095
		}
		if address.offset < 0 {
			return code | 0xc00 | u32(-address.offset), address.offset >= -255
		}
		return code | UP | u32(address.offset), address.offset <= 4095
	case .Register:
		return code | address.shift | address.index, address.base != ARMASS_PC
	}
	return 0, false
}

@(private = "file")
encode_table_branch :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	LEFT_1 :: 1 << 6
	switch string(line.kinds[:line.count]) {
	case "[e":
	case "[rt":
		if instruction.form == .Table_Branch || number(line, 2) != LEFT_1 {
			return
		}
	case:
		return
	}
	return instruction.wide | register(line, 0) << 16 | register(line, 1), true
}

armass_thumb_encode_coprocessor :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	if line.count < 5 {
		return
	}
	coprocessor, operation := register(line, 0), number(line, 1)
	first, second, third := register(line, 2), register(line, 3), register(line, 4)
	last := number(line, 5) if line.count > 5 else 0
	code = instruction.wide | second << 16 | first << 12 | coprocessor << 8 | third
	switch string(line.kinds[:line.count]) {
	case "p#ccc", "p#ccc#":
		ok = instruction.form == .Coprocessor_Operation && operation <= 15 && last <= 7
		return code | operation << 20 | last << 5, ok
	case "p#rcc", "p#rcc#":
		ok = instruction.form == .Coprocessor_Register && operation <= 7 && last <= 7
		return code | operation << 21 | last << 5, ok
	case "p#rrc":
		return code | operation << 4, instruction.form == .Coprocessor_Registers && operation <= 15
	}
	return 0, false
}

armass_thumb_encode_memory :: proc "contextless" (
	instruction: ^Armass_Thumb_Instruction,
	line: ^Armass_Thumb_Line,
) -> (
	code: u32,
	ok: bool,
) {
	#partial switch instruction.form {
	case .Coprocessor_Transfer:
		if !starts_with(line, "pc") {
			return
		}
		bits := word_address_bits(read_address(line, 2) or_return) or_return
		return instruction.wide | bits | register(line, 1) << 12 | register(line, 0) << 8, true
	case .Load_Multiple, .Store_Multiple:
		return encode_multiple(instruction, line)
	case .Load_Store, .Load_Store_User:
		return encode_load_store(instruction, line)
	case .Load_Store_Dual:
		return encode_load_store_dual(instruction.wide, line)
	case .Preload:
		return encode_preload(instruction.wide, line)
	case .Pop, .Push:
		return encode_stack(instruction, line)
	case .Table_Branch, .Table_Branch_Half:
		return encode_table_branch(instruction, line)
	}
	return encode_exclusive(instruction, line)
}
