// SPDX-FileCopyrightText: 2010-2018 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The assembler for the instruction set ARM, whose instructions have 32 bits.
package rz_arch

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
Form :: enum u8 {
	Plain, // no operands
	Data, // Rd, {Rn,} operand2
	Move, // Rd, operand2
	Compare, // Rn, operand2
	Shift, // Rd, {Rm,} shift by a constant or a register
	Negate, // Rd, Rm
	Move_Half, // Rd, 16 bit constant
	Multiply, // Rd, {Rn,} Rm
	Multiply_Long, // RdLo, RdHi, Rn, Rm
	Multiply_Half, // Rd, Rn, Rm, Ra
	Reverse, // Rd, Rm
	Clear_Field, // Rd, lsb, width
	Insert_Field, // Rd, Rn, lsb, width
	Branch, // address
	Branch_Register, // Rm
	Branch_Exchange, // Rm or the address of Thumb code
	Exception, // 24 bit constant
	Exception_Split, // 16 bit constant in two fields, the default is 0
	Load_Store, // Rt, address
	Load_Store_User, // Rt, address with post-indexing
	Load_Store_Half, // Rt, address with a small offset
	Load_Store_Dual, // Rt, {Rt2,} address with a small offset
	Load_Exclusive, // Rt, [Rn]
	Store_Exclusive, // Rd, Rt, [Rn]
	Load_Store_Multiple, // Rn{!}, {registers}
	Stack, // {registers}
	Swap, // Rt, Rt2, [Rn]
	Coprocessor, // coprocessor, opc1, Rt, CRn, CRm {, opc2}
	Processor_State, // interrupt flags {, mode}
	Processor_Mode, // mode
	Endianness, // le or be
}

@(private = "file")
Instruction :: struct {
	name:       cstring,
	// Without the condition. Instructions which can not have one start with 0xf.
	code:       u32,
	form:       Form,
	// The mnemonic can have the suffix "s". The old syntax allows it for comparisons.
	sets_flags: bool,
}

@(rodata, private = "file")
instructions := [97]Instruction {
	{"and", 0x0000_0000, .Data, true},
	{"eor", 0x0020_0000, .Data, true},
	{"sub", 0x0040_0000, .Data, true},
	{"rsb", 0x0060_0000, .Data, true},
	{"add", 0x0080_0000, .Data, true},
	{"adc", 0x00a0_0000, .Data, true},
	{"sbc", 0x00c0_0000, .Data, true},
	{"rsc", 0x00e0_0000, .Data, true},
	{"orr", 0x0180_0000, .Data, true},
	{"bic", 0x01c0_0000, .Data, true},
	{"mov", 0x01a0_0000, .Move, true},
	{"mvn", 0x01e0_0000, .Move, true},
	{"tst", 0x0110_0000, .Compare, true},
	{"teq", 0x0130_0000, .Compare, true},
	{"cmp", 0x0150_0000, .Compare, true},
	{"cmn", 0x0170_0000, .Compare, true},
	{"lsl", 0x01a0_0000, .Shift, true},
	{"lsr", 0x01a0_0020, .Shift, true},
	{"asr", 0x01a0_0040, .Shift, true},
	{"ror", 0x01a0_0060, .Shift, true},
	{"neg", 0x0270_0000, .Negate, false}, // rsbs Rd, Rm, 0
	{"movw", 0x0300_0000, .Move_Half, false},
	{"movt", 0x0340_0000, .Move_Half, false},
	{"mul", 0x0000_0090, .Multiply, true},
	{"umull", 0x0080_0090, .Multiply_Long, true},
	{"smull", 0x00c0_0090, .Multiply_Long, true},
	{"smlal", 0x00e0_0090, .Multiply_Long, true},
	{"smlabb", 0x0100_0080, .Multiply_Half, false},
	{"smlatb", 0x0100_00a0, .Multiply_Half, false},
	{"smlabt", 0x0100_00c0, .Multiply_Half, false},
	{"smlatt", 0x0100_00e0, .Multiply_Half, false},
	{"smlawb", 0x0120_0080, .Multiply_Half, false},
	{"smlawt", 0x0120_00c0, .Multiply_Half, false},
	{"clz", 0x016f_0f10, .Reverse, false},
	{"rev", 0x06bf_0f30, .Reverse, false},
	{"rev16", 0x06bf_0fb0, .Reverse, false},
	{"revsh", 0x06ff_0fb0, .Reverse, false},
	{"rbit", 0x06ff_0f30, .Reverse, false},
	{"bfc", 0x07c0_001f, .Clear_Field, false},
	{"bfi", 0x07c0_0010, .Insert_Field, false},
	{"b", 0x0a00_0000, .Branch, false},
	{"bl", 0x0b00_0000, .Branch, false},
	{"bx", 0x012f_ff10, .Branch_Register, false},
	{"bxj", 0x012f_ff20, .Branch_Register, false},
	{"blx", 0x012f_ff30, .Branch_Exchange, false},
	{"nop", 0x01a0_0000, .Plain, false}, // mov r0, r0
	{"svc", 0x0f00_0000, .Exception, false},
	{"hlt", 0x0100_0070, .Exception_Split, false},
	{"bkpt", 0x0120_0070, .Exception_Split, false},
	{"udf", 0x07f0_00f0, .Exception_Split, false},
	{"str", 0x0400_0000, .Load_Store, false},
	{"ldr", 0x0410_0000, .Load_Store, false},
	{"strb", 0x0440_0000, .Load_Store, false},
	{"ldrb", 0x0450_0000, .Load_Store, false},
	{"strt", 0x0420_0000, .Load_Store_User, false},
	{"ldrt", 0x0430_0000, .Load_Store_User, false},
	{"strbt", 0x0460_0000, .Load_Store_User, false},
	{"ldrbt", 0x0470_0000, .Load_Store_User, false},
	{"strh", 0x0000_00b0, .Load_Store_Half, false},
	{"ldrh", 0x0010_00b0, .Load_Store_Half, false},
	{"ldrsb", 0x0010_00d0, .Load_Store_Half, false},
	{"ldrsh", 0x0010_00f0, .Load_Store_Half, false},
	{"ldrd", 0x0000_00d0, .Load_Store_Dual, false},
	{"strd", 0x0000_00f0, .Load_Store_Dual, false},
	{"strex", 0x0180_0f90, .Store_Exclusive, false},
	{"ldrex", 0x0190_0f9f, .Load_Exclusive, false},
	{"strexb", 0x01c0_0f90, .Store_Exclusive, false},
	{"ldrexb", 0x01d0_0f9f, .Load_Exclusive, false},
	{"strexh", 0x01e0_0f90, .Store_Exclusive, false},
	{"ldrexh", 0x01f0_0f9f, .Load_Exclusive, false},
	{"push", 0x092d_0000, .Stack, false},
	{"pop", 0x08bd_0000, .Stack, false},
	{"stm", 0x0880_0000, .Load_Store_Multiple, false},
	{"stmia", 0x0880_0000, .Load_Store_Multiple, false},
	{"stmea", 0x0880_0000, .Load_Store_Multiple, false},
	{"stmda", 0x0800_0000, .Load_Store_Multiple, false},
	{"stmed", 0x0800_0000, .Load_Store_Multiple, false},
	{"stmdb", 0x0900_0000, .Load_Store_Multiple, false},
	{"stmfd", 0x0900_0000, .Load_Store_Multiple, false},
	{"stmib", 0x0980_0000, .Load_Store_Multiple, false},
	{"stmfa", 0x0980_0000, .Load_Store_Multiple, false},
	{"ldm", 0x0890_0000, .Load_Store_Multiple, false},
	{"ldmia", 0x0890_0000, .Load_Store_Multiple, false},
	{"ldmfd", 0x0890_0000, .Load_Store_Multiple, false},
	{"ldmda", 0x0810_0000, .Load_Store_Multiple, false},
	{"ldmfa", 0x0810_0000, .Load_Store_Multiple, false},
	{"ldmdb", 0x0910_0000, .Load_Store_Multiple, false},
	{"ldmea", 0x0910_0000, .Load_Store_Multiple, false},
	{"ldmib", 0x0990_0000, .Load_Store_Multiple, false},
	{"ldmed", 0x0990_0000, .Load_Store_Multiple, false},
	{"swp", 0x0100_0090, .Swap, false},
	{"swpb", 0x0140_0090, .Swap, false},
	{"mrc", 0x0e10_0010, .Coprocessor, false},
	{"cps", 0xf102_0000, .Processor_Mode, false},
	{"cpsie", 0xf108_0000, .Processor_State, false},
	{"cpsid", 0xf10c_0000, .Processor_State, false},
	{"setend", 0xf101_0000, .Endianness, false},
}

@(private = "file")
SET_FLAGS :: 1 << 20
@(private = "file")
IS_CONSTANT :: 1 << 25
@(private = "file")
RIGHT_WITH_EXTEND :: 3 << 5 // rrx

// The operands, whose first one can be repeated. An operand which does not exist
// is empty, but count tells it apart from one which was written so.
@(private = "file")
Operands :: struct {
	texts:   [15]string,
	count:   int,
	name:    cstring, // of the instruction, for the messages
	address: u32,
}

@(private = "file")
Address :: struct {
	base:         u32,
	// The constant, or Rm with its encoded shift
	offset:       u32,
	index:        u32,
	has_index:    bool,
	is_subtract:  bool,
	// The offset is added before the access.
	is_pre:       bool,
	// There is a "!".
	is_writeback: bool,
}

@(private = "file")
is_register :: proc "contextless" (text: string) -> bool {
	_, ok := armass_register(text)
	return ok
}

@(private = "file")
is_number :: proc "contextless" (text: string) -> bool {
	_, ok := armass_number(text)
	return ok
}

@(private = "file")
find_condition :: proc "contextless" (name: string) -> (condition: u32, ok: bool) {
	if name == "" {
		return ARMASS_ALWAYS, true
	}
	if name == "nv" {
		return
	}
	code := armass_condition(name) or_return
	return u32(code), true
}

// Inserts the first operand again if an instruction with three operands was
// written with two.
@(private = "file")
repeat_first :: proc "contextless" (operands: ^Operands) {
	operands.count = min(operands.count + 1, len(operands.texts))
	for i := operands.count - 1; i > 0; i -= 1 {
		operands.texts[i] = operands.texts[i - 1]
	}
}

// Encodes a constant as 8 bits which are rotated to the right by an even number.
@(private = "file")
modified_constant :: proc "contextless" (value: u32) -> (bits: u32, ok: bool) {
	rotated := value
	for rotation in 0 ..< u32(16) {
		if rotated <= 0xff {
			return rotation << 8 | rotated, true
		}
		rotated = rotated << 2 | rotated >> 30
	}
	return
}

// Encodes the amount of a shift with the given type: lsl, lsr, asr or ror. The
// amount 0 is the same for all of them and encoded as lsl.
@(private = "file")
shift_amount :: proc "contextless" (type: u32, text: string, with_register: bool) -> (bits: u32, ok: bool) {
	rest := armass_trim_head(text)
	if register, is_reg := armass_register(rest); is_reg {
		return register << 8 | type << 5 | 1 << 4, with_register && register != ARMASS_PC
	}
	amount := armass_number(rest) or_return
	is_right := type == 1 || type == 2
	if amount < 0 || amount > (32 if is_right else 31) {
		return
	}
	return (u32(amount) & 31) << 7 | type << 5 if amount != 0 else 0, true
}

// Parses "lsl 5", "lsl r5" or "rrx".
@(private = "file")
parse_shift :: proc "contextless" (text: string, with_register: bool) -> (bits: u32, ok: bool) {
	if text == "rrx" {
		return RIGHT_WITH_EXTEND, true
	}
	if len(text) < 3 {
		return
	}
	type: u32
	switch text[:3] {
	case "lsl":
		type = 0
	case "lsr":
		type = 1
	case "asr":
		type = 2
	case "ror":
		type = 3
	case:
		return
	}
	return shift_amount(type, text[3:], with_register)
}

// Parses the flexible second operand from the given operand on: a constant, a
// constant and its rotation, or a register which can be shifted. If is_lenient is
// set a register after a constant and a constant after a register are ignored,
// because rz-gg writes "mov sp, 8, r1", "cmp sp, 9, r7" and "mov r1, fp, 8".
@(private = "file")
parse_operand2 :: proc "contextless" (
	operands: ^Operands,
	first: int,
	is_lenient: bool,
) -> (
	bits: u32,
	ok: bool,
) {
	count := operands.count - first
	if count < 1 || count > 2 {
		return
	}
	text := operands.texts[first]
	second := operands.texts[first + 1] if count == 2 else ""
	if register, is_reg := armass_register(text); is_reg {
		if count == 1 {
			return register, true
		}
		shift, is_shift := parse_shift(second, true)
		if !is_shift && !(is_lenient && is_number(second)) {
			return
		}
		return (shift if is_shift else 0) | register, true
	}
	value := u32(armass_number(text) or_return)
	if count == 2 && !(is_lenient && is_register(second)) {
		rotation := u32(armass_number(second) or_return)
		if rotation > 30 || value > 0xff {
			return
		}
		if rotation & 1 != 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"assembler: arm: %s: multiplier argument is not pair\n",
				operands.name,
			)
			return
		}
		return IS_CONSTANT | rotation << 7 | value, true
	}
	constant, is_modified := modified_constant(value)
	if !is_modified {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: arm: %s: parameter %d can not be encoded as 8 bits with a rotation\n",
			operands.name,
			c.int(value),
		)
		return
	}
	return IS_CONSTANT | constant, true
}

// Parses [Rn], [Rn, offset], [Rn, offset]! or [Rn], offset from the given operand on.
@(private = "file")
parse_address :: proc "contextless" (operands: ^Operands, first: int) -> (address: Address, ok: bool) {
	count := operands.count - first
	if count < 1 || count > 3 {
		return
	}
	texts := operands.texts[first:operands.count]
	is_complete: bool
	address.base, is_complete = armass_address(texts[0])
	if is_complete {
		address.is_pre = count == 1
		if count == 1 {
			return address, true
		}
	} else {
		if count == 1 {
			return
		}
		address.base = armass_address_start(texts[0]) or_return
		address.is_pre = true
		last := &texts[count - 1]
		if rest, is_writeback := armass_cut_tail(last^, '!'); is_writeback {
			address.is_writeback = true
			last^ = rest
		}
		last^ = armass_cut_tail(last^, ']') or_return
	}
	offset := texts[1]
	if value, is_constant := armass_number(offset); is_constant {
		address.is_subtract = value < 0
		address.offset = u32(abs(value))
		return address, count == 2
	}
	if len(offset) > 0 && offset[0] == '-' {
		address.is_subtract = true
		offset = offset[1:]
	}
	address.index = armass_register(offset) or_return
	address.has_index = true
	if count == 3 {
		address.offset = parse_shift(texts[2], false) or_return
	}
	return address, true
}

// Encodes the base register, the offset and the mode of an access, which are common
// to all loads and stores.
@(private = "file")
address_bits :: proc "contextless" (address: Address, is_small: bool) -> (bits: u32, ok: bool) {
	changes_base := address.is_writeback || !address.is_pre
	if address.base == ARMASS_PC && changes_base || address.has_index && address.index == ARMASS_PC {
		return
	}
	bits = address.base << 16
	bits |= 0 if address.is_subtract else 1 << 23
	bits |= 1 << 24 if address.is_pre else 0
	bits |= 1 << 21 if address.is_writeback else 0
	if is_small {
		if address.has_index {
			return bits | address.index, address.offset == 0
		}
		return bits | 1 << 22 | (address.offset & 0xf0) << 4 | address.offset & 0xf, address.offset <= 0xff
	}
	if address.has_index {
		return bits | 1 << 25 | address.offset | address.index, true
	}
	return bits | address.offset, address.offset <= 0xfff
}

// Encodes the first operands as registers at the given positions. They must be all
// of the operands up to count, and none may be the program counter.
@(private = "file")
register_bits :: proc "contextless" (operands: ^Operands, count: int, positions: ..uint) -> (bits: u32, ok: bool) {
	if count != len(positions) {
		return
	}
	for position, i in positions {
		register := armass_register(operands.texts[i]) or_return
		if register == ARMASS_PC {
			return 0, false
		}
		bits |= register << position
	}
	return bits, true
}

// Returns the offset of a branch in bytes. An offset which is not a multiple of the
// size of an instruction is not an error: the first passes over a program with
// labels use addresses which are not final, but need the size of the branch.
@(private = "file")
branch_offset :: proc "contextless" (operands: ^Operands) -> (offset: u32, ok: bool) {
	LIMIT :: 0x0200_0000
	target := armass_number(operands.texts[0]) or_return
	offset = u32(target) - operands.address - 8
	if i32(offset) >= LIMIT || i32(offset) < -LIMIT {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: arm: %s: invalid branch address (out of range).\n",
			operands.name,
		)
		return
	}
	return offset, true
}

// Encodes the position of a bit field in the two operands from the given one on.
@(private = "file")
field_position :: proc "contextless" (operands: ^Operands, first: int) -> (bits: u32, ok: bool) {
	lowest := armass_number(operands.texts[first]) or_return
	if lowest < 0 || lowest > 31 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: arm: %s: lsb out of bounds\n",
			operands.name,
		)
		return
	}
	width := armass_number(operands.texts[first + 1]) or_return
	if width < 1 || width > 32 - lowest {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"assembler: arm: %s: lsb + width out of bounds\n",
			operands.name,
		)
		return
	}
	return u32(lowest + width - 1) << 16 | u32(lowest) << 7, true
}

// Parses a constant without a sign.
@(private = "file")
constant :: proc "contextless" (text: string, limit: i64) -> (value: u32, ok: bool) {
	number := armass_number(text) or_return
	return u32(number), number >= 0 && number <= limit
}

@(private = "file")
encode_load_store :: proc "contextless" (code: u32, form: Form, operands: ^Operands) -> (result: u32, ok: bool) {
	IS_BYTE :: 1 << 22
	target := armass_register(operands.texts[0]) or_return
	is_word := form == .Load_Store && code & IS_BYTE == 0
	if target == ARMASS_PC && !is_word {
		return
	}
	address := parse_address(operands, 1) or_return
	if form == .Load_Store_User {
		if address.is_pre && (address.is_writeback || operands.count > 2) {
			return
		}
		address.is_pre = false
	}
	return code | target << 12 | (address_bits(address, form == .Load_Store_Half) or_return), true
}

@(private = "file")
encode_load_store_dual :: proc "contextless" (code: u32, operands: ^Operands) -> (result: u32, ok: bool) {
	// The second register always follows the first one, it can be left out.
	target := armass_register(operands.texts[0]) or_return
	second, has_second := armass_register(operands.texts[1])
	if target & 1 != 0 || target == ARMASS_PC - 1 || has_second && second != target + 1 {
		return
	}
	address := parse_address(operands, 2 if has_second else 1) or_return
	return code | target << 12 | (address_bits(address, true) or_return), true
}

// Encodes the instructions with one or two registers and an address without offset.
@(private = "file")
encode_exclusive :: proc "contextless" (code: u32, form: Form, operands: ^Operands) -> (result: u32, ok: bool) {
	registers := 1 if form == .Load_Exclusive else 2
	if operands.count != registers + 1 {
		return
	}
	base := armass_address(operands.texts[registers]) or_return
	if base == ARMASS_PC {
		return
	}
	bits: u32
	if registers == 1 {
		bits = register_bits(operands, registers, 12) or_return
	} else {
		bits = register_bits(operands, registers, 12, 0) or_return
	}
	return code | base << 16 | bits, true
}

@(private = "file")
encode_multiple :: proc "contextless" (code: u32, operands: ^Operands) -> (result: u32, ok: bool) {
	WRITEBACK :: 1 << 21
	if operands.count != 2 {
		return
	}
	base_text, is_writeback := armass_cut_tail(operands.texts[0], '!')
	base := armass_register(base_text if is_writeback else operands.texts[0]) or_return
	registers := armass_register_list(operands.texts[1]) or_return
	if base == ARMASS_PC || registers == 0 {
		return
	}
	return code | (WRITEBACK if is_writeback else 0) | base << 16 | registers, true
}

@(private = "file")
encode_coprocessor :: proc "contextless" (code: u32, operands: ^Operands) -> (result: u32, ok: bool) {
	texts := &operands.texts
	coprocessor := armass_register_index(texts[0], 'p') or_return
	first_operation := constant(texts[1], 7) or_return
	target := armass_register(texts[2]) or_return
	first := armass_register_index(texts[3], 'c') or_return
	second := armass_register_index(texts[4], 'c') or_return
	second_operation: u32
	if operands.count > 5 {
		second_operation = constant(texts[5], 7) or_return
	}
	if target == ARMASS_PC || operands.count > 6 {
		return
	}
	result = code | first_operation << 21 | first << 16 | target << 12 | coprocessor << 8
	return result | second_operation << 5 | second, true
}

// The code has the mnemonic with its suffixes.
@(private = "file")
encode :: proc "contextless" (
	code: u32,
	form: Form,
	condition: u32,
	operands: ^Operands,
) -> (
	result: u32,
	ok: bool,
) {
	texts := &operands.texts
	count := operands.count
	switch form {
	case .Plain:
		return code, count == 0
	case .Data:
		if count < 3 || !is_register(texts[1]) || !is_register(texts[2]) && !is_number(texts[2]) {
			repeat_first(operands)
		}
		destination := armass_register(texts[0]) or_return
		first := armass_register(texts[1]) or_return
		return code | first << 16 | destination << 12 | (parse_operand2(operands, 2, false) or_return), true
	case .Move:
		destination := armass_register(texts[0]) or_return
		return code | destination << 12 | (parse_operand2(operands, 1, true) or_return), true
	case .Compare:
		first := armass_register(texts[0]) or_return
		return code | first << 16 | (parse_operand2(operands, 1, true) or_return), true
	case .Shift:
		if count < 3 {
			repeat_first(operands)
		}
		destination := armass_register(texts[0]) or_return
		source := armass_register(texts[1]) or_return
		if operands.count != 3 {
			return
		}
		result = code | destination << 12 | source
		if amount, is_reg := armass_register(texts[2]); is_reg {
			has_pc := destination == ARMASS_PC || source == ARMASS_PC || amount == ARMASS_PC
			return result | amount << 8 | 1 << 4, !has_pc
		}
		TYPE :: 3 << 5
		return result &~ TYPE | (shift_amount(code >> 5 & 3, texts[2], false) or_return), true
	case .Negate:
		return code | (register_bits(operands, count, 12, 16) or_return), true
	case .Move_Half:
		if count != 2 {
			return
		}
		destination := armass_register(texts[0]) or_return
		value := constant(texts[1], 0xffff) or_return
		return code | destination << 12 | (value & 0xf000) << 4 | value & 0xfff, destination != ARMASS_PC
	case .Multiply:
		if count < 3 {
			repeat_first(operands)
		}
		return code | (register_bits(operands, operands.count, 16, 0, 8) or_return), true
	case .Multiply_Long:
		return code | (register_bits(operands, count, 12, 16, 0, 8) or_return), true
	case .Multiply_Half:
		return code | (register_bits(operands, count, 16, 0, 8, 12) or_return), true
	case .Reverse:
		return code | (register_bits(operands, count, 12, 0) or_return), true
	case .Clear_Field:
		if count != 3 {
			return
		}
		registers := register_bits(operands, 1, 12) or_return
		return code | registers | (field_position(operands, 1) or_return), true
	case .Insert_Field:
		if count != 4 {
			return
		}
		registers := register_bits(operands, 2, 12, 0) or_return
		return code | registers | (field_position(operands, 2) or_return), true
	case .Branch:
		if is_register(texts[0]) {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"assembler: arm: %s: instruction does not accept a register as argument\n",
				operands.name,
			)
			return
		}
		if count != 1 {
			return
		}
		return code | (branch_offset(operands) or_return) >> 2 & 0xff_ffff, true
	case .Branch_Register:
		return code | (armass_register(texts[0]) or_return), count == 1
	case .Branch_Exchange:
		if is_register(texts[0]) {
			return code | (register_bits(operands, count, 0) or_return), true
		}
		if condition != ARMASS_ALWAYS || count != 1 {
			return
		}
		// Bit 0 of the address can be set as in a pointer to a function.
		offset := branch_offset(operands) or_return
		return 0xfa00_0000 | (offset & 2) << 23 | offset >> 2 & 0xff_ffff, true
	case .Exception:
		return code | (constant(texts[0], 0xff_ffff) or_return), count == 1
	case .Exception_Split:
		value: u32
		if count > 0 {
			value = constant(texts[0], 0xffff) or_return
		}
		return code | (value & 0xfff0) << 4 | value & 0xf, condition == ARMASS_ALWAYS && count <= 1
	case .Load_Store, .Load_Store_Half, .Load_Store_User:
		return encode_load_store(code, form, operands)
	case .Load_Store_Dual:
		return encode_load_store_dual(code, operands)
	case .Load_Exclusive, .Store_Exclusive, .Swap:
		return encode_exclusive(code, form, operands)
	case .Load_Store_Multiple:
		return encode_multiple(code, operands)
	case .Stack:
		if count != 1 {
			return
		}
		// rz-gg writes "pop r7" without braces.
		if register, is_reg := armass_register(texts[0]); is_reg {
			return code | 1 << register, true
		}
		registers := armass_register_list(texts[0]) or_return
		return code | registers, registers != 0
	case .Coprocessor:
		return encode_coprocessor(code, operands)
	case .Processor_Mode:
		return code | (constant(texts[0], 31) or_return), count == 1
	case .Processor_State:
		CHANGES_MODE :: 1 << 17
		interrupts := armass_interrupts(texts[0]) or_return
		result = code | interrupts << 6
		if count > 1 {
			result |= CHANGES_MODE | (constant(texts[1], 31) or_return)
		}
		return result, count <= 2
	case .Endianness:
		if count != 1 {
			return
		}
		switch texts[0] {
		case "le":
			return code, true
		case "be":
			return code | 1 << 9, true
		}
	}
	return
}

armass_assemble_arm :: proc "contextless" (line: ^Armass_Line, address: u32) -> u32 {
	mnemonic := line.mnemonic
	if length := len(mnemonic) - 2; length >= 0 && mnemonic[length:] == ".w" {
		// All instructions have 32 bits.
		mnemonic = mnemonic[:length]
	}
	for &instruction in instructions {
		name := string(instruction.name)
		if len(mnemonic) < len(name) || mnemonic[:len(name)] != name {
			continue
		}
		suffix := mnemonic[len(name):]
		code := instruction.code
		condition, ok := find_condition(suffix)
		if !ok && instruction.sets_flags && suffix[0] == 's' {
			condition, ok = find_condition(suffix[1:])
			code |= SET_FLAGS
		}
		if !ok {
			continue
		}
		if code >> 28 == 0 {
			code |= condition << 28
		} else if suffix != "" {
			return ARMASS_INVALID
		}
		operands := Operands {
			texts   = line.operands,
			count   = line.count,
			name    = instruction.name,
			address = address,
		}
		for &text in operands.texts[line.count:] {
			text = ""
		}
		code, ok = encode(code, instruction.form, condition, &operands)
		return intrinsics.byte_swap(code) if ok else ARMASS_INVALID
	}
	return ARMASS_INVALID
}
