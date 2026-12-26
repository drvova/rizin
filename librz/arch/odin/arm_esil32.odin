// SPDX-FileCopyrightText: 2013-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The ESIL of ARM and Thumb.
//
// ESIL calculates with 64 bits and reads a register when an operation uses it, not
// when its name is pushed. So results are cut to 32 bits, and a register is only
// written after everything that uses its old value.
package rz_arch

import "core:math/bits"
import cs "rz:arch/odin/capstone"
import util "rz:util/odin"

@(private = "file")
Writer :: struct {
	using insn: ^Arm_Instruction,
	output:     ^util.String_Buffer,
	is_thumb:   bool,
	// What is added to the address when an instruction reads the pc
	pc_offset:  u32,
}

@(private = "file")
write :: proc "contextless" (w: ^Writer, parts: ..cstring) {
	for part in parts {
		util.rz_strbuf_append(w.output, part)
	}
}

@(private = "file")
write_number :: proc "contextless" (w: ^Writer, number: u32) {
	util.rz_strbuf_appendf(w.output, "%u", number)
}

@(private = "file")
name_of :: proc "contextless" (w: ^Writer, reg: cs.arm_reg) -> cstring {
	name := cs.cs_reg_name(w.handle, reg)
	return name if name != nil else "(null)"
}

@(private = "file")
register :: proc "contextless" (w: ^Writer, index: int) -> cstring {
	return name_of(w, arm_register(w, index))
}

@(private = "file")
base_of :: proc "contextless" (w: ^Writer, index: int) -> cstring {
	return name_of(w, arm_operand(w, index).mem.base)
}

// The size of a register in bytes
@(private = "file")
size_of_register :: proc "contextless" (reg: cs.arm_reg) -> u32 {
	switch reg {
	case cs.ARM_REG_D0 ..= cs.ARM_REG_D31:
		return 8
	case cs.ARM_REG_Q0 ..= cs.ARM_REG_Q15:
		return 16
	}
	return 4
}

// A register, or its value if it is the pc
@(private = "file")
write_register :: proc "contextless" (w: ^Writer, reg: cs.arm_reg) {
	if reg == cs.ARM_REG_PC {
		util.rz_strbuf_appendf(w.output, "%u,$$,+", w.pc_offset)
	} else {
		write(w, name_of(w, reg))
	}
}

// Assigns the value on the stack to an operand.
@(private = "file")
set :: proc "contextless" (w: ^Writer, index := 0) {
	if arm_register(w, index) == cs.ARM_REG_PC {
		// The lowest bit of an address selects the instruction set.
		write(w, ",0xfffffffe,&")
	}
	write(w, ",", register(w, index), ",=")
}

// The operands of the data processing instructions

@(private = "file")
Shift :: enum {
	None,
	Left,
	Right,
	Arithmetic_Right,
	Rotate_Right,
	// By one bit, with the carry
	Rotate_Right_Extended,
}

// An immediate, or a register that is shifted
@(private = "file")
Operand :: struct {
	is_immediate:           bool,
	immediate:              u32,
	// Whether the rotation of the immediate gives a carry, its uppermost bit
	sets_carry:             bool,
	register:               cs.arm_reg,
	shift:                  Shift,
	// Whether amount is a register
	is_shifted_by_register: bool,
	amount:                 u32,
}

@(private = "file")
shift_of_type :: proc "contextless" (type: cs.arm_shifter) -> (shift: Shift, by_register: bool) {
	switch type {
	case cs.ARM_SFT_ASR:
		return .Arithmetic_Right, false
	case cs.ARM_SFT_LSL:
		return .Left, false
	case cs.ARM_SFT_LSR:
		return .Right, false
	case cs.ARM_SFT_ROR:
		return .Rotate_Right, false
	case cs.ARM_SFT_RRX:
		return .Rotate_Right_Extended, false
	case cs.ARM_SFT_ASR_REG:
		return .Arithmetic_Right, true
	case cs.ARM_SFT_LSL_REG:
		return .Left, true
	case cs.ARM_SFT_LSR_REG:
		return .Right, true
	case cs.ARM_SFT_ROR_REG:
		return .Rotate_Right, true
	}
	return .None, false
}

// Whether the encoding of an immediate rotates it by at least one bit
//
// In Thumb those which repeat a byte are not rotated: 0x00XY00XY, 0xXY00XY00 and
// 0xXYXYXYXY.
@(private = "file")
is_rotated :: proc "contextless" (immediate: u32, is_thumb: bool) -> bool {
	return immediate > 0xff && !(is_thumb && immediate >> 16 == immediate & 0xffff)
}

@(private = "file")
get_operand :: proc "contextless" (w: ^Writer, index: int) -> (operand: Operand) {
	if index >= int(w.op_count) {
		return
	}
	if !arm_is_register(w, index) {
		operand.is_immediate = true
		operand.immediate = arm_immediate(w, index)
		if arm_is_immediate(w, index + 1) {
			// An immediate which is not encoded as usual comes as its bits and rotation.
			rotation := arm_immediate(w, index + 1) & 31
			operand.sets_carry = rotation != 0
			operand.immediate = bits.rotate_left32(operand.immediate, -int(rotation))
		} else {
			operand.sets_carry = is_rotated(operand.immediate, w.is_thumb)
		}
		return
	}
	shift := arm_operand(w, index).shift
	operand.register = arm_register(w, index)
	operand.amount = shift.value
	type, by_register := shift_of_type(shift.type)
	operand.is_shifted_by_register = by_register
	if shift.value != 0 || type == .Rotate_Right_Extended {
		operand.shift = type
	}
	return
}

@(private = "file")
write_operand_shifted_by_register :: proc "contextless" (w: ^Writer, operand: Operand) {
	// Only the lowest byte of the register counts.
	source, amount := name_of(w, operand.register), name_of(w, operand.amount)
	#partial switch operand.shift {
	case .Left:
		write(w, "0xe0,", amount, ",&,?{,0,}{,31,", amount, ",&,", source, ",<<,0xffffffff,&,}")
	case .Right:
		write(w, "0xff,", amount, ",&,", source, ",>>")
	case .Arithmetic_Right:
		write(w, "0xe0,", amount, ",&,?{,31,}{,31,", amount, ",&,},", source, ",>>>>,0xffffffff,&")
	case:
		write(w, amount, ",", source, ",>>>,0xffffffff,&")
	}
}

// The value of an operand, which has not more than 32 bits
@(private = "file")
write_operand :: proc "contextless" (w: ^Writer, operand: Operand) {
	switch {
	case operand.is_immediate:
		write_number(w, operand.immediate)
		return
	case operand.shift == .None:
		write_register(w, operand.register)
		return
	case operand.is_shifted_by_register:
		write_operand_shifted_by_register(w, operand)
		return
	}
	if operand.shift == .Rotate_Right_Extended {
		write(w, "1,")
	} else {
		write_number(w, operand.amount)
		write(w, ",")
	}
	#partial switch operand.shift {
	case .Left:
		write_register(w, operand.register)
		write(w, ",<<,0xffffffff,&")
	case .Right:
		write_register(w, operand.register)
		write(w, ",>>")
	case .Arithmetic_Right:
		write(w, "32,")
		write_register(w, operand.register)
		write(w, ",~,>>,0xffffffff,&")
	case .Rotate_Right:
		write(w, "32,")
		write_register(w, operand.register)
		write(w, ",<<,")
		write_register(w, operand.register)
		write(w, ",|,>>,0xffffffff,&")
	case .Rotate_Right_Extended:
		write_register(w, operand.register)
		write(w, ",>>,31,cf,<<,|")
	}
}

// Sets the carry to the last bit that the shift or rotation of an operand moved out.
@(private = "file")
set_shift_carry :: proc "contextless" (w: ^Writer, operand: Operand) {
	switch {
	case operand.is_immediate:
		if operand.sets_carry {
			util.rz_strbuf_appendf(w.output, ",%u,cf,:=", operand.immediate >> 31)
		}
		return
	case operand.shift == .None:
		return
	case operand.is_shifted_by_register:
		source, amount := name_of(w, operand.register), name_of(w, operand.amount)
		write(w, ",0xff,", amount, ",&,?{,")
		#partial switch operand.shift {
		case .Left:
			write(w, "0xc0,", amount, ",&,?{,0,}{,32,63,", amount, ",&,", source, ",<<,>>,1,&,}")
		case .Right:
			write(w, "0xff,", amount, ",&,1,", source, ",<<,>>,1,&")
		case .Arithmetic_Right:
			write(w, "0xff,", amount, ",&,1,32,", source, ",~,<<,>>,1,&")
		case:
			write(w, "31,", amount, ",", source, ",>>>,>>,1,&")
		}
		write(w, ",cf,:=,}")
		return
	}
	bit := operand.amount - 1
	#partial switch operand.shift {
	case .Left:
		bit = 32 - operand.amount
	case .Rotate_Right_Extended:
		bit = 0
	}
	util.rz_strbuf_appendf(w.output, ",%u,", bit)
	write_register(w, operand.register)
	write(w, ",>>,1,&,cf,:=")
}

// Sets the flags N and Z to those of the value which was assigned to a register.
@(private = "file")
set_negative_and_zero :: proc "contextless" (w: ^Writer) {
	write(w, ",$z,zf,:=,31,$s,nf,:=")
}

@(private = "file")
sets_flags :: proc "contextless" (w: ^Writer) -> bool {
	// With the pc as destination it is a return from an exception, which restores the CPSR.
	is_return := arm_is_register(w, 0) && arm_register(w, 0) == cs.ARM_REG_PC
	return w.update_flags && !is_return
}

// The two operands of an instruction, where the first one can be the destination
@(private = "file")
get_operands :: proc "contextless" (w: ^Writer) -> (first, second: Operand) {
	index := 1 if w.op_count > 2 && !arm_is_immediate(w, 1) else 0
	return get_operand(w, index), get_operand(w, index + 1)
}

// An operation on bits, whose carry comes from the shift of the second operand
@(private = "file")
bitwise :: proc "contextless" (w: ^Writer, operator: cstring, invert := false) {
	first, second := get_operands(w)
	write_operand(w, second)
	if sets_flags(w) {
		// after the shift, as RRX needs the old one
		set_shift_carry(w, second)
	}
	if invert {
		write(w, ",0xffffffff,^")
	}
	write(w, ",")
	write_operand(w, first)
	write(w, ",", operator, ",0xffffffff,&")
	set(w)
	if sets_flags(w) {
		set_negative_and_zero(w)
	}
}

@(private = "file")
move :: proc "contextless" (w: ^Writer, invert := false) {
	source := get_operand(w, 1)
	if !invert && !source.is_immediate && source.shift == .None {
		// Also for the pc: the analysis of functions finds the calls by "mov lr, pc" and
		// a branch by this text.
		write(w, name_of(w, source.register))
	} else {
		write_operand(w, source)
	}
	if sets_flags(w) {
		set_shift_carry(w, source)
	}
	if invert {
		write(w, ",0xffffffff,^")
	}
	set(w)
	if sets_flags(w) {
		set_negative_and_zero(w)
	}
}

// The instructions which shift, given as the operand of a move
@(private = "file")
shift :: proc "contextless" (w: ^Writer, type: Shift) {
	first := 1 if w.op_count > 2 else 0
	operand: Operand
	switch {
	case type == .Rotate_Right_Extended:
		operand.register = arm_register(w, 1)
	case w.op_count == 2 && arm_operand(w, 1).shift.type != cs.ARM_SFT_INVALID && arm_operand(w, 1).shift.value != 0:
		operand = get_operand(w, 1)
	case arm_is_register(w, first + 1):
		operand.register = arm_register(w, first)
		operand.is_shifted_by_register = true
		operand.amount = u32(arm_register(w, first + 1))
	case:
		operand.register = arm_register(w, first)
		operand.amount = arm_immediate(w, first + 1)
	}
	is_shifted := operand.is_shifted_by_register || operand.amount != 0 || type == .Rotate_Right_Extended
	operand.shift = type if is_shifted else .None
	write_operand(w, operand)
	if sets_flags(w) {
		set_shift_carry(w, operand)
	}
	set(w)
	if sets_flags(w) {
		set_negative_and_zero(w)
	}
}

// Additions and subtractions

@(private = "file")
Sum :: struct {
	first, second: Operand,
	subtracts:     bool,
	with_carry:    bool,
}

// The sum or difference with 33 bits, where the uppermost one is the carry or borrow
@(private = "file")
write_sum :: proc "contextless" (w: ^Writer, sum: ^Sum) {
	write_operand(w, sum.second)
	write(w, ",")
	if sum.with_carry {
		write(w, "cf,!,+," if sum.subtracts else "cf,+,")
	}
	write_operand(w, sum.first)
	write(w, ",-" if sum.subtracts else ",+")
}

// Sets the overflow flag: the result has not the sign that the ones of the operands require.
@(private = "file")
set_overflow :: proc "contextless" (w: ^Writer, sum: ^Sum) {
	write(w, ",31,")
	write_sum(w, sum)
	write(w, ",")
	write_operand(w, sum.first)
	write(w, ",^,")
	if sum.subtracts {
		write_operand(w, sum.first)
	} else {
		write_sum(w, sum)
	}
	write(w, ",")
	write_operand(w, sum.second)
	write(w, ",^,&,>>,1,&,vf,:=")
}

@(private = "file")
set_carry :: proc "contextless" (w: ^Writer, sum: ^Sum) {
	write(w, ",32,")
	write_sum(w, sum)
	write(w, ",>>,1,&", ",!" if sum.subtracts else "", ",cf,:=")
}

@(private = "file")
add :: proc "contextless" (w: ^Writer, subtracts := false, with_carry := false, is_reversed := false) {
	first, second := get_operands(w)
	if is_reversed {
		first, second = second, first
	}
	sum := Sum{first, second, subtracts, with_carry}
	write_sum(w, &sum)
	write(w, ",0xffffffff,&")
	if sets_flags(w) {
		// The carry is an operand, too, and so can be the destination.
		set_overflow(w, &sum)
		set_carry(w, &sum)
	}
	set(w)
	if sets_flags(w) {
		set_negative_and_zero(w)
	}
}

@(private = "file")
compare :: proc "contextless" (w: ^Writer) {
	sum := Sum{get_operand(w, 0), get_operand(w, 1), true, false}
	write_operand(w, sum.second)
	write(w, ",")
	write_operand(w, sum.first)
	write(w, ",==,$z,zf,:=,31,$s,nf,:=")
	// $o is wrong if the subtrahend is the smallest number.
	if sum.second.is_immediate && sum.second.immediate != 0x80000000 {
		write(w, ",32,$b,!,cf,:=,31,$o,vf,:=")
	} else {
		// RRX needs the old carry, so that it changes last.
		set_overflow(w, &sum)
		write(w, ",32,$b,!,cf,:=")
	}
}

@(private = "file")
compare_negative :: proc "contextless" (w: ^Writer) {
	sum := Sum{get_operand(w, 0), get_operand(w, 1), false, false}
	write_sum(w, &sum)
	write(w, ",0xffffffff,&,!,zf,:=,31,")
	write_sum(w, &sum)
	write(w, ",>>,1,&,nf,:=")
	set_overflow(w, &sum)
	set_carry(w, &sum)
}

@(private = "file")
test_bits :: proc "contextless" (w: ^Writer, operator: cstring) {
	second := get_operand(w, 1)
	write(w, "0,")
	write_operand(w, second)
	write(w, ",")
	write_operand(w, get_operand(w, 0))
	write(w, ",", operator, ",==")
	set_negative_and_zero(w)
	set_shift_carry(w, second)
}

@(private = "file")
low_bits :: #force_inline proc "contextless" (count: u32) -> u64 {
	return u64(1) << count - 1
}

// SADD8, SSUB8 and those of 16 bits: independent operations on the parts of the registers
//
// The flags GE of a part are set if the exact result of it is not negative.
@(private = "file")
add_parts :: proc "contextless" (w: ^Writer, operator: cstring, width: u32) {
	first := 1 if w.op_count > 2 else 0
	left, right := register(w, first), register(w, first + 1)
	for position := u32(0); position < 32; position += width {
		util.rz_strbuf_appendf(
			w.output,
			"%u,0x%llx,%u,%s,>>,%u,%s,>>,%s,&,<<%s,",
			position,
			low_bits(width),
			position,
			right,
			position,
			left,
			operator,
			cstring(",|") if position > 0 else "",
		)
	}
	flags := u32(1 if width == 8 else 3)
	for position := u32(0); position < 32; position += width {
		util.rz_strbuf_appendf(
			w.output,
			"%u,%u,63,%u,%u,%s,>>,~,%u,%u,%s,>>,~,%s,>>,!,*,<<%s,",
			position / 8,
			flags,
			width,
			position,
			right,
			width,
			position,
			left,
			operator,
			cstring(",|") if position > 0 else "",
		)
	}
	write(w, "gef,:=")
	set(w)
}

// SXTB and the like, which rotate the register first
@(private = "file")
extend :: proc "contextless" (w: ^Writer, width: u32, is_signed: bool) {
	if is_signed {
		util.rz_strbuf_appendf(w.output, "%u,", width)
		write_operand(w, get_operand(w, 1))
		write(w, ",~,0xffffffff,&")
	} else {
		write_operand(w, get_operand(w, 1))
		util.rz_strbuf_appendf(w.output, ",0x%llx,&", low_bits(width))
	}
	set(w)
}

// Loads and stores

@(private = "file")
offset_is_negative :: proc "contextless" (memory: ^cs.cs_arm_op) -> bool {
	if memory.mem.index != cs.ARM_REG_INVALID {
		return memory.subtracted || memory.mem.scale < 0
	}
	return arm_displacement(memory) < 0
}

// The index of a memory operand with its shift, or the absolute displacement
@(private = "file")
write_offset :: proc "contextless" (w: ^Writer, index: int, hexadecimal: bool) {
	memory := arm_operand(w, index)
	if memory.mem.index != cs.ARM_REG_INVALID {
		operand := Operand {
			register = memory.mem.index,
			amount   = memory.shift.value,
		}
		type, _ := shift_of_type(memory.shift.type)
		if memory.shift.value != 0 || type == .Rotate_Right_Extended {
			operand.shift = type
		}
		write_operand(w, operand)
		return
	}
	displacement := abs(i64(arm_displacement(memory)))
	util.rz_strbuf_appendf(w.output, "0x%llx" if hexadecimal else "%llu", displacement)
}

// The base of a memory operand, which is aligned if it is the pc
@(private = "file")
write_base :: proc "contextless" (w: ^Writer, index: int) {
	if arm_operand(w, index).mem.base == cs.ARM_REG_PC {
		util.rz_strbuf_appendf(w.output, "2,2,%u,$$,+,>>,<<", w.pc_offset)
	} else {
		write(w, base_of(w, index))
	}
}

@(private = "file")
write_base_and_offset :: proc "contextless" (w: ^Writer, index: int, hexadecimal: bool) {
	write_offset(w, index, hexadecimal)
	write(w, ",")
	write_base(w, index)
	write(w, ",-" if offset_is_negative(arm_operand(w, index)) else ",+")
}

// The address which is accessed
@(private = "file")
write_address :: proc "contextless" (w: ^Writer, index: int, is_load: bool) {
	if w.post_index {
		write_base(w, index)
	} else {
		write_base_and_offset(w, index, !is_load || offset_is_negative(arm_operand(w, index)))
	}
	write(w, ",0xffffffff,&")
}

// Loads a register, or two if the memory is the operand 2.
@(private = "file")
load :: proc "contextless" (w: ^Writer, size: u32, is_signed := false, memory := 1) {
	if is_signed {
		util.rz_strbuf_appendf(w.output, "%u,", size * 8)
	}
	write_address(w, memory, true)
	// The base changes before a register does which may be the index.
	if w.detail.writeback {
		if w.post_index {
			write(w, ",")
			write_base_and_offset(w, memory, false)
			write(w, ",0xffffffff,&,", base_of(w, memory), ",=")
		} else {
			write(w, ",DUP,", base_of(w, memory), ",=")
		}
	}
	if memory == 2 {
		write(w, ",DUP,[4]")
		set(w, 0)
		write(w, ",4,+,[4]")
		set(w, 1)
		return
	}
	util.rz_strbuf_appendf(w.output, ",[%u]", size)
	if is_signed {
		write(w, ",~,0xffffffff,&")
	}
	set(w)
}

// Stores a register, or two if the memory is the operand 2.
@(private = "file")
store :: proc "contextless" (w: ^Writer, size: u32, memory := 1) {
	write_register(w, arm_register(w, 0))
	write(w, ",")
	write_address(w, memory, false)
	util.rz_strbuf_appendf(w.output, ",=[%u]", size)
	if memory == 2 {
		write(w, ",")
		write_register(w, arm_register(w, 1))
		write(w, ",4,")
		write_address(w, memory, false)
		write(w, ",+,=[4]")
	}
	if w.detail.writeback {
		write(w, ",")
		write_base_and_offset(w, memory, false)
		write(w, ",", base_of(w, memory), ",=")
	}
}

// LDM and STM, whose first operand is the base

@(private = "file")
size_of_list :: proc "contextless" (w: ^Writer) -> i32 {
	return (i32(w.op_count) - 1) * 4
}

// The address of the first register in the list, relative to the base
@(private = "file")
offset_of_list :: proc "contextless" (w: ^Writer) -> i32 {
	switch w.id {
	case cs.ARM_INS_LDMIB, cs.ARM_INS_STMIB:
		return 4
	case cs.ARM_INS_LDMDB, cs.ARM_INS_STMDB:
		return -size_of_list(w)
	case cs.ARM_INS_LDMDA, cs.ARM_INS_STMDA:
		return 4 - size_of_list(w)
	}
	return 0
}

@(private = "file")
write_back_list :: proc "contextless" (w: ^Writer) {
	if !w.detail.writeback {
		return
	}
	size := size_of_list(w)
	switch w.id {
	case cs.ARM_INS_LDMDB, cs.ARM_INS_STMDB, cs.ARM_INS_LDMDA, cs.ARM_INS_STMDA:
		size = -size
	}
	util.rz_strbuf_appendf(w.output, "%d,%s,+=,", size, register(w, 0))
}

@(private = "file")
store_multiple :: proc "contextless" (w: ^Writer) {
	offset := offset_of_list(w)
	for index in 1 ..< int(w.op_count) {
		write_register(w, arm_register(w, index))
		util.rz_strbuf_appendf(w.output, ",%s,%d,+,=[4],", register(w, 0), offset)
		offset += 4
	}
	write_back_list(w)
}

@(private = "file")
load_multiple :: proc "contextless" (w: ^Writer) {
	load_one :: proc "contextless" (w: ^Writer, index: int) {
		offset := offset_of_list(w) + i32(index - 1) * 4
		util.rz_strbuf_appendf(w.output, "%s,%d,+,[4]", register(w, 0), offset)
		set(w, index)
		write(w, ",")
	}
	base := 0
	for index in 1 ..< int(w.op_count) {
		if arm_register(w, index) == arm_register(w, 0) {
			base = index
		} else {
			load_one(w, index)
		}
	}
	if base != 0 {
		// It is loaded last, as the other addresses need it.
		load_one(w, base)
	} else {
		write_back_list(w)
	}
}

// VLDM and VSTM, whose registers have 4 or 8 bytes
@(private = "file")
access_multiple_float :: proc "contextless" (w: ^Writer, is_load: bool, decrements: bool) {
	size: u32
	for index in 1 ..< int(w.op_count) {
		size += size_of_register(arm_register(w, index))
	}
	operator: cstring = "-" if decrements else "+"
	offset := size if decrements else 0
	for index in 1 ..< int(w.op_count) {
		width := size_of_register(arm_register(w, index))
		if !is_load {
			write(w, register(w, index), ",")
		}
		util.rz_strbuf_appendf(w.output, "%u,", offset)
		write_register(w, arm_register(w, 0))
		write(w, ",", operator, ",")
		if is_load {
			util.rz_strbuf_appendf(w.output, "[%u],%s,=,", width, register(w, index))
		} else {
			util.rz_strbuf_appendf(w.output, "=[%u],", width)
		}
		offset = offset - width if decrements else offset + width
	}
	if w.detail.writeback {
		util.rz_strbuf_appendf(w.output, "%u,%s,%s=,", size, register(w, 0), operator)
	}
}

// PUSH { r4, r5, lr } is 12,sp,-=,lr,r5,r4,3,sp,=[*]
@(private = "file")
push :: proc "contextless" (w: ^Writer) {
	count := i32(w.op_count)
	util.rz_strbuf_appendf(w.output, "%d,sp,-=,", 4 * count)
	#reverse for _, index in w.operands[:count] {
		write(w, register(w, index), ",")
	}
	util.rz_strbuf_appendf(w.output, "%d,sp,=[*]", count)
}

// POP { r4, r5, r6 } is r6,r5,r4,3,sp,[*],12,sp,+=
@(private = "file")
pop :: proc "contextless" (w: ^Writer) {
	count := i32(w.op_count)
	#reverse for _, index in w.operands[:count] {
		write(w, register(w, index), ",")
	}
	util.rz_strbuf_appendf(w.output, "%d,sp,[*],%d,sp,+=", count, 4 * count)
	if arm_register(w, int(count) - 1) == cs.ARM_REG_PC {
		write(w, ",0xfffffffe,pc,&=")
	}
}

// Other instructions

// A binary search for the highest bit, in the destination
//
// The steps count only to 31, so one is missing if there is no bit.
@(private = "file")
count_leading_zeros :: proc "contextless" (w: ^Writer) {
	target := register(w, 0)
	write(w, register(w, 1), ",", target, ",=,0")
	for step := u32(16); step > 0; step /= 2 {
		mask := low_bits(step) << (32 - step)
		util.rz_strbuf_appendf(w.output, ",%s,0x%llx,&,!,?{,%u,%s,<<=,%u,+,}", target, mask, step, target, step)
	}
	write(w, ",", target, ",!,+,", target, ",=")
}

@(private = "file")
reverse_bytes :: proc "contextless" (w: ^Writer) {
	source := register(w, 1)
	switch w.id {
	case cs.ARM_INS_REV:
		write(w, "24,0xff,", source, ",&,<<,")
		write(w, "16,0xff,8,", source, ",>>,&,<<,|,")
		write(w, "8,0xff,16,", source, ",>>,&,<<,|,")
		write(w, "0xff,24,", source, ",>>,&,|")
	case cs.ARM_INS_REV16:
		write(w, "8,0xff00ff00,", source, ",&,>>,8,0x00ff00ff,", source, ",&,<<,|")
	case cs.ARM_INS_REVSH:
		write(w, "16,8,0xff00,", source, ",&,>>,8,0x00ff,", source, ",&,<<,|,~,0xffffffff,&")
	}
	set(w)
}

// The branches, which can change the instruction set
//
// In ARM mode a set lowest bit of the address stays in the pc, as the analysis of the
// core finds Thumb code by it.
@(private = "file")
branch :: proc "contextless" (w: ^Writer) {
	target := arm_register(w, 0)
	is_register := arm_is_register(w, 0)
	is_call := w.id == cs.ARM_INS_BL || w.id == cs.ARM_INS_BLX
	link: cstring = "pc,1,+,lr,=," if w.is_thumb else "pc,0,+,lr,=,"
	if is_call && is_register && target == cs.ARM_REG_LR {
		write(w, "0xfffffffe," if w.is_thumb else "0xffffffff,", register(w, 0), ",&,", link, "pc,=")
		return
	}
	if is_call {
		write(w, link)
	}
	switch {
	case !is_register:
		write_number(w, arm_immediate(w, 0))
	case target == cs.ARM_REG_PC:
		util.rz_strbuf_appendf(w.output, "0x%llx", w.address &~ 3 + u64(w.pc_offset))
	case:
		write(w, register(w, 0), ",0xfffffffe,&" if w.is_thumb else "")
	}
	write(w, ",pc,=")
}

// TBB and TBH. The table has half of the distances.
@(private = "file")
table_branch :: proc "contextless" (w: ^Writer) {
	memory := &arm_operand(w, 0).mem
	has_halfwords := w.id == cs.ARM_INS_TBH
	write(w, "1,1," if has_halfwords else "1,0,", name_of(w, memory.index), ",<<,")
	write_register(w, memory.base)
	write(w, ",+,0xffffffff,&,", "[2]" if has_halfwords else "[1]", ",<<,4,$$,+,+,pc,=")
}

@(private = "file")
multiply :: proc "contextless" (w: ^Writer) {
	first := 0 if w.id == cs.ARM_INS_MUL && w.op_count < 3 else 1
	write(w, register(w, first + 1), ",", register(w, first), ",*")
	switch w.id {
	case cs.ARM_INS_MLA:
		write(w, ",", register(w, 3), ",+")
	case cs.ARM_INS_MLS:
		write(w, ",", register(w, 3), ",-")
	}
	write(w, ",0xffffffff,&")
	set(w)
	if sets_flags(w) {
		set_negative_and_zero(w)
	}
}

// SMMLA and SMMLAR, which rounds
@(private = "file")
multiply_highest :: proc "contextless" (w: ^Writer) {
	rounds := w.id == cs.ARM_INS_SMMLAR
	write(w, "32,", "0x80000000," if rounds else "", "32,", register(w, 1), ",~,32,", register(w, 2), ",~,*")
	write(w, ",+" if rounds else "", ",>>,", register(w, 3), ",+,0xffffffff,&")
	set(w)
}

// BFI and BFC. BFC has no source.
@(private = "file")
insert_bitfield :: proc "contextless" (w: ^Writer) {
	has_source := w.id == cs.ARM_INS_BFI
	index := 2 if has_source else 1
	position := arm_immediate(w, index)
	mask := low_bits(arm_immediate(w, index + 1) & 0xff)
	util.rz_strbuf_appendf(w.output, "%llu,%s,&,", ~(mask << position), register(w, 0))
	if has_source {
		util.rz_strbuf_appendf(w.output, "%u,%llu,%s,&,<<,|,", position, mask, register(w, 1))
	}
	write(w, "0xffffffff,&")
	set(w)
}

// MSR never writes the execution state bits (IT, J, T). Without a tracked processor
// mode, the privileged bits (A, I, F, M) are always written.
@(rodata, private = "file")
psr_bits := [Arm_Psr_Field]u32 {
	.Control   = 0x000000df,
	.Extension = 0x00000300,
	.Status    = 0x000f0000,
	.Flags     = 0xf8000000,
}

@(private = "file")
write_status :: proc "contextless" (w: ^Writer) {
	is_saved_one: bool
	fields := rz_arm_cs_msr_psr_fields(w.raw, &is_saved_one)
	mask: u32
	for field in fields {
		mask |= psr_bits[field]
	}
	if is_saved_one || mask == 0 {
		return
	}
	if arm_is_register(w, 1) {
		util.rz_strbuf_appendf(w.output, "%s,0x%x,&", register(w, 1), mask)
	} else if arm_is_immediate(w, 1) {
		util.rz_strbuf_appendf(w.output, "0x%x", get_operand(w, 1).immediate & mask)
	} else {
		return
	}
	util.rz_strbuf_appendf(w.output, ",cpsr,0x%x,&,|,cpsr,=", ~mask)
}

// VMOV between two registers of the same size
@(private = "file")
move_float :: proc "contextless" (w: ^Writer) {
	if w.op_count != 2 || !arm_is_register(w, 0) || !arm_is_register(w, 1) {
		return
	}
	size := size_of_register(arm_register(w, 0))
	is_lane := w.operands[0].vector_index >= 0 || w.operands[1].vector_index >= 0
	if size == size_of_register(arm_register(w, 1)) && size <= 8 && !is_lane {
		write(w, register(w, 1))
		set(w)
	}
}

// Writes the ESIL without the condition, or nothing if there is none for the instruction.
@(private = "file")
write_instruction :: proc "contextless" (w: ^Writer) {
	switch w.id {
	case cs.ARM_INS_CLZ:
		count_leading_zeros(w)
	case cs.ARM_INS_IT:
		write(w, "2,$$,+,pc,=")
	case cs.ARM_INS_BKPT:
		util.rz_strbuf_appendf(w.output, "%u,%u,TRAP", arm_immediate(w, 0), arm_immediate(w, 0))
	case cs.ARM_INS_UDF:
		write_number(w, arm_immediate(w, 0))
		write(w, ",TRAP")
	case cs.ARM_INS_SVC:
		write_number(w, arm_immediate(w, 0))
		write(w, ",$")
	case cs.ARM_INS_HINT:
		write(w, ",")
	case cs.ARM_INS_BL, cs.ARM_INS_BLX, cs.ARM_INS_BX, cs.ARM_INS_BXJ, cs.ARM_INS_B:
		branch(w)
	case cs.ARM_INS_CBZ, cs.ARM_INS_CBNZ:
		write(w, register(w, 0), ",!" if w.id == cs.ARM_INS_CBZ else "", ",?{,")
		write_number(w, arm_immediate(w, 1))
		write(w, ",pc,=,}")
	case cs.ARM_INS_TBB, cs.ARM_INS_TBH:
		table_branch(w)
	case cs.ARM_INS_SADD16:
		add_parts(w, "+", 16)
	case cs.ARM_INS_SADD8:
		add_parts(w, "+", 8)
	case cs.ARM_INS_SSUB16:
		add_parts(w, "-", 16)
	case cs.ARM_INS_SSUB8:
		add_parts(w, "-", 8)
	case cs.ARM_INS_ADDW, cs.ARM_INS_ADD:
		add(w)
	case cs.ARM_INS_ADC:
		add(w, with_carry = true)
	case cs.ARM_INS_SUBW, cs.ARM_INS_SUB:
		add(w, subtracts = true)
	case cs.ARM_INS_SBC:
		add(w, subtracts = true, with_carry = true)
	case cs.ARM_INS_RSB:
		add(w, subtracts = true, is_reversed = true)
	case cs.ARM_INS_RSC:
		add(w, subtracts = true, with_carry = true, is_reversed = true)
	case cs.ARM_INS_CMP:
		compare(w)
	case cs.ARM_INS_CMN:
		compare_negative(w)
	case cs.ARM_INS_TST:
		test_bits(w, "&")
	case cs.ARM_INS_TEQ:
		test_bits(w, "^")
	case cs.ARM_INS_AND:
		bitwise(w, "&")
	case cs.ARM_INS_ORR:
		bitwise(w, "|")
	case cs.ARM_INS_EOR:
		bitwise(w, "^")
	case cs.ARM_INS_BIC:
		bitwise(w, "&", invert = true)
	case cs.ARM_INS_ORN:
		bitwise(w, "|", invert = true)
	case cs.ARM_INS_MVN:
		move(w, invert = true)
	case cs.ARM_INS_MOV, cs.ARM_INS_MOVS, cs.ARM_INS_MOVW:
		move(w)
	case cs.ARM_INS_MOVT:
		util.rz_strbuf_appendf(w.output, "0xffff,%s,&,%u,|", register(w, 0), arm_immediate(w, 1) << 16)
		set(w)
	case cs.ARM_INS_VMOV:
		move_float(w)
	case cs.ARM_INS_LSL:
		shift(w, .Left)
	case cs.ARM_INS_LSR:
		shift(w, .Right)
	case cs.ARM_INS_ASR:
		shift(w, .Arithmetic_Right)
	case cs.ARM_INS_ROR:
		shift(w, .Rotate_Right)
	case cs.ARM_INS_RRX:
		shift(w, .Rotate_Right_Extended)
	case cs.ARM_INS_ADR:
		util.rz_strbuf_appendf(
			w.output,
			"%u,0xfffffffc,%u,$$,+,&,+,0xffffffff,&",
			arm_immediate(w, 1),
			w.pc_offset,
		)
		set(w)
	case cs.ARM_INS_MUL, cs.ARM_INS_MLA, cs.ARM_INS_MLS:
		multiply(w)
	case cs.ARM_INS_SMMLA, cs.ARM_INS_SMMLAR:
		multiply_highest(w)
	case cs.ARM_INS_UMULL:
		low, high := register(w, 0), register(w, 1)
		write(w, "32,", register(w, 2), ",", register(w, 3), ",*,DUP,0xffffffff,&,", low, ",=,>>,", high, ",=")
		if sets_flags(w) {
			write(w, ",31,$s,nf,:=,", low, ",", high, ",|,!,zf,:=")
		}
	case cs.ARM_INS_SXTB:
		extend(w, 8, true)
	case cs.ARM_INS_SXTH:
		extend(w, 16, true)
	case cs.ARM_INS_UXTB:
		extend(w, 8, false)
	case cs.ARM_INS_UXTH:
		extend(w, 16, false)
	case cs.ARM_INS_UBFX:
		position := arm_immediate(w, 2)
		mask := low_bits(arm_immediate(w, 3) & 0xff)
		util.rz_strbuf_appendf(w.output, "%u,%s,%u,%llu,<<,&,>>", position, register(w, 1), position, mask)
		set(w)
	case cs.ARM_INS_BFI, cs.ARM_INS_BFC:
		insert_bitfield(w)
	case cs.ARM_INS_REV, cs.ARM_INS_REV16, cs.ARM_INS_REVSH:
		reverse_bytes(w)
	case cs.ARM_INS_PUSH:
		push(w)
	case cs.ARM_INS_POP:
		pop(w)
	case cs.ARM_INS_STM, cs.ARM_INS_STMDA, cs.ARM_INS_STMDB, cs.ARM_INS_STMIB:
		store_multiple(w)
	case cs.ARM_INS_LDM, cs.ARM_INS_LDMDA, cs.ARM_INS_LDMDB, cs.ARM_INS_LDMIB:
		load_multiple(w)
	case cs.ARM_INS_VSTMIA, cs.ARM_INS_VSTMDB:
		access_multiple_float(w, false, w.id == cs.ARM_INS_VSTMDB)
	case cs.ARM_INS_VLDMIA, cs.ARM_INS_VLDMDB:
		access_multiple_float(w, true, w.id == cs.ARM_INS_VLDMDB)
	case cs.ARM_INS_STR, cs.ARM_INS_STRT:
		store(w, 4)
	case cs.ARM_INS_STRH, cs.ARM_INS_STRHT:
		store(w, 2)
	case cs.ARM_INS_STRB, cs.ARM_INS_STRBT:
		store(w, 1)
	case cs.ARM_INS_STRD:
		store(w, 4, memory = 2)
	case cs.ARM_INS_LDR, cs.ARM_INS_LDRT, cs.ARM_INS_LDREX:
		load(w, 4)
	case cs.ARM_INS_LDRH, cs.ARM_INS_LDRHT, cs.ARM_INS_LDREXH:
		load(w, 2)
	case cs.ARM_INS_LDRB, cs.ARM_INS_LDRBT, cs.ARM_INS_LDREXB:
		load(w, 1)
	case cs.ARM_INS_LDRSH, cs.ARM_INS_LDRSHT:
		load(w, 2, is_signed = true)
	case cs.ARM_INS_LDRSB, cs.ARM_INS_LDRSBT:
		load(w, 1, is_signed = true)
	case cs.ARM_INS_LDRD, cs.ARM_INS_LDREXD:
		load(w, 4, memory = 2)
	case cs.ARM_INS_MSR:
		write_status(w)
	}
}

arm_esil :: proc "contextless" (op: ^Analysis_Op, insn: ^Arm_Instruction, is_thumb: bool) {
	util.rz_strbuf_init(&op.esil)
	w := Writer{insn, &op.esil, is_thumb, 4 if is_thumb else 8}
	// The condition of BKPT does not count.
	condition := arm_condition(insn.cc).esil if insn.id != cs.ARM_INS_BKPT else nil
	if condition != nil {
		write(&w, condition, ",?{,")
	}
	write_instruction(&w)
	if condition != nil {
		write(&w, ",}")
	}
}
