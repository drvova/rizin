// SPDX-FileCopyrightText: 2014-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The operators of ESIL which only change the stack, registers and the state of
// the VM, and the table of all operators.
package rz_arch

import "core:c"
import "core:math/bits"
import regs "rz:reg/odin"
import util "rz:util/odin"

// Mirrors RZ_ANALYSIS_ESIL_OP_TYPE_*, a set of flags except for CONTROL_FLOW.
@(private = "file")
UNKNOWN :: 0x1
@(private = "file")
CONTROL_FLOW :: 0x2
@(private = "file")
MEM_READ :: 0x4
@(private = "file")
MEM_WRITE :: 0x8
@(private = "file")
REG_WRITE :: 0x10
@(private = "file")
MATH :: 0x20

// Logged if an operand is missing or invalid. Empty if there is no message.
@(private = "file")
Operand_Messages :: struct {
	target, source: cstring,
}

@(rodata, private = "file")
value_messages := [Esil_Operation]Operand_Messages {
	.And         = {"", "esil_and: empty stack\n"},
	.Or          = {"", "esil_xor: empty stack\n"},
	.Xor         = {"", "esil_xor: empty stack\n"},
	.Shift_Left  = {"", "esil_lsl: empty stack\n"},
	.Shift_Right = {"", "esil_lsr: empty stack\n"},
	.Add         = {"esil_add: invalid parameters\n", "esil_add: invalid parameters\n"},
	.Subtract    = {"esil_sub: invalid parameters\n", "esil_sub: invalid parameters\n"},
	.Multiply    = {"esil_mul: empty stack\n", "esil_mul: invalid parameters\n"},
	.Divide      = {"", "esil_div: invalid parameters\n"},
	.Modulo      = {"", "esil_mod: invalid parameters\n"},
}

@(rodata, private = "file")
assignment_messages := [Esil_Operation]Operand_Messages {
	.And         = {"", "esil_andeq: empty stack\n"},
	.Or          = {"", "esil_ordeq: empty stack\n"},
	.Xor         = {"", "esil_xoreq: empty stack\n"},
	.Shift_Left  = {"", "esil_lsleq: empty stack\n"},
	.Shift_Right = {"", "esil_lsreq: empty stack\n"},
	.Add         = {"", "esil_addeq: invalid parameters\n"},
	.Subtract    = {"", "esil_subeq: invalid parameters\n"},
	.Multiply    = {"esil_muleq: empty stack\n", "esil_muleq: invalid parameters\n"},
	.Divide      = {"esil_diveq: empty stack\n", "esil_diveq: invalid parameters\n"},
	.Modulo      = {"esil_modeq: empty stack\n", "esil_modeq: invalid parameters\n"},
}

@(private = "file")
log_operand :: proc "contextless" (esil: ^Esil, message: cstring) {
	if !util.str_is_empty(message) {
		esil_log(esil, message)
	}
}

// Bitwise operators and shifts evaluate their target first, the others last.
@(private = "file")
is_target_first :: #force_inline proc "contextless" (operation: Esil_Operation) -> bool {
	return operation <= .Shift_Right
}

@(private = "file")
Target :: enum {
	Register_Or_Number,
	Register,
}

@(private = "file")
evaluate_operands :: #force_inline proc "contextless" (
	esil: ^Esil,
	operands: Esil_Operands,
	operation: Esil_Operation,
	kind: Target,
	messages: ^Operand_Messages,
) -> (
	target, source: u64,
	ok: bool,
) {
	evaluate_target :: #force_inline proc "contextless" (
		esil: ^Esil,
		text: cstring,
		kind: Target,
		message: cstring,
	) -> (
		number: u64,
		ok: bool,
	) {
		if kind == .Register {
			ok = text != nil && rz_analysis_esil_reg_read(esil, text, &number, nil) != 0
		} else {
			number, ok = esil_operand(esil, text)
		}
		if !ok {
			log_operand(esil, message)
		}
		return
	}
	if is_target_first(operation) {
		target = evaluate_target(esil, operands.target, kind, messages.target) or_return
	}
	source, ok = esil_operand(esil, operands.source)
	if !ok {
		log_operand(esil, messages.source)
		return 0, 0, false
	}
	if !is_target_first(operation) {
		target = evaluate_target(esil, operands.target, kind, messages.target) or_return
	}
	return target, source, true
}

@(private = "file")
log_division_with_address :: proc "contextless" (esil: ^Esil) {
	if esil.config.verbose != 0 {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"0x%08llx esil_mod: Division by zero!\n",
			esil.address,
		)
	}
}

// Pushes the result of an operation on two operands.
@(private = "file")
push_result :: proc "contextless" (esil: ^Esil, operation: Esil_Operation) -> bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target, source := evaluate_operands(
		esil,
		operands,
		operation,
		.Register_Or_Number,
		&value_messages[operation],
	) or_return
	#partial switch operation {
	case .Shift_Left:
		if source > 64 {
			esil_log(esil, "esil_lsl: shift is too big\n")
			return false
		}
	case .Divide, .Modulo:
		if source == 0 {
			if operation == .Divide {
				esil_log(esil, "esil_div: Division by zero!\n")
			} else {
				log_division_with_address(esil)
			}
			esil_divide_by_zero(esil)
			return true
		}
	}
	rz_analysis_esil_pushnum(esil, esil_compute(operation, target, source))
	return true
}

// Stores the result of an operation in the register which is its target, and the
// values for the flags.
@(private = "file")
assign_result :: proc "contextless" (esil: ^Esil, operation: Esil_Operation) -> bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target, source := evaluate_operands(
		esil,
		operands,
		operation,
		.Register,
		&assignment_messages[operation],
	) or_return
	#partial switch operation {
	case .Shift_Left:
		if source > 64 {
			esil_log(esil, "esil_lsleq: shift is too big\n")
			return false
		}
	case .Shift_Right:
		if source > 63 && esil.config.verbose != 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Invalid shift at 0x%08llx\n",
				esil.address,
			)
		}
	case .Divide, .Modulo:
		if source == 0 {
			if operation == .Modulo {
				esil_log(esil, "esil_modeq: Division by zero!\n")
			}
			esil_divide_by_zero(esil)
			return true
		}
	}
	esil.old = target
	esil.cur = esil_compute(operation, target, source)
	esil.lastsz = esil_register_size(esil, operands.target)
	is_written := rz_analysis_esil_reg_write(esil, operands.target, esil.cur) != 0
	#partial switch operation {
	case .Or, .Xor, .Add, .Subtract, .Multiply:
		return is_written
	}
	return true
}

@(private = "file")
value_operator :: proc "contextless" ($OPERATION: Esil_Operation) -> Esil_Op_Callback {
	return proc "c" (esil: ^Esil) -> c.bool {
		return c.bool(push_result(esil, OPERATION))
	}
}

@(private = "file")
assignment_operator :: proc "contextless" ($OPERATION: Esil_Operation) -> Esil_Op_Callback {
	return proc "c" (esil: ^Esil) -> c.bool {
		return c.bool(assign_result(esil, OPERATION))
	}
}

@(private = "file")
divide_signed :: proc "contextless" (esil: ^Esil, is_modulo: bool) -> bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target, source := evaluate_operands(
		esil,
		operands,
		.Modulo if is_modulo else .Divide,
		.Register_Or_Number,
		&value_messages[.Modulo if is_modulo else .Divide],
	) or_return
	dividend, divisor := i64(target), i64(source)
	// The quotient of the last case does not fit.
	if divisor == 0 || dividend == min(i64) && divisor == -1 {
		if is_modulo {
			log_division_with_address(esil)
		} else {
			esil_log(esil, "esil_div: Division by zero!\n")
		}
		esil_divide_by_zero(esil)
		return true
	}
	rz_analysis_esil_pushnum(esil, u64(dividend % divisor if is_modulo else dividend / divisor))
	return true
}

@(private = "file")
signed_divide :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(divide_signed(esil, false))
}

@(private = "file")
signed_modulo :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(divide_signed(esil, true))
}

// Registers of more than 64 bits are only known by their lower half.
@(private = "file")
known_bits :: #force_inline proc "contextless" (size: c.int) -> u64 {
	return u64(size) if size > 0 && size < 64 else 64
}

// The shift must be less than the number of bits, which must not exceed 64.
@(private = "file")
shift_right_arithmetic :: proc "contextless" (value, shift, width: u64) -> u64 {
	is_negative := value >> (width - 1) & 1 != 0
	result := (u64(i64(i32(u32(value)))) if width == 32 else value) >> shift
	if is_negative {
		result |= (1 << shift - 1) << (width - shift)
	}
	return result
}

// >>>>=
@(private = "file")
assign_shift_right_arithmetic :: proc "c" (esil: ^Esil) -> c.bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target, size, is_valid := esil_sized_operand(esil, operands.target)
	if !is_valid {
		return false
	}
	source, ok := esil_operand(esil, operands.source)
	if !ok {
		esil_log(esil, "esil_asr: empty stack\n")
		return false
	}
	width := known_bits(size)
	shift := source % width
	if width == 32 {
		// Hooks and the flags see the result with its sign extended.
		target = u64(i64(i32(target)))
		width = 64
	}
	// Unlike the other assignments, this one does not set the old value.
	esil.cur = shift_right_arithmetic(target, shift, width)
	esil.lastsz = esil_register_size(esil, operands.target)
	rz_analysis_esil_reg_write(esil, operands.target, esil.cur)
	return true
}

// >>>>
@(private = "file")
push_shift_right_arithmetic :: proc "c" (esil: ^Esil) -> c.bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target, size, is_valid := esil_sized_operand(esil, operands.target)
	if !is_valid {
		return false
	}
	shift, ok := esil_operand(esil, operands.source)
	if !ok {
		esil_log(esil, "esil_asr: empty stack\n")
		return false
	}
	width := known_bits(size)
	if shift > width - 1 {
		if esil.config.verbose != 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Invalid asr shift of %lld at 0x%llx\n",
				shift,
				esil.address,
			)
		}
		shift = 30
	}
	if width < 32 && rz_analysis_esil_get_parm_type(esil, operands.target) == ESIL_PARM_NUM {
		// The operands of small architectures are often wider than their registers.
		width = 64
	}
	rz_analysis_esil_pushnum(esil, shift_right_arithmetic(target, min(shift, width - 1), width))
	return true
}

@(private = "file")
push_rotation :: proc "contextless" (esil: ^Esil, is_left: bool) -> bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target, size := esil_sized_operand(esil, operands.target) or_return
	source, ok := esil_operand(esil, operands.source)
	if !ok {
		esil_log(esil, "esil_rol: empty stack\n" if is_left else "esil_ror: empty stack\n")
		return false
	}
	width := known_bits(size)
	shift := source % width
	if is_left && shift != 0 {
		shift = width - shift
	}
	// The bits above the width of a register are not cleared.
	result := target >> shift | target << (width - shift) if shift != 0 else target
	rz_analysis_esil_pushnum(esil, result)
	return true
}

@(private = "file")
rotate_right :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(push_rotation(esil, false))
}

@(private = "file")
rotate_left :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(push_rotation(esil, true))
}

// Extends the sign of a number which has as many bits as the element below it. The
// result is pushed, or assigned to the register from which the number is.
@(export)
rz_analysis_esil_signext :: proc "c" (esil: ^Esil, assign: c.bool) -> c.int {
	name := rz_analysis_esil_pop(esil)
	if name == nil {
		return 0
	}
	defer util.free(rawptr(name))
	number, is_number := esil_operand(esil, name)
	if !is_number {
		esil_log(esil, "esil_of: empty stack\n")
		return 0
	}
	width_text := rz_analysis_esil_pop(esil)
	if width_text == nil {
		return 0
	}
	defer util.free(rawptr(width_text))
	width, is_width := esil_operand(esil, width_text)
	if !is_width {
		esil_log(esil, "esil_of: empty stack\n")
		return 0
	}
	if width < 64 {
		number &= 1 << width - 1
		sign: u64 = 1 << (width - 1) if width != 0 else 0
		number = (number ~ sign) - sign
	}
	if assign {
		return c.int(rz_analysis_esil_reg_write(esil, name, number) != 0)
	}
	return c.int(rz_analysis_esil_pushnum(esil, number))
}

@(private = "file")
push_sign_extended :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_signext(esil, false) != 0
}

@(private = "file")
assign_sign_extended :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_signext(esil, true) != 0
}

// The flags compare the last result, esil.cur, with the value before, esil.old.

@(private = "file")
push_zero_flag :: proc "c" (esil: ^Esil) -> c.bool {
	is_zero := esil.cur & esil_mask(c.int(esil.lastsz) - 1) == 0
	return rz_analysis_esil_pushnum(esil, u64(is_zero))
}

// Pops the number of a bit, which must be a literal.
@(private = "file")
pop_bit :: proc "contextless" (esil: ^Esil) -> (bit: u64, ok: bool) {
	text := rz_analysis_esil_pop(esil)
	if text == nil {
		return 0, false
	}
	defer util.free(rawptr(text))
	if rz_analysis_esil_get_parm_type(esil, text) != ESIL_PARM_NUM {
		return 0, false
	}
	return esil_operand(esil, text)
}

// Whether an addition carried out of a bit, modulo 64.
@(private = "file")
has_carry :: #force_inline proc "contextless" (esil: ^Esil, bit: u64) -> bool {
	mask := esil_mask(c.int(bit & 0x3f))
	return esil.cur & mask < esil.old & mask
}

@(private = "file")
push_carry_flag :: proc "c" (esil: ^Esil) -> c.bool {
	bit, ok := pop_bit(esil)
	return ok && rz_analysis_esil_pushnum(esil, u64(has_carry(esil, bit)))
}

// Whether a subtraction borrowed from a bit, from 1 to 64: there is no bit -1.
@(private = "file")
push_borrow_flag :: proc "c" (esil: ^Esil) -> c.bool {
	bit, ok := pop_bit(esil)
	if !ok {
		return false
	}
	mask := esil_mask(c.int((bit + 0x3f) & 0x3f))
	return rz_analysis_esil_pushnum(esil, u64(esil.old & mask < esil.cur & mask))
}

// Whether the least significant byte has an even number of set bits.
@(private = "file")
push_parity_flag :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_pushnum(esil, u64(bits.count_ones(esil.cur & 0xff) & 1 == 0))
}

// Whether the carries out of a bit and of the one before differ.
@(private = "file")
push_overflow_flag :: proc "c" (esil: ^Esil) -> c.bool {
	bit, ok := pop_bit(esil)
	if !ok {
		return false
	}
	return rz_analysis_esil_pushnum(esil, u64(has_carry(esil, bit) != has_carry(esil, bit + 0x3f)))
}

@(private = "file")
push_sign_flag :: proc "c" (esil: ^Esil) -> c.bool {
	text := rz_analysis_esil_pop(esil)
	if !util.precondition(text != nil) {
		return false
	}
	defer util.free(rawptr(text))
	if rz_analysis_esil_get_parm_type(esil, text) != ESIL_PARM_NUM {
		return false
	}
	bit, _ := esil_operand(esil, text)
	return rz_analysis_esil_pushnum(esil, esil.cur >> bit & 1 if bit < 64 else 0)
}

@(private = "file")
push_delay :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_pushnum(esil, u64(i64(esil.delay)))
}

@(private = "file")
push_jump_target :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_pushnum(esil, esil.jump_target)
}

@(private = "file")
push_jump_target_set :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_pushnum(esil, u64(i64(esil.jump_target_set)))
}

@(private = "file")
push_register_bytes :: proc "c" (esil: ^Esil) -> c.bool {
	if !util.precondition(esil.panalysis != nil) {
		return false
	}
	return rz_analysis_esil_pushnum(esil, u64(i64(esil_analysis(esil).bits >> 3)))
}

@(private = "file")
push_address :: proc "c" (esil: ^Esil) -> c.bool {
	return rz_analysis_esil_pushnum(esil, esil.address)
}

// :=, which does not change the values for the flags.
@(private = "file")
assign_weak :: proc "c" (esil: ^Esil) -> c.bool {
	if !util.precondition(esil.panalysis != nil) {
		return false
	}
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	if operands.target == nil ||
	   operands.source == nil ||
	   rz_analysis_esil_get_parm_type(esil, operands.target) != ESIL_PARM_REG {
		return false
	}
	source, ok := esil_operand(esil, operands.source)
	if !ok {
		return false
	}
	rz_analysis_esil_reg_write(esil, operands.target, source)
	return true
}

// A packed register of 128 bits, e.g. xmm0. Its halves are registers too, with an `l`
// and an `h` behind the name. They carry its value, because the callbacks and the
// trace only know values of 64 bits.
@(private = "file")
is_packed_register :: proc "contextless" (esil: ^Esil, name: cstring) -> bool {
	item := regs.rz_reg_get(esil_analysis(esil).reg, name, -1)
	return item != nil && item.packed_size > 0 && item.size == 128
}

@(private = "file")
half_name :: proc "contextless" (buffer: ^[32]c.char, name: cstring, half: cstring) -> cstring {
	util.snprintf(raw_data(buffer[:]), len(buffer), "%s%s", name, half)
	return cstring(raw_data(buffer[:]))
}

// The 128 bit value whose last element was popped from the stack. It is either a
// register, or a pair of numbers with the upper half on the top, as `[16]` pushes
// it. A register which is not packed and a number without another element below are
// zero extended.
esil_packed_operand :: proc "contextless" (esil: ^Esil, top: cstring) -> (low, high: u64, ok: bool) {
	if is_packed_register(esil, top) {
		buffer: [32]c.char
		if rz_analysis_esil_reg_read(esil, half_name(&buffer, top, "l"), &low, nil) == 0 {
			return
		}
		ok = rz_analysis_esil_reg_read(esil, half_name(&buffer, top, "h"), &high, nil) != 0
		return
	}
	low = esil_operand(esil, top) or_return
	if rz_analysis_esil_get_parm_type(esil, top) == ESIL_PARM_REG || esil.stackptr < 1 {
		return low, 0, true
	}
	high = low
	low = esil_pop_operand(esil) or_return
	return low, high, true
}

@(private = "file")
assign_packed :: proc "contextless" (esil: ^Esil, name, source: cstring) -> bool {
	low, high := esil_packed_operand(esil, source) or_return
	buffer: [32]c.char
	return(
		rz_analysis_esil_reg_write(esil, half_name(&buffer, name, "l"), low) != 0 &&
		rz_analysis_esil_reg_write(esil, half_name(&buffer, name, "h"), high) != 0 
	)
}

@(private = "file")
assign :: proc "c" (esil: ^Esil) -> c.bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	if operands.source == nil || operands.target == nil {
		if esil.config.verbose != 0 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Warn,
				nil,
				"Missing elements in the esil stack for '=' at 0x%08llx\n",
				esil.address,
			)
		}
		return false
	}
	if is_packed_register(esil, operands.target) {
		return c.bool(assign_packed(esil, operands.target, operands.source))
	}
	old: u64
	if rz_analysis_esil_reg_read_nocallback(esil, operands.target, &old, nil) == 0 {
		esil_log(esil, "esil_eq: invalid parameters\n")
		return false
	}
	source, ok := esil_operand(esil, operands.source)
	if !ok {
		esil_log(esil, "esil_eq: invalid src\n")
		return false
	}
	is_written := rz_analysis_esil_reg_write(esil, operands.target, source) != 0
	esil.cur = source
	esil.old = old
	esil.lastsz = esil_register_size(esil, operands.target)
	return c.bool(is_written)
}

@(private = "file")
negate :: proc "c" (esil: ^Esil) -> c.bool {
	text := rz_analysis_esil_pop(esil)
	if text == nil {
		esil_log(esil, "esil_neg: empty stack\n")
		return false
	}
	defer util.free(rawptr(text))
	number, ok := esil_operand(esil, text)
	if !ok {
		number, ok = esil_register_or_number(esil, text)
	}
	if !ok {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"0x%08llx esil_neg: unknown reg %s\n",
			esil.address,
			text,
		)
		return false
	}
	rz_analysis_esil_pushnum(esil, u64(number == 0))
	return true
}

@(private = "file")
assign_negated :: proc "c" (esil: ^Esil) -> c.bool {
	name := rz_analysis_esil_pop(esil)
	defer util.free(rawptr(name))
	number: u64
	if name == nil || rz_analysis_esil_reg_read(esil, name, &number, nil) == 0 {
		esil_log(esil, "esil_negeq: empty stack\n")
		return false
	}
	rz_analysis_esil_reg_write(esil, name, u64(number == 0))
	return true
}

@(private = "file")
push_next :: proc "contextless" (esil: ^Esil, step: u64, message: cstring) -> bool {
	number, ok := esil_pop_operand(esil)
	if !ok {
		esil_log(esil, message)
		return false
	}
	return bool(rz_analysis_esil_pushnum(esil, number + step))
}

@(private = "file")
increment :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(push_next(esil, 1, "esil_inc: invalid parameters\n"))
}

@(private = "file")
decrement :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(push_next(esil, max(u64), "esil_dec: invalid parameters\n"))
}

@(private = "file")
assign_next :: proc "contextless" (esil: ^Esil, step: u64, message: cstring) -> bool {
	name := rz_analysis_esil_pop(esil)
	defer util.free(rawptr(name))
	number: u64
	ok := name != nil && rz_analysis_esil_get_parm_type(esil, name) == ESIL_PARM_REG
	if ok {
		number, ok = esil_operand(esil, name)
	}
	if !ok {
		esil_log(esil, message)
		return false
	}
	esil.old = number
	esil.cur = number + step
	rz_analysis_esil_reg_write(esil, name, esil.cur)
	esil.lastsz = esil_register_size(esil, name)
	return true
}

@(private = "file")
assign_incremented :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(assign_next(esil, 1, "esil_inceq: invalid parameters\n"))
}

@(private = "file")
assign_decremented :: proc "c" (esil: ^Esil) -> c.bool {
	return c.bool(assign_next(esil, max(u64), "esil_deceq: invalid parameters\n"))
}

// Evaluates the operands of a comparison and sets the values for the flags. The
// size is the one of the target, of the source or 64 bits, whichever of them is a
// register first.
@(private = "file")
compare_operands :: proc "contextless" (esil: ^Esil) -> (target, source: u64, ok: bool) {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	target = esil_operand(esil, operands.target) or_return
	source = esil_operand(esil, operands.source) or_return
	esil.old = target
	esil.cur = target - source
	reg := esil_analysis(esil).reg
	item := regs.rz_reg_get(reg, operands.target, -1)
	if item == nil {
		item = regs.rz_reg_get(reg, operands.source, -1)
	}
	esil.lastsz = u8(item.size) if item != nil else 64
	return target, source, true
}

@(private = "file")
compare :: proc "c" (esil: ^Esil) -> c.bool {
	_, _, ok := compare_operands(esil)
	return c.bool(ok)
}

// These push the result of a signed comparison. Unsigned ones need the flags.
@(private = "file")
Relation :: enum {
	Less,
	Greater,
	Less_Equal,
	Greater_Equal,
}

@(private = "file")
is_signed_greater :: proc "contextless" (a, b: u64, size: u8) -> bool {
	switch size {
	case 1:
		return a & 1 > b & 1
	case 8:
		return i8(a) > i8(b)
	case 16:
		return i16(a) > i16(b)
	case 32:
		return i32(a) > i32(b)
	}
	return i64(a) > i64(b)
}

// The equality compares all bits, also those above the size.
@(private = "file")
push_comparison :: proc "contextless" (esil: ^Esil, relation: Relation) -> bool {
	target, source := compare_operands(esil) or_return
	is_greater := is_signed_greater(target, source, esil.lastsz)
	result: bool
	switch relation {
	case .Less:
		result = target != source && !is_greater
	case .Greater:
		result = is_greater
	case .Less_Equal:
		result = !is_greater
	case .Greater_Equal:
		result = target == source || is_greater
	}
	rz_analysis_esil_pushnum(esil, u64(result))
	return true
}

@(private = "file")
comparison_operator :: proc "contextless" ($RELATION: Relation) -> Esil_Op_Callback {
	return proc "c" (esil: ^Esil) -> c.bool {
		return c.bool(push_comparison(esil, RELATION))
	}
}

// ?{ skips the block if the number is 0. It is also called for nested blocks in a
// block which is skipped.
@(private = "file")
begin_block :: proc "c" (esil: ^Esil) -> c.bool {
	if esil.skip != 0 {
		esil.skip += 1
		return true
	}
	condition, ok := esil_pop_operand(esil)
	if ok && condition == 0 {
		esil.skip += 1
	}
	return c.bool(ok)
}

// The interpreter handles the end of a block.
@(private = "file")
do_nothing :: proc "c" (esil: ^Esil) -> c.bool {
	return true
}

@(private = "file")
fire_trap :: proc "c" (esil: ^Esil) -> c.bool {
	trap, has_trap := esil_pop_register_or_number(esil)
	code: u64
	has_code := false
	if has_trap {
		code, has_code = esil_pop_register_or_number(esil)
	}
	if !has_code {
		esil_log(esil, "esil_trap: missing parameters in stack\n")
		return false
	}
	esil.trap = c.int(trap)
	esil.trap_code = u32(code)
	return rz_analysis_esil_call_cmd(
		esil,
		esil.config.cmd_trap,
		u64(i64(c.int(trap))),
		u64(i64(c.int(code))),
	)
}

@(private = "file")
set_bits :: proc "c" (esil: ^Esil) -> c.bool {
	number, ok := esil_pop_register_or_number(esil)
	if !ok {
		esil_log(esil, "esil_bits: missing parameters in stack\n")
		return false
	}
	analysis := esil_analysis(esil)
	if analysis != nil && analysis.coreb.setab != nil {
		analysis.coreb.setab(analysis.coreb.core, nil, c.int(number))
	}
	return true
}

@(private = "file")
fire_interrupt :: proc "c" (esil: ^Esil) -> c.bool {
	number, ok := esil_pop_register_or_number(esil)
	return ok && rz_analysis_esil_fire_interrupt(esil, u32(number)) != 0
}

@(private = "file")
stop :: proc "c" (esil: ^Esil) -> c.bool {
	esil.parse_stop = 1
	return true
}

@(private = "file")
stop_unimplemented :: proc "c" (esil: ^Esil) -> c.bool {
	esil.parse_stop = 2
	return true
}

@(private = "file")
clear_stack :: proc "c" (esil: ^Esil) -> c.bool {
	rz_analysis_esil_stack_free(esil)
	return true
}

@(private = "file")
go_to :: proc "c" (esil: ^Esil) -> c.bool {
	word, ok := esil_pop_operand(esil)
	if ok {
		esil.parse_goto = c.int(word)
	}
	return true
}

// Goes to a word unless the counter, which was pushed first, is at most 1.
@(private = "file")
repeat :: proc "c" (esil: ^Esil) -> c.bool {
	operands := esil_pop_operands(esil)
	defer esil_free_operands(operands)
	count, has_count := esil_operand(esil, operands.source)
	if !has_count {
		return true
	}
	word, has_word := esil_operand(esil, operands.target)
	if has_word && count > 1 {
		esil.parse_goto = c.int(word)
		rz_analysis_esil_pushnum(esil, count - 1)
	}
	return true
}

@(private = "file")
drop_last :: proc "c" (esil: ^Esil) -> c.bool {
	util.free(rawptr(rz_analysis_esil_pop(esil)))
	return true
}

@(private = "file")
has_elements :: proc "c" (esil: ^Esil) -> c.bool {
	return esil.stackptr >= 1
}

// Replaces a register by its value.
@(private = "file")
evaluate_last :: proc "c" (esil: ^Esil) -> c.bool {
	number, ok := esil_pop_operand(esil)
	return ok && rz_analysis_esil_pushnum(esil, number)
}

@(private = "file")
duplicate_last :: proc "c" (esil: ^Esil) -> c.bool {
	if esil.stack == nil || esil.stackptr < 1 {
		return false
	}
	return rz_analysis_esil_push(esil, esil.stack[esil.stackptr - 1])
}

@(private = "file")
swap_last :: proc "c" (esil: ^Esil) -> c.bool {
	if esil.stack == nil || esil.stackptr < 2 {
		return false
	}
	last := esil.stack[esil.stackptr - 2:][:2]
	if last[0] == nil || last[1] == nil {
		return false
	}
	last[0], last[1] = last[1], last[0]
	return true
}

@(private = "file")
set_jump_target :: proc "c" (esil: ^Esil) -> c.bool {
	number, ok := esil_pop_operand(esil)
	if !ok {
		esil_log(esil, "esil_set_jump_target: empty stack\n")
		return false
	}
	esil.jump_target = number
	esil.jump_target_set = 1
	return true
}

@(private = "file")
set_jump_target_set :: proc "c" (esil: ^Esil) -> c.bool {
	number, ok := esil_pop_operand(esil)
	if !ok {
		esil_log(esil, "esil_set_jump_target_set: empty stack\n")
		return false
	}
	esil.jump_target_set = c.int(number)
	return true
}

@(private = "file")
set_delay_slot :: proc "c" (esil: ^Esil) -> c.bool {
	number, ok := esil_pop_operand(esil)
	if !ok {
		esil_log(esil, "esil_set_delay_slot: empty stack\n")
		return false
	}
	esil.delay = c.int(number)
	return true
}

// Returns the name of a trap, which is one of the TRAP_* constants.
@(export)
rz_analysis_esil_trapstr :: proc "c" (type: c.int) -> cstring {
	switch type {
	case TRAP_READ_ERR:
		return "read-err"
	case TRAP_WRITE_ERR:
		return "write-err"
	case TRAP_BREAKPOINT:
		return "breakpoint"
	case TRAP_UNHANDLED:
		return "unhandled"
	case TRAP_DIVBYZERO:
		return "divbyzero"
	case TRAP_INVALID:
		return "invalid"
	case TRAP_UNALIGNED:
		return "unaligned"
	case TRAP_TODO:
		return "todo"
	}
	return "unknown"
}

// The names of an operator on memory: for the bits of the analysis, 1, 2, 4 and 8
// bytes.
@(private = "file")
define_memory_operator :: proc "contextless" (
	esil: ^Esil,
	names: [5]cstring,
	$OPERATOR: Esil_Memory_Operator,
	operands: u32,
) {
	callbacks := [5]Esil_Op_Callback {
		esil_memory_operator(OPERATOR, 0),
		esil_memory_operator(OPERATOR, 8),
		esil_memory_operator(OPERATOR, 16),
		esil_memory_operator(OPERATOR, 32),
		esil_memory_operator(OPERATOR, 64),
	}
	for callback, i in callbacks {
		rz_analysis_esil_set_op(esil, names[i], callback, 0, operands, MATH | MEM_READ | MEM_WRITE)
	}
}

// The order is the one of the C version, which an iteration over esil.ops shows.
esil_define_operators :: proc "contextless" (esil: ^Esil) {
	define :: rz_analysis_esil_set_op

	define(esil, "$", fire_interrupt, 0, 1, UNKNOWN)
	define(esil, "$z", push_zero_flag, 1, 0, UNKNOWN)
	define(esil, "$c", push_carry_flag, 1, 1, UNKNOWN)
	define(esil, "$b", push_borrow_flag, 1, 1, UNKNOWN)
	define(esil, "$p", push_parity_flag, 1, 0, UNKNOWN)
	define(esil, "$s", push_sign_flag, 1, 1, UNKNOWN)
	define(esil, "$o", push_overflow_flag, 1, 1, UNKNOWN)
	define(esil, "$ds", push_delay, 1, 0, UNKNOWN)
	define(esil, "$jt", push_jump_target, 1, 0, UNKNOWN)
	define(esil, "$js", push_jump_target_set, 1, 0, UNKNOWN)
	define(esil, "$r", push_register_bytes, 1, 0, UNKNOWN)
	define(esil, "$$", push_address, 1, 0, UNKNOWN)
	define(esil, "~", push_sign_extended, 1, 2, MATH)
	define(esil, "~=", assign_sign_extended, 0, 2, MATH)
	define(esil, "==", compare, 0, 2, MATH)
	define(esil, "<", comparison_operator(.Less), 1, 2, MATH)
	define(esil, ">", comparison_operator(.Greater), 1, 2, MATH)
	define(esil, "<=", comparison_operator(.Less_Equal), 1, 2, MATH)
	define(esil, ">=", comparison_operator(.Greater_Equal), 1, 2, MATH)
	define(esil, "?{", begin_block, 0, 1, CONTROL_FLOW)
	define(esil, "<<", value_operator(.Shift_Left), 1, 2, MATH)
	define(esil, "<<=", assignment_operator(.Shift_Left), 0, 2, MATH | REG_WRITE)
	define(esil, ">>", value_operator(.Shift_Right), 1, 2, MATH)
	define(esil, ">>=", assignment_operator(.Shift_Right), 0, 2, MATH | REG_WRITE)
	define(esil, ">>>>", push_shift_right_arithmetic, 1, 2, MATH)
	define(esil, ">>>>=", assign_shift_right_arithmetic, 0, 2, MATH | REG_WRITE)
	define(esil, ">>>", rotate_right, 1, 2, MATH)
	define(esil, "<<<", rotate_left, 1, 2, MATH)
	define(esil, "&", value_operator(.And), 1, 2, MATH)
	define(esil, "&=", assignment_operator(.And), 0, 2, MATH | REG_WRITE)
	define(esil, "}", do_nothing, 0, 0, CONTROL_FLOW)
	define(esil, "}{", do_nothing, 0, 0, CONTROL_FLOW)
	define(esil, "|", value_operator(.Or), 1, 2, MATH)
	define(esil, "|=", assignment_operator(.Or), 0, 2, MATH | REG_WRITE)
	define(esil, "!", negate, 1, 1, MATH)
	define(esil, "!=", assign_negated, 0, 1, MATH | REG_WRITE)
	define(esil, "=", assign, 0, 2, REG_WRITE)
	define(esil, ":=", assign_weak, 0, 2, REG_WRITE)
	define(esil, "*", value_operator(.Multiply), 1, 2, MATH)
	define(esil, "*=", assignment_operator(.Multiply), 0, 2, MATH | REG_WRITE)
	define(esil, "^", value_operator(.Xor), 1, 2, MATH)
	define(esil, "^=", assignment_operator(.Xor), 0, 2, MATH | REG_WRITE)
	define(esil, "+", value_operator(.Add), 1, 2, MATH)
	define(esil, "+=", assignment_operator(.Add), 0, 2, MATH | REG_WRITE)
	define(esil, "++", increment, 1, 1, MATH)
	define(esil, "++=", assign_incremented, 0, 1, MATH | REG_WRITE)
	define(esil, "-", value_operator(.Subtract), 1, 2, MATH)
	define(esil, "-=", assignment_operator(.Subtract), 0, 2, MATH | REG_WRITE)
	define(esil, "--", decrement, 1, 1, MATH)
	define(esil, "--=", assign_decremented, 0, 1, MATH | REG_WRITE)
	define(esil, "/", value_operator(.Divide), 1, 2, MATH)
	define(esil, "~/", signed_divide, 1, 2, MATH)
	define(esil, "/=", assignment_operator(.Divide), 0, 2, MATH | REG_WRITE)
	define(esil, "%", value_operator(.Modulo), 1, 2, MATH)
	define(esil, "~%", signed_modulo, 1, 2, MATH)
	define(esil, "%=", assignment_operator(.Modulo), 0, 2, MATH | REG_WRITE)
	define(esil, "=[]", esil_poke_operator(0), 0, 2, MEM_WRITE)
	define(esil, "=[1]", esil_poke_operator(8), 0, 2, MEM_WRITE)
	define(esil, "=[2]", esil_poke_operator(16), 0, 2, MEM_WRITE)
	define(esil, "=[3]", esil_poke_operator(24), 0, 2, MEM_WRITE)
	define(esil, "=[4]", esil_poke_operator(32), 0, 2, MEM_WRITE)
	define(esil, "=[8]", esil_poke_operator(64), 0, 2, MEM_WRITE)
	define(esil, "=[16]", esil_poke_operator(128), 0, 2, MEM_WRITE)
	define_memory_operator(esil, {"|=[]", "|=[1]", "|=[2]", "|=[4]", "|=[8]"}, .Or, 2)
	define_memory_operator(esil, {"^=[]", "^=[1]", "^=[2]", "^=[4]", "^=[8]"}, .Xor, 2)
	define_memory_operator(esil, {"&=[]", "&=[1]", "&=[2]", "&=[4]", "&=[8]"}, .And, 2)
	define_memory_operator(esil, {"+=[]", "+=[1]", "+=[2]", "+=[4]", "+=[8]"}, .Add, 2)
	define_memory_operator(esil, {"-=[]", "-=[1]", "-=[2]", "-=[4]", "-=[8]"}, .Subtract, 2)
	define_memory_operator(esil, {"%=[]", "%=[1]", "%=[2]", "%=[4]", "%=[8]"}, .Modulo, 2)
	define_memory_operator(esil, {"/=[]", "/=[1]", "/=[2]", "/=[4]", "/=[8]"}, .Divide, 2)
	define_memory_operator(esil, {"*=[]", "*=[1]", "*=[2]", "*=[4]", "*=[8]"}, .Multiply, 2)
	define_memory_operator(esil, {"++=[]", "++=[1]", "++=[2]", "++=[4]", "++=[8]"}, .Increment, 1)
	define_memory_operator(esil, {"--=[]", "--=[1]", "--=[2]", "--=[4]", "--=[8]"}, .Decrement, 1)
	define_memory_operator(esil, {"<<=[]", "<<=[1]", "<<=[2]", "<<=[4]", "<<=[8]"}, .Shift_Left, 2)
	define_memory_operator(esil, {">>=[]", ">>=[1]", ">>=[2]", ">>=[4]", ">>=[8]"}, .Shift_Right, 2)
	define(esil, "[]", esil_peek_operator(0), 1, 1, MEM_READ)
	define(esil, "[*]", esil_peek_registers, 0, 0, MEM_READ)
	define(esil, "=[*]", esil_poke_registers, 0, 0, MEM_WRITE)
	define(esil, "[1]", esil_peek_operator(8), 1, 1, MEM_READ)
	define(esil, "[2]", esil_peek_operator(16), 1, 1, MEM_READ)
	define(esil, "[3]", esil_peek_operator(24), 1, 1, MEM_READ)
	define(esil, "[4]", esil_peek_operator(32), 1, 1, MEM_READ)
	define(esil, "[8]", esil_peek_operator(64), 1, 1, MEM_READ)
	define(esil, "[16]", esil_peek_operator(128), 1, 1, MEM_READ)
	define(esil, "STACK", has_elements, 0, 0, UNKNOWN)
	define(esil, "REPEAT", repeat, 0, 2, CONTROL_FLOW)
	define(esil, "POP", drop_last, 0, 1, UNKNOWN)
	define(esil, "TODO", stop_unimplemented, 0, 0, UNKNOWN)
	define(esil, "GOTO", go_to, 0, 1, CONTROL_FLOW)
	define(esil, "BREAK", stop, 0, 0, CONTROL_FLOW)
	define(esil, "CLEAR", clear_stack, 0, 0, UNKNOWN)
	define(esil, "DUP", duplicate_last, 1, 0, UNKNOWN)
	define(esil, "NUM", evaluate_last, 1, 1, UNKNOWN)
	define(esil, "SWAP", swap_last, 2, 2, UNKNOWN)
	define(esil, "TRAP", fire_trap, 0, 0, UNKNOWN)
	define(esil, "BITS", set_bits, 1, 0, UNKNOWN)
	define(esil, "SETJT", set_jump_target, 0, 1, UNKNOWN)
	define(esil, "SETJTS", set_jump_target_set, 0, 1, UNKNOWN)
	define(esil, "SETD", set_delay_slot, 0, 1, UNKNOWN)
}
