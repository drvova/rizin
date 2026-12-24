// SPDX-FileCopyrightText: 2014-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2021 condret <condr3t@protonmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// What the operators of ESIL have in common: their operands and the arithmetic on
// them. The order in which operands are evaluated matters, because hooks see each
// access to a register.
package rz_arch

import "core:c"
import regs "rz:reg/odin"
import util "rz:util/odin"

Esil_Operation :: enum {
	And,
	Or,
	Xor,
	Shift_Left,
	Shift_Right,
	Add,
	Subtract,
	Multiply,
	Divide,
	Modulo,
}

// The two last elements of the stack, nil if there are fewer: the target was
// pushed after the source. Both are owned.
Esil_Operands :: struct {
	target: cstring,
	source: cstring,
}

esil_pop_operands :: #force_inline proc "contextless" (esil: ^Esil) -> (operands: Esil_Operands) {
	operands.target = rz_analysis_esil_pop(esil)
	operands.source = rz_analysis_esil_pop(esil)
	return
}

esil_free_operands :: #force_inline proc "contextless" (operands: Esil_Operands) {
	util.free(rawptr(operands.target))
	util.free(rawptr(operands.source))
}

// Evaluates an operand, which can be nil.
esil_operand :: #force_inline proc "contextless" (esil: ^Esil, text: cstring) -> (number: u64, ok: bool) {
	if text == nil {
		return 0, false
	}
	ok = rz_analysis_esil_get_parm(esil, text, &number) != 0
	return
}

// Same as esil_operand(), but also returns the number of its bits.
esil_sized_operand :: #force_inline proc "contextless" (
	esil: ^Esil,
	text: cstring,
) -> (
	number: u64,
	size: c.int,
	ok: bool,
) {
	if text == nil {
		return 0, 0, false
	}
	ok = rz_analysis_esil_get_parm_size(esil, text, &number, &size) != 0
	return
}

// Pops an operand and evaluates it.
esil_pop_operand :: proc "contextless" (esil: ^Esil) -> (number: u64, ok: bool) {
	text := rz_analysis_esil_pop(esil)
	if text == nil {
		return 0, false
	}
	defer util.free(rawptr(text))
	return esil_operand(esil, text)
}

// Pops a register or everything which starts with a digit.
esil_pop_register_or_number :: proc "contextless" (esil: ^Esil) -> (number: u64, ok: bool) {
	text := rz_analysis_esil_pop(esil)
	if text == nil {
		return 0, false
	}
	defer util.free(rawptr(text))
	return esil_register_or_number(esil, text)
}

esil_register_size :: proc "contextless" (esil: ^Esil, name: cstring) -> u8 {
	analysis := esil_analysis(esil)
	if !util.precondition(analysis != nil && analysis.reg != nil && name != nil) {
		return 0
	}
	item := regs.rz_reg_get(analysis.reg, name, -1)
	return u8(item.size) if item != nil else 0
}

esil_divide_by_zero :: proc "contextless" (esil: ^Esil) {
	esil.trap = TRAP_DIVBYZERO
	esil.trap_code = 0
}

// The divisor must not be 0. A right shift is clamped to 63 bits, a left shift by
// more bits gives 0.
esil_compute :: #force_inline proc "contextless" (operation: Esil_Operation, target, source: u64) -> u64 {
	switch operation {
	case .And:
		return target & source
	case .Or:
		return target | source
	case .Xor:
		return target ~ source
	case .Shift_Left:
		return target << source if source < 64 else 0
	case .Shift_Right:
		return target >> min(source, 63)
	case .Add:
		return target + source
	case .Subtract:
		return target - source
	case .Multiply:
		return target * source
	case .Divide:
		return target / source
	case .Modulo:
		return target % source
	}
	return 0
}
