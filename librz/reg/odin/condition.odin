// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_reg

import "core:c"
import util "rz:util/odin"

// Mirrors the RZ_REG_COND_* macros. The unsigned conditions are the ones of
// architectures which set carry if a subtraction does not borrow, like ARM.
Condition :: enum c.int {
	Equal,
	Not_Equal,
	Carry,
	Negative,
	Overflow,
	Higher,
	Higher_Equal,
	Lower,
	Lower_Equal,
	Greater_Equal,
	Greater,
	Less,
	Less_Equal,
}

@(private = "file", rodata)
condition_names := [Condition]cstring {
	.Equal         = "eq",
	.Not_Equal     = "ne",
	.Carry         = "cf",
	.Negative      = "neg",
	.Overflow      = "of",
	.Higher        = "hi",
	.Higher_Equal  = "he",
	.Lower         = "lo",
	.Lower_Equal   = "loe",
	.Greater_Equal = "ge",
	.Greater       = "gt",
	.Less          = "lt",
	.Less_Equal    = "le",
}

// Returns the register which the profile marks with this flag.
@(export)
rz_reg_cond_get :: proc "c" (reg: ^Reg, flag: cstring) -> ^Item {
	if !util.precondition(reg != nil && flag != nil) {
		return nil
	}
	node := first_node(reg.sets[Register_Type.Gpr].regs)
	for item in next_value(&node, ^Item) {
		if item.flags != nil && util.strcmp(flag, item.flags) == 0 {
			return item
		}
	}
	return nil
}

@(export)
rz_reg_cond_get_value :: proc "c" (reg: ^Reg, flag: cstring) -> c.int {
	item := rz_reg_cond_get(reg, flag)
	// Only the lowest 32 bits count.
	return 1 if item != nil && u32(rz_reg_get_value(reg, item)) != 0 else 0
}

@(export)
rz_reg_cond_set :: proc "c" (reg: ^Reg, flag: cstring, value: c.bool) -> c.bool {
	item := rz_reg_cond_get(reg, flag)
	if item == nil {
		return false
	}
	rz_reg_set_value(reg, item, u64(value))
	return true
}

@(export)
rz_reg_cond_to_string :: proc "c" (condition: c.int) -> cstring {
	if condition < 0 || condition >= len(Condition) {
		return nil
	}
	return condition_names[Condition(condition)]
}

@(export)
rz_reg_cond_from_string :: proc "c" (name: cstring) -> c.int {
	for condition_name, condition in condition_names {
		if util.strcmp(condition_name, name) == 0 {
			return c.int(condition)
		}
	}
	return -1
}

// Returns whether the flags fulfill the condition. The first parameter is unused.
@(export)
rz_reg_cond_bits :: proc "c" (reg: ^Reg, type: c.int, flags: ^Flags) -> c.int {
	result: c.bool
	switch Condition(type) {
	case .Equal:
		result = flags.zero
	case .Not_Equal:
		result = !flags.zero
	case .Carry:
		result = flags.carry
	case .Negative:
		result = flags.sign
	case .Overflow:
		result = flags.overflow
	case .Higher:
		result = !flags.zero && flags.carry
	case .Higher_Equal:
		result = flags.zero || flags.carry
	case .Lower:
		result = !flags.zero && !flags.carry
	case .Lower_Equal:
		result = flags.zero || !flags.carry
	case .Greater_Equal:
		result = flags.sign == flags.overflow
	case .Greater:
		result = !flags.zero && flags.sign == flags.overflow
	case .Less:
		result = flags.sign != flags.overflow
	case .Less_Equal:
		result = flags.zero || flags.sign != flags.overflow
	}
	return c.int(result)
}

// Changes the flags so that they fulfill the condition or, if value is false,
// do not. Returns false for an unknown condition.
@(export)
rz_reg_cond_bits_set :: proc "c" (reg: ^Reg, type: c.int, flags: ^Flags, value: c.bool) -> c.bool {
	switch Condition(type) {
	case .Equal:
		flags.zero = value
	case .Not_Equal:
		flags.zero = !value
	case .Carry:
		flags.carry = value
	case .Negative:
		flags.sign = value
	case .Overflow:
		flags.overflow = value
	case .Higher:
		flags.zero = !value
		flags.carry = value
	case .Higher_Equal:
		flags.zero = value
		if !value {
			flags.carry = false
		}
	case .Lower:
		flags.zero = false
		flags.carry = !value
	case .Lower_Equal:
		flags.zero = value
		flags.carry = !value
	case .Greater_Equal:
		flags.sign = true
		flags.overflow = value
	case .Greater:
		flags.sign = value
		flags.zero = !value
		flags.overflow = value
	case .Less:
		flags.sign = true
		flags.overflow = !value
	case .Less_Equal:
		flags.sign = !value
		flags.zero = value
		flags.overflow = !value
	case:
		return false
	}
	return true
}

@(export)
rz_reg_cond :: proc "c" (reg: ^Reg, type: c.int) -> c.int {
	flags: Flags
	// rz_reg_cond_retrieve() does not keep the address.
	pointer := (^Flags)(rawptr(&flags))
	rz_reg_cond_retrieve(reg, pointer)
	return rz_reg_cond_bits(reg, type, pointer)
}

// Reads the flags from the registers. The result is flags or, if that is nil,
// a new structure which the caller frees.
@(export)
rz_reg_cond_retrieve :: proc "c" (reg: ^Reg, flags: ^Flags) -> ^Flags {
	flags := flags
	if flags == nil {
		flags = (^Flags)(util.calloc(1, size_of(Flags)))
		if flags == nil {
			return nil
		}
	}
	flags.sign = rz_reg_cond_get_value(reg, "sign") != 0
	flags.zero = rz_reg_cond_get_value(reg, "zero") != 0
	flags.carry = rz_reg_cond_get_value(reg, "carry") != 0
	flags.overflow = rz_reg_cond_get_value(reg, "overflow") != 0
	flags.parity = rz_reg_cond_get_value(reg, "parity") != 0
	return flags
}

@(export)
rz_reg_cond_apply :: proc "c" (reg: ^Reg, flags: ^Flags) {
	if !util.precondition(reg != nil && flags != nil) {
		return
	}
	rz_reg_cond_set(reg, "sign", flags.sign)
	rz_reg_cond_set(reg, "zero", flags.zero)
	rz_reg_cond_set(reg, "carry", flags.carry)
	rz_reg_cond_set(reg, "overflow", flags.overflow)
	rz_reg_cond_set(reg, "parity", flags.parity)
}
