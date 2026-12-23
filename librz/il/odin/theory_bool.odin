// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Handlers of the operations on booleans.
package rz_il

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_bool_new :: proc(value: c.bool) -> ^Bool ---
	rz_il_bool_free :: proc(value: ^Bool) ---
	rz_il_bool_and :: proc(a, b: ^Bool) -> ^Bool ---
	rz_il_bool_or :: proc(a, b: ^Bool) -> ^Bool ---
	rz_il_bool_xor :: proc(a, b: ^Bool) -> ^Bool ---
	rz_il_bool_not :: proc(a: ^Bool) -> ^Bool ---
}

handle_bool_false :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bool
	return rz_il_bool_new(false)
}

handle_bool_true :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bool
	return rz_il_bool_new(true)
}

handle_bool_and :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, rz_il_bool_and)
}

handle_bool_or :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, rz_il_bool_or)
}

handle_bool_xor :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, rz_il_bool_xor)
}

@(private = "file")
binary :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (a, b: ^Bool) -> ^Bool,
) -> (
	result: rawptr,
) {
	x := evaluate_bool(vm, op.op.binop.x)
	y := evaluate_bool(vm, op.op.binop.y)
	if x != nil && y != nil {
		result = operation(x, y)
	}
	rz_il_bool_free(x)
	rz_il_bool_free(y)
	type^ = .Bool
	return
}

handle_bool_inv :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bool
	x := evaluate_bool(vm, op.op.unop.x)
	if x == nil {
		return nil
	}
	result := rz_il_bool_not(x)
	rz_il_bool_free(x)
	return result
}
