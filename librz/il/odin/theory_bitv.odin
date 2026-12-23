// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Handlers of the operations on bit vectors. The operands belong to the handler,
// which reuses the first one for the result where it can.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_bool_new :: proc(value: c.bool) -> ^Bool ---
	rz_il_bool_free :: proc(value: ^Bool) ---
}

handle_bitv :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bit_Vector
	return util.rz_bv_dup(op.op.bitv.value)
}

@(private = "file")
predicate :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (bv: ^util.Bit_Vector) -> c.bool,
) -> rawptr {
	type^ = .Bool
	bv := evaluate_bits(vm, op.op.unop.x)
	if bv == nil {
		return nil
	}
	result := rz_il_bool_new(operation(bv))
	util.rz_bv_free(bv)
	return result
}

handle_msb :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, util.rz_bv_msb)
}

handle_lsb :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, util.rz_bv_lsb)
}

handle_is_zero :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, util.rz_bv_is_zero_vector)
}

@(private = "file")
unary :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (bv: ^util.Bit_Vector) -> c.bool,
) -> rawptr {
	type^ = .Bit_Vector
	bv := evaluate_bits(vm, op.op.unop.x)
	if bv != nil && !operation(bv) {
		util.rz_bv_free(bv)
		return nil
	}
	return bv
}

handle_neg :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return unary(vm, op, type, util.rz_bv_complement_2_inplace)
}

handle_logical_not :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return unary(vm, op, type, util.rz_bv_complement_1_inplace)
}

// Evaluate both operands. If one of them fails, the other one is freed.
@(private = "file")
evaluate_operands :: #force_inline proc "contextless" (
	vm: ^Vm,
	x_op, y_op: ^Pure,
) -> (
	x, y: ^util.Bit_Vector,
	ok: bool,
) {
	x = evaluate_bits(vm, x_op)
	y = evaluate_bits(vm, y_op)
	if x == nil || y == nil {
		util.rz_bv_free(x)
		util.rz_bv_free(y)
		return nil, nil, false
	}
	return x, y, true
}

@(private = "file")
comparison :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (x, y: ^util.Bit_Vector) -> c.bool,
) -> rawptr {
	type^ = .Bool
	x, y, ok := evaluate_operands(vm, op.op.binop.x, op.op.binop.y)
	if !ok {
		return nil
	}
	result := rz_il_bool_new(operation(x, y))
	util.rz_bv_free(x)
	util.rz_bv_free(y)
	return result
}

handle_eq :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return comparison(vm, op, type, util.rz_bv_eq)
}

handle_sle :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return comparison(vm, op, type, util.rz_bv_sle)
}

handle_ule :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return comparison(vm, op, type, util.rz_bv_ule)
}

// The operation stores its result in x and can change y.
@(private = "file")
binary_inplace :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool,
) -> rawptr {
	type^ = .Bit_Vector
	x, y, ok := evaluate_operands(vm, op.op.binop.x, op.op.binop.y)
	if !ok {
		return nil
	}
	success := operation(x, y)
	util.rz_bv_free(y)
	if !success {
		util.rz_bv_free(x)
		return nil
	}
	return x
}

handle_add :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return util.rz_bv_add_inplace(x, y, nil)
		})
}

handle_sub :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return x.len == y.len && util.rz_bv_sub_inplace(x, y, nil)
		})
}

handle_mul :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return x.len == y.len && util.rz_bv_mul_inplace(x, y)
		})
}

handle_mod :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return x.len == y.len && util.rz_bv_mod_inplace(x, y)
		})
}

handle_logical_and :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return util.rz_bv_and_inplace(x, y)
		})
}

handle_logical_or :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return util.rz_bv_or_inplace(x, y)
		})
}

handle_logical_xor :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary_inplace(vm, op, type, proc "contextless" (x, y: ^util.Bit_Vector) -> c.bool {
			return util.rz_bv_xor_inplace(x, y)
		})
}

// Dividing by zero gives a vector of ones and records an exception.
handle_div :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bit_Vector
	x, y, ok := evaluate_operands(vm, op.op.binop.x, op.op.binop.y)
	if !ok {
		return nil
	}
	if util.rz_bv_is_zero_vector(y) {
		util.rz_bv_set_all(y, true)
		util.rz_bv_free(x)
		rz_il_vm_event_add(vm, rz_il_event_exception_new({.Div_Zero}))
		return y
	}
	success := x.len == y.len && util.rz_bv_div_inplace(x, y)
	util.rz_bv_free(y)
	if !success {
		util.rz_bv_free(x)
		return nil
	}
	return x
}

// The operation returns a new vector.
@(private = "file")
signed_division :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (x, y: ^util.Bit_Vector) -> ^util.Bit_Vector,
) -> (
	result: rawptr,
) {
	type^ = .Bit_Vector
	x, y, ok := evaluate_operands(vm, op.op.binop.x, op.op.binop.y)
	if !ok {
		return nil
	}
	if x.len == y.len {
		result = operation(x, y)
	}
	util.rz_bv_free(x)
	util.rz_bv_free(y)
	return
}

handle_sdiv :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return signed_division(vm, op, type, util.rz_bv_sdiv)
}

handle_smod :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return signed_division(vm, op, type, util.rz_bv_smod)
}

// Get the number of bits to shift by, max(u32) if it is any larger number. No
// vector is longer, so shifting by that many bits leaves nothing but fill bits.
@(private = "file")
shift_distance :: #force_inline proc "contextless" (distance: ^util.Bit_Vector) -> u32 {
	if distance.len <= util.BV_SMALL_BITS {
		return u32(min(distance.small, u64(max(u32))))
	}
	if distance.len - util.rz_bv_clz(distance) > 32 {
		return max(u32)
	}
	return util.rz_bv_to_ut32(distance)
}

@(private = "file")
shift :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (bv: ^util.Bit_Vector, distance: u32, fill: c.bool) -> c.bool,
) -> rawptr {
	type^ = .Bit_Vector
	args := &op.op.shift
	bv := evaluate_bits(vm, args.x)
	distance := evaluate_bits(vm, args.y)
	fill_bit := evaluate_bool(vm, args.fill_bit)
	ok := bv != nil && distance != nil && fill_bit != nil
	if ok {
		operation(bv, shift_distance(distance), fill_bit.b)
	}
	util.rz_bv_free(distance)
	rz_il_bool_free(fill_bit)
	if !ok {
		util.rz_bv_free(bv)
		return nil
	}
	return bv
}

handle_shiftl :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return shift(vm, op, type, util.rz_bv_lshift_fill)
}

handle_shiftr :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return shift(vm, op, type, util.rz_bv_rshift_fill)
}

handle_append :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bit_Vector
	high, low, ok := evaluate_operands(vm, op.op.append.high, op.op.append.low)
	if !ok {
		return nil
	}
	if low.len + high.len <= util.BV_SMALL_BITS {
		util.rz_bv_append_inplace(low, high)
		util.rz_bv_free(high)
		return low
	}
	result := util.rz_bv_append(low, high)
	util.rz_bv_free(low)
	util.rz_bv_free(high)
	return result
}

// The value is not evaluated if the fill bit fails.
handle_cast :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.cast_
	fill := evaluate_bool(vm, args.fill)
	if fill == nil {
		return nil
	}
	fill_bit := fill.b
	rz_il_bool_free(fill)
	bv := evaluate_bits(vm, args.value)
	if bv == nil {
		return nil
	}
	type^ = .Bit_Vector
	if args.length != 0 && args.length <= util.BV_SMALL_BITS && bv.len <= util.BV_SMALL_BITS {
		util.rz_bv_cast_inplace(bv, args.length, fill_bit)
		return bv
	}
	result := util.rz_bv_new(args.length)
	if result != nil {
		util.rz_bv_set_all(result, fill_bit)
		util.rz_bv_copy_nbits(result, 0, bv, 0, min(bv.len, result.len))
	}
	util.rz_bv_free(bv)
	return result
}
