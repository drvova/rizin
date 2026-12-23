// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021 deroad <wargio@libero.it>
// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "core:c"
import util "rz:util/odin"

// Create a value without data.
@(export)
rz_il_value_new :: proc "c" (type: Pure_Type) -> ^Value {
	value := (^Value)(util.calloc(1, size_of(Value)))
	if value != nil {
		value.type = type
	}
	return value
}

// The new value owns the data, which is freed on failure.
@(export)
rz_il_value_new_bitv :: proc "c" (bv: ^util.Bit_Vector) -> ^Value {
	if !util.precondition(bv != nil) {
		return nil
	}
	value := rz_il_value_new(.Bit_Vector)
	if value == nil {
		util.rz_bv_free(bv)
		return nil
	}
	value.data.bv = bv
	return value
}

@(export)
rz_il_value_new_bool :: proc "c" (b: ^Bool) -> ^Value {
	if !util.precondition(b != nil) {
		return nil
	}
	value := rz_il_value_new(.Bool)
	if value == nil {
		rz_il_bool_free(b)
		return nil
	}
	value.data.b = b
	return value
}

@(export)
rz_il_value_new_float :: proc "c" (f: ^util.Float) -> ^Value {
	if !util.precondition(f != nil) {
		return nil
	}
	value := rz_il_value_new(.Float)
	if value == nil {
		util.rz_float_free(f)
		return nil
	}
	value.data.f = f
	return value
}

// Create a value of the given sort which is all zeroes or false.
@(export)
rz_il_value_new_zero_of :: proc "c" (sort: Sort) -> ^Value {
	switch sort.type {
	case .Bool:
		b := rz_il_bool_new(false)
		return rz_il_value_new_bool(b) if b != nil else nil
	case .Bit_Vector:
		bv := util.rz_bv_new(sort.props.bv.length)
		return rz_il_value_new_bitv(bv) if bv != nil else nil
	case .Float:
		f := util.rz_float_new_zero(sort.props.f.format, false)
		return rz_il_value_new_float(f) if f != nil else nil
	}
	return rz_il_value_new(sort.type)
}

@(export)
rz_il_value_dup :: proc "c" (value: ^Value) -> ^Value {
	if !util.precondition(value != nil) {
		return nil
	}
	switch value.type {
	case .Bool:
		b := rz_il_bool_new(value.data.b.b)
		return rz_il_value_new_bool(b) if b != nil else nil
	case .Bit_Vector:
		bv := util.rz_bv_dup(value.data.bv)
		return rz_il_value_new_bitv(bv) if bv != nil else nil
	case .Float:
		f := util.rz_float_dup(value.data.f)
		return rz_il_value_new_float(f) if f != nil else nil
	}
	util.warn_if_reached()
	return nil
}

@(export)
rz_il_value_free :: proc "c" (value: ^Value) {
	if value == nil {
		return
	}
	switch value.type {
	case .Bool:
		rz_il_bool_free(value.data.b)
	case .Bit_Vector:
		util.rz_bv_free(value.data.bv)
	case .Float:
		util.rz_float_free(value.data.f)
	}
	util.free(value)
}

@(export)
rz_il_value_get_sort :: proc "c" (value: ^Value) -> Sort {
	switch value.type {
	case .Bool:
	case .Bit_Vector:
		return sort_bv(util.rz_bv_len(value.data.bv))
	case .Float:
		return sort_float(value.data.f.format)
	}
	return {type = value.type}
}

// Returns a copy of the bits of the value, which is a single one for a bool.
@(export)
rz_il_value_to_bv :: proc "c" (value: ^Value) -> ^util.Bit_Vector {
	if !util.precondition(value != nil) {
		return nil
	}
	switch value.type {
	case .Bool:
		return util.rz_bv_new_from_ut64(1, u64(value.data.b.b))
	case .Bit_Vector:
		return util.rz_bv_dup(value.data.bv)
	case .Float:
		return util.rz_bv_dup(value.data.f.bits)
	}
	util.warn_if_reached()
	return nil
}

@(export)
rz_il_value_eq :: proc "c" (a, b: ^Value) -> c.bool {
	if !util.precondition(a != nil && b != nil) {
		return false
	}
	if a.type != b.type {
		return false
	}
	switch a.type {
	case .Bool:
		return a.data.b.b == b.data.b.b
	case .Bit_Vector:
		return util.rz_bv_eq(a.data.bv, b.data.bv)
	case .Float:
		return util.rz_float_is_equal(a.data.f, b.data.f)
	}
	util.warn_if_reached()
	return false
}
