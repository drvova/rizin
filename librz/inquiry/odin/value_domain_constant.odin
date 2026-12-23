// SPDX-FileCopyrightText: 2026 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2025-2026 Rot127 <rot127@posteo.com>
// SPDX-License-Identifier: LGPL-3.0-only

// The abstract domain of either a single constant value or all values.
package rz_inquiry

import "core:c"
import il "rz:il/odin"
import util "rz:util/odin"

// The contents of Value for this domain.
@(private = "file")
Constant :: struct {
	// Unset for the set of all values. bits is only garbage then.
	is_const: bool,
	bits:     util.Bit_Vector,
}

// The number of bits which a vector stores without heap memory.
@(private = "file")
SMALL_BITS :: 64

@(private = "file")
constant :: #force_inline proc "contextless" (value: ^Value) -> ^Constant {
	return (^Constant)(value)
}

// Hot: every write of a variable and every operand is copied.
@(private = "file")
assign_bits :: #force_inline proc "contextless" (destination, source: ^util.Bit_Vector) {
	if destination.len <= SMALL_BITS && source.len <= SMALL_BITS {
		destination.small = source.small
		destination.len = source.len
		return
	}
	util.rz_bv_cast_inplace(destination, source.len, false)
	util.rz_bv_copy(destination, source)
}

@(private = "file")
new_top :: proc "c" () -> ^Value {
	value := (^Constant)(util.malloc(size_of(Constant)))
	if value == nil {
		return nil
	}
	value^ = {
		bits = {len = SMALL_BITS},
	}
	return (^Value)(value)
}

@(private = "file")
free_value :: proc "c" (value: ^Value) {
	if value == nil {
		return
	}
	// The memory of a large vector is kept when it becomes small.
	if constant(value).bits.large != nil {
		util.rz_bv_fini(&constant(value).bits)
	}
	util.free(value)
}

@(private = "file")
is_top :: proc "c" (value: ^Value) -> c.bool {
	return !constant(value).is_const
}

@(private = "file")
may_be_bool :: proc "c" (value: ^Value, bit: c.bool) -> c.bool {
	return !constant(value).is_const || bit != util.rz_bv_is_zero_vector(&constant(value).bits)
}

@(private = "file")
set_top :: proc "c" (value: ^Value) {
	constant(value).is_const = false
}

@(private = "file")
set_const_bool :: proc "c" (value: ^Value, bit: c.bool) {
	constant(value).is_const = true
	source := util.Bit_Vector {
		small = u64(bit),
		len   = 1,
	}
	assign_bits(&constant(value).bits, &source)
}

@(private = "file")
set_const_bv :: proc "c" (value: ^Value, bits: ^util.Bit_Vector) {
	constant(value).is_const = true
	assign_bits(&constant(value).bits, bits)
}

@(private = "file")
copy_value :: proc "c" (destination, source: ^Value) {
	if !util.precondition(destination != nil && source != nil) {
		return
	}
	constant(destination).is_const = constant(source).is_const
	if constant(source).is_const {
		assign_bits(&constant(destination).bits, &constant(source).bits)
	}
}

@(private = "file")
join :: proc "c" (a, b: ^Value) -> c.bool {
	x := constant(a)
	y := constant(b)
	if !x.is_const || (y.is_const && util.rz_bv_eq(&x.bits, &y.bits)) {
		return false
	}
	x.is_const = false
	return true
}

@(private = "file")
as_string :: proc "c" (value: ^Value, output: ^util.String_Buffer) -> c.bool {
	if !util.precondition(value != nil && output != nil) {
		return false
	}
	if !constant(value).is_const {
		util.rz_strbuf_append(output, TOP)
		return true
	}
	digits := util.rz_bv_as_hex_string(&constant(value).bits, false)
	if digits == nil {
		return false
	}
	util.rz_strbuf_append(output, digits)
	util.free(rawptr(digits))
	return true
}

@(private = "file")
to_concrete_const :: proc "c" (value: ^Value, bits: ^util.Bit_Vector) -> c.bool {
	if !constant(value).is_const {
		return false
	}
	if bits != nil {
		assign_bits(bits, &constant(value).bits)
	}
	return true
}

@(private = "file")
eval_cast :: proc "c" (length: u32, fill, value: ^Value) {
	if !constant(value).is_const || !constant(fill).is_const {
		constant(value).is_const = false
		return
	}
	util.rz_bv_cast_inplace(&constant(value).bits, length, !util.rz_bv_is_zero_vector(&constant(fill).bits))
}

@(private = "file")
eval_shift :: proc "c" (right: c.bool, x, y, fill_bit: ^Value) {
	if !constant(x).is_const || !constant(y).is_const || !constant(fill_bit).is_const {
		// Some more cases could be handled better:
		// - x is either all 1 or all 0: any shift produces the same result
		// - y is 0: the result is x for any fill_bit
		// but it is not clear whether they are worth it in practice.
		constant(x).is_const = false
		return
	}
	distance := u32(util.rz_bv_to_ut64(&constant(y).bits))
	fill := !util.rz_bv_is_zero_vector(&constant(fill_bit).bits)
	if right {
		util.rz_bv_rshift_fill(&constant(x).bits, distance, fill)
	} else {
		util.rz_bv_lshift_fill(&constant(x).bits, distance, fill)
	}
}

@(private = "file")
eval_binop :: proc "c" (code: il.Pure_Code, x, y: ^Value) {
	if !constant(x).is_const || !constant(y).is_const {
		constant(x).is_const = false
		return
	}
	a := &constant(x).bits
	b := &constant(y).bits
	#partial switch code {
	case .Append:
		util.rz_bv_append_inplace(a, b)
	case .Logand, .And:
		util.rz_bv_and_inplace(a, b)
	case .Logor, .Or:
		util.rz_bv_or_inplace(a, b)
	case .Logxor, .Xor:
		util.rz_bv_xor_inplace(a, b)
	case .Add:
		util.rz_bv_add_inplace(a, b, nil)
	case .Sub:
		util.rz_bv_sub_inplace(a, b, nil)
	case .Sle:
		set_const_bool(x, util.rz_bv_sle(a, b))
	case .Ule:
		set_const_bool(x, util.rz_bv_ule(a, b))
	case .Eq:
		set_const_bool(x, util.rz_bv_eq(a, b))
	case .Mul:
		util.rz_bv_mul_inplace(a, b)
	case .Mod:
		util.rz_bv_mod_inplace(a, b)
	case .Div:
		util.rz_bv_div_inplace(a, b)
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"RzAbsInt: Constant - eval_binop: Pure %u is not implemented.\n",
			c.uint(code),
		)
		constant(x).is_const = false
	}
}

@(private = "file")
eval_unop :: proc "c" (code: il.Pure_Code, value: ^Value) {
	if !constant(value).is_const {
		return
	}
	bits := &constant(value).bits
	#partial switch code {
	case .Lognot, .Inv:
		util.rz_bv_complement_1_inplace(bits)
	case .Is_Zero:
		set_const_bool(value, util.rz_bv_is_zero_vector(bits))
	case .Lsb:
		set_const_bool(value, util.rz_bv_lsb(bits))
	case .Msb:
		set_const_bool(value, util.rz_bv_msb(bits))
	case .Neg:
		util.rz_bv_complement_2_inplace(bits)
	case:
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"RzAbsInt: Constant - eval_unop: Pure %u is not implemented.\n",
			c.uint(code),
		)
		constant(value).is_const = false
	}
}

constant_value_domain := Value_Domain {
	name              = "constant",
	new_top           = new_top,
	free              = free_value,
	is_top            = is_top,
	may_be_bool       = may_be_bool,
	set_top           = set_top,
	set_const_bool    = set_const_bool,
	set_const_bv      = set_const_bv,
	to_concrete_const = to_concrete_const,
	copy              = copy_value,
	join              = join,
	as_string         = as_string,
	eval_cast         = eval_cast,
	eval_shift        = eval_shift,
	eval_binop        = eval_binop,
	eval_unop         = eval_unop,
}

// Returns nil for an unknown domain.
@(export)
rz_absint_builtin_value_domain :: proc "c" (domain: Builtin_Value_Domain) -> ^Value_Domain {
	switch domain {
	case .Const:
		return &constant_value_domain
	}
	return nil
}
