// SPDX-FileCopyrightText: 2021 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

// The constructors of all operations. They take the ownership of the operands,
// but not of names. The operands are not freed if a precondition is violated.
//
// The caller lifts an instruction with some hundred of them, so they are only a
// single allocation, and the helpers are inlined with their constant opcode.
//
// rz_il_op_new_float_from_f80() is in il_opcodes_long_double.c.

@(private = "file")
new_pure :: #force_inline proc "contextless" (code: Pure_Code) -> ^Pure {
	op := (^Pure)(util.calloc(1, size_of(Pure)))
	if op != nil {
		op.code = code
	}
	return op
}

@(private = "file")
unary :: #force_inline proc "contextless" (code: Pure_Code, x: ^Pure, location := #caller_location) -> ^Pure {
	if !util.precondition(x != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.unop.x = x
	}
	return op
}

@(private = "file")
binary :: #force_inline proc "contextless" (code: Pure_Code, x, y: ^Pure, location := #caller_location) -> ^Pure {
	if !util.precondition(x != nil && y != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.binop.x = x
		op.op.binop.y = y
	}
	return op
}

@(private = "file")
static_mode :: #force_inline proc "contextless" (mode: util.Float_Rounding_Mode) -> (rounding: Rounding) {
	rounding.value.static_mode = mode
	return
}

@(private = "file")
dynamic_mode :: #force_inline proc "contextless" (mode: ^Pure) -> (rounding: Rounding) {
	rounding.kind = .Dynamic
	rounding.value.dynamic_mode = mode
	return
}

@(private = "file")
has_mode :: #force_inline proc "contextless" (rounding: Rounding) -> bool {
	return rounding.kind == .Static || rounding.value.dynamic_mode != nil
}

@(private = "file")
unary_rounded :: #force_inline proc "contextless" (
	code: Pure_Code,
	mode: Rounding,
	x: ^Pure,
	location := #caller_location,
) -> ^Pure {
	if !util.precondition(has_mode(mode) && x != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.unop_rounded.rounding = mode
		op.op.unop_rounded.x = x
	}
	return op
}

@(private = "file")
binary_rounded :: #force_inline proc "contextless" (
	code: Pure_Code,
	mode: Rounding,
	x, y: ^Pure,
	location := #caller_location,
) -> ^Pure {
	if !util.precondition(has_mode(mode) && x != nil && y != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.binop_rounded.rounding = mode
		op.op.binop_rounded.x = x
		op.op.binop_rounded.y = y
	}
	return op
}

@(private = "file")
multiply_add :: #force_inline proc "contextless" (
	mode: Rounding,
	x, y, z: ^Pure,
	location := #caller_location,
) -> ^Pure {
	if !util.precondition(has_mode(mode) && x != nil && y != nil && z != nil, location = location) {
		return nil
	}
	op := new_pure(.Fmad)
	if op != nil {
		op.op.fmad.rounding = mode
		op.op.fmad.x = x
		op.op.fmad.y = y
		op.op.fmad.z = z
	}
	return op
}

@(private = "file")
float_to_int :: #force_inline proc "contextless" (
	code: Pure_Code,
	length: u32,
	mode: Rounding,
	x: ^Pure,
	location := #caller_location,
) -> ^Pure {
	if !util.precondition(has_mode(mode) && x != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.fcast_int.length = length
		op.op.fcast_int.rounding = mode
		op.op.fcast_int.x = x
	}
	return op
}

// Creates .Fcast_Float, .Fcast_Sfloat and .Fconvert.
@(private = "file")
to_float :: #force_inline proc "contextless" (
	code: Pure_Code,
	format: util.Float_Format,
	mode: Rounding,
	x: ^Pure,
	location := #caller_location,
) -> ^Pure {
	if !util.precondition(has_mode(mode) && x != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.fcast_float.format = format
		op.op.fcast_float.rounding = mode
		op.op.fcast_float.bits = x
	}
	return op
}

#assert(offset_of(type_of(Pure{}.op.fconvert), rounding) == offset_of(type_of(Pure{}.op.fcast_float), rounding))
#assert(offset_of(type_of(Pure{}.op.fconvert), x) == offset_of(type_of(Pure{}.op.fcast_float), bits))

@(private = "file")
shift :: #force_inline proc "contextless" (
	code: Pure_Code,
	fill_bit, x, y: ^Pure,
	location := #caller_location,
) -> ^Pure {
	if !util.precondition(fill_bit != nil && x != nil && y != nil, location = location) {
		return nil
	}
	op := new_pure(code)
	if op != nil {
		op.op.shift.fill_bit = fill_bit
		op.op.shift.x = x
		op.op.shift.y = y
	}
	return op
}

// 64-bit FNV-1a. The analysis identifies variables by it, so short names must
// not collide, which they do with rz_str_djb2_hash().
@(export)
rz_il_var_name_hash :: proc "c" (name: cstring) -> u64 {
	if !util.precondition(name != nil) {
		return 0
	}
	hash := u64(0xcbf29ce484222325)
	for character := ([^]u8)(name); character[0] != 0; character = character[1:] {
		hash = (hash ~ u64(character[0])) * 0x100000001b3
	}
	return hash
}

// x if the condition is true, else y. One of them can be nil.
@(export)
rz_il_op_new_ite :: proc "c" (condition, x, y: ^Pure) -> ^Pure {
	if !util.precondition(condition != nil && (x != nil || y != nil)) {
		return nil
	}
	op := new_pure(.Ite)
	if op != nil {
		op.op.ite.condition = condition
		op.op.ite.x = x
		op.op.ite.y = y
	}
	return op
}

@(export)
rz_il_op_new_var :: proc "c" (name: cstring, kind: Variable_Kind) -> ^Pure {
	if !util.precondition(name != nil) {
		return nil
	}
	op := new_pure(.Var)
	if op != nil {
		op.op.var.name = name
		op.op.var.hash = rz_il_var_name_hash(name)
		op.op.var.kind = kind
	}
	return op
}

// The result of body, in which the name has the given value.
@(export)
rz_il_op_new_let :: proc "c" (name: cstring, value, body: ^Pure) -> ^Pure {
	if !util.precondition(name != nil && value != nil && body != nil) {
		return nil
	}
	op := new_pure(.Let)
	if op != nil {
		op.op.let.name = name
		op.op.let.hash = rz_il_var_name_hash(name)
		op.op.let.value = value
		op.op.let.body = body
	}
	return op
}

@(export)
rz_il_op_new_b0 :: proc "c" () -> ^Pure {
	return new_pure(.B0)
}

@(export)
rz_il_op_new_b1 :: proc "c" () -> ^Pure {
	return new_pure(.B1)
}

@(export)
rz_il_op_new_bool_inv :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Inv, x)
}

@(export)
rz_il_op_new_bool_and :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.And, x, y)
}

@(export)
rz_il_op_new_bool_or :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Or, x, y)
}

@(export)
rz_il_op_new_bool_xor :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Xor, x, y)
}

@(export)
rz_il_op_new_bitv :: proc "c" (value: ^util.Bit_Vector) -> ^Pure {
	if !util.precondition(value != nil) {
		return nil
	}
	op := new_pure(.Bitv)
	if op != nil {
		op.op.bitv.value = value
	}
	return op
}

@(private = "file")
new_constant :: #force_inline proc "contextless" (value: ^util.Bit_Vector) -> ^Pure {
	if value == nil {
		return nil
	}
	op := rz_il_op_new_bitv(value)
	if op == nil {
		util.rz_bv_free(value)
	}
	return op
}

@(export)
rz_il_op_new_bitv_from_ut64 :: proc "c" (length: u32, number: u64) -> ^Pure {
	return new_constant(util.rz_bv_new_from_ut64(length, number))
}

@(export)
rz_il_op_new_bitv_from_st64 :: proc "c" (length: u32, number: i64) -> ^Pure {
	return new_constant(util.rz_bv_new_from_st64(length, number))
}

@(export)
rz_il_op_new_msb :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Msb, x)
}

@(export)
rz_il_op_new_lsb :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Lsb, x)
}

@(export)
rz_il_op_new_is_zero :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Zero, x)
}

@(export)
rz_il_op_new_non_zero :: proc "c" (x: ^Pure) -> ^Pure {
	if !util.precondition(x != nil) {
		return nil
	}
	return rz_il_op_new_bool_inv(rz_il_op_new_is_zero(x))
}

@(export)
rz_il_op_new_eq :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Eq, x, y)
}

// Unsigned less or equal
@(export)
rz_il_op_new_ule :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Ule, x, y)
}

// Signed less or equal
@(export)
rz_il_op_new_sle :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Sle, x, y)
}

// The comparisons below consist of the ones above, some with copies of the
// operands.

@(private = "file")
is_equal_copy :: #force_inline proc "contextless" (x, y: ^Pure) -> ^Pure {
	return rz_il_op_new_eq(rz_il_op_pure_dup(x), rz_il_op_pure_dup(y))
}

@(export)
rz_il_op_new_ult :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	differs := rz_il_op_new_bool_inv(is_equal_copy(x, y))
	return rz_il_op_new_bool_and(rz_il_op_new_ule(x, y), differs)
}

@(export)
rz_il_op_new_uge :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	equal := is_equal_copy(x, y)
	return rz_il_op_new_bool_or(rz_il_op_new_bool_inv(rz_il_op_new_ule(x, y)), equal)
}

@(export)
rz_il_op_new_ugt :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	return rz_il_op_new_bool_inv(rz_il_op_new_ule(x, y))
}

@(export)
rz_il_op_new_slt :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	differs := rz_il_op_new_bool_inv(is_equal_copy(x, y))
	return rz_il_op_new_bool_and(rz_il_op_new_sle(x, y), differs)
}

@(export)
rz_il_op_new_sge :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	equal := is_equal_copy(x, y)
	return rz_il_op_new_bool_or(rz_il_op_new_bool_inv(rz_il_op_new_sle(x, y)), equal)
}

@(export)
rz_il_op_new_sgt :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	return rz_il_op_new_bool_inv(rz_il_op_new_sle(x, y))
}

// Shorten value to length bits, or extend it with copies of the fill bit.
@(export)
rz_il_op_new_cast :: proc "c" (length: u32, fill, value: ^Pure) -> ^Pure {
	if !util.precondition(length > 0 && value != nil) {
		return nil
	}
	op := new_pure(.Cast)
	if op != nil {
		op.op.cast_.length = length
		op.op.cast_.fill = fill
		op.op.cast_.value = value
	}
	return op
}

@(export)
rz_il_op_new_unsigned :: proc "c" (length: u32, value: ^Pure) -> ^Pure {
	if !util.precondition(length != 0 && value != nil) {
		return nil
	}
	return rz_il_op_new_cast(length, rz_il_op_new_b0(), value)
}

@(export)
rz_il_op_new_signed :: proc "c" (length: u32, value: ^Pure) -> ^Pure {
	if !util.precondition(length != 0 && value != nil) {
		return nil
	}
	return rz_il_op_new_cast(length, rz_il_op_new_msb(rz_il_op_pure_dup(value)), value)
}

// Two's complement
@(export)
rz_il_op_new_neg :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Neg, x)
}

// One's complement
@(export)
rz_il_op_new_log_not :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Lognot, x)
}

@(export)
rz_il_op_new_add :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Add, x, y)
}

@(export)
rz_il_op_new_sub :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Sub, x, y)
}

@(export)
rz_il_op_new_mul :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Mul, x, y)
}

@(export)
rz_il_op_new_div :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Div, x, y)
}

@(export)
rz_il_op_new_sdiv :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Sdiv, x, y)
}

@(export)
rz_il_op_new_mod :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Mod, x, y)
}

@(export)
rz_il_op_new_smod :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Smod, x, y)
}

@(export)
rz_il_op_new_log_and :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Logand, x, y)
}

@(export)
rz_il_op_new_log_or :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Logor, x, y)
}

@(export)
rz_il_op_new_log_xor :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Logxor, x, y)
}

// Shift x by y bits and fill the free ones with fill_bit.
@(export)
rz_il_op_new_shiftl :: proc "c" (fill_bit, x, y: ^Pure) -> ^Pure {
	return shift(.Shiftl, fill_bit, x, y)
}

// Shift x by y bits and fill the free ones with fill_bit.
@(export)
rz_il_op_new_shiftr :: proc "c" (fill_bit, x, y: ^Pure) -> ^Pure {
	return shift(.Shiftr, fill_bit, x, y)
}

@(export)
rz_il_op_new_shiftr_arith :: proc "c" (x, y: ^Pure) -> ^Pure {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	return rz_il_op_new_shiftr(rz_il_op_new_msb(rz_il_op_pure_dup(x)), x, y)
}

@(export)
rz_il_op_new_append :: proc "c" (high, low: ^Pure) -> ^Pure {
	return binary(.Append, high, low)
}

@(export)
rz_il_op_new_load :: proc "c" (memory: Memory_Index, key: ^Pure) -> ^Pure {
	if !util.precondition(key != nil) {
		return nil
	}
	op := new_pure(.Load)
	if op != nil {
		op.op.load.memory = memory
		op.op.load.key = key
	}
	return op
}

@(export)
rz_il_op_new_loadw :: proc "c" (memory: Memory_Index, key: ^Pure, n_bits: u32) -> ^Pure {
	if !util.precondition(key != nil && n_bits != 0) {
		return nil
	}
	op := new_pure(.Loadw)
	if op != nil {
		op.op.loadw.memory = memory
		op.op.loadw.key = key
		op.op.loadw.n_bits = n_bits
	}
	return op
}

@(export)
rz_il_op_new_float :: proc "c" (format: util.Float_Format, bits: ^Pure) -> ^Pure {
	if !util.precondition(bits != nil) {
		return nil
	}
	op := new_pure(.Float)
	if op != nil {
		op.op.float.format = format
		op.op.float.bits = bits
	}
	return op
}

// Takes the ownership of value.
@(export)
rz_il_op_new_float_from_rz_float :: proc "c" (value: ^util.Float) -> ^Pure {
	if !util.precondition(value != nil) {
		return nil
	}
	defer util.rz_float_free(value)
	bits := rz_il_op_new_bitv(value.bits)
	if bits == nil {
		return nil
	}
	value.bits = nil
	op := rz_il_op_new_float(value.format, bits)
	if op == nil {
		rz_il_op_pure_free(bits)
	}
	return op
}

@(export)
rz_il_op_new_float_from_f32 :: proc "c" (number: f32) -> ^Pure {
	value := util.rz_float_new_from_f32(number)
	return rz_il_op_new_float_from_rz_float(value) if value != nil else nil
}

@(export)
rz_il_op_new_float_from_f64 :: proc "c" (number: f64) -> ^Pure {
	value := util.rz_float_new_from_f64(number)
	return rz_il_op_new_float_from_rz_float(value) if value != nil else nil
}

@(export)
rz_il_op_new_fbits :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Fbits, x)
}

@(export)
rz_il_op_new_is_finite :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Finite, x)
}

@(export)
rz_il_op_new_is_nan :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Nan, x)
}

@(export)
rz_il_op_new_is_inf :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Inf, x)
}

@(export)
rz_il_op_new_is_fzero :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Fzero, x)
}

@(export)
rz_il_op_new_is_fneg :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Fneg, x)
}

@(export)
rz_il_op_new_is_fpos :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Is_Fpos, x)
}

@(export)
rz_il_op_new_fneg :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Fneg, x)
}

@(export)
rz_il_op_new_fabs :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Fabs, x)
}

@(export)
rz_il_op_new_fsucc :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Fsucc, x)
}

@(export)
rz_il_op_new_fpred :: proc "c" (x: ^Pure) -> ^Pure {
	return unary(.Fpred, x)
}

@(export)
rz_il_op_new_frequal :: proc "c" (x, y: util.Float_Rounding_Mode) -> ^Pure {
	op := new_pure(.Frequal)
	if op != nil {
		op.op.frequal.x = x
		op.op.frequal.y = y
	}
	return op
}

// Less than, for floats
@(export)
rz_il_op_new_forder :: proc "c" (x, y: ^Pure) -> ^Pure {
	return binary(.Forder, x, y)
}

// Whether the computation of x raised the exception. RzFloatException is the flag of
// one exception, which is a set with one element here.
@(export)
rz_il_op_new_fexcept :: proc "c" (exception: util.Float_Exceptions, x: ^Pure) -> ^Pure {
	if !util.precondition(x != nil) {
		return nil
	}
	op := new_pure(.Fexcept)
	if op != nil {
		op.op.fexcept.exception = exception
		op.op.fexcept.x = x
	}
	return op
}

// The operations below round their result. The mode is a constant, or for
// *_dyn_rmode the value of an expression, which the operation then owns.

@(export)
rz_il_op_new_fcast_int :: proc "c" (length: u32, mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return float_to_int(.Fcast_Int, length, static_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_int_dyn_rmode :: proc "c" (length: u32, mode, x: ^Pure) -> ^Pure {
	return float_to_int(.Fcast_Int, length, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_sint :: proc "c" (length: u32, mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return float_to_int(.Fcast_Sint, length, static_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_sint_dyn_rmode :: proc "c" (length: u32, mode, x: ^Pure) -> ^Pure {
	return float_to_int(.Fcast_Sint, length, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_float :: proc "c" (format: util.Float_Format, mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return to_float(.Fcast_Float, format, static_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_float_dyn_rmode :: proc "c" (format: util.Float_Format, mode, x: ^Pure) -> ^Pure {
	return to_float(.Fcast_Float, format, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_sfloat :: proc "c" (format: util.Float_Format, mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return to_float(.Fcast_Sfloat, format, static_mode(mode), x)
}

@(export)
rz_il_op_new_fcast_sfloat_dyn_rmode :: proc "c" (format: util.Float_Format, mode, x: ^Pure) -> ^Pure {
	return to_float(.Fcast_Sfloat, format, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fconvert :: proc "c" (format: util.Float_Format, mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return to_float(.Fconvert, format, static_mode(mode), x)
}

@(export)
rz_il_op_new_fconvert_dyn_rmode :: proc "c" (format: util.Float_Format, mode, x: ^Pure) -> ^Pure {
	return to_float(.Fconvert, format, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fround :: proc "c" (mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return unary_rounded(.Fround, static_mode(mode), x)
}

@(export)
rz_il_op_new_fround_dyn_rmode :: proc "c" (mode, x: ^Pure) -> ^Pure {
	return unary_rounded(.Fround, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fsqrt :: proc "c" (mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return unary_rounded(.Fsqrt, static_mode(mode), x)
}

@(export)
rz_il_op_new_fsqrt_dyn_rmode :: proc "c" (mode, x: ^Pure) -> ^Pure {
	return unary_rounded(.Fsqrt, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_frsqrt :: proc "c" (mode: util.Float_Rounding_Mode, x: ^Pure) -> ^Pure {
	return unary_rounded(.Frsqrt, static_mode(mode), x)
}

@(export)
rz_il_op_new_frsqrt_dyn_rmode :: proc "c" (mode, x: ^Pure) -> ^Pure {
	return unary_rounded(.Frsqrt, dynamic_mode(mode), x)
}

@(export)
rz_il_op_new_fadd :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fadd, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fadd_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fadd, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_fsub :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fsub, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fsub_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fsub, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_fmul :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fmul, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fmul_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fmul, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_fdiv :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fdiv, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fdiv_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fdiv, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_fmod :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fmod, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fmod_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fmod, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_fhypot :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fhypot, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fhypot_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fhypot, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_fpow :: proc "c" (mode: util.Float_Rounding_Mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fpow, static_mode(mode), x, y)
}

@(export)
rz_il_op_new_fpow_dyn_rmode :: proc "c" (mode, x, y: ^Pure) -> ^Pure {
	return binary_rounded(.Fpow, dynamic_mode(mode), x, y)
}

@(export)
rz_il_op_new_frootn :: proc "c" (mode: util.Float_Rounding_Mode, x, n: ^Pure) -> ^Pure {
	return binary_rounded(.Frootn, static_mode(mode), x, n)
}

@(export)
rz_il_op_new_frootn_dyn_rmode :: proc "c" (mode, x, n: ^Pure) -> ^Pure {
	return binary_rounded(.Frootn, dynamic_mode(mode), x, n)
}

@(export)
rz_il_op_new_fpown :: proc "c" (mode: util.Float_Rounding_Mode, x, n: ^Pure) -> ^Pure {
	return binary_rounded(.Fpown, static_mode(mode), x, n)
}

@(export)
rz_il_op_new_fpown_dyn_rmode :: proc "c" (mode, x, n: ^Pure) -> ^Pure {
	return binary_rounded(.Fpown, dynamic_mode(mode), x, n)
}

@(export)
rz_il_op_new_fcompound :: proc "c" (mode: util.Float_Rounding_Mode, x, n: ^Pure) -> ^Pure {
	return binary_rounded(.Fcompound, static_mode(mode), x, n)
}

@(export)
rz_il_op_new_fcompound_dyn_rmode :: proc "c" (mode, x, n: ^Pure) -> ^Pure {
	return binary_rounded(.Fcompound, dynamic_mode(mode), x, n)
}

@(export)
rz_il_op_new_fmad :: proc "c" (mode: util.Float_Rounding_Mode, x, y, z: ^Pure) -> ^Pure {
	return multiply_add(static_mode(mode), x, y, z)
}

@(export)
rz_il_op_new_fmad_dyn_rmode :: proc "c" (mode, x, y, z: ^Pure) -> ^Pure {
	return multiply_add(dynamic_mode(mode), x, y, z)
}

@(private = "file")
new_effect :: #force_inline proc "contextless" (code: Effect_Code) -> ^Effect {
	op := (^Effect)(util.calloc(1, size_of(Effect)))
	if op != nil {
		op.code = code
	}
	return op
}

@(export)
rz_il_op_new_empty :: proc "c" () -> ^Effect {
	return new_effect(.Empty)
}

@(export)
rz_il_op_new_nop :: proc "c" () -> ^Effect {
	return new_effect(.Nop)
}

@(export)
rz_il_op_new_set :: proc "c" (name: cstring, is_local: c.bool, x: ^Pure) -> ^Effect {
	if !util.precondition(name != nil && x != nil) {
		return nil
	}
	op := new_effect(.Set)
	if op != nil {
		op.op.set.name = name
		op.op.set.hash = rz_il_var_name_hash(name)
		op.op.set.is_local = is_local
		op.op.set.x = x
	}
	return op
}

@(export)
rz_il_op_new_jmp :: proc "c" (destination: ^Pure) -> ^Effect {
	if !util.precondition(destination != nil) {
		return nil
	}
	op := new_effect(.Jmp)
	if op != nil {
		op.op.jmp.destination = destination
	}
	return op
}

@(export)
rz_il_op_new_goto :: proc "c" (label: cstring) -> ^Effect {
	if !util.precondition(label != nil) {
		return nil
	}
	op := new_effect(.Goto)
	if op != nil {
		op.op.goto_.label = label
	}
	return op
}

@(export)
rz_il_op_new_seq :: proc "c" (x, y: ^Effect) -> ^Effect {
	if !util.precondition(x != nil && y != nil) {
		return nil
	}
	op := new_effect(.Seq)
	if op != nil {
		op.op.seq.x = x
		op.op.seq.y = y
	}
	return op
}

// Chain n effects, each of them is an ^Effect. The nesting is in the second
// operand of the sequences, so evaluating them needs no recursion.
@(export)
rz_il_op_new_seqn :: proc "c" (n: u32, #c_vararg args: ..any) -> ^Effect {
	if n == 0 {
		return rz_il_op_new_nop()
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	root: ^Effect
	end := &root
	for i in 1 ..< n {
		sequence := new_effect(.Seq)
		if sequence == nil {
			rz_il_op_effect_free(root)
			for _ in i ..= n {
				rz_il_op_effect_free(intrinsics.c_va_arg(&arguments, ^Effect))
			}
			return nil
		}
		sequence.op.seq.x = intrinsics.c_va_arg(&arguments, ^Effect)
		end^ = sequence
		end = &sequence.op.seq.y
	}
	end^ = intrinsics.c_va_arg(&arguments, ^Effect)
	return root
}

@(export)
rz_il_op_new_blk :: proc "c" (label: cstring, data_effect, control_effect: ^Effect) -> ^Effect {
	if !util.precondition(data_effect != nil && control_effect != nil) {
		return nil
	}
	op := new_effect(.Blk)
	if op != nil {
		op.op.blk.label = label
		op.op.blk.data_effect = data_effect
		op.op.blk.control_effect = control_effect
	}
	return op
}

@(export)
rz_il_op_new_repeat :: proc "c" (condition: ^Pure, data_effect: ^Effect) -> ^Effect {
	if !util.precondition(condition != nil && data_effect != nil) {
		return nil
	}
	op := new_effect(.Repeat)
	if op != nil {
		op.op.repeat.condition = condition
		op.op.repeat.data_effect = data_effect
	}
	return op
}

// One of the effects can be nil, which does nothing.
@(export)
rz_il_op_new_branch :: proc "c" (condition: ^Pure, true_effect, false_effect: ^Effect) -> ^Effect {
	if !util.precondition(condition != nil && (true_effect != nil || false_effect != nil)) {
		return nil
	}
	op := new_effect(.Branch)
	if op != nil {
		op.op.branch.condition = condition
		op.op.branch.true_effect = true_effect if true_effect != nil else rz_il_op_new_nop()
		op.op.branch.false_effect = false_effect if false_effect != nil else rz_il_op_new_nop()
	}
	return op
}

@(private = "file")
store :: #force_inline proc "contextless" (
	code: Effect_Code,
	memory: Memory_Index,
	key, value: ^Pure,
	location := #caller_location,
) -> ^Effect {
	if !util.precondition(key != nil && value != nil, location = location) {
		return nil
	}
	op := new_effect(code)
	if op != nil {
		op.op.store.memory = memory
		op.op.store.key = key
		op.op.store.value = value
	}
	return op
}

@(export)
rz_il_op_new_store :: proc "c" (memory: Memory_Index, key, value: ^Pure) -> ^Effect {
	return store(.Store, memory, key, value)
}

@(export)
rz_il_op_new_storew :: proc "c" (memory: Memory_Index, key, value: ^Pure) -> ^Effect {
	return store(.Storew, memory, key, value)
}
