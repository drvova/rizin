// SPDX-FileCopyrightText: 2023 heersin <teablearcher@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Handlers of the operations on floats. An operation with a rounding mode
// resolves it before it evaluates its operands, and it stops at the first operand
// that fails.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_il_bool_new :: proc(value: c.bool) -> ^Bool ---
	rz_il_float_new :: proc(format: util.Float_Format, bv: ^util.Bit_Vector) -> ^util.Float ---
	rz_il_op_pure_code_stringify :: proc(code: Pure_Code) -> cstring ---
}

handle_float :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Float
	bits := evaluate_bits(vm, op.op.float.bits)
	if bits == nil {
		return nil
	}
	result := rz_il_float_new(op.op.float.format, bits)
	util.rz_bv_free(bits)
	return result
}

handle_fbits :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	f := evaluate_float(vm, op.op.unop.x)
	if f == nil {
		return nil
	}
	result := util.rz_bv_dup(f.bits)
	util.rz_float_free(f)
	type^ = .Bit_Vector
	return result
}

@(private = "file")
predicate :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "contextless" (f: ^util.Float) -> c.bool,
) -> rawptr {
	f := evaluate_float(vm, op.op.unop.x)
	if f == nil {
		return nil
	}
	result := rz_il_bool_new(operation(f))
	util.rz_float_free(f)
	type^ = .Bool
	return result
}

handle_is_finite :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, proc "contextless" (f: ^util.Float) -> c.bool {
			return !util.rz_float_is_inf(f) && !util.rz_float_is_nan(f)
		})
}

handle_is_nan :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, proc "contextless" (f: ^util.Float) -> c.bool {
			return util.rz_float_is_nan(f)
		})
}

handle_is_inf :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, proc "contextless" (f: ^util.Float) -> c.bool {
			return util.rz_float_is_inf(f)
		})
}

handle_is_fzero :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, proc "contextless" (f: ^util.Float) -> c.bool {
			return util.rz_float_is_zero(f)
		})
}

handle_is_fneg :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, proc "contextless" (f: ^util.Float) -> c.bool {
			return util.rz_float_is_negative(f)
		})
}

handle_is_fpos :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return predicate(vm, op, type, proc "contextless" (f: ^util.Float) -> c.bool {
			return !util.rz_float_is_negative(f)
		})
}

@(private = "file")
unary :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (f: ^util.Float) -> ^util.Float,
) -> rawptr {
	f := evaluate_float(vm, op.op.unop.x)
	if f == nil {
		return nil
	}
	result := operation(f)
	util.rz_float_free(f)
	type^ = .Float
	return result
}

handle_fneg :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return unary(vm, op, type, util.rz_float_neg)
}

handle_fabs :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return unary(vm, op, type, util.rz_float_abs)
}

handle_fsucc :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return unary(vm, op, type, util.rz_float_succ)
}

handle_fpred :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return unary(vm, op, type, util.rz_float_pred)
}

@(private = "file")
valid_mode :: proc "contextless" (value: u64, code: Pure_Code) -> util.Float_Rounding_Mode {
	if value < u64(util.Float_Rounding_Mode.Unknown) {
		return util.Float_Rounding_Mode(value)
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Warn,
		nil,
		"IL: %s got an invalid rounding-mode value 0x%llx; falling back to RNE\n",
		rz_il_op_pure_code_stringify(code),
		c.ulonglong(value),
	)
	return .Nearest_Even
}

@(private = "file")
resolve_mode :: proc "contextless" (
	vm: ^Vm,
	code: Pure_Code,
	rounding: ^Rounding,
) -> (
	mode: util.Float_Rounding_Mode,
	ok: bool,
) {
	switch rounding.kind {
	case .Static:
		// The enum is unsigned in C, its value must not be sign-extended.
		return valid_mode(u64(u32(rounding.value.static_mode)), code), true
	case .Dynamic:
		if rounding.value.dynamic_mode == nil {
			util.warn_if_reached()
			return {}, false
		}
		value := evaluate_bits(vm, rounding.value.dynamic_mode)
		if value == nil {
			return {}, false
		}
		defer util.rz_bv_free(value)
		if value.len != 32 {
			util.rz_log(
				#procedure,
				#file,
				#line,
				.Error,
				nil,
				"IL: rounding-mode operand of %s must be 32 bits, got %u\n",
				rz_il_op_pure_code_stringify(code),
				value.len,
			)
			return {}, false
		}
		return valid_mode(value.small, code), true
	}
	util.warn_if_reached()
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Error,
		nil,
		"IL: %s has an invalid rounding-mode argument kind %u\n",
		rz_il_op_pure_code_stringify(code),
		u32(rounding.kind),
	)
	return {}, false
}

@(private = "file")
cast_to_integer :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (f: ^util.Float, length: u32, mode: util.Float_Rounding_Mode) -> ^util.Bit_Vector,
) -> rawptr {
	args := &op.op.fcast_int
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	f := evaluate_float(vm, args.x)
	if f == nil {
		return nil
	}
	result := operation(f, args.length, mode)
	util.rz_float_free(f)
	type^ = .Bit_Vector
	return result
}

handle_fcast_int :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return cast_to_integer(vm, op, type, util.rz_float_cast_int)
}

handle_fcast_sint :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return cast_to_integer(vm, op, type, util.rz_float_cast_sint)
}

@(private = "file")
cast_from_integer :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (
		bv: ^util.Bit_Vector,
		format: util.Float_Format,
		mode: util.Float_Rounding_Mode,
	) -> ^util.Float,
) -> rawptr {
	args := &op.op.fcast_float
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	bits := evaluate_bits(vm, args.bits)
	if bits == nil {
		return nil
	}
	result := operation(bits, args.format, mode)
	util.rz_bv_free(bits)
	type^ = .Float
	return result
}

handle_fcast_float :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return cast_from_integer(vm, op, type, util.rz_float_cast_float)
}

handle_fcast_sfloat :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return cast_from_integer(vm, op, type, util.rz_float_cast_sfloat)
}

handle_fconvert :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.fconvert
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	f := evaluate_float(vm, args.x)
	if f == nil {
		return nil
	}
	result := util.rz_float_convert(f, args.format, mode)
	util.rz_float_free(f)
	type^ = .Float
	return result
}

handle_frequal :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	type^ = .Bool
	return rz_il_bool_new(op.op.frequal.x == op.op.frequal.y)
}

// Unlike the other operations, this one always evaluates both operands.
handle_forder :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> (result: rawptr) {
	x := evaluate_float(vm, op.op.binop.x)
	y := evaluate_float(vm, op.op.binop.y)
	if x != nil && y != nil {
		result = rz_il_bool_new(util.rz_float_cmp(x, y) == -1)
	}
	util.rz_float_free(x)
	util.rz_float_free(y)
	type^ = .Bool
	return
}

// The operations of the IL are pure, so the results for binary80 must not depend
// on the precision which the thread of the caller has set for SoftFloat. Returns
// the precision to restore, .Unknown if it does not need to be changed.
@(private = "file")
begin_full_precision :: #force_inline proc "contextless" (needed: bool) -> (saved: util.Float_Precision, ok: bool) {
	if !needed {
		return .Unknown, true
	}
	saved = util.rz_float_ext80_get_rounding_precision()
	if saved == .Unknown || !util.rz_float_ext80_set_rounding_precision(.Binary80) {
		util.warn_if_reached()
		return .Unknown, false
	}
	return saved, true
}

@(private = "file")
end_full_precision :: #force_inline proc "contextless" (saved: util.Float_Precision) {
	if saved != .Unknown {
		vm_warn_unless(bool(util.rz_float_ext80_set_rounding_precision(saved)))
	}
}

// Rounding does not depend on the precision of SoftFloat.
handle_fround :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.unop_rounded
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	f := evaluate_float(vm, args.x)
	if f == nil {
		return nil
	}
	result := util.rz_float_round_to_integral(f, mode)
	if result != nil {
		result.exception |= f.exception
	}
	util.rz_float_free(f)
	type^ = .Float
	return result
}

handle_fsqrt :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.unop_rounded
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	f := evaluate_float(vm, args.x)
	if f == nil {
		return nil
	}
	result: ^util.Float
	if saved, ready := begin_full_precision(f.format == .Binary80); ready {
		result = util.rz_float_sqrt(f, mode)
		end_full_precision(saved)
	}
	if result != nil {
		result.exception |= f.exception
	}
	util.rz_float_free(f)
	type^ = .Float
	return result
}

@(private = "file")
binary :: #force_inline proc "contextless" (
	vm: ^Vm,
	op: ^Pure,
	type: ^Pure_Type,
	operation: proc "c" (x, y: ^util.Float, mode: util.Float_Rounding_Mode) -> ^util.Float,
) -> rawptr {
	args := &op.op.binop_rounded
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	x := evaluate_float(vm, args.x)
	if x == nil {
		return nil
	}
	y := evaluate_float(vm, args.y)
	if y == nil {
		util.rz_float_free(x)
		return nil
	}
	result: ^util.Float
	if x.format == y.format {
		if saved, ready := begin_full_precision(x.format == .Binary80); ready {
			result = operation(x, y, mode)
			end_full_precision(saved)
		}
	}
	if result != nil {
		result.exception |= x.exception | y.exception
	}
	util.rz_float_free(x)
	util.rz_float_free(y)
	type^ = .Float
	return result
}

handle_fadd :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, util.rz_float_add)
}

handle_fsub :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, util.rz_float_sub)
}

handle_fmul :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, util.rz_float_mul)
}

handle_fdiv :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, util.rz_float_div)
}

handle_fmod :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	return binary(vm, op, type, util.rz_float_mod)
}

handle_fmad :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	args := &op.op.fmad
	mode, ok := resolve_mode(vm, op.code, &args.rounding)
	if !ok {
		return nil
	}
	x := evaluate_float(vm, args.x)
	if x == nil {
		return nil
	}
	defer util.rz_float_free(x)
	y := evaluate_float(vm, args.y)
	if y == nil {
		return nil
	}
	defer util.rz_float_free(y)
	z := evaluate_float(vm, args.z)
	if z == nil {
		return nil
	}
	defer util.rz_float_free(z)

	result: ^util.Float
	if x.format == y.format && y.format == z.format {
		if saved, ready := begin_full_precision(x.format == .Binary80); ready {
			result = util.rz_float_fma(x, y, z, mode)
			end_full_precision(saved)
		}
	}
	if result != nil {
		result.exception |= x.exception | y.exception | z.exception
	}
	type^ = .Float
	return result
}

// Check whether the evaluation of the operand raised the exception, and record
// it as an event of the VM then.
handle_fexcept :: proc "c" (vm: ^Vm, op: ^Pure, type: ^Pure_Type) -> rawptr {
	f := evaluate_float(vm, op.op.fexcept.x)
	if f == nil {
		return nil
	}
	exception: Exceptions
	// The operand has the value of the C constant, which is a flag.
	flag := transmute(util.Float_Exceptions)op.op.fexcept.exception
	switch flag {
	case {.Division_By_Zero}:
		exception = {.Fp_Div_Zero}
	case {.Overflow}:
		exception = {.Fp_Overflow}
	case {.Underflow}:
		exception = {.Fp_Underflow}
	case {.Inexact}:
		exception = {.Fp_Inexact}
	case {.Invalid_Operation}:
		exception = {.Fp_Invalid_Op}
	}
	raised := exception != {} && f.exception & flag != {}
	util.rz_float_free(f)
	if raised {
		rz_il_vm_event_add(vm, rz_il_event_exception_new(exception))
	}
	type^ = .Bool
	return rz_il_bool_new(c.bool(raised))
}
