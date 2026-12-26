// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

// The RzIL of the VFP and Advanced SIMD of the 32 bit ARM: arithmetic,
// comparisons and conversions.
//
// Of the FPSCR the instructions of the VFP use the rounding mode. FZ, FZ16, DN
// and AHP are taken as clear, and the exceptions are not recorded. Advanced SIMD
// has the "Standard FPSCR value": it rounds to nearest, gives the default NaN
// and flushes denormal numbers to zero.
package rz_arch

import cs "rz:arch/odin/capstone"
import il "rz:il/odin"
import util "rz:util/odin"

@(private = "file")
FPSCR_N :: 1 << 31
@(private = "file")
FPSCR_Z :: 1 << 30
@(private = "file")
FPSCR_C :: 1 << 29
@(private = "file")
FPSCR_V :: 1 << 28

// Floating-point formats, which are known by their size

@(private = "file")
format_of :: proc "contextless" (bits: u32) -> util.Float_Format {
	switch bits {
	case 16:
		return .Binary16
	case 32:
		return .Binary32
	}
	return .Binary64
}

@(private = "file")
mantissa_bits :: proc "contextless" (bits: u32) -> u32 {
	switch bits {
	case 16:
		return 10
	case 32:
		return 23
	}
	return 52
}

@(private = "file")
sign_bit :: proc "contextless" (bits: u32) -> u64 {
	return 1 << (bits - 1)
}

// The highest bit of the mantissa, which is set in a quiet NaN
@(private = "file")
quiet_bit :: proc "contextless" (bits: u32) -> u64 {
	return 1 << (mantissa_bits(bits) - 1)
}

@(private = "file")
exponent_mask :: proc "contextless" (bits: u32) -> u64 {
	return armil32_ones(bits - 1) &~ armil32_ones(mantissa_bits(bits))
}

@(private = "file")
default_nan :: proc "contextless" (bits: u32) -> ^il.Pure {
	return il_un(bits, exponent_mask(bits) | quiet_bit(bits))
}

// Returns a value in a format, rounded to nearest.
armil32_float_bits :: proc "contextless" (value: f64, bits: u32) -> (result: u64) {
	double := util.rz_float_new_from_f64(value)
	if double == nil {
		return 0
	}
	if number := util.rz_float_convert(double, format_of(bits), .Nearest_Even); number != nil {
		result = util.rz_bv_to_ut64(number.bits)
		util.rz_float_free(number)
	}
	util.rz_float_free(double)
	return
}

// Returns a local value of LET as a floating-point number.
@(private = "file")
number :: proc "contextless" (name: cstring, bits: u32) -> ^il.Pure {
	return il_bv2f(format_of(bits), il_varlp(name))
}

@(private = "file")
is_nan :: proc "contextless" (name: cstring, bits: u32) -> ^il.Pure {
	return il_is_fnan(number(name, bits))
}

// Returns the rounding mode in the FPSCR, for the operations with a dynamic one.
@(private = "file")
fpscr_rounding :: proc "contextless" () -> ^il.Pure {
	// The Float_Rounding_Mode for each RMode, in four bits
	MODES ::
		u64(util.Float_Rounding_Mode.Nearest_Even) |
		u64(util.Float_Rounding_Mode.Up) << 4 |
		u64(util.Float_Rounding_Mode.Down) << 8 |
		u64(util.Float_Rounding_Mode.To_Zero) << 12
	// RMode is at bit 22, so this is four times the mode
	distance := il_logand(il_shiftr0(il_varg("fpscr"), il_un(5, 20)), il_u32(3 << 2))
	return il_logand(il_shiftr0(il_u32(MODES), distance), il_u32(0xf))
}

// Returns the local value of LET, or a zero of the same sign if v is zero or
// denormal. Owns v.
@(private = "file")
zero_if_denormal :: proc "contextless" (name: cstring, bits: u32, v: ^il.Pure) -> ^il.Pure {
	is_small := il_is_zero(il_logand(v, il_un(bits, exponent_mask(bits))))
	return il_ite(is_small, il_logand(il_varlp(name), il_un(bits, sign_bit(bits))), il_varlp(name))
}

// Returns a number as Advanced SIMD takes and gives it: a zero of the same sign
// if it is denormal. Owns the number.
@(private = "file")
flush :: proc "contextless" (bits: u32, value: ^il.Pure) -> ^il.Pure {
	if bits == 16 {
		// Only FZ16 flushes them
		return value
	}
	return il_let("v", value, zero_if_denormal("v", bits, il_varlp("v")))
}

// FPProcessNaNs(): returns the NaN that an operation of the VFP gives for the
// local values x and y.
@(private = "file")
propagated_nan :: proc "contextless" (bits: u32) -> ^il.Pure {
	is_signaling :: proc "contextless" (name: cstring, bits: u32) -> ^il.Pure {
		return il_and(is_nan(name, bits), il_is_zero(il_logand(il_varlp(name), il_un(bits, quiet_bit(bits)))))
	}
	quieted :: proc "contextless" (name: cstring, bits: u32) -> ^il.Pure {
		return il_logor(il_varlp(name), il_un(bits, quiet_bit(bits)))
	}
	quiet := il_ite(is_nan("x", bits), il_varlp("x"), il_ite(is_nan("y", bits), il_varlp("y"), default_nan(bits)))
	return il_ite(is_signaling("x", bits), quieted("x", bits), il_ite(is_signaling("y", bits), quieted("y", bits), quiet))
}

// Returns whether an instruction on a register is one of the VFP: on an S
// register or a double.
@(private = "file")
is_vfp :: proc "contextless" (reg: cs.arm_reg, type: Armil32_Element) -> bool {
	return armil32_is_single(reg) || type == {64, .Float}
}

// Arithmetic

@(private = "file")
Operation :: enum {
	Add,
	Subtract,
	Multiply,
}

// Owns a and b.
@(private = "file")
float_arithmetic :: proc "contextless" (operation: Operation, bits: u32, vfp: bool, a, b: ^il.Pure) -> ^il.Pure {
	x, y := number("x", bits), number("y", bits)
	result: ^il.Pure
	switch operation {
	case .Add:
		result = il_fadd_dyn_rmode(fpscr_rounding(), x, y) if vfp else il_fadd(.Nearest_Even, x, y)
	case .Subtract:
		result = il_fsub_dyn_rmode(fpscr_rounding(), x, y) if vfp else il_fsub(.Nearest_Even, x, y)
	case .Multiply:
		result = il_fmul_dyn_rmode(fpscr_rounding(), x, y) if vfp else il_fmul(.Nearest_Even, x, y)
	}
	nan := propagated_nan(bits) if vfp else default_nan(bits)
	other: ^il.Pure
	if vfp || bits == 16 {
		other = il_varlp("r")
	} else if operation == .Multiply {
		// It is flushed if it is too small before it is rounded. Sums and differences that small are exact.
		truncated := il_fmul(.To_Zero, number("x", bits), number("y", bits))
		other = zero_if_denormal("r", bits, il_f2bv(truncated))
	} else {
		other = flush(bits, il_varlp("r"))
	}
	return il_let(
		"x",
		a if vfp else flush(bits, a),
		il_let("y", b if vfp else flush(bits, b), il_let("r", il_f2bv(result), il_ite(is_nan("r", bits), nan, other))),
	)
}

// vadd, vsub, vmul, also vmul by an element
armil32_lift_varith :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	type := armil32_element(i)
	if !armil32_are_vectors(i, 3) || type.bits == 0 || type.kind == .Polynomial {
		return nil
	}
	operation := Operation.Multiply
	if i.raw.id == cs.ARM_INS_VADD {
		operation = .Add
	} else if i.raw.id == cs.ARM_INS_VSUB {
		operation = .Subtract
	}
	target := armil32_register(i, 0)
	selected, is_selected := armil32_selected_lane(i, 2)
	vector: ^il.Pure
	for lane in 0 ..< armil32_lane_count(target, type.bits) {
		a := armil32_read_lane(armil32_register(i, 1), lane, type.bits)
		b := armil32_read_lane(armil32_register(i, 2), selected if is_selected else lane, type.bits)
		result: ^il.Pure
		if type.kind == .Float {
			result = float_arithmetic(operation, type.bits, is_vfp(target, type), a, b)
		} else {
			switch operation {
			case .Add:
				result = il_add(a, b)
			case .Subtract:
				result = il_sub(a, b)
			case .Multiply:
				result = il_mul(a, b)
			}
		}
		armil32_append(&vector, result)
	}
	return armil32_write(i, 0, vector)
}

armil32_lift_vabs :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	type := armil32_element(i)
	if !armil32_are_vectors(i, 2) || type.bits == 0 {
		return nil
	}
	vector: ^il.Pure
	for lane in 0 ..< armil32_lane_count(armil32_register(i, 0), type.bits) {
		element := armil32_read_lane(armil32_register(i, 1), lane, type.bits)
		if type.kind == .Float {
			element = il_f2bv(il_fabs(il_bv2f(format_of(type.bits), element)))
		} else {
			element = il_let("x", element, il_ite(il_msb(il_varlp("x")), il_neg(il_varlp("x")), il_varlp("x")))
		}
		armil32_append(&vector, element)
	}
	return armil32_write(i, 0, vector)
}

// Comparisons

// Returns the condition of a comparison of two elements, or nil if the
// instruction has none for their type. Owns a and b.
@(private = "file")
compare_elements :: proc "contextless" (id: u32, type: Armil32_Element, a, b: ^il.Pure) -> ^il.Pure {
	if type.kind == .Float {
		x := il_bv2f(format_of(type.bits), flush(type.bits, a))
		y := il_bv2f(format_of(type.bits), flush(type.bits, b))
		switch id {
		case cs.ARM_INS_VCEQ:
			return il_feq(x, y)
		case cs.ARM_INS_VCGE:
			return il_fge(x, y)
		case cs.ARM_INS_VCGT:
			return il_fgt(x, y)
		case cs.ARM_INS_VCLE:
			return il_fle(x, y)
		case cs.ARM_INS_VCLT:
			return il_flt(x, y)
		case cs.ARM_INS_VACGE:
			return il_fge(il_fabs(x), il_fabs(y))
		}
		return il_fgt(il_fabs(x), il_fabs(y)) // vacgt
	}
	is_unsigned := type.kind == .Unsigned
	switch id {
	case cs.ARM_INS_VCEQ:
		return il_eq(a, b)
	case cs.ARM_INS_VCGE:
		return il_uge(a, b) if is_unsigned else il_sge(a, b)
	case cs.ARM_INS_VCGT:
		return il_ugt(a, b) if is_unsigned else il_sgt(a, b)
	case cs.ARM_INS_VCLE:
		return il_ule(a, b) if is_unsigned else il_sle(a, b)
	case cs.ARM_INS_VCLT:
		return il_ult(a, b) if is_unsigned else il_slt(a, b)
	}
	il.rz_il_op_pure_free(a)
	il.rz_il_op_pure_free(b)
	return nil
}

// vceq, vcge, vcgt, vcle, vclt, vacge, vacgt, with a register or zero
armil32_lift_vcompare :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	type := armil32_element(i)
	if !armil32_are_vectors(i, 2) || i.op_count < 3 || type.bits == 0 {
		return nil
	}
	with_zero := armil32_is_immediate(i, 2)
	if !with_zero && !armil32_is_vector(i, 2) {
		return nil
	}
	vector: ^il.Pure
	for lane in 0 ..< armil32_lane_count(armil32_register(i, 0), type.bits) {
		a := armil32_read_lane(armil32_register(i, 1), lane, type.bits)
		b := il_un(type.bits, 0) if with_zero else armil32_read_lane(armil32_register(i, 2), lane, type.bits)
		condition := compare_elements(i.raw.id, type, a, b)
		if condition == nil {
			il.rz_il_op_pure_free(vector)
			return nil
		}
		armil32_append(&vector, il_ite(condition, il_un(type.bits, armil32_ones(type.bits)), il_un(type.bits, 0)))
	}
	return armil32_write(i, 0, vector)
}

// vcmp, which sets the flags of the FPSCR
armil32_lift_vcmp :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	type := armil32_element(i)
	// The vcmp of the M-profile vector extension has Q registers
	if type.kind != .Float || !armil32_are_vectors(i, 1) || i.op_count < 2 || !is_vfp(armil32_register(i, 0), type) {
		return nil
	}
	with_zero := armil32_is_immediate(i, 1)
	if !with_zero && !armil32_is_vector(i, 1) {
		return nil
	}
	bits := type.bits
	is_unordered := il_or(is_nan("x", bits), is_nan("y", bits))
	is_equal := il_feq(number("x", bits), number("y", bits))
	is_less := il_flt(number("x", bits), number("y", bits))
	flags := il_ite(is_less, il_u32(FPSCR_N), il_u32(FPSCR_C))
	flags = il_ite(is_unordered, il_u32(FPSCR_C | FPSCR_V), il_ite(is_equal, il_u32(FPSCR_Z | FPSCR_C), flags))
	x := armil32_read_lane(armil32_register(i, 0), 0, bits)
	y := il_un(bits, 0) if with_zero else armil32_read_lane(armil32_register(i, 1), 0, bits)
	others := il_logand(il_varg("fpscr"), il_u32(0x0fffffff))
	return il_setg("fpscr", il_logor(others, il_let("x", x, il_let("y", y, flags))))
}

// Conversions

// Which types a vcvt converts between. The ones that only fixed-point numbers
// have are empty.
@(private = "file")
Conversion :: struct {
	to, from: Armil32_Element,
}

@(private = "file")
F16 :: Armil32_Element{16, .Float}
@(private = "file")
F32 :: Armil32_Element{32, .Float}
@(private = "file")
F64 :: Armil32_Element{64, .Float}
@(private = "file")
S16 :: Armil32_Element{16, .Signed}
@(private = "file")
S32 :: Armil32_Element{32, .Signed}
@(private = "file")
U16 :: Armil32_Element{16, .Unsigned}
@(private = "file")
U32 :: Armil32_Element{32, .Unsigned}

@(rodata, private = "file")
CONVERSIONS := [cs.ARM_VECTORDATA_S32F16 + 1]Conversion {
	cs.ARM_VECTORDATA_F16F64 = {F16, F64},
	cs.ARM_VECTORDATA_F64F16 = {F64, F16},
	cs.ARM_VECTORDATA_F32F16 = {F32, F16},
	cs.ARM_VECTORDATA_F16F32 = {F16, F32},
	cs.ARM_VECTORDATA_F64F32 = {F64, F32},
	cs.ARM_VECTORDATA_F32F64 = {F32, F64},
	cs.ARM_VECTORDATA_S32F32 = {S32, F32},
	cs.ARM_VECTORDATA_U32F32 = {U32, F32},
	cs.ARM_VECTORDATA_F32S32 = {F32, S32},
	cs.ARM_VECTORDATA_F32U32 = {F32, U32},
	cs.ARM_VECTORDATA_S32F64 = {S32, F64},
	cs.ARM_VECTORDATA_U32F64 = {U32, F64},
	cs.ARM_VECTORDATA_F64S32 = {F64, S32},
	cs.ARM_VECTORDATA_F64U32 = {F64, U32},
	cs.ARM_VECTORDATA_F16U16 = {F16, U16},
	cs.ARM_VECTORDATA_U16F16 = {U16, F16},
	cs.ARM_VECTORDATA_F16U32 = {F16, U32},
	cs.ARM_VECTORDATA_U32F16 = {U32, F16},
	cs.ARM_VECTORDATA_F16S16 = {F16, S16},
	cs.ARM_VECTORDATA_S16F16 = {S16, F16},
	cs.ARM_VECTORDATA_F16S32 = {F16, S32},
	cs.ARM_VECTORDATA_S32F16 = {S32, F16},
}

// FPToFixed() without fraction bits: converts a floating-point number to an
// integer. One out of range saturates, and a NaN gives 0. It rounds to zero or
// as the FPSCR says. Owns the value.
@(private = "file")
float_to_integer :: proc "contextless" (conversion: Conversion, to_zero: bool, value: ^il.Pure) -> ^il.Pure {
	to, from := conversion.to, conversion.from
	is_signed := to.kind == .Signed
	value_bits := to.bits - 1 if is_signed else to.bits
	limit := f64(u64(1) << value_bits)
	highest := armil32_ones(value_bits)
	lowest := highest + 1 if is_signed else 0

	in_range: ^il.Pure
	if to_zero {
		convert := il_f2sint if is_signed else il_f2int
		in_range = convert(to.bits, .To_Zero, number("x", from.bits))
	} else {
		// Rounding can lead to the first integer above the range
		convert := il_f2sint_dyn_rmode if is_signed else il_f2int_dyn_rmode
		is_above := il_eq(il_varlp("i"), il_un(to.bits + 1, highest + 1))
		in_range = il_let(
			"i",
			convert(to.bits + 1, fpscr_rounding(), number("x", from.bits)),
			il_ite(is_above, il_un(to.bits, highest), il_unsigned(to.bits, il_varlp("i"))),
		)
	}
	constant :: proc "contextless" (value: f64, bits: u32) -> ^il.Pure {
		return il_bv2f(format_of(bits), il_un(bits, armil32_float_bits(value, bits)))
	}
	is_below := il_fle(number("x", from.bits), constant(-limit if is_signed else 0, from.bits))
	is_above := il_fge(number("x", from.bits), constant(limit, from.bits))
	in_range = il_ite(is_below, il_un(to.bits, lowest), il_ite(is_above, il_un(to.bits, highest), in_range))
	return il_let("x", value, il_ite(is_nan("x", from.bits), il_un(to.bits, 0), in_range))
}

// Converts one number. Owns the value.
@(private = "file")
convert_element :: proc "contextless" (conversion: Conversion, vfp, to_zero: bool, value: ^il.Pure) -> ^il.Pure {
	to, from := conversion.to, conversion.from
	if to.kind != .Float {
		return float_to_integer(conversion, to_zero, value)
	}
	format := format_of(to.bits)
	if from.kind != .Float {
		if vfp {
			convert := il_sint2f_dyn_rmode if from.kind == .Signed else il_int2f_dyn_rmode
			return il_f2bv(convert(format, fpscr_rounding(), value))
		}
		convert := il_sint2f if from.kind == .Signed else il_int2f
		return il_f2bv(convert(format, .Nearest_Even, value))
	}
	if vfp {
		x := il_bv2f(format_of(from.bits), value)
		if to.bits < from.bits {
			return il_f2bv(il_fconvert_dyn_rmode(format, fpscr_rounding(), x))
		}
		return il_f2bv(il_fconvert(format, .Nearest_Even, x))
	}
	converted := il_f2bv(il_fconvert(format, .Nearest_Even, number("x", from.bits)))
	return il_let("x", value, il_ite(is_nan("x", from.bits), default_nan(to.bits), converted))
}

// vcvtb and vcvtt have a half of an S register, or in MVE a half of each word of
// a Q register.
@(private = "file")
convert_halves :: proc "contextless" (i: ^Armil32_Instruction, conversion: Conversion) -> ^il.Effect {
	is_top := i.raw.id == cs.ARM_INS_VCVTT
	is_mve := armil32_width(i, 0) == 128
	if is_mve != (armil32_width(i, 1) == 128) {
		return nil
	}
	target, source := armil32_register(i, 0), armil32_register(i, 1)
	vector: ^il.Pure
	for lane in u32(0) ..< (4 if is_mve else 1) {
		value := armil32_read_lane(source, lane, 32) if is_mve else armil32_read_register(source)
		if conversion.from.bits == 16 {
			value = armil32_high_half(value) if is_top else il_unsigned(16, value)
		}
		result := convert_element(conversion, !is_mve, false, value)
		if conversion.to.bits == 16 {
			old := armil32_read_lane(target, lane, 32) if is_mve else armil32_read_register(target)
			if is_top {
				result = il_append(result, il_unsigned(16, old))
			} else {
				result = il_append(armil32_high_half(old), result)
			}
		}
		armil32_append(&vector, result)
	}
	return armil32_write(i, 0, vector)
}

// vcvt, vcvtr, vcvtb, vcvtt, without the ones of fixed-point numbers, which have
// a third operand
armil32_lift_vcvt :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_are_vectors(i, 2) || i.op_count != 2 || int(i.vector_data) >= len(CONVERSIONS) {
		return nil
	}
	conversion := CONVERSIONS[i.vector_data]
	to, from := conversion.to.bits, conversion.from.bits
	if to == 0 || to > armil32_width(i, 0) || from > armil32_width(i, 1) {
		return nil
	}
	target, source := armil32_register(i, 0), armil32_register(i, 1)
	if i.raw.id == cs.ARM_INS_VCVTB || i.raw.id == cs.ARM_INS_VCVTT {
		return convert_halves(i, conversion)
	}
	vfp := armil32_is_single(target) || armil32_is_single(source)
	lanes := 1 if vfp else min(armil32_width(i, 0) / to, armil32_width(i, 1) / from)
	vector: ^il.Pure
	for lane in 0 ..< lanes {
		value := armil32_read_lane(source, lane, from)
		armil32_append(&vector, convert_element(conversion, vfp, i.raw.id != cs.ARM_INS_VCVTR, value))
	}
	return armil32_write(i, 0, vector)
}

// The FPSCR

armil32_lift_vmrs :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_register(i, 0) || !armil32_is_register(i, 1) || armil32_register(i, 1) != cs.ARM_REG_FPSCR {
		return nil
	}
	if armil32_register(i, 0) != cs.ARM_REG_APSR_NZCV {
		return armil32_write(i, 0, il_varg("fpscr")) if armil32_is_target(i, 0) else nil
	}
	value := il_varg("fpscr")
	return il_seq(
		il_setg("nf", armil32_test_bit(value, 31)),
		il_setg("zf", armil32_test_bit(il_dup(value), 30)),
		il_setg("cf", armil32_test_bit(il_dup(value), 29)),
		il_setg("vf", armil32_test_bit(il_dup(value), 28)),
	)
}

armil32_lift_vmsr :: proc "contextless" (i: ^Armil32_Instruction) -> ^il.Effect {
	if !armil32_is_register(i, 0) || armil32_register(i, 0) != cs.ARM_REG_FPSCR {
		return nil
	}
	value := armil32_operand(i, 1)
	return il_setg("fpscr", value) if value != nil else nil
}
