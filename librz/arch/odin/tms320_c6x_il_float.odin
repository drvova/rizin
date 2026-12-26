// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// The lift of the C6000 floating-point instructions on IEEE numbers of single and
// double precision.
//
// The units know no denormalized numbers: as a source one is a zero of its sign, and
// a result below the normalized ones underflows. The NaN they deliver is NaN_out, all
// ones below the sign.
package rz_arch

import il "rz:il/odin"
import util "rz:util/odin"

// A float constructor of two operands whose rounding mode is an operand too
@(private = "file")
Float_Operation :: proc "c" (mode, a, b: ^il.Pure) -> ^il.Pure

// The values which matter of a float format, by their bits
@(private = "file")
Format :: struct {
	length:             u32,
	format:             util.Float_Format,
	sign:               u64,
	infinity:           u64,
	smallest:           u64, // normalized number (SFPN)
	largest_convertible: [2]u64, // magnitude which rounds into 32 bits, of positive and negative ones
}

// For a single, 2^31 - 128 is next to 2^31. For a double, the numbers which round to
// 2^31 - 1 and to -2^31 in no mode past it.
@(private = "file")
SINGLE :: Format {
	length              = 32,
	format              = .Binary32,
	sign                = 0x80000000,
	infinity            = 0x7f800000,
	smallest            = 0x00800000,
	largest_convertible = {0x4effffff, 0x4effffff},
}

@(private = "file")
DOUBLE :: Format {
	length              = 64,
	format              = .Binary64,
	sign                = 0x8000000000000000,
	infinity            = 0x7ff0000000000000,
	smallest            = 0x0010000000000000,
	largest_convertible = {0x41dfffffffbfffff, 0x41dfffffffffffff},
}

@(private = "file")
as_float :: proc "contextless" (format: Format, name: cstring) -> ^il.Pure {
	return il_bv2f(format.format, il_varlp(name))
}

@(private = "file")
magnitude :: proc "contextless" (format: Format, value: ^il.Pure) -> ^il.Pure {
	return il_logand(value, il_un(format.length, format.sign - 1))
}

@(private = "file")
is_denormalized :: proc "contextless" (format: Format, value: ^il.Pure) -> ^il.Pure {
	return il_ule(
		il_sub(magnitude(format, value), il_un(format.length, 1)),
		il_un(format.length, format.smallest - 2),
	)
}

// The rounding mode of the unit as a value of util.Float_Rounding_Mode. The .M units
// have theirs in FMCR, all others take the one of the .L units in FADCR. The fields of
// side B are in the upper half.
@(private = "file")
rounding_mode :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Pure {
	TOWARD_ZERO :: 1 // the others are numbered as in util.Float_Rounding_Mode
	#assert(int(util.Float_Rounding_Mode.Nearest_Even) == 0)
	#assert(int(util.Float_Rounding_Mode.Up) == 2)
	#assert(int(util.Float_Rounding_Mode.Down) == 3)
	register: cstring = insn.unit == .M ? "fmcr" : "fadcr"
	shift := u64(insn.unit_side == .B ? 25 : 9)
	return il_let(
		"_m",
		il_logand(il_shiftr0(il_varg(register), il_u32(shift)), il_u32(3)),
		il_ite(
			il_eq(il_varlp("_m"), il_u32(TOWARD_ZERO)),
			il_u32(u64(util.Float_Rounding_Mode.To_Zero)),
			il_varlp("_m"),
		),
	)
}

// A source as the units take it.
@(private = "file")
source_of :: proc "contextless" (format: Format, value: ^il.Pure) -> ^il.Pure {
	zero := il_logand(il_varlp("_s"), il_un(format.length, format.sign))
	return il_let("_s", value, il_ite(is_denormalized(format, il_varlp("_s")), zero, il_varlp("_s")))
}

// The bits of a result as the units deliver it. NaN_out has the sign which the top bit
// of nan_sign has, if there is one. An underflow gives a zero, or the smallest
// normalized number if mode, when there is one, rounds away from zero.
@(private = "file")
result_of :: proc "contextless" (
	format: Format,
	value: ^il.Pure,
	mode: ^il.Pure = nil,
	nan_sign: ^il.Pure = nil,
) -> ^il.Pure {
	nan := il_un(format.length, format.sign - 1)
	if nan_sign != nil {
		nan = il_logor(nan_sign, nan)
	}
	underflow := il_logand(il_varlp("_r"), il_un(format.length, format.sign))
	if mode != nil {
		away := il_ite(
			il_msb(il_varlp("_r")),
			il_u32(u64(util.Float_Rounding_Mode.Down)),
			il_u32(u64(util.Float_Rounding_Mode.Up)),
		)
		smallest := il_un(format.length, format.smallest)
		underflow = il_logor(underflow, il_ite(il_eq(mode, away), smallest, il_un(format.length, 0)))
	}
	is_nan := il_ugt(magnitude(format, il_varlp("_r")), il_un(format.length, format.infinity))
	return il_let(
		"_r",
		il_f2bv(value),
		il_ite(
			is_nan,
			nan,
			il_ite(is_denormalized(format, il_varlp("_r")), underflow, il_varlp("_r")),
		),
	)
}

// Combine two floats in the rounding mode of the unit. NaN_out of a product has the
// sign which the factors give.
@(private = "file")
combine :: proc "contextless" (
	insn: ^C6x_Instruction,
	format: Format,
	operation: Float_Operation,
	a, b: ^il.Pure,
) -> ^il.Pure {
	nan_sign: ^il.Pure
	if operation == il_fmul_dyn_rmode {
		nan_sign = il_logxor(il_varlp("_x"), il_varlp("_y"))
	}
	value := operation(il_varlp("_rm"), as_float(format, "_x"), as_float(format, "_y"))
	result := result_of(format, value, il_varlp("_rm"), nan_sign)
	result = il_let("_x", source_of(format, a), il_let("_y", source_of(format, b), result))
	return il_let("_rm", rounding_mode(insn), result)
}

// Convert a float to a signed word in a rounding mode, or toward zero without one.
// What does not fit, a NaN included, is the largest integer of its sign.
@(private = "file")
to_integer :: proc "contextless" (format: Format, value: ^il.Pure, mode: ^il.Pure = nil) -> ^il.Pure {
	positive, negative := format.largest_convertible[0], format.largest_convertible[1]
	limit := il_un(format.length, positive)
	if positive != negative {
		limit = il_ite(il_msb(il_varlp("_x")), il_un(format.length, negative), limit)
	}
	integer: ^il.Pure
	if mode != nil {
		integer = il_f2sint_dyn_rmode(32, mode, as_float(format, "_x"))
	} else {
		integer = il_f2sint(32, .To_Zero, as_float(format, "_x"))
	}
	saturated := il_ite(il_msb(il_varlp("_x")), il_u32(0x80000000), il_u32(0x7fffffff))
	is_convertible := il_ule(magnitude(format, il_varlp("_x")), limit)
	return il_let("_x", source_of(format, value), il_ite(is_convertible, integer, saturated))
}

// Whether a is less than b. For the units a NaN is not below anything nor above, while
// FORDER has a place for it.
@(private = "file")
is_less :: proc "contextless" (format: Format, a, b: ^il.Pure) -> ^il.Pure {
	is_unordered := il_or(il_is_fnan(as_float(format, "_x")), il_is_fnan(as_float(format, "_y")))
	is_below := il_forder(as_float(format, "_x"), as_float(format, "_y"))
	result := il_and(il_inv(is_unordered), is_below)
	return il_let("_x", source_of(format, a), il_let("_y", source_of(format, b), result))
}

@(private = "file")
lift_single :: proc "contextless" (insn: ^C6x_Instruction, operation: Float_Operation) -> ^il.Effect {
	a, b, ok := c6x_read_words(insn)
	return ok ? c6x_write_word(&insn.ops[2], combine(insn, SINGLE, operation, a, b)) : nil
}

@(private = "file")
lift_double :: proc "contextless" (insn: ^C6x_Instruction, operation: Float_Operation) -> ^il.Effect {
	a, b, ok := c6x_read_pairs(insn)
	return ok ? c6x_write_pair(&insn.ops[2], combine(insn, DOUBLE, operation, a, b)) : nil
}

// The operation on both singles of the pairs.
@(private = "file")
lift_two_singles :: proc "contextless" (insn: ^C6x_Instruction, operation: Float_Operation) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_half_pairs(insn, u8(i))
		if !ok {
			return nil // which is found at the first one
		}
		word = combine(insn, SINGLE, operation, a, b)
	}
	return c6x_write_halves(&insn.ops[2], words[1], words[0])
}

// QMPYSP
@(private = "file")
lift_four_products :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	words: [4]^il.Pure
	for &word, i in words {
		a, b, ok := c6x_read_quarters(insn, u8(i))
		if !ok {
			return nil // which is found at the first one
		}
		word = combine(insn, SINGLE, il_fmul_dyn_rmode, a, b)
	}
	return c6x_write_quad(&insn.ops[2], words)
}

// CMPYSP: the products of a multiply of complex numbers with the real part in the odd
// register, the one which is subtracted being negated.
@(private = "file")
lift_complex_products :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	Factors :: struct {
		a, b:       u8, // registers of the pairs
		is_negated: bool,
	}
	factors := [4]Factors{{0, 1, false}, {0, 0, true}, {1, 0, false}, {1, 1, false}}
	if insn.ops[0].kind != .Regpair || insn.ops[1].kind != .Regpair {
		return nil
	}
	words: [4]^il.Pure
	for &word, i in words {
		a := c6x_read_half_pair(&insn.ops[0], factors[i].a)
		b := c6x_read_half_pair(&insn.ops[1], factors[i].b)
		word = combine(insn, SINGLE, il_fmul_dyn_rmode, a, b)
		if factors[i].is_negated {
			word = il_logxor(word, il_u32(SINGLE.sign))
		}
	}
	return c6x_write_quad(&insn.ops[2], words)
}

@(private = "file")
Relation :: enum {
	Equal,
	Greater,
	Less,
}

@(private = "file")
lift_compare :: proc "contextless" (insn: ^C6x_Instruction, format: Format, relation: Relation) -> ^il.Effect {
	a, b: ^il.Pure
	ok: bool
	if format.length == 64 {
		a, b, ok = c6x_read_pairs(insn)
	} else {
		a, b, ok = c6x_read_words(insn)
	}
	if !ok {
		return nil
	}
	holds: ^il.Pure
	switch relation {
	case .Equal:
		holds = il_feq(
			il_bv2f(format.format, source_of(format, a)),
			il_bv2f(format.format, source_of(format, b)),
		)
	case .Greater:
		holds = is_less(format, b, a)
	case .Less:
		holds = is_less(format, a, b)
	}
	return c6x_write_word(&insn.ops[2], il_bool_to_bv(holds, 32))
}

// MPYSPDP and MPYSP2DP: src1 widened to a double by src2, a double or widened too.
// Widening is exact.
@(private = "file")
lift_widening_product :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	is_single := insn.id == .Mpysp2dp
	a := c6x_read_word_of(&insn.ops[0])
	b := is_single ? c6x_read_word_of(&insn.ops[1]) : c6x_read_pair(&insn.ops[1])
	if a == nil || b == nil {
		il.rz_il_op_pure_free(a)
		il.rz_il_op_pure_free(b)
		return nil
	}
	widened :: proc "contextless" (name: cstring) -> ^il.Pure {
		return il_fconvert(.Binary64, .Nearest_Even, as_float(SINGLE, name))
	}
	shifted :: proc "contextless" (name: cstring) -> ^il.Pure {
		return il_shiftl0(il_unsigned(64, il_varlp(name)), il_u32(32))
	}
	product := il_fmul_dyn_rmode(
		il_varlp("_rm"),
		widened("_x"),
		is_single ? widened("_y") : as_float(DOUBLE, "_y"),
	)
	sign := il_logxor(shifted("_x"), is_single ? shifted("_y") : il_varlp("_y"))
	result := result_of(DOUBLE, product, il_varlp("_rm"), sign)
	result = il_let("_y", source_of(is_single ? SINGLE : DOUBLE, b), result)
	result = il_let("_x", source_of(SINGLE, a), result)
	return c6x_write_pair(&insn.ops[2], il_let("_rm", rounding_mode(insn), result))
}

@(private = "file")
integer_to_single :: proc "contextless" (value, mode: ^il.Pure, is_signed: bool) -> ^il.Pure {
	if is_signed {
		return il_f2bv(il_sint2f_dyn_rmode(.Binary32, mode, value))
	}
	return il_f2bv(il_int2f_dyn_rmode(.Binary32, mode, value))
}

// An integer which the format holds exactly.
@(private = "file")
integer_to_exact :: proc "contextless" (value: ^il.Pure, format: util.Float_Format, is_signed: bool) -> ^il.Pure {
	if is_signed {
		return il_f2bv(il_sint2f(format, .Nearest_Even, value))
	}
	return il_f2bv(il_int2f(format, .Nearest_Even, value))
}

// The conversions of a word.
@(private = "file")
lift_word_conversion :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	value := c6x_read_word_of(&insn.ops[0])
	if value == nil {
		return nil
	}
	destination := &insn.ops[1]
	#partial switch insn.id {
	case .Intsp:
		return c6x_write_word(destination, integer_to_single(value, rounding_mode(insn), true))
	case .Intspu:
		return c6x_write_word(destination, integer_to_single(value, rounding_mode(insn), false))
	case .Spint:
		return c6x_write_word(destination, to_integer(SINGLE, value, rounding_mode(insn)))
	case .Sptrunc:
		return c6x_write_word(destination, to_integer(SINGLE, value))
	case .Intdp:
		return c6x_write_pair(destination, integer_to_exact(value, .Binary64, true))
	case .Intdpu:
		return c6x_write_pair(destination, integer_to_exact(value, .Binary64, false))
	case .Spdp:
		wide := il_fconvert(.Binary64, .Nearest_Even, il_floatv32(source_of(SINGLE, value)))
		return c6x_write_pair(destination, result_of(DOUBLE, wide))
	case .Abssp:
		return c6x_write_word(destination, result_of(SINGLE, il_fabs(il_floatv32(source_of(SINGLE, value)))))
	}
	il.rz_il_op_pure_free(value)
	return nil
}

// The conversions of a double.
@(private = "file")
lift_double_conversion :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	value := c6x_read_pair(&insn.ops[0])
	if value == nil {
		return nil
	}
	destination := &insn.ops[1]
	#partial switch insn.id {
	case .Dpint:
		return c6x_write_word(destination, to_integer(DOUBLE, value, rounding_mode(insn)))
	case .Dptrunc:
		return c6x_write_word(destination, to_integer(DOUBLE, value))
	case .Dpsp:
		narrow := il_fconvert_dyn_rmode(.Binary32, il_varlp("_rm"), il_floatv64(source_of(DOUBLE, value)))
		result := result_of(SINGLE, narrow, il_varlp("_rm"))
		return c6x_write_word(destination, il_let("_rm", rounding_mode(insn), result))
	case .Absdp:
		return c6x_write_pair(destination, result_of(DOUBLE, il_fabs(il_floatv64(source_of(DOUBLE, value)))))
	}
	il.rz_il_op_pure_free(value)
	return nil
}

// The conversions of both words of a pair, and of both half words of a word.
@(private = "file")
lift_two_conversions :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	words: [2]^il.Pure
	for &word, i in words {
		is_halves := insn.id == .Dinthsp || insn.id == .Dinthspu
		source := &insn.ops[0]
		value := is_halves ? c6x_read_word_of(source) : c6x_read_half_pair(source, u8(i))
		if value == nil {
			return nil // which is found at the first one
		}
		if is_halves {
			is_signed := insn.id == .Dinthsp
			half := c6x_extend(32, c6x_lane(value, u32(i), 16), is_signed)
			word = integer_to_exact(half, .Binary32, is_signed)
			continue
		}
		#partial switch insn.id {
		case .Dintsp:
			word = integer_to_single(value, rounding_mode(insn), true)
		case .Dintspu:
			word = integer_to_single(value, rounding_mode(insn), false)
		case:
			word = to_integer(SINGLE, value, rounding_mode(insn))
		}
	}
	if insn.id == .Dspinth {
		return c6x_write_word(
			&insn.ops[1],
			il_append(c6x_saturate(words[1], 16), c6x_saturate(words[0], 16)),
		)
	}
	return c6x_write_halves(&insn.ops[1], words[1], words[0])
}

c6x_lift_float :: proc "contextless" (insn: ^C6x_Instruction) -> ^il.Effect {
	#partial switch insn.id {
	// The F forms of C66x are the older ones with a shorter latency
	case .Addsp, .Faddsp:
		return lift_single(insn, il_fadd_dyn_rmode)
	case .Subsp, .Fsubsp:
		return lift_single(insn, il_fsub_dyn_rmode)
	case .Mpysp:
		return lift_single(insn, il_fmul_dyn_rmode)
	case .Adddp, .Fadddp:
		return lift_double(insn, il_fadd_dyn_rmode)
	case .Subdp, .Fsubdp:
		return lift_double(insn, il_fsub_dyn_rmode)
	case .Mpydp, .Fmpydp:
		return lift_double(insn, il_fmul_dyn_rmode)
	case .Mpyspdp, .Mpysp2dp:
		return lift_widening_product(insn)
	case .Daddsp:
		return lift_two_singles(insn, il_fadd_dyn_rmode)
	case .Dsubsp:
		return lift_two_singles(insn, il_fsub_dyn_rmode)
	case .Dmpysp:
		return lift_two_singles(insn, il_fmul_dyn_rmode)
	case .Qmpysp:
		return lift_four_products(insn)
	case .Cmpysp:
		return lift_complex_products(insn)
	case .Cmpeqsp:
		return lift_compare(insn, SINGLE, .Equal)
	case .Cmpgtsp:
		return lift_compare(insn, SINGLE, .Greater)
	case .Cmpltsp:
		return lift_compare(insn, SINGLE, .Less)
	case .Cmpeqdp:
		return lift_compare(insn, DOUBLE, .Equal)
	case .Cmpgtdp:
		return lift_compare(insn, DOUBLE, .Greater)
	case .Cmpltdp:
		return lift_compare(insn, DOUBLE, .Less)
	case .Intsp, .Intspu, .Spint, .Sptrunc, .Intdp, .Intdpu, .Spdp, .Abssp:
		return lift_word_conversion(insn)
	case .Dpint, .Dptrunc, .Dpsp, .Absdp:
		return lift_double_conversion(insn)
	case .Dintsp, .Dintspu, .Dspint, .Dspinth, .Dinthsp, .Dinthspu:
		return lift_two_conversions(insn)
	}
	return nil
}
