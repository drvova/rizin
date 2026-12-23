// SPDX-FileCopyrightText: 2026 Ehab-24 <ehabs1775@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints operations as infix expressions with Unicode symbols. All procedures
// return false on failure, after which the output is incomplete.
package rz_il

import "core:c"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign {
	rz_il_float_stringify_rmode :: proc(mode: util.Float_Rounding_Mode) -> cstring ---
	rz_il_float_stringify_exception :: proc(exception: util.Float_Exception) -> cstring ---
}

@(private = "file")
add :: #force_inline proc "contextless" (buffer: ^util.String_Buffer, text: cstring) -> bool {
	return util.rz_strbuf_append(buffer, text)
}

@(private = "file")
add_rounding :: proc "contextless" (buffer: ^util.String_Buffer, rounding: ^Rounding) -> bool {
	switch rounding.kind {
	case .Static:
		return add(buffer, rz_il_float_stringify_rmode(rounding.value.static_mode))
	case .Dynamic:
		return add_pure(buffer, rounding.value.dynamic_mode)
	}
	util.warn_if_reached()
	return add(buffer, "invalid_rmode")
}

@(private = "file")
add_operand :: proc "contextless" (
	buffer: ^util.String_Buffer,
	operand: Operand,
	stringify_context: ^Stringify_Context,
) -> bool {
	switch op in operand.op {
	case ^Pure:
		return add_pure(buffer, op)
	case ^Effect:
		return add_effect(buffer, op, stringify_context)
	}
	return false
}

// Print (x glyph y), (x glyph y z), and with a rounding mode (mode x glyph y).
@(private = "file")
add_infix :: proc "contextless" (
	buffer: ^util.String_Buffer,
	glyph: cstring,
	list: Operands,
	stringify_context: ^Stringify_Context = nil,
) -> bool {
	add(buffer, "(") or_return
	if list.rounding != nil {
		add_rounding(buffer, list.rounding) or_return
		add(buffer, " ") or_return
	}
	add_operand(buffer, list.items[0], stringify_context) or_return
	add(buffer, " ") or_return
	add(buffer, glyph) or_return
	add(buffer, " ") or_return
	add_operand(buffer, list.items[1], stringify_context) or_return
	if list.count > 2 {
		add(buffer, " ") or_return
		add_operand(buffer, list.items[2], stringify_context) or_return
	}
	return add(buffer, ")")
}

// Print the conversion (x glyph width mode).
@(private = "file")
add_conversion :: proc "contextless" (
	buffer: ^util.String_Buffer,
	x: ^Pure,
	glyph, width: cstring,
	rounding: ^Rounding,
) -> bool {
	return(
		add(buffer, "(") &&
		add_pure(buffer, x) &&
		add(buffer, " ") &&
		add(buffer, glyph) &&
		add(buffer, width) &&
		add(buffer, " ") &&
		add_rounding(buffer, rounding) &&
		add(buffer, ")") \
	)
}

@(private = "file")
add_conversion_to_float :: proc "contextless" (
	buffer: ^util.String_Buffer,
	x: ^Pure,
	glyph: cstring,
	format: util.Float_Format,
	rounding: ^Rounding,
) -> bool {
	width := cstring(util.rz_float_format_subscript(format))
	defer util.free(rawptr(width))
	return width != nil && add_conversion(buffer, x, glyph, width, rounding)
}

@(private = "file")
add_conversion_to_int :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Pure, glyph: cstring) -> bool {
	args := &op.op.fcast_int
	width := cstring(util.rz_str_num_subscript(args.length))
	defer util.free(rawptr(width))
	return width != nil && add_conversion(buffer, args.x, glyph, width, &args.rounding)
}

@(private = "file")
add_bit_vector :: proc "contextless" (buffer: ^util.String_Buffer, value: ^util.Bit_Vector) -> bool {
	number := util.rz_bv_as_hex_string(value, false)
	defer util.free(rawptr(number))
	return number != nil && add(buffer, number) && bool(util.rz_str_append_num_subscript(buffer, value.len))
}

@(private = "file")
add_float :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Pure) -> bool {
	args := &op.op.float
	if args.bits == nil || args.bits.code != .Bitv {
		return add_pure(buffer, args.bits)
	}
	width := cstring(util.rz_float_format_subscript(args.format))
	defer util.free(rawptr(width))
	if width == nil {
		return false
	}
	number := util.rz_bv_as_hex_string(args.bits.op.bitv.value, false)
	defer util.free(rawptr(number))
	return number != nil && add(buffer, number) && add(buffer, ".f") && add(buffer, width)
}

@(private = "file")
add_unknown :: proc "contextless" (buffer: ^util.String_Buffer, code: u32) -> bool {
	util.warn_if_reached()
	return util.rz_strbuf_appendf(buffer, "?%u", code)
}

// An operand must not be missing.
@(private = "file")
add_missing :: proc "contextless" () -> bool {
	util.precondition(false, "operand is not nil")
	return false
}

@(private = "file")
add_pure :: proc "contextless" (buffer: ^util.String_Buffer, op: ^Pure) -> bool {
	if op == nil {
		return add_missing()
	}
	if !pure_is_known(op.code) {
		return add_unknown(buffer, u32(op.code))
	}
	glyph := pure_names[op.code].glyph
	args := &op.op
	#partial switch op.code {
	case .Var:
		return add(buffer, text_or_null(args.var.name))
	case .B0, .B1:
		return add(buffer, glyph)
	case .Bitv:
		return add_bit_vector(buffer, args.bitv.value)
	case .Let:
		add(buffer, "(") or_return
		add(buffer, text_or_null(args.let.name)) or_return
		add(buffer, " ") or_return
		add(buffer, glyph) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.let.value) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.let.body) or_return
		return add(buffer, ")")
	case .Inv, .Msb, .Lsb, .Neg, .Lognot, .Fbits, .Fneg:
		return add(buffer, glyph) && add_pure(buffer, args.unop.x)
	case .Is_Zero, .Is_Finite, .Is_Nan, .Is_Inf, .Is_Fzero, .Is_Fneg, .Is_Fpos:
		return add_pure(buffer, args.unop.x) && add(buffer, " ") && add(buffer, glyph)
	case .Fabs:
		return add(buffer, glyph) && add_pure(buffer, args.unop.x) && add(buffer, glyph)
	case .Fsucc, .Fpred:
		return add(buffer, glyph) && add(buffer, "(") && add_pure(buffer, args.unop.x) && add(buffer, ")")
	case .Cast:
		add(buffer, "(") or_return
		add_pure(buffer, args.cast_.value) or_return
		add(buffer, " ") or_return
		add(buffer, glyph) or_return
		util.rz_str_append_num_subscript(buffer, args.cast_.length) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.cast_.fill) or_return
		return add(buffer, ")")
	case .Float:
		return add_float(buffer, op)
	case .Fcast_Int, .Fcast_Sint:
		return add_conversion_to_int(buffer, op, glyph)
	case .Fcast_Float, .Fcast_Sfloat:
		cast_ := &args.fcast_float
		return add_conversion_to_float(buffer, cast_.bits, glyph, cast_.format, &cast_.rounding)
	case .Fconvert:
		convert := &args.fconvert
		return add_conversion_to_float(buffer, convert.x, glyph, convert.format, &convert.rounding)
	case .Fround, .Fsqrt, .Frsqrt:
		add(buffer, "(") or_return
		add_rounding(buffer, &args.unop_rounded.rounding) or_return
		add(buffer, " ") or_return
		add(buffer, glyph) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.unop_rounded.x) or_return
		return add(buffer, ")")
	case .Frequal:
		add(buffer, "(") or_return
		add(buffer, rz_il_float_stringify_rmode(args.frequal.x)) or_return
		add(buffer, " ") or_return
		add(buffer, glyph) or_return
		add(buffer, " ") or_return
		add(buffer, rz_il_float_stringify_rmode(args.frequal.y)) or_return
		return add(buffer, ")")
	case .Fexcept:
		add(buffer, "(") or_return
		add(buffer, rz_il_float_stringify_exception(args.fexcept.exception)) or_return
		add(buffer, " ") or_return
		add(buffer, glyph) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.fexcept.x) or_return
		return add(buffer, ")")
	case .Fmad:
		add(buffer, "(") or_return
		add_rounding(buffer, &args.fmad.rounding) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.fmad.x) or_return
		add(buffer, " * ") or_return
		add_pure(buffer, args.fmad.y) or_return
		add(buffer, " + ") or_return
		add_pure(buffer, args.fmad.z) or_return
		return add(buffer, ")")
	case .Frootn:
		list := operands_of_pure(op)
		list.items[0], list.items[1] = list.items[1], list.items[0]
		return add_infix(buffer, glyph, list)
	case .Load:
		add(buffer, "(") or_return
		add(buffer, glyph) or_return
		util.rz_str_append_num_subscript(buffer, args.load.memory) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.load.key) or_return
		return add(buffer, ")")
	case .Loadw:
		add(buffer, "(") or_return
		add(buffer, glyph) or_return
		util.rz_str_append_num_subscript(buffer, args.loadw.memory) or_return
		util.rz_strbuf_appendf(buffer, " %u ", args.loadw.n_bits) or_return
		add_pure(buffer, args.loadw.key) or_return
		return add(buffer, ")")
	}
	return add_infix(buffer, glyph, operands_of_pure(op))
}

// Print nested sequences without parentheses, but in lines of their own with an
// indentation which grows with the depth.
@(private = "file")
add_sequence :: proc "contextless" (
	buffer: ^util.String_Buffer,
	op: ^Effect,
	stringify_context: ^Stringify_Context,
	indentation: c.size_t,
) -> bool {
	is_sequence :: #force_inline proc "contextless" (op: ^Effect) -> bool {
		return op != nil && op.code == .Seq
	}
	x, y := op.op.seq.x, op.op.seq.y
	inner := indentation + stringify_context.indent_increment
	if is_sequence(x) {
		add_sequence(buffer, x, stringify_context, inner) or_return
	} else {
		add_effect(buffer, x, stringify_context) or_return
	}
	if is_sequence(x) || is_sequence(y) {
		util.rz_strbuf_appendf(buffer, "\n%*s", c.int(indentation), cstring("")) or_return
	} else {
		add(buffer, " ") or_return
	}
	if is_sequence(y) {
		return add_sequence(buffer, y, stringify_context, inner)
	}
	return add_effect(buffer, y, stringify_context)
}

@(private = "file")
add_effect :: proc "contextless" (
	buffer: ^util.String_Buffer,
	op: ^Effect,
	stringify_context: ^Stringify_Context,
) -> bool {
	if op == nil {
		return add_missing()
	}
	if !effect_is_known(op.code) {
		return add_unknown(buffer, u32(op.code))
	}
	glyph := effect_names[op.code].glyph
	args := &op.op
	switch op.code {
	case .Empty, .Nop:
		return add(buffer, glyph)
	case .Jmp:
		return add(buffer, glyph) && add_pure(buffer, args.jmp.destination)
	case .Store, .Storew:
		add(buffer, "(") or_return
		add(buffer, glyph) or_return
		util.rz_str_append_num_subscript(buffer, args.store.memory) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.store.value) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.store.key) or_return
	case .Set:
		add(buffer, "(") or_return
		add(buffer, text_or_null(args.set.name)) or_return
		add(buffer, " ") or_return
		add(buffer, glyph) or_return
		add(buffer, " ") or_return
		add_pure(buffer, args.set.x) or_return
	case .Goto:
		add(buffer, "(") or_return
		add(buffer, glyph) or_return
		add(buffer, text_or_null(args.goto_.label)) or_return
	case .Seq:
		add(buffer, "(") or_return
		add_sequence(buffer, op, stringify_context, stringify_context.indent) or_return
	case .Blk:
		add(buffer, "(") or_return
		add(buffer, text_or_null(args.blk.label)) or_return
		add(buffer, ": ") or_return
		add_effect(buffer, args.blk.data_effect, stringify_context) or_return
		add(buffer, " ") or_return
		add_effect(buffer, args.blk.control_effect, stringify_context) or_return
	case .Repeat, .Branch:
		return add_infix(buffer, glyph, operands_of_effect(op), stringify_context)
	}
	return add(buffer, ")")
}

// stringify_context is not used, it can be nil.
@(export)
rz_il_op_pure_stringify_unicode :: proc "c" (
	stringify_context: ^Stringify_Context,
	op: ^Pure,
	buffer: ^util.String_Buffer,
) -> bool {
	return util.precondition(op != nil && buffer != nil) && add_pure(buffer, op)
}

@(export)
rz_il_op_effect_stringify_unicode :: proc "c" (
	stringify_context: ^Stringify_Context,
	op: ^Effect,
	buffer: ^util.String_Buffer,
) -> bool {
	return(
		util.precondition(stringify_context != nil && op != nil && buffer != nil) &&
		add_effect(buffer, op, stringify_context) \
	)
}
