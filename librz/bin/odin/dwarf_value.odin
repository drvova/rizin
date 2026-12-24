// SPDX-FileCopyrightText: 2023 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_bin

import "base:intrinsics"
import "core:c"
import util "rz:util/odin"

@(private = "file")
Number_Class :: enum {
	// Not a number, or one with 128 bits.
	None,
	Generic,
	Signed,
	Unsigned,
	Float,
}

@(private = "file")
class_of :: proc "contextless" (type: Dwarf_Value_Type) -> Number_Class {
	switch type {
	case .Generic:
		return .Generic
	case .I8, .I16, .I32, .I64:
		return .Signed
	case .U8, .U16, .U32, .U64:
		return .Unsigned
	case .F32, .F64:
		return .Float
	case .I128, .U128, .Location:
	}
	return .None
}

@(private = "file")
address_bits :: proc "contextless" (address_mask: u64) -> u64 {
	return 64 - intrinsics.count_leading_zeros(address_mask)
}

// 0 for types which are not supported.
@(private = "file")
bits_of :: proc "contextless" (type: Dwarf_Value_Type, address_mask: u64) -> u64 {
	switch type {
	case .Generic:
		return address_bits(address_mask)
	case .I8, .U8:
		return 8
	case .I16, .U16:
		return 16
	case .I32, .U32, .F32:
		return 32
	case .I64, .U64, .F64:
		return 64
	case .I128, .U128, .Location:
	}
	return 0
}

// Generic values are signed for some operations.
@(private = "file")
sign_extend :: proc "contextless" (value, address_mask: u64) -> i64 {
	sign := address_mask >> 1 + 1
	return i64(((value & address_mask) ~ sign) - sign)
}

// Returns the number, with a sign extension to 64 bits. Only for integers.
value_to_u64 :: proc "contextless" (value: ^Dwarf_Value, address_mask: u64) -> (number: u64, ok: bool) {
	switch value.type {
	case .Generic:
		return value.generic & address_mask, true
	case .I8:
		return u64(value.as_i8), true
	case .U8:
		return u64(value.as_u8), true
	case .I16:
		return u64(value.as_i16), true
	case .U16:
		return u64(value.as_u16), true
	case .I32:
		return u64(value.as_i32), true
	case .U32:
		return u64(value.as_u32), true
	case .I64:
		return u64(value.as_i64), true
	case .U64:
		return value.as_u64, true
	case .F32, .F64, .I128, .U128, .Location:
	}
	return 0, false
}

// Returns a value with the low bits of the number, or the nearest float.
value_from_u64 :: proc "contextless" (type: Dwarf_Value_Type, number: u64) -> (value: Dwarf_Value, ok: bool) {
	value.type = type
	switch type {
	case .Generic:
		value.generic = number
	case .I8:
		value.as_i8 = i8(number)
	case .U8:
		value.as_u8 = u8(number)
	case .I16:
		value.as_i16 = i16(number)
	case .U16:
		value.as_u16 = u16(number)
	case .I32:
		value.as_i32 = i32(number)
	case .U32:
		value.as_u32 = u32(number)
	case .I64:
		value.as_i64 = i64(number)
	case .U64:
		value.as_u64 = number
	case .F32:
		value.as_f32 = f32(number)
	case .F64:
		value.as_f64 = f64(number)
	case .I128, .U128, .Location:
		return {}, false
	}
	return value, true
}

// Returns the nearest number of the type, 0 for NaN.
@(private = "file")
float_to :: proc "contextless" ($T: typeid, number: f64) -> T {
	switch {
	case number != number:
		return 0
	case number <= f64(min(T)):
		return min(T)
	case number >= f64(max(T)):
		// The conversion can round it up to max(T) + 1.
		return max(T)
	}
	return T(number)
}

@(private = "file")
value_from_f64 :: proc "contextless" (type: Dwarf_Value_Type, number: f64) -> (value: Dwarf_Value, ok: bool) {
	value.type = type
	switch type {
	case .Generic:
		value.generic = float_to(u64, number)
	case .I8:
		value.as_i8 = float_to(i8, number)
	case .U8:
		value.as_u8 = float_to(u8, number)
	case .I16:
		value.as_i16 = float_to(i16, number)
	case .U16:
		value.as_u16 = float_to(u16, number)
	case .I32:
		value.as_i32 = float_to(i32, number)
	case .U32:
		value.as_u32 = float_to(u32, number)
	case .I64:
		value.as_i64 = float_to(i64, number)
	case .U64:
		value.as_u64 = float_to(u64, number)
	case .F32:
		value.as_f32 = f32(number)
	case .F64:
		value.as_f64 = number
	case .I128, .U128, .Location:
		return {}, false
	}
	return value, true
}

// Reads a value of the type. A float is read as an integer and converted.
value_read :: proc "contextless" (
	reader: ^Endian_Reader,
	type: Dwarf_Value_Type,
) -> (
	value: Dwarf_Value,
	ok: bool,
) {
	number: u64
	switch type {
	case .I8, .U8:
		number = u64(reader_read(reader, u8) or_return)
	case .I16, .U16:
		number = u64(reader_read(reader, u16) or_return)
	case .I32, .U32, .F32:
		number = u64(reader_read(reader, u32) or_return)
	case .I64, .U64, .F64:
		number = reader_read(reader, u64) or_return
	case .I128, .U128:
		log_error("I128/U128 not supported\n", #procedure)
		return
	case .Generic, .Location:
		return
	}
	return value_from_u64(type, number)
}

// Converts the number to another type.
value_convert :: proc "contextless" (
	value: ^Dwarf_Value,
	type: Dwarf_Value_Type,
	address_mask: u64,
) -> (
	Dwarf_Value,
	bool,
) {
	#partial switch value.type {
	case .F32:
		return value_from_f64(type, f64(value.as_f32))
	case .F64:
		return value_from_f64(type, value.as_f64)
	}
	number, _ := value_to_u64(value, address_mask)
	return value_from_u64(type, number)
}

// Uses the bits as a value of another type, which has to have the same size.
value_reinterpret :: proc "contextless" (
	value: ^Dwarf_Value,
	type: Dwarf_Value_Type,
	address_mask: u64,
) -> (
	result: Dwarf_Value,
	ok: bool,
) {
	if bits_of(value.type, address_mask) != bits_of(type, address_mask) {
		return
	}
	number := value_to_u64(value, address_mask) or_return
	return value_from_u64(type, number)
}

// Returns the result of .Abs, .Neg or .Not.
value_unary :: proc "contextless" (
	op: Dwarf_Op,
	value: ^Dwarf_Value,
	address_mask: u64,
) -> (
	result: Dwarf_Value,
	ok: bool,
) {
	if op == .Not {
		number := value_to_u64(value, address_mask) or_return
		return value_from_u64(value.type, ~number)
	}
	number: i64
	switch class_of(value.type) {
	case .Generic:
		number = sign_extend(value.generic, address_mask)
	case .Signed:
		bits, _ := value_to_u64(value, address_mask)
		number = i64(bits)
	case .Float:
		result = value^
		if value.type == .F32 {
			result.as_f32 = -value.as_f32 if op == .Neg else abs(value.as_f32)
		} else {
			result.as_f64 = -value.as_f64 if op == .Neg else abs(value.as_f64)
		}
		return result, true
	case .Unsigned, .None:
		return
	}
	// The smallest number wraps around.
	return value_from_u64(value.type, u64(-number if op == .Neg || number < 0 else number))
}

@(private = "file")
float_arithmetic :: proc "contextless" (op: Dwarf_Op, a, b: $T) -> (result: T, ok: bool) {
	#partial switch op {
	case .Plus:
		return a + b, true
	case .Minus:
		return a - b, true
	case .Mul:
		return a * b, true
	case .Div:
		if b != 0 {
			return a / b, true
		}
	}
	return
}

@(private = "file")
integer_arithmetic :: proc "contextless" (
	op: Dwarf_Op,
	type: Dwarf_Value_Type,
	a, b, address_mask: u64,
) -> (
	result: u64,
	ok: bool,
) {
	is_generic := type == .Generic
	mask := address_mask if is_generic else max(u64)
	#partial switch op {
	case .Plus:
		return (a + b) & mask, true
	case .Minus:
		return (a - b) & mask, true
	case .Mul:
		return (a * b) & mask, true
	case .And:
		return a & b, true
	case .Or:
		return a | b, true
	case .Xor:
		return a ~ b, true
	case .Div, .Mod:
		if b == 0 {
			return
		}
	case:
		return
	}

	// Generic values are only signed for the division.
	is_signed := class_of(type) == .Signed || is_generic && op == .Div
	if !is_signed {
		return a / b if op == .Div else a % b, true
	}
	dividend := sign_extend(a, mask)
	divisor := sign_extend(b, mask)
	if divisor == -1 {
		// The quotient of the smallest number wraps around.
		return u64(-dividend) if op == .Div else 0, true
	}
	return u64(dividend / divisor if op == .Div else dividend % divisor), true
}

@(private = "file")
shift :: proc "contextless" (
	op: Dwarf_Op,
	value, distance: ^Dwarf_Value,
	address_mask: u64,
) -> (
	result: Dwarf_Value,
	ok: bool,
) {
	// All bits of a generic distance count.
	count := value_to_u64(distance, max(u64)) or_return
	if class_of(distance.type) == .Signed && i64(count) < 0 {
		return
	}
	class := class_of(value.type)
	number, is_integer := value_to_u64(value, address_mask)
	if !is_integer {
		if op == .Shl {
			util.rz_log(#procedure, #file, #line, .Verbose, nil, "Value_shl: unknown type %d\n", value.type)
		}
		return
	}
	bits := bits_of(value.type, address_mask)
	#partial switch op {
	case .Shl:
		return value_from_u64(value.type, number << count if count < bits else 0)
	case .Shr:
		if class == .Signed {
			return
		}
		return value_from_u64(value.type, number >> count if count < bits else 0)
	case .Shra:
		if class == .Unsigned {
			return
		}
		signed := sign_extend(number, address_mask) if class == .Generic else i64(number)
		return value_from_u64(value.type, u64(signed >> min(count, 63)))
	}
	return
}

@(private = "file")
compare :: proc "contextless" (op: Dwarf_Op, a, b: $T) -> bool {
	#partial switch op {
	case .Eq:
		return a == b
	case .Ge:
		return a >= b
	case .Gt:
		return a > b
	case .Le:
		return a <= b
	case .Lt:
		return a < b
	}
	return a != b
}

// Returns a generic 0 or 1. Values of different types always yield 0.
@(private = "file")
comparison :: proc "contextless" (op: Dwarf_Op, a, b: ^Dwarf_Value, address_mask: u64) -> Dwarf_Value {
	result: bool
	if a.type == b.type {
		x, _ := value_to_u64(a, address_mask)
		y, _ := value_to_u64(b, address_mask)
		switch class_of(a.type) {
		case .Generic:
			result = compare(op, sign_extend(x, address_mask), sign_extend(y, address_mask))
		case .Signed:
			result = compare(op, i64(x), i64(y))
		case .Unsigned:
			result = compare(op, x, y)
		case .Float:
			if a.type == .F32 {
				result = compare(op, a.as_f32, b.as_f32)
			} else {
				result = compare(op, a.as_f64, b.as_f64)
			}
		case .None:
			util.warn_if_reached()
		}
	}
	return {type = .Generic, generic = u64(result)}
}

// Returns the result of an operation with two operands. a was pushed first.
value_binary :: proc "contextless" (
	op: Dwarf_Op,
	a, b: ^Dwarf_Value,
	address_mask: u64,
) -> (
	result: Dwarf_Value,
	ok: bool,
) {
	#partial switch op {
	case .Eq, .Ge, .Gt, .Le, .Lt, .Ne:
		return comparison(op, a, b, address_mask), true
	case .Shl, .Shr, .Shra:
		return shift(op, a, b, address_mask)
	}
	if a.type != b.type {
		return
	}
	#partial switch a.type {
	case .F32:
		result.type = .F32
		result.as_f32, ok = float_arithmetic(op, a.as_f32, b.as_f32)
		return
	case .F64:
		result.type = .F64
		result.as_f64, ok = float_arithmetic(op, a.as_f64, b.as_f64)
		return
	}
	x := value_to_u64(a, address_mask) or_return
	y := value_to_u64(b, address_mask) or_return
	number := integer_arithmetic(op, a.type, x, y, address_mask) or_return
	return value_from_u64(a.type, number)
}

value_fini :: proc "contextless" (value: ^Dwarf_Value) {
	if value.type == .Location {
		rz_bin_dwarf_location_free(value.location)
	}
	value^ = {}
}

value_clone :: proc "contextless" (value: ^Dwarf_Value) -> Dwarf_Value {
	clone := value^
	if clone.type == .Location {
		clone.location = rz_bin_dwarf_location_clone(value.location)
	}
	return clone
}

@(private = "file", rodata)
TYPE_NAMES := [Dwarf_Value_Type]cstring {
	.Generic  = "GENERIC",
	.I8       = "I8",
	.U8       = "U8",
	.I16      = "I16",
	.U16      = "U16",
	.I32      = "I32",
	.U32      = "U32",
	.F32      = "F32",
	.I64      = "I64",
	.U64      = "U64",
	.F64      = "F64",
	.I128     = "I128",
	.U128     = "U128",
	.Location = "LOCATION",
}

value_dump :: proc "contextless" (value: ^Dwarf_Value, sb: ^util.String_Buffer, options: ^Dwarf_Dump_Options) {
	switch value.type {
	case .Generic:
		util.rz_strbuf_appendf(sb, "+%llx", value.generic)
	case .I8:
		util.rz_strbuf_appendf(sb, "%+d", c.int(value.as_i8))
	case .I16:
		util.rz_strbuf_appendf(sb, "%+d", c.int(value.as_i16))
	case .I32:
		util.rz_strbuf_appendf(sb, "%+d", value.as_i32)
	case .I64:
		util.rz_strbuf_appendf(sb, "%+lld", value.as_i64)
	case .U8, .U16, .U32, .U64:
		number, _ := value_to_u64(value, max(u64))
		util.rz_strbuf_appendf(sb, "+%llu", number)
	case .F32:
		util.rz_strbuf_appendf(sb, "%+f", f64(value.as_f32))
	case .F64:
		util.rz_strbuf_appendf(sb, "%+f", value.as_f64)
	case .Location:
		rz_bin_dwarf_location_dump(value.location, sb, options)
	case .I128, .U128:
		util.rz_strbuf_append(sb, "<unimplemented>")
	case:
		util.rz_strbuf_append(sb, "<err:invalid value type>")
		return
	}
	if options.value_detail {
		util.rz_strbuf_appendf(sb, " : %s", TYPE_NAMES[value.type])
	}
}
