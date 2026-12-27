// SPDX-FileCopyrightText: 2007-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Evaluation of expressions for rz-ax and the bases in which it prints them.
package rz_main

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// How the value of an expression is printed. "=c" selects a format by its character.
Ax_Format :: enum i8 {
	Invalid       = -1,
	None          = 0,
	Hexadecimal   = '0',
	Decimal       = 'I',
	Octal         = 'O',
	Binary        = 'B',
	Ternary       = 'T',
	// The value is the bit pattern of a float.
	Bits_To_Float = 'F',
	// The bit pattern of the value as a float.
	Float_To_Bits = 'l',
	Fraction      = 'f',
}

@(private = "file")
is_alphanumeric :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z':
		return true
	}
	return false
}

// Whether the last letter of text can be a suffix of a number, which it is not in
// hexadecimal numbers and in names.
ax_has_number_suffix :: proc "contextless" (text: cstring) -> bool {
	start := len(text)
	bytes := ([^]u8)(text)
	for start > 0 && (is_alphanumeric(bytes[start - 1]) || bytes[start - 1] == '.') {
		start -= 1
	}
	word := bytes[start:]
	return word[0] >= '0' && word[0] <= '9' && util.rz_num_base_prefix(cstring(word), nil, nil) != .Hex
}

// Prints an error if text is no expression or has unknown names, which rz-ax cannot
// look up anywhere. The caller finishes value if it is ok.
ax_evaluate :: proc "contextless" (num: ^util.Num, text: cstring) -> (value: util.Num_Value, ok: bool) {
	message: cstring
	if num != nil {
		num.nc.errors = 0
	}
	is_valid := util.rz_num_math_value(num, text, &value, &message)
	defer util.free(rawptr(message))
	if !is_valid {
		libc.fprintf(libc.stderr, "rz-ax: %s\n", message if message != nil else cstring("evaluation failed"))
		util.num_value_fini(&value)
		return
	}
	if num != nil && num.nc.errors != 0 {
		libc.fprintf(libc.stderr, "rz-ax: cannot resolve '%s'\n", text)
		util.num_value_fini(&value)
		return
	}
	return value, true
}

ax_evaluate_u64 :: proc "contextless" (num: ^util.Num, text: cstring) -> (number: u64, ok: bool) {
	value := ax_evaluate(num, text) or_return
	number = util.num_value_to_u64(&value)
	util.num_value_fini(&value)
	return number, true
}

@(private = "file")
print_float_bits :: proc "contextless" (value: f32) {
	libc.printf("Fx%08x\n", transmute(u32)value)
}

@(private = "file")
print_all_of_value :: proc "contextless" (value: ^util.Num_Value) {
	buffer := util.rz_strbuf_new(nil)
	if buffer == nil {
		return
	}
	util.rz_num_value_print(value, buffer)
	text := util.rz_strbuf_drain(buffer)
	libc.printf("%s", text)
	util.free(text)
}

// The bytes of a number which fits in 32 bits stay in the lower half.
@(private = "file")
swap_bytes :: proc "contextless" (number: u64) -> u64 {
	swapped := intrinsics.byte_swap(number)
	return swapped if u32(swapped) != 0 else swapped >> 32
}

@(private = "file")
print_number :: proc "contextless" (num: ^util.Num, number: u64, is_negative: bool, format: Ax_Format) {
	digits: [util.BV_SMALL_BITS + 1]u8
	#partial switch format {
	case .Decimal:
		libc.printf("%lld\n", i64(number))
	case .Hexadecimal:
		if is_negative {
			libc.printf("-0x%llx\n", -number)
		} else {
			libc.printf("0x%llx\n", number)
		}
	case .Bits_To_Float:
		libc.printf("%ff\n", f64(transmute(f32)u32(number)))
	case .Fraction:
		libc.printf("%.01lf\n", num.fvalue)
	case .Float_To_Bits:
		print_float_bits(f32(i64(number)) if is_negative else f32(number))
	case .Octal:
		libc.printf("0%llo\n", number)
	case .Binary:
		if number == 0 {
			libc.printf("0b\n")
			return
		}
		util.rz_num_to_bits(&digits[0], number)
		libc.printf("%sb\n", &digits[0])
	case .Ternary:
		if number == 0 {
			libc.printf("0t\n")
			return
		}
		util.rz_num_to_trits(&digits[0], number)
		libc.printf("%st\n", &digits[0])
	case:
		libc.fprintf(libc.stderr, "Unknown output mode %d\n", c.int(format))
	}
}

// Evaluates text and prints it in forced, or else in format. Fractions and numbers with
// more than 64 bits are printed in all formats at once. Returns false after an error.
ax_print_expression :: proc "contextless" (
	num: ^util.Num,
	text: cstring,
	format, forced: Ax_Format,
	swap_endian: bool,
) -> bool {
	if forced == .Invalid {
		return false
	}
	value := ax_evaluate(num, text) or_return
	defer util.num_value_fini(&value)
	format := forced if forced != .None else format
	if value.kind == .Float && format == .Float_To_Bits {
		print_float_bits(f32(value.val.d))
		return true
	}
	if value.kind != .Ut64 {
		print_all_of_value(&value)
		return true
	}
	number := value.val.n
	is_negative := bool(value.negative)
	num.value = number
	if swap_endian {
		number = swap_bytes(number)
		is_negative = false
		// The result is no longer the other base of a literal.
		if format == .Decimal && forced == .None {
			format = .Hexadecimal
		}
	}
	print_number(num, number, is_negative, format)
	return true
}
