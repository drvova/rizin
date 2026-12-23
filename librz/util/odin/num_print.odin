// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_big_to_hexstr :: proc(big: Num_Big_Pointer) -> [^]u8 ---
	rz_big_to_decstr :: proc(big: Num_Big_Pointer) -> [^]u8 ---
	rz_big_decimal_to_str :: proc(decimal: Num_Decimal_Pointer) -> [^]u8 ---
	rz_big_decimal_to_double :: proc(decimal: Num_Decimal_Pointer) -> f64 ---
}

// Mirrors RzNumPrintOptions.
Num_Print_Options :: struct {
	// Print the width of bit vectors with subscript digits.
	utf8: c.bool,
}

#assert(size_of(Num_Print_Options) == 1)

// Returns a constant string.
@(export)
rz_num_error_name :: proc "c" (kind: Num_Error) -> cstring {
	switch kind {
	case .Ok:
		return "ok"
	case .Parse:
		return "parse"
	case .Empty:
		return "empty"
	case .Reserved_Word:
		return "reserved word"
	case .Undefined_Var:
		return "undefined variable"
	case .Div_Zero:
		return "division by zero"
	case .Overflow:
		return "overflow"
	case .Type_Mismatch:
		return "type mismatch"
	case .Timeout:
		return "timeout"
	case .Uncomputable:
		return "uncomputable"
	case .Not_Implemented:
		return "not implemented"
	case .Out_Of_Memory:
		return "out of memory"
	case .Depth:
		return "nesting too deep"
	}
	return "unknown"
}

// The sign of NaN depends on the C library and the processor.
@(private = "file")
without_nan_sign :: proc "contextless" (number: f64) -> f64 {
	return abs(number) if number != number else number
}

// Returns the characters which number consists of in memory, the lowest one first.
// It is empty if one of them, before the first 0, is not printable.
@(private = "file")
ascii_length :: proc "contextless" (bytes: []u8) -> int {
	for value, i in bytes {
		switch value {
		case 0:
			return i
		case ' ' ..= '~':
		case:
			return 0
		}
	}
	return len(bytes)
}

@(private = "file")
print_integer :: proc "contextless" (number: u64, buffer: ^String_Buffer) {
	if number >> 32 != 0 {
		rz_strbuf_appendf(buffer, "int64   %lld\n", c.longlong(number))
		rz_strbuf_appendf(buffer, "uint64  %llu\n", c.ulonglong(number))
	} else {
		rz_strbuf_appendf(buffer, "int32   %d\n", c.int(number))
		rz_strbuf_appendf(buffer, "uint32  %u\n", c.uint(number))
	}
	rz_strbuf_appendf(buffer, "hex     0x%llx\n", c.ulonglong(number))
	rz_strbuf_appendf(buffer, "octal   0%llo\n", c.ulonglong(number))
	text: [65]u8 = ---
	rz_num_units(raw_data(&text), 16, number)
	rz_strbuf_appendf(buffer, "unit    %s\n", raw_data(&text))
	rz_strbuf_appendf(buffer, "segment %04x:%04x\n", c.uint(u32(number >> 16) << 12), c.uint(number & 0xfff))
	bytes := transmute([8]u8)u64le(number)
	if length := ascii_length(bytes[:]); length != 0 {
		rz_strbuf_appendf(buffer, "string  \"%.*s\"\n", c.int(length), raw_data(&bytes))
	}
	rz_str_bits64(raw_data(&text), number)
	rz_strbuf_appendf(buffer, "binary  0b%s\n", raw_data(&text))
	rz_num_to_trits(raw_data(&text), number)
	rz_strbuf_appendf(buffer, "trits   0t%s\n", raw_data(&text))
}

@(private = "file")
print_big :: proc "contextless" (big: Num_Big_Pointer, buffer: ^String_Buffer) {
	if decimal := rz_big_to_decstr(big); decimal != nil {
		rz_strbuf_appendf(buffer, "decimal %s\n", decimal)
		free(decimal)
	}
	if text := rz_big_to_hexstr(big); text != nil {
		rz_strbuf_appendf(buffer, "hex     %s\n", text)
		length := len(string(cstring(text))) - len("0x") - (1 if text[0] == '-' else 0)
		rz_strbuf_appendf(buffer, "width   %d bits (approx)\n", c.int(length * 4))
		free(text)
	}
}

@(private = "file")
print_bits :: proc "contextless" (bits: ^Bit_Vector, buffer: ^String_Buffer, use_utf8: bool) {
	if bits == nil {
		rz_strbuf_append(buffer, "bitvec  (null)\n")
		return
	}
	width := rz_bv_len(bits)
	subscript := rz_bv_width_subscript(width) if use_utf8 else nil
	suffix := subscript if subscript != nil else cstring("")
	if text := rz_bv_as_hex_string(bits, true); text != nil {
		rz_strbuf_appendf(buffer, "hex     %s%s\n", text, suffix)
		free(rawptr(text))
	}
	if text := rz_bv_as_string(bits); text != nil {
		prefix := cstring("") if use_utf8 else cstring("0b")
		rz_strbuf_appendf(buffer, "binary  %s%s%s\n", prefix, text, suffix)
		free(rawptr(text))
	}
	rz_strbuf_appendf(buffer, "width   %u bits\n", width)
	free(rawptr(subscript))
}

// Append lines with several representations of the value, or one with its error.
@(export)
rz_num_value_print :: proc "c" (value: ^Num_Value, buffer: ^String_Buffer) {
	rz_num_value_print_ex(value, nil, buffer)
}

// Same as rz_num_value_print() with options, which can be nil.
@(export)
rz_num_value_print_ex :: proc "c" (value: ^Num_Value, options: ^Num_Print_Options, buffer: ^String_Buffer) {
	if !precondition(value != nil && buffer != nil) {
		return
	}
	if value.err != .Ok {
		rz_strbuf_appendf(buffer, "error   %s\n", rz_num_error_name(value.err))
		return
	}
	switch value.kind {
	case .Ut64:
		print_integer(value.val.n, buffer)
	case .Float:
		number := without_nan_sign(value.val.d)
		rz_strbuf_appendf(buffer, "float   %g\n", number)
		rz_strbuf_appendf(buffer, "scifmt  %.17g\n", number)
		rz_strbuf_appendf(buffer, "hex     0x%016llx\n", c.ulonglong(transmute(u64)number))
	case .Big_Decimal:
		decimal := value.val.big_decimal
		text := rz_big_decimal_to_str(decimal) if decimal != nil else nil
		rz_strbuf_appendf(buffer, "decimal %s\n", cstring(text) if text != nil else cstring("0"))
		free(text)
		rz_strbuf_appendf(buffer, "scifmt  %.17g\n", rz_big_decimal_to_double(decimal) if decimal != nil else 0)
	case .Big:
		print_big(value.val.big, buffer)
	case .Bit_Vector:
		print_bits(value.val.bit_vector, buffer, options != nil && bool(options.utf8))
	case .None:
		rz_strbuf_append(buffer, "kind    none\n")
	}
}

// Returns the value or its error in one line, to release with free().
@(export)
rz_num_value_tostring :: proc "c" (value: ^Num_Value) -> cstring {
	if !precondition(value != nil) {
		return nil
	}
	if value.err != .Ok {
		return rz_str_newf("error: %s", rz_num_error_name(value.err))
	}
	text: cstring
	fallback: cstring = "0x0"
	switch value.kind {
	case .Ut64:
		if value.negative {
			return rz_str_newf("-0x%llx", c.ulonglong(-value.val.n))
		}
		return rz_str_newf("0x%llx", c.ulonglong(value.val.n))
	case .Float:
		return rz_str_newf("%g", without_nan_sign(value.val.d))
	case .Big_Decimal:
		if value.val.big_decimal != nil {
			text = cstring(rz_big_decimal_to_str(value.val.big_decimal))
		}
		fallback = "0"
	case .Big:
		text = cstring(rz_big_to_hexstr(value.val.big))
	case .Bit_Vector:
		text = rz_bv_as_hex_string(value.val.bit_vector, true)
	case .None:
		fallback = "(none)"
	}
	return text if text != nil else rz_str_dup(fallback)
}
