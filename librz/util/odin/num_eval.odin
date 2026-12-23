// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_time_now_mono :: proc() -> u64 ---
	rz_big_new :: proc() -> Num_Big_Pointer ---
	rz_big_free :: proc(big: Num_Big_Pointer) ---
	rz_big_to_hexstr :: proc(big: Num_Big_Pointer) -> [^]u8 ---
	rz_big_add :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_sub :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_mul :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_div :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_mod :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_and :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_or :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_xor :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_pow :: proc(result, a, b: Num_Big_Pointer) ---
	rz_big_lshift :: proc(result, a: Num_Big_Pointer, count: c.size_t) ---
	rz_big_rshift :: proc(result, a: Num_Big_Pointer, count: c.size_t) ---
	rz_big_decimal_new_from_int :: proc(value: i64) -> Num_Decimal_Pointer ---
	rz_big_decimal_free :: proc(decimal: Num_Decimal_Pointer) ---
	rz_big_decimal_is_zero :: proc(decimal: Num_Decimal_Pointer) -> c.bool ---
	rz_big_decimal_neg :: proc(decimal: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_add :: proc(a, b: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_sub :: proc(a, b: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_mul :: proc(a, b: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_div :: proc(a, b: Num_Decimal_Pointer, precision: u32) -> Num_Decimal_Pointer ---
}

// Trees which are deeper are rejected, so that long chains of operators do not
// exhaust small stacks.
NUM_MAX_DEPTH :: 256

// Mirrors RZ_BIG_DECIMAL_DEFAULT_PREC.
@(private = "file")
DECIMAL_PRECISION :: 34

// Reads length bytes at address into buffer and returns how many it could read.
Num_Read :: proc "c" (user: rawptr, address: u64, buffer: [^]u8, length: c.size_t) -> u64

// Mirrors RzNumMathOptions.
Num_Math_Options :: struct {
	// 0 for no limit.
	timeout_ms:   u64,
	functions:    ^Num_Function_Registry,
	io_read:      Num_Read,
	io_read_user: rawptr,
	// Keeps the variables, if set. See rz_num_value_store_new().
	variables:    ^HtSP,
}

when size_of(rawptr) == 8 {
	#assert(offset_of(Num_Math_Options, functions) == 8)
	#assert(offset_of(Num_Math_Options, io_read) == 16)
	#assert(offset_of(Num_Math_Options, io_read_user) == 24)
	#assert(offset_of(Num_Math_Options, variables) == 32)
	#assert(size_of(Num_Math_Options) == 40)
}

// The state of an evaluation. After an error, no further node is evaluated.
Num_Evaluator :: struct {
	num:                 ^Num,
	source:              cstring,
	options:             Num_Math_Options,
	owns_variables:      bool,
	error_kind:          Num_Error,
	// Can be nil without memory.
	error:               cstring,
	// In microseconds of rz_time_now_mono(), 0 for none.
	deadline:            u64,
	nodes_until_timeout: u32,
	depth:               u32,
}

num_failed :: #force_inline proc "contextless" (evaluator: ^Num_Evaluator) -> bool {
	return evaluator.error_kind != .Ok
}

// Record an error and take message. Only the first error is kept.
@(cold)
num_fail :: #force_no_inline proc "contextless" (evaluator: ^Num_Evaluator, kind: Num_Error, message: cstring) {
	if num_failed(evaluator) {
		free(rawptr(message))
		return
	}
	evaluator.error_kind = kind
	evaluator.error = message
}

@(cold)
num_fail_memory :: #force_no_inline proc "contextless" (
	evaluator: ^Num_Evaluator,
	message: cstring = "out of memory",
) {
	num_fail(evaluator, .Out_Of_Memory, rz_str_dup(message))
}

@(private = "file")
fail_division :: proc "contextless" (evaluator: ^Num_Evaluator, set_flag: bool) {
	if set_flag && evaluator.num != nil {
		evaluator.num.dbz = 1
	}
	num_fail(evaluator, .Div_Zero, rz_str_dup("division by zero"))
}

@(private = "file")
fail_modulo :: proc "contextless" (evaluator: ^Num_Evaluator) {
	num_fail(evaluator, .Div_Zero, rz_str_dup("modulo by zero"))
}

num_checked_bits :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	bits: ^Bit_Vector,
	message: cstring = "out of memory",
) -> Num_Value {
	if bits == nil {
		num_fail_memory(evaluator, message)
		return num_from_u64(0)
	}
	return num_from_bits(bits)
}

num_checked_decimal :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	decimal: Num_Decimal_Pointer,
	message: cstring = "out of memory",
) -> Num_Value {
	if decimal == nil {
		num_fail_memory(evaluator, message)
		return num_from_u64(0)
	}
	return num_from_decimal(decimal)
}

@(private = "file")
is_reserved_word :: proc "contextless" (name: string) -> bool {
	switch name {
	case "mod", "log", "le", "be", "sdiv", "smod", "sar":
		return true
	}
	return false
}

// Read a name like "beach" as 0xbeac.
@(private = "file")
parse_hex_name :: proc "contextless" (name: string) -> (value: u64, ok: bool) {
	last := len(name) - 1
	if last < 1 || name[last] | 0x20 != 'h' {
		return 0, false
	}
	for digit in transmute([]u8)name[:last] {
		number: u8
		if rz_hex_to_byte(&number, digit) || value >> 60 != 0 {
			return 0, false
		}
		value = value << 4 | u64(number)
	}
	return value, true
}

@(private = "file")
eval_variable :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> Num_Value {
	text := num_node_text(node, evaluator.source)
	if is_reserved_word(text) {
		num_fail(
			evaluator,
			.Reserved_Word,
			rz_str_newf(
				"reserved word '%.*s' cannot be used as an identifier",
				c.int(len(text)),
				raw_data(text),
			),
		)
		return num_from_u64(0)
	}
	name := rz_str_ndup(raw_data(text), len(text))
	if name == nil {
		num_fail_memory(evaluator)
		return num_from_u64(0)
	}
	defer free(rawptr(name))
	if evaluator.options.variables != nil {
		if stored := (^Num_Value)(ht_sp_find(evaluator.options.variables, name, nil)); stored != nil {
			value, ok := num_value_clone(stored)
			if !ok {
				num_fail_memory(evaluator)
				return num_from_u64(0)
			}
			return value
		}
	}
	num := evaluator.num
	if num != nil && num.callback != nil {
		ok: c.int
		value := num.callback(num.userptr, name, &ok)
		if ok != 0 {
			return num_from_u64(value)
		}
	}
	if value, ok := parse_hex_name(text); ok {
		rz_log(
			#procedure,
			#file,
			#line,
			.Warn,
			nil,
			"'%s' uses the deprecated trailing-'h' hex form; use the 0x prefix (0x%.*s) instead\n",
			name,
			c.int(len(text) - 1),
			name,
		)
		return num_from_u64(value)
	}
	// An unknown name is 0, so that "name + 4" has a value. Callers which need to
	// know, like the seek command, check nc.errors.
	if num != nil {
		num.nc.errors = 1
	}
	return num_from_u64(0)
}

@(private = "file")
eval_special_variable :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> Num_Value {
	text := num_node_text(node, evaluator.source)
	name := rz_str_ndup(raw_data(text), len(text))
	if name == nil {
		num_fail_memory(evaluator)
		return num_from_u64(0)
	}
	defer free(rawptr(name))
	if num := evaluator.num; num != nil && num.callback != nil {
		ok: c.int
		value := num.callback(num.userptr, name, &ok)
		if ok != 0 {
			return num_from_u64(value)
		}
	}
	num_fail(evaluator, .Undefined_Var, rz_str_newf("unknown special variable: %s", name))
	return num_from_u64(0)
}

@(private = "file")
Big_Operation :: proc "c" (result, a, b: Num_Big_Pointer)

// Apply operation, which takes the sign of integers into account if is_signed.
@(private = "file")
apply_big :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	a, b: ^Num_Value,
	operation: Big_Operation,
	is_signed: bool,
) -> Num_Value {
	if !is_signed && (num_value_is_negative_big(a) || num_value_is_negative_big(b)) {
		num_fail(
			evaluator,
			.Type_Mismatch,
			rz_str_dup("bitwise operators are not defined on negative big numbers"),
		)
		return num_from_u64(0)
	}
	x, y := num_operand_big(a, is_signed), num_operand_big(b, is_signed)
	result := rz_big_new()
	defer {
		rz_big_free(x)
		rz_big_free(y)
	}
	if x == nil || y == nil || result == nil {
		rz_big_free(result)
		num_fail_memory(evaluator, "out of memory in bignum operation")
		return num_from_u64(0)
	}
	operation(result, x, y)
	return num_from_big_reduced(result)
}

@(private = "file")
shift_big :: proc "contextless" (evaluator: ^Num_Evaluator, a, b: ^Num_Value, is_left: bool) -> Num_Value {
	if num_value_is_negative_big(a) || num_value_is_negative_big(b) {
		num_fail(evaluator, .Type_Mismatch, rz_str_dup("shifts are not defined on negative big numbers"))
		return num_from_u64(0)
	}
	// A big count exceeds the size of every number.
	count := max(u64) if b.kind == .Big else num_operand_u64(b)
	count = min(count, NUM_BIG_BITS)
	x := num_operand_big(a, false)
	result := rz_big_new()
	defer rz_big_free(x)
	if x == nil || result == nil {
		rz_big_free(result)
		num_fail_memory(evaluator, "out of memory in bignum shift")
		return num_from_u64(0)
	}
	if is_left {
		rz_big_lshift(result, x, c.size_t(count))
	} else {
		rz_big_rshift(result, x, c.size_t(count))
	}
	return num_from_big_reduced(result)
}

@(private = "file")
apply_decimal :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	a, b: ^Num_Value,
	operator: Num_Node_Kind,
) -> Num_Value {
	NO_MEMORY :: "out of memory in decimal operation"
	x, y := num_operand_decimal(a), num_operand_decimal(b)
	defer {
		rz_big_decimal_free(x)
		rz_big_decimal_free(y)
	}
	if x == nil || y == nil {
		num_fail_memory(evaluator, NO_MEMORY)
		return num_from_u64(0)
	}
	result: Num_Decimal_Pointer
	#partial switch operator {
	case .Sum:
		result = rz_big_decimal_add(x, y)
	case .Subtraction:
		result = rz_big_decimal_sub(x, y)
	case .Product:
		result = rz_big_decimal_mul(x, y)
	case:
		if rz_big_decimal_is_zero(y) {
			fail_division(evaluator, true)
			return num_checked_decimal(evaluator, rz_big_decimal_new_from_int(0))
		}
		result = rz_big_decimal_div(x, y, DECIMAL_PRECISION)
	}
	return num_checked_decimal(evaluator, result, NO_MEMORY)
}

@(private = "file")
rotate_bits :: proc "contextless" (bits: ^Bit_Vector, count: u32, is_left: bool) -> ^Bit_Vector {
	result := rz_bv_dup(bits)
	if result == nil || count == 0 {
		return result
	}
	wrapped := rz_bv_dup(bits)
	if wrapped == nil {
		rz_bv_free(result)
		return nil
	}
	defer rz_bv_free(wrapped)
	if is_left {
		rz_bv_lshift(result, count)
		rz_bv_rshift(wrapped, rz_bv_len(bits) - count)
	} else {
		rz_bv_rshift(result, count)
		rz_bv_lshift(wrapped, rz_bv_len(bits) - count)
	}
	rz_bv_or_inplace(result, wrapped)
	return result
}

// Exponentiation by squaring, which wraps at the width of the vectors.
@(private = "file")
raise_bits :: proc "contextless" (evaluator: ^Num_Evaluator, base, exponent: ^Bit_Vector) -> Num_Value {
	width := rz_bv_len(base)
	if width > 64 && width - rz_bv_clz(exponent) > 64 {
		num_fail(evaluator, .Not_Implemented, rz_str_dup("** exponent does not fit a 64-bit value"))
		return num_from_u64(0)
	}
	result, power := rz_bv_new_from_ut64(width, 1), rz_bv_dup(base)
	defer rz_bv_free(power)
	for rest := rz_bv_to_ut64(exponent); rest != 0 && result != nil && power != nil; {
		if rest & 1 != 0 {
			product := rz_bv_mul(result, power)
			rz_bv_free(result)
			result = product
		}
		rest >>= 1
		if rest != 0 {
			square := rz_bv_mul(power, power)
			rz_bv_free(power)
			power = square
		}
	}
	if power == nil {
		rz_bv_free(result)
		result = nil
	}
	return num_checked_bits(evaluator, result, "out of memory in bitvector operation")
}

// Apply an operator to operands of which at least one is a bit vector. The result
// has the width of the wider one.
@(private = "file")
apply_bits :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	a, b: ^Num_Value,
	operator: Num_Node_Kind,
) -> Num_Value {
	NO_MEMORY :: "out of memory in bitvector operation"
	width := num_common_width(a, b)
	x, y := num_operand_bits(a, width), num_operand_bits(b, width)
	defer {
		rz_bv_free(x)
		rz_bv_free(y)
	}
	if x == nil || y == nil {
		num_fail_memory(evaluator, NO_MEMORY)
		return num_from_u64(0)
	}
	result: ^Bit_Vector
	#partial switch operator {
	case .Sum:
		result = rz_bv_add(x, y, nil)
	case .Subtraction:
		result = rz_bv_sub(x, y, nil)
	case .Product:
		result = rz_bv_mul(x, y)
	case .Division, .Signed_Division:
		if rz_bv_is_zero_vector(y) {
			fail_division(evaluator, false)
			return num_from_u64(0)
		}
		result = rz_bv_div(x, y) if operator == .Division else rz_bv_sdiv(x, y)
	case .Modulo, .Signed_Modulo:
		if rz_bv_is_zero_vector(y) {
			fail_modulo(evaluator)
			return num_from_u64(0)
		}
		result = rz_bv_mod(x, y) if operator == .Modulo else rz_bv_smod(x, y)
	case .Logical_And:
		result = rz_bv_and(x, y)
	case .Logical_Or:
		result = rz_bv_or(x, y)
	case .Logical_Xor:
		result = rz_bv_xor(x, y)
	case .Logical_Shl, .Logical_Shr, .Arith_Shr:
		result = rz_bv_dup(x)
		if result == nil {
			break
		}
		count := u32(rz_bv_to_ut64(y))
		#partial switch operator {
		case .Logical_Shl:
			rz_bv_lshift(result, count)
		case .Logical_Shr:
			rz_bv_rshift(result, count)
		case:
			rz_bv_arshift(result, count)
		}
	case .Logical_Rol, .Logical_Ror:
		result = rotate_bits(x, u32(rz_bv_to_ut64(y) % u64(width)), operator == .Logical_Rol)
	case .Exponent:
		return raise_bits(evaluator, x, y)
	case:
		// The logarithm
		base, argument := bits_to_f64(x), bits_to_f64(y)
		quotient := libc.log(argument) / libc.log(base) if base > 1 && argument > 0 else 0
		result = rz_bv_new_from_ut64(width, u64(quotient) if quotient >= 0 && quotient < (1 << 64) else 0)
	}
	return num_checked_bits(evaluator, result, NO_MEMORY)
}

// Returns whether the power of an integer is exact, whose highest bit is a sign.
@(private = "file")
power_fits_big :: proc "contextless" (base: ^Num_Value, exponent: u64) -> bool {
	// The highest bits of the magnitude, and the number of bits below them.
	top: u64
	lower_bits := 0
	if base.kind == .Ut64 {
		top = -base.val.n if i64(base.val.n) < 0 else base.val.n
	} else {
		text := rz_big_to_hexstr(base.val.big)
		if text == nil {
			return false
		}
		defer free(text)
		digits := num_hex_digits(string(cstring(text)))
		used := min(len(digits), 16)
		for digit in transmute([]u8)digits[:used] {
			nibble: u8
			rz_hex_to_byte(&nibble, digit)
			top = top << 4 | u64(nibble)
		}
		lower_bits = (len(digits) - used) * 4
	}
	switch {
	case exponent > NUM_BIG_BITS:
		return false
	case lower_bits == 0 && top <= 1:
		return true
	case exponent * u64(lower_bits + 64 - int(intrinsics.count_leading_zeros(top))) <= NUM_BIG_BITS:
		return true
	}
	// The logarithm is exact for powers of 2. The margin covers the error for others.
	MARGIN :: 1e-6
	return f64(exponent) * (libc.log2(f64(top)) + f64(lower_bits)) < NUM_BIG_BITS - MARGIN
}

// Both operands are signed here, so that -76 ** 2 is 5776. The result is exact if it
// fits, and otherwise the f64 closest to it.
@(private = "file")
raise :: proc "contextless" (evaluator: ^Num_Evaluator, a, b: ^Num_Value) -> Num_Value {
	is_exact := a.kind == .Ut64 || a.kind == .Big
	exponent: u64
	#partial switch b.kind {
	case .Ut64:
		exponent = b.val.n
		is_exact &&= i64(exponent) >= 0
	case .Big:
		is_exact &&= !big_is_negative(b.val.big)
		if is_exact {
			big := num_operand_big(b, true)
			if big == nil {
				num_fail_memory(evaluator)
				return num_from_u64(0)
			}
			reduced := num_from_big_reduced(big)
			exponent = reduced.val.n if reduced.kind == .Ut64 else max(u64)
			num_value_fini(&reduced)
		}
	case:
		is_exact = false
	}
	if is_exact && power_fits_big(a, exponent) {
		x := big_from_i64(i64(a.val.n)) if a.kind == .Ut64 else num_operand_big(a, true)
		y := big_from_u64(exponent)
		result := rz_big_new()
		defer {
			rz_big_free(x)
			rz_big_free(y)
		}
		if x == nil || y == nil || result == nil {
			rz_big_free(result)
			num_fail_memory(evaluator, "out of memory in bignum power")
			return num_from_u64(0)
		}
		rz_big_pow(result, x, y)
		return num_from_big_reduced(result)
	}
	signed_f64 :: proc "contextless" (value: ^Num_Value) -> f64 {
		return f64(i64(value.val.n)) if value.kind == .Ut64 else num_operand_f64(value)
	}
	return num_from_f64(libc.pow(signed_f64(a), signed_f64(b)))
}

@(private = "file")
divide :: proc "contextless" (evaluator: ^Num_Evaluator, a, b: ^Num_Value, mode: Num_Mode) -> Num_Value {
	#partial switch mode {
	case .Decimal:
		return apply_decimal(evaluator, a, b, .Division)
	case .Float:
		if divisor := num_operand_f64(b); divisor != 0 {
			return num_from_f64(num_operand_f64(a) / divisor)
		}
		fail_division(evaluator, true)
		return num_from_f64(0)
	case .Big:
		if num_value_is_true(b) {
			return apply_big(evaluator, a, b, rz_big_div, true)
		}
	case:
		if b.val.n != 0 {
			return num_integer_divide(a, b)
		}
	}
	fail_division(evaluator, true)
	return num_from_u64(0)
}

@(private = "file")
modulo :: proc "contextless" (evaluator: ^Num_Evaluator, a, b: ^Num_Value, mode: Num_Mode) -> Num_Value {
	#partial switch mode {
	case .Decimal, .Float:
		if divisor := num_operand_f64(b); divisor != 0 {
			return num_from_f64(libc.fmod(num_operand_f64(a), divisor))
		}
		fail_modulo(evaluator)
		return num_from_f64(0)
	case .Big:
		if num_value_is_true(b) {
			return apply_big(evaluator, a, b, rz_big_mod, true)
		}
	case:
		if b.val.n != 0 {
			return num_integer_modulo(a, b)
		}
	}
	fail_modulo(evaluator)
	return num_from_u64(0)
}

// Apply an operator which reads all operands as i64.
@(private = "file")
apply_signed :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	a, b: ^Num_Value,
	operator: Num_Node_Kind,
) -> Num_Value {
	x, y := i64(num_operand_u64(a)), i64(num_operand_u64(b))
	#partial switch operator {
	case .Signed_Division:
		switch y {
		case 0:
			fail_division(evaluator, true)
			return num_from_u64(0)
		case -1:
			// The quotient of the lowest number wraps.
			return num_from_i64(-x)
		}
		return num_from_i64(x / y)
	case .Signed_Modulo:
		switch y {
		case 0:
			fail_modulo(evaluator)
			return num_from_u64(0)
		case -1:
			return num_from_u64(0)
		}
		return num_from_i64(x % y)
	}
	return num_from_i64(x >> uint(min(u64(y), 63)))
}

@(private = "file")
compare :: proc "contextless" (evaluator: ^Num_Evaluator, a, b: ^Num_Value, operator: Num_Node_Kind) -> Num_Value {
	ordering, ok := num_compare(evaluator, a, b)
	if !ok {
		return num_from_u64(0)
	}
	holds: bool
	#partial switch operator {
	case .Less_Than:
		holds = ordering == .Less
	case .Less_Equal:
		holds = ordering == .Less || ordering == .Equal
	case .Greater_Than:
		holds = ordering == .Greater
	case .Greater_Equal:
		holds = ordering == .Greater || ordering == .Equal
	case .Equal:
		holds = ordering == .Equal
	case:
		holds = ordering != .Equal
	}
	return num_from_bool(holds)
}

@(private = "file")
apply_binary :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	a, b: ^Num_Value,
	operator: Num_Node_Kind,
) -> Num_Value {
	#partial switch operator {
	case .Less_Than, .Less_Equal, .Greater_Than, .Greater_Equal, .Equal, .Not_Equal:
		return compare(evaluator, a, b, operator)
	}
	mode := num_mode(a, b)
	if mode == .Bit_Vector {
		return apply_bits(evaluator, a, b, operator)
	}
	#partial switch operator {
	case .Sum, .Subtraction, .Product:
		#partial switch mode {
		case .Decimal:
			return apply_decimal(evaluator, a, b, operator)
		case .Float:
			x, y := num_operand_f64(a), num_operand_f64(b)
			return num_from_f64(x + y if operator == .Sum else x - y if operator == .Subtraction else x * y)
		case .Big:
			operation := Big_Operation(
				rz_big_add if operator == .Sum else rz_big_sub if operator == .Subtraction else rz_big_mul,
			)
			return apply_big(evaluator, a, b, operation, true)
		}
		#partial switch operator {
		case .Sum:
			return num_from_integer(num_integer_value(a) + num_integer_value(b))
		case .Subtraction:
			return num_from_integer(num_integer_value(a) - num_integer_value(b))
		}
		return num_integer_multiply(a, b)
	case .Division:
		return divide(evaluator, a, b, mode)
	case .Modulo:
		return modulo(evaluator, a, b, mode)
	case .Signed_Division, .Signed_Modulo, .Arith_Shr:
		return apply_signed(evaluator, a, b, operator)
	case .Exponent:
		return raise(evaluator, a, b)
	case .Logarithm:
		base, argument := num_operand_f64(a), num_operand_f64(b)
		if base <= 0 || base == 1 || argument <= 0 {
			num_fail(evaluator, .Uncomputable, rz_str_dup("invalid argument to log"))
			return num_from_f64(0)
		}
		return num_from_f64(libc.log(argument) / libc.log(base))
	}

	x, y := num_operand_u64(a), num_operand_u64(b)
	// The number of bits of a shift wraps for integers only.
	count := uint(y & 63)
	#partial switch operator {
	case .Logical_And:
		return apply_big(evaluator, a, b, rz_big_and, false) if mode == .Big else num_from_u64(x & y)
	case .Logical_Or:
		return apply_big(evaluator, a, b, rz_big_or, false) if mode == .Big else num_from_u64(x | y)
	case .Logical_Xor:
		return apply_big(evaluator, a, b, rz_big_xor, false) if mode == .Big else num_from_u64(x ~ y)
	case .Logical_Shl:
		return shift_big(evaluator, a, b, true) if mode == .Big else num_from_u64(x << count)
	case .Logical_Shr:
		return shift_big(evaluator, a, b, false) if mode == .Big else num_from_u64(x >> count)
	case .Logical_Rol:
		return num_from_u64(x << count | x >> (64 - count))
	}
	return num_from_u64(x >> count | x << (64 - count))
}

@(private = "file")
eval_binary :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node, operator: Num_Node_Kind) -> Num_Value {
	left, right: Syntax_Node
	if operator == .Exponent || operator == .Logarithm {
		left, right = num_node_field(node, "base"), num_node_field(node, "exponent")
	} else {
		left, right = num_node_field(node, "left"), num_node_field(node, "right")
	}
	a := num_eval_node(evaluator, left)
	if num := evaluator.num; num != nil && (operator == .Sum || operator == .Subtraction) {
		// The callback resolves local labels like ".loop" in "main + .loop" relative
		// to the operand before them.
		num.nc.number_value.n = num_operand_u64(&a)
		num.nc.curr_tok = '+' if operator == .Sum else '-'
	}
	b := num_eval_node(evaluator, right)
	defer {
		num_value_fini(&a)
		num_value_fini(&b)
	}
	return num_from_u64(0) if num_failed(evaluator) else apply_binary(evaluator, &a, &b, operator)
}

@(private = "file")
negate :: proc "contextless" (evaluator: ^Num_Evaluator, value: ^Num_Value) -> Num_Value {
	#partial switch value.kind {
	case .Float:
		return num_from_f64(-value.val.d)
	case .Big_Decimal:
		return num_checked_decimal(evaluator, rz_big_decimal_neg(value.val.big_decimal))
	case .Big:
		zero := num_from_u64(0)
		return apply_big(evaluator, &zero, value, rz_big_sub, true)
	case .Ut64:
		return num_from_integer(-num_integer_value(value))
	}
	return num_from_u64(-num_operand_u64(value))
}

@(private = "file")
eval_unary :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node, operator: Num_Node_Kind) -> Num_Value {
	value := num_eval_node(evaluator, num_node_field(node, "right"))
	defer num_value_fini(&value)
	#partial switch operator {
	case .Logical_Negation:
		return num_from_u64(~num_operand_u64(&value))
	case .Logical_Not:
		return num_from_bool(!num_value_is_true(&value))
	case .Unary_Minus:
		return negate(evaluator, &value)
	}
	if value.kind == .Bit_Vector || value.kind == .None {
		// Bit vectors become integers without a sign here.
		number := num_operand_u64(&value)
		#partial switch operator {
		case .Increment:
			number += 1
		case .Decrement:
			number -= 1
		}
		return num_from_u64(number)
	}
	if operator == .Unary_Plus {
		result := num_value_take(&value)
		return num_from_big_reduced(result.val.big) if result.kind == .Big else result
	}
	one := num_from_u64(1)
	return apply_binary(evaluator, &value, &one, .Sum if operator == .Increment else .Subtraction)
}

// Only evaluate the branch which is taken, because the other one can have errors.
@(private = "file")
eval_conditional :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> Num_Value {
	condition := num_eval_node(evaluator, num_node_field(node, "condition"))
	if num_failed(evaluator) {
		return condition
	}
	is_true := num_value_is_true(&condition)
	num_value_fini(&condition)
	if is_true {
		return num_eval_node(evaluator, num_node_field(node, "consequence"))
	}
	return num_eval_node(evaluator, num_node_field(node, "alternative"))
}

@(private = "file")
eval_assignment :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> Num_Value {
	value := num_eval_node(evaluator, num_node_field(node, "right"))
	if num_failed(evaluator) {
		return value
	}
	text := num_node_text(num_node_field(node, "left"), evaluator.source)
	if is_reserved_word(text) {
		num_fail(
			evaluator,
			.Reserved_Word,
			rz_str_newf("reserved word '%.*s' cannot be assigned", c.int(len(text)), raw_data(text)),
		)
		return value
	}
	if evaluator.options.variables == nil {
		evaluator.options.variables = rz_num_value_store_new()
		evaluator.owns_variables = true
	}
	name := rz_str_ndup(raw_data(text), len(text))
	defer free(rawptr(name))
	if evaluator.options.variables == nil ||
	   name == nil ||
	   !num_store_value(evaluator.options.variables, name, &value) {
		num_fail_memory(evaluator)
	}
	return value
}

@(private = "file")
is_past_deadline :: proc "contextless" (evaluator: ^Num_Evaluator) -> bool {
	// Reading the clock for every node would take longer than most of them.
	CLOCK_INTERVAL :: 256
	if evaluator.deadline == 0 {
		return false
	}
	if evaluator.nodes_until_timeout != 0 {
		evaluator.nodes_until_timeout -= 1
		return false
	}
	evaluator.nodes_until_timeout = CLOCK_INTERVAL - 1
	return rz_time_now_mono() >= evaluator.deadline
}

// Returns a value which the caller releases with num_value_fini(), also after an
// error.
num_eval_node :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> (value: Num_Value) {
	value = num_from_u64(0)
	if evaluator.depth >= NUM_MAX_DEPTH {
		num_fail(evaluator, .Depth, rz_str_dup("expression nesting exceeds the evaluator depth limit"))
		return
	}
	if is_past_deadline(evaluator) {
		num_fail(evaluator, .Timeout, rz_str_dup("evaluation exceeded the configured timeout"))
	}
	if num_failed(evaluator) {
		return
	}
	evaluator.depth += 1
	defer evaluator.depth -= 1

	inner := num_node_unwrap(node)
	kind, is_known := num_node_kind(inner)
	if !is_known {
		num_fail(evaluator, .Not_Implemented, rz_str_newf("unhandled node type: %s", ts_node_type(inner)))
		return
	}
	switch kind {
	case .Number:
		return num_eval_number(evaluator, inner)
	case .Variable:
		return eval_variable(evaluator, inner)
	case .Special_Variable:
		return eval_special_variable(evaluator, inner)
	case .Address_Typed:
		return num_eval_typed_read(evaluator, inner)
	case .String_Bytes:
		return num_eval_string(evaluator, inner)
	case .Function:
		return num_eval_function(evaluator, inner)
	case .Sum ..= .Not_Equal:
		return eval_binary(evaluator, inner, kind)
	case .Logical_Negation ..= .Unary_Minus:
		return eval_unary(evaluator, inner, kind)
	case .Conditional:
		return eval_conditional(evaluator, inner)
	case .Assignment, .Let_Assignment:
		return eval_assignment(evaluator, inner)
	case .Expression:
		// Several expressions with ';' between them have the value of the last one.
		if count := ts_node_named_child_count(inner); count > 1 {
			for i := u32(0); i < count && !num_failed(evaluator); i += 1 {
				num_value_fini(&value)
				value = num_eval_node(evaluator, ts_node_named_child(inner, i))
			}
			return
		}
		fallthrough
	case .Parenthesized_Expression, .Source_File, .Argument:
		num_fail(evaluator, .Not_Implemented, rz_str_newf("unhandled node type: %s", ts_node_type(inner)))
	}
	return
}

// Evaluate an expression. value, to release with rz_num_value_fini(), receives the
// result or the kind of the error. error, unless it is nil, receives a description of
// the error, to release with free(). It is not changed without an error.
@(export)
rz_num_math_value :: proc "c" (num: ^Num, expression: cstring, value: ^Num_Value, error: ^cstring) -> c.bool {
	return rz_num_math_value_ex(num, expression, nil, value, error)
}

// Same as rz_num_math_value() with options, which can be nil.
@(export)
rz_num_math_value_ex :: proc "c" (
	num: ^Num,
	expression: cstring,
	options: ^Num_Math_Options,
	value: ^Num_Value,
	error: ^cstring,
) -> c.bool {
	if !precondition(expression != nil && value != nil) {
		return false
	}
	value^ = {}
	parsed := rz_num_parse(expression)
	if parsed == nil {
		value.err = .Out_Of_Memory
		if error != nil {
			error^ = rz_str_dup("rz_num_parse: out of memory")
		}
		return false
	}
	defer rz_num_parse_result_free(parsed)
	if parsed.has_error {
		message := parsed.error if parsed.error != nil else cstring("parse error")
		value.err = .Empty if strstr(message, "empty expression") != nil else .Parse
		if error != nil {
			error^ = rz_str_dup(message)
		}
		return false
	}

	evaluator := Num_Evaluator {
		num    = num,
		source = rz_num_parse_source(parsed),
	}
	if options != nil {
		evaluator.options = options^
		if options.timeout_ms != 0 {
			now := rz_time_now_mono()
			milliseconds := min(options.timeout_ms, (max(u64) - now) / 1000)
			evaluator.deadline = now + milliseconds * 1000
		}
	}
	result := num_eval_node(&evaluator, rz_num_parse_root(parsed))
	if evaluator.owns_variables {
		rz_num_value_store_free(evaluator.options.variables)
	}
	if num_failed(&evaluator) {
		num_value_fini(&result)
		value.err = evaluator.error_kind
		if error != nil {
			error^ = evaluator.error
		} else {
			free(rawptr(evaluator.error))
		}
		return false
	}
	value^ = result
	// Variables of the host can have an error.
	value.err = .Ok
	return true
}
