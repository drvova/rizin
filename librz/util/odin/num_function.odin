// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_big_to_hexstr :: proc(big: Num_Big_Pointer) -> [^]u8 ---
	rz_big_decimal_new_from_int :: proc(value: i64) -> Num_Decimal_Pointer ---
	rz_big_decimal_dup :: proc(decimal: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_neg :: proc(decimal: Num_Decimal_Pointer) -> Num_Decimal_Pointer ---
	rz_big_decimal_cmp :: proc(a, b: Num_Decimal_Pointer) -> c.int ---
	rz_big_decimal_free :: proc(decimal: Num_Decimal_Pointer) ---
}

// Mirrors RzNumCallbackResult. kind selects the member of val, which owns its object.
Num_Callback_Result :: struct {
	ok:   c.bool,
	kind: Num_Kind,
	val:  struct #raw_union {
		n:          u64,
		d:          f64,
		big:        Num_Big_Pointer,
		bit_vector: ^Bit_Vector,
	},
}

Num_Function :: proc "c" (user: rawptr, arguments: [^]Num_Value, count: c.int, result: ^Num_Callback_Result)

// Mirrors RzNumFuncEntry.
Num_Function_Entry :: struct {
	name:     cstring,
	// The number of arguments, or -1 for any.
	arity:    c.int,
	function: Num_Function,
	user:     rawptr,
}

// Mirrors RzNumFuncRegistry.
Num_Function_Registry :: struct {
	// Of ^Num_Function_Entry
	entries: Pointer_Vector,
}

// test_rz_num_layout checks the C side of the same layouts on 64-bit hosts.
when size_of(rawptr) == 8 {
	#assert(offset_of(Num_Callback_Result, kind) == 4)
	#assert(offset_of(Num_Callback_Result, val) == 8)
	#assert(size_of(Num_Callback_Result) == 16)
	#assert(offset_of(Num_Function_Entry, arity) == 8)
	#assert(offset_of(Num_Function_Entry, function) == 16)
	#assert(offset_of(Num_Function_Entry, user) == 24)
	#assert(size_of(Num_Function_Entry) == 32)
	#assert(size_of(Num_Function_Registry) == 56)
}

@(private = "file")
free_entry :: proc "c" (pointer: rawptr) {
	if entry := (^Num_Function_Entry)(pointer); entry != nil {
		free(rawptr(entry.name))
		free(entry)
	}
}

@(export)
rz_num_func_registry_new :: proc "c" () -> ^Num_Function_Registry {
	registry := (^Num_Function_Registry)(calloc(1, size_of(Num_Function_Registry)))
	if registry != nil {
		rz_pvector_init(&registry.entries, free_entry)
	}
	return registry
}

@(export)
rz_num_func_registry_free :: proc "c" (registry: ^Num_Function_Registry) {
	if registry != nil {
		rz_pvector_fini(&registry.entries)
		free(registry)
	}
}

// Add a function, which replaces a built-in one with the same name. The first of
// several functions with the same name is used. Returns false without memory.
@(export)
rz_num_func_registry_add :: proc "c" (
	registry: ^Num_Function_Registry,
	name: cstring,
	arity: c.int,
	function: Num_Function,
	user: rawptr,
) -> c.bool {
	if !precondition(registry != nil && name != nil && function != nil) {
		return false
	}
	entry := (^Num_Function_Entry)(malloc(size_of(Num_Function_Entry)))
	if entry == nil {
		return false
	}
	entry^ = {rz_str_dup(name), arity, function, user}
	if entry.name == nil || rz_vector_push(&registry.entries.v, &entry) == nil {
		free_entry(entry)
		return false
	}
	return true
}

@(private = "file")
find_registered :: proc "contextless" (registry: ^Num_Function_Registry, name: string) -> ^Num_Function_Entry {
	if registry == nil {
		return nil
	}
	for entry in ([^]^Num_Function_Entry)(registry.entries.v.a)[:registry.entries.v.len] {
		if entry != nil && entry.name != nil && string(entry.name) == name {
			return entry
		}
	}
	return nil
}

@(private = "file")
Built_In :: struct {
	name:     string,
	arity:    int,
	// Can move arguments into the result, but does not release them.
	function: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value,
}

@(private = "file", rodata)
built_ins := [?]Built_In {
	{"min", 2, minimum},
	{"max", 2, maximum},
	{"abs", 1, absolute},
	{"popcount", 1, population_count},
	{"len", 1, bit_length},
	{"log", 1, natural_logarithm},
	{"ln", 1, natural_logarithm},
	{"log2", 1, binary_logarithm},
	{"log10", 1, decimal_logarithm},
	{"sqrt", 1, square_root},
	{"floor", 1, round_down},
	{"ceil", 1, round_up},
	{"round", 1, round_nearest},
	{"gcd", 2, greatest_common_divisor},
	{"clz", 1, count_leading_zeros},
	{"ctz", 1, count_trailing_zeros},
	// "minimum" in Cyrillic
	{"\u043c\u0438\u043d\u0438\u043c\u0443\u043c", 2, minimum},
	// "maximum" in Cyrillic
	{"\u043c\u0430\u043a\u0441\u0438\u043c\u0443\u043c", 2, maximum},
	// "minimum" in Chinese and Japanese
	{"\u6700\u5c0f", 2, minimum},
	// "maximum" in Chinese and Japanese
	{"\u6700\u5927", 2, maximum},
	// "function" in Arabic
	{"\u062f\u0627\u0644\u0629", 1, absolute},
	// A Greek capital sigma
	{"\u03a3", 1, population_count},
}

@(private = "file")
minimum :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	ordering, ok := num_compare(&arguments[0], &arguments[1])
	if !ok {
		num_fail_memory(evaluator)
	}
	return num_value_take(&arguments[0 if ordering == .Less && ok else 1])
}

@(private = "file")
maximum :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	ordering, ok := num_compare(&arguments[0], &arguments[1])
	if !ok {
		num_fail_memory(evaluator)
	}
	return num_value_take(&arguments[0 if ordering == .Greater else 1])
}

// Reads integers of any width as i64.
@(private = "file")
absolute :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	value := &arguments[0]
	if value.kind == .Float {
		return num_from_f64(abs(value.val.d))
	}
	if value.kind == .Big_Decimal && value.val.big_decimal != nil {
		zero := rz_big_decimal_new_from_int(0)
		defer rz_big_decimal_free(zero)
		if zero != nil && rz_big_decimal_cmp(value.val.big_decimal, zero) < 0 {
			return num_checked_decimal(evaluator, rz_big_decimal_neg(value.val.big_decimal))
		}
		return num_value_take(value)
	}
	bits := num_operand_u64(value)
	return num_from_u64(-bits if i64(bits) < 0 else bits)
}

@(private = "file")
population_count :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	value := &arguments[0]
	total: u64
	#partial switch value.kind {
	case .Big:
		text := rz_big_to_hexstr(value.val.big)
		if text == nil {
			num_fail_memory(evaluator)
			break
		}
		defer free(text)
		for digit in transmute([]u8)num_hex_digits(string(cstring(text))) {
			nibble: u8
			rz_hex_to_byte(&nibble, digit)
			total += u64(intrinsics.count_ones(nibble))
		}
	case .Bit_Vector:
		if value.val.bit_vector == nil {
			break
		}
		for position in 0 ..< rz_bv_len(value.val.bit_vector) {
			total += u64(rz_bv_get(value.val.bit_vector, position))
		}
	case:
		total = u64(intrinsics.count_ones(num_operand_u64(value)))
	}
	return num_from_u64(total)
}

// Returns the length of a bit vector, or the number of significant bits.
@(private = "file")
bit_length :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	value := &arguments[0]
	#partial switch value.kind {
	case .Bit_Vector:
		if value.val.bit_vector != nil {
			return num_from_u64(u64(rz_bv_len(value.val.bit_vector)))
		}
	case .Big:
		text := rz_big_to_hexstr(value.val.big)
		if text == nil {
			num_fail_memory(evaluator)
			return num_from_u64(0)
		}
		defer free(text)
		digits := num_hex_digits(string(cstring(text)))
		if len(digits) == 0 {
			return num_from_u64(0)
		}
		highest: u8
		rz_hex_to_byte(&highest, digits[0])
		return num_from_u64(u64(len(digits) * 4 - int(intrinsics.count_leading_zeros(highest)) + 4))
	case .Float, .Big_Decimal:
		num_fail(evaluator, .Type_Mismatch, rz_str_dup("len is not defined on floats"))
		return num_from_u64(0)
	}
	return num_from_u64(64 - intrinsics.count_leading_zeros(value.val.n))
}

// message describes an argument which is not positive.
@(private = "file")
logarithm :: #force_inline proc "contextless" (
	evaluator: ^Num_Evaluator,
	value: ^Num_Value,
	message: cstring,
	$FUNCTION: proc "contextless" (_: f64) -> f64,
) -> Num_Value {
	number := num_operand_f64(value)
	if !(number > 0) {
		num_fail(evaluator, .Uncomputable, rz_str_dup(message))
		return num_from_f64(0)
	}
	return num_from_f64(FUNCTION(number))
}

@(private = "file")
natural_logarithm :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	ln :: proc "contextless" (number: f64) -> f64 {
		return libc.log(number)
	}
	return logarithm(evaluator, &arguments[0], "log is undefined for arguments <= 0", ln)
}

@(private = "file")
binary_logarithm :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	log2 :: proc "contextless" (number: f64) -> f64 {
		return libc.log2(number)
	}
	return logarithm(evaluator, &arguments[0], "log2 is undefined for arguments <= 0", log2)
}

@(private = "file")
decimal_logarithm :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	log10 :: proc "contextless" (number: f64) -> f64 {
		return libc.log10(number)
	}
	return logarithm(evaluator, &arguments[0], "log10 is undefined for arguments <= 0", log10)
}

@(private = "file")
square_root :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	number := num_operand_f64(&arguments[0])
	if number < 0 {
		num_fail(evaluator, .Uncomputable, rz_str_dup("sqrt is undefined for negative arguments"))
		return num_from_f64(0)
	}
	return num_from_f64(intrinsics.sqrt(number))
}

// Returns an integer if number fits, which is a float without a fraction.
@(private = "file")
integer_from_f64 :: proc "contextless" (number: f64) -> Num_Value {
	TWO_POW_64 :: 18446744073709551616.0
	switch {
	case number >= 0 && number < TWO_POW_64:
		return num_from_u64(u64(number))
	case number < 0 && number >= -TWO_POW_64 / 2:
		return num_from_i64(i64(number))
	}
	return num_from_f64(number)
}

@(private = "file")
round_down :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	if !num_value_is_float(&arguments[0]) {
		return num_value_take(&arguments[0])
	}
	return integer_from_f64(libc.floor(num_operand_f64(&arguments[0])))
}

@(private = "file")
round_up :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	if !num_value_is_float(&arguments[0]) {
		return num_value_take(&arguments[0])
	}
	return integer_from_f64(libc.ceil(num_operand_f64(&arguments[0])))
}

// Halves are rounded away from 0.
@(private = "file")
round_nearest :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	if !num_value_is_float(&arguments[0]) {
		return num_value_take(&arguments[0])
	}
	return integer_from_f64(libc.round(num_operand_f64(&arguments[0])))
}

@(private = "file")
greatest_common_divisor :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	x, y := num_operand_u64(&arguments[0]), num_operand_u64(&arguments[1])
	for y != 0 {
		x, y = y, x % y
	}
	return num_from_u64(x)
}

@(private = "file")
count_leading_zeros :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	return num_from_u64(intrinsics.count_leading_zeros(num_operand_u64(&arguments[0])))
}

@(private = "file")
count_trailing_zeros :: proc "contextless" (evaluator: ^Num_Evaluator, arguments: []Num_Value) -> Num_Value {
	return num_from_u64(intrinsics.count_trailing_zeros(num_operand_u64(&arguments[0])))
}

// A function of the host should return a new object, but can also return one of its
// arguments, which then must not be released with the arguments.
@(private = "file")
call_registered :: proc "contextless" (
	evaluator: ^Num_Evaluator,
	entry: ^Num_Function_Entry,
	name: string,
	arguments: []Num_Value,
) -> Num_Value {
	result: Num_Callback_Result
	entry.function(entry.user, raw_data(arguments), c.int(len(arguments)), &result)
	if !result.ok {
		num_fail(evaluator, .Uncomputable, rz_str_newf("function %.*s failed", c.int(len(name)), raw_data(name)))
		return num_from_u64(0)
	}
	if result.kind == .Big || result.kind == .Bit_Vector {
		for &argument in arguments {
			if argument.kind == result.kind && argument.val.n == result.val.n {
				argument = {}
				break
			}
		}
	}
	return {kind = result.kind, val = {n = result.val.n}}
}

@(private)
num_eval_function :: proc "contextless" (evaluator: ^Num_Evaluator, node: Syntax_Node) -> (value: Num_Value) {
	value = num_from_u64(0)
	name := num_node_text(ts_node_named_child(node, 0), evaluator.source)
	registered := find_registered(evaluator.options.functions, name)
	built_in: ^Built_In
	arity: int
	if registered != nil {
		arity = int(registered.arity)
	} else {
		for &candidate in built_ins {
			if candidate.name == name {
				built_in = &candidate
				arity = candidate.arity
				break
			}
		}
		if built_in == nil {
			num_fail(
				evaluator,
				.Not_Implemented,
				rz_str_newf("unknown function: %.*s", c.int(len(name)), raw_data(name)),
			)
			return
		}
	}

	short: [8]Num_Value
	arguments := short[:]
	list: Syntax_Node
	count := 0
	if ts_node_named_child_count(node) >= 2 {
		list = ts_node_named_child(node, 1)
		count = int(ts_node_named_child_count(list))
	}
	if count > len(short) {
		long := ([^]Num_Value)(calloc(c.size_t(count), size_of(Num_Value)))
		if long == nil {
			num_fail_memory(evaluator)
			return
		}
		arguments = long[:count]
	}
	arguments = arguments[:count]
	for &argument, i in arguments {
		argument = num_eval_node(evaluator, ts_node_named_child(list, u32(i)))
	}

	switch {
	case arity >= 0 && count != arity:
		num_fail(
			evaluator,
			.Not_Implemented,
			rz_str_newf(
				"%.*s expects %d argument%s, got %d",
				c.int(len(name)),
				raw_data(name),
				c.int(arity),
				cstring("") if arity == 1 else cstring("s"),
				c.int(count),
			),
		)
	case registered != nil:
		value = call_registered(evaluator, registered, name, arguments)
	case:
		value = built_in.function(evaluator, arguments)
	}
	for &argument in arguments {
		num_value_fini(&argument)
	}
	if count > len(short) {
		free(raw_data(arguments))
	}
	return
}
