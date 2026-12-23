// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"


// Mirrors RzNumExpressionKind.
Num_Expression_Kind :: enum c.int {
	Bits,
	Float,
	Binary,
	Unary,
	If_Then_Else,
}

// Mirrors RzNumExpressionOp.
Num_Expression_Operator :: enum c.int {
	Add,
	Subtract,
	Multiply,
	Divide,
	Signed_Divide,
	Modulo,
	Signed_Modulo,
	And,
	Or,
	Xor,
	Shift_Left,
	Shift_Right,
	Arithmetic_Shift_Right,
	Equal,
	Less_Equal,
	Float_Add,
	Float_Subtract,
	Float_Multiply,
	Float_Divide,
	Negate,
	Complement,
	Float_Is_Zero,
}

// Mirrors RzNumExpression, which owns its operands. kind selects the valid members.
Num_Expression :: struct {
	kind:       Num_Expression_Kind,
	operator:   Num_Expression_Operator,
	bit_vector: ^Bit_Vector,
	number:     f64,
	operands:   [3]^Num_Expression,
}

// test_rz_num_layout checks the C side of the same layout on 64-bit hosts.
when size_of(rawptr) == 8 {
	#assert(offset_of(Num_Expression, operator) == 4)
	#assert(offset_of(Num_Expression, bit_vector) == 8)
	#assert(offset_of(Num_Expression, number) == 16)
	#assert(offset_of(Num_Expression, operands) == 24)
	#assert(size_of(Num_Expression) == 48)
}

@(private = "file")
Builder :: struct {
	num:     ^Num,
	source:  cstring,
	options: Num_Math_Options,
	// The first error.
	error:   cstring,
	depth:   u32,
}

// Record an error and take message.
@(private = "file")
fail :: proc "contextless" (builder: ^Builder, message: cstring) {
	if builder.error != nil {
		free(rawptr(message))
	} else {
		builder.error = message
	}
}

@(export)
rz_num_expression_free :: proc "c" (expression: ^Num_Expression) {
	if expression == nil {
		return
	}
	rz_bv_free(expression.bit_vector)
	for operand in expression.operands {
		rz_num_expression_free(operand)
	}
	free(expression)
}

// Create an expression with the given number of operands, which it takes. Returns
// nil if one of them is nil.
@(private = "file")
expression_new :: proc "contextless" (value: Num_Expression, operand_count: int) -> ^Num_Expression {
	value := value
	is_complete := true
	for operand in value.operands[:operand_count] {
		is_complete &&= operand != nil
	}
	expression := (^Num_Expression)(malloc(size_of(Num_Expression))) if is_complete else nil
	if expression == nil {
		rz_bv_free(value.bit_vector)
		for operand in value.operands {
			rz_num_expression_free(operand)
		}
		return nil
	}
	expression^ = value
	return expression
}

@(private = "file")
bits_expression :: proc "contextless" (bits: ^Bit_Vector) -> ^Num_Expression {
	return expression_new({kind = .Bits, bit_vector = bits}, 0) if bits != nil else nil
}

@(private = "file")
float_expression :: proc "contextless" (number: f64) -> ^Num_Expression {
	return expression_new({kind = .Float, number = number}, 0)
}

@(private = "file")
unary_expression :: proc "contextless" (
	operator: Num_Expression_Operator,
	operand: ^Num_Expression,
) -> ^Num_Expression {
	return expression_new({kind = .Unary, operator = operator, operands = {0 = operand}}, 1)
}

@(private = "file")
binary_expression :: proc "contextless" (
	operator: Num_Expression_Operator,
	left, right: ^Num_Expression,
) -> ^Num_Expression {
	return expression_new({kind = .Binary, operator = operator, operands = {0 = left, 1 = right}}, 2)
}

// How floats are used in a part of an expression. This is only known without
// evaluating it: function calls and typed reads count as integers.
@(private = "file")
Float_Use :: enum {
	None,
	// The result can be a float, but the expression is not only made of operations
	// which exist for floats.
	Mixed,
	Pure,
}

@(private = "file")
number_is_float :: proc "contextless" (source: cstring, node: Syntax_Node) -> bool {
	literal := ts_node_named_child(node, 0)
	if string(ts_node_type(literal)) == "number_legacy_hex" ||
	   !num_literal_is_float(num_node_text(literal, source)) {
		return false
	}
	if ts_node_named_child_count(node) < 2 {
		return true
	}
	// A width gives a bit vector, and a factor like 'k' a number of bytes.
	suffix := ts_node_named_child(node, 1)
	switch string(ts_node_type(suffix)) {
	case "number_legacy_suffix":
		return false
	case "number_suffix":
		text := num_node_text(suffix, source)
		last := text[len(text) - 1]
		return !('0' <= last && last <= '9')
	}
	return true
}

// budget limits the recursion. Deeper trees are errors anyway.
@(private = "file")
float_use :: proc "contextless" (source: cstring, node: Syntax_Node, budget: u32 = NUM_MAX_DEPTH) -> Float_Use {
	if budget == 0 {
		return .None
	}
	combined :: proc "contextless" (source: cstring, node: Syntax_Node, budget: u32, $A, $B: string) -> Float_Use {
		a := float_use(source, num_node_field(node, A), budget - 1)
		b := float_use(source, num_node_field(node, B), budget - 1)
		return a if a == b else .Mixed
	}
	inner := num_node_unwrap(node)
	kind := num_node_kind(inner) or_else .Expression
	#partial switch kind {
	case .Number:
		return .Pure if number_is_float(source, inner) else .None
	case .Unary_Minus, .Unary_Plus:
		return float_use(source, num_node_field(inner, "right"), budget - 1)
	case .Sum, .Subtraction, .Product, .Division:
		return combined(source, inner, budget, "left", "right")
	case .Modulo:
		use := combined(source, inner, budget, "left", "right")
		return .Mixed if use == .Pure else use
	case .Conditional:
		return combined(source, inner, budget, "consequence", "alternative")
	}
	return .None
}

@(private = "file")
bits_operator :: proc "contextless" (kind: Num_Node_Kind) -> (operator: Num_Expression_Operator, ok: bool) {
	#partial switch kind {
	case .Sum:
		return .Add, true
	case .Subtraction:
		return .Subtract, true
	case .Product:
		return .Multiply, true
	case .Division:
		return .Divide, true
	case .Signed_Division:
		return .Signed_Divide, true
	case .Modulo:
		return .Modulo, true
	case .Signed_Modulo:
		return .Signed_Modulo, true
	case .Logical_And:
		return .And, true
	case .Logical_Or:
		return .Or, true
	case .Logical_Xor:
		return .Xor, true
	case .Logical_Shl:
		return .Shift_Left, true
	case .Logical_Shr:
		return .Shift_Right, true
	case .Arith_Shr:
		return .Arithmetic_Shift_Right, true
	case .Equal:
		return .Equal, true
	case .Less_Equal:
		return .Less_Equal, true
	}
	return {}, false
}

@(private = "file")
float_operator :: proc "contextless" (kind: Num_Node_Kind) -> (operator: Num_Expression_Operator, ok: bool) {
	#partial switch kind {
	case .Sum:
		return .Float_Add, true
	case .Subtraction:
		return .Float_Subtract, true
	case .Product:
		return .Float_Multiply, true
	case .Division:
		return .Float_Divide, true
	}
	return {}, false
}

@(private = "file")
eval_node :: proc "contextless" (builder: ^Builder, node: Syntax_Node) -> (value: Num_Value, ok: bool) {
	text := num_node_text(node, builder.source)
	expression := rz_str_ndup(raw_data(text), len(text))
	if expression == nil {
		fail(builder, rz_str_dup("out of memory"))
		return
	}
	defer free(rawptr(expression))
	error: cstring
	if rz_num_math_value_ex(builder.num, expression, &builder.options, &value, &error) {
		return value, true
	}
	reason := error if error != nil else cstring("evaluation failed")
	fail(builder, rz_str_newf("cannot ground sub-expression: %s", reason))
	free(rawptr(error))
	return {}, false
}

// Returns whether an expression is only made of literals and arithmetic, so that it
// can be evaluated twice. Comparisons do not count, because they are integers in the
// evaluator and booleans in RzIL.
@(private = "file")
is_literal_arithmetic :: proc "contextless" (node: Syntax_Node, budget: int) -> bool {
	if budget == 0 {
		return false
	}
	kind := num_node_kind(node) or_return
	#partial switch kind {
	case .Number:
		return true
	case .Expression, .Source_File, .Parenthesized_Expression, .Argument:
		return(
			ts_node_named_child_count(node) == 1 &&
			is_literal_arithmetic(ts_node_named_child(node, 0), budget - 1) \
		)
	case .Unary_Minus, .Unary_Plus, .Logical_Negation:
		return is_literal_arithmetic(num_node_field(node, "right"), budget - 1)
	case .Equal, .Less_Equal:
		return false
	}
	bits_operator(kind) or_return
	return(
		is_literal_arithmetic(num_node_field(node, "left"), budget - 1) &&
		is_literal_arithmetic(num_node_field(node, "right"), budget - 1) \
	)
}

// Select the operator which gives the same result as the evaluator, where integers
// have a sign besides their 64 bits. Returns ok = false if there is none. The remainder
// of RzIL also has another sign for a negative divisor.
@(private = "file")
select_operator :: proc "contextless" (
	builder: ^Builder,
	left, right: Syntax_Node,
	operator: Num_Expression_Operator,
) -> (
	selected: Num_Expression_Operator,
	ok: bool,
) {
	MAX_LITERAL_DEPTH :: 64
	if !is_literal_arithmetic(left, MAX_LITERAL_DEPTH) || !is_literal_arithmetic(right, MAX_LITERAL_DEPTH) {
		return
	}
	a := eval_node(builder, left) or_return
	defer num_value_fini(&a)
	b := eval_node(builder, right) or_return
	defer num_value_fini(&b)

	is_division := operator != .Equal && operator != .Less_Equal
	if a.kind == .Bit_Vector && b.kind == .Bit_Vector {
		if is_division && rz_bv_is_zero_vector(b.val.bit_vector) {
			fail(builder, rz_str_dup("division by zero"))
			return
		}
		return operator, rz_bv_len(a.val.bit_vector) == rz_bv_len(b.val.bit_vector)
	}
	if a.kind != .Ut64 || b.kind != .Ut64 {
		return
	}
	if is_division && b.val.n == 0 {
		fail(builder, rz_str_dup("division by zero"))
		return
	}
	if operator == .Signed_Modulo {
		return operator, i64(a.val.n) < 0 || i64(b.val.n) >= 0
	}
	if operator == .Signed_Divide || (!a.negative && !b.negative) {
		return operator, true
	}
	fits := num_integer_value(&a) <= i128(max(i64)) && num_integer_value(&b) <= i128(max(i64))
	#partial switch operator {
	case .Divide:
		return .Signed_Divide, fits
	case .Modulo:
		return .Signed_Modulo, fits && bool(a.negative)
	case .Equal:
		return .Equal, fits
	}
	return
}

// Replace a node by its value. If is_condition, then only its truth is kept, which the
// lowest 64 bits do not show for all values.
@(private = "file")
build_constant :: proc "contextless" (builder: ^Builder, node: Syntax_Node, is_condition: bool) -> ^Num_Expression {
	value, ok := eval_node(builder, node)
	if !ok {
		return nil
	}
	defer num_value_fini(&value)
	if value.kind == .Bit_Vector && value.val.bit_vector != nil {
		return bits_expression(rz_bv_dup(value.val.bit_vector))
	}
	number := num_value_to_u64(&value)
	if is_condition && value.kind != .Ut64 {
		number = 1 if num_value_is_true(&value) else 0
	}
	return bits_expression(rz_bv_new_from_ut64(64, number))
}

@(private = "file")
build_number :: proc "contextless" (builder: ^Builder, node: Syntax_Node, is_condition: bool) -> ^Num_Expression {
	if !number_is_float(builder.source, node) {
		return build_constant(builder, node, is_condition)
	}
	value, ok := eval_node(builder, node)
	if !ok {
		return nil
	}
	defer num_value_fini(&value)
	return float_expression(num_value_to_f64(&value))
}

@(private = "file")
build_conditional :: proc "contextless" (builder: ^Builder, node: Syntax_Node) -> ^Num_Expression {
	condition_node := num_node_field(node, "condition")
	then_node := num_node_field(node, "consequence")
	else_node := num_node_field(node, "alternative")
	if float_use(builder.source, then_node) != float_use(builder.source, else_node) {
		// RzIL needs the same type in both branches.
		return build_constant(builder, node, false)
	}
	condition := build_node(builder, condition_node, true)
	then_value := build_node(builder, then_node, false)
	else_value := build_node(builder, else_node, false)
	if float_use(builder.source, condition_node) == .Pure {
		condition = unary_expression(.Float_Is_Zero, condition)
		then_value, else_value = else_value, then_value
	}
	return expression_new({kind = .If_Then_Else, operands = {condition, then_value, else_value}}, 3)
}

@(private = "file")
build_binary :: proc "contextless" (
	builder: ^Builder,
	node: Syntax_Node,
	kind: Num_Node_Kind,
	operator: Num_Expression_Operator,
	is_condition: bool,
) -> ^Num_Expression {
	left, right := num_node_field(node, "left"), num_node_field(node, "right")
	operator := operator
	use, right_use := float_use(builder.source, left), float_use(builder.source, right)
	if use != right_use {
		use = .Mixed
	}
	if use != .None {
		float_version, ok := float_operator(kind)
		if use == .Mixed || !ok {
			// Do not add a conversion which is not in the source.
			return build_constant(builder, node, is_condition)
		}
		operator = float_version
	} else {
		#partial switch operator {
		case .Divide, .Modulo, .Equal, .Less_Equal, .Signed_Divide, .Signed_Modulo:
			selected, ok := select_operator(builder, left, right, operator)
			if !ok {
				return build_constant(builder, node, is_condition) if builder.error == nil else nil
			}
			operator = selected
		}
	}
	// The evaluation of constants can have side effects, which need this order.
	left_operand := build_node(builder, left, false)
	right_operand := build_node(builder, right, false)
	return binary_expression(operator, left_operand, right_operand)
}

@(private = "file")
build_negation :: proc "contextless" (builder: ^Builder, node: Syntax_Node, is_condition: bool) -> ^Num_Expression {
	operand_node := num_node_field(node, "right")
	use := float_use(builder.source, operand_node)
	if use == .Mixed {
		return build_constant(builder, node, is_condition)
	}
	operand := build_node(builder, operand_node, false)
	if use == .None || operand == nil {
		return unary_expression(.Negate, operand)
	}
	if operand.kind == .Float {
		operand.number = -operand.number
		return operand
	}
	// RzIL has no negation of floats. -0.0 - x is also right for zeros.
	return binary_expression(.Float_Subtract, float_expression(transmute(f64)u64(1 << 63)), operand)
}

@(private = "file")
build_unwrapped :: proc "contextless" (builder: ^Builder, node: Syntax_Node, is_condition: bool) -> ^Num_Expression {
	kind, ok := num_node_kind(node)
	if !ok {
		return build_constant(builder, node, is_condition)
	}
	#partial switch kind {
	case .Number:
		return build_number(builder, node, is_condition)
	case .Conditional:
		return build_conditional(builder, node)
	case .Unary_Minus:
		return build_negation(builder, node, is_condition)
	case .Unary_Plus:
		return build_node(builder, num_node_field(node, "right"), is_condition)
	case .Logical_Negation:
		operand := num_node_field(node, "right")
		if float_use(builder.source, operand) == .None {
			return unary_expression(.Complement, build_node(builder, operand, false))
		}
	case:
		if operator, is_binary := bits_operator(kind); is_binary {
			return build_binary(builder, node, kind, operator, is_condition)
		}
	}
	// This includes several expressions with ';' between them, because the last one can
	// use the variables of the others.
	return build_constant(builder, node, is_condition)
}

@(private = "file")
build_node :: proc "contextless" (builder: ^Builder, node: Syntax_Node, is_condition: bool) -> ^Num_Expression {
	if builder.error != nil {
		return nil
	}
	if builder.depth >= NUM_MAX_DEPTH {
		fail(builder, rz_str_dup("expression nesting exceeds the evaluator depth limit"))
		return nil
	}
	builder.depth += 1
	defer builder.depth -= 1
	return build_unwrapped(builder, num_node_unwrap(node), is_condition)
}

// Convert an expression to a tree which rz_num_expression_free() releases. Parts which
// have no counterpart in the tree, like function calls, are evaluated with num and
// options, which both can be nil. After an error, the result is nil and error, unless it
// is nil, receives a description to release with free().
@(export)
rz_num_expression_parse :: proc "c" (
	num: ^Num,
	expression: cstring,
	options: ^Num_Math_Options,
	error: ^cstring,
) -> ^Num_Expression {
	if !precondition(expression != nil) {
		return nil
	}
	parsed := rz_num_parse(expression)
	if parsed == nil {
		if error != nil {
			error^ = rz_str_dup("out of memory")
		}
		return nil
	}
	defer rz_num_parse_result_free(parsed)
	if parsed.has_error {
		if error != nil {
			error^ = rz_str_dup(parsed.error if parsed.error != nil else cstring("parse error"))
		}
		return nil
	}

	builder := Builder {
		num    = num,
		source = rz_num_parse_source(parsed),
	}
	if options != nil {
		builder.options = options^
	}
	// Parts are evaluated on their own, but need the variables of those before them.
	own_variables: ^HtSP
	if builder.options.variables == nil {
		own_variables = rz_num_value_store_new()
		builder.options.variables = own_variables
	}
	result := build_node(&builder, rz_num_parse_root(parsed), false)
	rz_num_value_store_free(own_variables)
	if result != nil && builder.error == nil {
		return result
	}
	rz_num_expression_free(result)
	if error != nil {
		error^ = builder.error if builder.error != nil else rz_str_dup("lift failed")
	} else {
		free(rawptr(builder.error))
	}
	return nil
}
