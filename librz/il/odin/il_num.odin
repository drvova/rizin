// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_il

import util "rz:util/odin"

// Converts the expressions of rz_num to ops. The parser is in rz_util, which
// returns the tree that this file converts, so rz_il does not depend on
// tree-sitter.

@(private = "file")
convert_binary :: proc "contextless" (expression: ^util.Num_Expression) -> ^Pure {
	x := convert(expression.operands[0])
	y := convert(expression.operands[1])
	if x == nil || y == nil {
		rz_il_op_pure_free(x)
		rz_il_op_pure_free(y)
		return nil
	}
	#partial switch expression.operator {
	case .Add:
		return rz_il_op_new_add(x, y)
	case .Subtract:
		return rz_il_op_new_sub(x, y)
	case .Multiply:
		return rz_il_op_new_mul(x, y)
	case .Divide:
		return rz_il_op_new_div(x, y)
	case .Signed_Divide:
		return rz_il_op_new_sdiv(x, y)
	case .Modulo:
		return rz_il_op_new_mod(x, y)
	case .Signed_Modulo:
		return rz_il_op_new_smod(x, y)
	case .And:
		return rz_il_op_new_log_and(x, y)
	case .Or:
		return rz_il_op_new_log_or(x, y)
	case .Xor:
		return rz_il_op_new_log_xor(x, y)
	case .Shift_Left:
		return rz_il_op_new_shiftl(rz_il_op_new_b0(), x, y)
	case .Shift_Right:
		return rz_il_op_new_shiftr(rz_il_op_new_b0(), x, y)
	case .Arithmetic_Shift_Right:
		return rz_il_op_new_shiftr_arith(x, y)
	case .Equal:
		return rz_il_op_new_eq(x, y)
	case .Less_Equal:
		return rz_il_op_new_ule(x, y)
	case .Float_Add:
		return rz_il_op_new_fadd(.Nearest_Even, x, y)
	case .Float_Subtract:
		return rz_il_op_new_fsub(.Nearest_Even, x, y)
	case .Float_Multiply:
		return rz_il_op_new_fmul(.Nearest_Even, x, y)
	case .Float_Divide:
		return rz_il_op_new_fdiv(.Nearest_Even, x, y)
	}
	util.warn_if_reached()
	rz_il_op_pure_free(x)
	rz_il_op_pure_free(y)
	return nil
}

@(private = "file")
convert_unary :: proc "contextless" (expression: ^util.Num_Expression) -> ^Pure {
	x := convert(expression.operands[0])
	if x == nil {
		return nil
	}
	#partial switch expression.operator {
	case .Negate:
		return rz_il_op_new_neg(x)
	case .Complement:
		return rz_il_op_new_log_not(x)
	case .Float_Is_Zero:
		return rz_il_op_new_is_fzero(x)
	}
	util.warn_if_reached()
	rz_il_op_pure_free(x)
	return nil
}

@(private = "file")
convert :: proc "contextless" (expression: ^util.Num_Expression) -> ^Pure {
	if expression == nil {
		return nil
	}
	switch expression.kind {
	case .Bits:
		if expression.bit_vector == nil {
			return nil
		}
		bv := util.rz_bv_dup(expression.bit_vector)
		if bv == nil {
			return nil
		}
		op := rz_il_op_new_bitv(bv)
		if op == nil {
			util.rz_bv_free(bv)
		}
		return op
	case .Float:
		return rz_il_op_new_float_from_f64(expression.number)
	case .Binary:
		return convert_binary(expression)
	case .Unary:
		return convert_unary(expression)
	case .If_Then_Else:
		condition := convert(expression.operands[0])
		x := convert(expression.operands[1])
		y := convert(expression.operands[2])
		if condition == nil || x == nil || y == nil {
			rz_il_op_pure_free(condition)
			rz_il_op_pure_free(x)
			rz_il_op_pure_free(y)
			return nil
		}
		return rz_il_op_new_ite(condition, x, y)
	}
	return nil
}

@(export)
rz_il_op_pure_from_num_expression :: proc "c" (expression: ^util.Num_Expression) -> ^Pure {
	if !util.precondition(expression != nil) {
		return nil
	}
	return convert(expression)
}

// Parse and convert an expression. num resolves its identifiers, if it is not
// nil. error returns a message if the expression can't be parsed.
@(export)
rz_il_lift_num :: proc "c" (
	num: ^util.Num,
	expression: cstring,
	options: ^util.Num_Math_Options,
	error: ^cstring,
) -> ^Pure {
	if !util.precondition(expression != nil) {
		return nil
	}
	parsed := util.rz_num_expression_parse(num, expression, options, error)
	if parsed == nil {
		return nil
	}
	defer util.rz_num_expression_free(parsed)
	return convert(parsed)
}
