// SPDX-FileCopyrightText: 2010-2016 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import "core:c"
import types "rz:type/odin"
import util "rz:util/odin"

@(export)
rz_analysis_cond_new :: proc "c" () -> ^Analysis_Cond {
	return (^Analysis_Cond)(util.calloc(1, size_of(Analysis_Cond)))
}

@(export)
rz_analysis_cond_fini :: proc "c" (condition: ^Analysis_Cond) {
	if condition != nil {
		util.free(condition.arg[0])
		util.free(condition.arg[1])
		condition.arg = nil
	}
}

@(export)
rz_analysis_cond_free :: proc "c" (condition: ^Analysis_Cond) {
	if condition != nil {
		rz_analysis_cond_fini(condition)
		util.free(condition)
	}
}

// Returns a copy with its own values, or nil on failure.
@(export)
rz_analysis_cond_clone :: proc "c" (condition: ^Analysis_Cond) -> ^Analysis_Cond {
	copy := rz_analysis_cond_new()
	if copy == nil {
		return nil
	}
	copy.type = condition.type
	for value, i in condition.arg {
		if value != nil {
			copy.arg[i] = rz_analysis_value_copy(value)
		}
	}
	return copy
}

// Takes the first two sources from op as the values of the condition.
@(export)
rz_analysis_cond_new_from_op :: proc "c" (op: ^Analysis_Op) -> ^Analysis_Cond {
	condition := rz_analysis_cond_new()
	if condition == nil {
		return nil
	}
	condition.arg = {op.src[0], op.src[1]}
	op.src[0] = nil
	op.src[1] = nil
	return condition
}

// The text is not parsed, so this is the same as rz_analysis_cond_new().
@(export)
rz_analysis_cond_new_from_string :: proc "c" (text: cstring) -> ^Analysis_Cond {
	return rz_analysis_cond_new()
}

@(export)
rz_analysis_cond_eval :: proc "c" (analysis: ^Analysis, condition: ^Analysis_Cond) -> c.int {
	left := i64(rz_analysis_value_to_ut64(analysis, condition.arg[0]))
	if condition.arg[1] == nil {
		return c.int(types.rz_type_cond_eval_single(condition.type, left))
	}
	right := i64(rz_analysis_value_to_ut64(analysis, condition.arg[1]))
	return c.int(types.rz_type_cond_eval(condition.type, left, right))
}

// The operator of a comparison, or what goes in front of a single value. The type of
// a condition taken from a compare instruction is not known, it is .Al and shown like
// an equality.
@(private = "file")
operator_text :: proc "contextless" (type: types.Condition, is_single: bool) -> cstring {
	#partial switch type {
	case .Al, .Eq:
		return "!" if is_single else "=="
	case .Ne:
		return "" if is_single else "!="
	case .Ge, .Hs, .Pl:
		return "0<=" if is_single else ">="
	case .Gt, .Hi:
		return "0<" if is_single else ">"
	case .Le, .Ls:
		return "0>=" if is_single else "<="
	case .Lt, .Lo, .Mi:
		return "0>" if is_single else "<"
	}
	return "?"
}

// Returns a string which the caller frees, "?" if the first value is missing, or
// nil without a condition.
@(export)
rz_analysis_cond_to_string :: proc "c" (condition: ^Analysis_Cond) -> cstring {
	if condition == nil {
		return nil
	}
	operator := operator_text(condition.type, condition.arg[1] == nil)
	left := rz_analysis_value_to_string(condition.arg[0])
	right := rz_analysis_value_to_string(condition.arg[1])
	defer {
		util.free(rawptr(left))
		util.free(rawptr(right))
	}
	text: cstring
	if left != nil {
		if is_single_condition(condition) {
			text = util.rz_str_newf("%s%s", operator, left)
		} else if right != nil {
			text = util.rz_str_newf("%s %s %s", left, operator, right)
		}
	}
	return text if text != nil else util.rz_str_dup("?")
}
