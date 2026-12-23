// SPDX-FileCopyrightText: 2021 Anton Kochkov <anton.kochkov@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_type

import "core:c"
import util "rz:util/odin"

// An operator, which is comparison symbols or a mnemonic, and a value.
@(private = "file")
CONSTRAINT_PATTERN :: "^\\s*([<>!=]+|[a-z]+)\\s*(.+?)\\s*$"

@(private = "file")
Bound :: struct {
	is_set:       bool,
	is_inclusive: bool,
	value:        u64,
}

@(private = "file")
Interval :: struct {
	low, high: Bound,
}

// Returns "??" for an invalid condition.
@(export)
rz_type_cond_tostring :: proc "c" (condition: Condition) -> cstring {
	switch condition {
	case .Eq:
		return "eq"
	case .Nv:
		return "nv"
	case .Ne:
		return "ne"
	case .Hs:
		return "hs"
	case .Lo:
		return "lo"
	case .Mi:
		return "mi"
	case .Pl:
		return "pl"
	case .Vs:
		return "vs"
	case .Vc:
		return "vc"
	case .Hi:
		return "hi"
	case .Ls:
		return "ls"
	case .Ge:
		return "ge"
	case .Lt:
		return "lt"
	case .Gt:
		return "gt"
	case .Le:
		return "le"
	case .Al:
		return "al"
	case .Hex_Scl_True:
		return "scl-t"
	case .Hex_Scl_False:
		return "scl-f"
	case .Hex_Vec_True:
		return "vec-t"
	case .Hex_Vec_False:
		return "vec-f"
	case .Exception:
		return "excptn"
	}
	return "??"
}

// Parses a comparison like "ge" or ">=". Returns .Al for anything else.
@(export)
rz_type_cond_fromstring :: proc "c" (text: cstring) -> Condition {
	if !util.precondition(text != nil) {
		return .Al
	}
	switch text {
	case "eq", "==", "=":
		return .Eq
	case "ne", "!=":
		return .Ne
	case "ge", ">=":
		return .Ge
	case "gt", ">":
		return .Gt
	case "le", "<=":
		return .Le
	case "lt", "<":
		return .Lt
	}
	return .Al
}

// .Exception has no inverse.
@(export)
rz_type_cond_invert :: proc "c" (condition: Condition) -> Condition {
	#partial switch condition {
	case .Le:
		return .Gt
	case .Gt:
		return .Le
	case .Lt:
		return .Ge
	case .Ge:
		return .Lt
	case .Al:
		return .Nv
	case .Nv:
		return .Al
	case .Ne:
		return .Eq
	case .Eq:
		return .Ne
	case .Hs:
		return .Lo
	case .Lo:
		return .Hs
	case .Mi:
		return .Pl
	case .Pl:
		return .Mi
	case .Vs:
		return .Vc
	case .Vc:
		return .Vs
	case .Hi:
		return .Ls
	case .Ls:
		return .Hi
	case .Hex_Scl_True:
		return .Hex_Scl_False
	case .Hex_Scl_False:
		return .Hex_Scl_True
	case .Hex_Vec_True:
		return .Hex_Vec_False
	case .Hex_Vec_False:
		return .Hex_Vec_True
	}
	util.warn_if_reached()
	return .Al
}

// Compares a with b. Returns false if the condition is not a comparison.
@(export)
rz_type_cond_eval :: proc "c" (condition: Condition, a, b: i64) -> c.bool {
	#partial switch condition {
	case .Eq:
		return a == b
	case .Ne:
		return a != b
	case .Ge:
		return a >= b
	case .Gt:
		return a > b
	case .Le:
		return a <= b
	case .Lt:
		return a < b
	}
	return false
}

@(export)
rz_type_cond_eval_single :: proc "c" (condition: Condition, a: i64) -> c.bool {
	return rz_type_cond_eval(condition, a, 0)
}

// Appends the interval, with " || " if there is one in front of it. Returns false
// if no value can be in the interval.
@(private = "file")
append_interval :: proc "contextless" (text: ^util.String_Buffer, interval: Interval) -> bool {
	low, high := interval.low, interval.high
	if !low.is_set && !high.is_set {
		return true
	}
	is_bounded := low.is_set && high.is_set
	if is_bounded {
		if low.value > high.value {
			return false
		}
		if low.value == high.value && !(low.is_inclusive && high.is_inclusive) {
			return false
		}
	}
	if text.length != 0 {
		append_text(text, " || ")
	}
	if is_bounded && low.value == high.value {
		util.rz_strbuf_appendf(text, "== 0x%llx", low.value)
		return true
	}
	if low.is_set {
		util.rz_strbuf_appendf(text, ">= 0x%llx" if low.is_inclusive else "> 0x%llx", low.value)
	}
	if is_bounded {
		append_text(text, " && ")
	}
	if high.is_set {
		util.rz_strbuf_appendf(text, "<= 0x%llx" if high.is_inclusive else "< 0x%llx", high.value)
	}
	return true
}

// Returns false if the constraints are not a list of intervals.
@(private = "file")
append_constraints :: proc "contextless" (text: ^util.String_Buffer, constraints: []Constraint) -> bool {
	interval: Interval
	for constraint in constraints {
		bound := Bound {
			is_set = true,
			value  = constraint.val,
		}
		side: ^Bound
		#partial switch constraint.cond {
		case .Ge, .Gt:
			side = &interval.low
			bound.is_inclusive = constraint.cond == .Ge
		case .Le, .Lt:
			side = &interval.high
			bound.is_inclusive = constraint.cond == .Le
		case .Eq:
			// An interval of its own.
			bound.is_inclusive = true
			if !append_interval(text, interval) || !append_interval(text, {bound, bound}) {
				return false
			}
			interval = {}
			continue
		case:
			continue
		}
		if side.is_set {
			// Another bound of the same side starts the next interval, but only
			// if this one is complete.
			if !interval.low.is_set || !interval.high.is_set || !append_interval(text, interval) {
				return false
			}
			interval = {}
		}
		side^ = bound
	}
	return append_interval(text, interval)
}

// Returns the constraints as intervals like "> 0x0 && <= 0x9 || == 0x20", or nil
// if they are not a list of intervals or there are only other conditions.
@(export)
rz_type_interval_constraints_as_string :: proc "c" (constraints: ^util.Vector) -> cstring {
	if !util.precondition(constraints != nil) {
		return nil
	}
	text: util.String_Buffer
	if !append_constraints(&text, ([^]Constraint)(constraints.a)[:constraints.len]) || text.length == 0 {
		util.rz_strbuf_fini(&text)
		return nil
	}
	return take_text(&text)
}

@(private = "file")
copy_group :: proc "contextless" (text: cstring, groups: []rawptr, index: int) -> cstring {
	if index >= len(groups) {
		return nil
	}
	group := (^util.Regex_Match)(groups[index])
	return util.rz_str_ndup(([^]u8)(text)[group.start:], int(group.length))
}

@(private = "file")
parse_constraint :: proc "contextless" (regex: rawptr, text: cstring) -> (constraint: Constraint, ok: bool) {
	matches := util.rz_regex_match_first(regex, text, util.REGEX_ZERO_TERMINATED, 0, 0)
	if matches == nil {
		return
	}
	defer util.rz_pvector_free(matches)
	groups := util.pointers(matches)
	operator := copy_group(text, groups, 1)
	defer util.free(rawptr(operator))
	if operator == nil {
		return
	}
	constraint.cond = rz_type_cond_fromstring(operator)
	if constraint.cond == .Al {
		return
	}
	value := copy_group(text, groups, 2)
	constraint.val = util.rz_num_math_ut64(nil, value)
	util.free(rawptr(value))
	return constraint, true
}

// Appends the constraints of a list like ">0,<=9" or "gt 0, le 9" to the vector.
// The conditions are ==, !=, <, <=, > and >=. Returns false after an error, then
// the vector has the constraints in front of it.
@(export)
rz_type_interval_constraints_from_string :: proc "c" (text: cstring, constraints: ^util.Vector) -> c.bool {
	if !util.precondition(text != nil && constraints != nil) {
		return false
	}
	regex := util.rz_regex_new(CONSTRAINT_PATTERN, 0, 0, nil)
	if regex == nil {
		return false
	}
	defer util.rz_regex_free(regex)
	tokens := util.rz_str_split_duplist(text, ",", true)
	defer util.rz_list_free(tokens)
	for node := tokens.head if tokens != nil else nil; node != nil; node = node.next {
		token := cstring(node.val)
		if is_empty(token) {
			continue
		}
		constraint, ok := parse_constraint(regex, token)
		if !ok {
			log_error(
				"Invalid constraint \"%s\" (expected ==, !=, <, <=, >, >= followed by a value)\n",
				token,
				#procedure,
			)
			return false
		}
		util.rz_vector_push(constraints, &constraint)
	}
	return true
}
