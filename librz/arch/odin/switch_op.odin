// SPDX-FileCopyrightText: 2014-2019 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2019 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_arch

import util "rz:util/odin"

@(export)
rz_analysis_switch_op_new :: proc "c" (addr, min_val, max_val, def_val: u64) -> ^Analysis_Switch_Op {
	switch_op := (^Analysis_Switch_Op)(util.malloc(size_of(Analysis_Switch_Op)))
	if switch_op == nil {
		return nil
	}
	cases := util.rz_list_newf(util.free)
	if cases == nil {
		util.free(switch_op)
		return nil
	}
	switch_op^ = {
		addr    = addr,
		min_val = min_val,
		def_val = def_val,
		max_val = max_val,
		cases   = cases,
	}
	return switch_op
}

@(export)
rz_analysis_switch_op_free :: proc "c" (switch_op: ^Analysis_Switch_Op) {
	if switch_op != nil {
		util.rz_list_free(switch_op.cases)
		util.free(switch_op)
	}
}

@(export)
rz_analysis_case_op_new :: proc "c" (addr, value, jump: u64) -> ^Analysis_Case_Op {
	case_op := (^Analysis_Case_Op)(util.malloc(size_of(Analysis_Case_Op)))
	if case_op != nil {
		case_op^ = {
			addr  = addr,
			jump  = jump,
			value = value,
		}
	}
	return case_op
}

// Returns the new case, which switch_op owns, or nil on failure.
@(export)
rz_analysis_switch_op_add_case :: proc "c" (
	switch_op: ^Analysis_Switch_Op,
	addr, value, jump: u64,
) -> ^Analysis_Case_Op {
	if !util.precondition(switch_op != nil && addr != max(u64)) {
		return nil
	}
	case_op := rz_analysis_case_op_new(addr, value, jump)
	if case_op != nil && util.rz_list_append(switch_op.cases, case_op) == nil {
		util.free(case_op)
		return nil
	}
	return case_op
}

// The type of the enumeration is borrowed by both.
switch_op_copy :: proc "contextless" (switch_op: ^Analysis_Switch_Op) -> ^Analysis_Switch_Op {
	copy := rz_analysis_switch_op_new(switch_op.addr, switch_op.min_val, switch_op.max_val, switch_op.def_val)
	if copy == nil {
		return nil
	}
	copy.enum_type = switch_op.enum_type
	for node := switch_op.cases.head; node != nil; node = node.next {
		case_op := (^Analysis_Case_Op)(node.val)
		rz_analysis_switch_op_add_case(copy, case_op.addr, case_op.value, case_op.jump)
	}
	return copy
}
