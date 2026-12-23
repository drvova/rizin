// SPDX-FileCopyrightText: 2021-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2021-2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_diff

import util "rz:util/odin"

@(private = "file")
append_operation :: proc "contextless" (list: ^util.List, operation: Operation) -> bool {
	if !append_copy(list, operation) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_opcodes_new: cannot append op into opcodes\n")
		return false
	}
	return true
}

@(private = "file")
append_operations :: proc "contextless" (operations: ^util.List, diff: ^Diff) -> bool {
	matches: Matches
	defer util.free(matches.items)
	if !find_matches(diff, &matches) {
		return false
	}
	a, b: u32
	for match in matches.items[:matches.length] {
		type := Operation_Type.Invalid
		switch {
		case a < match.a && b < match.b:
			type = .Replace
		case a < match.a:
			type = .Delete
		case b < match.b:
			type = .Insert
		}
		if type != .Invalid && !append_operation(operations, {type, i32(a), i32(match.a), i32(b), i32(match.b)}) {
			return false
		}
		a = match.a + match.size
		b = match.b + match.size
		if match.size > 0 && !append_operation(operations, {.Equal, i32(match.a), i32(a), i32(match.b), i32(b)}) {
			return false
		}
	}
	return true
}

@(export)
rz_diff_opcodes_new :: proc "c" (diff: ^Diff) -> ^util.List {
	if !util.precondition(diff != nil) {
		return nil
	}
	operations := util.rz_list_newf(util.free)
	if operations == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_opcodes_new: cannot allocate opcodes\n")
		return nil
	}
	if !append_operations(operations, diff) {
		util.rz_list_free(operations)
		return nil
	}
	return operations
}

@(private = "file")
free_group :: proc "c" (group: rawptr) {
	util.rz_list_free((^util.List)(group))
}

// The bounds of a group are compared without a sign, as in the C version. Thus
// a range of a file which begins with less context than wanted has a negative
// start, which is visible in the output.
@(private = "file")
start_of_context :: proc "contextless" (start, end: i32, context_size: u32) -> i32 {
	return i32(max(u32(start), u32(end) - context_size))
}

@(private = "file")
end_of_context :: proc "contextless" (start, end: i32, context_size: u32) -> i32 {
	return i32(min(u32(end), u32(start) + context_size))
}

@(private = "file")
append_group :: proc "contextless" (groups: ^util.List) -> ^util.List {
	group := util.rz_list_newf(util.free)
	if group != nil && util.rz_list_append(groups, group) == nil {
		util.rz_list_free(group)
		return nil
	}
	return group
}

@(private = "file")
append_groups :: proc "contextless" (groups, operations: ^util.List, context_size: u32) -> bool {
	first := (^Operation)(operations.head.val)
	if first.type == .Equal {
		first.a_beg = start_of_context(first.a_beg, first.a_end, context_size)
		first.b_beg = start_of_context(first.b_beg, first.b_end, context_size)
	}
	last := (^Operation)(operations.tail.val)
	if last.type == .Equal {
		last.a_end = end_of_context(last.a_beg, last.a_end, context_size)
		last.b_end = end_of_context(last.b_beg, last.b_end, context_size)
	}
	if operations.length == 1 && first.type == .Equal && first.a_end - first.a_beg <= i32(context_size << 1) {
		// The arrays are equal.
		return true
	}

	group := append_group(groups)
	if group == nil {
		return false
	}
	for node := operations.head; node != nil; node = node.next {
		operation := (^Operation)(node.val)^
		if operation.type == .Equal && operation.a_end - operation.a_beg > i32(context_size << 1) {
			end := operation
			end.a_end = end_of_context(operation.a_beg, operation.a_end, context_size)
			end.b_end = end_of_context(operation.b_beg, operation.b_end, context_size)
			if !append_copy(group, end) {
				return false
			}
			if operations.length == 1 {
				return true
			}
			group = append_group(groups)
			if group == nil {
				return false
			}
			operation.a_beg = start_of_context(operation.a_beg, operation.a_end, context_size)
			operation.b_beg = start_of_context(operation.b_beg, operation.b_end, context_size)
		}
		if !append_copy(group, operation) {
			return false
		}
	}
	return true
}

@(export)
rz_diff_opcodes_grouped_new :: proc "c" (diff: ^Diff, n_groups: u32) -> ^util.List {
	if !util.precondition(diff != nil && n_groups > 1) {
		return nil
	}
	operations := rz_diff_opcodes_new(diff)
	if operations == nil {
		return nil
	}
	defer util.rz_list_free(operations)
	groups := util.rz_list_newf(free_group)
	if groups == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "rz_diff_opcodes_grouped_new: cannot allocate groups\n")
		return nil
	}
	// There are no operations if both arrays are empty.
	is_complete := operations.length > 0 || append_operation(operations, {.Equal, 0, 1, 0, 1})
	if !is_complete || !append_groups(groups, operations, n_groups) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"rz_diff_opcodes_grouped_new: cannot append group into groups\n",
		)
		util.rz_list_free(groups)
		return nil
	}
	return groups
}
