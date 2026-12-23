// SPDX-FileCopyrightText: 2025 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "core:c"

@(private = "file")
REGEX_EXTENDED :: 0x80
@(private = "file")
REGEX_ZERO_TERMINATED :: max(c.size_t)

// Mirrors RzRegexMatch in rz_regex.h.
@(private = "file")
Match :: struct {
	group, start, length: c.size_t,
}

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_regex_new :: proc(pattern: cstring, compile_flags, jit_flags: u32, compile_context: rawptr) -> rawptr ---
	rz_regex_free :: proc(regex: rawptr) ---
	rz_regex_match_first :: proc(regex: rawptr, text: cstring, size, offset: c.size_t, flags: u32) -> ^Pointer_Vector ---
	rz_regex_get_group_idx_by_name :: proc(regex: rawptr, group: cstring) -> i32 ---
}

// Mirrors RzIntervalBound in rz_itv.h, whose values are combinations of these
// bits. None is a closed interval, and both are an open one.
Interval_Bound :: enum c.int {
	Right_Open,
	Left_Open,
}
Interval_Bounds :: bit_set[Interval_Bound;c.int]

// Mirrors RzIntervalBoundedUt64.
Bounded_Interval :: struct {
	a, b:  u64,
	bound: Interval_Bounds,
}

// test_rz_itv_layout checks the C side of the same layout.
#assert(offset_of(Bounded_Interval, a) == 0)
#assert(offset_of(Bounded_Interval, b) == 8)
#assert(offset_of(Bounded_Interval, bound) == 16)
#assert(size_of(Bounded_Interval) == 16 + align_of(Bounded_Interval))
#assert(size_of(Match) == 3 * size_of(c.size_t))

@(private = "file")
NUMBER :: "(0x[a-fA-F0-9]+|[0-9]+)"
@(private = "file")
PATTERN :: "(?<left_bound>[([])\\s*(?<a>" + NUMBER + ")\\s*,\\s*(?<b>" + NUMBER + ")\\s*(?<right_bound>[])])"

// Returns the part of text which matches the group with this name.
@(private = "file")
group_text :: proc "contextless" (
	regex: rawptr,
	matches: ^Pointer_Vector,
	text: cstring,
	name: cstring,
) -> (
	group: []u8,
	ok: bool,
) {
	index := rz_regex_get_group_idx_by_name(regex, name)
	if index < 0 || c.size_t(index) >= matches.v.len {
		warn_if_reached()
		return nil, false
	}
	match := ([^]^Match)(matches.v.a)[index]
	if match == nil {
		warn_if_reached()
		return nil, false
	}
	return ([^]u8)(text)[match.start:][:match.length], true
}

@(private = "file")
number_value :: proc "contextless" (digits: []u8) -> u64 {
	copy := rz_str_ndup(raw_data(digits), len(digits))
	defer free(rawptr(copy))
	return rz_num_math_ut64(nil, copy)
}

// Parse an interval like "[0,1)", which may be surrounded by other text, or a
// number, which stands for the interval with only this value. output is not
// written if this fails.
@(export)
rz_itv_str_to_bounded_itv_ut64 :: proc "c" (text: cstring, output: ^Bounded_Interval) -> c.bool {
	if !precondition(text != nil && output != nil) {
		return false
	}
	first := ([^]u8)(text)[0]
	if first == 0 {
		return false
	}

	regex := rz_regex_new(PATTERN, REGEX_EXTENDED, 0, nil)
	if regex == nil {
		rz_log(#procedure, #file, #line, .Error, nil, "Could not build interval regex pattern.\n")
		return false
	}
	defer rz_regex_free(regex)
	matches := rz_regex_match_first(regex, text, REGEX_ZERO_TERMINATED, 0, 0)
	defer if matches != nil {
		rz_pvector_free(matches)
	}

	if matches == nil || matches.v.len == 0 {
		value := rz_num_math_ut64(nil, text)
		if value == 0 && first != '0' {
			rz_log(#procedure, #file, #line, .Error, nil, "Failed to parse: '%s'.\n", text)
			return false
		}
		output^ = {value, value, {}}
		return true
	}

	left := group_text(regex, matches, text, "left_bound") or_return
	right := group_text(regex, matches, text, "right_bound") or_return
	a := number_value(group_text(regex, matches, text, "a") or_return)
	b := number_value(group_text(regex, matches, text, "b") or_return)
	if a > b {
		rz_log(#procedure, #file, #line, .Error, nil, "a > b is not defined.\n")
		return false
	}

	bound: Interval_Bounds
	if left[0] == '(' {
		bound += {.Left_Open}
	}
	if right[0] == ')' {
		bound += {.Right_Open}
	}
	output^ = {a, b, bound}
	return true
}
