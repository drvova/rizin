// SPDX-FileCopyrightText: 2021 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Copies of the parts of tool_common.odin which rz-ar, rz-diff, rz-find, rz-gg, rz-run and
// rz-sign use. Delete this file when both exist.
package rz_main

import "base:intrinsics"
import "core:c"
import "core:c/libc"
import util "rz:util/odin"

// Mirrors Color_CYAN of rz_cons.h, in which the help prints its titles.
TITLE_COLOR :: "\x1b[36m"
TITLE_RESET :: util.COLOR_RESET_ALL

// Counterpart of RZ_LOG_ERROR.
log_tool_error :: proc "c" (format: cstring, #c_vararg args: ..any) {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	defer intrinsics.c_va_end(&arguments)
	util.rz_vlog("rz_main", #file, #line, .Error, nil, nil, format, util.va_list_argument(&arguments))
}

// Returns the exit code.
print_tool_version :: proc "contextless" (program: cstring) -> c.int {
	sys_path := util.rz_path_new()
	if sys_path == nil {
		return 1
	}
	defer util.rz_path_free(sys_path)
	rz_main_version_print(sys_path, program)
	return 0
}

// Like strtoull() and strtoll() with base 0 in C, which know binary numbers. Numbers
// out of range saturate.
parse_u64 :: proc "contextless" (text: cstring) -> u64 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		number := u64(libc.strtoull(digits, nil, 2))
		return -number if is_negative else number
	}
	return u64(libc.strtoull(text, nil, 0))
}

parse_i64 :: proc "contextless" (text: cstring) -> i64 {
	if digits, is_negative := util.binary_digits(text); digits != nil {
		number := i64(libc.strtoll(digits, nil, 2))
		return -number if is_negative else number
	}
	return i64(libc.strtoll(text, nil, 0))
}
