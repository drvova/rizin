// SPDX-FileCopyrightText: 2018-2020 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

package rz_util

import "base:intrinsics"
import "core:c"
import "core:c/libc"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_sys_getenv :: proc(name: cstring) -> [^]u8 ---
	rz_sys_backtrace :: proc() ---
	fputs :: proc(text: cstring, file: ^libc.FILE) -> c.int ---
}

// Mirrors RZ_ASSERT_STDOUT, which the test builds define with a compiler flag,
// so that failed assertions change the output of a test.
ASSERT_STDOUT :: #config(RZ_ASSERT_STDOUT, false)

@(private = "file")
stdout_log :: proc "c" (
	output, function, file: cstring,
	line: u32,
	level: Log_Level,
	tag, format: cstring,
	#c_vararg args: ..any,
) {
	fputs(output, libc.stdout)
}

@(private = "file")
print_message :: proc "contextless" (level: Log_Level, format: cstring, arguments: ^c.va_list) {
	when ASSERT_STDOUT {
		rz_log_add_callback(stdout_log)
		defer rz_log_del_callback(stdout_log)
	}
	rz_vlog(#procedure, #file, #line, level, nil, nil, format, va_list_argument(arguments))
}

// Every failed precondition is reported here, which makes this the place for a
// breakpoint. RZ_DEBUG_ASSERT in the environment enables a backtrace, and also
// stops the program if it is a number other than 0.
@(export)
rz_assert_log :: proc "c" (level: Log_Level, format: cstring, #c_vararg args: ..any) {
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, args)
	print_message(level, format, &arguments)
	intrinsics.c_va_end(&arguments)

	setting := rz_sys_getenv("RZ_DEBUG_ASSERT")
	if setting == nil {
		return
	}
	defer free(setting)
	rz_sys_backtrace()
	if libc.atoi(cstring(setting)) != 0 {
		sys_breakpoint()
	}
}
