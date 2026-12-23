// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

// Odin implementations of rz_util modules, exported through the C ABI declared
// in librz/include/rz_util/. See doc/odin.md for the porting rules.
package rz_util

import "base:intrinsics"
import "base:runtime"
import "core:c"

// Mirrors RZ_CHECKS_LEVEL in rz_assert.h. Meson passes the configured value.
CHECKS_LEVEL :: #config(RZ_CHECKS_LEVEL, 2)

// Mirrors RzLogLevel in rz_log.h, limited to the levels used here.
Log_Level :: enum c.int {
	Warn  = 3,
	Error = 4,
	Fatal = 5,
}

// Memory that crosses the C ABI must come from the C allocator, because C
// callers release it with free().
foreign import libc "system:c"

@(default_calling_convention = "c")
foreign libc {
	malloc :: proc(size: c.size_t) -> rawptr ---
	calloc :: proc(count, size: c.size_t) -> rawptr ---
	realloc :: proc(ptr: rawptr, size: c.size_t) -> rawptr ---
	free :: proc(ptr: rawptr) ---
	abort :: proc() -> ! ---
	strlen :: proc(s: cstring) -> c.size_t ---
	snprintf :: proc(output: [^]u8, size: c.size_t, format: cstring, #c_vararg args: ..any) -> c.int ---
	vsnprintf :: proc(output: [^]u8, size: c.size_t, format: cstring, arguments: Va_List_Argument) -> c.int ---
	memcmp :: proc(a, b: rawptr, size: c.size_t) -> c.int ---
	memset :: proc(destination: rawptr, value: c.int, size: c.size_t) -> rawptr ---
	strcmp :: proc(a, b: cstring) -> c.int ---
	strstr :: proc(haystack, needle: cstring) -> cstring ---
}

// The type of a C parameter which is declared as va_list. It is an array in the
// System V ABI for x86-64, which decays to a pointer, and a value elsewhere.
when ODIN_ARCH == .amd64 {
	Va_List_Argument :: ^c.va_list
} else {
	Va_List_Argument :: c.va_list
}

va_list_argument :: #force_inline proc "contextless" (list: ^c.va_list) -> Va_List_Argument {
	when ODIN_ARCH == .amd64 {
		return list
	} else {
		return list^
	}
}

va_list_pointer :: #force_inline proc "contextless" (argument: ^Va_List_Argument) -> ^c.va_list {
	when ODIN_ARCH == .amd64 {
		return argument^
	} else {
		return argument
	}
}

// Mirrors RzCodePoint in rz_unicode.h.
Code_Point :: u32

LAST_CODE_POINT :: 0x10ffff

Iterator_Next :: proc "c" (iterator: ^Iterator) -> rawptr

// Mirrors RzIterator in rz_iterator.h.
Iterator :: struct {
	current:   rawptr,
	user:      rawptr,
	next:      Iterator_Next,
	free:      proc "c" (rawptr),
	free_user: proc "c" (rawptr),
}

// Provided by the C part of rz_util, which this object is linked into.
@(default_calling_convention = "c")
foreign {
	rz_assert_log :: proc(level: Log_Level, format: cstring, #c_vararg args: ..any) ---
	rz_log :: proc(function, file: cstring, line: u32, level: Log_Level, tag, format: cstring, #c_vararg args: ..any) ---
	rz_str_newf :: proc(format: cstring, #c_vararg args: ..any) -> cstring ---
	rz_str_dup :: proc(source: cstring) -> cstring ---
	rz_str_ndup :: proc(source: [^]u8, length: int) -> cstring ---
	rz_str_ansi_len :: proc(source: cstring) -> c.size_t ---
}

// Mirrors struct rz_unicode_range_name_entry_t in rz_unicode.h.
Unicode_Block :: struct {
	from, to: Code_Point,
	name:     cstring,
}

// The table in unicode_blocks.c, declared as its first element.
foreign {
	rz_unicode_blocks: Unicode_Block
	rz_unicode_blocks_count: c.size_t
}

// Counterpart of rz_return_val_if_fail(): reports a violated precondition and
// returns false so that the caller can return its error value. The report is
// not inlined, so that short functions need no stack frame for it.
precondition :: #force_inline proc "contextless" (
	ok: bool,
	expression := #caller_expression(ok),
	location := #caller_location,
) -> bool {
	when CHECKS_LEVEL == 0 {
		return true
	} else {
		if intrinsics.expect(ok, true) {
			return true
		}
		report_violation(expression, location)
		return false
	}
}

@(private = "file")
report_violation :: #force_no_inline proc "contextless" (expression: string, location: runtime.Source_Code_Location) {
	when CHECKS_LEVEL >= 2 {
		rz_assert_log(
			.Warn,
			"%.*s: assertion '%.*s' failed (line %d); returning\n",
			c.int(len(location.procedure)),
			raw_data(location.procedure),
			c.int(len(expression)),
			raw_data(expression),
			c.int(location.line),
		)
	}
	when CHECKS_LEVEL >= 3 {
		abort()
	}
}

// Counterpart of rz_warn_if_reached(), which does not depend on CHECKS_LEVEL.
warn_if_reached :: #force_no_inline proc "contextless" (location := #caller_location) {
	rz_assert_log(
		.Warn,
		"(%.*s:%d):%.*s: code should not be reached\n",
		c.int(len(location.file_path)),
		raw_data(location.file_path),
		c.int(location.line),
		c.int(len(location.procedure)),
		raw_data(location.procedure),
	)
}

// View input whose length may be negative, which means "NUL-terminated".
input_bytes :: proc "contextless" (data: [^]u8, length: int) -> []u8 {
	if length < 0 {
		return data[:strlen(cstring(data))]
	}
	return data[:length]
}
