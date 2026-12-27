// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Small procedures which the print commands share.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_core_get_section_name :: proc(core: ^Core, addr: u64) -> cstring ---
}

// The number in an optional argument
@(private)
number_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring, index: c.int, otherwise: u64) -> u64 {
	return util.rz_num_math_ut64(core.num, argv[index]) if argc > index else otherwise
}

// The number of bytes in the first argument, which is optional
@(private)
length_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> i64 {
	return i64(number_argument(core, argc, argv, 1, u64(core.blocksize)))
}

// Copies the bytes from an address, those at the seek from the block as far as it holds them.
// Reports a length which is not usable. The result is released with free().
@(private)
bytes_at :: proc "contextless" (core: ^Core, addr: u64, length: i64) -> [^]u8 {
	if length < 1 || length > i64(core.blocksize_max) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the length %lld is not between 1 and %u\n",
			length,
			core.blocksize_max,
		)
		return nil
	}
	size := c.size_t(length)
	bytes := ([^]u8)(util.malloc(size))
	if bytes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %lld byte(s)\n", length)
		return nil
	}
	if addr == core.offset && length <= i64(core.blocksize) {
		copy(bytes[:size], core.block[:size])
	} else {
		io.rz_io_read_at_mapped(core.io, addr, bytes, size)
	}
	return bytes
}

@(private)
bytes_at_seek :: proc "contextless" (core: ^Core, length: i64) -> [^]u8 {
	return bytes_at(core, core.offset, length)
}

// The name of the section at an address, or "unknown". The result is released with free().
@(private)
section_name_at :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	name := rz_core_get_section_name(core, addr)
	if !util.str_is_empty(name) {
		util.rz_str_trim(([^]u8)(name))
		if !util.str_is_empty(name) {
			return name
		}
	}
	util.free(rawptr(name))
	return util.rz_str_dup("unknown")
}

// The function at the seek. Reports if there is none.
@(private)
function_at_seek :: proc "contextless" (core: ^Core) -> ^arch.Analysis_Function {
	function := function_at_or_around(core.analysis, core.offset)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", core.offset)
	}
	return function
}

// Prints text and a newline. Mirrors rz_cons_println().
@(private)
print_line :: proc "contextless" (core: ^Core, text: cstring) {
	cons.rz_cons_strcat(core.cons, text)
	cons.rz_cons_newline(core.cons)
}

@(private)
status_of :: #force_inline proc "contextless" (is_ok: bool) -> Command_Status {
	return .Ok if is_ok else .Error
}

// Prints and releases a text. It is nil if there was an error.
@(private)
print_owned_text :: proc "contextless" (core: ^Core, text: [^]u8) -> Command_Status {
	if text == nil {
		return .Error
	}
	defer util.free(text)
	print_text(core, cstring(text))
	return .Ok
}

// Like print_owned_text(), with a newline
@(private)
print_owned_line :: proc "contextless" (core: ^Core, text: [^]u8) -> Command_Status {
	if text == nil {
		return .Error
	}
	defer util.free(text)
	print_line(core, cstring(text))
	return .Ok
}

// Mirrors RZ_PRINT_*, how rz_core_print_format() shows the values.
@(private)
Format_Flag :: enum c.int {
	Must_See = 0,
	Json     = 3,
	Value    = 6,
	Dot      = 7,
	Quiet    = 8,
	Struct   = 9,
}

@(private)
Format_Flags :: bit_set[Format_Flag;c.int]
