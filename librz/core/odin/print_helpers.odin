// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Small procedures which the print commands share.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The number of bytes in the first argument, which is optional
@(private)
length_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> i64 {
	return i64(evaluate_argument(core, argc, argv, 1, u64(core.blocksize)))
}

// The largest number of bytes which a print command handles at once. `bm 0` leaves only the range of an int.
@(private)
print_length_max :: proc "contextless" (core: ^Core) -> u32 {
	return min(core.blocksize_max, u32(max(c.int))) if core.blocksize_max != 0 else u32(max(c.int))
}

// The number in the argument, or the fallback without it. Limited to the largest int in both directions.
@(private)
clamped_argument :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring, index: c.int, fallback: i64) -> c.int {
	number := i64(evaluate_argument(core, argc, argv, index, u64(fallback)))
	return c.int(clamp(number, -i64(max(c.int)), i64(max(c.int))))
}

// Like length_argument(), but limited to the largest int in both directions. A negative number means the
// bytes before the seek.
@(private)
signed_length :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> c.int {
	return clamped_argument(core, argc, argv, 1, i64(core.blocksize))
}

// The number of units which are disassembled from the argument, negative ones are before the seek.
// Reports 0 and numbers with more than the limit.
@(private)
disassembly_count :: proc "contextless" (core: ^Core, argument: cstring, limit: u32, unit: cstring) -> (count: c.int, ok: bool) {
	number := i64(util.rz_num_math_ut64(core.num, argument))
	if number == 0 {
		report_error("The argument cannot be zero\n")
		return
	}
	if number > i64(limit) || number < -i64(limit) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot disassemble more than %u %s\n",
			limit,
			unit,
		)
		return
	}
	return c.int(number), true
}

// Reads like rz_io_read_at_mapped(), but fills the bytes which are not mapped also without io.ff.
@(private)
read_filled :: proc "contextless" (core: ^Core, addr: u64, data: [^]u8, size: c.size_t) -> bool {
	util.memset(data, core.io.overflow_byte, size)
	return bool(io.rz_io_read_at_mapped(core.io, addr, data, size))
}

// Copies the bytes from an address, with use_block those at the seek from the block if it holds them.
// Reports a length which is not usable. The result is released with free().
@(private)
bytes_at :: proc "contextless" (core: ^Core, addr: u64, length: i64, use_block := true) -> [^]u8 {
	if length < 1 || length > i64(print_length_max(core)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: the length %lld is not between 1 and %u\n",
			length,
			print_length_max(core),
		)
		return nil
	}
	size := c.size_t(length)
	bytes := ([^]u8)(util.malloc(size))
	if bytes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %lld byte(s)\n", length)
		return nil
	}
	if use_block && addr == core.offset && length <= i64(core.blocksize) {
		copy(bytes[:size], loaded_block(core)[:size])
	} else {
		read_filled(core, addr, bytes, size)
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

// Prints two digits for each byte and a newline, until an interrupt.
@(private)
print_hexadecimal :: proc "contextless" (core: ^Core, bytes: []u8) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for value in bytes {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		cons.rz_cons_printf(core.cons, "%02x", c.int(value))
	}
	cons.rz_cons_newline(core.cons)
}

// Prints text and a newline. Mirrors rz_cons_println().
@(private)
print_line :: proc "contextless" (core: ^Core, text: cstring) {
	cons.rz_cons_strcat(core.cons, text)
	cons.rz_cons_newline(core.cons)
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
	Must_Set = 4,
	Value    = 6,
	Dot      = 7,
	Quiet    = 8,
	Struct   = 9,
}

@(private)
Format_Flags :: bit_set[Format_Flag;c.int]
