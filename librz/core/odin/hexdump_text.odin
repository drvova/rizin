// SPDX-FileCopyrightText: 2022 Peiwei Hu <jlu.hpw@foxmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Dumps memory as bytes, words, differences or references. The exports with a `_str`
// at the end return the text, which the caller releases with free(), and the others
// print it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The first number of columns of the terminal in which two dumps are side by side.
@(private = "file")
DIFF_COLUMNS_MIN :: 124

// Prints a dump, which it releases. Without one, logs what failed.
@(private = "file")
print_dump_text :: proc "contextless" (core: ^Core, text: [^]u8, subject: cstring, addr: u64) -> bool {
	if text == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "fail to print %s at 0x%llx\n", subject, addr)
		return false
	}
	defer util.free(text)
	print_text(core, cstring(text))
	return true
}

// Reads the bytes of a dump. A negative length means the bytes in front of the
// address. The bytes are released with free().
@(private = "file")
read_dump :: proc "contextless" (core: ^Core, addr: u64, length: c.int) -> (bytes: [^]u8, start: u64, size: c.int) {
	distance := abs(i64(length))
	if distance > i64(print_length_max(core)) {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"this <len> is too big (0x%x < 0x%x).",
			length,
			print_length_max(core),
		)
		distance = i64(print_length_max(core))
	}
	start = addr if length > 0 else addr - u64(distance)
	size = c.int(distance)
	bytes = ([^]u8)(util.malloc(c.size_t(size)))
	if bytes != nil {
		io.rz_io_read_at_mapped(core.io, start, bytes, c.size_t(size))
	}
	return
}

rz_core_print_hexdump :: proc "contextless" (
	core: ^Core,
	addr: u64,
	bytes: [^]u8,
	length, base, step: c.int,
	zoom_size: c.size_t,
) {
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	print_dump_text(core, util.rz_print_hexdump_str(core.print, addr, bytes, length, base, step, zoom_size), "hexdump", addr)
}

rz_core_print_hexdiff :: proc "c" (
	core: ^Core,
	addr1: u64,
	data1: [^]u8,
	addr2: u64,
	data2: [^]u8,
	length, is_wide: c.int,
) {
	text := util.rz_print_hexdiff_str(core.print, addr1, data1, addr2, data2, length, is_wide)
	if text == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"fail to print hexdiff between 0x%llx and 0x%llx\n",
			addr1,
			addr2,
		)
		return
	}
	print_owned_text(core, text)
}

// Dumps the bytes at both addresses and marks the differences.
@(export)
rz_core_print_hexdump_diff_str :: proc "c" (core: ^Core, addr1, addr2, length: u64) -> [^]u8 {
	if !util.precondition(core != nil && core.cons != nil && length > 0) {
		return nil
	}
	size := c.size_t(length)
	data1 := ([^]u8)(util.malloc(size))
	defer util.free(data1)
	data2 := ([^]u8)(util.malloc(size))
	defer util.free(data2)
	if data1 == nil || data2 == nil {
		return nil
	}
	util.rz_log(
		#procedure,
		#file,
		#line,
		.Verbose,
		nil,
		"print hexdump diff 0x%llx 0x%llx with len:%lld\n",
		addr1,
		addr2,
		i64(length),
	)
	// The dump has an int as length
	io.rz_io_read_at_mapped(core.io, addr1, data1, c.size_t(c.int(length)))
	io.rz_io_read_at_mapped(core.io, addr2, data2, c.size_t(c.int(length)))
	is_wide := c.int(core.cons.columns >= DIFF_COLUMNS_MIN)
	return util.rz_print_hexdiff_str(core.print, addr1, data1, addr2, data2, c.int(length), is_wide)
}

// The base for rz_print_hexdump_str() by the size of a word, or 0 if there is none.
// The size of integers there is not always the one of the word.
@(private = "file", rodata)
dump_bases := [Print_Format_Type][9]i8 {
	.Octal = {1 = 8},
	.Integer = {1 = -1, 2 = -10, 4 = 10, 8 = -8},
	.Hexadecimal = {1 = 16, 2 = 32, 4 = 32, 8 = 64},
	.Invalid = {},
}

@(private = "file", rodata)
integer_steps := [9]c.int {
	1 = 4,
	2 = 2,
	4 = 4,
	8 = 4,
}

// Dumps words of 1, 2, 4 or 8 bytes. A negative length means the bytes in front of
// the address.
@(export)
rz_core_print_dump_str :: proc "c" (
	core: ^Core,
	mode: Output_Mode,
	addr: u64,
	word_size: u8,
	length: c.int,
	format: Print_Format_Type,
) -> [^]u8 {
	if !util.precondition(core != nil) {
		return nil
	}
	if length == 0 || u32(format) >= u32(Print_Format_Type.Invalid) || int(word_size) >= len(dump_bases[.Octal]) {
		return nil
	}
	base := c.int(dump_bases[format][word_size])
	if base == 0 {
		return nil
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	bytes, start, size := read_dump(core, addr, length)
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	print := core.print
	util.rz_print_init_rowoffsets(print)
	previous := print.use_comments
	print.use_comments = false
	defer print.use_comments = previous
	#partial switch mode {
	case .Json:
		return util.rz_print_jsondump_str(print, bytes, size, c.int(word_size) * 8)
	case .Standard:
		step := integer_steps[word_size] if format == .Integer else c.int(word_size)
		return util.rz_print_hexdump_str(print, start, bytes, size, base, step, 1)
	}
	util.warn_if_reached()
	return nil
}

rz_core_print_dump :: proc "c" (
	core: ^Core,
	mode: Output_Mode,
	addr: u64,
	word_size: u8,
	length: c.int,
	format: Print_Format_Type,
) -> c.bool {
	text := rz_core_print_dump_str(core, mode, addr, word_size, length, format)
	return c.bool(print_dump_text(core, text, "dump", addr))
}

// Dumps bytes, or their differences from those at the distance between diff.from and
// diff.to if one of these variables is set.
@(export)
rz_core_print_hexdump_or_hexdiff_str :: proc "c" (
	core: ^Core,
	mode: Output_Mode,
	addr: u64,
	length: c.int,
	use_comments: c.bool,
) -> [^]u8 {
	if !util.precondition(core != nil) {
		return nil
	}
	if length == 0 {
		return nil
	}
	print := core.print
	previous := print.use_comments
	print.use_comments = use_comments && .Comment in print.flags
	defer print.use_comments = previous
	from := config.rz_config_get_i(core.config, "diff.from")
	to := config.rz_config_get_i(core.config, "diff.to")
	if from != 0 || to != 0 {
		if mode != .Standard {
			util.rz_log(#procedure, #file, #line, .Error, nil, "Hexdiff not supported in JSON\n")
			return nil
		}
		text := rz_core_print_hexdump_diff_str(core, addr, addr + to - from, u64(i64(length)))
		core.num.value = u64(i64(length))
		return text
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	bytes, start, size := read_dump(core, addr, length)
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	defer core.num.value = u64(size)
	#partial switch mode {
	case .Standard:
		return util.rz_print_hexdump_str(print, rz_core_pava(core, start), bytes, size, 16, 1, 1)
	case .Json:
		return util.rz_print_jsondump_str(print, bytes, size, 8)
	}
	util.warn_if_reached()
	return nil
}

rz_core_print_hexdump_or_hexdiff :: proc "c" (
	core: ^Core,
	mode: Output_Mode,
	addr: u64,
	length: c.int,
	use_comments: c.bool,
) -> c.bool {
	text := rz_core_print_hexdump_or_hexdiff_str(core, mode, addr, length, use_comments)
	return c.bool(print_dump_text(core, text, "hexdump", addr))
}

// Dumps one word of 1, 2, 4 or 8 bytes per line, with its address and the flag to which
// it points if has_offsets is set.
@(export)
rz_core_print_hexdump_byline_str :: proc "c" (
	core: ^Core,
	has_offsets: c.bool,
	addr: u64,
	length: c.int,
	word_size: u8,
) -> [^]u8 {
	if !util.precondition(core != nil && word_size != 0) {
		return nil
	}
	if length == 0 {
		return nil
	}
	bytes, start, size := read_dump(core, addr, length)
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	print := core.print
	output := util.rz_strbuf_new(nil)
	step := int(word_size)
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for offset := 0; offset + step <= int(size); offset += step {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		value := read_integer(bytes[offset:], print.big_endian != 0, step * 8)
		color := print.colorfor(print.user, value, true) if print.colorfor != nil else nil
		reset: cstring = "" if util.str_is_empty(color) else util.COLOR_RESET_ALL
		if has_offsets {
			section := util.rz_print_section_str(print, start + u64(offset))
			defer util.free(section)
			util.rz_strbuf_append(output, cstring(section))
			util.rz_strbuf_appendf(output, "0x%08llx ", start + u64(offset))
		}
		util.rz_strbuf_appendf(output, "%s0x%0*llx%s", text_or_empty(color), c.int(step * 2), value, reset)
		if has_offsets {
			name := rz_core_addr_get_flag_offset(core.flags, value)
			defer util.free(rawptr(name))
			util.rz_strbuf_appendf(output, "%s%s", cstring(" ") if name != nil else cstring(""), text_or_empty(name))
		}
		util.rz_strbuf_append(output, "\n")
	}
	return util.rz_strbuf_drain(output)
}

rz_core_print_hexdump_byline :: proc "c" (
	core: ^Core,
	has_offsets: c.bool,
	addr: u64,
	length: c.int,
	word_size: u8,
) -> c.bool {
	text := rz_core_print_hexdump_byline_str(core, has_offsets, addr, length, word_size)
	return c.bool(print_dump_text(core, text, "hexdump by line", addr))
}

// Dumps one word per line with what it refers to.
rz_core_print_hexdump_refs :: proc "c" (core: ^Core, addr: u64, length: c.size_t, word_size: c.int) -> cstring {
	if !util.precondition(core != nil) {
		return nil
	}
	bytes := ([^]u8)(util.malloc(length))
	if bytes == nil {
		return nil
	}
	defer util.free(bytes)
	bits := arch.rz_asm_get_bits(core.rasm)
	if bits == 16 {
		// Thumb is 16 bit ARM, but handles 32 bit data
		bits = 32
	}
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	io.rz_io_read_at_mapped(core.io, addr, bytes, length)
	print := core.print
	columns := print.cols
	print.cols = 1
	print.flags += {.References}
	defer {
		print.flags -= {.References}
		print.cols = columns
	}
	return cstring(util.rz_print_hexdump_str(print, addr, bytes, c.int(length), word_size * 8, bits / 8, 1))
}
