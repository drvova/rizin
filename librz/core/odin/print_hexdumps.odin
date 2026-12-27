// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The hexdumps px and their variants.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c
	rz_core_print_hexdump_byline :: proc(core: ^Core, shows_offset: c.bool, addr: u64, length: c.int, word_size: u8) -> c.bool ---
	rz_core_print_hexdump_or_hexdiff :: proc(core: ^Core, mode: Output_Mode, addr: u64, length: c.int, use_comments: c.bool) -> c.bool ---
}

@(private = "file")
print_words :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
	word_size: u8,
	format: Print_Format_Type,
) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	return status_of(bool(rz_core_print_dump(core, mode, core.offset, word_size, length, format)))
}

// Prints one word in every line.
@(private = "file")
print_word_lines :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
	word_size: u8,
) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	shows_offset := mode != .Quiet && mode != .Quietest && bool(config.rz_config_get_b(core.config, "hex.offset"))
	return status_of(bool(rz_core_print_hexdump_byline(core, shows_offset, core.offset, length, word_size)))
}

// Prints a hexdump while a flag of the printer is set.
@(private = "file")
print_with_flag :: proc "contextless" (core: ^Core, length: i64, base: c.int, option: util.Print_Flag) -> Command_Status {
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at_seek(core, length)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	core.print.flags += {option}
	rz_core_print_hexdump(core, core.offset, bytes, c.int(length), base, 1, 1)
	core.print.flags -= {option}
	return .Ok
}

@(export)
rz_print_hexdump_annotated_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	if length % 16 != 0 {
		length += 16 - length % 16
	}
	print_annotated_hexdump(core, length)
	return .Ok
}

@(export)
rz_print_op_analysis_color_map_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	if length == 0 {
		return .Error
	}
	#partial switch state.mode {
	case .Long:
		return status_of(print_operation_dump_of_screen(core))
	case .Standard:
		return status_of(print_operation_dump(core, length))
	}
	util.warn_if_reached()
	return .Error
}

@(export)
rz_print_hexdump_comments_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	return status_of(bool(rz_core_print_hexdump_or_hexdiff(core, .Standard, core.offset, length, true)))
}

@(export)
rz_print_hexdump_comments_alias_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return rz_print_hexdump_comments_handler(core, argc, argv)
}

@(export)
rz_print_hexdump_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	return status_of(bool(rz_core_print_hexdump_or_hexdiff(core, state.mode, core.offset, length, false)))
}

@(export)
rz_print_hexdump_alias_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return rz_print_hexdump_handler(core, argc, argv, state)
}

@(export)
rz_print_hexdump_n_lines_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	lines := c.int(length_argument(core, argc, argv))
	size := i64(core.print.cols) * i64(lines)
	if size != i64(c.int(size)) {
		report_error("core: too many lines\n")
		return .Error
	}
	return status_of(bool(rz_core_print_hexdump_or_hexdiff(core, state.mode, core.offset, c.int(size), false)))
}

@(export)
rz_print_hexdump_function_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := function_at_seek(core)
	if function == nil {
		return .Error
	}
	previous := core.print.flags
	defer core.print.flags = previous
	core.print.flags -= {.Header}
	for block in pointers_of(function.bbs, ^arch.Analysis_Block) {
		bytes := ([^]u8)(util.malloc(c.size_t(block.size)))
		if bytes == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %llu byte(s)\n", block.size)
			return .Error
		}
		defer util.free(bytes)
		io.rz_io_read_at_mapped(core.io, block.addr, bytes, c.size_t(block.size))
		rz_core_print_hexdump(core, block.addr, bytes, c.int(block.size), 0, 16, 0)
	}
	return .Ok
}

@(export)
rz_print_hexdump_hexii_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	core.print.show_offset = config.rz_config_get_i(core.config, "hex.offset") != 0
	util.rz_print_hexii(core.print, core.offset, core.block, c.int(core.blocksize), core.print.cols)
	return .Ok
}

@(export)
rz_print_hexdump_sparse_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_with_flag(core, i64(c.int(length_argument(core, argc, argv))), 16, .Sparse)
}

@(export)
rz_print_hexdump_hexless_bytes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_with_flag(core, i64(c.int(length_argument(core, argc, argv))), 8, .No_Hexadecimal)
}

@(export)
rz_print_hexdump_hexless_words_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_with_flag(core, 4 * i64(c.int(length_argument(core, argc, argv))), 8, .No_Hexadecimal)
}

// Prints the bytes in front of the first NUL.
@(export)
rz_print_hexdump_hexpair_bytes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if length := c.int(util.rz_str_nlen(core.block, c.size_t(core.blocksize))); length != 0 {
		util.rz_print_bytes(core.print, core.block, length, "%02x")
	}
	return .Ok
}

@(export)
rz_print_hexdump_signed_integer_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 1, .Integer)
}

@(export)
rz_print_hexdump_signed_integer2_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 2, .Integer)
}

@(export)
rz_print_hexdump_signed_integer4_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 4, .Integer)
}

@(export)
rz_print_hexdump_signed_integer8_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 8, .Integer)
}

@(export)
rz_print_hexdump_hex2_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 2, .Hexadecimal)
}

@(export)
rz_print_hexdump_hex4_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 4, .Hexadecimal)
}

@(export)
rz_print_hexdump_hex8_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_words(core, argc, argv, state.mode, 8, .Hexadecimal)
}

@(export)
rz_print_hexdump_oct_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_words(core, argc, argv, .Standard, 1, .Octal)
}

@(export)
rz_print_hexdump_hex2l_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_word_lines(core, argc, argv, state.mode, 2)
}

@(export)
rz_print_hexdump_hex4l_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_word_lines(core, argc, argv, state.mode, 4)
}

@(export)
rz_print_hexdump_hex8l_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_word_lines(core, argc, argv, state.mode, 8)
}

// The number of bytes in a value of a width given by a letter, 0 for an unknown one
@(private = "file")
width_size :: proc "contextless" (core: ^Core, width: u8) -> u64 {
	switch width {
	case 'b':
		return 1
	case 'h':
		return 2
	case 'w':
		return 4
	case 'd':
		return 8
	case 'a':
		bits := arch.rz_asm_get_bits(core.rasm)
		return u64(bits / 8) if bits > 0 else 1
	}
	util.warn_if_reached()
	return 0
}

@(private = "file")
print_floats :: proc "contextless" (core: ^Core, count: u64, state: ^Command_Output) -> Command_Status {
	format := ([^]u8)(util.calloc(c.size_t(count) + 1, 1))
	if format == nil {
		return .Error
	}
	defer util.free(format)
	for &specifier in format[:count] {
		specifier = 'f'
	}
	return print_formatted(core, cstring(format), {.Must_See}, state)
}

@(private = "file")
print_strings_of_range :: proc "contextless" (core: ^Core, size: u64, state: ^Command_Output) -> Command_Status {
	previous := core.blocksize
	if !rz_core_block_size(core, u32(size)) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to set block size to %llu bytes.\n", size)
		return .Error
	}
	name: [1]cstring = {"psb"}
	status := rz_print_strings_current_block_handler(core, 1, raw_data(name[:]), state)
	if !rz_core_block_size(core, previous) {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Failed to reset block size to %u bytes.\n", previous)
		return .Error
	}
	return status
}

@(export)
rz_print_hexdump_format_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	count := util.rz_num_math_ut64(core.num, argv[1])
	if count == 0 {
		return .Ok
	}
	width := width_size(core, ([^]u8)(argv[3])[0])
	if width == 0 || count > u64(core.blocksize_max) / width {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot print %llu values of %llu bytes\n", count, width)
		return .Error
	}
	size := count * width
	switch ([^]u8)(argv[2])[0] {
	case 'x':
		return status_of(bool(rz_core_print_dump(core, state.mode, core.offset, u8(width), c.int(size), .Hexadecimal)))
	case 'o':
		return status_of(bool(rz_core_print_dump(core, state.mode, core.offset, 1, c.int(size), .Octal)))
	case 'd':
		return status_of(bool(rz_core_print_dump(core, state.mode, core.offset, u8(width), c.int(size), .Integer)))
	case 'f':
		return print_floats(core, count, state)
	case 's':
		return print_strings_of_range(core, size, state)
	}
	util.rz_log(#procedure, #file, #line, .Error, nil, "Invalid format: '%s'.\n", argv[2])
	return .Error
}

@(private = "file")
print_hex_pairs :: proc "contextless" (core: ^Core, addr, length: u64) -> Command_Status {
	bytes := ([^]u8)(util.malloc(c.size_t(length))) if length <= u64(max(c.int)) else nil
	if bytes == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "core: cannot allocate %llu byte(s)\n", length)
		return .Error
	}
	defer util.free(bytes)
	io.rz_io_read_at_mapped(core.io, addr, bytes, c.size_t(length))
	util.rz_print_bytes(core.print, bytes, c.int(length), "%02x")
	return .Ok
}

@(export)
rz_cmd_print_8bit_hexpair_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	length := length_argument(core, argc, argv)
	if length == 0 {
		return .Ok
	}
	if state.mode == .Standard {
		return print_hex_pairs(core, core.offset, u64(length))
	}
	bytes := bytes_at_seek(core, length)
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	code := util.rz_lang_byte_array(bytes, c.size_t(length), .Json)
	defer util.free(code)
	if util.str_is_empty(cstring(code)) {
		return .Error
	}
	print_text(core, cstring(code))
	return .Ok
}

@(export)
rz_cmd_print_8bit_hexpair_function_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	function := arch.rz_analysis_first_function_in(core.analysis, core.offset)
	if function == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot find function at 0x%08llx\n", core.offset)
		return .Error
	}
	return print_hex_pairs(core, arch.rz_analysis_function_min_addr(function), arch.rz_analysis_function_linear_size(function))
}

// Prints the characters of a hexdump only.
@(export)
rz_cmd_print_raw_printable_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	previous := config.rz_config_get_i(core.config, "hex.bytes")
	config.rz_config_set_i(core.config, "hex.bytes", 0)
	rz_core_cmd0(core, "pxx")
	config.rz_config_set_i(core.config, "hex.bytes", u64(c.int(previous)))
	return .Ok
}
