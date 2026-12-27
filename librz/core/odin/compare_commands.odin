// SPDX-FileCopyrightText: 2009-2019 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which compare memory with other data (c), and the watchers of memory (cw).
package rz_core

import "core:c"
import "core:c/libc"
import "base:intrinsics"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// In consoles with more columns, hexdumps of both sides are printed next to each other.
@(private = "file")
SINGLE_HEXDUMP_COLUMNS :: 123

@(private = "file")
has_color :: proc "contextless" (core: ^Core) -> bool {
	return config.rz_config_get_i(core.config, "scr.color") != 0
}

// Prints both sides as words of type T, one per line.
@(private = "file")
compare_words :: proc "contextless" (core: ^Core, addr1, addr2: u64, $T: typeid) {
	WORD_SIZE :: size_of(T)
	is_colored := has_color(core)
	is_big_endian := bool(config.rz_config_get_b(core.config, "cfg.bigendian"))
	palette := &core.cons.current.pal
	reset: cstring = cons.ANSI_RESET if is_colored else ""
	for i := 0; i < int(core.blocksize); i += WORD_SIZE {
		words: [2]T
		for addr, j in ([2]u64{addr1, addr2}) {
			bytes: [WORD_SIZE]u8
			io.rz_io_nread_at(core.io, addr + u64(i), raw_data(&bytes), WORD_SIZE)
			words[j] = T(read_integer(raw_data(&bytes), is_big_endian, WORD_SIZE * 8))
		}
		is_same := words[0] == words[1]
		color := palette.graph_false if is_colored && !is_same else ""
		if is_colored {
			cons.rz_cons_printf(core.cons, "%s0x%08llx  %s", palette.offset, addr1 + u64(i), reset)
		} else {
			cons.rz_cons_printf(core.cons, "0x%08llx  ", addr1 + u64(i))
		}
		cons.rz_cons_printf(
			core.cons,
			"%s0x%0*llx %c 0x%0*llx%s\n",
			color,
			c.int(WORD_SIZE * 2),
			u64(words[0]),
			c.int('=' if is_same else '!'),
			c.int(WORD_SIZE * 2),
			u64(words[1]),
			reset,
		)
	}
}

// Prints a hexdump with both versions of the lines which differ.
@(private = "file")
print_unified_hexdump :: proc "contextless" (core: ^Core, comparison: ^Comparison) -> bool {
	LINE_SIZE :: 16
	if comparison == nil {
		return false
	}
	flags := core.print.flags
	core.print.flags -= {.Header}
	for i := 0; i < int(comparison.len); i += LINE_SIZE {
		size := min(LINE_SIZE, int(comparison.len) - i)
		addr1, addr2 := comparison.addr1 + u64(i), comparison.addr2 + u64(i)
		data1, data2 := comparison.data1[i:], comparison.data2[i:]
		if util.memcmp(data1, data2, c.size_t(size)) == 0 {
			print_text(core, "  ")
			rz_core_print_hexdiff(core, addr1, data1, addr1, data1, c.int(size), 0)
		} else {
			print_text(core, "- ")
			rz_core_print_hexdiff(core, addr1, data1, addr2, data2, c.int(size), 0)
			print_text(core, "+ ")
			rz_core_print_hexdiff(core, addr2, data2, addr1, data1, c.int(size), 0)
		}
	}
	if .Header in flags {
		core.print.flags += {.Header}
	}
	return true
}

// Prints the bits of value. Those which other does not have are green if set, else red.
@(private = "file")
print_bits :: proc "contextless" (core: ^Core, value, other: u8, is_colored: bool) {
	palette := &core.cons.current.pal
	reset: cstring = cons.ANSI_RESET if is_colored else ""
	for i := 7; i >= 0; i -= 1 {
		bit := value >> u32(i) & 1
		color: cstring = ""
		if is_colored && bit != other >> u32(i) & 1 {
			color = palette.graph_true if bit != 0 else palette.graph_false
		}
		cons.rz_cons_printf(core.cons, "%s%d%s ", color, c.int(bit), reset)
	}
}

@(private = "file")
print_bit_comparison :: proc "contextless" (core: ^Core, comparison: ^Comparison) {
	is_colored := has_color(core)
	palette := &core.cons.current.pal
	reset: cstring = cons.ANSI_RESET if is_colored else ""
	if config.rz_config_get_i(core.config, "hex.header") != 0 {
		// The address is wider than its title
		width := libc.snprintf(nil, 0, "0x%08llx", comparison.addr1)
		cons.rz_cons_printf(
			core.cons,
			"%s- offset -%*s  7 6 5 4 3 2 1 0%s\n",
			palette.offset if is_colored else "",
			width - 10,
			cstring(""),
			reset,
		)
	}
	color := palette.graph_false if is_colored else ""
	cons.rz_cons_printf(core.cons, "%s0x%08llx%s  ", color, comparison.addr1, reset)
	print_bits(core, comparison.data1[0], comparison.data2[0], is_colored)
	color = palette.graph_true if is_colored else ""
	cons.rz_cons_printf(core.cons, "\n%s0x%08llx%s  ", color, comparison.addr2, reset)
	print_bits(core, comparison.data2[0], comparison.data1[0], is_colored)
	cons.rz_cons_newline(core.cons)
}

// Prints and frees the comparison, which can be nil.
@(private = "file")
print_comparison :: proc "contextless" (
	core: ^Core,
	comparison: ^Comparison,
	state: ^Command_Output,
) -> Command_Status {
	if comparison == nil {
		return .Error
	}
	result := rz_core_cmp_print(core, comparison, state)
	rz_core_cmp_free(comparison)
	return .Ok if result != -1 else .Error
}

@(private = "file")
address_argument :: #force_inline proc "contextless" (core: ^Core, argument: cstring) -> u64 {
	return util.rz_num_math_ut64(core.num, argument)
}

// c
@(export)
rz_cmd_cmp_string_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	text := ([^]u8)(util.rz_str_dup(argv[1]))
	defer util.free(text)
	length := util.rz_str_unescape(text)
	return print_comparison(core, rz_core_cmp_mem_data(core, core.offset, text, u32(length)), state)
}

// c1
@(export)
rz_cmd_cmp_bits_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	comparison := rz_core_cmp_mem_mem(core, core.offset, address_argument(core, argv[1]), 1)
	if comparison == nil {
		return .Error
	}
	print_bit_comparison(core, comparison)
	rz_core_cmp_free(comparison)
	return .Ok
}

// ca
@(export)
rz_cmd_cmp_addr_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	// The address is the last one so that $? has its value
	size := u32(util.rz_num_math_ut64(core.num, argv[2]))
	addr := address_argument(core, argv[1])
	return print_comparison(core, rz_core_cmp_mem_mem(core, core.offset, addr, size), state)
}

// cb: compares the memory with a number.
@(export)
rz_cmd_cmp_bytes_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	size := util.rz_num_math_ut64(core.num, argv[2])
	if size > size_of(u64) {
		report_error("Cannot compare more than 8 bytes. Use the c command instead.\n")
		return .Error
	}
	is_big_endian := config.rz_config_get_b(core.config, "cfg.bigendian")
	number := util.rz_num_math_ut64(core.num, argv[1])
	bytes: [size_of(u64)]u8
	intrinsics.unaligned_store((^u64)(&bytes), intrinsics.byte_swap(number) if is_big_endian else number)
	// The least significant bytes
	first := size_of(u64) - size if is_big_endian && size > 0 else 0
	data := ([^]u8)(&bytes)[first:]
	return print_comparison(core, rz_core_cmp_mem_data(core, core.offset, data, u32(size)), state)
}

@(private = "file")
print_block_difference :: proc "contextless" (core: ^Core, addr: u64) {
	data := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if data == nil {
		return
	}
	libc.memset(data, 0xff, c.size_t(core.blocksize))
	io.rz_io_nread_at(core.io, addr, data, c.size_t(core.blocksize))
	is_wide := core.cons.columns > SINGLE_HEXDUMP_COLUMNS
	rz_core_print_hexdiff(
		core,
		core.offset,
		core.block,
		addr,
		data,
		c.int(core.blocksize),
		c.int(is_wide),
	)
	util.free(data)
}

// cc
@(export)
rz_cmd_cmp_hex_block_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	print_block_difference(core, address_argument(core, argv[1]))
	return .Ok
}

// ccc
@(export)
rz_cmd_cmp_hex_diff_lines_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	flags := core.print.flags
	core.print.flags += {.Only_Differences}
	print_block_difference(core, address_argument(core, argv[1]))
	core.print.flags = flags
	return .Ok
}

@(private = "file")
compare_disassembly :: proc "contextless" (core: ^Core, addr: u64, is_unified: c.bool) -> Command_Status {
	comparisons := rz_core_cmp_disasm(core, core.offset, addr, core.blocksize)
	ok := rz_core_cmp_disasm_print(core, comparisons, is_unified)
	util.rz_list_free(comparisons)
	return status_of(ok)
}

// ccd
@(export)
rz_cmd_cmp_disasm_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return compare_disassembly(core, address_argument(core, argv[1]), false)
}

// cf: compares up to one block with the start of a file.
@(export)
rz_cmd_cmp_file_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	path := argv[1]
	file := util.rz_sys_fopen(path, "rb")
	if file == nil {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot open file: %s\n", path)
		return .Error
	}
	defer libc.fclose(file)
	data := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if data == nil {
		return .Error
	}
	defer util.free(data)
	length := libc.fread(data, 1, c.size_t(core.blocksize), file)
	if length < 1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read file: %s\n", path)
		return .Error
	}
	return print_comparison(core, rz_core_cmp_mem_data(core, core.offset, data, u32(length)), state)
}

// cu
@(export)
rz_cmd_cmp_unified_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	comparison := rz_core_cmp_mem_mem(core, core.offset, address_argument(core, argv[1]), core.blocksize)
	ok := print_unified_hexdump(core, comparison)
	rz_core_cmp_free(comparison)
	return .Ok if ok else .Error
}

// cu1
@(export)
rz_cmd_cmp_unified1_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compare_words(core, core.offset, address_argument(core, argv[1]), u8)
	return .Ok
}

// cu2
@(export)
rz_cmd_cmp_unified2_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compare_words(core, core.offset, address_argument(core, argv[1]), u16)
	return .Ok
}

// cu4
@(export)
rz_cmd_cmp_unified4_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compare_words(core, core.offset, address_argument(core, argv[1]), u32)
	return .Ok
}

// cu8
@(export)
rz_cmd_cmp_unified8_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	compare_words(core, core.offset, address_argument(core, argv[1]), u64)
	return .Ok
}

// cud
@(export)
rz_cmd_cmp_unified_disasm_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return compare_disassembly(core, address_argument(core, argv[1]), true)
}

// cw
@(export)
rz_cmd_cmp_add_memory_watcher_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	size := c.int(util.rz_num_math_ut64(core.num, argv[1]))
	return status_of(rz_core_cmpwatch_add(core, core.offset, size, argv[2]))
}

// cwl
@(export)
rz_cmd_cmp_list_compare_watchers_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	mode: Output_Mode,
) -> Command_Status {
	rz_core_cmpwatch_show(core, max(u64), mode)
	return .Ok
}

// cwr
@(export)
rz_cmd_cmp_reset_watcher_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_cmpwatch_revert(core, core.offset))
}

// cwu
@(export)
rz_cmd_cmp_update_watcher_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_cmpwatch_update(core, core.offset))
}

// cwx
@(export)
rz_cmd_cmp_remove_watcher_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return status_of(rz_core_cmpwatch_del(core, core.offset))
}

// cx: compares the memory with digits, "." matches everything.
@(export)
rz_cmd_cmp_hexpair_string_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	pattern := ([^]u8)(util.rz_str_dup(argv[1]))
	defer util.free(pattern)
	util.rz_str_remove_char(pattern, ' ')
	digit_count := len(cstring(pattern))
	length := digit_count / 2
	// The bytes of the memory, then their digits, which the bytes of the pattern replace
	memory := ([^]u8)(util.calloc(1, c.size_t(length + 1)))
	defer util.free(memory)
	buffer := ([^]u8)(util.malloc(c.size_t(digit_count + 1)))
	defer util.free(buffer)
	if memory == nil || buffer == nil {
		return .Error
	}
	// The pattern can be larger than the block
	io.rz_io_read_at_mapped(core.io, core.offset, memory, c.size_t(length))
	byte_count := util.rz_hex_bin2str(memory, c.int(length), buffer)
	for i in 0 ..< int(byte_count) * 2 {
		if pattern[i] == '.' {
			pattern[i] = buffer[i]
		}
	}
	if util.rz_hex_str2bin(pattern, buffer) < 1 {
		report_error("Cannot parse hexpair\n")
		return .Error
	}
	comparison := rz_core_cmp_mem_data(core, core.offset, buffer, u32(length))
	if comparison == nil {
		return .Error
	}
	core.num.value = 0 if comparison.same else 1
	return print_comparison(core, comparison, state)
}

// cX
@(export)
rz_cmd_cmp_hex_block_hexdiff_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	data := ([^]u8)(util.malloc(c.size_t(core.blocksize)))
	if data == nil {
		return .Error
	}
	defer util.free(data)
	addr := address_argument(core, argv[1])
	if io.rz_io_nread_at(core.io, addr, data, c.size_t(core.blocksize)) == -1 {
		util.rz_log(#procedure, #file, #line, .Error, nil, "Cannot read hexdump at %s\n", argv[1])
		return .Error
	}
	return print_comparison(core, rz_core_cmp_mem_data(core, core.offset, data, core.blocksize), state)
}
