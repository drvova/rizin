// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The words of a range with what they refer to.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import config "rz:config/odin"
import io "rz:io/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	// cprint.c. The result is released with free().
	rz_core_print_hexdump_refs :: proc(core: ^Core, addr: u64, length: c.size_t, word_size: c.int) -> cstring ---
}

@(private = "file")
Word :: struct {
	addr:  u64,
	value: u64,
	// Description of the value as an address, nil if there is none
	text:  cstring,
}

@(private = "file")
Word_Range :: struct {
	core:          ^Core,
	addr:          u64,
	bytes:         []u8,
	word_size:     int,
	is_big_endian: bool,
}

@(private = "file")
reference_text :: proc "contextless" (p: ^util.Print, value: u64) -> cstring {
	if p.hasrefs == nil {
		return nil
	}
	text := p.hasrefs(p.user, value, c.int(Output_Mode.Standard))
	if util.str_is_empty(text) {
		util.free(rawptr(text))
		return nil
	}
	util.rz_str_trim(([^]u8)(text))
	return text
}

// Visits the words which are completely in the range. The text is released with free().
@(private = "file")
next_word :: proc "contextless" (range: ^Word_Range) -> (word: Word, ok: bool) {
	if len(range.bytes) < range.word_size {
		return
	}
	word.addr = range.addr
	word.value = read_word(range.bytes[:range.word_size], range.is_big_endian)
	word.text = reference_text(range.core.print, word.value)
	range.addr += u64(range.word_size)
	range.bytes = range.bytes[range.word_size:]
	return word, true
}

@(private = "file")
fill_table :: proc "contextless" (range: ^Word_Range, table: ^util.Table, query: cstring) {
	util.rz_table_add_column(table, .Number, "addr")
	util.rz_table_add_column(table, .Number, "value")
	util.rz_table_add_column(table, .String, "refs")
	for word in next_word(range) {
		defer util.free(rawptr(word.text))
		util.rz_table_add_rowf(table, "xxs", word.addr, word.value, text_or_empty(word.text))
	}
	util.rz_table_query(table, query)
}

@(private = "file")
add_words :: proc "contextless" (range: ^Word_Range, pj: ^util.Pj) {
	core := range.core
	depth := c.int(config.rz_config_get_i(core.config, "hex.depth"))
	util.pj_a(pj)
	for word in next_word(range) {
		util.pj_o(pj)
		util.pj_kn(pj, "addr", word.addr)
		util.pj_kn(pj, "value", word.value)
		if word.text != nil {
			defer util.free(rawptr(word.text))
			escaped := util.rz_str_escape(word.text)
			defer util.free(escaped)
			util.pj_ks(pj, "refstr", util.rz_str_trim_head_ro(cstring(escaped)))
			util.pj_k(pj, "ref")
			util.free(rawptr(rz_core_analysis_hasrefs_to_depth(core, word.value, pj, depth)))
		}
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

@(private)
print_word_references :: proc "contextless" (
	core: ^Core,
	addr: u64,
	length: c.int,
	state: ^Command_Output,
	word_size: int,
	query: cstring,
) -> Command_Status {
	if length == 0 {
		return .Ok
	}
	bytes := bytes_at(core, addr, i64(length))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	range := Word_Range {
		core          = core,
		addr          = addr,
		bytes         = bytes[:length],
		word_size     = word_size,
		is_big_endian = bool(arch.rz_asm_is_big_endian_set(core.rasm)),
	}
	#partial switch state.mode {
	case .Table:
		fill_table(&range, state.d.t, query)
	case .Json:
		add_words(&range, state.d.pj)
	case .Quiet:
		for word in next_word(&range) {
			defer util.free(rawptr(word.text))
			cons.rz_cons_printf(core.cons, "%s\n", text_or_empty(word.text))
		}
	case .Standard:
		text := rz_core_print_hexdump_refs(core, addr, c.size_t(length), c.int(word_size))
		defer util.free(rawptr(text))
		print_text(core, text_or_empty(text))
	case:
		util.warn_if_reached()
		return .Error
	}
	return .Ok
}

@(private = "file")
print_references :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
	word_size: int,
) -> Command_Status {
	switch word_size {
	case 1, 2, 4, 8:
		length := c.int(length_argument(core, argc, argv))
		return print_word_references(core, core.offset, length, state, word_size, argv[2] if argc > 2 else nil)
	}
	util.warn_if_reached()
	return .Error
}

@(export)
rz_print_hexword_references_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_references(core, argc, argv, state, int(arch.rz_analysis_get_address_bits(core.analysis)) / 8)
}

@(export)
rz_print_hexword_references_1_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_references(core, argc, argv, state, 1)
}

@(export)
rz_print_hexword_references_2_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_references(core, argc, argv, state, 2)
}

@(export)
rz_print_hexword_references_4_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_references(core, argc, argv, state, 4)
}

@(export)
rz_print_hexword_references_8_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	return print_references(core, argc, argv, state, 8)
}

// Prints the addresses in a table of 32 bit distances from the seek. A value can be an address itself.
// The table ends at the first value for which there is no data.
@(export)
rz_print_delta_pointer_table_handler :: proc "c" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	state: ^Command_Output,
) -> Command_Status {
	length := c.int(length_argument(core, argc, argv))
	if length == 0 {
		return .Ok
	}
	origin := number_argument(core, argc, argv, 2, core.offset)
	bytes := bytes_at_seek(core, i64(length))
	if bytes == nil {
		return .Error
	}
	defer util.free(bytes)
	if !io.rz_io_is_valid_offset(core.io, origin, 0) || !io.rz_io_is_valid_offset(core.io, core.offset, 0) {
		return .Ok
	}
	for rest := bytes[:length]; len(rest) >= size_of(i32); rest = rest[size_of(i32):] {
		distance := u64(i64(i32(read_word(rest[:size_of(i32)], false))))
		target := core.offset + distance
		if !io.rz_io_is_valid_offset(core.io, target, 0) {
			if !io.rz_io_is_valid_offset(core.io, distance, 0) {
				break
			}
			target = distance
		}
		position := core.offset + u64(int(length) - len(rest))
		cons.rz_cons_printf(core.cons, "0x%08llx -> 0x%08llx\n", position, target)
	}
	return .Ok
}
