// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The state of the listing which pd and its relatives print.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// A row of the lines which connect jumps with their destinations.
@(private)
Reference_Row :: struct {
	// Both are nil if there are no lines.
	glyphs: cstring,
	// One letter for each glyph
	colors: cstring,
}

@(private)
Operand_Text :: struct {
	// What is printed, with colors
	shown:    [^]u8,
	// The same without colors, or nil if shown has none
	plain:    [^]u8,
	// The instruction for asm.decode, or nil
	decoded:  cstring,
	// The result of rz_parse_filter() for the last instruction
	filtered: [1024]u8,
}

// Equal instructions in a row, which are printed as one.
@(private)
Repeated_Instruction :: struct {
	name:     cstring,
	count:    c.int,
	skipping: bool,
}

// A function or a flag which an address is relative to.
@(private)
Nearest_Name :: struct {
	name:   cstring,
	offset: u64,
	known:  bool,
}

@(private)
Disassembly :: struct {
	core:                ^Core,
	settings:            Disassembly_Settings,
	input:               Disassembly_Input,

	// The address of the current line, and the one to show for it
	at:                  u64,
	virtual_at:          u64,
	// at relative to the start of the listing
	index:               c.int,
	line:                c.int,
	line_limit:          c.int,
	// The byte with the cursor relative to the start, or -1
	cursor:              c.int,
	// The address whose line is marked: the target of the jump at the cursor, or the pc
	marked:              u64,
	// The value of asm.highlight, or max(u64)
	highlighted:         u64,
	interactive:         bool,
	// Skip everything outside of this function if it is not nil.
	only_function:       ^arch.Analysis_Function,
	skipped:             bool,

	// The instruction at the current address
	function:            ^arch.Analysis_Function,
	hint:                ^arch.Analysis_Hint,
	asm_op:              arch.Asm_Op,
	analysis_op:         arch.Analysis_Op,
	// The number of bytes which the line covers
	length:              c.int,
	text:                Operand_Text,
	repeated:            Repeated_Instruction,
	middle:              Middle,
	// Whether a jump leads into the instruction, for the option asm.middle
	has_jump_inside:     bool,

	// The margin of the line
	border:              Border,
	line_options:        c.int,
	rows_hidden:         bool,
	row:                 Reference_Row,
	row_before:          Reference_Row,
	indentation:         c.int,
	// Where the line starts in the buffer of the console
	line_start:          c.int,
	nearest:             Nearest_Name,
	ports:               ^util.Space,

	// The comments of the line
	comment:             cstring,
	// Borrowed from the flag whose comment was used last
	flag_comment:        cstring,
	comment_count:       int,
	comment_indentation: c.int,
	is_described:        bool,
	// What is not repeated by another comment
	shown_string:        u64,
	shown_flag:          u64,
	shown_character:     u8,
	source_line:         cstring,
	source_cache:        binary.Bin_Source_Line_Cache,

	emulation:           Disassembly_Emulation,

	// The output, which is the console if both are nil
	pj:                  ^util.Pj,
	texts:               ^util.Pointer_Vector,
}

// Initializes a listing with the options of the core. It must not be moved while it is in use,
// because the emulation refers to it. Pair with end_disassembly().
@(private)
begin_disassembly :: proc "contextless" (ds: ^Disassembly, core: ^Core) {
	ds^ = {}
	ds.core = core
	settings := &ds.settings
	read_disassembly_settings(settings, core.config)
	configure_parser(core.parser, core.config)

	highlight := config.rz_config_get(core.config, "asm.highlight")
	ds.highlighted = max(u64) if util.str_is_empty(highlight) else evaluate(core, highlight)
	ds.interactive = bool(cons.rz_cons_is_interactive(core.cons))
	ds.border = .None
	ds.line_options = reference_line_options(ds)
	ds.rows_hidden = are_reference_rows_hidden(core)
	ds.comment_indentation = comment_indentation(settings)
	ds.shown_string, ds.shown_flag = max(u64), max(u64)
	ds.ports = util.rz_spaces_get(&core.flags.spaces, "ports")
	ds.source_cache.items = util.ht_sp_new(.Duplicate, nil, free_source_file)
	begin_emulated_stack(ds)

	printer := core.print
	printer.bytespace = c.int(config.rz_config_get_i(core.config, "asm.bytes.space"))
	ds.cursor = -1
	if printer.cur_enabled {
		printer.cur = max(printer.cur, 0)
		ds.cursor = printer.cur
	}
}

@(private)
end_disassembly :: proc "contextless" (ds: ^Disassembly) {
	end_emulated_stack(ds)
	ds.core.parser.subrel_addr = 0
	util.free(ds.input.window)
	arch.rz_asm_op_fini(&ds.asm_op)
	arch.rz_analysis_op_fini(&ds.analysis_op)
	arch.rz_analysis_hint_free(ds.hint)
	end_emulation(ds)
	forget_reference_lines(ds)
	util.sdb_free(ds.emulation.versions)
	util.ht_sp_free(ds.source_cache.items)
	util.free(rawptr(ds.comment))
	util.free(rawptr(ds.repeated.name))
	util.free(rawptr(ds.source_line))
	free_reference_rows(ds)
	set_operand_text(ds, nil)
	util.free(ds.text.plain)
	util.free(rawptr(ds.text.decoded))
}

@(private = "file")
free_source_file :: proc "c" (value: rawptr) {
	item := (^binary.Bin_Source_Line_Cache_Item)(value)
	if item == nil {
		return
	}
	util.free(rawptr(item.file_content))
	util.rz_pvector_free(item.line_by_ln)
	util.free(item)
}

// Estimates the columns in front of a comment above the line.
@(private = "file")
comment_indentation :: proc "contextless" (settings: ^Disassembly_Settings) -> c.int {
	columns: c.int = 2
	if settings.lines_blocks {
		columns += 10
	}
	if settings.offset {
		columns += 14
	}
	return columns
}

// Takes the ownership of the text.
@(private)
set_operand_text :: proc "contextless" (ds: ^Disassembly, text: [^]u8) {
	util.free(ds.text.shown)
	ds.text.shown = text
}

@(private)
copy_operand_text :: proc "contextless" (ds: ^Disassembly, text: cstring) {
	set_operand_text(ds, ([^]u8)(util.rz_str_dup(text)))
}

// Whether the operands, without their colors, contain a name.
@(private)
operands_contain :: proc "contextless" (ds: ^Disassembly, name: cstring) -> bool {
	if ds.text.shown == nil || name == nil {
		return false
	}
	return libc.strstr(cstring(ds.text.plain if ds.text.plain != nil else ds.text.shown), name) != nil
}

@(private)
esil_of :: proc "contextless" (op: ^arch.Analysis_Op) -> cstring {
	return text_or_empty(cstring(util.rz_strbuf_get(&op.esil)))
}

// The color, or "" if the output has no colors.
@(private)
color_of :: #force_inline proc "contextless" (ds: ^Disassembly, color: cstring) -> cstring {
	return color if ds.settings.colors else ""
}

@(private)
argument_color :: #force_inline proc "contextless" (ds: ^Disassembly, color: cstring) -> cstring {
	return color if ds.settings.colors && ds.settings.color_arguments else ""
}

@(private)
palette_of :: #force_inline proc "contextless" (ds: ^Disassembly) -> ^cons.Printable_Palette {
	return &ds.core.cons.current.pal
}

@(private)
print_colored :: proc "contextless" (ds: ^Disassembly, color, text: cstring) {
	print_text(ds.core, color_of(ds, color))
	print_text(ds.core, text)
	print_color_reset(ds)
}

@(private)
print_color_reset :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.colors {
		print_text(ds.core, cons.ANSI_RESET)
	}
}

@(private)
is_line_highlighted :: proc "contextless" (ds: ^Disassembly) -> bool {
	return ds.highlighted != max(u64) && ds.virtual_at == ds.highlighted
}

// The function at an address. Prefers the one of the current line if several overlap.
@(private)
function_around :: proc "contextless" (ds: ^Disassembly, addr: u64, type: c.int) -> ^arch.Analysis_Function {
	if ds.function != nil && arch.rz_analysis_function_contains(ds.function, addr) {
		return ds.function
	}
	return arch.rz_analysis_get_fcn_in(ds.core.analysis, addr, type)
}

// The address to show for a physical one if the option io.pava is set.
@(export)
rz_core_pava :: proc "c" (core: ^Core, addr: u64) -> u64 {
	if core.print.pava {
		mapped := io.rz_io_map_get_paddr(core.io, addr)
		if mapped != nil {
			return addr - mapped.delta + mapped.interval.addr
		}
	}
	return addr
}
