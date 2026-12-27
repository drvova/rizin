// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The options which change the listing of a disassembly.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import util "rz:util/odin"

// Read once when a listing starts, by the tables below.
@(private)
Disassembly_Settings :: struct {
	// scr.*
	colors:              bool,
	color_bytes:         bool,
	color_arguments:     bool,
	color_operations:    bool,
	utf8:                bool,

	// The columns of a line
	offset:              bool,
	offset_decimal:      bool,
	offset_relative:     bool,
	offset_from_flags:   bool,
	offset_padding:      c.int,
	section:             bool,
	section_permissions: bool,
	section_name:        bool,
	section_width:       c.int,
	symbol:              bool,
	symbol_width:        c.int,
	marks:               bool,
	bytes:               bool,
	bytes_right:         bool,
	bytes_left_aligned:  bool,
	byte_count:          c.int,
	size:                bool,
	trace:               bool,
	trace_indentation:   bool,
	cycles:              bool,
	cycle_indentation:   bool,
	family:              bool,
	stack_pointer:       bool,
	operation_type:      bool,
	instruction:         bool,

	// Reference lines and the line of the function
	lines:               bool,
	lines_blocks:        bool,
	lines_calls:         bool,
	lines_returns:       bool,
	lines_function:      bool,
	lines_right:         bool,
	lines_wide:          bool,
	lines_outside:       bool,
	block_line:          bool,

	// The text of an instruction
	tabs:                c.int,
	tabs_once:           bool,
	indent:              bool,
	indent_width:        c.int,
	uppercase:           bool,
	capitalize:          bool,
	pseudo:              bool,
	decode:              bool,
	esil:                bool,
	immediate_trimmed:   bool,
	immediate_strings:   bool,
	names:               bool,
	jump_names:          bool,
	variable_names:      bool,
	smallest_reference:  u64,
	strip:               cstring,
	skip_repeated:       bool,
	metadata:            bool,
	payloads:            bool,

	// Instructions with a flag or a block inside of them
	in_middle_of_block:  bool,
	in_middle_of_cursor: bool,
	in_middle_comments:  bool,

	// Lines above an instruction
	functions:           bool,
	function_size:       bool,
	signature:           bool,
	signature_locations: bool,
	variables:           bool,
	variable_access:     bool,
	// 0 to list the variables, -1 to list them with their values, else the form of the summary
	variable_summary:    c.int,
	variable_folding:    cstring,
	references:          bool,
	flags:               bool,
	flags_inline:        bool,
	flags_in_bytes:      bool,
	flag_offsets:        bool,
	flag_limit:          c.int,

	// Comments
	comments:            bool,
	user_comments:       bool,
	// Changes while the value of a global variable is printed
	comments_right:      bool,
	comment_column:      c.int,
	comment_references:  bool,
	comment_flags:       bool,
	comment_esil:        bool,
	comment_il:          bool,
	// "true", "false" or "nodup"
	comment_offsets:     cstring,
	describe:            bool,
	calls:               bool,
	call_types:          c.int,
	pointers:            bool,
	pointed_values:      bool,
	all_string_flags:    bool,
	relocations:         bool,
	source_lines:        bool,
	source_enabled:      bool,
	source_file:         bool,
	source_absolute:     bool,
	analyze_calls:       bool,

	// Shortcuts to jump to an address
	hints:               bool,
	hint_jumps:          bool,
	hint_calls:          bool,
	hint_indirect_calls: bool,
	hint_pointers:       bool,
	hint_emulation:      bool,
	hint_divisions:      bool,
	hint_position:       c.int,

	// Emulation
	emulation:           bool,
	emulate_before:      bool,
	emulate_stack:       bool,
	emulate_writes:      bool,
	emulated_ssa:        bool,
	emulated_strings:    bool,
	emulated_offsets:    bool,
	emulated_inverted:   bool,
	emulated_flags:      bool,
	emulated_leas:       bool,
}

@(private = "file")
Setting :: struct {
	name:   cstring,
	offset: uintptr,
}

@(rodata, private = "file")
BOOLEANS := [?]Setting {
	{"scr.color.bytes", offset_of(Disassembly_Settings, color_bytes)},
	{"scr.color.args", offset_of(Disassembly_Settings, color_arguments)},
	{"scr.color.ops", offset_of(Disassembly_Settings, color_operations)},
	{"scr.utf8", offset_of(Disassembly_Settings, utf8)},
	{"asm.offset", offset_of(Disassembly_Settings, offset)},
	{"asm.decoff", offset_of(Disassembly_Settings, offset_decimal)},
	{"asm.reloff", offset_of(Disassembly_Settings, offset_relative)},
	{"asm.reloff.flags", offset_of(Disassembly_Settings, offset_from_flags)},
	{"asm.section", offset_of(Disassembly_Settings, section)},
	{"asm.section.perm", offset_of(Disassembly_Settings, section_permissions)},
	{"asm.section.name", offset_of(Disassembly_Settings, section_name)},
	{"asm.symbol", offset_of(Disassembly_Settings, symbol)},
	{"asm.marks", offset_of(Disassembly_Settings, marks)},
	{"asm.bytes", offset_of(Disassembly_Settings, bytes)},
	{"asm.bytes.right", offset_of(Disassembly_Settings, bytes_right)},
	{"asm.lbytes", offset_of(Disassembly_Settings, bytes_left_aligned)},
	{"asm.size", offset_of(Disassembly_Settings, size)},
	{"asm.trace", offset_of(Disassembly_Settings, trace)},
	{"asm.tracespace", offset_of(Disassembly_Settings, trace_indentation)},
	{"asm.cycles", offset_of(Disassembly_Settings, cycles)},
	{"asm.cyclespace", offset_of(Disassembly_Settings, cycle_indentation)},
	{"asm.family", offset_of(Disassembly_Settings, family)},
	{"asm.stackptr", offset_of(Disassembly_Settings, stack_pointer)},
	{"asm.optype", offset_of(Disassembly_Settings, operation_type)},
	{"asm.instr", offset_of(Disassembly_Settings, instruction)},
	{"asm.lines", offset_of(Disassembly_Settings, lines)},
	{"asm.lines.bb", offset_of(Disassembly_Settings, lines_blocks)},
	{"asm.lines.call", offset_of(Disassembly_Settings, lines_calls)},
	{"asm.lines.ret", offset_of(Disassembly_Settings, lines_returns)},
	{"asm.lines.fcn", offset_of(Disassembly_Settings, lines_function)},
	{"asm.lines.right", offset_of(Disassembly_Settings, lines_right)},
	{"asm.lines.wide", offset_of(Disassembly_Settings, lines_wide)},
	{"asm.lines.out", offset_of(Disassembly_Settings, lines_outside)},
	{"asm.bb.line", offset_of(Disassembly_Settings, block_line)},
	{"asm.tabs.once", offset_of(Disassembly_Settings, tabs_once)},
	{"asm.indent", offset_of(Disassembly_Settings, indent)},
	{"asm.ucase", offset_of(Disassembly_Settings, uppercase)},
	{"asm.capitalize", offset_of(Disassembly_Settings, capitalize)},
	{"asm.pseudo", offset_of(Disassembly_Settings, pseudo)},
	{"asm.decode", offset_of(Disassembly_Settings, decode)},
	{"asm.esil", offset_of(Disassembly_Settings, esil)},
	{"asm.imm.trim", offset_of(Disassembly_Settings, immediate_trimmed)},
	{"asm.imm.str", offset_of(Disassembly_Settings, immediate_strings)},
	{"asm.sub.names", offset_of(Disassembly_Settings, names)},
	{"asm.sub.jmp", offset_of(Disassembly_Settings, jump_names)},
	{"asm.sub.var", offset_of(Disassembly_Settings, variable_names)},
	{"asm.nodup", offset_of(Disassembly_Settings, skip_repeated)},
	{"asm.meta", offset_of(Disassembly_Settings, metadata)},
	{"asm.payloads", offset_of(Disassembly_Settings, payloads)},
	{"asm.bb.middle", offset_of(Disassembly_Settings, in_middle_of_block)},
	{"asm.midcursor", offset_of(Disassembly_Settings, in_middle_of_cursor)},
	{"asm.middle", offset_of(Disassembly_Settings, in_middle_comments)},
	{"asm.functions", offset_of(Disassembly_Settings, functions)},
	{"asm.fcn.size", offset_of(Disassembly_Settings, function_size)},
	{"asm.fcn.signature", offset_of(Disassembly_Settings, signature)},
	{"asm.fcn.signature.location", offset_of(Disassembly_Settings, signature_locations)},
	{"asm.var", offset_of(Disassembly_Settings, variables)},
	{"asm.var.access", offset_of(Disassembly_Settings, variable_access)},
	{"asm.xrefs", offset_of(Disassembly_Settings, references)},
	{"asm.flags", offset_of(Disassembly_Settings, flags)},
	{"asm.flags.inline", offset_of(Disassembly_Settings, flags_inline)},
	{"asm.flags.inbytes", offset_of(Disassembly_Settings, flags_in_bytes)},
	{"asm.flags.offset", offset_of(Disassembly_Settings, flag_offsets)},
	{"asm.comments", offset_of(Disassembly_Settings, comments)},
	{"asm.usercomments", offset_of(Disassembly_Settings, user_comments)},
	{"asm.cmt.right", offset_of(Disassembly_Settings, comments_right)},
	{"asm.cmt.refs", offset_of(Disassembly_Settings, comment_references)},
	{"asm.cmt.flgrefs", offset_of(Disassembly_Settings, comment_flags)},
	{"asm.cmt.esil", offset_of(Disassembly_Settings, comment_esil)},
	{"asm.cmt.il", offset_of(Disassembly_Settings, comment_il)},
	{"asm.describe", offset_of(Disassembly_Settings, describe)},
	{"asm.calls", offset_of(Disassembly_Settings, calls)},
	{"asm.slow", offset_of(Disassembly_Settings, pointers)},
	{"asm.refptr", offset_of(Disassembly_Settings, pointed_values)},
	{"asm.noisy", offset_of(Disassembly_Settings, all_string_flags)},
	{"bin.relocs", offset_of(Disassembly_Settings, relocations)},
	{"asm.debuginfo", offset_of(Disassembly_Settings, source_enabled)},
	{"asm.debuginfo.file", offset_of(Disassembly_Settings, source_file)},
	{"asm.debuginfo.abspath", offset_of(Disassembly_Settings, source_absolute)},
	{"asm.debuginfo.lines", offset_of(Disassembly_Settings, source_lines)},
	{"asm.analysis", offset_of(Disassembly_Settings, analyze_calls)},
	{"asm.hints", offset_of(Disassembly_Settings, hints)},
	{"asm.hint.jmp", offset_of(Disassembly_Settings, hint_jumps)},
	{"asm.hint.call", offset_of(Disassembly_Settings, hint_calls)},
	{"asm.hint.call.indirect", offset_of(Disassembly_Settings, hint_indirect_calls)},
	{"asm.hint.lea", offset_of(Disassembly_Settings, hint_pointers)},
	{"asm.hint.emu", offset_of(Disassembly_Settings, hint_emulation)},
	{"asm.hint.cdiv", offset_of(Disassembly_Settings, hint_divisions)},
	{"asm.emu", offset_of(Disassembly_Settings, emulation)},
	{"emu.pre", offset_of(Disassembly_Settings, emulate_before)},
	{"emu.stack", offset_of(Disassembly_Settings, emulate_stack)},
	{"emu.write", offset_of(Disassembly_Settings, emulate_writes)},
	{"emu.ssa", offset_of(Disassembly_Settings, emulated_ssa)},
	{"emu.str", offset_of(Disassembly_Settings, emulated_strings)},
	{"emu.str.off", offset_of(Disassembly_Settings, emulated_offsets)},
	{"emu.str.inv", offset_of(Disassembly_Settings, emulated_inverted)},
	{"emu.str.flag", offset_of(Disassembly_Settings, emulated_flags)},
	{"emu.str.lea", offset_of(Disassembly_Settings, emulated_leas)},
}

@(rodata, private = "file")
INTEGERS := [?]Setting {
	{"asm.tabs", offset_of(Disassembly_Settings, tabs)},
	{"asm.tabs.off", offset_of(Disassembly_Settings, offset_padding)},
	{"asm.indentspace", offset_of(Disassembly_Settings, indent_width)},
	{"asm.section.col", offset_of(Disassembly_Settings, section_width)},
	{"asm.symbol.col", offset_of(Disassembly_Settings, symbol_width)},
	{"asm.nbytes", offset_of(Disassembly_Settings, byte_count)},
	{"asm.var.summary", offset_of(Disassembly_Settings, variable_summary)},
	{"asm.flags.limit", offset_of(Disassembly_Settings, flag_limit)},
	{"asm.types", offset_of(Disassembly_Settings, call_types)},
	{"asm.cmt.col", offset_of(Disassembly_Settings, comment_column)},
	{"asm.hint.pos", offset_of(Disassembly_Settings, hint_position)},
}

@(private)
read_disassembly_settings :: proc "contextless" (settings: ^Disassembly_Settings, options: ^config.Config) {
	base := uintptr(settings)
	for &setting in BOOLEANS {
		(^bool)(base + setting.offset)^ = bool(config.rz_config_get_b(options, setting.name))
	}
	for &setting in INTEGERS {
		(^c.int)(base + setting.offset)^ = c.int(config.rz_config_get_i(options, setting.name))
	}
	settings.colors = config.rz_config_get_i(options, "scr.color") != 0
	settings.smallest_reference = config.rz_config_get_i(options, "asm.sub.varmin")
	settings.strip = config.rz_config_get(options, "asm.strip")
	settings.variable_folding = config.rz_config_get(options, "asm.var.fold")
	settings.comment_offsets = config.rz_config_get(options, "asm.cmt.off")
	if settings.comment_offsets == nil {
		settings.comment_offsets = "nodup"
	}

	settings.lines_blocks &&= settings.lines
	settings.lines_calls &&= settings.lines
	settings.lines_returns &&= settings.lines
	settings.lines_function &&= settings.lines
	settings.flags &&= !settings.flags_in_bytes
	if settings.pseudo {
		settings.tabs = 0
	}
}

// Sets the options of the parser which are the same for the whole listing.
@(private)
configure_parser :: proc "contextless" (parser: ^arch.Parse, options: ^config.Config) {
	parser.pseudo = config.rz_config_get_b(options, "asm.pseudo")
	parser.subrel = config.rz_config_get_b(options, "asm.sub.rel")
	parser.subreg = config.rz_config_get_b(options, "asm.sub.reg")
	parser.localvar_only = config.rz_config_get_b(options, "asm.sub.varonly")
	util.free(rawptr(parser.retleave_asm))
	parser.retleave_asm = nil
}
