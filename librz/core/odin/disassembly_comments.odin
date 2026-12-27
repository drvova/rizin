// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The comments of a listing. They are either above an instruction, each one on a line of its own,
// or on the right of it for the option asm.cmt.right.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import flag "rz:flag/odin"
import il "rz:il/odin"
import util "rz:util/odin"

// Returns the name of the section or of the debug map at an address, which is released with
// free(), or nil.
@(export)
rz_core_get_section_name :: proc "c" (core: ^Core, addr: u64) -> cstring {
	object := binary.rz_bin_cur_object(core.bin)
	if object != nil {
		section := binary.rz_bin_get_section_at(object, addr, core.io.va != 0)
		if section != nil && !util.str_is_empty(section.name) {
			return util.rz_str_dup(section.name)
		}
	}
	maps := core.dbg.maps
	node := maps.head if maps != nil else nil
	for area in next_list_value(&node, ^debug.Debug_Map) {
		if area.addr <= addr && addr < area.addr_end {
			slash := util.rz_str_lchr(area.name, '/')
			return util.rz_str_dup(text_after(slash, 1) if slash != nil else area.name)
		}
	}
	return nil
}

// Moves to the column of the comments.
@(private)
align_comment :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments_right {
		return
	}
	COLUMNS_IF_NOT_INTERACTIVE :: 1024
	console := ds.core.cons
	buffer := cons.rz_cons_get_buffer(console)
	if buffer == nil {
		return
	}
	used := c.int(util.rz_str_utf8_ansi_cols(cstring(buffer[ds.line_start:])))
	padding := ds.settings.comment_column - 1 - used
	if padding < (console.columns if ds.interactive else COLUMNS_IF_NOT_INTERACTIVE) {
		print_spaces(ds, padding)
	}
	print_text(ds.core, " ")
}

// Prints everything in front of a comment which has its own line, or only the color.
@(private)
print_comment_margin :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments_right {
		align_comment(ds)
		align_comment(ds)
		print_color_reset(ds)
		print_border(ds)
		if ds.settings.section {
			name := rz_core_get_section_name(ds.core, ds.at)
			print_text(ds.core, text_or_empty(name))
			util.free(rawptr(name))
		}
		print_reference_row(ds, ds.row)
		print_text(ds.core, "   ")
	}
	print_text(ds.core, color_of(ds, palette_of(ds).comment))
}

// Prints what is in front of the text of a comment, without counting it.
@(private)
start_comment :: proc "contextless" (ds: ^Disassembly, is_aligned := true) {
	if !ds.settings.comments {
		return
	}
	if ds.settings.comments_right && is_aligned {
		align_comment(ds)
	} else {
		print_text(ds.core, color_of(ds, palette_of(ds).comment))
	}
}

// Starts a comment behind another one which is on the same line already.
@(private)
continue_comment :: proc "contextless" (ds: ^Disassembly) {
	ds.comment_count += 1
	start_comment(ds)
}

@(private)
begin_comment :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.comments_right {
		print_comment_margin(ds)
	} else {
		begin_line(ds)
		print_margin_above(ds)
	}
	continue_comment(ds)
}

// Starts a line for comments if there are some on the current one.
@(private)
separate_comments :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.comments_right {
		if ds.comment_count > 0 {
			end_line(ds)
			continue_line(ds)
		}
	} else {
		begin_line(ds)
		print_margin_above(ds)
	}
	if ds.comment_count > 0 || ds.settings.comments_right {
		print_text(ds.core, color_of(ds, palette_of(ds).comment))
	}
}

// Starts a comment which does not share its line with others.
@(private)
begin_separate_comment :: proc "contextless" (ds: ^Disassembly) {
	separate_comments(ds)
	continue_comment(ds)
}

@(private)
end_comment :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments_right {
		end_line(ds)
	}
}

// Prints "; text" as a comment.
@(private)
print_comment :: proc "contextless" (ds: ^Disassembly, text: cstring) {
	begin_comment(ds)
	cons.rz_cons_printf(ds.core.cons, "; %s", text)
	end_comment(ds)
}

@(private)
print_esil_comment :: proc "contextless" (ds: ^Disassembly) {
	if ds.settings.comment_esil {
		print_comment(ds, esil_of(&ds.analysis_op))
	}
}

@(private)
print_il_comment :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comment_il || ds.analysis_op.il_op == nil {
		return
	}
	text: util.String_Buffer
	util.rz_strbuf_init(&text)
	defer util.rz_strbuf_fini(&text)
	il.rz_il_op_effect_stringify(ds.analysis_op.il_op, &text, false)
	print_comment(ds, cstring(util.rz_strbuf_get(&text)))
}

// The description of the mnemonic for the option asm.describe, or nil. It is released with free().
@(private = "file")
description_of :: proc "contextless" (ds: ^Disassembly) -> cstring {
	if !ds.settings.describe || ds.is_described {
		return nil
	}
	mnemonic := ([^]u8)(util.rz_str_dup(arch.rz_asm_op_get_asm(&ds.asm_op)))
	if mnemonic == nil {
		return nil
	}
	defer util.free(mnemonic)
	end := ([^]u8)(libc.strchr(cstring(mnemonic), ' '))
	if end != nil {
		end[0] = 0
	}
	util.rz_str_case(mnemonic, false)
	description := arch.rz_asm_describe(ds.core.rasm, cstring(mnemonic))
	if util.str_is_empty(description) {
		util.free(rawptr(description))
		return nil
	}
	return description
}

@(private = "file")
print_comment_text :: proc "contextless" (ds: ^Disassembly, text: cstring) {
	align_comment(ds)
	color := color_of(ds, palette_of(ds).comment)
	cons.rz_cons_printf(ds.core.cons, "%s; %s", color, text)
	print_color_reset(ds)
}

@(private)
print_description_above :: proc "contextless" (ds: ^Disassembly) {
	description := description_of(ds)
	if description == nil {
		return
	}
	if ds.settings.comments_right {
		print_comment_margin(ds)
	} else {
		begin_line(ds)
		print_margin_above(ds)
	}
	print_comment_text(ds, description)
	end_line(ds)
	util.free(rawptr(description))
}

// Combines what the user wrote about the current address. The result is released with free().
@(private = "file")
user_comment :: proc "contextless" (ds: ^Disassembly, item: ^flag.Flag_Item) -> cstring {
	analysis := ds.core.analysis
	palette := palette_of(ds)
	comment := arch.rz_meta_get_string(analysis, .Comment, ds.at)
	type := arch.rz_meta_get_string(analysis, .Vartype, ds.at)
	switch {
	case comment != nil && type != nil:
		return util.rz_str_newf(
			"%s; %s %s%s; %s",
			argument_color(ds, palette.func_var_type),
			type,
			color_of(ds, cons.ANSI_RESET),
			color_of(ds, palette.usercomment),
			comment,
		)
	case comment != nil:
		return util.rz_str_newf("%s; %s", argument_color(ds, palette.usercomment), comment)
	case type != nil:
		return util.rz_str_newf("%s; %s", argument_color(ds, palette.func_var_type), type)
	case item != nil && !util.str_is_empty(item.comment):
		ds.flag_comment = item.comment
		return util.rz_str_dup(item.comment)
	}
	return nil
}

// Finds the comment of the user. Prints it if it does not go to the right of the instruction,
// else it stays in ds.comment for print_right_comments().
@(private)
print_user_comment :: proc "contextless" (ds: ^Disassembly) {
	core := ds.core
	// The comment of an address whose line was skipped must not show at the next one
	util.free(rawptr(ds.comment))
	ds.comment = nil
	if !ds.settings.comments && !ds.settings.user_comments {
		return
	}
	item := flag.rz_flag_get_i(core.flags, ds.at)
	ds.comment = user_comment(ds, item)
	if util.str_is_empty(ds.comment) {
		return
	}
	if ds.settings.comments_right {
		return
	}

	palette := palette_of(ds)
	begin_line(ds)
	print_text(core, color_of(ds, palette.comment))
	print_margin_above(ds)
	print_text(core, color_of(ds, palette.usercomment))
	ds.comment_count += 1
	start_comment(ds, is_aligned = false)
	print_text(core, ds.comment)
	print_color_reset(ds)
	width := c.int(util.strlen(ds.comment)) + 15
	util.free(rawptr(ds.comment))
	ds.comment = nil
	end_line(ds)

	if item != nil && item.comment != nil && item.comment != ds.flag_comment {
		indentation := ds.comment_indentation
		if indentation + width > core.cons.columns {
			indentation = 0
		}
		begin_line(ds)
		print_text(core, color_of(ds, palette.comment))
		end_line(ds)
		begin_line(ds)
		print_text(core, "  ;  ")
		cons.rz_cons_strcat_justify(core.cons, item.comment, indentation / 2, ';')
		end_line(ds)
		print_color_reset(ds)
	}
}

@(private = "file")
print_multiline_comment :: proc "contextless" (ds: ^Disassembly) {
	text := ([^]u8)(util.rz_str_dup(ds.comment))
	if text == nil {
		return
	}
	defer util.free(text)
	end_line(ds)
	begin_line(ds)
	count: uint
	starts := util.rz_str_split_lines(text, &count)
	if starts == nil {
		return
	}
	defer util.free(starts)
	for start, i in starts[:count] {
		if i > 0 {
			end_line(ds)
			begin_line(ds)
		}
		print_border(ds)
		print_text(ds.core, color_of(ds, palette_of(ds).usercomment))
		if i > 0 {
			print_text(ds.core, "; ")
		}
		print_text(ds.core, cstring(text[start:]))
	}
}

@(private = "file")
is_data :: proc "contextless" (ds: ^Disassembly) -> bool {
	if arch.rz_meta_get_at(ds.core.analysis, ds.at, .Any, nil) != nil {
		return false
	}
	return ds.hint != nil && ds.hint.type == 'd'
}

// Prints the relocation, the description and the comment of the user behind the instruction.
@(private)
print_right_comments :: proc "contextless" (ds: ^Disassembly) {
	print_relocation(ds)
	description := nil if is_data(ds) else description_of(ds)
	defer util.free(rawptr(description))
	if description != nil {
		print_comment_text(ds, description)
	}
	if ds.settings.comments_right && ds.comment != nil {
		util.rz_str_trim(([^]u8)(ds.comment))
		if !util.str_is_empty(ds.comment) {
			if description == nil {
				align_comment(ds)
			}
			if libc.strchr(ds.comment, '\n') != nil {
				print_multiline_comment(ds)
			} else {
				print_text(ds.core, ds.comment)
			}
		}
		print_color_reset(ds)
		util.free(rawptr(ds.comment))
		ds.comment = nil
	}
	if is_shown_call(ds) {
		print_call_signature(ds)
	}
}

// Prints the comment of the flag to which a jump leads. Adds the functions which are called for
// the option asm.analysis.
@(private)
print_target_comment :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments || !ds.settings.comment_flags {
		return
	}
	core := ds.core
	op := &ds.analysis_op
	if ds.settings.analyze_calls && op.type == arch.OP_TYPE_CALL {
		rz_core_analysis_function_add(core, nil, op.jump, false)
	}
	switch op.type {
	case arch.OP_TYPE_JMP, arch.OP_TYPE_CJMP, arch.OP_TYPE_CALL:
	case:
		return
	}
	item := flag.rz_flag_get_i(core.flags, op.jump)
	if item != nil && item.comment != nil {
		print_text(core, color_of(ds, palette_of(ds).comment))
		align_comment(ds)
		cons.rz_cons_printf(core.cons, "  ; ref to %s: %s\n", item.name, item.comment)
		print_color_reset(ds)
	}
}

// Prints the line of the source code unless it is the same as before.
@(private)
print_source_line :: proc "contextless" (ds: ^Disassembly) {
	settings := &ds.settings
	object := binary.rz_bin_cur_object(ds.core.bin)
	if !settings.source_enabled || !settings.source_lines || object == nil || object.lines == nil {
		return
	}
	text := binary.rz_bin_source_line_addr2text(
		object.lines,
		ds.at,
		{
			cache = ds.source_cache,
			flags = {
				enable = settings.source_enabled,
				file = settings.source_file,
				abspath = settings.source_absolute,
				lines = settings.source_lines,
			},
		},
	)
	if util.str_is_empty(text) || (ds.source_line != nil && util.strcmp(text, ds.source_line) == 0) {
		util.free(rawptr(text))
		return
	}
	print_comment_text(ds, text)
	util.free(rawptr(ds.source_line))
	ds.source_line = text
}

// Tells that a jump leads into the instruction. length is what the disassembler returned.
@(private)
print_jump_inside :: proc "contextless" (ds: ^Disassembly, length: c.int) {
	if !ds.has_jump_inside {
		return
	}
	align_comment(ds)
	color := color_of(ds, palette_of(ds).comment)
	cons.rz_cons_printf(ds.core.cons, "%s ; *middle* %d", color, length - 1)
	print_color_reset(ds)
}

@(private = "file")
print_relocation_symbol :: proc "contextless" (ds: ^Disassembly, relocation: ^binary.Bin_Reloc) {
	console := ds.core.cons
	symbol := relocation.symbol
	name := symbol.dname if symbol.dname != nil else symbol.name
	cons.rz_cons_printf(console, "%s @ 0x%08llx", name, symbol.vaddr)
	switch {
	case relocation.addend > 0:
		cons.rz_cons_printf(console, " + 0x%llx", relocation.addend)
	case relocation.addend < 0:
		cons.rz_cons_printf(console, " - 0x%llx", -relocation.addend)
	}
}

// Prints the relocation which changes the instruction, or the one which leads to it.
@(private = "file")
print_relocation :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.relocations || !ds.settings.pointers {
		return
	}
	core := ds.core
	label: cstring = "RELOC"
	relocation := rz_core_getreloc(core, ds.at, ds.analysis_op.size)
	if relocation == nil {
		label = "RELOC TARGET"
		relocation = rz_core_get_reloc_to(core, ds.at)
	}
	if relocation == nil {
		return
	}
	size: c.int
	line := cstring(cons.rz_cons_lastline(core.cons, &size))
	if line == nil {
		return
	}
	escapes := size - c.int(util.rz_str_ansi_len(line))
	columns := c.int(util.rz_utf8_strlen(([^]u8)(line))) - escapes
	print_spaces(ds, ds.settings.comment_column - columns)

	cons.rz_cons_printf(core.cons, "; %s %d ", label, relocation.type)
	if relocation.import_ != nil {
		name := relocation.import_.dname
		print_text(core, name if name != nil else relocation.import_.name)
	} else if relocation.symbol != nil {
		print_relocation_symbol(ds, relocation)
	}
}
