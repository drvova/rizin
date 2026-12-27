// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The comments about what the operands of an instruction point to: characters, flags, values in
// the memory and strings.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// The address which a comment is about.
@(private = "file")
Operand_Target :: struct {
	addr:               u64,
	// The number of bytes which the instruction reads from there, or 0
	size:               c.int,
	// The pointer of the instruction and its flag. addr is the same if there is one.
	pointer:            u64,
	item:               ^flag.Flag_Item,
	// Whether the operands show the flag of an address relative to the instruction instead
	is_relative_shown:  bool,
	// The bytes at the address, up to the last one, which is 0
	data:               [512]u8,
	is_flag_shown:      bool,
	is_addr_shown:      bool,
	is_string_shown:    bool,
	// Whether the line of the comments has a character already
	is_character_shown: bool,
}

// Whether the text is a wide string whose code points are all defined.
@(private = "file")
is_utf32_string :: proc "contextless" (data: []u8) -> bool {
	terminator: [4]u8
	length := c.int(len(data))
	found := util.rz_mem_mem_aligned(raw_data(data), length, &terminator[0], len(terminator), 4)
	end := length - 1
	if found != nil {
		end = c.int(uintptr(found) - uintptr(raw_data(data)))
	}
	for position: c.int = 0; position < end; position += 4 {
		code_point: util.Code_Point
		if util.rz_utf32le_decode(&data[position], end - position, &code_point, true) == 0 {
			return false
		}
	}
	return true
}

// Guesses the encoding of a string without a byte order mark.
@(private = "file")
guess_encoding :: proc "contextless" (data: []u8) -> util.String_Encoding {
	if data[0] == 0 || data[1] != 0 {
		return .Utf8
	}
	switch {
	case len(data) > 3 && data[2] != 0 && data[3] == 0:
		return .Utf16_LE
	case len(data) > 7 && data[2] == 0 && data[3] == 0 && data[4] != 0 && data[5] == 0 && is_utf32_string(data):
		return .Utf32_LE
	}
	return .Utf8
}

// Escapes a string at the start of the data, which has to end with a 0. Returns the prefix for its
// encoding too. The text is released with free().
@(private)
escape_string :: proc "contextless" (ds: ^Disassembly, data: []u8) -> (text: cstring, prefix: cstring) {
	printer := ds.core.print
	options := util.Escape_Options {
		show_asciidot     = util.strcmp(cstring(printer.strconv_mode), "asciidot") == 0,
		esc_bslash        = printer.esc_bslash,
		esc_double_quotes = true,
		keep_printable    = true,
	}
	start, size := raw_data(data), uint(len(data))
	encoding := ds.core.bin.str_search_cfg.string_encoding
	if encoding == .Guess {
		encoding = util.rz_unicode_bom_encoding(start, size)
	}
	#partial switch encoding {
	case .Ascii, .Utf8, .Utf16_LE, .Utf32_LE, .Utf16_BE, .Utf32_BE:
	case:
		encoding = guess_encoding(data)
	}
	#partial switch encoding {
	case .Ascii:
		return cstring(util.rz_str_escape_8bit(cstring(start), false, &options)), ""
	case .Utf16_LE:
		return cstring(util.rz_str_escape_utf16le(start, size, &options)), "u"
	case .Utf32_LE:
		return cstring(util.rz_str_escape_utf32le(start, size, &options)), "U"
	case .Utf16_BE:
		return cstring(util.rz_str_escape_utf16be(start, size, &options)), "ub"
	case .Utf32_BE:
		return cstring(util.rz_str_escape_utf32be(start, size, &options)), "Ub"
	}
	return cstring(util.rz_str_escape_utf8(cstring(start), &options)), ""
}

// Whether the instruction only loads the page of an address on arm64.
@(private)
is_page_address :: proc "contextless" (ds: ^Disassembly) -> bool {
	assembler := ds.core.rasm
	return(
		ds.analysis_op.type == arch.OP_TYPE_LEA &&
		arch.rz_asm_is_bits(assembler, 64) &&
		arch.rz_asm_is_arch(assembler, "arm") \
	)
}

@(private = "file")
print_string :: proc "contextless" (ds: ^Disassembly, data: []u8, addr: u64) {
	core := ds.core
	if core.flags.realnames ||
	   !binary.rz_bin_string_filter(core.bin, cstring(raw_data(data)), addr) ||
	   is_page_address(ds) {
		return
	}
	text, prefix := escape_string(ds, data)
	defer util.free(rawptr(text))
	if text == nil || !util.rz_str_is_printable_incl_newlines(text) {
		return
	}
	is_inverted := ds.settings.colors && !ds.settings.emulated_inverted
	begin_comment(ds)
	cons.rz_cons_printf(
		core.cons,
		"; %s%s\"%.128s\"%s",
		cstring(cons.ANSI_INVERT) if is_inverted else cstring(""),
		prefix,
		text,
		cstring(cons.ANSI_INVERT_RESET) if is_inverted else cstring(""),
	)
	end_comment(ds)
	ds.shown_string = addr
}

// Whether the flag has the name of the string to which the instruction points.
@(private = "file")
is_string_flag :: proc "contextless" (ds: ^Disassembly, name: cstring) -> bool {
	PREFIX :: "str."
	if ds.settings.all_string_flags || !has_prefix(name, PREFIX) {
		return false
	}
	text := arch.rz_meta_get_string(ds.core.analysis, .String, u64(ds.analysis_op.ptr))
	if text == nil {
		return false
	}
	filtered := ([^]u8)(util.rz_str_dup(text))
	if filtered == nil {
		return false
	}
	defer util.free(filtered)
	util.rz_name_filter(filtered, -1, true)
	return util.strcmp(text_after(name, len(PREFIX)), cstring(filtered)) == 0
}

@(private = "file")
is_string_reference :: proc "contextless" (core: ^Core, reference: ^arch.Xref, item: ^flag.Flag_Item) -> bool {
	return(
		reference.type == .String ||
		flag_is_in_space(item, FLAG_SPACE_STRINGS) ||
		arch.rz_meta_get_string(core.analysis, .String, reference.to) != nil \
	)
}

// The value which an instruction loads from an address, or max(u64) if that is not a pointer.
@(private = "file")
loaded_pointer :: proc "contextless" (core: ^Core, addr: u64, size: c.int) -> u64 {
	data: [8]u8
	if addr == max(u64) ||
	   (size != 4 && size != 8) ||
	   !io.rz_io_read_at_mapped(core.io, addr, &data[0], uint(size)) {
		return max(u64)
	}
	return read_integer(&data[0], core.print.big_endian != 0, int(size) * 8)
}

// The destination of a reference from the instruction which has a flag.
@(private = "file")
flagged_reference :: proc "contextless" (ds: ^Disassembly) -> (target: u64, ok: bool) {
	core := ds.core
	references := references_at(core.analysis, ds.at, .From)
	if references == nil {
		return
	}
	defer util.rz_list_free(references)
	loaded := loaded_pointer(core, u64(ds.analysis_op.ptr), ds.analysis_op.refptr)
	node := references.head
	for reference in next_list_value(&node, ^arch.Xref) {
		if reference.type != .String && reference.type != .Data {
			continue
		}
		item := flag.rz_flag_get_i(core.flags, reference.to)
		// A loaded pointer only says more than the operand when it leads to a string
		if item != nil && (reference.to != loaded || is_string_reference(core, reference, item)) {
			return reference.to, true
		}
	}
	return
}

@(private = "file")
is_printable_text :: proc "contextless" (text: cstring) -> bool {
	for character in ([^]u8)(text)[:util.strlen(text)] {
		if !util.str_is_printable(character) {
			return false
		}
	}
	return true
}

// Prints the immediate value as a character, or as several ones for the option asm.imm.str.
// Returns whether the comment is a single character.
@(private = "file")
print_characters :: proc "contextless" (ds: ^Disassembly, can_have_character: bool) -> bool {
	core := ds.core
	value := u64(ds.analysis_op.val)
	ds.shown_character = 0
	if i8(value) <= 0 || value < '!' {
		return false
	}
	ds.shown_character = u8(value)
	if !ds.settings.immediate_strings {
		if !can_have_character || value > '~' {
			return false
		}
		begin_comment(ds)
		cons.rz_cons_printf(core.cons, "; '%c'", c.int(value))
		end_comment(ds)
		return true
	}
	digits := transmute([8]u8)value
	text := util.rz_str_from_ut64(read_integer(&digits[0], core.print.big_endian != 0, 64))
	defer util.free(text)
	if can_have_character &&
	   !util.str_is_empty(cstring(text)) &&
	   is_printable_text(cstring(text)) &&
	   flag.rz_flag_get_i(core.flags, value) == nil {
		begin_comment(ds)
		cons.rz_cons_printf(core.cons, "; '%s'", cstring(text))
		end_comment(ds)
	}
	return false
}

@(private = "file")
print_flag_of_pointer :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) {
	core := ds.core
	item := target.item
	target.addr = target.pointer
	relative := core.parser.subrel_addr
	if relative != 0 && relative != target.pointer {
		other := rz_core_flag_get_by_spaces(core.flags, relative)
		target.is_relative_shown =
			other != nil && (operands_contain(ds, other.name) || operands_contain(ds, other.realname))
	}
	if target.is_relative_shown ||
	   is_string_flag(ds, item.name) ||
	   operands_contain(ds, item.name) ||
	   operands_contain(ds, item.realname) {
		return
	}
	print_comment(ds, item.name)
	ds.shown_flag = target.pointer
	target.is_flag_shown = true
}

@(private = "file")
print_loaded_string :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) {
	core := ds.core
	if flag.rz_flag_get_i(core.flags, target.addr) != nil {
		return
	}
	data: [128]u8
	addr := u64(ds.analysis_op.ptr)
	io.rz_io_read_at_mapped(core.io, addr, &data[0], len(data) - 1)
	data[len(data) - 1] = 0
	if data[0] != 0 && util.rz_str_is_printable_incl_newlines(cstring(&data[0])) {
		print_string(ds, data[:], addr)
		target.is_string_shown = true
	}
}

// Whether a flag names a small value which an instruction loads. Larger ones are shown with their
// flag anyway. Values below asm.sub.varmin are rather constants or NULL.
@(private = "file")
is_named_value :: proc "contextless" (ds: ^Disassembly, value: i64) -> bool {
	return(
		value >= 0 &&
		u64(value) >= ds.settings.smallest_reference &&
		flag.rz_flag_get_i(ds.core.flags, u64(value)) != nil \
	)
}

// Describes where a loaded pointer leads: a flag, a string in quotes or "". The text is released
// with free() if it is owned.
@(private = "file")
describe_pointer :: proc "contextless" (
	core: ^Core,
	addr, pointer: u64,
) -> (
	text: cstring,
	is_owned: bool,
) {
	item := flag.rz_flag_get_i(core.flags, pointer)
	if item != nil {
		return item.name, false
	}
	data: [512]u8
	io.rz_io_read_at_mapped(core.io, pointer, &data[0], len(data) - 1)
	data[len(data) - 1] = 0
	if arch.rz_analysis_data_kind(core.analysis, addr, &data[0], len(data) - 1) != .String {
		return "", false
	}
	util.rz_str_filter(&data[0])
	if data[0] == 0 {
		return "", false
	}
	return util.rz_str_newf("\"%s\"", cstring(&data[0])), true
}

@(private = "file")
print_loaded_pointer :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target, pointer: u64) {
	core := ds.core
	text, is_owned := describe_pointer(core, target.addr, pointer)
	defer if is_owned {
		util.free(rawptr(text))
	}
	section: cstring = ""
	if .Section_Subst in core.print.flags {
		object := binary.rz_bin_cur_object(core.bin)
		if object != nil {
			found := binary.rz_bin_get_section_at(object, pointer, core.io.va != 0)
			section = text_or_empty(found.name) if found != nil else ""
		}
	}

	// This does not count as a comment
	separate_comments(ds)
	start_comment(ds)
	print_text(core, "; [")
	start_comment(ds, is_aligned = false)
	if target.is_relative_shown {
		print_text(core, target.item.name)
		target.is_flag_shown = true
	} else {
		cons.rz_cons_printf(core.cons, "0x%llx", target.addr)
	}
	start_comment(ds, is_aligned = false)
	cons.rz_cons_printf(
		core.cons,
		":%d]=%s%s0x%llx%s%s",
		target.size,
		section,
		cstring("") if util.str_is_empty(section) else cstring("."),
		pointer,
		cstring("") if util.str_is_empty(text) else cstring(" "),
		text_or_empty(text),
	)
	end_comment(ds)
}

// Prints the value which the instruction reads from the memory.
@(private = "file")
print_loaded_value :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) {
	SMALL :: 512
	core := ds.core
	if ds.analysis_op.type == arch.OP_TYPE_LEA {
		print_loaded_string(ds, target)
		return
	}
	value := read_integer(&target.data[0], core.print.big_endian != 0, int(target.size) * 8)
	number := i64(value)
	switch {
	case value == u64(max(u32)) || value == max(u64):
		begin_separate_comment(ds)
		cons.rz_cons_printf(core.cons, "; [0x%llx:%d]=-1", target.addr, target.size)
		end_comment(ds)
	case -SMALL < number && number < SMALL && !is_named_value(ds, number):
		begin_separate_comment(ds)
		cons.rz_cons_printf(core.cons, "; [0x%llx:%d]=%lld", target.addr, target.size, number)
		end_comment(ds)
	case:
		print_loaded_pointer(ds, target, value)
	}
	target.is_addr_shown = true
}

@(private = "file")
operands_contain_number :: proc "contextless" (ds: ^Disassembly, format: cstring, number: u64) -> bool {
	text: [32]u8
	util.snprintf(&text[0], len(text), format, number)
	return operands_contain(ds, cstring(&text[0]))
}

@(private = "file")
has_immediate_base :: proc "contextless" (ds: ^Disassembly) -> bool {
	return ds.hint != nil && ds.hint.immbase != 0
}

// Prints the address unless the option asm.cmt.off or the operands make that unnecessary.
@(private = "file")
print_target_address :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) {
	mode := ds.settings.comment_offsets
	addr := target.addr
	if util.strcmp(mode, "true") == 0 {
		begin_comment(ds)
	} else {
		if target.is_addr_shown ||
		   util.strcmp(mode, "false") == 0 ||
		   has_immediate_base(ds) ||
		   operands_contain_number(ds, "0x%llx", addr) ||
		   operands_contain_number(ds, "0x%08llx", addr) ||
		   (addr < 10 && operands_contain_number(ds, "%llu", addr)) {
			return
		}
		if target.is_character_shown {
			continue_comment(ds)
		} else {
			begin_separate_comment(ds)
		}
	}
	cons.rz_cons_printf(ds.core.cons, "; 0x%llx", addr)
	end_comment(ds)
}

// Whether the bytes can be shown as a string.
@(private = "file")
can_be_text :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) -> bool {
	first := target.data[0]
	if ds.core.bin.str_search_cfg.string_encoding != .Guess ||
	   util.rz_unicode_bom_encoding(&target.data[0], len(target.data)) != .Guess {
		return true
	}
	return bool(util.str_is_printable(first)) || first == '\t' || first == '\n' || first == '\r'
}

// Whether the bytes are the start of a function on amd64: push rbp; mov rbp, ...
@(private = "file")
is_prologue :: proc "contextless" (target: ^Operand_Target) -> bool {
	text := target.data
	if util.strlen(cstring(&text[0])) == 1 {
		return false
	}
	util.rz_str_filter(&text[0])
	return has_prefix(cstring(&text[0]), "UH..")
}

@(private = "file")
print_flagged_target :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target, item: ^flag.Flag_Item) {
	if can_be_text(ds, target) && !is_prologue(target) {
		if !target.is_string_shown {
			print_string(ds, target.data[:], target.addr)
		}
		return
	}
	if target.is_flag_shown || operands_contain(ds, item.name) || operands_contain(ds, item.realname) {
		return
	}
	begin_separate_comment(ds)
	cons.rz_cons_printf(ds.core.cons, "; %s", item.name)
	end_comment(ds)
	ds.shown_flag = target.addr
}

// Prints small numbers in decimal.
@(private = "file")
print_decimal :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) {
	LIMIT :: 0xfff
	value := u64(ds.analysis_op.val)
	if value == max(u64) || value == u64(max(u32)) {
		value = u64(ds.analysis_op.ptr)
	}
	number := i32(target.addr)
	if value == max(u64) || value == u64(max(u32)) || number <= -LIMIT || number >= LIMIT {
		return
	}
	if target.is_character_shown {
		continue_comment(ds)
	} else {
		begin_comment(ds)
	}
	cons.rz_cons_printf(ds.core.cons, "; %lld", i64(value))
	end_comment(ds)
}

@(private = "file")
print_unnamed_target :: proc "contextless" (
	ds: ^Disassembly,
	target: ^Operand_Target,
	can_have_character: bool,
) {
	core := ds.core
	addr := target.addr
	is_text := can_be_text(ds, target)
	switch {
	case addr == u64(max(u32)) && !has_immediate_base(ds):
		print_comment(ds, "-1")
	case '!' <= addr && addr <= '~':
		if can_have_character && u8(addr) != ds.shown_character {
			begin_comment(ds)
			cons.rz_cons_printf(core.cons, "; '%c'", c.int(addr))
			end_comment(ds)
		}
	case i64(addr) > 10 &&
	     rz_core_analysis_address(core, addr) & arch.ADDR_TYPE_ASCII != 0 &&
	     !target.is_string_shown &&
	     is_text:
		print_string(ds, target.data[:], addr)
		target.is_string_shown = true
	}
	kind := arch.rz_analysis_data_kind(core.analysis, addr, &target.data[0], len(target.data) - 1)
	if kind == .String && !target.is_string_shown && is_text {
		print_string(ds, target.data[:], addr)
	} else if kind == .Invalid {
		print_decimal(ds, target)
	}
}

// The address which the instruction is about. That is max(u64) if there is none.
@(private = "file")
find_target :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target) {
	op := &ds.analysis_op
	target.pointer = u64(op.ptr)
	target.addr = target.pointer
	target.size = op.refptr
	if addr, ok := flagged_reference(ds); ok {
		target.addr = addr
	}
	STORES_IMMEDIATE :: arch.OP_TYPE_MOV | arch.OP_TYPE_REG
	value := u64(op.val)
	if op.type != STORES_IMMEDIATE || op.stackop != .Set || value == max(u64) || value <= 10 {
		return
	}
	architecture := config.rz_config_get(ds.core.config, "asm.arch")
	if architecture != nil && util.strcmp(architecture, "x86") == 0 {
		target.pointer, target.addr, target.size = value, value, 0
	}
}

@(private = "file")
print_target :: proc "contextless" (ds: ^Disassembly, target: ^Operand_Target, can_have_character: bool) {
	core := ds.core
	if i64(target.pointer) > 0 {
		target.item = flag.rz_flag_get_i(core.flags, target.pointer)
		if target.item != nil {
			print_flag_of_pointer(ds, target)
		}
	}
	io.rz_io_read_at_mapped(core.io, target.addr, &target.data[0], len(target.data) - 1)
	if target.size != 0 && ds.settings.pointed_values {
		print_loaded_value(ds, target)
	}
	print_target_address(ds, target)
	item := flag.rz_flag_get_i(core.flags, target.addr)
	if item != nil {
		print_flagged_target(ds, target, item)
	} else {
		print_unnamed_target(ds, target, can_have_character)
	}
}

@(private = "file")
print_pointer_as_string :: proc "contextless" (ds: ^Disassembly) {
	text := util.rz_num_as_string(nil, u64(ds.analysis_op.ptr), true)
	if text == nil {
		return
	}
	defer util.free(rawptr(text))
	ds.comment_count += 1
	start_comment(ds, is_aligned = false)
	cons.rz_cons_printf(ds.core.cons, "%s; \"%s\"", color_of(ds, palette_of(ds).comment), text)
	print_color_reset(ds)
}

// Prints the comments about the values and the addresses in the operands.
@(private)
print_operand_comments :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.comments || !ds.settings.pointers {
		return
	}
	can_have_character := false
	switch ds.analysis_op.type & arch.OP_TYPE_MASK {
	case arch.OP_TYPE_PUSH, arch.OP_TYPE_MOV, arch.OP_TYPE_CMP:
		can_have_character = true
	}
	target: Operand_Target
	target.is_character_shown = print_characters(ds, can_have_character)
	find_target(ds, &target)
	switch {
	case target.addr == max(u64):
	case i64(target.pointer) > 0 || i64(target.addr) > 0:
		print_target(ds, &target, can_have_character)
	case:
		print_pointer_as_string(ds)
	}
	if ds.settings.comments_right || ds.comment_count == 0 {
		return
	}
	// The last comment can be without its end
	text := cstring(cons.rz_cons_get_buffer(ds.core.cons))
	if util.str_is_empty(text) || ([^]u8)(text)[util.strlen(text) - 1] == '\n' {
		return
	}
	end_line(ds)
}
