// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-FileCopyrightText: 2009-2021 nibble <nibble.ds@gmail.com>
// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2009-2021 dso <dso@rice.edu>
// SPDX-License-Identifier: LGPL-3.0-only

// The text of an instruction: its operands with the names of functions, flags, variables and
// registers instead of numbers, and its colors.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// Colors the text of an instruction. The tokens belong to the text and are optional. Returns nil
// on errors, else the result is released with free().
@(private)
colorize_instruction :: proc "contextless" (
	core: ^Core,
	text: cstring,
	op_type: u32,
	tokens: ^util.Asm_Token_String,
) -> [^]u8 {
	plain: util.String_Buffer
	util.rz_strbuf_init(&plain)
	defer util.rz_strbuf_fini(&plain)
	util.rz_strbuf_set(&plain, text)
	parameters := arch.rz_asm_get_parse_param(arch.rz_analysis_get_reg(core.analysis), op_type)
	defer arch.rz_asm_parse_param_free(parameters)
	colored := arch.rz_asm_colorize_asm_str(&plain, core.print, parameters, tokens)
	return util.rz_strbuf_drain(colored) if colored != nil else nil
}

@(private = "file")
colorize_operands :: proc "contextless" (ds: ^Disassembly) {
	source := cstring(ds.text.shown) if ds.text.shown != nil else arch.rz_asm_op_get_asm(&ds.asm_op)
	ds.core.print.colorize_opts.reset_bg = c.bool(is_line_highlighted(ds))
	colored := colorize_instruction(ds.core, source, ds.analysis_op.type, ds.asm_op.asm_toks)
	if colored != nil {
		util.free(ds.text.plain)
		ds.text.plain = ds.text.shown
		ds.text.shown = colored
	}
}

// Replaces a number in the operands by the name of a register at that address.
@(private = "file")
replace_register_address :: proc "contextless" (ds: ^Disassembly, addr: u64, name: cstring) {
	if name == nil {
		return
	}
	number: [32]u8
	util.snprintf(&number[0], len(number), "0x%llx", addr)
	ds.text.shown = util.rz_str_replace(ds.text.shown, cstring(&number[0]), name, 0)
}

// Sets the address whose flag can replace a number in the operands of an instruction, for the
// option asm.sub.rel. Instructions like lea show the address itself, others which access memory
// the pointer which they load. The value never belongs to a previous instruction.
@(private)
rz_core_calc_subrel_addr :: proc "contextless" (core: ^Core, op: ^arch.Analysis_Op) {
	if !util.precondition(core != nil && op != nil) {
		return
	}
	parser := core.parser
	parser.subrel_addr = 0
	if !parser.subrel {
		return
	}
	addr := u64(op.ptr)
	switch op.type {
	case arch.OP_TYPE_LEA, arch.OP_TYPE_MOV, arch.OP_TYPE_CMP:
		if addr != max(u64) {
			parser.subrel_addr = addr
		}
	}
	if op.refptr != 0 && parser.subrel_addr == 0 {
		pointer := max(u64)
		io.rz_io_read_i(core.io, addr, &pointer, op.refptr, arch.rz_asm_is_big_endian_set(core.rasm))
		parser.subrel_addr = pointer
	}
}

// The address which a lea loads according to the references from it.
@(private)
loaded_reference :: proc "contextless" (core: ^Core, addr: u64) -> (target: u64, ok: bool) {
	references := references_at(core.analysis, addr, .From)
	defer util.rz_list_free(references)
	node := references.head if references != nil else nil
	for reference in next_list_value(&node, ^arch.Xref) {
		if reference.type == .Data || reference.type == .String {
			return reference.to, true
		}
	}
	return
}

@(private = "file")
replace_variables :: proc "contextless" (ds: ^Disassembly) {
	parser := ds.core.parser
	text: [1024]u8 = ---
	text[0] = 0
	function := function_around(ds, ds.virtual_at, arch.FCN_TYPE_NULL)
	arch.rz_parse_subvar(
		parser,
		function,
		&ds.analysis_op,
		cstring(ds.text.shown),
		cstring(&text[0]),
		len(text),
	)
	if text[0] != 0 {
		copy_operand_text(ds, cstring(&text[0]))
	}
	if parser.subrel && ds.analysis_op.type == arch.OP_TYPE_LEA {
		if target, ok := loaded_reference(ds.core, ds.virtual_at); ok {
			parser.subrel_addr = target
		}
	}
}

@(private = "file")
is_separator :: proc "contextless" (character: u8) -> bool {
	switch character {
	case ' ', '\t', '\n', '\r', ',', ';', ':', '[', ']', '(', ')', '{', '}':
		return true
	}
	return false
}

@(private = "file")
is_letter :: proc "contextless" (character: u8) -> bool {
	switch character {
	case 'a' ..= 'z', 'A' ..= 'Z':
		return true
	}
	return false
}

// Finds the next number which starts behind a separator or a color, or nil.
@(private = "file")
next_number :: proc "contextless" (text: [^]u8) -> [^]u8 {
	rest := text
	for rest[0] != 0 {
		for rest[0] != 0 && !is_separator(rest[0]) && rest[0] != 0x1b {
			rest = rest[1:]
		}
		if rest[0] == 0x1b {
			for rest[0] != 0 && !is_letter(rest[0]) {
				rest = rest[1:]
			}
			if rest[0] != 0 {
				rest = rest[1:]
			}
		}
		for is_separator(rest[0]) {
			rest = rest[1:]
		}
		if '0' <= rest[0] && rest[0] <= '9' {
			return rest
		}
	}
	return nil
}

// The real name of what is at an address if the flags show those.
@(private)
real_name_at :: proc "contextless" (flags: ^flag.Flag, addr: u64) -> cstring {
	if flags == nil || !flags.realnames {
		return nil
	}
	item := flag.rz_flag_get_by_spaces(
		flags,
		addr,
		cstring(FLAG_SPACE_FUNCTIONS),
		cstring(FLAG_SPACE_IMPORTS),
		cstring(FLAG_SPACE_SYMBOLS),
		cstring(nil),
	)
	return item.realname if item != nil else nil
}

@(private = "file")
relocation_name :: proc "contextless" (ds: ^Disassembly, target: u64) -> cstring {
	core := ds.core
	relocation: ^binary.Bin_Reloc
	if !core.bin.is_reloc_patched {
		relocation = rz_core_getreloc(core, ds.analysis_op.addr, ds.analysis_op.size)
	}
	if relocation == nil {
		relocation = rz_core_get_reloc_to(core, target)
	}
	switch {
	case relocation == nil:
		return nil
	case relocation.import_ != nil && relocation.import_.name != nil:
		return relocation.import_.name
	case relocation.symbol != nil:
		return relocation.symbol.name
	}
	return nil
}

@(private = "file")
jump_target_name :: proc "contextless" (ds: ^Disassembly, target: u64) -> cstring {
	core := ds.core
	name := real_name_at(core.flags, target)
	if name != nil {
		return name
	}
	function := arch.rz_analysis_get_function_at(core.analysis, target)
	if function != nil {
		name = function.name
	} else if core.flags != nil {
		item := rz_core_flag_get_by_spaces(core.flags, target)
		if item != nil && libc.strchr(item.name, '.') != nil {
			name = item.realname if core.flags.realnames && item.realname != nil else item.name
		}
	}
	return name if name != nil else relocation_name(ds, target)
}

@(private = "file")
is_direct_jump :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	switch op.type & 0xffff {
	case arch.OP_TYPE_JMP, arch.OP_TYPE_UJMP, arch.OP_TYPE_CALL:
		return true
	}
	return false
}

@(private = "file")
replace_jump_target :: proc "contextless" (ds: ^Disassembly) {
	if !ds.settings.jump_names || ds.core.analysis == nil || !is_direct_jump(&ds.analysis_op) || ds.text.shown == nil {
		return
	}
	target := ds.analysis_op.jump
	name := jump_target_name(ds, target)
	if name == nil {
		return
	}
	number := next_number(ds.text.shown)
	for number != nil {
		end: cstring
		value := util.rz_num_get_leading(nil, cstring(number), &end)
		length := uintptr(rawptr(end)) - uintptr(number)
		if length == 0 {
			// Not a literal after all
			number = next_number(number[1:])
			continue
		}
		if value == target {
			digits := util.rz_str_ndup(number, int(length))
			if digits != nil {
				ds.text.shown = util.rz_str_replace(ds.text.shown, digits, name, 0)
				util.free(rawptr(digits))
			}
			return
		}
		number = next_number(([^]u8)(end))
	}
}

// Replaces the first address in brackets by the flag there. The filter of the parser does not
// know the variables which are in the operands already.
@(private = "file")
replace_bracketed_address :: proc "contextless" (ds: ^Disassembly) {
	text := cstring(&ds.text.filtered[0])
	start := ([^]u8)(libc.strstr(text, "0x"))
	if start == nil {
		return
	}
	end := ([^]u8)(libc.strchr(cstring(start), ']'))
	if end == nil {
		return
	}
	expression := util.rz_str_ndup(start, int(uintptr(end) - uintptr(start)))
	addr := util.rz_num_get(nil, expression) if expression != nil else 0
	util.free(rawptr(expression))
	if addr <= ds.settings.smallest_reference {
		return
	}
	item := flag.rz_flag_get_i(ds.core.flags, addr)
	if item == nil {
		return
	}
	prefix := c.int(uintptr(start) - uintptr(rawptr(text)))
	replaced := util.rz_str_newf("%.*s%s%s", prefix, text, item.name, cstring(end))
	if replaced != nil {
		util.rz_str_ncpy(&ds.text.filtered[0], replaced, len(ds.text.filtered))
		util.free(rawptr(replaced))
	}
}

// Shows "aav.aav.0x..." as the flag which the pointer at that address leads to.
@(private = "file")
replace_pointer_flag :: proc "contextless" (ds: ^Disassembly) {
	PREFIX :: "aav.aav."
	core := ds.core
	size := ds.analysis_op.refptr
	pointer: [8]u8
	// Wider operands, as those of vector registers, are no pointers
	if ds.text.shown == nil || size < 1 || size > len(pointer) {
		return
	}
	text := cstring(ds.text.plain if ds.text.plain != nil else ds.text.shown)
	found := libc.strstr(text, PREFIX)
	if found == nil {
		return
	}
	pattern: [len(PREFIX) + 32]u8
	length := 0
	for character in ([^]u8)(found)[:len(pattern) - 1] {
		if length >= len(PREFIX) && character != 'x' && !is_hex_digit(character) {
			break
		}
		pattern[length] = character
		length += 1
	}
	if length == len(PREFIX) {
		return
	}
	addr := util.rz_num_get(nil, cstring(&pattern[len(PREFIX)]))
	if addr == 0 || addr < ds.settings.smallest_reference {
		return
	}
	item := flag.rz_flag_get_preferred_item(core.flags, addr)
	if item == nil || !has_prefix(item.name, "aav.") {
		return
	}
	if !io.rz_io_read_at_mapped(core.io, addr, &pointer[0], uint(size)) {
		return
	}
	target := read_integer(&pointer[0], core.print.big_endian != 0, int(size) * 8)
	item = flag.rz_flag_get_preferred_item(core.flags, target)
	if item == nil || has_prefix(item.name, "aav.") {
		return
	}
	ds.text.shown = util.rz_str_replace(ds.text.shown, cstring(&pattern[0]), item.name, 1)
}

@(private = "file")
replace_flags :: proc "contextless" (ds: ^Disassembly, use_colors: bool) {
	core := ds.core
	parser := core.parser
	previous := parser.flagspace
	parser.flagspace = ds.ports
	parser.notin_flagspace = ds.ports if ds.analysis_op.type != arch.OP_TYPE_IO else nil
	if use_colors {
		colorize_operands(ds)
	}
	arch.rz_parse_filter(
		parser,
		ds.virtual_at,
		core.flags,
		ds.hint,
		cstring(ds.text.shown),
		cstring(&ds.text.filtered[0]),
		len(ds.text.filtered),
		core.print.big_endian != 0,
	)
	if ds.settings.variable_names {
		replace_bracketed_address(ds)
	}
	parser.flagspace = previous
	copy_operand_text(ds, cstring(&ds.text.filtered[0]))
	replace_pointer_flag(ds)
	if ds.text.plain != nil {
		util.free(ds.text.plain)
		ds.text.plain = ([^]u8)(util.rz_str_dup(cstring(ds.text.shown)))
		util.rz_str_ansi_filter(ds.text.plain, nil, nil, -1)
	}
}

@(private = "file")
replace_imports :: proc "contextless" (ds: ^Disassembly, imports: ^util.List) {
	node := imports.head if imports != nil else nil
	for name in next_list_value(&node, cstring) {
		ds.text.shown = util.rz_str_replace(ds.text.shown, name, ".", 1)
	}
}

// Colors the words of ecHw at the address. Each one is followed by its color.
@(private = "file")
highlight_words :: proc "contextless" (ds: ^Disassembly) {
	count: c.int
	words := util.rz_str_argv(arch.rz_meta_get_string(ds.core.analysis, .Highlight, ds.at), &count)
	defer util.rz_str_argv_free(words)
	reset: cstring = cons.ANSI_RESET_BG
	if is_line_highlighted(ds) {
		reset = color_of(ds, palette_of(ds).linehl)
	}
	for word in words[:count] {
		color := ([^]u8)(libc.strchr(word, 0x1b))
		if color == nil {
			continue
		}
		name := util.rz_str_ndup(([^]u8)(word), int(uintptr(color) - uintptr(rawptr(word))))
		source := ds.text.shown if ds.text.shown != nil else ([^]u8)(arch.rz_asm_op_get_asm(&ds.asm_op))
		text := util.rz_str_highlight(source, name, cstring(color), reset)
		if text != nil {
			set_operand_text(ds, text)
		}
		util.free(rawptr(name))
	}
}

@(private = "file")
enrich_operands :: proc "contextless" (ds: ^Disassembly) {
	bin := ds.core.bin
	if ds.text.shown == nil || bin == nil || bin.cur == nil {
		return
	}
	plugin := binary.rz_bin_file_cur_plugin(bin.cur)
	if plugin == nil || plugin.enrich_asm == nil {
		return
	}
	text := cstring(ds.text.shown)
	enriched := plugin.enrich_asm(bin.cur, text, c.int(util.strlen(text)))
	if enriched != nil {
		set_operand_text(ds, ([^]u8)(enriched))
	}
}

// Pseudo code of an instruction, or an empty string. The result is released with free().
@(private)
pseudo_code :: proc "contextless" (core: ^Core, assembly: cstring) -> [^]u8 {
	text := arch.rz_parse_pseudocode(core.parser, assembly)
	return ([^]u8)(text if text != nil else util.rz_str_dup(""))
}

// Builds the text of the current instruction in ds.text.
@(private)
build_operands :: proc "contextless" (ds: ^Disassembly, use_colors: bool) {
	core := ds.core
	op := &ds.analysis_op
	settings := &ds.settings
	util.free(ds.text.plain)
	ds.text.plain = nil

	if settings.esil {
		esil := esil_of(op)
		copy_operand_text(ds, "," if util.str_is_empty(esil) else esil)
		return
	}
	if settings.decode {
		set_operand_text(ds, ([^]u8)(arch.rz_analysis_op_to_string(core.analysis, op)))
		return
	}
	if ds.text.shown == nil {
		assembly := arch.rz_asm_op_get_asm(&ds.asm_op)
		if settings.pseudo {
			ds.text.shown = pseudo_code(core, assembly)
		} else {
			copy_operand_text(ds, assembly)
		}
	}
	enrich_operands(ds)
	profile := arch.rz_analysis_get_arch_target(core.analysis).profile
	addr := u64(op.ptr)
	if addr != max(u64) {
		replace_register_address(ds, addr, arch.rz_platform_profile_resolve_extended_register(profile, addr))
	}
	core.parser.subrel = config.rz_config_get_b(core.config, "asm.sub.rel")
	core.parser.subreg = config.rz_config_get_b(core.config, "asm.sub.reg")
	rz_core_calc_subrel_addr(core, op)
	if settings.variable_names && ds.text.shown != nil {
		replace_variables(ds)
	}
	replace_jump_target(ds)
	if settings.immediate_trimmed {
		// The text is changed in place
		arch.rz_parse_immtrim(ds.text.shown)
		return
	}
	if ds.hint != nil && ds.hint.opcode != nil {
		copy_operand_text(ds, ds.hint.opcode)
	}

	is_colored := use_colors && settings.colors && settings.color_operations
	if settings.names {
		replace_flags(ds, is_colored)
	} else if is_colored {
		colorize_operands(ds)
	}
	for address in op.mmios {
		if address != max(u64) {
			replace_register_address(ds, address, arch.rz_platform_profile_resolve_mmio(profile, address))
		}
	}
	util.rz_str_trim_char(ds.text.shown, '\n')
	replace_imports(ds, arch.rz_analysis_get_imports(core.analysis))
	if ds.function != nil {
		replace_imports(ds, ds.function.imports)
	}
	if settings.colors {
		highlight_words(ds)
	}
}

// Aligns the operands with spaces for the option asm.tabs.
@(private)
align_operands :: proc "contextless" (ds: ^Disassembly) {
	width := int(ds.settings.tabs)
	if width <= 0 {
		return
	}
	text := cstring(ds.text.shown) if ds.text.shown != nil else arch.rz_asm_op_get_asm(&ds.asm_op)
	source := ([^]u8)(text)[:int(util.strlen(text))]
	aligned := ([^]u8)(util.malloc(uint(len(source)) * uint(width) + 1))
	if aligned == nil {
		return
	}
	used, column, words, brackets := 0, 0, 0, 0
	has_comma := false
	for i := 0; i < len(source); i += 1 {
		character := source[i]
		switch character {
		case '(', '[':
			brackets += 1
		case ')', ']':
			brackets -= 1
		case ',':
			has_comma = true
		}
		if character != ' ' || (words > 0 && !has_comma) || brackets > 0 {
			aligned[used] = character
			used += 1
			column += 1
			continue
		}
		padding := max(width - column, 1)
		util.memset(&aligned[used], ' ', uint(padding))
		used += padding
		has_comma, brackets = false, 0
		words += 1
		if ds.settings.tabs_once {
			used += copy(aligned[used:][:len(source) - i - 1], source[i + 1:])
			break
		}
		// The next character starts the new column, so it neither opens a bracket nor ends an operand
		if i + 1 < len(source) {
			i += 1
			aligned[used] = source[i]
			used += 1
		}
		column = 1
	}
	aligned[used] = 0
	set_operand_text(ds, aligned)
}

// Removes the '#' in front of the targets of jumps on TriCore, which are not immediates.
@(private)
fix_jump_text :: proc "contextless" (ds: ^Disassembly) {
	if !is_direct_jump(&ds.analysis_op) || !arch.rz_asm_is_arch(ds.core.rasm, "tricore") {
		return
	}
	op := &ds.asm_op
	text := arch.rz_asm_op_get_asm(op)
	util.rz_str_remove_char(([^]u8)(text), '#')
	arch.rz_asm_op_set_asm(op, text)
	if op.asm_toks != nil {
		arch.rz_asm_token_string_free(op.asm_toks)
		op.asm_toks = nil
	}
}

// Returns the hint at an address with the bits of a function there, which is released with
// rz_analysis_hint_free(). Takes the ownership of the previous one. Applies the syntax of the hint.
@(export)
rz_core_hint_begin :: proc "c" (core: ^Core, previous: ^arch.Analysis_Hint, addr: u64) -> ^arch.Analysis_Hint {
	arch.rz_analysis_hint_free(previous)
	hint := arch.rz_analysis_hint_get(core.analysis, addr)
	if hint != nil && hint.syntax != nil {
		config.rz_config_set(core.config, "asm.syntax", hint.syntax)
	}
	function := arch.rz_analysis_get_fcn_in(core.analysis, addr, arch.FCN_TYPE_NULL)
	if function != nil && (function.bits == 16 || function.bits == 32) {
		if hint == nil {
			hint = new_zeroed(arch.Analysis_Hint)
		}
		if hint != nil {
			hint.bits = function.bits
			hint.new_bits = function.bits
		}
	}
	return hint
}
