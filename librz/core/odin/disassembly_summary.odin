// SPDX-FileCopyrightText: 2022 Peiwei Hu <jlu.hpw@foxmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

// Finds the strings, calls, comments, flags and jumps in the text of a disassembly.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Shorter strings are not shown.
@(private = "file")
SUMMARY_STRING_LENGTH_MIN :: 3

@(private = "file", rodata)
symbol_prefixes := [?]cstring{" obj.", " str.", " imp.", " fcn.", " sub."}

@(private = "file")
Summary :: struct {
	core:          ^Core,
	// The function of which the labels and jumps are shown, or nil
	function:      ^arch.Analysis_Function,
	// The entries are added to pj if it is not nil, otherwise to text
	text:          ^util.String_Buffer,
	pj:            ^util.Pj,
	shows_offsets: bool,
	is_colored:    bool,
	// The last comment of a switch table, which is not repeated for each case. Owned
	switch_table:  cstring,
}

@(private = "file")
palette_color :: proc "contextless" (summary: ^Summary, color: cstring) -> cstring {
	return color if summary.is_colored else ""
}

@(private = "file")
palette_of :: proc "contextless" (summary: ^Summary) -> ^cons.Printable_Palette {
	return &summary.core.cons.current.pal
}

@(private = "file")
add_offset :: proc "contextless" (summary: ^Summary, addr: u64) {
	if summary.shows_offsets {
		util.rz_strbuf_appendf(summary.text, "%s0x%08llx ", palette_color(summary, palette_of(summary).offset), addr)
	}
}

// Leaves out the address if it is unknown and the text if it is nil.
@(private = "file")
add_json :: proc "contextless" (pj: ^util.Pj, addr: u64, type, text: cstring) {
	util.pj_o(pj)
	if addr != max(u64) {
		util.pj_kn(pj, "addr", addr)
	}
	util.pj_ks(pj, "type", type)
	if text != nil {
		util.pj_ks(pj, "text", text)
	}
	util.pj_end(pj)
}

@(private = "file")
add_flag :: proc "contextless" (summary: ^Summary, line: cstring) {
	name := libc.strstr(line, ";-- ")
	if name == nil || util.rz_str_startswith(text_after(cstring(name), 4), "case") {
		return
	}
	if summary.pj != nil {
		add_json(summary.pj, max(u64), "flag", cstring(name))
	} else {
		util.rz_strbuf_appendf(summary.text, "%s\n", name)
	}
}

@(private = "file")
add_comment :: proc "contextless" (summary: ^Summary, addr: u64) {
	comment := rz_core_analysis_get_comments(summary.core, addr)
	if comment == nil {
		return
	}
	defer util.free(rawptr(comment))
	if summary.switch_table != nil && util.strcmp(comment, summary.switch_table) == 0 {
		return
	}
	if summary.pj != nil {
		add_json(summary.pj, addr, "comment", comment)
	} else {
		add_offset(summary, addr)
		util.rz_strbuf_appendf(
			summary.text,
			"%s%s\n",
			palette_color(summary, palette_of(summary).comment),
			comment,
		)
	}
	if util.rz_str_startswith(comment, "switch table") {
		util.free(rawptr(summary.switch_table))
		summary.switch_table = util.rz_str_dup(comment)
	}
}

@(private = "file")
add_label :: proc "contextless" (summary: ^Summary, addr: u64) {
	if summary.pj != nil {
		add_json(summary.pj, addr, "label", nil)
		return
	}
	util.rz_strbuf_appendf(summary.text, "%s0x%08llx:\n", palette_color(summary, util.COLOR_YELLOW), addr)
}

// Adds a label for the target of a jump, which the line shows with an arrow unless it is
// in a block of the function.
@(private = "file")
add_target :: proc "contextless" (summary: ^Summary, line: cstring, addr: u64) {
	for block in pointers_of(summary.function.bbs, ^arch.Analysis_Block) {
		if block.jump == addr {
			if summary.pj != nil || summary.shows_offsets {
				add_label(summary, addr)
			}
			return
		}
	}
	if libc.strstr(line, "->") != nil {
		add_label(summary, addr)
	}
}

@(private = "file")
add_jump :: proc "contextless" (summary: ^Summary, line: cstring, addr: u64) {
	if libc.strstr(line, "=<") == nil {
		return
	}
	for block in pointers_of(summary.function.bbs, ^arch.Analysis_Block) {
		if addr < block.addr || addr >= block.addr + block.size {
			continue
		}
		type: cstring = "jmp" if block.fail == max(u64) else "cjmp"
		if pj := summary.pj; pj != nil {
			util.pj_o(pj)
			util.pj_kn(pj, "addr", addr)
			util.pj_ks(pj, "type", type)
			if block.jump != max(u64) {
				util.pj_kn(pj, "jump", block.jump)
			}
			util.pj_end(pj)
			return
		}
		reset := palette_color(summary, util.COLOR_RESET_ALL)
		add_offset(summary, addr)
		if summary.shows_offsets {
			util.rz_strbuf_append(summary.text, reset)
		}
		util.rz_strbuf_appendf(
			summary.text,
			"%s%s 0x%08llx%s\n",
			palette_color(summary, util.COLOR_GREEN),
			type,
			block.jump,
			reset,
		)
		return
	}
}

// The number of characters in the text of a string, in which an escape sequence is one.
@(private = "file")
count_characters :: proc "contextless" (text: string) -> (count: int) {
	for index := 0; index < len(text); index += 1 {
		if text[index] == '\\' && index + 1 < len(text) {
			switch text[index + 1] {
			case 'x':
				index += 3
			case 'u':
				index += 5
			case 'U':
				index += 9
			case:
				index += 1
			}
		}
		count += 1
	}
	return
}

@(private = "file")
index_byte :: proc "contextless" (text: string, wanted: u8) -> int {
	for character, index in transmute([]u8)text {
		if character == wanted {
			return index
		}
	}
	return -1
}

// The string of the line with its quotes. It ends at the last quote.
@(private = "file")
quoted_string :: proc "contextless" (line: string) -> (quoted: string, has_quotes: bool) {
	start := index_byte(line, '"')
	if start < 0 {
		return
	}
	end := len(line) - 1
	for line[end] != '"' {
		end -= 1
	}
	if end == start {
		return
	}
	if count_characters(line[start + 1:end]) >= SUMMARY_STRING_LENGTH_MIN {
		quoted = line[start:end + 1]
	}
	return quoted, true
}

// The name of the object, string or function which the line refers to.
@(private = "file")
symbol_name :: proc "contextless" (line: cstring) -> string {
	for prefix in symbol_prefixes {
		found := libc.strstr(line, prefix)
		if found == nil {
			continue
		}
		name := string(cstring(found))[1:]
		for terminator in ([?]u8{'\x1b', ';', ' '}) {
			if end := index_byte(name, terminator); end >= 0 {
				return name[:end]
			}
		}
		return name
	}
	return ""
}

// The end of the line which starts with a call. The names of the instructions are only
// known for x86 and ARM.
@(private = "file")
called_name :: proc "contextless" (core: ^Core, line: cstring) -> string {
	found: cstring
	switch {
	case bool(arch.rz_asm_is_arch(core.rasm, "x86")):
		found = cstring(libc.strstr(line, "call "))
	case bool(arch.rz_asm_is_arch(core.rasm, "arm")):
		found = cstring(libc.strstr(line, " b "))
		if found != nil && libc.strstr(found, " 0x") != nil {
			// A branch to an address without a name is not a call
			found = nil
		}
		if found == nil {
			found = cstring(libc.strstr(line, "bl "))
		}
		if found == nil {
			found = cstring(libc.strstr(line, "bx "))
		}
	case:
		for prefix in symbol_prefixes {
			if found = cstring(libc.strstr(line, prefix)); found != nil {
				break
			}
		}
	}
	if found == nil {
		found = cstring(libc.strstr(line, "sym."))
	}
	if found == nil {
		found = cstring(libc.strstr(line, "fcn."))
	}
	if found == nil {
		return ""
	}
	call := string(found)
	if end := index_byte(call, ';'); end >= 0 {
		return call[:end]
	}
	return call
}

@(private = "file")
trimmed :: proc "contextless" (text: string) -> string {
	is_whitespace :: proc "contextless" (character: u8) -> bool {
		return character == ' ' || character == '\t' || character == '\n' || character == '\r'
	}
	start, end := 0, len(text)
	for start < end && is_whitespace(text[start]) {
		start += 1
	}
	for end > start && is_whitespace(text[end - 1]) {
		end -= 1
	}
	return text[start:end]
}

@(private = "file")
Reference :: struct {
	name:    string,
	call:    string,
	is_call: bool,
	color:   cstring,
}

// The string, symbol or call of the line. All texts are parts of it.
@(private = "file")
find_reference :: proc "contextless" (summary: ^Summary, line: cstring) -> (reference: Reference, ok: bool) {
	has_quotes: bool
	palette := palette_of(summary)
	reference.name, has_quotes = quoted_string(string(line))
	reference.color = text_or_empty(palette.comment) if has_quotes else ""
	if symbol := symbol_name(line); symbol != "" {
		reference.name = symbol
	}
	if call := called_name(summary.core, line); call != "" {
		reference.color = text_or_empty(palette.call)
		reference.is_call = true
		if reference.name == "" {
			reference.name = call
		} else {
			reference.call = call
		}
	}
	return reference, reference.name != ""
}

@(private = "file")
add_reference :: proc "contextless" (summary: ^Summary, line: cstring, addr: u64) {
	reference, is_found := find_reference(summary, line)
	if !is_found || addr == u64(max(u32)) {
		return
	}
	name := trimmed(reference.name)
	call := trimmed(reference.call)
	separator: cstring = " " if reference.call != "" else ""
	if summary.pj != nil {
		text := util.rz_str_newf(
			"%.*s%s%.*s",
			c.int(len(call)),
			raw_data(call),
			separator,
			c.int(len(name)),
			raw_data(name),
		)
		defer util.free(rawptr(text))
		add_json(summary.pj, addr, "call" if reference.is_call else "string", text)
		return
	}
	reset := palette_color(summary, util.COLOR_RESET_ALL)
	add_offset(summary, addr)
	if summary.shows_offsets {
		util.rz_strbuf_append(summary.text, reset)
	}
	util.rz_strbuf_appendf(
		summary.text,
		"%s%.*s%s%.*s%s\n",
		palette_color(summary, reference.color),
		c.int(len(call)),
		raw_data(call),
		separator,
		c.int(len(name)),
		raw_data(name),
		reset,
	)
}

@(private = "file")
add_line :: proc "contextless" (summary: ^Summary, line: cstring, shows_comments, shows_flags: bool) {
	if shows_flags {
		add_flag(summary, line)
	}
	number := libc.strstr(line, "0x")
	if number == nil || libc.strstr(line, "XREF") != nil {
		return
	}
	// The digits only, not an operand behind them
	addr := util.rz_num_get_leading(nil, cstring(number), nil)
	if addr == max(u64) {
		return
	}
	if shows_comments {
		add_comment(summary, addr)
	}
	if summary.function != nil {
		add_target(summary, line, addr)
		add_jump(summary, line, addr)
	}
	add_reference(summary, line, addr)
}

// Returns the disassembly of the wanted range, which the caller releases with free().
@(private = "file")
disassembly_text :: proc "contextless" (core: ^Core, mode: Disassembly_Strings_Mode, byte_count: u64) -> cstring {
	#partial switch mode {
	case .Block:
		block := arch.rz_analysis_find_most_relevant_block_in(core.analysis, core.offset)
		if block == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "cannot find block %llx.\n", core.offset)
			return nil
		}
		return rz_core_print_cons_disassembly(core, block.addr, u32(block.size), 0)
	case .Function:
		if arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL) == nil {
			util.rz_log(#procedure, #file, #line, .Error, nil, "cannot find function %llx.\n", core.offset)
			return nil
		}
		return rz_core_cmd_str(core, "pdr")
	case .Inst:
		return rz_core_print_cons_disassembly(core, core.offset, 0, core.blocksize)
	}
	return rz_core_print_cons_disassembly(core, core.offset, u32(byte_count), 0)
}

// Disassembles without colors and with everything that add_line() looks for.
@(private = "file")
searchable_disassembly :: proc "contextless" (
	core: ^Core,
	mode: Disassembly_Strings_Mode,
	byte_count: u64,
) -> cstring {
	hold := config.rz_config_hold_new(core.config)
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(
		hold,
		cstring("asm.offset"),
		cstring("asm.debuginfo"),
		cstring("asm.tabs"),
		cstring("asm.emu"),
		cstring("emu.str"),
		cstring("asm.cmt.right"),
		cstring("scr.html"),
		cstring("scr.color"),
		cstring(nil),
	)
	config.rz_config_set_b(core.config, "emu.str", true)
	config.rz_config_set_b(core.config, "asm.offset", true)
	config.rz_config_set_b(core.config, "asm.debuginfo", true)
	config.rz_config_set_i(core.config, "scr.color", u64(cons.Color_Mode.Disabled))
	config.rz_config_set_i(core.config, "asm.tabs", 0)
	config.rz_config_set_i(core.config, "scr.html", 0)
	config.rz_config_set_b(core.config, "asm.cmt.right", true)
	return disassembly_text(core, mode, byte_count)
}

@(private = "file")
summarize :: proc "contextless" (
	core: ^Core,
	mode: Disassembly_Strings_Mode,
	byte_count: u64,
	function: ^arch.Analysis_Function,
	pj: ^util.Pj,
) -> [^]u8 {
	summary := Summary {
		core          = core,
		function      = function,
		text          = util.rz_strbuf_new(nil),
		pj            = pj,
		shows_offsets = config.rz_config_get_i(core.config, "asm.offset") != 0,
		is_colored    = i32(config.rz_config_get_i(core.config, "scr.color")) != 0,
	}
	defer util.free(rawptr(summary.switch_table))
	shows_comments := config.rz_config_get_i(core.config, "asm.comments") != 0
	shows_flags := config.rz_config_get_i(core.config, "asm.flags") != 0
	disassembly := searchable_disassembly(core, mode, byte_count)
	defer util.free(rawptr(disassembly))
	if disassembly != nil {
		lines := util.rz_str_split_duplist(disassembly, "\n", true)
		defer util.rz_list_free(lines)
		node := lines.head if lines != nil else nil
		for line in next_list_value(&node, cstring) {
			add_line(&summary, line, shows_comments, shows_flags)
		}
	}
	return util.rz_strbuf_drain(summary.text)
}

// Returns the strings, calls, comments, flags and jumps of the disassembly, one per line.
// byte_count is only used for the mode .Bytes. The labels and jumps are only shown if
// there is a function. The caller releases the text with free().
@(export)
rz_core_print_disasm_strings :: proc "c" (
	core: ^Core,
	mode: Disassembly_Strings_Mode,
	byte_count: u64,
	function: ^arch.Analysis_Function,
) -> [^]u8 {
	if !util.precondition(core != nil) {
		return nil
	}
	return summarize(core, mode, byte_count, function, nil)
}

// Same as rz_core_print_disasm_strings(), but adds objects to pj. Each one has the "addr"
// of its line (except flags), its "type" (flag, comment, label, jmp, cjmp, call or string)
// and the "text" or "jump" target of the line.
rz_core_print_disasm_strings_json :: proc "c" (
	core: ^Core,
	mode: Disassembly_Strings_Mode,
	byte_count: u64,
	function: ^arch.Analysis_Function,
	pj: ^util.Pj,
) -> c.bool {
	if !util.precondition(core != nil && pj != nil) {
		return false
	}
	util.free(summarize(core, mode, byte_count, function, pj))
	return true
}
