// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints strings: those of the sections of a binary, of the whole file, or only
// those with references.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import flag "rz:flag/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
}

@(private = "file")
String_Printer :: struct {
	core:            ^Core,
	state:           ^Command_Output,
	shows_xrefs:     bool,
	// Settings
	decodes_base64:  bool,
	shows_blocks:    bool,
}

@(private = "file")
Shown_String :: struct {
	using data: binary.Bin_String,
	address:      u64,
	section:      cstring,
	// Set if the references are shown
	flags:        cstring,
	references:   cstring,
}

@(private = "file")
append_reference :: proc "contextless" (core: ^Core, buffer: ^util.String_Buffer, address: u64) {
	if util.rz_strbuf_length(buffer) > 0 {
		util.rz_strbuf_append(buffer, ",")
	}
	item := flag.rz_flag_get_at(core.flags, address, false)
	if item == nil {
		util.rz_strbuf_appendf(buffer, "0x%08llx", address)
		return
	}
	name := item.realname if core.flags.realnames && item.realname != nil else item.name
	if item.offset != address {
		util.rz_strbuf_appendf(buffer, "%s + %d\n", name, c.int(address - item.offset))
	} else {
		util.rz_strbuf_append(buffer, name)
	}
}

// The caller owns the result.
@(private = "file")
references_to :: proc "contextless" (core: ^Core, address: u64) -> cstring {
	buffer := util.rz_strbuf_new("")
	references := arch.rz_analysis_xrefs_get_to(core.analysis, address)
	defer util.rz_list_free(references)
	if references != nil {
		for node := references.head; node != nil; node = node.next {
			append_reference(core, buffer, (^arch.Xref)(node.val).from)
		}
	}
	return cstring(util.rz_strbuf_drain(buffer))
}

// The Unicode blocks of the string up to a -1, owned by the caller, or nil if there is
// only the first one, Basic Latin.
@(private = "file")
unicode_blocks :: proc "contextless" (item: ^Shown_String) -> [^]c.int {
	#partial switch item.type {
	case .Utf8, .Mutf8, .Utf16_LE, .Utf32_LE:
	case:
		return nil
	}
	blocks := util.rz_utf_block_list(([^]u8)(item.string), -1, nil)
	if blocks != nil && blocks[0] == 0 && blocks[1] == -1 {
		util.free(blocks)
		return nil
	}
	return blocks
}

@(private = "file")
print_json :: proc "contextless" (printer: ^String_Printer, item: ^Shown_String) {
	pj := printer.state.d.pj
	util.pj_o(pj)
	util.pj_kn(pj, "vaddr", item.address)
	util.pj_kn(pj, "paddr", item.paddr)
	util.pj_kn(pj, "size", u64(item.size))
	util.pj_kn(pj, "length", u64(item.length))
	util.pj_ks(pj, "section", item.section)
	util.pj_ks(pj, "type", util.rz_str_enc_as_string(item.type))
	if printer.shows_xrefs {
		util.pj_ks(pj, "flag", item.flags)
		util.pj_ks(pj, "xref-from", item.references)
	}
	util.pj_ks(pj, "string", item.string)
	if blocks := unicode_blocks(item); blocks != nil {
		defer util.free(blocks)
		util.pj_ka(pj, "blocks")
		for index := 0; blocks[index] != -1; index += 1 {
			util.pj_s(pj, text_or_empty(util.rz_utf_block_name(blocks[index])))
		}
		util.pj_end(pj)
	}
	util.pj_end(pj)
}

// Replaces each pair of backslashes by one.
@(private = "file")
unescape_backslashes :: proc "contextless" (text: [^]u8) {
	source, target := 0, 0
	for text[source] != 0 {
		text[target] = text[source]
		source += 2 if text[source] == '\\' && text[source + 1] == '\\' else 1
		target += 1
	}
	text[target] = 0
}

@(private = "file")
append_blocks :: proc "contextless" (buffer: ^util.String_Buffer, item: ^Shown_String) {
	blocks := unicode_blocks(item)
	if blocks == nil {
		return
	}
	defer util.free(blocks)
	util.rz_strbuf_append(buffer, " blocks=")
	for index := 0; blocks[index] != -1; index += 1 {
		if index != 0 {
			util.rz_strbuf_append(buffer, ",")
		}
		util.rz_strbuf_append(buffer, text_or_empty(util.rz_utf_block_name(blocks[index])))
	}
}

@(private = "file")
add_row :: proc "contextless" (printer: ^String_Printer, item: ^Shown_String, escaped: [^]u8) {
	if !printer.core.print.esc_bslash {
		unescape_backslashes(escaped)
	}
	buffer: util.String_Buffer
	util.rz_strbuf_init(&buffer)
	defer util.rz_strbuf_fini(&buffer)
	util.rz_strbuf_append(&buffer, cstring(escaped))
	if printer.shows_blocks {
		append_blocks(&buffer, item)
	}
	text := cstring(util.rz_strbuf_get(&buffer))
	type := util.rz_str_enc_as_string(item.type)
	table := printer.state.d.t
	if printer.shows_xrefs {
		util.rz_table_add_rowf(
			table,
			"XXsddssss",
			item.paddr,
			item.address,
			item.flags,
			item.length,
			item.size,
			item.section,
			type,
			item.references,
			text,
		)
	} else {
		util.rz_table_add_rowf(
			table,
			"XXddsss",
			item.paddr,
			item.address,
			item.length,
			item.size,
			item.section,
			type,
			text,
		)
	}
}

@(private = "file")
print_string :: proc "contextless" (printer: ^String_Printer, item: ^Shown_String) {
	mode := printer.state.mode
	if mode == .Json {
		print_json(printer, item)
		return
	}
	options := util.Escape_Options {
		esc_bslash     = true,
		keep_printable = true,
	}
	escaped := util.rz_str_escape_utf8(item.string, &options)
	defer util.free(escaped)
	console := printer.core.cons
	#partial switch mode {
	case .Table:
		add_row(printer, item, escaped)
	case .Quiet:
		if item.address == max(u64) {
			cons.rz_cons_strcat(console, "----------")
		} else {
			cons.rz_cons_printf(console, "0x%llx", item.address)
		}
		cons.rz_cons_printf(console, " %d %d %s\n", item.size, item.length, cstring(escaped))
	case .Quietest:
		cons.rz_cons_printf(console, "%s\n", cstring(escaped))
	case:
		util.warn_if_reached()
	}
}

// Returns the text behind a string in Base64, which is owned by the caller, or
// nil if it does not start with a printable character.
@(private = "file")
decode_base64 :: proc "contextless" (text: cstring) -> [^]u8 {
	decoded := util.rz_base64_decode_dyn(([^]u8)(text), -1)
	if decoded == nil {
		return nil
	}
	switch decoded[0] {
	case ' ' ..= '~':
		return decoded
	}
	util.free(decoded)
	return nil
}

@(private = "file")
print_strings :: proc "contextless" (
	core: ^Core,
	state: ^Command_Output,
	strings: ^util.Pointer_Vector,
	shows_xrefs: bool,
) {
	printer := String_Printer {
		core           = core,
		state          = state,
		shows_xrefs    = shows_xrefs,
		decodes_base64 = bool(config.rz_config_get_b(core.config, "bin.b64str")),
		shows_blocks   = bool(config.rz_config_get_b(core.config, "bin.show.blocks")),
	}
	addressing := bin_shown_addressing(core)
	object := binary.rz_bin_cur_object(core.bin)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	if shows_xrefs {
		rz_cmd_state_output_set_columnsf(
			state,
			"XXsnnssss",
			cstring("paddr"),
			cstring("vaddr"),
			cstring("flag"),
			cstring("len"),
			cstring("size"),
			cstring("section"),
			cstring("type"),
			cstring("xref-from"),
			cstring("string"),
		)
	} else {
		rz_cmd_state_output_set_columnsf(
			state,
			"XXnnsss",
			cstring("paddr"),
			cstring("vaddr"),
			cstring("len"),
			cstring("size"),
			cstring("section"),
			cstring("type"),
			cstring("string"),
		)
	}
	for item in binary.elements(strings, binary.Bin_String) {
		shown := Shown_String {
			data    = item^,
			address = item.paddr,
			section = "",
		}
		if object != nil {
			shown.address = bin_address(object, item.paddr, item.vaddr, addressing)
		}
		if !binary.rz_bin_string_filter(core.bin, item.string, shown.address) {
			continue
		}
		if object != nil {
			if section := binary.rz_bin_get_section_at(object, item.paddr, false); section != nil {
				shown.section = section.name
			}
		}
		if shows_xrefs {
			shown.references = references_to(core, item.paddr)
			shown.flags = cstring(flag.rz_flag_get_liststr(core.flags, item.paddr))
		}
		defer util.free(rawptr(shown.references))
		defer util.free(rawptr(shown.flags))
		decoded := decode_base64(item.string) if printer.decodes_base64 else nil
		defer util.free(decoded)
		if decoded != nil {
			shown.string = cstring(decoded)
			shown.size = u32(len(shown.string))
		}
		print_string(&printer, &shown)
	}
}

@(export)
rz_core_bin_strings_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && state != nil) {
		return false
	}
	strings := binary.rz_bin_object_get_strings(file.o) if file.o != nil else nil
	print_strings(core, state, strings, false)
	return true
}

@(export)
rz_core_bin_whole_strings_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	strings := rz_core_bin_whole_strings(core, file)
	if strings == nil {
		return false
	}
	defer util.rz_pvector_free(strings)
	print_strings(core, state, strings, false)
	return true
}

@(private = "file")
is_referenced :: proc "contextless" (analysis: ^arch.Analysis, address: u64) -> bool {
	references := arch.rz_analysis_xrefs_get_to(analysis, address)
	if references == nil {
		return false
	}
	defer util.rz_list_free(references)
	for node := references.head; node != nil; node = node.next {
		#partial switch (^arch.Xref)(node.val).type {
		case .Code, .Data:
			return true
		}
	}
	return false
}

// Prints the strings of the whole file with a reference, last one first.
@(export)
rz_core_bin_xrefs_strings_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && state != nil) {
		return false
	}
	strings := rz_core_bin_whole_strings(core, file)
	if strings == nil {
		return false
	}
	defer util.rz_pvector_free(strings)
	referenced: util.Pointer_Vector
	util.rz_pvector_init(&referenced, nil)
	defer util.rz_pvector_clear(&referenced)
	#reverse for item in binary.elements(strings, binary.Bin_String) {
		if is_referenced(core.analysis, item.paddr) {
			push_borrowed(&referenced, item)
		}
	}
	print_strings(core, state, &referenced, true)
	return true
}
