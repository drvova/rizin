// SPDX-FileCopyrightText: 2011-2020 earada <pkedurat@gmail.com>
// SPDX-FileCopyrightText: 2011-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints the fields of the headers of a binary, and its code signature.
package rz_core

import "core:c"
import binary "rz:bin/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file", default_calling_convention = "c")
foreign _ {
	rz_cmd_state_output_array_start :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_array_end :: proc(state: ^Command_Output) ---
	rz_cmd_state_output_set_columnsf :: proc(state: ^Command_Output, format: cstring, #c_vararg names: ..any) ---
	rz_core_print_format :: proc(core: ^Core, format: cstring, mode: c.int, address: u64) -> [^]u8 ---
}

// Mirrors RZ_PRINT_JSON.
@(private = "file")
PRINT_JSON :: 1 << 3

@(export)
rz_core_bin_signatures_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && state != nil) {
		return false
	}
	is_json := state.mode == .Json
	signature: cstring
	if plugin := binary.rz_bin_file_cur_plugin(file); plugin != nil && plugin.signature != nil {
		signature = plugin.signature(file, c.bool(is_json))
	}
	defer util.free(rawptr(signature))
	switch {
	case is_json:
		pj := state.d.pj
		util.pj_o(pj)
		if signature != nil {
			util.pj_k(pj, "signature")
			util.pj_raw(pj, signature)
		} else {
			util.pj_knull(pj, "signature")
		}
		util.pj_end(pj)
	case signature == nil:
	case state.mode == .Standard:
		cons.rz_cons_println(core.cons, signature)
	case:
		util.warn_if_reached()
	}
	return true
}

@(private = "file")
field_to_json :: proc "contextless" (core: ^Core, field: ^binary.Bin_Field, pj: ^util.Pj) {
	util.pj_o(pj)
	util.pj_ks(pj, "name", field.name)
	util.pj_kn(pj, "vaddr", field.vaddr)
	util.pj_kn(pj, "paddr", field.paddr)
	if !util.str_is_empty(field.comment) {
		util.pj_ks(pj, "comment", field.comment)
	}
	if !util.str_is_empty(field.format) {
		util.pj_ks(pj, "format", field.format)
	}
	named_format := util.rz_str_newf(".%s", field.format) if field.format_named && field.format != nil else nil
	defer util.free(rawptr(named_format))
	format := named_format if named_format != nil else field.format
	content := rz_core_print_format(core, format, PRINT_JSON, field.vaddr)
	defer util.free(content)
	if !util.str_is_empty(cstring(content)) {
		util.rz_str_trim_tail(content)
		util.pj_k(pj, "pf")
		util.pj_j(pj, cstring(content))
	}
	util.pj_end(pj)
}

@(export)
rz_core_bin_fields_print :: proc "c" (
	core: ^Core,
	file: ^binary.Bin_File,
	state: ^Command_Output,
) -> c.bool {
	if !util.precondition(core != nil && file != nil && file.o != nil && state != nil) {
		return false
	}
	rz_cmd_state_output_set_columnsf(
		state,
		"XsXs",
		cstring("paddr"),
		cstring("name"),
		cstring("vaddr"),
		cstring("comment"),
	)
	rz_cmd_state_output_array_start(state)
	defer rz_cmd_state_output_array_end(state)
	for field in binary.elements(binary.rz_bin_object_get_fields(file.o), binary.Bin_Field) {
		#partial switch state.mode {
		case .Json:
			field_to_json(core, field, state.d.pj)
		case .Table:
			util.rz_table_add_rowf(state.d.t, "XsXs", field.paddr, field.name, field.vaddr, field.comment)
		case .Quiet:
			cons.rz_cons_printf(
				core.cons,
				"0x%08llx 0x%08llx %s%s%s\n",
				field.vaddr,
				field.paddr,
				field.name,
				cstring("" if util.str_is_empty(field.comment) else "; "),
				text_or_empty(field.comment),
			)
		case:
			util.warn_if_reached()
		}
	}
	return true
}
