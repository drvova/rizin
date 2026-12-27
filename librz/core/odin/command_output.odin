// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The output of commands which RzCmd collects and prints, see Command_Output.
package rz_core

import "base:intrinsics"
import "core:c"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
is_json :: #force_inline proc "contextless" (mode: Output_Mode) -> bool {
	return mode == .Json || mode == .Long_Json
}

// How the default colors of a table recognize a column by its name
@(private = "file")
Column_Rule :: struct {
	name:      cstring,
	is_prefix: bool,
	color:     proc "contextless" (palette: ^cons.Printable_Palette) -> cstring,
}

@(private = "file")
flag_color :: proc "contextless" (palette: ^cons.Printable_Palette) -> cstring {
	return palette.flag
}

@(private = "file")
name_color :: proc "contextless" (palette: ^cons.Printable_Palette) -> cstring {
	return palette.fname
}

@(private = "file")
meta_color :: proc "contextless" (palette: ^cons.Printable_Palette) -> cstring {
	return palette.meta
}

@(private = "file")
comment_color :: proc "contextless" (palette: ^cons.Printable_Palette) -> cstring {
	return palette.comment
}

@(private = "file")
offset_color :: proc "contextless" (palette: ^cons.Printable_Palette) -> cstring {
	return palette.offset
}

@(rodata, private = "file")
COLUMN_RULES := [?]Column_Rule {
	{"perm", true, flag_color},
	{"flag", true, flag_color},
	{"name", true, name_color},
	{"type", true, meta_color},
	{"meta", true, meta_color},
	{"fd", false, meta_color},
	{"comment", true, comment_color},
	{"vaddr", false, offset_color},
	{"paddr", false, offset_color},
	{"va", false, offset_color},
	{"pa", false, offset_color},
	{"va_end", false, offset_color},
	{"pa_end", false, offset_color},
	{"addr", false, offset_color},
	{"offset", false, offset_color},
}

// Empty values and those of dashes
@(private = "file")
is_missing_value :: proc "contextless" (value: cstring) -> bool {
	for char in transmute([]u8)string(value) {
		if char != '-' {
			return false
		}
	}
	return true
}

@(private = "file")
table_cell_color :: proc "c" (
	value: cstring,
	column: cstring,
	_: c.size_t,
	type: util.Table_Column_Type,
	user: rawptr,
) -> cstring {
	current := (^Core)(user).cons.current
	if current.color_mode == c.int(cons.Color_Mode.Disabled) {
		return nil
	}
	palette := &current.pal
	if is_missing_value(value) {
		return palette.invalid
	}
	if column != nil {
		for rule in COLUMN_RULES {
			if rule.name == column || rule.is_prefix && util.rz_str_startswith(column, rule.name) {
				return rule.color(palette)
			}
		}
	}
	switch type {
	case .String:
		return palette.label
	case .Number:
		return palette.num
	case .Bool:
		return palette.cjmp
	}
	return nil
}

// Initializes the member for the mode. The core is optional and gives a table its style.
@(export)
rz_cmd_state_output_init :: proc "c" (state: ^Command_Output, mode: Output_Mode, core: ^Core) -> c.bool {
	if !util.precondition(state != nil) {
		return false
	}
	state.mode = mode
	#partial switch mode {
	case .Table:
		state.d.t = util.rz_table_new()
		if state.d.t == nil {
			return false
		}
		if core != nil && core.cons != nil && core.cons.current != nil {
			if core.cons.use_utf8_curvy {
				util.rz_table_set_char_mode(state.d.t, .UTF8_Curvy)
			} else if core.cons.use_utf8 {
				util.rz_table_set_char_mode(state.d.t, .UTF8)
			}
			if core.cons.current.color_mode != c.int(cons.Color_Mode.Disabled) {
				util.rz_table_set_color_selector(state.d.t, table_cell_color, core)
			}
		}
		return true
	case .Str_Buf:
		state.d.sbuf = util.rz_strbuf_new("")
		return state.d.sbuf != nil
	case .Json, .Long_Json:
		state.d.pj = util.pj_new()
		return state.d.pj != nil
	}
	state.d = {}
	return true
}

// Releases the member for the mode, but not the state itself.
@(export)
rz_cmd_state_output_fini :: proc "c" (state: ^Command_Output) {
	if !util.precondition(state != nil) {
		return
	}
	#partial switch state.mode {
	case .Json, .Long_Json:
		util.pj_free(state.d.pj)
	case .Table:
		util.rz_table_free(state.d.t)
	case .Str_Buf:
		util.rz_strbuf_free(state.d.sbuf)
	case:
		return
	}
	state.d = {}
}

@(export)
rz_cmd_state_output_free :: proc "c" (state: ^Command_Output) {
	if !util.precondition(state != nil) {
		return
	}
	rz_cmd_state_output_fini(state)
	util.free(state)
}

// Prints the collected JSON or table. The other modes were printed by the command.
@(export)
rz_cmd_state_output_print :: proc "c" (state: ^Command_Output, console: ^cons.Cons) {
	if !util.precondition(state != nil && console != nil) {
		return
	}
	#partial switch state.mode {
	case .Json, .Long_Json:
		cons.rz_cons_println(console, cstring(util.pj_string(state.d.pj)))
	case .Table:
		text := util.rz_table_tostring(state.d.t)
		defer util.free(text)
		cons.rz_cons_printf(console, "%s", cstring(text))
	}
}

// Commands call this before the elements of a list, and rz_cmd_state_output_array_end() after
// them. Only JSON marks them.
@(export)
rz_cmd_state_output_array_start :: proc "c" (state: ^Command_Output) {
	if util.precondition(state != nil) && is_json(state.mode) && util.precondition(state.d.pj != nil) {
		util.pj_a(state.d.pj)
	}
}

@(export)
rz_cmd_state_output_array_end :: proc "c" (state: ^Command_Output) {
	if util.precondition(state != nil) && is_json(state.mode) && util.precondition(state.d.pj != nil) {
		util.pj_end(state.d.pj)
	}
}

// Sets the columns of a table: the format has the type of each one, see rz_table_set_columnsf(),
// the arguments are the names.
@(export)
rz_cmd_state_output_set_columnsf :: proc "c" (state: ^Command_Output, format: cstring, #c_vararg names: ..any) {
	if !util.precondition(state != nil) || state.mode != .Table || !util.precondition(state.d.t != nil) {
		return
	}
	arguments: c.va_list
	intrinsics.c_va_start(&arguments, names)
	defer intrinsics.c_va_end(&arguments)
	util.rz_table_set_vcolumnsf(state.d.t, format, util.va_list_argument(&arguments))
}

@(export)
rz_cmd_state_output_set_color_selector :: proc "c" (
	state: ^Command_Output,
	selector: util.Table_Color_Selector,
	user: rawptr,
) {
	if util.precondition(state != nil) && state.mode == .Table && util.precondition(state.d.t != nil) {
		util.rz_table_set_color_selector(state.d.t, selector, user)
	}
}
