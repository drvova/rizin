// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The list of references to an address or function, or from it, with a preview of the selected one.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import util "rz:util/odin"

// How many references are listed
@(private = "file")
LIST_SIZE :: 10

// Visual.print_format: what the preview shows. It is empty for the rest up to the last one.
@(private = "file")
PREVIEW_CODE :: 0
@(private = "file")
PREVIEW_CODE_BEFORE :: 1
@(private = "file")
PREVIEW_HEXDUMP :: 2
@(private = "file")
PREVIEW_STRINGS :: 3
@(private = "file")
PREVIEW_LAST :: 6

@(private = "file")
References_View :: struct {
	core:          ^Core,
	addr:          u64,
	// Whether the references to the address are listed and not those from it
	is_incoming:   bool,
	of_function:   bool,
	// Of ^arch.Xref, or nil
	references:    ^util.List,
	// Index of the first listed one, which is selected
	first:         c.int,
	selected_addr: u64,
	is_finished:   bool,
	has_followed:  bool,
}

@(private = "file")
collect_references :: proc "contextless" (view: ^References_View) {
	util.rz_list_free(view.references)
	view.references = nil
	analysis := view.core.analysis
	function: ^arch.Analysis_Function
	if view.of_function {
		function = arch.rz_analysis_get_fcn_in(analysis, view.addr, arch.FCN_TYPE_NULL)
		if function == nil {
			return
		}
	}
	switch {
	case view.is_incoming:
		view.references = arch.rz_analysis_xrefs_get_to(analysis, view.addr)
	case view.of_function:
		view.references = arch.rz_analysis_function_get_xrefs_from(function)
	case:
		view.references = arch.rz_analysis_xrefs_get_from(analysis, view.addr)
	}
}

// The address on the other side of the reference
@(private = "file")
other_end :: proc "contextless" (view: ^References_View, reference: ^arch.Xref) -> (other, own: u64) {
	if view.is_incoming {
		return reference.from, reference.to
	}
	return reference.to, reference.from
}

@(private = "file")
print_title :: proc "contextless" (view: ^References_View) {
	core := view.core
	cons.rz_cons_clear00(core.cons)
	cons.rz_cons_gotoxy(core.cons, 1, 1)
	cons.rz_cons_printf(
		core.cons,
		"[%s%srefs]> 0x%0*llx # (TAB/jk/q/?) ",
		cstring("fcn." if view.of_function else "addr."),
		cstring("x" if view.is_incoming else ""),
		c.int(16 if core.dbg.bits & debug.BITS_64 != 0 else 8),
		view.addr,
	)
}

@(private = "file")
print_reference :: proc "contextless" (view: ^References_View, reference: ^arch.Xref, index, columns: c.int) {
	core := view.core
	other, own := other_end(view, reference)
	name := rz_core_addr_get_name_delta(core, other)
	defer util.free(rawptr(name))
	cons.rz_cons_printf(
		core.cons,
		" %d [%d] 0x%08llx 0x%08llx %s %sref (%.*s)",
		index,
		index - view.first,
		own,
		other,
		arch.rz_analysis_xrefs_type_tostring(reference.type),
		cstring("x" if view.is_incoming else ""),
		max(columns - 45, 0),
		name if name != nil else cstring("unk"),
	)
	if comment := arch.rz_meta_get_string(core.analysis, .Comment, other); comment != nil {
		cons.rz_cons_printf(core.cons, " ; %s", util.rz_str_trim_head_ro(comment))
	}
	cons.rz_cons_newline(core.cons)
}

@(private = "file")
disassemble_own_end :: proc "contextless" (core: ^Core, addr: u64) -> cstring {
	hold := config.rz_config_hold_new(core.config)
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(hold, cstring("asm.flags.limit"), cstring(nil))
	config.rz_config_set_i(core.config, "asm.flags.limit", 1)
	return rz_core_print_cons_disassembly(core, addr, 4, 0)
}

@(private = "file")
describe_other_end :: proc "contextless" (core: ^Core, addr: u64, rows: c.int) -> cstring {
	switch visual_of(core).print_format {
	case PREVIEW_CODE:
		return rz_core_print_cons_disassembly(core, addr, u32(rows), 0)
	case PREVIEW_CODE_BEFORE:
		return rz_core_print_cons_disassembly(core, addr - 32, u32(rows), 0)
	case PREVIEW_HEXDUMP:
		return cstring(
			rz_core_print_hexdump_or_hexdiff_str(core, .Standard, addr, c.int(core.blocksize), false),
		)
	case PREVIEW_STRINGS:
		return cstring(rz_core_print_disasm_strings(core, .Inst, 0, nil))
	}
	return nil
}

// The code at both ends of the reference.
@(private = "file")
make_preview :: proc "contextless" (view: ^References_View, reference: ^arch.Xref, columns, rows: c.int) -> cstring {
	core := view.core
	other, own := other_end(view, reference)
	own_code := disassemble_own_end(core, own)
	defer util.free(rawptr(own_code))
	is_utf8 := bool(config.rz_config_get_b(core.config, "scr.utf8"))
	line := util.rz_str_repeat("─" if is_utf8 else "-", u16(columns - 5))
	defer util.free(line)
	other_text := describe_other_end(core, other, max(rows - 4, 0))
	defer util.free(rawptr(other_text))
	return cstring(
		util.rz_str_newf(
			"%s%s%s\n%s",
			text_or_empty(own_code),
			cstring(">" if is_utf8 else "; "),
			cstring(line),
			text_or_empty(other_text),
		),
	)
}

// Prints the first references which are listed. Returns their number and the selected one.
@(private = "file")
print_list :: proc "contextless" (
	view: ^References_View,
	columns, rows: c.int,
) -> (
	count: c.int,
	selected: ^arch.Xref,
) {
	console := view.core.cons
	view.first = min(view.first, c.int(view.references.length) - 1)
	index: c.int
	node := view.references.head
	for reference in next_list_value(&node, ^arch.Xref) {
		defer index += 1
		if index < view.first {
			continue
		}
		if count == LIST_SIZE {
			cons.rz_cons_strcat(console, "...")
			break
		}
		if selected == nil {
			selected = reference
			view.selected_addr, _ = other_end(view, reference)
		}
		print_reference(view, reference, index, columns)
		count += 1
		if count >= rows {
			cons.rz_cons_strcat(console, "...")
			break
		}
	}
	return
}

@(private = "file")
print_preview :: proc "contextless" (view: ^References_View, preview: cstring, columns, rows: c.int) {
	console := view.core.cons
	// Highlight the address, unless the user highlights something else
	highlight := util.rz_str_dup(console.highlight)
	defer util.free(rawptr(highlight))
	if util.str_is_empty(cstring(highlight)) {
		addr: [17]u8
		util.snprintf(&addr[0], len(addr), "%llx", view.selected_addr)
		cons.rz_cons_highlight(console, cstring(&addr[0]))
	}
	if cropped := util.rz_str_ansi_crop(preview, 0, 0, u32(columns), u32(rows)); cropped != nil {
		cons.rz_cons_strcat(console, cstring(cropped))
		util.free(cropped)
	}
	cons.rz_cons_flush(console)
	cons.rz_cons_highlight(console, cstring(highlight))
}

@(private = "file")
print_references :: proc "contextless" (view: ^References_View) {
	core := view.core
	view.selected_addr = max(u64)
	if view.references == nil || view.references.length == 0 {
		cons.rz_cons_printf(core.cons, "\n\n(no %srefs)\n", cstring("x" if view.is_incoming else ""))
		return
	}
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	shows_bytes := config.rz_config_get_b(core.config, "asm.bytes")
	config.rz_config_set_b(core.config, "asm.bytes", false)
	defer config.rz_config_set_b(core.config, "asm.bytes", shows_bytes)

	state: Command_Output
	if rz_cmd_state_output_init(&state, .Standard, core) {
		rz_core_flag_describe(core, core.offset, false, &state)
		rz_cmd_state_output_fini(&state)
	}
	list_rows := rows - 4
	count, selected := print_list(view, columns, list_rows)
	preview := make_preview(view, selected, columns, list_rows)
	defer util.free(rawptr(preview))
	if count < list_rows {
		cons.rz_cons_newline(core.cons)
	}
	for _ in count ..< LIST_SIZE - 1 {
		cons.rz_cons_newline(core.cons)
	}
	print_preview(view, preview, columns, list_rows - 9)
}

@(private = "file")
show_help :: proc "contextless" (core: ^Core) {
	cons.rz_cons_clear00(core.cons)
	cons.rz_cons_strcat(
		core.cons,
		"Usage: Visual Xrefs\n" +
		" jk  - select next or previous item (use arrows)\n" +
		" JK  - step 10 rows\n" +
		" pP  - rotate between various print modes\n" +
		" :   - run rizin command\n" +
		" /   - highlight given word\n" +
		" ?   - show this help message\n" +
		" <>  - '<' for xrefs and '>' for refs\n" +
		" TAB - toggle between address and function references\n" +
		" xX  - switch to refs or xrefs\n" +
		" q   - quit this view\n" +
		" \\n  - seek to this xref",
	)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_any_key(core.cons, nil)
}

@(private = "file")
follow_reference :: proc "contextless" (view: ^References_View, index: c.int) {
	view.is_finished = true
	if view.references == nil {
		return
	}
	reference := (^arch.Xref)(util.rz_list_get_n(view.references, u32(index)))
	if reference == nil {
		return
	}
	core := view.core
	if core.print.cur_enabled {
		core.print.cur = 0
	}
	target, _ := other_end(view, reference)
	rz_core_seek_and_save(core, target, true)
	view.has_followed = true
}

@(private = "file")
rotate_preview :: proc "contextless" (core: ^Core, step: c.int) {
	rz_core_visual_toggle_decompiler_disasm(core, false, true)
	visual := visual_of(core)
	visual.print_format += step
	if visual.print_format > PREVIEW_LAST {
		visual.print_format = 0
	} else if visual.print_format < 0 {
		visual.print_format = PREVIEW_LAST
	}
}

@(private = "file")
handle_key :: proc "contextless" (view: ^References_View, key: c.int) {
	core := view.core
	switch key {
	case ':':
		rz_core_visual_prompt_input(core)
	case '?':
		show_help(core)
	case '\t':
		view.of_function = !view.of_function
		rz_core_visual_toggle_decompiler_disasm(core, false, true)
	case 'p':
		rotate_preview(core, 1)
	case 'P':
		rotate_preview(core, -1)
	case '/':
		rz_core_prompt_highlight(core)
	case 'x', '<', 'X', '>':
		view.is_incoming = key == 'x' || key == '<'
		view.of_function = !view.of_function
	case ';':
		if view.selected_addr != max(u64) {
			ask_comment(core, view.selected_addr, "\nEnter comment for reference:\n")
		}
	case 'g', '.':
		view.first = 0
	case 'G':
		view.first = 9999
	case 'j':
		view.first += 1
	case 'k':
		view.first = max(view.first - 1, 0)
	case 'J':
		view.first += 10
	case 'K':
		view.first = max(view.first - 10, 0)
	case ' ', '\n', '\r', 'l':
		follow_reference(view, view.first)
	case '0' ..= '9':
		follow_reference(view, key - '0')
	case 'q', 'Q', 'h':
		view.is_finished = true
	}
}

// Lets the user select a reference to the cursor or from it, or of the function there, and seeks to
// the other end. Returns whether that happened.
rz_core_visual_xrefs :: proc "contextless" (core: ^Core, is_incoming, of_function: c.bool) -> c.int {
	view := References_View {
		core        = core,
		addr        = visual_address(core),
		is_incoming = bool(is_incoming),
		of_function = bool(of_function),
	}
	defer util.rz_list_free(view.references)
	for !view.is_finished {
		collect_references(&view)
		print_title(&view)
		print_references(&view)
		cons.rz_cons_flush(core.cons)
		enable_mouse_wheel(core)
		key := cons.rz_cons_readchar(core.cons)
		if key == -1 {
			break
		}
		handle_key(&view, cons.rz_cons_arrow_to_hjkl(core.cons, key))
	}
	return c.int(view.has_followed)
}

@(private)
press_references_to :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_xrefs(press.core, true, false)
}

@(private)
press_references_from :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_xrefs(press.core, false, false)
}
