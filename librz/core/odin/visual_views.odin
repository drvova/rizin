// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The keys of the visual mode which select what it shows, and which open other views.
package rz_core

import "core:c"
import "core:c/libc"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"

@(private)
press_next_mode :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	rz_core_visual_toggle_decompiler_disasm(core, false, true)
	if press.visual.print_mode == .Debug && core.print.cur_enabled {
		rotate_stack_format(core, 1)
	} else {
		rotate_print_mode(core, 1)
	}
}

@(private)
press_previous_mode :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if press.visual.print_mode == .Debug && core.print.cur_enabled {
		rotate_stack_format(core, -1)
	} else {
		rotate_print_mode(core, -1)
	}
}

@(private)
press_next_format :: proc "contextless" (press: ^Key_Press) {
	rotate_print_format(press.core, 1)
}

// Selects the next part of the screen, or the previous format if there is only one without a cursor.
@(private)
press_next_part :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	p := core.print
	rz_core_visual_toggle_decompiler_disasm(core, false, true)
	switch {
	case bool(press.visual.split_view):
		p.cur = 0
		core.curtab = 0
		core.seltab = core.seltab + 1 if core.seltab < 1 else 0
	case !p.cur_enabled:
		rotate_print_format(core, -1)
	case press.visual.print_mode == .Debug:
		core.curtab = 0
		p.cur = 0
		core.seltab = core.seltab + 1 if core.seltab < DEBUG_VIEW_CODE else 0
	case:
		core.curtab = 0
		core.seltab = 0
		if config.rz_config_get_i(core.config, "diff.from") == 0 && config.rz_config_get_i(core.config, "diff.to") == 0 {
			p.col = 2 if p.col == 1 else 1
		}
	}
}

@(private)
press_split_view :: proc "contextless" (press: ^Key_Press) {
	visual := press.visual
	if visual.split_address == max(u64) {
		visual.split_address = press.core.offset
	}
	visual.split_view = !visual.split_view
	enable_visual_cursor(press.core, visual.split_view)
}

@(private)
press_columns :: proc "contextless" (press: ^Key_Press) {
	config.rz_config_toggle(press.core.config, "scr.dumpcols")
}

@(private)
press_color :: proc "contextless" (press: ^Key_Press) {
	visual := press.visual
	visual.color = visual.color + 1 if visual.color < 3 else 0
	config.rz_config_set_i(press.core.config, "scr.color", u64(visual.color))
}

@(private)
press_theme :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if config.rz_config_get_b(core.config, "scr.randpal") {
		cons.rz_cons_pal_random(core.cons)
	} else {
		rz_core_theme_nextpal(core, .Next)
	}
}

@(private)
press_code_bits :: proc "contextless" (press: ^Key_Press) {
	rotate_code_bits(press.core)
}

@(private)
press_emulation :: proc "contextless" (press: ^Key_Press) {
	rotate_emulation(press.core)
}

@(private)
press_decompiler :: proc "contextless" (press: ^Key_Press) {
	if press.visual.print_mode == .Disassembly {
		rz_core_visual_toggle_decompiler_disasm(press.core, false, false)
	}
}

@(private)
press_hints :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_toggle_hints(press.core)
	refresh_visual_mode(press.core)
}

// Changes the column of the comments in the disassembly and the width of the hexdump.
@(private)
press_width :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	is_wider := press.key == ']'
	mode := press.visual.print_mode
	is_in_code := core.seltab == DEBUG_VIEW_CODE
	if core.print.cur_enabled && (mode == .Disassembly || mode == .Debug && is_in_code) {
		column := c.int(config.rz_config_get_i(core.config, "asm.cmt.col"))
		if is_wider || column > 2 {
			config.rz_config_set_i(core.config, "asm.cmt.col", u64(column + 2 if is_wider else column - 2))
		}
	}
	if !is_disassembly_mode(mode) || mode == .Debug && !is_in_code {
		columns := c.int(config.rz_config_get_i(core.config, "hex.cols"))
		if is_wider || columns > 1 {
			config.rz_config_set_i(core.config, "hex.cols", u64(columns + 1 if is_wider else columns - 1))
		}
	}
}

@(private)
press_tab :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	cons.rz_cons_gotoxy(core.cons, 0, 0)
	cons.rz_cons_strcat(core.cons, "[tnp:=+-] " if press.visual.tabs != nil else "[t] ")
	cons.rz_cons_flush(core.cons)
	key := cons.rz_cons_readchar(core.cons)
	switch key {
	case '1' ..= '9':
		select_visual_tab(core, key - '1')
	case 'h', 'k', 'p':
		select_previous_visual_tab(core)
	case '\t', 'l', 'j', 'n':
		select_next_visual_tab(core)
	case '=':
		ask_visual_tab_name(core)
	case '-':
		close_visual_tab(core)
	case ':':
		if tab := open_visual_tab(core); tab != nil {
			tab.name[0] = ':'
			cons.rz_cons_fgets(core.cons, &tab.name[1], len(tab.name) - 1, 0, nil)
		}
	case '+', 't', 'a':
		open_visual_tab(core)
	}
}

@(private)
press_close_tab :: proc "contextless" (press: ^Key_Press) {
	close_visual_tab(press.core)
}

@(private)
press_panels :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_panels_root(press.core, press.visual.panels_root)
}

@(private)
press_config :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_config(press.core)
}

@(private)
press_colors :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_colors(press.core)
}

@(private)
press_analysis :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_analysis(press.core, nil)
}

@(private)
press_hud :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_hudstuff(press.core)
}

@(private)
press_help :: proc "contextless" (press: ^Key_Press) {
	if show_visual_help(press.core) == '?' {
		rz_core_visual_hud(press.core)
	}
}

// Defines functions, data and so on with the next keys, as often as the number which was typed.
@(private)
press_define :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	was_mouse_enabled := suspend_mouse(core)
	rz_core_visual_showcursor(core, 1)
	count := take_typed_number(&press.visual.util)
	rz_core_visual_define(core, press.next_keys, count - 1)
	rz_core_visual_showcursor(core, 0)
	resume_mouse(core, was_mouse_enabled)
}

@(private)
press_graph :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function == nil {
		cons.rz_cons_message(core.cons, "Not in a function. Type 'df' to define it here")
		return
	}
	if function.bbs.v.len == 0 {
		cons.rz_cons_message(core.cons, "No basic blocks in this function. You may want to use 'afb+'.")
		return
	}
	color := config.rz_config_get_i(core.config, "scr.color")
	reset_visual_cursor(core.print)
	libc.fprintf(libc.stderr, "\rRendering graph...")
	rz_core_visual_graph(core, nil, nil, 1)
	config.rz_config_set_i(core.config, "scr.color", color)
}
