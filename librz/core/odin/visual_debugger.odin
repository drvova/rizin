// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The keys of the visual mode which control the debugged program.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private)
press_set_pc :: proc "contextless" (press: ^Key_Press) {
	rz_core_reg_set_by_role_or_name(press.core, "PC", visual_address(press.core))
}

// Without a cursor, the key makes a fixed block larger.
@(private)
press_set_pc_or_enlarge_block :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if core.print.cur_enabled {
		press_set_pc(press)
	} else if !press.visual.auto_block_size {
		rz_core_block_size(core, core.blocksize + u32(press.columns))
	}
}

@(private)
press_breakpoint :: proc "contextless" (press: ^Key_Press) {
	rz_core_debug_breakpoint_toggle(press.core, visual_address(press.core))
}

@(private)
press_step_in :: proc "contextless" (press: ^Key_Press) {
	if command := config.rz_config_get(press.core.config, "key.s"); !util.str_is_empty(command) {
		rz_core_cmd0(press.core, command)
	} else {
		rz_core_debug_single_step_in(press.core)
	}
}

@(private)
press_step_over :: proc "contextless" (press: ^Key_Press) {
	if command := config.rz_config_get(press.core.config, "key.S"); !util.str_is_empty(command) {
		rz_core_cmd0(press.core, command)
	} else {
		rz_core_debug_single_step_over(press.core)
	}
}

@(private = "file", rodata)
FUNCTION_KEY_OPTIONS := [?]cstring {
	"key.f1",
	"key.f2",
	"key.f3",
	"key.f4",
	"key.f5",
	"key.f6",
	"key.f7",
	"key.f8",
	"key.f9",
	"key.f10",
	"key.f11",
	"key.f12",
}

@(private = "file")
run_function_key :: proc "contextless" (core: ^Core, key: c.int) {
	switch key {
	case cons.KEY_F1:
		show_visual_help(core)
	case cons.KEY_F2:
		rz_core_debug_breakpoint_toggle(core, core.offset)
	case cons.KEY_F4:
		if core.print.cur_enabled {
			rz_core_debug_continue_until(core, core.offset)
			core.print.cur_enabled = false
		}
	case cons.KEY_F7:
		rz_core_debug_single_step_in(core)
	case cons.KEY_F8:
		rz_core_debug_single_step_over(core)
	case cons.KEY_F9:
		rz_core_debug_continue(core)
	}
}

// Runs the command which is configured for a function key, or its default, at the cursor. Returns
// the key which is handled next: the result of the command, or the key itself.
@(private)
handle_function_key :: proc "contextless" (core: ^Core, key: c.int) -> c.int {
	if key < cons.KEY_F1 || key > cons.KEY_F12 {
		return key
	}
	offset := core.offset
	is_at_cursor := core.print.ocur == -1
	if is_at_cursor {
		rz_core_seek(core, offset + u64(core.print.cur), false)
	}
	defer if is_at_cursor {
		rz_core_seek(core, offset, false)
	}
	command := config.rz_config_get(core.config, FUNCTION_KEY_OPTIONS[key - cons.KEY_F1])
	if !util.str_is_empty(command) {
		return rz_core_cmd0(core, command)
	}
	run_function_key(core, key)
	return key
}
