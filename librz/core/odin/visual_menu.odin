// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// What the menus of the visual mode share: keys, prompts and lists with a selected entry.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private)
MENU_COLOR_RESET :: "\x1b[0m"
@(private)
MENU_COLOR_INVERT :: "\x1b[7m"
@(private)
MENU_COLOR_RED :: "\x1b[31m"
@(private)
MENU_COLOR_GREEN :: "\x1b[32m"
@(private)
MENU_COLOR_YELLOW :: "\x1b[33m"
@(private)
MENU_COLOR_BLUE :: "\x1b[34m"

@(private)
KEY_CTRL_D :: 4
@(private)
KEY_BACKSPACE :: 127

// The menus of flags and comments select this for their preview as text. It is none of the modes: the visual mode
// takes it modulo their number.
@(private)
MENU_TEXT_PREVIEW :: Visual_Mode(5)

@(private)
is_end_of_input :: #force_inline proc "contextless" (key: c.int) -> bool {
	return key == -1 || key == KEY_CTRL_D
}

// Reads a key, h, j, k or l for the arrows. It is not ok at the end of the input.
@(private)
read_menu_key :: proc "contextless" (core: ^Core) -> (key: c.int, ok: bool) {
	key = cons.rz_cons_readchar(core.cons)
	if is_end_of_input(key) {
		return key, false
	}
	return cons.rz_cons_arrow_to_hjkl(core.cons, key), true
}

// Takes the next key from the text, or reads one if it is empty.
@(private)
next_menu_key :: proc "contextless" (core: ^Core, keys: ^string) -> c.int {
	if len(keys) == 0 {
		return cons.rz_cons_readchar(core.cons)
	}
	key := c.int(keys[0])
	keys^ = keys[1:]
	return key
}

// Returns the length of the line, or a negative number and an empty line if the user cancels it.
@(private)
read_menu_line :: proc "contextless" (core: ^Core, prompt: cstring, buffer: []u8) -> c.int {
	cons.rz_line_set_prompt(core.cons.line, prompt)
	return cons.rz_cons_fgets(core.cons, raw_data(buffer), c.int(len(buffer)), 0, nil)
}

@(private)
begin_menu_prompt :: proc "contextless" (core: ^Core) {
	cons.rz_cons_show_cursor(core.cons, 1)
	cons.rz_cons_set_raw(core.cons, false)
}

@(private)
end_menu_prompt :: proc "contextless" (core: ^Core) {
	cons.rz_cons_set_raw(core.cons, true)
	cons.rz_cons_show_cursor(core.cons, 0)
}

@(private)
Menu_Command_Log :: enum c.int {
	Unlogged,
	Logged,
}

// Asks for a command, runs it and waits for a key.
@(private)
run_menu_command :: proc "contextless" (core: ^Core, log: Menu_Command_Log) {
	command: [1024]u8
	begin_menu_prompt(core)
	if read_menu_line(core, ":> ", command[:]) < 0 {
		command[0] = 0
	}
	rz_core_cmd(core, cstring(raw_data(&command)), c.int(log))
	end_menu_prompt(core)
	if command[0] != 0 {
		cons.rz_cons_any_key(core.cons, nil)
	}
	cons.rz_cons_clear(core.cons)
}

@(private)
show_menu_help :: proc "contextless" (core: ^Core, text: cstring) {
	cons.rz_cons_clear00(core.cons)
	print_text(core, text)
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_any_key(core.cons, nil)
}

// Moves the selection with j, k, and by a page with J and K. The caller handles the end of the list.
@(private)
move_menu_selection :: proc "contextless" (selected: ^int, key: c.int, page: int) {
	switch key {
	case 'j':
		selected^ += 1
	case 'k':
		selected^ = max(selected^ - 1, 0)
	case 'J':
		selected^ += page
	case 'K':
		selected^ = max(selected^ - page, 0)
	}
}

// Whether a list which shows some lines before and after the selected entry has the entry with the index.
@(private)
is_menu_entry_shown :: proc "contextless" (index, selected, distance: int) -> bool {
	if index < selected - distance {
		return false
	}
	return index < selected + distance || (selected < distance && index < distance * 2)
}

// The disassembly of the instruction with colors. The caller frees it.
@(private)
colored_menu_instruction :: proc "contextless" (core: ^Core, asm_op: ^arch.Asm_Op, type: u32) -> ^util.String_Buffer {
	param := arch.rz_asm_get_parse_param(arch.rz_analysis_get_reg(core.analysis), type)
	defer arch.rz_asm_parse_param_free(param)
	return arch.rz_asm_colorize_asm_str(&asm_op.buf_asm, core.print, param, asm_op.asm_toks)
}

// The bytes of the instruction with colors. The caller frees them.
@(private)
colored_menu_bytes :: proc "contextless" (core: ^Core, asm_op: ^arch.Asm_Op) -> cstring {
	digits := arch.rz_asm_op_get_hex(asm_op)
	defer util.free(rawptr(digits))
	return cstring(util.rz_print_hexpair(core.print, digits, -1))
}
