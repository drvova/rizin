// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Commands which ask the user (%i). The result is in core.num.value.
package rz_core

import "core:c"
import "core:c/libc"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
MAX_INPUT_SIZE :: 1024

@(private = "file")
check_interactive :: proc "contextless" (core: ^Core) -> bool {
	if !cons.rz_cons_is_interactive(core.cons) {
		report_error("core: Not running in interactive mode\n")
		return false
	}
	return true
}

@(private = "file")
read_line :: proc "contextless" (core: ^Core, prompt: cstring, input: ^[MAX_INPUT_SIZE]u8) -> bool {
	if !check_interactive(core) {
		return false
	}
	cons.rz_cons_flush(core.cons)
	cons.rz_line_set_prompt(core.cons.line, prompt)
	cons.rz_cons_fgets(core.cons, raw_data(input), len(input), 0, nil)
	input[len(input) - 1] = 0
	return true
}

// Asks for a text and highlights it on the screen.
@(export)
rz_core_prompt_highlight :: proc "c" (core: ^Core) {
	input: [MAX_INPUT_SIZE]u8
	if read_line(core, "highlight: ", &input) {
		cons.rz_cons_highlight(core.cons, cstring(raw_data(&input)))
	}
}

@(private = "file")
ask_text :: proc "contextless" (core: ^Core, question: cstring, print_answer: bool) -> Command_Status {
	input: [MAX_INPUT_SIZE]u8
	prompt: [MAX_INPUT_SIZE]u8 = ---
	libc.snprintf(raw_data(&prompt), len(prompt) - 1, "%s: ", question)
	if !read_line(core, cstring(raw_data(&prompt)), &input) {
		return .Error
	}
	answer := cstring(raw_data(&input))
	rz_core_yank_set_str(core, FOREIGN_ADDRESS, answer)
	core.num.value = util.rz_num_math_ut64(core.num, answer)
	cons.rz_cons_set_raw(core.cons, false)
	if print_answer {
		cons.rz_cons_printf(core.cons, "%s\n", answer)
	}
	return .Ok
}

@(export)
rz_input_prompt_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return ask_text(core, argv[1], false)
}

@(export)
rz_input_prompt_echo_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return ask_text(core, argv[1], true)
}

@(private = "file")
ask_yes_or_no :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	is_yes_default: bool,
) -> Command_Status {
	if !check_interactive(core) {
		return .Wrong_Args
	}
	question := argv[1] if argc > 1 else ""
	choices: cstring = "Y/n" if is_yes_default else "y/N"
	default := c.int('y' if is_yes_default else 'n')
	core.num.value = u64(cons.rz_cons_yesno(core.cons, default, "%s? (%s) ", question, choices))
	cons.rz_cons_set_raw(core.cons, false)
	return .Ok
}

@(export)
rz_input_yesno_no_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return ask_yes_or_no(core, argc, argv, false)
}

@(export)
rz_input_yesno_yes_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return ask_yes_or_no(core, argc, argv, true)
}

@(export)
rz_input_any_key_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !check_interactive(core) {
		return .Wrong_Args
	}
	cons.rz_cons_any_key(core.cons, nil)
	cons.rz_cons_set_raw(core.cons, false)
	return .Ok
}

// Selects a file in the directory.
@(export)
rz_input_yank_hud_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !check_interactive(core) {
		return .Wrong_Args
	}
	core.num.value = u64(rz_core_yank_hud_path(core, argv[1], 0))
	cons.rz_cons_set_raw(core.cons, false)
	return .Ok
}

@(export)
rz_input_msg_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !check_interactive(core) {
		return .Wrong_Args
	}
	cons.rz_cons_message(core.cons, argv[1])
	cons.rz_cons_set_raw(core.cons, false)
	return .Ok
}

// The last value becomes 0 if the condition is true, like the status of a program.
@(export)
rz_input_conditional_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !check_interactive(core) {
		return .Wrong_Args
	}
	is_true := util.rz_num_conditional(core.num, argv[1]) != 0
	core.num.value = u64(!is_true)
	cons.rz_cons_printf(core.cons, "%s\n", util.rz_str_bool(c.int(is_true)))
	cons.rz_cons_set_raw(core.cons, false)
	return .Ok
}
