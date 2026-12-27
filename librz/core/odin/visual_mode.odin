// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The main loop of the visual mode.
package rz_core

import "core:c"
import "core:sys/posix"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

@(private = "file")
KEY_CONTROL_D :: 4
@(private = "file")
KEY_ESCAPE :: 0x1b

@(private = "file")
REGISTERS :: "%== true `e cfg.debug`; %! dr=; %% ar="
// With the values which the registers point to
@(private = "file")
REGISTERS_WITH_REFERENCES :: "%== true `e cfg.debug`; %! drr; %% arr"

// Fits the options of the disassembly and hexdump to the width of the terminal.
@(private = "file")
fit_options :: proc "contextless" (core: ^Core, columns: c.int) {
	options := core.config
	if !config.rz_config_get_b(options, "scr.responsive") {
		return
	}
	width := f64(columns)
	config.rz_config_set_b(options, "asm.cmt.right", columns >= 110)
	config.rz_config_set_i(options, "hex.cols", u64(c.int(width / 5.2)) if columns < 68 else 16)
	config.rz_config_set_b(options, "asm.offset", columns >= 25)
	if columns > 80 {
		config.rz_config_set_i(options, "asm.lines.width", u64(columns - c.int(width / 1.2)))
		config.rz_config_set_i(options, "asm.cmt.col", u64(columns - c.int(width / 2.5)))
	} else {
		config.rz_config_set_i(options, "asm.lines.width", 7 if columns >= 70 else 1)
	}
	config.rz_config_set_b(options, "asm.bytes", columns >= 70)
}

// Runs cmd.cprompt in the column behind the hexdump. Its output is on the screen before that of the
// main command.
@(private = "file")
print_right_column :: proc "contextless" (core: ^Core, command: cstring, position: c.int) {
	old_seek := &visual_of(core).util.old_seek
	cons.rz_cons_clear(core.cons)
	cons.rz_cons_printf(core.cons, "[cmd.cprompt=%s]\n", command)
	if old_seek^ != max(u64) {
		rz_core_seek(core, old_seek^, true)
	}
	rz_core_cmd0(core, command)
	cons.rz_cons_column(core.cons, position)
	if core.print.cur_enabled && has_prefix(command, "p=") {
		// The cursor is in the bars: show what the selected one stands for
		old_seek^ = core.offset
		core.print.cur_enabled = false
		rz_core_seek(core, core.num.value, true)
	} else {
		old_seek^ = max(u64)
	}
}

// The commands which show two addresses in one screen.
@(private = "file")
split_view_command :: proc "contextless" (core: ^Core) -> cstring {
	visual := visual_of(core)
	rows := c.int(util.rz_num_get(core.num, "$r"))
	is_disassembly := visual.print_mode == .Disassembly
	command := "pd" if is_disassembly else stack_command(core)
	size := (rows - 2) / 2 if is_disassembly else rows * 16 / 2
	buffer := visual.util.debug_refresh[:]
	util.snprintf(
		raw_data(buffer),
		len(buffer),
		"%%0 ; %s %d @ 0x%llx ; echo ; %%1 ; %s %d @ 0x%llx",
		command,
		size,
		visual.split_address,
		command,
		size,
		core.offset,
	)
	return cstring(raw_data(buffer))
}

@(private = "file")
content_command :: proc "contextless" (core: ^Core) -> cstring {
	if command := config.rz_config_get(core.config, "cmd.visual"); !util.str_is_empty(command) {
		// A command of the user can print anything, so the bounds would mean nothing
		core.print.screen_bounds = 0
		return command
	}
	command := split_view_command(core) if visual_of(core).split_view else visual_print_command(core)
	// Lets the disassembly store the address behind the last line
	core.print.screen_bounds = 1
	return command
}

@(private = "file")
is_hex_digit :: proc "contextless" (character: u8) -> bool {
	switch character {
	case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		return true
	}
	return false
}

// The line with that index, or an empty one if there are not so many.
@(private = "file")
line_at :: proc "contextless" (text: string, index: c.int) -> string {
	rest := text
	for _ in 0 ..< index {
		end := index_of_character(rest, '\n')
		if end < 0 {
			return ""
		}
		rest = rest[end + 1:]
	}
	end := index_of_character(rest, '\n')
	return rest if end < 0 else rest[:end]
}

@(private = "file")
index_of_character :: proc "contextless" (text: string, character: u8) -> int {
	for i in 0 ..< len(text) {
		if text[i] == character {
			return i
		}
	}
	return -1
}

// The first address in the last line of the screen. It does not count behind a '@' or 'X', which start
// comments like "; CALL XREF from entry.fini0 @ 0x6b67".
@(private = "file")
find_bottom_address :: proc "contextless" (core: ^Core) -> (addr: u64, is_found: bool) {
	if core.cons.current.buffer == nil {
		return
	}
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	line := line_at(string(cstring(core.cons.current.buffer)), rows - 1)
	has_prefix := visual_of(core).print_mode != .Strings
	start := -1
	for i in 0 ..< len(line) {
		if line[i] == '@' || line[i] == 'X' {
			return
		}
		if !has_prefix && is_hex_digit(line[i]) {
			start = i
			break
		}
		if has_prefix && i + 2 < len(line) && line[i:i + 2] == "0x" && is_hex_digit(line[i + 2]) {
			start = i + 2
			break
		}
	}
	if start < 0 {
		return
	}
	end := start
	for end < len(line) && is_hex_digit(line[end]) {
		end += 1
	}
	text := util.rz_str_newf("0x%.*s", c.int(end - start), cstring(raw_data(line[start:])))
	defer util.free(rawptr(text))
	return util.rz_num_math_ut64(nil, cstring(text)), true
}

// How far the address is in its section, from 0 to 1, or -1 if it is in none.
@(private = "file")
position_in_section :: proc "contextless" (core: ^Core, addr: u64) -> f32 {
	sections := binary.rz_bin_object_get_sections(binary.rz_bin_cur_object(core.bin))
	if sections == nil {
		return -1
	}
	defer util.rz_pvector_free(sections)
	for section in pointers_of(sections, ^binary.Bin_Section) {
		start, size := section.vaddr, section.vsize
		if size == 0 && addr == start {
			return -1
		}
		if size != 0 && addr >= start && addr <= start + size - 1 {
			return f32(addr - start) / f32(size)
		}
	}
	return -1
}

@(private = "file")
print_percentage :: proc "contextless" (core: ^Core) {
	percentage := visual_of(core).percentage
	if !(percentage >= 0) {
		return
	}
	rows: c.int
	columns := cons.rz_cons_get_size(core.cons, &rows)
	text: [32]u8
	length := util.snprintf(&text[0], len(text), "%.1f%%", f64(percentage * 100))
	cons.rz_cons_gotoxy(core.cons, columns - length - 1, rows)
	cons.rz_cons_strcat(core.cons, cstring(&text[0]))
	cons.rz_cons_flush(core.cons)
}

// Prints the output of the command, or only its first columns.
@(private = "file")
print_content :: proc "contextless" (core: ^Core, command: cstring, shows_right_column: bool, columns: c.int) {
	if util.str_is_empty(command) {
		return
	}
	if !shows_right_column {
		rz_core_cmd0(core, command)
		return
	}
	output := rz_core_cmd_str(core, command)
	defer util.free(rawptr(output))
	cropped := util.rz_str_ansi_crop(output, 0, 0, u32(columns), max(u32))
	defer util.free(cropped)
	cons.rz_cons_strcat(core.cons, cstring(cropped))
}

// Prints the whole screen. If the cursor has left it, the output is dropped: the caller prints it
// again.
@(private)
refresh_visual_mode :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	p := core.print
	console := core.cons
	util.rz_print_set_cursor(p, c.int(p.cur_enabled), p.ocur, p.cur)
	console.blankline = 1

	terminal_columns := cons.rz_cons_get_size(console, nil)
	fit_options(core, terminal_columns)
	if !visual.auto_block_size {
		cons.rz_cons_clear(console)
	}
	cons.rz_cons_goto_origin_reset(console)
	cons.rz_cons_flush(console)

	hexdump_columns := c.int(config.rz_config_get_i(core.config, "hex.cols"))
	left_columns := 12 + 4 + hexdump_columns * 4
	is_cursor_enabled := p.cur_enabled
	right_command := config.rz_config_get(core.config, "cmd.cprompt")
	has_right_column := !util.str_is_empty(right_command)
	if has_right_column {
		console.blankline = 0
		if left_columns <= terminal_columns {
			print_right_column(core, right_command, left_columns + 1)
		}
		cons.rz_cons_gotoxy(console, 0, 0)
	}
	if command := config.rz_config_get(core.config, "cmd.vprompt"); !util.str_is_empty(command) {
		rz_core_cmd0(core, command)
	}
	print_visual_title(core)
	print_content(core, content_command(core), has_right_column, left_columns)
	p.cur_enabled = is_cursor_enabled

	if addr, is_found := find_bottom_address(core); is_found {
		visual.percentage = position_in_section(core, addr)
	}
	if p.vflush {
		cons.rz_cons_visual_flush(console)
	} else {
		cons.rz_cons_reset(console)
	}
	console.blankline = 1
	core.curtab = 0
	if config.rz_config_get_i(core.config, "scr.scrollbar") != 0 {
		rz_core_visual_scrollbar(core)
	}
	print_percentage(core)
}

@(private = "file")
refresh_now :: proc "c" (user: rawptr) {
	refresh_visual_mode((^Core)(user))
}

@(private = "file")
refresh_after_resize :: proc "c" (user: rawptr) {
	rz_core_task_enqueue_oneshot(&(^Core)(user).tasks, refresh_now, user)
}

// Shows the key in a box for a second if scr.feedback asks for it.
@(private = "file")
show_key :: proc "contextless" (core: ^Core, key: c.int) {
	if c.int(config.rz_config_get_i(core.config, "scr.feedback")) < 2 || !util.str_is_printable(u8(key)) {
		return
	}
	cons.rz_cons_gotoxy(core.cons, 1, 2)
	cons.rz_cons_printf(core.cons, ".---.\n| %c |\n'---'\n", c.int(u8(key)))
	cons.rz_cons_flush(core.cons)
	util.rz_sys_sleep(1)
}

@(private = "file")
drop_pending_input :: proc "contextless" () {
	posix.tcflush(posix.STDIN_FILENO, .TCIFLUSH)
}

// Drops keys which repeat faster than the screen is printed, so that the scrolling ends when the user
// releases the key.
@(private = "file")
drop_repeated_keys :: proc "contextless" (core: ^Core, key: c.int) {
	if key == '\t' || key == '\n' || key >= ' ' && key <= '~' {
		drop_pending_input()
		return
	}
	if key != KEY_ESCAPE {
		return
	}
	sequence: [2]u8
	length: c.int = 1
	sequence[0] = u8(cons.rz_cons_readchar(core.cons))
	if sequence[0] == '[' {
		sequence[1] = u8(cons.rz_cons_readchar(core.cons))
		length = 2
		if sequence[1] >= 'A' && sequence[1] <= 'D' {
			drop_pending_input()
			// Without this, scrolling slows down in some terminals after a while
			cons.rz_cons_set_raw(core.cons, false)
			cons.rz_cons_set_raw(core.cons, true)
		}
	}
	cons.rz_cons_readpush(core.cons, &sequence[0], length)
}

// Builds the command of the debugger from the options: the stack, the registers and the code.
@(private = "file")
update_debug_command :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	if visual.print_mode != .Debug {
		return
	}
	registers: cstring = REGISTERS_WITH_REFERENCES if config.rz_config_get_b(core.config, "dbg.slow") else REGISTERS
	stack_register := config.rz_config_get(core.config, "stack.reg")
	buffer := visual.util.debug_core[:]
	if command := config.rz_config_get(core.config, "cmd.stack"); !util.str_is_empty(command) {
		util.snprintf(
			raw_data(buffer),
			len(buffer),
			"%%0 ; f+ tmp ; sr %s @e: cfg.seek.silent=true ; %s ; %%1 ; %s ; %%1 ; " +
			"s tmp @e: cfg.seek.silent=true ; f- tmp ; pd $r",
			stack_register,
			command,
			registers,
		)
	} else {
		delta := c.int(config.rz_config_get_i(core.config, "stack.delta"))
		is_annotated := config.rz_config_get_b(core.config, "stack.anotated")
		util.snprintf(
			raw_data(buffer),
			len(buffer),
			"diq ; %%0 ; f+ tmp ; sr %s @e: cfg.seek.silent=true ; %s %d @ $$%c%d;" +
			"%%1 ; %s;" +
			"%%1 ; s tmp @e: cfg.seek.silent=true ; f- tmp ; afal ; pd $r",
			stack_register,
			"pxa" if is_annotated else stack_command(core),
			c.int(config.rz_config_get_i(core.config, "stack.size")),
			c.int('+' if delta < 0 else '-'),
			abs(delta),
			registers,
		)
	}
	visual_commands_single[.Debug] = cstring(raw_data(buffer))
}

@(private = "file")
prepare_screen :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	enable_mouse_wheel(core)
	// Not the old event with the new data
	core.cons.event_resize = nil
	core.cons.event_data = core
	core.cons.event_resize = refresh_after_resize
	flags := core.print.flags + {.Header}
	visual.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
	if visual.color != 0 {
		flags += {.Color}
	}
	visual.debug = c.int(config.rz_config_get_b(core.config, "cfg.debug"))
	util.rz_print_set_flags(core.print, flags)
	if addr := evaluate(core, config.rz_config_get(core.config, "scr.seek")); addr != 0 {
		rz_core_seek(core, addr, true)
	}
	if visual.debug != 0 {
		rz_core_reg_update_flags(core)
	}
}

// Prints the screen and handles a key. Returns false if the visual mode ends.
@(private = "file")
run_step :: proc "contextless" (core: ^Core) -> bool {
	update_visual_tab(core)
	is_incomplete := keep_cursor_visible(core)
	cons.rz_cons_show_cursor(core.cons, 0)
	cons.rz_cons_set_raw(core.cons, true)
	update_debug_command(core)
	prepare_screen(core)
	core.print.vflush = c.bool(!is_incomplete)
	refresh_visual_mode(core)
	if handle_insert_mode(core) || is_incomplete {
		return true
	}
	key := cons.rz_cons_readchar(core.cons)
	if core.cons.vtmode == .Complete {
		drop_repeated_keys(core, key)
	}
	if util.rz_interrupt_is_breaked(core.intr) {
		return false
	}
	show_key(core, key)
	if key == -1 || key == KEY_CONTROL_D {
		return false
	}
	keys := [2]u8{u8(key), 0}
	return keys[0] != 0 && handle_visual_key(core, cstring(&keys[0]))
}

@(private = "file")
leave_visual_mode :: proc "contextless" (core: ^Core) {
	visual := visual_of(core)
	console := core.cons
	cons.rz_cons_enable_mouse(console, false)
	if visual.color != 0 {
		cons.rz_cons_strcat(console, cons.ANSI_RESET)
	}
	config.rz_config_set_i(core.config, "scr.color", u64(visual.color))
	core.print.cur_enabled = false
	if visual.auto_block_size {
		rz_core_block_size(core, u32(visual.block_size))
	}
	cons.rz_cons_set_cup(console, false)
	cons.rz_cons_clear00(console)
	core.vmode = false
	cons.rz_cons_show_cursor(console, 1)
}

// Runs the visual mode until the user leaves it. Before it reads keys, it handles those of input.
@(export)
rz_core_visual :: proc "c" (core: ^Core, input: cstring) -> c.int {
	visual := visual_of(core)
	visual.split_address = max(u64)
	rows: c.int
	if cons.rz_cons_get_size(core.cons, &rows) < 1 || rows < 1 {
		report_error("core: Cannot create Visual context. Use scr.fix_{columns|rows}\n")
		return 0
	}
	visual.block_size = c.int(core.blocksize)

	core.vmode = false
	for keys := ([^]u8)(input); keys[0] != 0; {
		if !handle_visual_key(core, cstring(keys)) {
			return 0
		}
		// 'd' takes a second key
		keys = keys[2:] if keys[0] == 'd' && keys[1] != 0 else keys[1:]
	}
	core.vmode = true

	console := core.cons
	// The visual mode can run in the prompt of the graph or the panels, which follow resizes again afterwards
	resize_handler, resize_data := console.event_resize, console.event_data
	tee_file := console.teefile
	console.teefile = ""
	for run_step(core) {}
	console.teefile = tee_file
	leave_visual_mode(core)
	console.event_resize = nil
	console.event_data = resize_data
	console.event_resize = resize_handler
	return 0
}
