// SPDX-FileCopyrightText: 2009-2021 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Prints dumps and disassembly in several columns of the screen.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import util "rz:util/odin"

// Bytes of the stack which are shown
@(private = "file")
STACK_SIZE :: 128

@(private = "file")
create_canvas :: proc "contextless" (core: ^Core, columns, rows: c.int) -> ^cons.Canvas {
	canvas := cons.rz_cons_canvas_new(columns, rows, core.cons)
	if canvas == nil {
		util.rz_log(
			#procedure,
			#file,
			#line,
			.Error,
			nil,
			"core: cannot create a canvas of %d columns and %d rows\n",
			columns,
			rows,
		)
		return nil
	}
	canvas.color = c.int(config.rz_config_get_i(core.config, "scr.color"))
	return canvas
}

// The width of the screen and the number of rows: the argument, or all but the last two of the screen
@(private = "file")
screen_size :: proc "contextless" (core: ^Core, argc: c.int, argv: [^]cstring) -> (columns, rows: c.int) {
	height: c.int
	columns = cons.rz_cons_get_size(core.cons, &height)
	rows = clamped_argument(core, argc, argv, 1, 0)
	if rows <= 0 {
		rows = max(height - 2, 1)
	}
	return
}

@(private = "file")
line_count :: proc "contextless" (text: cstring) -> c.int {
	lines := util.rz_str_split_duplist_n(text, "\n", 0, false)
	defer util.rz_list_free(lines)
	return c.int(list_length(lines))
}

rz_print_columns_disassembly_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	width, rows := screen_size(core, argc, argv)
	column_width := c.int(f64(c.int(config.rz_config_get_i(core.config, "hex.cols"))) * 2.5)
	if column_width < 1 {
		column_width = 16
	}
	columns := width / column_width
	hold := config.rz_config_hold_new(core.config)
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(hold, cstring("asm.offset"), cstring("asm.bytes"), cstring(nil))
	if config.rz_config_get_i(core.config, "asm.minicols") != 0 {
		config.rz_config_set_b(core.config, "asm.offset", false)
	}
	config.rz_config_set_b(core.config, "asm.bytes", false)
	canvas := create_canvas(core, width, rows)
	if canvas == nil {
		return .Error
	}
	defer cons.rz_cons_canvas_free(canvas)
	previous := core.offset
	first_op: c.int
	// The commands of the columns forget an interrupt at their end.
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for column in 0 ..< columns {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		cons.rz_cons_canvas_gotoxy(canvas, column * (width / columns), 0)
		command := util.rz_str_newf("pdq %d @i:%d", rows, first_op)
		defer util.free(rawptr(command))
		text := rz_core_cmd_str(core, cstring(command))
		defer util.free(rawptr(text))
		if text != nil {
			// The next column starts with the instructions which did not fit
			if lines := line_count(text); lines > rows {
				first_op -= lines - rows - 1
			}
			cons.rz_cons_canvas_write(canvas, text)
		}
		first_op += rows
	}
	rz_core_seek(core, previous, true)
	cons.rz_cons_canvas_print(core.cons, canvas)
	cons.rz_cons_newline(core.cons)
	return .Ok
}

@(private = "file")
print_stack_references :: proc "contextless" (core: ^Core, addr: u64) {
	state: Command_Output
	rz_cmd_state_output_init(&state, .Standard, core)
	defer rz_cmd_state_output_fini(&state)
	word_size := int(arch.rz_analysis_get_address_bits(core.analysis)) / 8
	print_word_references(core, addr, STACK_SIZE, &state, word_size, nil)
	rz_cmd_state_output_print(&state, core.cons)
}

@(private = "file")
print_stack :: proc "contextless" (core: ^Core) {
	addr := rz_core_reg_getv_by_role_or_name(core, "SP")
	if config.rz_config_get_b(core.config, "dbg.slow") {
		print_stack_references(core, addr)
	} else if config.rz_config_get_b(core.config, "stack.bytes") {
		text := rz_core_print_hexdump_or_hexdiff_str(core, .Standard, addr, STACK_SIZE, false)
		if print_owned_text(core, text) != .Ok {
			util.rz_log(#procedure, #file, #line, .Error, nil, "fail to print hexdump at 0x%llx\n", addr)
		}
	} else if arch.rz_asm_is_bits(core.rasm, 64) {
		rz_core_print_dump(core, .Standard, addr, 8, STACK_SIZE, .Hexadecimal)
	} else if arch.rz_asm_is_bits(core.rasm, 32) {
		rz_core_print_dump(core, .Standard, addr, 4, STACK_SIZE, .Hexadecimal)
	}
}

@(private = "file")
print_registers :: proc "contextless" (core: ^Core) {
	rz_debug_regs_args_handler(core, 0, nil, .Standard)
	print_text(core, "\nbacktrace:\n")
	state: Command_Output
	rz_cmd_state_output_init(&state, .Standard, core)
	defer rz_cmd_state_output_fini(&state)
	rz_cmd_debug_display_bt_handler(core, 0, nil, &state)
	rz_cmd_state_output_print(&state, core.cons)
}

// The registers and the backtrace next to the stack and the disassembly
rz_print_columns_debug_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	if !config.rz_config_get_b(core.config, "cfg.debug") {
		report_error("Command works only in debug mode\n")
		return .Error
	}
	width, rows := screen_size(core, argc, argv)
	canvas := create_canvas(core, width, rows)
	if canvas == nil {
		return .Error
	}
	defer cons.rz_cons_canvas_free(canvas)
	hold := config.rz_config_hold_new(core.config)
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(hold, cstring("asm.offset"), cstring("asm.bytes"), cstring(nil))
	if config.rz_config_get_i(core.config, "asm.minicols") != 0 {
		config.rz_config_set_b(core.config, "asm.offset", false)
	}
	config.rz_config_set_b(core.config, "asm.bytes", false)
	previous := core.offset
	previous_size := core.blocksize
	rz_core_block_size(core, u32(rows * 32))

	cons.rz_cons_canvas_gotoxy(canvas, 0, 0)
	cons.rz_cons_push(core.cons)
	print_registers(core)
	cons.rz_cons_canvas_write(canvas, cstring(cons.rz_cons_get_buffer(core.cons)))
	cons.rz_cons_pop(core.cons)

	cons.rz_cons_canvas_gotoxy(canvas, max(width / 3, 28), 0)
	cons.rz_cons_push(core.cons)
	print_stack(core)
	state: Command_Output
	rz_cmd_state_output_init(&state, .Standard, core)
	print_disassembly(core, c.int(core.blocksize), 0, &state, false)
	rz_cmd_state_output_fini(&state)
	cons.rz_cons_canvas_write(canvas, cstring(cons.rz_cons_get_buffer(core.cons)))
	cons.rz_cons_pop(core.cons)

	rz_core_block_size(core, previous_size)
	rz_core_seek(core, previous, true)
	cons.rz_cons_canvas_print(core.cons, canvas)
	cons.rz_cons_newline(core.cons)
	return .Ok
}

// The number of the first lines which do not contain data
@(private = "file")
header_lines :: proc "contextless" (text: cstring, limit: int) -> (count: int) {
	lines := util.rz_str_split_duplist_n(text, "\n", 0, false)
	defer util.rz_list_free(lines)
	node := lines.head if lines != nil else nil
	index := 0
	for line in next_list_value(&node, ^u8) {
		if index >= limit {
			break
		}
		if line^ == ' ' {
			count += 1
		}
		index += 1
	}
	return
}

// Shows the output of a hexdump command in columns. A header takes one more row.
@(private = "file")
print_hexdump_columns :: proc "contextless" (
	core: ^Core,
	argc: c.int,
	argv: [^]cstring,
	command: cstring,
	bytes_per_cell := 1,
	has_header := false,
) -> Command_Status {
	width, rows := screen_size(core, argc, argv)
	cells := c.int(config.rz_config_get_i(core.config, "hex.cols"))
	cells = min(cells if cells >= 1 else 16, HEXDUMP_COLUMNS_MAX)
	columns := c.int(f64(width) / (f64(cells * 5) * 0.9))
	hold := config.rz_config_hold_new(core.config)
	defer config.rz_config_hold_restore_and_free(hold)
	config.rz_config_hold_var(hold, cstring("hex.cols"), cstring(nil))
	config.rz_config_set_i(core.config, "hex.cols", u64(cells))
	canvas_rows := min(rows, max(c.int) - 1) + 1 if has_header else rows
	canvas := create_canvas(core, width, canvas_rows)
	if canvas == nil {
		return .Error
	}
	defer cons.rz_cons_canvas_free(canvas)
	addr := core.offset
	size := i64(cells) * i64(rows) * i64(bytes_per_cell)
	// The commands of the columns forget an interrupt at their end.
	util.rz_interrupt_break_push(core.intr, nil, nil)
	defer util.rz_interrupt_break_pop(core.intr)
	for column in 0 ..< columns {
		if util.rz_interrupt_is_breaked(core.intr) {
			break
		}
		cons.rz_cons_canvas_gotoxy(canvas, column * (width / columns), 0)
		line := util.rz_str_newf("%s %lld @ %llu", command, size, addr)
		defer util.free(rawptr(line))
		text := rz_core_cmd_str(core, cstring(line))
		defer util.free(rawptr(text))
		if text != nil {
			// The next column starts with the data which did not fit
			addr -= u64(header_lines(text, int(canvas_rows)) * int(cells))
			cons.rz_cons_canvas_write(canvas, text)
		}
		addr += u64(size)
	}
	cons.rz_cons_canvas_print(core.cons, canvas)
	cons.rz_cons_newline(core.cons)
	return .Ok
}

rz_print_columns_hex_annotated_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_hexdump_columns(core, argc, argv, "pxa", has_header = true)
}

rz_print_columns_hex_op_colored_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_hexdump_columns(core, argc, argv, "pxAl", bytes_per_cell = 12)
}

rz_print_columns_hex_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_hexdump_columns(core, argc, argv, "px", has_header = true)
}

rz_print_columns_hex_words_handler :: proc "c" (core: ^Core, argc: c.int, argv: [^]cstring) -> Command_Status {
	return print_hexdump_columns(core, argc, argv, "pxw")
}
