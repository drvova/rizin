// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The cursor of the visual mode, and searches which move it.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// core.seltab in the debugger: the part of the screen in which the cursor is
@(private)
DEBUG_VIEW_STACK :: 0
@(private)
DEBUG_VIEW_REGISTERS :: 1
@(private)
DEBUG_VIEW_CODE :: 2

@(private)
enable_visual_cursor :: proc "contextless" (core: ^Core, is_enabled: c.bool) {
	p := core.print
	flags := p.flags
	// The flag of the old state
	if p.cur_enabled {
		flags += {.Cursor}
	} else {
		flags -= {.Cursor}
	}
	p.cur_enabled = is_enabled
	if p.cur == -1 {
		p.cur = 0
	}
	util.rz_print_set_flags(p, flags)
	p.col = 1 if is_enabled else 0
}

@(private)
reset_visual_cursor :: proc "contextless" (p: ^util.Print) {
	p.cur = 0
	p.ocur = -1
}

// The first selected byte behind the current offset, and the number of them.
@(private)
visual_selection :: proc "contextless" (p: ^util.Print) -> (first, count: c.int) {
	if p.ocur == -1 {
		return p.cur, 1
	}
	return min(p.cur, p.ocur), abs(p.cur - p.ocur) + 1
}

// The address of the cursor, or the current one without a cursor.
@(private)
visual_address :: proc "contextless" (core: ^Core) -> u64 {
	return core.offset + u64(core.print.cur) if core.print.cur_enabled else core.offset
}

@(private = "file")
start_or_clear_selection :: proc "contextless" (p: ^util.Print, is_selecting: bool) {
	if !is_selecting {
		p.ocur = -1
	} else if p.ocur == -1 {
		p.ocur = p.cur
	}
}

@(private)
move_cursor_in_row :: proc "contextless" (core: ^Core, step: c.int, is_selecting: bool) {
	if content_mode(visual_of(core)) != .Debug || core.seltab != DEBUG_VIEW_REGISTERS {
		start_or_clear_selection(core.print, is_selecting)
	}
	core.print.cur += step
}

@(private = "file")
move_cursor_over_next_op :: proc "contextless" (core: ^Core) {
	op := rz_core_analysis_op(core, core.offset + u64(core.print.cur), arch.OP_MASK_BASIC)
	if op == nil {
		core.print.cur += 4
		return
	}
	core.print.cur += op.size
	arch.rz_analysis_op_free(op)
}

@(private = "file")
move_cursor_over_previous_op :: proc "contextless" (core: ^Core) {
	addr := core.offset + u64(core.print.cur)
	previous: u64
	if rz_core_prevop_addr(core, addr, 1, &previous) {
		core.print.cur -= c.int(addr - previous)
	} else {
		core.print.cur -= 4
	}
}

// Moves the cursor by a row in the views without row offsets. Returns false in the others.
@(private = "file")
move_cursor_in_fixed_rows :: proc "contextless" (core: ^Core, direction: c.int) -> bool {
	visual := visual_of(core)
	p := core.print
	mode := content_mode(visual)
	if mode == .Disassembly {
		move_cursor_over_op(core, direction)
		return true
	}
	columns := c.int(config.rz_config_get_i(core.config, "hex.cols"))
	if config.rz_config_get(core.config, "cmd.visual") == "prc" {
		p.cur += direction * (columns if direction > 0 else max(columns, 0))
		return true
	}
	if columns < 1 {
		columns = 16
	}
	if visual.split_view {
		if core.seltab == 0 {
			visual.split_address += u64(direction * columns)
		} else {
			core.offset += u64(direction * columns)
		}
		return true
	}
	if mode != .Debug {
		return false
	}
	switch core.seltab {
	case DEBUG_VIEW_STACK:
		delta := config.rz_config_get_i(core.config, "stack.delta")
		config.rz_config_set_i(core.config, "stack.delta", delta - u64(direction * columns))
	case DEBUG_VIEW_REGISTERS:
		registers := core.dbg.regcols
		p.cur += direction * (registers if registers > 0 else 3 if direction > 0 else 4)
	case:
		move_cursor_over_op(core, direction)
	}
	return true
}

@(private = "file")
move_cursor_over_op :: proc "contextless" (core: ^Core, direction: c.int) {
	if direction > 0 {
		move_cursor_over_next_op(core)
	} else {
		move_cursor_over_previous_op(core)
	}
}

@(private = "file")
has_row_offsets :: #force_inline proc "contextless" (core: ^Core) -> bool {
	return core.print.row_offsets != nil && content_mode(visual_of(core)) != .Hexdump
}

// Moves the cursor to the same place of the next row, or to the end of a shorter instruction there.
@(private)
move_cursor_down :: proc "contextless" (core: ^Core, is_selecting: bool) {
	p := core.print
	start_or_clear_selection(p, is_selecting)
	if move_cursor_in_fixed_rows(core, 1) {
		return
	}
	if !has_row_offsets(core) {
		p.cur += max(1, p.cols)
		return
	}
	row := util.rz_print_row_at_off(p, u32(p.cur))
	start := util.rz_print_rowoff(p, row)
	next := util.rz_print_rowoff(p, row + 1) if start != max(u32) else max(u32)
	if next == max(u32) {
		p.cur += 1
		return
	}
	if next > core.blocksize {
		// The row is behind the block: move on, so that the screen scrolls
		p.cur += 32
		return
	}
	size: c.int = 1
	if next + 32 < core.blocksize {
		op: arch.Asm_Op
		size = max(arch.rz_asm_disassemble(core.rasm, &op, core.block[next:], 32), 1)
		arch.rz_asm_op_fini(&op)
	}
	p.cur = c.int(next) + min(p.cur - c.int(start), size - 1)
}

// Moves the cursor to the same place of the previous row.
@(private)
move_cursor_up :: proc "contextless" (core: ^Core, is_selecting: bool) {
	p := core.print
	start_or_clear_selection(p, is_selecting)
	if move_cursor_in_fixed_rows(core, -1) {
		return
	}
	if !has_row_offsets(core) {
		p.cur -= p.cols
		return
	}
	row := util.rz_print_row_at_off(p, u32(p.cur))
	start := util.rz_print_rowoff(p, row)
	if start == max(u32) {
		p.cur -= 1
		return
	}
	column := p.cur - c.int(start)
	previous := util.rz_print_rowoff(p, row - 1) if row > 0 else max(u32)
	size := c.int(start - previous)
	if previous == max(u32) {
		// There is no row above: scroll
		previous = 0
		size = 1
		addr := rz_core_prevop_addr_heuristic(core, core.offset + u64(start))
		if addr <= core.offset {
			rz_core_seek(core, addr, true)
			op: arch.Asm_Op
			size = disassemble_at(core, &op, addr)
			arch.rz_asm_op_fini(&op)
		}
	}
	if u64(previous + u32(min(column, size - 1))) != u64(p.cur) {
		p.cur = c.int(previous) + column
	} else if p.cur > 0 {
		p.cur -= 1
	}
}

// Seeks if the cursor has left the screen. Returns whether the screen must be printed again
// before the user sees it.
@(private)
keep_cursor_visible :: proc "contextless" (core: ^Core) -> bool {
	p := core.print
	if !p.cur_enabled {
		return false
	}
	is_incomplete := false
	last_row := (core.cons.rows - 3) * p.cols
	if p.screen_bounds > 1 {
		is_incomplete = scroll_to_cursor(core)
	} else if p.cur >= last_row {
		rz_core_seek(core, core.offset + u64(p.cols), true)
		shift_cursor(p, -p.cols)
	}
	if p.cur < 0 {
		size := p.cols
		if is_disassembly_mode(visual_of(core).print_mode) {
			size = max(rz_core_visual_prevopsz(core, core.offset + u64(p.cur)), 1)
		}
		rz_core_seek_delta(core, i64(-size), false)
		shift_cursor(p, size)
	}
	return is_incomplete
}

@(private = "file")
shift_cursor :: proc "contextless" (p: ^util.Print, delta: c.int) {
	p.cur += delta
	if p.ocur != -1 {
		p.ocur += delta
	}
}

@(private = "file")
scroll_to_cursor :: proc "contextless" (core: ^Core) -> bool {
	p := core.print
	addr := core.offset + u64(p.cur)
	is_start_visible := core.offset < p.screen_bounds
	is_visible := addr < p.screen_bounds
	is_close := addr < p.screen_bounds + 32
	if !is_visible && (!is_close || p.cur == 0) {
		rz_core_seek_delta(core, i64(p.cur), false)
		reset_visual_cursor(p)
		return false
	}
	if is_visible && is_start_visible {
		return false
	}
	op: arch.Asm_Op
	size := max(disassemble_at(core, &op, core.offset), 1)
	arch.rz_asm_op_fini(&op)
	rz_core_seek_delta(core, i64(size), false)
	p.cur = max(p.cur - size, 0)
	if p.ocur != -1 {
		p.ocur = max(p.ocur - size, 0)
	}
	return is_start_visible
}

@(private)
press_toggle_cursor :: proc "contextless" (press: ^Key_Press) {
	enable_visual_cursor(press.core, !press.core.print.cur_enabled)
}

@(private)
press_move_cursor_to :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if core.print.cur_enabled {
		position: [128]u8
		ask_in_visual_mode(core, "cursor at:", position[:])
		core.print.cur = c.int(evaluate(core, cstring(&position[0])))
	}
}

@(private = "file")
select_byte :: proc "contextless" (core: ^Core, position: c.int) {
	core.print.cur = position
	core.print.ocur = -1
	rz_core_visual_showcursor(core, 1)
}

@(private = "file")
is_cursor_in_block :: proc "contextless" (core: ^Core) -> bool {
	return core.print.cur >= 0 && u32(core.print.cur) < core.blocksize
}

@(private = "file")
index_of_byte :: proc "contextless" (data: []u8, wanted: u8) -> (index: int, is_found: bool) {
	for value, i in data {
		if value == wanted {
			return i, true
		}
	}
	return
}

// Moves the cursor from a bracket to the next opposite one, and from another byte to the next equal
// one. Behind the end of the block the search continues at its start.
@(private = "file")
move_to_pair :: proc "contextless" (core: ^Core) {
	if !is_cursor_in_block(core) {
		return
	}
	block := core.block[:core.blocksize]
	cursor := int(core.print.cur)
	wanted := block[cursor]
	is_closing := false
	switch wanted {
	case '{':
		wanted = '}'
	case '[':
		wanted = ']'
	case '(':
		wanted = ')'
	case '<':
		wanted = '>'
	case '}':
		wanted, is_closing = '{', true
	case ']':
		wanted, is_closing = '[', true
	case ')':
		wanted, is_closing = '(', true
	case '>':
		wanted, is_closing = '<', true
	}
	if is_closing {
		#reverse for value, i in block[:cursor + 1] {
			if value == wanted {
				select_byte(core, c.int(i))
				return
			}
		}
		return
	}
	if index, is_found := index_of_byte(block[cursor + 1:], wanted); is_found {
		select_byte(core, c.int(cursor + 1 + index))
	} else if index, is_found = index_of_byte(block[:cursor + 1], wanted); is_found {
		select_byte(core, c.int(index))
	}
}

// Without a cursor, the size of the block changes: it is either that of the screen or fixed.
@(private)
press_pair_or_block_mode :: proc "contextless" (press: ^Key_Press) {
	core, visual := press.core, press.visual
	if core.print.cur_enabled {
		move_to_pair(core)
		return
	}
	visual.auto_block_size = !visual.auto_block_size
	if visual.auto_block_size {
		visual.block_size = c.int(core.blocksize)
	} else {
		rz_core_block_size(core, u32(visual.block_size))
	}
	cons.rz_cons_clear(core.cons)
}

@(private)
press_next_word :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	start := core.print.cur + 1 if core.print.cur_enabled else 1
	for i := start; i < c.int(core.blocksize); i += 1 {
		switch core.block[i] {
		case ' ', '.', '\t', '\n':
			if core.print.cur_enabled {
				select_byte(core, i + 1)
			} else {
				rz_core_seek_and_save(core, core.offset + u64(i) + 1, true)
			}
			return
		}
	}
}

@(private = "file")
is_word_separator :: proc "contextless" (value: u8) -> bool {
	switch value {
	case ' ', '.', ',', '\t', '\n':
		return true
	}
	return false
}

@(private)
press_previous_word :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if !core.print.cur_enabled || !is_cursor_in_block(core) {
		return
	}
	i := core.print.cur
	for i > 1 {
		if is_word_separator(core.block[i]) {
			i -= 1
		} else if is_word_separator(core.block[i - 1]) {
			i -= 2
		} else {
			break
		}
	}
	for ; i >= 0; i -= 1 {
		if is_word_separator(core.block[i]) {
			select_byte(core, i + 1)
			return
		}
	}
}

// Parses the bytes to search: hexpairs, a text in quotes, or a text which is not hexadecimal.
@(private = "file")
parse_pattern :: proc "contextless" (text: cstring, pattern: []u8) -> c.int {
	source := ([^]u8)(text)
	if source[0] == '"' {
		util.rz_str_ncpy(raw_data(pattern), cstring(source[1:]), c.size_t(len(pattern)))
		length := len(cstring(raw_data(pattern)))
		if length > 1 && pattern[length - 1] == '"' {
			length -= 1
		}
		return c.int(length)
	}
	if length := util.rz_hex_str2bin(source, raw_data(pattern)); length >= 1 {
		return length
	}
	util.rz_str_ncpy(raw_data(pattern), text, c.size_t(len(pattern)))
	return c.int(len(cstring(raw_data(pattern))))
}

// Asks for bytes and selects the next ones in the block.
@(private = "file")
search_in_block :: proc "contextless" (core: ^Core) {
	text: [128]u8
	cons.rz_line_set_prompt(core.cons.line, "search byte/string in block: ")
	cons.rz_cons_fgets(core.cons, &text[0], len(text), 0, nil)
	pattern: [len(text) * 2 + 1]u8
	length := parse_pattern(cstring(&text[0]), pattern[:])
	p := core.print
	start := max(p.cur, 0)
	found := util.rz_mem_mem(core.block[start:], c.int(core.blocksize) - start, &pattern[0], length)
	if found == nil {
		report_error("core: Cannot find bytes.\n")
		cons.rz_cons_any_key(core.cons, nil)
		cons.rz_cons_clear00(core.cons)
		return
	}
	p.cur = c.int(uintptr(found) - uintptr(core.block))
	p.ocur = p.cur + length - 1 if length > 1 else -1
	rz_core_visual_showcursor(core, 1)
	cons.rz_cons_printf(core.cons, "Found in offset 0x%08llx + %d\n", core.offset, p.cur)
	cons.rz_cons_any_key(core.cons, nil)
}

// Searches with a cursor. Without one it highlights a text, or makes a fixed block smaller.
@(private)
press_search :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	was_mouse_enabled := suspend_mouse(core)
	defer resume_mouse(core, was_mouse_enabled)
	switch {
	case bool(core.print.cur_enabled):
		search_in_block(core)
	case bool(press.visual.auto_block_size):
		rz_core_prompt_highlight(core)
	case:
		rz_core_block_size(core, core.blocksize - u32(press.columns))
	}
}

@(private)
press_copy :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	first, count := visual_selection(core.print)
	rz_core_yank(core, core.offset + u64(first), u64(count))
}

@(private)
press_paste :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if core.yank_buf != nil {
		rz_core_yank_paste(core, core.offset + u64(core.print.cur), 0)
		return
	}
	cons.rz_cons_strcat(core.cons, "Cannot paste, clipboard is empty.\n")
	cons.rz_cons_flush(core.cons)
	cons.rz_cons_any_key(core.cons, nil)
	cons.rz_cons_clear00(core.cons)
}

// Writes the selection to a file. Without a cursor it seeks to the next block.
@(private)
press_dump_or_next_block :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	p := core.print
	if !p.cur_enabled {
		rz_core_seek_and_save(core, core.offset + u64(core.blocksize), false)
		return
	}
	if p.ocur == -1 {
		report_error("core: No range selected. Use HJKL.\n")
		cons.rz_cons_any_key(core.cons, nil)
		return
	}
	path: [128]u8
	ask_in_visual_mode(core, "dump to file: ", path[:])
	if path[0] != 0 {
		first, count := visual_selection(p)
		rz_core_dump(core, cstring(&path[0]), core.offset + u64(first), u64(count), 0)
	}
}

// Writes a file to the cursor, or as much of it as fits into the selection. Without a cursor it
// seeks to the previous block.
@(private)
press_load_or_previous_block :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	p := core.print
	if !p.cur_enabled {
		rz_core_seek_and_save(core, core.offset - u64(core.blocksize), false)
		return
	}
	path: [128]u8
	ask_in_visual_mode(core, "load from file: ", path[:])
	if path[0] == 0 {
		return
	}
	size: c.size_t
	data := util.rz_file_slurp(cstring(&path[0]), &size)
	if data == nil {
		return
	}
	defer util.free(data)
	first, count := visual_selection(p)
	if p.ocur != -1 {
		size = min(size, c.size_t(count))
	}
	io.rz_io_write_at(core.io, core.offset + u64(first), data, size)
}
