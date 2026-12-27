// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// Moves the visual mode to other addresses.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import binary "rz:bin/odin"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"
import io "rz:io/odin"
import util "rz:util/odin"

// How far J goes in the disassembly
@(private = "file")
DISASSEMBLY_PAGE_SIZE :: 48

@(private = "file")
UPWARD_ARROW :: ".----.\n| /\\ |\n'----'\n"
@(private = "file")
DOWNWARD_ARROW :: ".----.\n| \\/ |\n'----'\n"

@(private = "file")
animate_seek :: proc "contextless" (core: ^Core, addr: u64) {
	if c.int(config.rz_config_get_i(core.config, "scr.feedback")) < 1 || core.offset == addr {
		return
	}
	cons.rz_cons_gotoxy(core.cons, 1, 2)
	cons.rz_cons_strcat(core.cons, DOWNWARD_ARROW if addr > core.offset else UPWARD_ARROW)
	cons.rz_cons_flush(core.cons)
	util.rz_sys_usleep(90000)
}

// Seeks and shows the direction if that did not work.
@(private = "file")
seek_with_animation :: proc "contextless" (core: ^Core, addr: u64) {
	rz_core_seek_and_save(core, addr, true)
	animate_seek(core, addr)
}

// Goes back to a position which rz_core_visual_seek_animation_undo() has left.
rz_core_visual_seek_animation_redo :: proc "contextless" (core: ^Core) {
	if rz_core_seek_redo(core) {
		animate_seek(core, core.offset)
	}
}

// Goes back to the previous position of the seek history.
rz_core_visual_seek_animation_undo :: proc "contextless" (core: ^Core) {
	if rz_core_seek_undo(core) {
		animate_seek(core, core.offset)
	}
}

@(private)
press_undo_seek :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_seek_animation_undo(press.core)
}

@(private)
press_redo_seek :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_seek_animation_redo(press.core)
}

// Follows the jump or call which the disassembly has marked with the key, with the cursor if the
// target is near.
rz_core_visual_jump :: proc "contextless" (core: ^Core, key: u8) {
	text := [2]u8{key, 0}
	target := rz_core_get_asmqjmps(core, cstring(&text[0]))
	if target == max(u64) {
		return
	}
	distance := c.int(abs(i64(target) - i64(core.offset)))
	if core.print.cur_enabled && distance < 100 {
		core.print.cur = distance
	} else {
		seek_with_animation(core, target)
		core.print.cur = 0
	}
	rz_core_block_read(core)
}

@(private = "file")
is_direct_branch :: proc "contextless" (op: ^arch.Analysis_Op) -> bool {
	switch op.type {
	case arch.OP_TYPE_JMP, arch.OP_TYPE_CJMP, arch.OP_TYPE_CALL, arch.OP_TYPE_CCALL:
		return true
	}
	return false
}

@(private = "file")
follow_branch :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	p := core.print
	op := rz_core_analysis_op(core, core.offset + u64(p.cur), arch.OP_MASK_BASIC)
	defer arch.rz_analysis_op_free(op)
	if op == nil || !is_direct_branch(op) {
		return
	}
	if p.cur_enabled && op.jump >= core.offset && op.jump < p.screen_bounds {
		p.cur = c.int(abs(i64(op.jump) - i64(press.offset)))
		return
	}
	seek_with_animation(core, op.jump)
	if p.cur_enabled {
		p.cur = 0
	}
}

@(private)
press_follow_branch :: proc "contextless" (press: ^Key_Press) {
	if uses_mouse_wheel(press.core) {
		cons.rz_cons_enable_mouse(press.core.cons, true)
	}
	follow_branch(press)
	for _ in 1 ..< press.wheel_speed {
		follow_branch(press)
	}
}

// Seeks to the start of the current map or of the last one.
@(private)
seek_to_map_start :: proc "contextless" (core: ^Core) {
	if core.io.va == 0 {
		rz_core_seek_and_save(core, 0, true)
		return
	}
	file_map := io.rz_io_map_get(core.io, core.offset)
	if maps := pointers_of(io.rz_io_maps(core.io), ^io.Map); file_map == nil && len(maps) > 0 {
		file_map = maps[len(maps) - 1]
	}
	if file_map != nil {
		rz_core_seek_and_save(core, file_map.interval.addr, true)
	}
}

// Shows the end of the current map or of the first one.
@(private)
seek_to_map_end :: proc "contextless" (core: ^Core) {
	file_map := io.rz_io_map_get(core.io, core.offset)
	if maps := pointers_of(io.rz_io_maps(core.io), ^io.Map); file_map == nil && len(maps) > 0 {
		file_map = maps[0]
	}
	get_size := core.print.consbind.get_size
	if file_map == nil || get_size == nil {
		return
	}
	rows: c.int
	get_size(core.cons, &rows)
	shown := u64(rows - 2) * config.rz_config_get_i(core.config, "hex.cols")
	rz_core_seek_and_save(core, file_map.interval.addr + file_map.interval.size - shown, true)
}

@(private)
press_go_to_map_end :: proc "contextless" (press: ^Key_Press) {
	seek_to_map_end(press.core)
}

@(private)
press_go_to_address :: proc "contextless" (press: ^Key_Press) {
	rz_core_visual_showcursor(press.core, 1)
	rz_core_visual_offset(press.core)
	rz_core_visual_showcursor(press.core, 0)
}

// The start of the function, or of the map without one
@(private)
press_go_to_function_or_map :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function != nil {
		rz_core_seek_and_save(core, function.addr, false)
	} else {
		seek_to_map_start(core)
	}
}

@(private)
press_go_to_function :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	function := arch.rz_analysis_get_fcn_in(core.analysis, core.offset, arch.FCN_TYPE_NULL)
	if function != nil {
		rz_core_seek_and_save(core, function.addr, true)
	}
}

// The address of entry0, or else of the first bytes of the binary which are known.
@(private = "file")
find_entry :: proc "contextless" (core: ^Core, pc: u64) -> u64 {
	if entry := util.rz_num_get(core.num, "entry0"); entry != 0 && entry != max(u64) {
		return entry
	}
	if object := binary.rz_bin_cur_object(core.bin); object != nil {
		if section := binary.rz_bin_get_section_at(object, pc, core.io.va != 0); section != nil {
			return section.vaddr
		}
	}
	if maps := pointers_of(io.rz_io_maps(core.io), ^io.Map); len(maps) > 0 {
		return maps[len(maps) - 1].interval.addr
	}
	return config.rz_config_get_i(core.config, "bin.baddr")
}

// Seeks to the cursor, or without it to the program counter or the entry point.
@(private)
press_go_to_pc :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if core.print.cur_enabled {
		config.rz_config_set_i(core.config, "stack.delta", 0)
		rz_core_seek_and_save(core, core.offset + u64(core.print.cur), true)
		core.print.cur = 0
		return
	}
	pc := debug.rz_debug_reg_get(core.dbg, "PC")
	if pc != 0 && pc != max(u64) {
		rz_core_seek_and_save(core, pc, true)
		rz_core_analysis_set_reg(core, "PC", pc)
		return
	}
	if entry := find_entry(core, pc); entry != max(u64) {
		rz_core_seek_and_save(core, entry, true)
	}
}

@(private)
press_go_to_next :: proc "contextless" (press: ^Key_Press) {
	rz_core_seek_next(press.core, config.rz_config_get(press.core.config, "scr.nkey"), true)
}

@(private)
press_go_to_previous :: proc "contextless" (press: ^Key_Press) {
	rz_core_seek_prev(press.core, config.rz_config_get(press.core.config, "scr.nkey"), true)
}

@(private)
press_left_or_right :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	count := take_typed_number(&press.visual.util)
	is_left := press.key == 'h' || press.key == 'H'
	is_fast := press.key == 'H' || press.key == 'L'
	step: c.int = -1 if is_left else 1
	switch {
	case bool(core.print.cur_enabled):
		for _ in 0 ..< count {
			move_cursor_in_row(core, step, is_fast)
		}
	case is_fast:
		rz_core_seek_delta(core, i64(count * step * 2), false)
	case:
		rz_core_seek_delta(core, i64(count * step), false)
	}
}

// The size of the previous instruction.
rz_core_visual_prevopsz :: proc "contextless" (core: ^Core, addr: u64) -> c.int {
	return c.int(addr - rz_core_prevop_addr_heuristic(core, addr))
}

// Stores the size of the instruction above the current offset.
rz_core_visual_disasm_up :: proc "contextless" (core: ^Core, size: ^c.int) {
	size^ = rz_core_visual_prevopsz(core, core.offset)
}

// Disassembles the instruction at the current offset and stores the distance to the next line,
// which can start in the middle of the instruction because of a flag or basic block.
rz_core_visual_disasm_down :: proc "contextless" (core: ^Core, op: ^arch.Asm_Op, size: ^c.int) {
	flags_setting := c.int(config.rz_config_get_i(core.config, "asm.flags.middle"))
	op.size = 1
	arch.rz_asm_set_pc(core.rasm, core.offset)
	length := disassemble_at(core, op, core.offset)
	op_length := length
	if flags_setting >= MIDFLAGS_REALIGN {
		if skipped := rz_core_flag_in_middle(core, core.offset, op_length, &flags_setting); skipped != 0 {
			length = skipped
		}
	}
	if config.rz_config_get_b(core.config, "asm.bb.middle") {
		if skipped := rz_core_bb_starts_in_middle(core, core.offset, op_length); skipped != 0 {
			length = min(length, skipped)
		}
	}
	size^ = length if length >= 1 else max(op.size, 1)
}

// Reads the bytes, as the block can be shorter than the instruction.
@(private)
disassemble_at :: proc "contextless" (core: ^Core, op: ^arch.Asm_Op, addr: u64) -> c.int {
	bytes: [32]u8
	io.rz_io_read_at_mapped(core.io, addr, &bytes[0], len(bytes))
	return arch.rz_asm_disassemble(core.rasm, op, &bytes[0], len(bytes))
}

@(private = "file")
shows_overview :: proc "contextless" (core: ^Core) -> bool {
	command := visual_print_command(core)
	return command != nil && command == "prc"
}

// How often j and k move: the number which the user has typed, or the speed of the wheel.
@(private = "file")
row_count :: proc "contextless" (press: ^Key_Press) -> c.int {
	count := take_typed_number(&press.visual.util)
	return count if count > 1 else max(press.wheel_speed, 1)
}

// The size of the data or string which is defined at the address, or 0.
@(private = "file")
defined_data_size :: proc "contextless" (core: ^Core, addr: u64) -> (size: u64, is_found: bool) {
	if arch.rz_meta_get_at(core.analysis, addr, .Data, &size) != nil {
		return size, true
	}
	is_found = arch.rz_meta_get_at(core.analysis, addr, .String, &size) != nil
	return
}

@(private = "file")
move_down :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if size, is_found := defined_data_size(core, core.offset); is_found {
		rz_core_seek_delta(core, i64(size), false)
		return
	}
	columns := press.columns
	count := row_count(press)
	for _ in 0 ..< count {
		if is_disassembly_mode(press.visual.print_mode) {
			op: arch.Asm_Op
			rz_core_visual_disasm_down(core, &op, &columns)
			arch.rz_asm_op_fini(&op)
		} else if shows_overview(core) {
			columns = c.int(config.rz_config_get_i(core.config, "hex.cols"))
		}
		rz_core_seek(core, core.offset + u64(columns), true)
	}
}

@(private = "file")
move_up :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	columns := press.columns
	count := row_count(press)
	for _ in 0 ..< count {
		if is_disassembly_mode(press.visual.print_mode) {
			rz_core_visual_disasm_up(core, &columns)
		} else if shows_overview(core) {
			columns = c.int(config.rz_config_get_i(core.config, "hex.cols"))
		}
		rz_core_seek_delta(core, i64(-columns), false)
	}
}

@(private)
press_down :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	switch {
	case bool(core.print.cur_enabled):
		count := take_typed_number(&press.visual.util)
		for _ in 0 ..< count {
			move_cursor_down(core, false)
		}
	case bool(config.rz_config_get_b(core.config, "scr.wheel.nkey")):
		count := max(take_typed_number(&press.visual.util), 1)
		for _ in 0 ..< count {
			press_go_to_next(press)
		}
	case:
		move_down(press)
	}
}

@(private)
press_up :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	switch {
	case bool(core.print.cur_enabled):
		count := take_typed_number(&press.visual.util)
		for _ in 0 ..< count {
			move_cursor_up(core, false)
		}
	case bool(config.rz_config_get_b(core.config, "scr.wheel.nkey")):
		count := max(take_typed_number(&press.visual.util), 1)
		for _ in 0 ..< count {
			press_go_to_previous(press)
		}
	case:
		move_up(press)
	}
}

// The size of a quarter of the screen of hexdump.
@(private = "file")
hexdump_page_size :: proc "contextless" (core: ^Core) -> c.int {
	columns := c.int(config.rz_config_get_i(core.config, "hex.cols"))
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	return (columns if columns >= 1 else 16) * (rows / 4)
}

@(private)
press_page_down :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if core.print.cur_enabled {
		count := take_typed_number(&press.visual.util)
		for _ in 0 ..< count {
			move_cursor_down(core, true)
		}
		return
	}
	step := press.visual.block_size
	if core.print.screen_bounds > 1 && core.print.screen_bounds >= core.offset {
		is_disassembly := is_disassembly_mode(press.visual.print_mode)
		step = DISASSEMBLY_PAGE_SIZE if is_disassembly else hexdump_page_size(core)
	}
	rz_core_seek(core, core.offset + u64(step), true)
}

@(private)
press_page_up :: proc "contextless" (press: ^Key_Press) {
	core := press.core
	if core.print.cur_enabled {
		count := take_typed_number(&press.visual.util)
		for _ in 0 ..< count {
			move_cursor_up(core, true)
		}
		return
	}
	step := press.visual.block_size
	if core.print.screen_bounds > 1 && core.print.screen_bounds > core.offset {
		step = c.int(core.print.screen_bounds - core.offset)
	}
	rz_core_seek(core, core.offset - u64(step) if core.offset >= u64(step) else 0, true)
}
