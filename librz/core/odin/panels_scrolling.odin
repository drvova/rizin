// SPDX-FileCopyrightText: 2014-2020 pancake <pancake@nopcode.org>
// SPDX-FileCopyrightText: 2014-2020 vane11ope
// SPDX-License-Identifier: LGPL-3.0-only

// What the arrow keys do in the types of panels. The cursor of an address is moved by the keys of
// the cursor mode, see panels_cursor.odin.
package rz_core

import "core:c"
import arch "rz:arch/odin"
import config "rz:config/odin"

// Without a backward limit, except that the position does not move back from 0.
@(private = "file")
scroll_text :: proc "contextless" (panel: ^Panel, direction: Panel_Direction, distance: c.int) {
	switch direction {
	case .Left:
		if panel.scroll_x > 0 {
			panel.scroll_x -= distance
		}
	case .Right:
		panel.scroll_x += distance
	case .Up:
		if panel.scroll_y > 0 {
			panel.scroll_y -= distance
		}
	case .Down:
		panel.scroll_y += distance
	}
}

@(private = "file")
scroll_disassembly :: proc "contextless" (core: ^Core, panel: ^Panel, direction: Panel_Direction) {
	columns := core.print.cols
	switch direction {
	case .Left, .Right:
		if panels_tab(core).mode != .Zoom {
			scroll_text(panel, direction, 1)
		} else if direction == .Left {
			panel.model.address -= 1
		} else {
			panel.model.address += 1
		}
		return
	case .Up:
		core.offset = panel.model.address
		rz_core_visual_disasm_up(core, &columns)
		rz_core_seek_delta(core, i64(-columns), false)
	case .Down:
		core.offset = panel.model.address
		op: arch.Asm_Op
		rz_core_visual_disasm_down(core, &op, &columns)
		arch.rz_asm_op_fini(&op)
		rz_core_seek(core, core.offset + u64(columns), true)
	}
	panel.model.address = core.offset
}

@(private = "file")
hexdump_columns :: proc "contextless" (core: ^Core) -> c.int {
	columns := c.int(config.rz_config_get_i(core.config, "hex.cols"))
	return columns if columns > 0 else 16
}

@(private = "file")
scroll_stack :: proc "contextless" (core: ^Core, panel: ^Panel, direction: Panel_Direction) {
	if direction == .Left || direction == .Right {
		scroll_text(panel, direction, 1)
		return
	}
	distance := u64(hexdump_columns(core))
	if direction == .Up {
		distance = -distance
	}
	delta := config.rz_config_get_i(core.config, "stack.delta")
	config.rz_config_set_i(core.config, "stack.delta", delta - distance)
	panel.model.address += distance
}

@(private = "file")
scroll_hexdump :: proc "contextless" (core: ^Core, panel: ^Panel, direction: Panel_Direction) {
	columns := hexdump_columns(core)
	line := u64(columns)
	address := &panel.model.address
	// The position of the cursor remains when it is turned off
	cursor := &core.print.cur
	switch direction {
	case .Left:
		if cursor^ == 0 {
			address^ -= line
			cursor^ += columns - 1
		} else {
			address^ -= 1
		}
	case .Right:
		if cursor^ / columns + 1 > panel.position.h - 5 && cursor^ % columns == columns - 1 {
			address^ += line
			cursor^ -= columns - 1
		} else {
			address^ += 1
		}
	case .Up:
		if panel.model.is_cached {
			scroll_text(panel, direction, 1)
		} else {
			address^ = address^ - line if address^ > line else 0
		}
	case .Down:
		if panel.model.is_cached {
			scroll_text(panel, direction, 1)
		} else {
			address^ += line
		}
	}
}

// Keeps the cursor in the upper third of the panel.
@(private = "file")
scroll_lines :: proc "contextless" (core: ^Core, panel: ^Panel, direction: Panel_Direction) {
	has_cursor := core.print.cur_enabled
	switch direction {
	case .Left, .Right:
		if !has_cursor {
			scroll_text(panel, direction, c.int(config.rz_config_get_i(core.config, "graph.scroll")))
		}
	case .Up:
		if has_cursor {
			panel.cursor = panel.cursor - 1 if panel.cursor > 0 else panel.cursor
			if panel.scroll_y > 0 && panel.cursor < panel.scroll_y {
				panel.scroll_y -= 1
			}
		} else if panel.scroll_y > 0 {
			panel.cursor -= 1
			panel.scroll_y -= 1
		}
	case .Down:
		core.offset = panel.model.address
		panel.cursor += 1
		if !has_cursor || panel.cursor - panel.scroll_y > panel.position.h / 3 {
			panel.scroll_y += 1
		}
	}
}

@(private)
scroll_panel :: proc "contextless" (core: ^Core, panel: ^Panel, direction: Panel_Direction) {
	switch panel.model.scrolling {
	case .None:
	case .Text:
		scroll_text(panel, direction, 1)
	case .Graph:
		scroll_text(panel, direction, c.int(config.rz_config_get_i(core.config, "graph.scroll")) * 2)
	case .Stack:
		scroll_stack(core, panel, direction)
	case .Disassembly:
		scroll_disassembly(core, panel, direction)
	case .Registers:
		if direction == .Left || direction == .Right {
			scroll_text(panel, direction, 1)
		}
	case .Hexdump:
		scroll_hexdump(core, panel, direction)
	case .Lines:
		scroll_lines(core, panel, direction)
	}
}
