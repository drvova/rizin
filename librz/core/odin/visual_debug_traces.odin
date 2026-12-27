// SPDX-FileCopyrightText: 2009-2020 pancake <pancake@nopcode.org>
// SPDX-License-Identifier: LGPL-3.0-only

// The browser of the visual mode for the traces of the debugger.
package rz_core

import "core:c"
import config "rz:config/odin"
import cons "rz:cons/odin"
import debug "rz:debug/odin"

@(private = "file")
HELP ::
	"vbd: Visual Browse Debugtraces:\n\n" +
	" q     - quit the bit editor\n" +
	" Q     - Quit (jump into the disasm view)\n" +
	" j/k   - Select next/previous trace\n" +
	" :     - enter command\n"

// Returns the address of the selected trace, 0 if there is none.
@(private = "file")
draw_debug_traces :: proc "contextless" (core: ^Core, selected: int) -> u64 {
	traces := core.dbg.trace.traces
	node := traces.head if traces != nil else nil
	for _ in 0 ..< selected {
		if node == nil {
			break
		}
		node = node.next
	}
	addr := (^debug.Debug_Tracepoint)(node.val).addr if node != nil else 0
	cons.rz_cons_printf(core.cons, "[0x%08llx]> %d dbg.trace\n", addr, c.int(selected))
	for i in 0 ..< selected {
		rz_core_cmdf(core, ".dte %d", c.int(i))
	}
	rz_core_cmd0(core, "x 64@r:SP")
	rz_core_debug_ri(core)
	rows: c.int
	cons.rz_cons_get_size(core.cons, &rows)
	for _ in 0 ..< rows {
		trace := next_list_value(&node, ^debug.Debug_Tracepoint) or_break
		rz_core_cmdf(core, "pd 1 @ 0x%llx", trace.addr)
	}
	cons.rz_cons_visual_flush(core.cons)
	return addr
}

@(private = "file")
change_hexdump_columns :: proc "contextless" (core: ^Core, difference: int) {
	columns := config.rz_config_get_i(core.config, "hex.cols")
	config.rz_config_set_i(core.config, "hex.cols", columns + u64(difference))
}

// Shows the address in the visual mode.
@(private = "file")
visit_trace :: proc "contextless" (core: ^Core, addr: u64) {
	offset := core.offset
	core.vmode = false
	rz_core_seek(core, addr, true)
	menu_visual_mode(core, "")
	rz_core_seek(core, offset, true)
}

// The keys come from the input before the user can type some.
@(export)
rz_core_visual_debugtraces :: proc "c" (core: ^Core, input: cstring) {
	view := visual_of(core).view
	keys := string(input)
	selected := 0
	for {
		addr := draw_debug_traces(core, selected)
		key := next_menu_key(core, &keys)
		if is_end_of_input(key) {
			if view.level == 0 {
				return
			}
			view.level -= 1
			continue
		}
		key = cons.rz_cons_arrow_to_hjkl(core.cons, key)
		switch key {
		case 'Q':
			visit_trace(core, addr)
		case 'q':
			return
		case ']':
			change_hexdump_columns(core, 1)
		case '[':
			change_hexdump_columns(core, -1)
		case ':':
			rz_core_visual_prompt(core)
			cons.rz_cons_any_key(core.cons, nil)
		case '?':
			show_menu_help(core, HELP)
		case:
			move_menu_selection(&selected, key, 10)
		}
	}
}
